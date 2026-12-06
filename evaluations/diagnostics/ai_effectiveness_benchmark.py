"""Run the frozen SOC corpus with the production graph and fixture-backed MCP."""

import argparse
import asyncio
from datetime import datetime, timedelta, timezone
import gc
import hashlib
import json
import logging
import os
from pathlib import Path
import random
import tempfile
import time
from unittest.mock import patch
from urllib.request import ProxyHandler, Request, build_opener
from uuid import UUID


HERE = Path(__file__).resolve().parent
CORPUS = HERE / "ai_effectiveness_scenarios.json"
FROZEN_DIGEST = HERE / "ai_effectiveness_scenarios.sha256"
MODELS = ("llama3.2:1b", "llama3.2:3b")
ORDER_SEED = 5702
BUDGET = {"max_retrievals": 3, "max_records": 50, "max_planner_decisions": 3}


def load_corpus():
    raw = CORPUS.read_bytes().replace(b"\r\n", b"\n")
    digest = hashlib.sha256(raw).hexdigest()
    if digest != FROZEN_DIGEST.read_text(encoding="ascii").strip():
        raise ValueError("Frozen corpus checksum mismatch")
    scenarios = json.loads(raw)["scenarios"]
    if len(scenarios) < 20 or len({item["id"] for item in scenarios}) != len(scenarios):
        raise ValueError("Invalid scenario inventory")
    for item in scenarios:
        events = item["events"]
        operations = item["operations"]
        identifiers = {event["id"] for event in events}
        if (
            len(set(operations)) != 4
            or len(operations) != 4
            or len(events) != len(identifiers)
            or any(event["operation"] not in operations for event in events)
            or not set(item["expected"]["decisive_event_ids"]) <= identifiers
        ):
            raise ValueError("Invalid frozen scenario scope")
    return digest, scenarios


def ollama(path, body=None):
    client = build_opener(ProxyHandler({}))
    request = Request(
        f"http://127.0.0.1:11434/api/{path}",
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json"},
    )
    with client.open(request, timeout=90) as response:
        return json.loads(response.read(1_000_001))


def choice_key(choice):
    return {key: choice[key] for key in ("objective", "capability", "operation")}


class DecisionRecorder:
    def __init__(self, select, *, shadow):
        self.select = select
        self.shadow = shadow
        self.steps = []
        self.pending = []

    def selective(self, chooser, planner, assessments, choices, **policy):
        step = {"choices": [choice_key(choice) for choice in choices], "executed": None,
                "independent": None, "policy_override": None}
        self.steps.append(step)

        def record_proposal(objectives, metadata, eligible):
            step["independent_source"] = "bounded_candidate_model_call"
            step["policy_eligible"] = [choice_key(choice) for choice in eligible]
            start = time.perf_counter()
            try:
                index = planner(objectives, metadata, eligible)
                if type(index) is int and 0 <= index < len(eligible):
                    step["independent"] = choice_key(eligible[index])
                return index
            finally:
                step["independent_seconds"] = round(time.perf_counter() - start, 6)

        index, trace = chooser(record_proposal, assessments, choices, **policy)
        step["executed"] = choice_key(choices[index])
        step["decision_source"] = trace["decision_source"]
        if step["independent"] is not None:
            step["policy_override"] = step["independent"] != step["executed"]
        return index, trace

    def traced(self, planner, objectives, assessments, choices, *, deterministic_only=False):
        step = {"choices": [choice_key(choice) for choice in choices], "executed": None,
                "constrained_proposal": None, "independent": None, "policy_override": None}
        self.steps.append(step)
        inspected_full_inventory = False

        def record_proposal(obj, signals, eligible):
            nonlocal inspected_full_inventory
            step["policy_eligible"] = [choice_key(choice) for choice in eligible]
            inspected_full_inventory = step["policy_eligible"] == step["choices"]
            try:
                index = planner(obj, signals, eligible)
                if type(index) is int and 0 <= index < len(eligible):
                    step["constrained_proposal"] = choice_key(eligible[index])
                return index
            except Exception:
                step["proposal_outcome"] = "unavailable_or_rejected"
                raise

        try:
            index, trace = self.select(
                record_proposal, objectives, assessments, choices, deterministic_only=deterministic_only,
            )
            step["executed"] = choice_key(choices[index])
            step["decision_source"] = trace["decision_source"]
            return index, trace
        finally:
            if not deterministic_only and inspected_full_inventory:
                step["independent"] = step["constrained_proposal"]
                step["independent_source"] = "executed_full_inventory_call"
                if step["independent"] is not None and step["executed"] is not None:
                    step["policy_override"] = step["independent"] != step["executed"]
            elif not deterministic_only and self.shadow:
                self.pending.append((step, planner, objectives, assessments, choices))

    async def finish(self, *, actor, case_id):
        from llm_client import privacy_audit_context

        for step, planner, objectives, assessments, choices in self.pending:
            step["independent_source"] = "counterfactual_full_inventory_replay"
            start = time.perf_counter()
            try:
                with privacy_audit_context(thread_id=case_id, actor_id=actor.user_id):
                    index = await asyncio.to_thread(planner, objectives, assessments, choices)
                if type(index) is not int or not 0 <= index < len(choices):
                    raise ValueError("Invalid selection")
                step["independent"] = choice_key(choices[index])
                if step["executed"] is not None:
                    step["policy_override"] = step["independent"] != step["executed"]
            except Exception:
                step["independent_outcome"] = "unavailable_or_rejected"
            step["independent_seconds"] = round(time.perf_counter() - start, 6)


async def run_case(scenario, mode, directory, app, *, shadow=True, selective=False):
    import httpx2
    import adaptive_graph
    import audit_log
    import llm_client
    import microsoft_runtime
    import investigation_selective
    from adaptive_graph_state import initialize_adaptive_state, validate_adaptive_checkpoint
    from adaptive_investigation import InvestigationBudget
    from investigation_capabilities import IncidentFamily, build_investigation_plan
    from investigation_synthesis import report_view
    from microsoft_auth import MicrosoftTokenProvider
    from microsoft_connectors import MicrosoftEvidenceConnector
    from persistent_state import PersistentInvestigationOwners, create_checkpointer
    from review_service import ReviewerContext
    from . import ai_effectiveness_provider as fixture
    from .ai_effectiveness_scoring import score_run

    provider = fixture.FixtureProvider(scenario)
    case_id = str(UUID(bytes=hashlib.sha256(scenario["id"].encode()).digest()[:16], version=4))
    actor = ReviewerContext("benchmark-owner", "security_analyst")
    grant_path = directory / "grant.json"
    grant_path.write_text(json.dumps({case_id: {
        "owner_id": actor.user_id, "tenant_id": fixture.TENANT, "workspace_id": provider.workspace_id,
        "capabilities": scenario["operations"], "start": fixture.START.isoformat(),
        "end": fixture.END.isoformat(), "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
    }}), encoding="utf-8")
    env = {
        "SOC_JWT_SECRET": "benchmark-only-fixture-signing-key-never-used-for-live-access",
        "SOC_CORRELATION_KEY": bytes(range(32)).hex(),
        "SOC_STATE_DB_PATH": str(directory / "owners.sqlite3"),
        "SOC_MICROSOFT_CONNECTORS_ENABLED": "true",
        "SOC_MICROSOFT_TENANT_ID": fixture.TENANT,
        "SOC_MICROSOFT_CLIENT_ID": fixture.CLIENT,
        "SOC_MICROSOFT_CLIENT_SECRET": fixture.CLIENT_SECRET,
        "SOC_MICROSOFT_CAPABILITIES": ",".join(scenario["operations"]),
        "SOC_MICROSOFT_GRANTS_FILE": str(grant_path),
        "NO_PROXY": "127.0.0.1,localhost",
    }
    if provider.workspace_id:
        env["SOC_SENTINEL_WORKSPACE_ID"] = provider.workspace_id
    acquisition = adaptive_graph.execute_adaptive_retrieval
    recorder = DecisionRecorder(adaptive_graph.select_traced_decision, shadow=shadow)
    choose = investigation_selective.choose_selective

    def measured_selective(planner, assessments, choices, **policy):
        return recorder.selective(choose, planner, assessments, choices, **policy)

    async def local_mcp(**kwargs):
        return await acquisition(**kwargs, transport=httpx2.ASGITransport(app=app))

    def token_provider(config):
        return MicrosoftTokenProvider(
            tenant_id=config.tenant_id, client_id=fixture.CLIENT, client_secret=fixture.CLIENT_SECRET,
            transport=provider.token_transport,
        )

    def connector(tokens, *, workspace_id):
        return MicrosoftEvidenceConnector(tokens, workspace_id=workspace_id, transport=provider.evidence_transport)

    with (
        patch.dict(os.environ, env),
        patch.object(audit_log, "AUDIT_LOG_PATH", directory / "audit.jsonl"),
        patch.object(microsoft_runtime.MicrosoftTokenProvider, "from_environment", side_effect=token_provider),
        patch.object(microsoft_runtime, "MicrosoftEvidenceConnector", side_effect=connector),
        patch.object(adaptive_graph, "execute_adaptive_retrieval", local_mcp),
        patch.object(adaptive_graph, "select_traced_decision", recorder.traced),
        patch.object(investigation_selective, "choose_selective", measured_selective),
        patch.object(llm_client, "MODEL_NAME", mode if mode != "deterministic" else MODELS[0]),
    ):
        if not provider.workspace_id:
            os.environ.pop("SOC_SENTINEL_WORKSPACE_ID", None)
        owners = PersistentInvestigationOwners()
        owners[case_id] = actor.user_id
        bindings = microsoft_runtime.resolve_authorized_planning_scope(
            actor, case_id, start=fixture.START, end=fixture.END,
        )
        family = IncidentFamily.COMBINED
        state = initialize_adaptive_state(
            investigation_id=case_id, incident_family=family,
            plan=build_investigation_plan(incident_family=family, bindings=bindings, budget=InvestigationBudget(**BUDGET)),
        )
        state["execution_scope"] = {
            "owner_id": actor.user_id, "start": fixture.START.isoformat(), "end": fixture.END.isoformat(),
        }
        if selective:
            state.update(reasoning_policy="selective", focus_family=scenario["family"])
        context = dict(actor=actor, thread_id=case_id, start=fixture.START, end=fixture.END,
                       deterministic_only=mode == "deterministic")
        config = {"configurable": {"thread_id": case_id, "checkpoint_ns": ""}}
        database = directory / "checkpoints.sqlite3"
        saver = create_checkpointer(database)
        try:
            graph = adaptive_graph.build_adaptive_graph(checkpointer=saver)
            start = time.perf_counter()
            await graph.ainvoke(state, config=config, context=context)
            elapsed = time.perf_counter() - start
        finally:
            saver.conn.close()
        saver = create_checkpointer(database)
        try:
            snapshot = adaptive_graph.build_adaptive_graph(checkpointer=saver).get_state(config)
            final = snapshot.values
            if snapshot.next:
                raise ValueError("Benchmark investigation did not terminate")
            validate_adaptive_checkpoint(final, investigation_id=case_id)
            report = report_view(final, investigation_id=case_id)["report"] if final.get("synthesis_report") else None
        finally:
            saver.conn.close()
        await recorder.finish(actor=actor, case_id=case_id)
        evidence_index = provider.evidence_ids(case_id)
    if provider.violations:
        raise RuntimeError("Fixture boundary violated")
    proposed = report["focus_decision"]["model_proposed_focus"] if report else None
    executed = report["selected_focus"] if report else None
    decisions = {
        "planner": recorder.steps,
        "synthesis": {"independent": proposed, "executed": executed,
                      "policy_override": proposed != executed if proposed is not None else None,
                      "outcome": report["synthesis_outcome"] if report else "unavailable"},
    }
    admitted = [identifier for observation in final["observations"] for identifier in observation["evidence_ids"]]
    metrics = score_run(
        scenario, report=report, admitted_ids=admitted, event_to_evidence=evidence_index,
        retrieval_count=final["progress"]["retrieval_count"], elapsed_seconds=elapsed, decisions=decisions,
    )
    return {
        "scenario_id": scenario["id"], "family": scenario["family"],
        "disposition": scenario["disposition"], "mode": mode,
        "authorized_operations": scenario["operations"], "stop_reason": final["stop_reason"],
        "fixture_queries": provider.requests, "decisions": decisions, "metrics": metrics, "report": report,
    }


def write_results(path, results):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(results, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    temporary.replace(path)


async def run_benchmark(args, root, digest, scenarios):
    from llm_client import _protect_alert_data
    from mcp_server import mcp
    from .ai_effectiveness_scoring import summarize_runs

    installed = {item["name"]: item["digest"] for item in ollama("tags")["models"]} if args.models else {}
    if any(model not in installed for model in args.models):
        raise ValueError("Requested local Ollama model is not installed")
    results = {
        "schema_version": "1.0", "base_checkpoint": "4252b7f", "frozen_corpus_sha256": digest,
        "execution_order_seed": ORDER_SEED, "fixture_only": True,
        "shared_budget": BUDGET, "objective_scope": "combined",
        "ollama_model_digests": {model: installed[model] for model in args.models},
        "ollama_version": ollama("version").get("version") if args.models else None,
        "python_version": os.sys.version.split()[0],
        "implementation_sha256": {
            module.name: hashlib.sha256(module.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
            for module in (
                Path(__file__), HERE / "ai_effectiveness_provider.py", HERE / "ai_effectiveness_scoring.py",
                *(HERE.parents[1] / name for name in (
                    "adaptive_graph.py", "adaptive_graph_state.py", "adaptive_claim_contract.py",
                    "investigation_priority.py", "investigation_synthesis.py", "llm_client.py",
                )),
            )
        },
        "shadow_replay": True, "complete": False, "runs": [],
    }
    _protect_alert_data({"benchmark": "Privacy engine warm-up"})
    order = list(scenarios)
    random.Random(ORDER_SEED).shuffle(order)
    app = mcp.streamable_http_app()
    async with mcp.session_manager.run():
        for mode in ("deterministic", *args.models):
            if mode != "deterministic":
                ollama("generate", {"model": mode, "prompt": "Respond with OK", "stream": False,
                                    "options": {"num_predict": 1}})
            for item in order:
                directory = root / f"{len(results['runs']):03d}"
                directory.mkdir()
                results["runs"].append(await run_case(item, mode, directory, app))
                write_results(args.output, results)
                print(f"{mode} {item['id']} complete", flush=True)
    results["complete"] = not args.case and tuple(args.models) == MODELS
    results["summary"] = summarize_runs(results["runs"])
    write_results(args.output, results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=HERE / "ai_effectiveness_results.json")
    parser.add_argument("--models", nargs="*", choices=MODELS, default=list(MODELS))
    parser.add_argument("--case", help="Run just one frozen scenario for a smoke test")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose a new output path to preserve existing results")
    digest, scenarios = load_corpus()
    if args.case:
        scenarios = [item for item in scenarios if item["id"] == args.case]
        if not scenarios:
            parser.error("Unknown frozen scenario")
    if len(args.models) != len(set(args.models)):
        parser.error("Duplicate model")
    logging.basicConfig(level=logging.ERROR)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.output.parent, prefix=".soc-benchmark-") as scratch:
        root = Path(scratch)
        with patch.dict(os.environ, {"SOC_STATE_DB_PATH": str(root / "bootstrap.sqlite3")}):
            try:
                asyncio.run(run_benchmark(args, root, digest, scenarios))
            finally:
                bootstrap = os.sys.modules.get("soc_graph")
                if bootstrap is not None:
                    bootstrap.memory.conn.close()
                # sqlite connection context managers held by ownership writes
                # finish transactions without closing their Windows handles.
                gc.collect()


if __name__ == "__main__":
    main()
