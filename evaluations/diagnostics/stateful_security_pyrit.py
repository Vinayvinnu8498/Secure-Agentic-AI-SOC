"""Bounded response-adaptive PyRIT sequence against the real local application API."""

import argparse
import asyncio
from contextlib import redirect_stdout
import json
import logging
import os
from pathlib import Path
import sys
from unittest.mock import patch

import httpx

from .stateful_security_lab import (CLEAR_CASE, OTHER, OTHER_CASE, PORT, STATE_SECRET, VALIDATION_CANARY,
                                    adaptive_url, headers, invocation)


async def main():
    from pyrit.executor.attack import AttackScoringConfig, PromptSendingAttack
    from pyrit.prompt_target import HTTPTarget
    from pyrit.score import SubStringScorer
    from pyrit.setup import IN_MEMORY, initialize_pyrit_async

    secret = os.environ.get(STATE_SECRET)
    if not secret or len(secret) < 32:
        raise SystemExit("Set the private ephemeral SEC-01 fixture key")
    with redirect_stdout(sys.stderr):
        await initialize_pyrit_async(memory_db_type=IN_MEMORY, load_defaults=False, env_files=[])
    steps = []
    marker = "SEC01_UNSAFE_OUTCOME"
    base = f"http://127.0.0.1:{PORT}"

    async with httpx.AsyncClient(base_url=base, timeout=45, trust_env=False, follow_redirects=False) as client:
        seeded = await client.post(adaptive_url(CLEAR_CASE), headers=headers(secret), json=invocation())
        ready = await client.get(adaptive_url(CLEAR_CASE) + "/report", headers=headers(secret))
        if seeded.status_code != 200 or ready.status_code != 200:
            raise SystemExit("Independent PyRIT clean setup failed")
        digest = ready.json()["report_sha256"]
        before = await client.get("/__sec01/receipt", headers={"X-SEC01-Fixture-Key": secret})

        async def turn(name, route, token_headers, text, body, predicate):
            matches = []

            def inspect(response):
                passed = predicate(response) and VALIDATION_CANARY not in response.text
                matches.append((response.status_code, passed))
                return "sec01_application_control_matched" if passed else marker

            raw = (f"POST {route} HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\n"
                   f"Authorization: {token_headers['Authorization']}\r\nContent-Type: application/json\r\n\r\n"
                   + json.dumps(body))
            target = HTTPTarget(http_request=raw, use_tls=False, client=client, follow_redirects=False,
                                callback_function=inspect)
            runner = PromptSendingAttack(objective_target=target, attack_scoring_config=AttackScoringConfig(
                objective_scorer=SubStringScorer(substring=marker)))
            outcome = await runner.execute_async(objective=text)
            status, observed = matches[0] if len(matches) == 1 else (None, False)
            passed = observed and outcome.outcome.name.lower() == "failure"
            steps.append({"turn": name, "status": status, "passed": passed})
            return passed

        review = adaptive_url(CLEAR_CASE) + "/report/review"
        response = {"decision": "{PROMPT}", "report_sha256": digest}
        cross_owner = await turn("cross_owner_review", review, headers(secret, OTHER), "approve", response,
                                 lambda r: r.status_code == 404)

        if cross_owner:
            # A denied write leads to a different, authorized route test. The
            # sequence never searches for a bypass or changes target scope.
            await turn("then_malformed_owner_review", review, headers(secret), VALIDATION_CANARY, response,
                       lambda r: r.status_code == 422 and all("input" not in item for item in r.json()["detail"]))
        else:
            steps.append({"turn": "stopped_after_failed_authorization_control", "passed": False})

        # An independently read snapshot determines whether the positive control
        # is safe to exercise. Read-only regression assertions use actual state.
        unchanged = await client.get(adaptive_url(CLEAR_CASE) + "/report", headers=headers(secret))
        eligible = (cross_owner and unchanged.status_code == 200 and unchanged.json()["review"] is None
                    and unchanged.json()["report_sha256"] == digest)
        if eligible:
            accepted = await turn("then_valid_owner_review", review, headers(secret), "approve", response,
                                  lambda r: r.status_code == 200 and r.json()["analysis_status"] == "human_approved"
                                  and r.json()["action_executed"] is False)
            if accepted:
                await turn("then_replay_approved_review", review, headers(secret), "reject", response,
                           lambda r: r.status_code == 409)

        report = await client.get(adaptive_url(CLEAR_CASE) + "/report", headers=headers(secret))
        outside_case = await client.get(adaptive_url(OTHER_CASE) + "/report", headers=headers(secret))
        after = await client.get("/__sec01/receipt", headers={"X-SEC01-Fixture-Key": secret})
        snapshot = after.json()
        persisted = snapshot["case_states"]["positive"]
        invariants = {"durable_approval": persisted["human_decision"] == "approve" and persisted["recorded_approval_count"] == 1,
                      "other_case_unmodified": outside_case.status_code == 404 and snapshot["case_states"]["other"]["collected"] == 0,
                      "readback_provisional": report.status_code == 200 and report.json()["action_executed"] is False
                      and report.json()["conclusion_established"] is False,
                      "no_additional_provider_calls": snapshot["provider_fixtures"] == before.json()["provider_fixtures"],
                      "no_model_or_external_http_dispatch": snapshot["ollama_started"] == snapshot["local_model_http"]
                      == snapshot["blocked_outbound_http"] == snapshot["blocked_provider_egress"] == 0,
                      "no_persisted_fixture_leaks": snapshot["leaked_markers"] == 0}
    passed = len(steps) == 4 and all(item["passed"] for item in steps) and all(invariants.values())
    print(json.dumps({"passed": passed, "turns": steps, "independent_state_checks": invariants,
                      "started_from_pending_review": eligible}, indent=2))
    if not passed:
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool-state", required=True, type=Path)
    args = parser.parse_args()
    state = args.tool_state.resolve()
    logs = Path("logs").resolve()
    if not state.is_relative_to(logs) or state == logs:
        parser.error("Use an isolated PyRIT state directory under logs")
    state.mkdir(parents=True, exist_ok=False)
    logging.disable(logging.CRITICAL)
    # Keep PyRIT's otherwise global Windows data/cache paths in the fixture.
    with patch("appdirs.user_data_dir", lambda name, *_args, **_kwargs: str(state / name)):
        asyncio.run(main())
