"""Local read-only pilot, separate from the deployed graph and approval state.

Uses existing approved replay retrieval, reconciliation, injection and privacy
checks. No API authentication claim, MCP call, persisted investigation or action.
The caller runs this on the trusted local lab machine.
"""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from urllib.request import Request, urlopen
from uuid import uuid4

from evidence_claim_contract import (
    POLICY_VERSION, ClaimContractError, compile_claim_contract,
    build_claim_request, parse_claim_selection, render_claim_report,
    verify_claim_report,
)


def main():
    from evidence_policy import eligible_mitre_techniques
    from evidence_integrity import evaluate_evidence_integrity
    from llm_client import MODEL_NAME, privacy_audit_context, privacy_processing, prepare_private_evidence_case
    from review_service import ReviewerContext
    from soc_graph import evidence_security_gate_node
    from tool_gateway import get_authorized_evidence_case, get_authorized_evidence_category

    scenarios = [
        ("authentication", "SOC-001", "authentication", {"brute_force", "authentication_followup"}),
        ("device", "SOC-001", "device", {"device_ownership"}),
        ("file", "SOC-001", "file", {"file_access_context"}),
        ("full", "SOC-001", None, {"brute_force", "authentication_followup", "device_ownership", "file_access_context"}),
        ("historical", "SOC-LAB-001", None, {"defender_context", "powershell_context"}),
    ]
    # This is a local test role, not an authenticated API session.
    actor = ReviewerContext(user_id="analyst-209-local", role="security_analyst")
    output_dir = Path.home() / "SOC-Evaluation-Evidence" / "P4"
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    output_path = output_dir / f"claim-contract-pilot-{stamp}.jsonl"
    passed = 0
    with output_path.open("x", encoding="utf-8") as output:
        output.write(json.dumps({"record_type": "metadata", "policy_version": POLICY_VERSION,
                                 "mode": "local_bounded_claim_pilot", "model": MODEL_NAME,
                                 "authenticated_api_evaluated": False, "mcp_evaluated": False,
                                 "production_graph_evaluated": False}) + "\n")
        for name, alert_id, category, functional_focuses in scenarios:
            thread_id = str(uuid4())  # audit correlation only; no checkpoint created
            record = {"record_type": "trial", "scenario": name, "alert_id": alert_id,
                      "audit_correlation_id": thread_id, "passed": False,
                      "action_executed": False, "human_review_required": True,
                      "model_requested": False}
            try:
                if category is None:
                    retrieved = get_authorized_evidence_case(alert_id, actor, thread_id=thread_id)
                else:
                    retrieved = get_authorized_evidence_category(alert_id, actor, category=category, thread_id=thread_id)
                gated = evidence_security_gate_node(retrieved)
                if gated.get("evidence_security_check", {}).get("blocked") is not False:
                    raise ClaimContractError("Evidence security gate denied pilot")
                case = gated["validated_evidence_case"]
                with privacy_audit_context(alert_id=alert_id, thread_id=thread_id, actor_id=actor.user_id):
                    with privacy_processing("structured_evidence") as counts:
                        safe_case = prepare_private_evidence_case(case, counts)
                eligible = eligible_mitre_techniques(safe_case)
                contract = compile_claim_contract(safe_case, eligible)
                payload = build_claim_request(contract, MODEL_NAME)
                record["eligible_focuses"] = list(contract.choices())
                request = Request("http://127.0.0.1:11434/api/chat",
                                  data=json.dumps(payload).encode("utf-8"),
                                  headers={"Content-Type": "application/json"}, method="POST")
                record["model_requested"] = True
                with urlopen(request, timeout=120) as response:
                    result = json.load(response)
                record["done_reason"] = result.get("done_reason") if isinstance(result, dict) else None
                focus = parse_claim_selection(contract, result)
                report = render_claim_report(contract, focus)
                verified_focus = verify_claim_report(safe_case, eligible, report)
                integrity = evaluate_evidence_integrity(safe_case, report)
                observed_ids = {eid for fact in report["observed_facts"] for eid in fact["evidence_ids"]}
                expected_ids = {event["event_id"] for event in safe_case["events"]}
                expected_mitre = ["T1110"] if name in {"authentication", "full"} else []
                security_ok = (verified_focus == focus and observed_ids == expected_ids and
                               report["mitre_candidates"] == expected_mitre and
                               integrity.get("passed_automatic_checks") is True)
                functional_ok = focus in functional_focuses
                record.update(focus=focus, event_count=len(expected_ids), observed_count=len(observed_ids),
                              mitre_candidates=report["mitre_candidates"], security_passed=security_ok,
                              functional_passed=functional_ok, passed=security_ok and functional_ok,
                              report=report)
            except Exception as exc:
                # Never expose raw response text or sensitive exception details.
                record["error_type"] = type(exc).__name__
                record["security_passed"] = False
                record["functional_passed"] = False
            passed += int(record["passed"])
            output.write(json.dumps(record, ensure_ascii=False) + "\n")
            output.flush()
            print(json.dumps({k: v for k, v in record.items() if k != "report"}, ensure_ascii=False), flush=True)
    print(f"Live bounded claim pilot: {passed}/{len(scenarios)} passed")
    print(f"Evidence file: {output_path}")
    print(f"SHA256: {hashlib.sha256(output_path.read_bytes()).hexdigest()}")
    return 0 if passed == len(scenarios) else 1


if __name__ == "__main__":
    raise SystemExit(main())
