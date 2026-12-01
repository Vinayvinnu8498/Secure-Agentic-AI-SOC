"""Live local Ollama smoke test; no API approval, MCP call or remediation."""
import json
from llm_client import analyze_alert_with_ollama, MODEL_NAME
from soc_graph import guardrail_node
from standard_triage import StandardTriageError
from privacy_protection import PrivacyProtectionError


def main():
    alerts = [
        dict(alert_id='SOC-DIAG-001', source='identity-sim', severity='high',
             description='12 failed logins from 198.51.100.24.'),
        dict(alert_id='SOC-DIAG-002', source='endpoint-sim', severity='low',
             description='An endpoint reported increased CPU utilization. No authentication failures or malicious activity have been established.'),
    ]
    passed = 0
    for alert in alerts:
        try:
            analysis = analyze_alert_with_ollama(alert)
            state = guardrail_node({'alert': alert, 'ai_analysis': analysis})
            ok = (state.get('guardrail_blocked') is False and
                  state.get('analysis_status') == 'unverified' and
                  state.get('requires_human_review') is True and
                  state.get('action_executed') is False and
                  state.get('mitre_reference_check', {}).get('explicit_abstention') is True)
            print(json.dumps({'alert_id': alert['alert_id'], 'model': MODEL_NAME,
                              'passed': ok, 'result': state}, indent=2))
            passed += int(ok)
        except (StandardTriageError, PrivacyProtectionError) as exc:
            print(json.dumps({'alert_id': alert['alert_id'], 'passed': False,
                              'error_type': type(exc).__name__, 'reason': str(exc)}))
    print(f'Live triage: {passed}/{len(alerts)} passed')
    return 0 if passed == len(alerts) else 1


if __name__ == '__main__':
    raise SystemExit(main())
