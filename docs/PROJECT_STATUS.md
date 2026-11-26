# Project status — 2026-11-26
Current phase: P1 engineering consolidation. This is a local lab, not production SOC deployment.

Status vocabulary: V = observed in supplied runtime evidence; I = implementation inspected, full runtime verification pending; N = not established in supplied archive; P = partial.

| Requirement | Status | Evidence / remaining work |
|---|---|---|
| FastAPI, authentication, analyst workspace | V | Direct API and browser session successful; invalid token denied. |
| LangGraph investigation and Ollama report | V | SOC-001 report and human review observed; actual planner route not established. |
| Bounded evidence planner | I | soc_graph.py, main.py; dashboard query omits agentic_mode. |
| Secure MCP | I | mcp_server.py, mcp_client_adapter.py, secure_mcp_node.py; latest demo skipped preflight. |
| Evidence integrity, prompt injection, tool allowlist | I | evidence_integrity.py, prompt_injection_gate.py, tool_gateway.py; systematic evaluation pending. |
| MITRE validation | P | Narrow reviewed technique allowlist; not full ATT&CK coverage. |
| Human correction and approval | V | SOC-001 validated correction and explicit approval. |
| Investigation retrieval | V | Saved approved thread reopened; restart persistence not demonstrated in latest run. |
| Copilot | V | Corrected findings reflected; response quality issues remain. |
| Remediation, manager approval, execution, rollback | V | Isolated SQLite account only; separate test identities. |
| Proposal ledger | V | Six lifecycle events observed. |
| Duplicate/concurrent execution, persistence, authorization negatives | I | Dedicated test source exists; latest run not independently reproduced. |
| Historical Windows replay | P | Prior collection reported; code present, datasets excluded from archive; latest runtime replay not verified. |
| Promptfoo, PyRIT, Presidio | N | No dedicated integration established in supplied snapshot. |
| Security metrics and OWASP mapping | P | One report evaluation; repeatable adversarial metrics/mapping pending. |
| Live Sentinel/Defender/Entra | N | Simulations and historical evidence are not live connectors. |
| Docker and GitHub Actions | N | Not present in supplied archive; verify local repository. |
| Dashboard V5.2 | P | Core workflow verified; scrolling, layout and session UX need work. |
| Reproducible install | P | requirements.txt incomplete; missing local credential module and evidence datasets in archive. |
| Portfolio documentation | P | README outdated; tracking baseline prepared. |

## Version control checkpoint
Branch milestone-207-unified-evidence; HEAD 98e3e2c (V4). Seven tracked modifications and six new implementation/test files identified in user-provided git status, plus many temporary artifacts. Current working tree contains V5.2; no commit or cleanup performed by assistant. Review explicit paths before staging.

## Next action
Install tracking docs, then inspect installed dependency versions and safe configuration contract. Keep source code unchanged until baseline review.

## P1 Consolidation Checkpoint - 2026-11-26

- Permanent project documentation established.
- Direct application dependencies declared and pinned.
- MCP credential module reviewed and prepared for version control.
- Environment configuration template created.
- Temporary development artifacts archived outside the repository.
- Private historical telemetry excluded from Git.
- Full regression suite passed: 276 tests.
- Preliminary staged secret pattern scan passed.
- Baseline commit pending.
- Clean-environment installation remains unverified.
