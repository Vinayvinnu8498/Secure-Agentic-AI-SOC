# Architecture — current local-lab baseline
## Component flow
```mermaid
flowchart TD
  UI[Dashboard V5.2] --> API[FastAPI main.py]
  API --> AUTH[JWT and RBAC]
  AUTH --> GRAPH[LangGraph soc_graph.py]
  GRAPH --> GATE[Authorized evidence gateway]
  GRAPH -. optional synthetic preflight .-> MCP[Authenticated MCP metadata lookup]
  GRAPH -. optional agentic mode .-> PLAN[Bounded evidence category planner]
  PLAN --> GATE
  GATE --> SEC[Integrity and injection checks]
  SEC --> LLM[Local Ollama]
  LLM --> GUARD[Report guardrails]
  GUARD --> REVIEW[Protected human review and correction]
  REVIEW --> STORE[SQLite investigation checkpoints and ownership]
  STORE --> COPILOT[Approved-report Copilot]
  REVIEW --> PROP[Simulated remediation proposal]
  PROP --> MANAGER[Separate manager authorization]
  MANAGER --> EXEC[Analyst execution]
  EXEC --> ROLL[Manager rollback]
  PROP --> LEDGER[SQLite action ledger]
  EXEC --> LEDGER
  ROLL --> LEDGER
```

## Source anchors
- main.py: investigation route around line 292, Copilot around 477/549, review around 652/757/786, remediation and workspace around 896–1141.
- dashboard.html: line 927 sends evidence_mode=true and optional mcp_preflight; does not set agentic_mode.
- soc_graph.py: triage, input gate, bounded planner, evidence retrieval, evidence gate, investigation, guardrail and review interruption.
- tool_gateway.py: authorized synthetic and historical evidence retrieval, category selection and tool auditing.
- auth.py/authz.py: JWT verification and investigator authorization. SOC_JWT_SECRET minimum 32 UTF-8 bytes; never store secret values in documentation.
- llm_client.py: local Ollama endpoint, structured report generation, bounded category proposal and approved-report Q&A.
- persistent_state.py: SQLite checkpointer and ownership mapping; lab_remediation.py: transactional simulated target, proposal and event records.
- audit_log.py: structured audit events; separate from remediation event ledger.

## Boundaries and limitations
The LLM proposes analysis/category choices, not unrestricted tool execution. The evidence gateway and role controls determine authorized access. Human report validation is separate from approval; remediation proposal, manager decision, execution and rollback are separate operations. Latest demo uses synthetic evidence and local SQLite target only. Historical Windows replay is distinct from live Sentinel/Defender/Entra integration; the current API restricts planner/MCP options for that replay. SQLite local persistence is not a production multi-worker or encrypted storage claim. JWT role separation in the demo uses two locally issued identities, not two independent human operators.

## Reproducibility gaps
requirements.txt does not explicitly declare all imported runtime dependencies (e.g. PyJWT, LangGraph, MCP, HTTPX2). Ignored mcp_credentials.py is absent from archive; inspect safe configuration interface without requesting secrets. JSON datasets excluded from snapshot. Docker and CI not established. README reflects early development and must be updated after baseline consolidation.
