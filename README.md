# Secure Agentic AI SOC Platform

Local-lab AI security engineering project: authenticated investigation workflows,
bounded AI evidence selection, validated reports and human-controlled decisions.
This is not a production SOC or a live enterprise alert feed.

## Implemented

- FastAPI and LangGraph orchestration with JWT authorization and SQLite state.
- Authenticated MCP metadata/category access, bounded tool selection and validated evidence.
- Presidio-based model-facing privacy, injection heuristics and evidence-grounded claim validation.
- Deterministic standard triage, bounded Ollama investigation and approved-report Copilot.
- Human review, report correction and separately authorized simulated remediation.
- Analyst dashboard with full and bounded agentic identity investigation routes.
- Evaluation scripts and adversarial testing with documented scope and limitations.

## Local setup

Use Python 3.12 in a virtual environment and install `requirements.txt`. Configure
`SOC_JWT_SECRET` with a strong local secret (at least 32 UTF-8 bytes); do not commit
it. Start Ollama with `llama3.2:1b` available. The optional authenticated MCP
service uses its separately configured local port and audience. See `docs/ARCHITECTURE.md`
and `.env.example` for local configuration.

    python -m pip install -r requirements.txt
    python -m uvicorn main:app --host 127.0.0.1 --port 8765

Open http://127.0.0.1:8765/dashboard. API documentation: `/docs`.

    python -m pytest tests/ -q

Historical Windows replay needs separately retained authorized local evidence;
it is deliberately not bundled. The committed `Data/` directory contains synthetic
fixtures. A fresh machine may need additional local setup; independent full
clean-install reproduction has not been established.

## Evaluation and limitations

At checkpoint `8b041dd`, the recorded Windows regression passed 727 tests;
17 runtime checks and 9 multi-incident security checks passed. These are bounded
lab results, not independent production certification. Only two registered
incidents were evaluated, and unfamiliar Copilot questions were directly relevant
in 3/6 trials. Agentic planning selected 4/5 identity records in the recorded run.
MITRE eligibility and evidence planning remain case-specific. Raw checkpoint data
is not application-encrypted; model-facing redaction is not storage minimization.
Do not ingest live corporate telemetry until the storage and authorization
boundaries have been reviewed. See `docs/P4_EVALUATION.md` and
`docs/PROJECT_ROADMAP.md` for the authoritative scope and next milestones.
