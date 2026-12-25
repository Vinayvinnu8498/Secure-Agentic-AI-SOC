# Secure Agentic AI SOC Platform

A local-lab AI investigation platform for a Security Operations Center (SOC). An analyst opens a security alert;
an agent gathers evidence through an authenticated gateway, checks it, and produces a report that a human must
review. Every step is logged and tamper-evident.

The design rule: **the AI never writes facts.** Rules decide what evidence may be fetched, what is admitted and
what the report says. The local model only chooses which evidence-backed explanation leads, from a short list the
rules allow. Anything that fails a check is quarantined, not shown.

> **Scope, honestly.** This is a lab, not a production SOC. Data is synthetic except one live Microsoft
> capability. Four AI features were measured against rules on frozen tests: one **passed** (command-line
> analysis, below) and three **did not**; all results are kept. No result here is an independent certification.

## Architecture

```mermaid
flowchart TD
  A["Analyst browser<br/>dashboard, strict CSP"] -->|"Keycloak OIDC + PKCE, or local JWT"| B["SOC API<br/>FastAPI, role checks"]
  B --> C["Agent: LangGraph planner<br/>max 3 evidence categories"]
  C -->|"60-second scoped token"| D["MCP evidence gateway<br/>per-case grants, bounded queries"]
  D --> E["Evidence sources<br/>synthetic cases, Microsoft Entra / Sentinel"]
  E --> F{"Admission checks<br/>integrity, privacy, injection"}
  F -->|"fail"| Q["Quarantine<br/>fixed reason codes"]
  F -->|"pass"| G["Claim contract<br/>allowed hypotheses only"]
  G --> H["Local model, Ollama<br/>picks one allowed option"]
  H --> I["Report written by rules<br/>then re-verified"]
  I --> J["Human review<br/>approve, reject, correct"]
  J --> K["Simulated remediation<br/>manager approval, rollback"]
  B -.-> L[("SQLite checkpoints<br/>hash-chained audit log")]
```

```mermaid
flowchart LR
  P["git push"] --> S["Pre-push secret scan<br/>whole history"]
  S --> GH["GitHub Actions<br/>scan, tests, Docker build"]
  S --> J["Jenkins, local<br/>scan, tests + coverage"]
  J --> SQ["SonarQube<br/>quality gate"]
```

More detail: [architecture notes](docs/ARCHITECTURE.md) (history of each boundary).

## What is built

**Investigation**
- AI command-line analysis (P9, evaluated; used by the P10 agent): a local 7B model reads one masked Windows command
  line and flags attacker behaviour, quoting the exact fragments. On a pre-registered holdout of 57 unseen attack
  techniques it lifted public Sigma rules from 32% to 79% of attacks caught, with no added false alarms.
- Bounded command-line agent (P10, lab case SOC-003): runs the rules on every line, sends the rules' misses to
  the AI first, pulls in nearby lines when only the AI flags one, stops within a fixed budget, writes a
  rule-based report and waits for an analyst's approve/reject with a reason. Takes no action.
- Bounded agentic planner: authentication → device → file evidence, stops on enough evidence or a hard limit;
  the dashboard shows each step and the stop reason.
- Evidence from synthetic cases and Microsoft Entra / Defender XDR / Sentinel through the MCP gateway; only
  Entra directory role changes via Sentinel were verified live (Azure free trial, Dec 2026).
- Claim contract: the report can only state what the admitted evidence supports.

**Security controls**
- Sign-in: Keycloak 26.8 (OIDC + PKCE, tokens kept in memory only) or local JWT; owner-only access to cases.
- Privacy filter (Presidio) before any model call; prompt-injection gate on evidence; quarantine with 16 fixed
  reason codes.
- Tamper-evident checkpoints and audit log; secrets in Windows Credential Manager; backup and restore drill.
- Dashboard: strict Content-Security-Policy (hash-pinned script and style, no outside requests), no-referrer,
  framing denied.
- Remediation is simulated only and needs a separate manager approval; rollback is recorded.

**DevSecOps**
- Docker: two containers, non-root, read-only filesystem, all capabilities dropped, published on 127.0.0.1 only;
  the image copies an allow-list of files.
- Pre-push scan of every commit for secrets, private files and large files.
- GitHub Actions on every push: history scan, full tests, Docker build.
- Jenkins + SonarQube (local, opt-in profile): tests with coverage, quality gate. Latest: 0 bugs,
  0 vulnerabilities, 0 security hotspots, coverage 82.3%.

## Current status

| Item | Status |
| --- | --- |
| Roadmap | P5–P10 done (P10 on 2026-12-25). Demo video dropped by the owner's choice ([status](docs/PROJECT_STATUS.md)) |
| Tests | Full suite at `58969c5`: 1,983 passed, 30 skipped, on Windows (Python 3.12), Jenkins and GitHub |
| AI report focus | Used: the model picks one of 3–4 evidence-backed options; rules write the text |
| Command-line agent (P10) | Working end to end on the owner's laptop with the real model: 8 of 12 SOC-003 lines flagged (2 by the AI only), report approved by the analyst. AI verdicts drive the next steps; policy picks the tools ([record](docs/P10_COMMAND_LINE_AGENT.md)) |
| AI command-line analysis (P9) | **Passed** its pre-registered holdout: rules 18/57 → rules + AI 45/57 attacks caught (+47 points, p < 0.0001), false alarms 8/60 both; median 8 s on CPU. Lab data, implementer-written benign set ([record](docs/P9_PROGRESS.md)) |
| AI planning vs rules | **No reliable gain** over the deterministic planner (latest frozen result p = 0.50) |
| AI analyst summary | Tested on a frozen holdout and **rejected** (2/10 passed the final checker) |
| AI query assistant (English → KQL) | **rejected** after 3 attempts (best 15/24, target 20/24; 0 unsafe in 72 runs) |
| Enterprise acceptance | 25 requirements, **all still open** ([register](docs/ENTERPRISE_ACCEPTANCE_REGISTER.md)) |
| Analyst study | Designed; **blocked** until real analysts take part |

## Run it

Requirements: Windows 11 or Linux, Python 3.12, about 16 GB RAM, no GPU. [Ollama](https://ollama.com) with
`llama3.2:1b` and `llama3.2:3b` for the AI parts (the rule-based path works without it).

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env        # fill in values; never commit .env

# MCP evidence gateway, then the API (dashboard at http://127.0.0.1:8765/dashboard)
.\.venv\Scripts\python.exe -m uvicorn mcp_server:mcp.streamable_http_app --factory --host 127.0.0.1 --port 8766
.\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8765

# Tests (synthetic fixtures, no outside requests)
.\.venv\Scripts\python.exe -m pytest -q
```

Other ways to run:
[Docker](docs/P6_DOCKER.md) ·
[Keycloak sign-in](docs/P7_KEYCLOAK.md) ·
[Jenkins + SonarQube](docs/P8_CI.md) ·
[full deployment guide](docs/DEPLOYMENT.md) ·
[safe pushing](docs/P6_PUSH_SAFELY.md)

## Known limits

- Lab scale only; one worker; SQLite. Checkpoint data is not encrypted by the application.
- Keycloak runs in development mode. Jenkins and SonarQube run on one laptop; builds start by hand.
- In Docker the local model is not reachable, so the readiness check reports `degraded` (by design for now). A
  full investigation inside Docker has not been tested.
- The test corpora were written by the people who built the system; independent validation is outstanding.
- Open defects: an intermittent Windows test failure and occasional unexpected quarantines of legitimate agent
  runs, both with no proven cause yet.
- Do not ingest real company telemetry until storage and access boundaries are reviewed.

## Licence

No licence is granted: all rights reserved. You may read the code here; reuse needs the author's permission.

## Documents

[Roadmap](docs/PROJECT_ROADMAP.md) ·
[status](docs/PROJECT_STATUS.md) ·
[evidence log](docs/EVIDENCE_LOG.md) ·
[dashboard](docs/P8_DASHBOARD.md) ·
[CSP](docs/P8_CSP.md) ·
[AI transparency results](evaluations/diagnostics) ·
[adversarial evaluation (Promptfoo, PyRIT)](evaluations)
