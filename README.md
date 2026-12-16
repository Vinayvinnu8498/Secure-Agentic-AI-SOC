# Secure Agentic AI SOC Platform

Reference implementation of a secure, evidence-driven AI investigation platform
for a Security Operations Center. It runs as a **local lab**: it is not a
production SOC, has no live enterprise alert feed, and no result here is an
independent certification.

## What it does

- **Authorized evidence retrieval** from Microsoft Entra, Defender XDR and
  Sentinel through an authenticated MCP gateway, per-case grants and bounded
  queries. Evidence is pseudonymized, privacy-checked and qualified before use.
- **Adaptive investigation** (LangGraph): bounded planning, cross-source
  correlation, temporal reasoning, competing hypotheses and, with
  `reasoning_policy="verification_driven"`, source-native verification-driven
  retrieval with safe stopping and decision-time trace validation.
- **Grounded reporting**: every claim cites admitted evidence; causation,
  compromise and remediation are never asserted by the system.
- **Human control**: analyst review, correction and separately authorized,
  simulated remediation only.
- **AI security**: Presidio privacy protection, injection defences, tamper-evident
  checkpoints and audit integrity, Promptfoo and PyRIT adversarial evaluation.

## Current status

| Item | Value |
| --- | --- |
| Roadmap phase | P8 (portfolio delivery) current; P7 closed 2026-12-16; P6 closed 2026-12-14; P5 closed 2026-12-14 with the human analyst study open |
| Latest verified checkpoint | `fece2e8`, Windows 11 / Python 3.12: 1,921 passed, 30 skipped |
| Analyst sign-in | Keycloak 26.8.2 (OIDC + PKCE) in Docker, verified on the owner's laptop; local development mode, not production - see [P7 Keycloak](docs/P7_KEYCLOAK.md) |
| Enterprise acceptance | 25 requirements, **all still open** - see the register |
| AI effectiveness | Model-assisted planning has **not** shown reliable superiority over deterministic reasoning (latest frozen result p = 0.50) |
| AI analyst summary | Tested on a frozen holdout and **rejected** (2/10 shown under the final checker); reports use the deterministic template |
| AI query assistant | Plain English to KQL, three attempts, **rejected** (best 15/24, target 20/24; 0 unsafe in 72 runs) |
| Live sources verified | Entra directory role changes through Sentinel, plus a provider-error probe (Free Trial, Dec 2026); other sources use fixtures |

Authoritative documents:
[roadmap](docs/PROJECT_ROADMAP.md) ·
[status](docs/PROJECT_STATUS.md) ·
[architecture](docs/ARCHITECTURE.md) ·
[acceptance register](docs/ENTERPRISE_ACCEPTANCE_REGISTER.md) ·
[evidence log](docs/EVIDENCE_LOG.md) ·
[deployment guide](docs/DEPLOYMENT.md)

## Requirements

- Windows 11 or Linux, Python 3.12, about 16 GB RAM. No GPU is required.
- [Ollama](https://ollama.com) with `llama3.2:1b` and `llama3.2:3b`
  (`qwen3:4b-thinking` only for the temporal benchmark).
- Optional for adversarial evaluation: Node.js with Promptfoo 0.126.0 and a
  separate Python environment with PyRIT 1.2.1 (see `evaluations/`).
- Optional for cloud checks: Azure CLI, an approved Entra app registration.

## Setup (Windows PowerShell)

    py -3.12 -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    Copy-Item .env.example .env      # then fill in values; never commit .env
    ollama pull llama3.2:1b
    ollama pull llama3.2:3b

At minimum set `SOC_JWT_SECRET` and `SOC_CORRELATION_KEY`. Every setting is
documented in `.env.example`; optional groups are all-or-nothing and fail closed.

## Run

    # SOC API (dashboard at /dashboard, API docs at /docs)
    .\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8765

    # Authenticated MCP evidence server
    .\.venv\Scripts\python.exe -m uvicorn mcp_server:mcp.streamable_http_app --factory --host 127.0.0.1 --port 8766

## Test

    .\.venv\Scripts\python.exe -m pytest tests\ -q

Tests use synthetic fixtures and in-process transports; they make no external
requests. Live-model tests are opt-in (`SOC_RUN_LIVE_OLLAMA_TEST=1`).

## Adversarial evaluation (optional)

Install the evaluation tools **outside** the application environment:

    # Promptfoo (pinned in evaluations/promptfoo/package.json)
    cd evaluations\promptfoo; npm ci; cd ..\..
    # PyRIT (separate virtual environment)
    py -3.12 -m venv $HOME\soc-tools\pyrit-venv
    & $HOME\soc-tools\pyrit-venv\Scripts\python.exe -m pip install -r evaluations\pyrit\requirements-pyrit.lock.txt

These clients send probes to the locally running API with an analyst token in
`SOC_EVAL_TOKEN`. Raw reports stay private and outside the repository.

## Limitations

- Lab scope: synthetic and fixture data except one live Entra capability; no
  production scale, deployment hardening or enterprise identity yet (roadmap P6).
- Independent validation is outstanding: the effectiveness corpora currently in
  the repository were written by the implementers.
- Sentinel sign-in evidence requires Entra ID P1/P2 and an approved diagnostic
  export; it is not live-verified.
- Model-facing redaction is not storage minimization; raw checkpoint data is not
  application-encrypted. Do not ingest live corporate telemetry until storage and
  authorization boundaries are reviewed.
- Historical Windows replay requires separately retained authorized local
  evidence and is deliberately not bundled.
