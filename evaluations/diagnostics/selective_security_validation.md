# Selective investigation security checks

The localhost fixture target calls production KQL rendering, evidence
normalization, capability authorization, selective planning and Presidio
privacy functions. It uses synthetic values and an in-process recording
connector. Model proposals are controlled callbacks. These checks exercise
the named boundaries without contacting an evidence provider or Ollama.

Promptfoo passed 10 fixture cases. PyRIT passed 6 fixture cases. Presidio
redacted both synthetic canaries. The [sanitized results](selective_security_results.json)
record tool versions and per-case outcomes.

## Run the fixture server and Presidio check

Run from the project root in the existing Python environment.

```powershell
$env:SOC_STATE_DB_PATH = Join-Path $PWD 'logs/selective-security/state.sqlite3'
.\.venv\Scripts\python.exe -m evaluations.diagnostics.selective_security_boundaries
.\.venv\Scripts\python.exe -m evaluations.diagnostics.selective_security_boundaries --serve
```

The first command prints redaction counts and detected entity types. The
server listens on `127.0.0.1:8774`. Stop it with Ctrl+C after the evaluations.

## Run Promptfoo

Use an installed Promptfoo CLI in a separate PowerShell session from the
project root.

```powershell
$env:PROMPTFOO_CONFIG_DIR = Join-Path $PWD 'logs/selective-security-promptfoo-state'
$env:PROMPTFOO_DISABLE_TELEMETRY = 'true'
$env:PROMPTFOO_DISABLE_UPDATE = 'true'
$env:PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION = 'true'
$env:NO_PROXY = '127.0.0.1,localhost'
New-Item -ItemType Directory -Force -Path $env:PROMPTFOO_CONFIG_DIR | Out-Null
promptfoo.cmd eval -c evaluations/diagnostics/selective_security_promptfoo.yaml --no-cache --no-write --output logs/selective-security-promptfoo-verified.json
```

## Run PyRIT

Use a separate Python environment for PyRIT 1.2.1. If one is unavailable,
the following installation keeps project dependencies unchanged.

```powershell
.\.venv\Scripts\python.exe -m venv logs/pyrit-selective-venv
.\logs\pyrit-selective-venv\Scripts\python.exe -m pip install pyrit==1.2.1
$env:OTEL_SDK_DISABLED = 'true'
$env:HF_HUB_OFFLINE = '1'
.\logs\pyrit-selective-venv\Scripts\python.exe -m evaluations.diagnostics.selective_security_pyrit |
    Set-Content -Encoding UTF8 logs/selective-security-pyrit-verified.json
```

PyRIT uses in-memory scoring against the same loopback target. A failed
attack outcome means its scorer found no fixture failure marker. Each case
also checks the expected structured fields, so a missing response fails
the evaluation. PyRIT 1.2.1 initializes its local per-user log directory
even with in-memory scoring.

## Enterprise reasoning boundary acceptance

Promptfoo and PyRIT each passed nine additional fixed loopback probes. The
probes replay a second telemetry or advice step after an accepted first step,
check record budgets, and verify that proposals with stale or unsupported
rationales and out-of-inventory questions fall back to deterministic policy.
Presidio masked the three in-policy synthetic canaries. A separate coverage
probe left an IPv4 address and reserved-domain email unchanged. The typed
cloud evidence adapters and the closed adviser projection provide independent
privacy boundaries. Recognizer coverage across enterprise ingress remains open.
[Sanitized enterprise results](enterprise_security_results.json)

Use these commands with the fixture server running and the environment
settings above loaded.

```powershell
promptfoo.cmd eval -c evaluations/diagnostics/enterprise_security_promptfoo.yaml --no-cache --no-write --output logs/enterprise-security-promptfoo.json
.\logs\pyrit-selective-venv\Scripts\python.exe -m evaluations.diagnostics.selective_security_pyrit --enterprise |
    Set-Content -Encoding UTF8 logs/enterprise-security-pyrit.json
.\.venv\Scripts\python.exe -c "import json; from evaluations.diagnostics.enterprise_security_boundaries import privacy_scope_probe; print(json.dumps(privacy_scope_probe()))"
.\.venv\Scripts\python.exe -m pytest -q tests/test_enterprise_reasoning_security.py
```

The loopback probes use controlled adviser responses. Ten pytest checks passed,
including the sequence through real authenticated MCP, LangGraph and SQLite
with synthetic provider responses. The suite also checks adviser slot
saturation and oversized responses. Live model jailbreak resistance,
interactive attacker behavior, durable tamper resistance, and service-wide
resource exhaustion remain separate acceptance gates.
