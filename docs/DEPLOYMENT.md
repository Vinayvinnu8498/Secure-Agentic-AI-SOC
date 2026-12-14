# Deployment guide

How to install, run, check, back up and share the Secure Agentic AI SOC Platform. This is a **local lab on one
computer**: it is not a production deployment (no TLS, no high availability, no central secrets management,
no enterprise identity). Everything below is free.

Two ways to run it:

| | Windows (native) | Docker |
| --- | --- | --- |
| Best for | Development, live Microsoft checks, local AI model | A clean, repeatable run |
| AI model (Ollama) | Yes | No: readiness shows `degraded` |
| Secrets | Windows Credential Manager | `.env.docker` file (not committed) |
| Guide | below | [P6_DOCKER.md](P6_DOCKER.md) |

Do not run both at the same time: both use port 8765.

## 1. Requirements

- Windows 11 (or Linux), Python 3.12, about 16 GB RAM, no GPU.
- [Ollama](https://ollama.com) with `llama3.2:1b` and `llama3.2:3b` (Windows option only).
- Docker Desktop (Docker option only; free for personal use).
- Optional: Azure CLI, for the live Microsoft checks.

## 2. Windows: install (once)

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
ollama pull llama3.2:1b
ollama pull llama3.2:3b
```

Secrets go into Windows Credential Manager, not into files: see [P6_SECRET_STORE.md](P6_SECRET_STORE.md).

```powershell
python scripts\soc_secrets.py generate SOC_JWT_SECRET
python scripts\soc_secrets.py generate SOC_CORRELATION_KEY
python scripts\soc_secrets.py status
```

Every other setting is documented in `.env.example`; optional groups are all-or-nothing and fail closed.

## 3. Windows: run

Two windows, both in the project folder with the virtual environment active (`.\.venv\Scripts\Activate.ps1`):

```powershell
# Window 1: authenticated MCP evidence gateway
python -m uvicorn mcp_server:mcp.streamable_http_app --factory --host 127.0.0.1 --port 8766
```

```powershell
# Window 2: SOC API (dashboard at http://127.0.0.1:8765/dashboard)
python -m uvicorn main:app --host 127.0.0.1 --port 8765
```

Both listen on `127.0.0.1` only: other computers cannot reach them.

## 4. Check it is healthy

```powershell
python health.py
```

| Result | Meaning |
| --- | --- |
| `ready` (exit 0) | Everything works |
| `degraded` (exit 1) | Works, but Ollama or the MCP gateway is not running |
| `not_ready` (exit 2) | Do not use: state, audit log, secret or disk space problem; read the `HINT` lines |

The same result without hints: `GET http://127.0.0.1:8765/health/ready` (HTTP 503 when not ready).
Details: [P6_HEALTH.md](P6_HEALTH.md).

## 5. Back up and restore

Practise once, then back up regularly. Backups are **not encrypted**: keep them on an encrypted drive.

```powershell
python backup_restore.py drill --to "$env:USERPROFILE\SOC-backups"
python backup_restore.py backup --to "$env:USERPROFILE\SOC-backups"
```

Restore only into a new, empty folder: [P6_BACKUP_RESTORE.md](P6_BACKUP_RESTORE.md).

## 6. Update to a new version

```powershell
git status --short          # must be empty before you update
python -m pip install -r requirements.txt
python -m pytest -q          # every test must pass before you start the services again
python health.py
```

## 7. Share the code (GitHub)

Private repository only, and only after the history scan is clean:

```powershell
python scripts\prepush_scan.py --no-prompt     # must say RESULT: CLEAN
```

Then follow [P6_PUSH_SAFELY.md](P6_PUSH_SAFELY.md). After the first push, GitHub runs the scan, all tests and a
Docker build on every push: [P6_CI.md](P6_CI.md).

## 8. Live Microsoft sources (optional)

The live Azure checks ran on a Free Trial in December 2026 and are recorded in the evidence log. The trial ends on
2027-01-04: remove the app registration, its secret and the log export first, following
[P6_AZURE_TRIAL_END.md](P6_AZURE_TRIAL_END.md). Without a tenant, the connectors simply have nothing to call; all
tests use fixtures.

## 9. Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `python` runs a different version | virtual environment not active | `.\.venv\Scripts\Activate.ps1` |
| Script blocked by execution policy | Windows default policy | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force` |
| `not_ready`, `signing_secret: failed` | secret missing in this window | `python scripts\soc_secrets.py status` |
| `degraded`, `mcp_gateway: failed` | gateway window not running | start window 1 (section 3) |
| `degraded`, `local_model: failed` | Ollama not running | `ollama serve` (optional for the default policy) |
| Port 8765 already in use | Docker and Windows both running | stop one: `docker compose down` |
| `.pytest_cache` access denied warning | folder made by an admin window | harmless; delete the folder from a normal window |

## 10. Limits (read before relying on it)

- Lab scope: synthetic and fixture data, plus live checks of two Microsoft capabilities on a Free Trial.
- Not a production deployment: single computer, no TLS, local volumes, no service identities, no central secrets.
- The AI analyst summary was tested and **rejected**; reports use the deterministic template.
- No independent analyst study has been run yet. Open items are tracked in
  [ENTERPRISE_ACCEPTANCE_REGISTER.md](ENTERPRISE_ACCEPTANCE_REGISTER.md).
