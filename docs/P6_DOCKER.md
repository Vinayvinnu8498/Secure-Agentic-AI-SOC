# P6 task 3: running the lab in Docker

Docker Desktop is free for personal use. The image holds only code, the synthetic `Data` cases and the
dashboard: no secrets, no private `lab_collections`, no logs, tests or docs.

## What runs

| Container | Process | Network |
| --- | --- | --- |
| `mcp` | MCP evidence gateway on 127.0.0.1:8766 | owns the network namespace |
| `api` | SOC API on port 8765 | shares `mcp`'s namespace, so `127.0.0.1:8766` works as on Windows |

Only port 8765 is published, and only on `127.0.0.1` (this computer), never on your network.
Both containers run as an unprivileged user (uid 10001), with a read-only filesystem, all Linux
capabilities dropped and `no-new-privileges`. State lives in the `soc-data` volume, the audit log in `soc-logs`.

## First run (PowerShell, project folder, virtual environment active)

**1. Create `.env.docker` with new random secrets** (never committed: `.gitignore` covers `.env.*`):

```powershell
python -c "import secrets; print('SOC_JWT_SECRET=' + secrets.token_urlsafe(48)); print('SOC_CORRELATION_KEY=' + secrets.token_urlsafe(48))" | Out-File -Encoding ascii .env.docker
```

These are separate from your Windows Credential Manager secrets on purpose.

**2. Build** (first time: several minutes, downloads about 1 GB):

```powershell
docker compose build
```

**3. Start and check:**

```powershell
docker compose up -d
docker compose ps
Invoke-RestMethod http://127.0.0.1:8765/health/ready
```

Expect `status: degraded` with only `local_model: failed` (see Known limits). Dashboard:
http://127.0.0.1:8765/dashboard

**4. Stop** (data is kept in the volumes): `docker compose down`
To delete the data as well: `docker compose down -v`.

Do not run the Windows API on port 8765 at the same time; stop one before starting the other.

## Known limits

- **No local model in the container.** The model client calls Ollama on `127.0.0.1:11434`, which inside a
  container is the container itself. Readiness reports `degraded`; the default `verification_driven` policy
  makes no model call. Model-assisted features need the Windows setup.
- **No `lab_collections`.** The private SOC-LAB-001 host evidence is deliberately not in the image.
- **Live Microsoft connectors** need their own settings in `.env.docker`; none are configured by default.
- Not a production deployment: no TLS, single host, local volumes.
