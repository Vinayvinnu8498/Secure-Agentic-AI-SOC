# P6 task 2: health and readiness

| Check | URL / command | Meaning |
| --- | --- | --- |
| Liveness | `GET /health` | The process answers. Unchanged. |
| Readiness | `GET /health/ready` | 200 `ready` or `degraded`; **503 `not_ready`**. Names and ok/failed only. |
| Local check | `python health.py` | Same checks plus a short hint per failure. Exit 0 ready, 1 degraded, 2 not ready. |

Required checks (any failure: not ready): `state_store` (state folder writable, every SQLite store opens
read-only), `audit_log` (audit folder writable), `signing_secret` (`SOC_JWT_SECRET` at least 32 bytes),
`disk_space` (`SOC_HEALTH_MIN_FREE_MB`, default 500 MB, free beside the state).

Optional checks (failure: degraded): `local_model` (Ollama on 127.0.0.1:11434; the default
`verification_driven` policy makes no model call) and `mcp_gateway` (127.0.0.1:8766; agent investigations need
it, the API itself still answers).

The HTTP response never contains paths, sizes, versions, secret names or error text; a check that crashes is
reported as `failed`. Readiness is not a security control and is not authenticated; it reveals only which
of six fixed checks pass.

Run it on Windows (project folder, virtual environment active):

```powershell
python health.py
```
