"""P6 task 3: the container definition keeps secrets out, runs unprivileged and stays on localhost."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = (ROOT / "Dockerfile").read_text(encoding="utf-8")
INSTRUCTIONS = "\n".join(line for line in DOCKERFILE.splitlines() if not line.lstrip().startswith("#"))
COMPOSE = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
IGNORE = [line.strip() for line in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
          if line.strip() and not line.startswith("#")]


def test_image_runs_as_an_unprivileged_user_with_a_readiness_healthcheck():
    assert re.search(r"^USER soc$", DOCKERFILE, re.M)
    assert DOCKERFILE.index("USER soc") > DOCKERFILE.index("COPY *.py ./")


def test_image_copies_an_allow_list_not_the_whole_folder():
    # SonarQube docker:S6470 (2026-12-21): a whole-folder copy relies only on .dockerignore.
    copies = re.findall(r"^COPY (.+)$", INSTRUCTIONS, re.M)
    assert copies == ["requirements.txt .", "*.py ./", "dashboard.html ./", "Data/ ./Data/"]
    assert not re.search(r"^COPY \.\s", INSTRUCTIONS, re.M)


def test_untracked_local_launcher_stays_out_of_the_image():
    # Found on the laptop rebuild (2026-12-22): COPY *.py also takes untracked root files.
    assert "start_soc_lab.py" in IGNORE
    assert "/health/ready" in DOCKERFILE and "HEALTHCHECK" in DOCKERFILE
    assert "SOC_SECRET_STORE=off" in DOCKERFILE


def test_no_secret_is_baked_into_the_image():
    for name in ("SOC_JWT_SECRET", "SOC_CORRELATION_KEY", "SOC_MICROSOFT_CLIENT_SECRET", "_KEY=", "TOKEN"):
        assert name not in INSTRUCTIONS, name
    assert not re.search(r"^\s*(ARG|ENV)\s+\S*(SECRET|PASSWORD|KEY)", INSTRUCTIONS, re.M | re.I)


def test_build_context_excludes_secrets_private_evidence_and_state():
    for pattern in (".env", ".env.*", "lab_collections", "SS", "logs", "*.sqlite3", "*.sqlite3-*", ".git", ".venv",
                    "tests", "evaluations", "**/*.ps1", "backups"):
        assert pattern in IGNORE, pattern
    assert "!.env.example" in IGNORE
    assert not any(line.startswith("!") and line != "!.env.example" for line in IGNORE)


SOC_SERVICES, KEYCLOAK_SERVICE = COMPOSE.split("\n  keycloak:\n")


def test_compose_publishes_only_on_localhost_and_hardens_both_containers():
    ports = re.findall(r'-\s*"([^"]+)"', SOC_SERVICES.split("volumes:")[0])
    assert ports == ["127.0.0.1:8765:8765"]
    assert 'network_mode: "service:mcp"' in SOC_SERVICES
    assert SOC_SERVICES.count("read_only: true") == 2
    assert SOC_SERVICES.count("cap_drop: [ALL]") == 2
    assert SOC_SERVICES.count("no-new-privileges:true") == 2
    assert SOC_SERVICES.count("env_file: .env.docker") == 2
    # Every published port in the whole file is bound to this computer only.
    for port in re.findall(r'-\s*"(\d[^"]*:\d+)"', COMPOSE):
        assert port.startswith("127.0.0.1:"), port
    assert '"--host", "127.0.0.1", "--port", "8766"' in COMPOSE


def test_compose_holds_no_secret_values():
    assert not re.search(r"(SECRET|KEY|PASSWORD|TOKEN)\s*[:=]\s*\S", COMPOSE, re.I)


def test_env_docker_is_never_committed():
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert ".env.*" in gitignore and ".env" in gitignore


def test_image_paths_match_the_application_defaults():
    import audit_log

    assert "SOC_STATE_DB_PATH=/data/state/investigations.sqlite3" in DOCKERFILE
    assert "SOC_REMEDIATION_DB_PATH=/data/state/lab_remediation.sqlite3" in DOCKERFILE
    # The audit log lives beside the code in /app/logs; the image makes only that folder writable.
    assert Path(audit_log.AUDIT_LOG_PATH).parent.name == "logs"
    assert "soc-logs:/app/logs" in COMPOSE and "chown -R soc:soc /data /app/logs" in DOCKERFILE
