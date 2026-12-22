# Secure Agentic AI SOC Platform: lab container image (P6 task 3).
# Build:  docker compose build      Run: docker compose up -d      Guide: docs/P6_DOCKER.md
# No secret is copied into the image; SOC_JWT_SECRET comes from .env.docker at run time.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SOC_SECRET_STORE=off \
    SOC_STATE_DB_PATH=/data/state/investigations.sqlite3 \
    SOC_REMEDIATION_DB_PATH=/data/state/lab_remediation.sqlite3

WORKDIR /app

# Unprivileged runtime user; the code stays owned by root and read-only to it.
RUN groupadd --system --gid 10001 soc \
 && useradd --system --uid 10001 --gid soc --create-home --home-dir /home/soc --shell /usr/sbin/nologin soc

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Only what the service runs: an allow-list, not the whole folder (SonarQube docker:S6470).
# .dockerignore still applies as a second layer.
COPY *.py ./
COPY dashboard.html ./
COPY Data/ ./Data/
RUN mkdir -p /data/state /app/logs \
 && chown -R soc:soc /data /app/logs \
 && chmod -R a-w /app/*.py /app/Data /app/dashboard.html

USER soc
EXPOSE 8765

# Readiness: 200 for ready or degraded (no local model), 503 for not ready.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request\ntry:\n    urllib.request.urlopen('http://127.0.0.1:8765/health/ready', timeout=4)\nexcept Exception:\n    sys.exit(1)"]

CMD ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8765"]
