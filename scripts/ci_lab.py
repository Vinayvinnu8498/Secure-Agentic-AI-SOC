"""P8 step 3: helper for the local Jenkins + SonarQube lab.

  python scripts\\ci_lab.py init-env   # choose the Jenkins admin password (typed hidden) -> .env.ci
  docker compose --profile ci up -d --build jenkins sonarqube
  python scripts\\ci_lab.py check      # are Jenkins and SonarQube answering?

The password is never printed. .env.ci is git-ignored and kept out of the image.
GitHub and SonarQube tokens are NOT handled here: add them in Jenkins' Credentials screen.
"""

import argparse
import getpass
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV_FILE = ROOT / ".env.ci"
ADMIN_USER = "soc-ci-admin"
JENKINS = "http://127.0.0.1:8090"
SONAR = "http://127.0.0.1:9000"


def init_env(path=None, ask=getpass.getpass):
    path = path or ENV_FILE
    if path.exists():
        return f"{path.name} already exists; left unchanged"
    first = ask("Choose a Jenkins admin password (12+ characters, hidden): ")
    if len(first) < 12 or first != ask("Type it again: "):
        raise SystemExit("ERROR: passwords were shorter than 12 characters or did not match; nothing written")
    if any(ch in first for ch in "\r\n$\"'"):
        raise SystemExit("ERROR: please avoid quotes, $ and line breaks in this password; nothing written")
    path.write_text(
        "# Local Jenkins admin login (P8 step 3). Never commit, never share.\n"
        f"JENKINS_ADMIN_USER={ADMIN_USER}\nJENKINS_ADMIN_PASSWORD={first}\n",
        encoding="utf-8",
    )
    return f"created {path.name} for user {ADMIN_USER} (password not shown)"


def _status(url, timeout=5):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:  # noqa: S310 - fixed loopback URLs
            return r.status, r.read(4096)
    except urllib.error.HTTPError as e:
        return e.code, b""
    except OSError:
        return None, b""


def check():
    results = []
    code, _ = _status(JENKINS + "/login")
    results.append(("jenkins", code == 200, f"HTTP {code}" if code else "not reachable"))
    code, body = _status(SONAR + "/api/system/status")
    state = None
    if code == 200:
        try:
            state = json.loads(body).get("status")
        except ValueError:
            state = None
    results.append(("sonarqube", state == "UP", f"status {state}" if state else ("not reachable" if code is None else f"HTTP {code}")))
    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'WAIT'} {name}: {detail}")
    return 0 if all(ok for _, ok, _ in results) else 2


def main(argv=None):
    parser = argparse.ArgumentParser(description="Local Jenkins + SonarQube lab helper")
    parser.add_argument("command", choices=["init-env", "check"])
    args = parser.parse_args(argv)
    if args.command == "init-env":
        print(init_env())
        return 0
    return check()


if __name__ == "__main__":
    sys.exit(main())
