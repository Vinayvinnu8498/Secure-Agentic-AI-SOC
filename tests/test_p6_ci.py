"""P6 task 4: the CI workflow stays read-only, secret-free and on Linux runners."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")


def test_workflow_has_read_only_permissions_and_no_secrets():
    assert re.search(r"^permissions:\n  contents: read$", WORKFLOW, re.M)
    assert "secrets." not in WORKFLOW and "GITHUB_TOKEN" not in WORKFLOW
    assert WORKFLOW.count("persist-credentials: false") == 2
    assert "docker push" not in WORKFLOW and "docker login" not in WORKFLOW


def test_workflow_runs_the_history_scan_then_the_tests():
    assert "fetch-depth: 0" in WORKFLOW
    assert WORKFLOW.index("prepush_scan.py --no-prompt") < WORKFLOW.index("python -m pytest -q")
    assert 'SOC_SECRET_STORE: "off"' in WORKFLOW


def test_workflow_uses_only_linux_runners_and_pinned_major_actions():
    assert set(re.findall(r"runs-on:\s*(\S+)", WORKFLOW)) == {"ubuntu-latest"}
    actions = re.findall(r"uses:\s*(\S+)", WORKFLOW)
    assert actions and all(re.fullmatch(r"actions/(checkout|setup-python)@v\d+", a) for a in actions)
    assert all(re.search(r"timeout-minutes: \d+", job) for job in WORKFLOW.split("runs-on:")[1:])


def test_workflow_is_valid_yaml_with_two_jobs():
    yaml = __import__("pytest").importorskip("yaml")
    data = yaml.safe_load(WORKFLOW)
    assert set(data["jobs"]) == {"scan-and-test", "docker-build"}
