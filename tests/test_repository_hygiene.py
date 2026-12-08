"""P1 configuration and tooling guards: keep documented setup in step with code."""

import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
ENV_REFERENCE = re.compile(
    r"""(?:environ\.get|getenv)\(\s*["'](SOC_[A-Z0-9_]+)["']|environ\[\s*["'](SOC_[A-Z0-9_]+)["']\s*\]""")
SECRET_NAME = re.compile(r"(KEY|SECRET|TOKEN)(_ID)?$")


def _referenced_settings():
    names = set()
    evaluation = [path for pattern in ("*.py", "*.mjs") for path in (ROOT / "evaluations").rglob(pattern)
                  if "node_modules" not in path.parts]
    sources = list(ROOT.glob("*.py")) + evaluation + list((ROOT / "tests").glob("*.py"))
    for path in sources:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        for match in ENV_REFERENCE.finditer(text):
            names.add(match.group(1) or match.group(2))
        names.update(re.findall(r"process\.env\.(SOC_[A-Z0-9_]+)", text))
    return names


def _example():
    values = {}
    for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            name, _, value = line.partition("=")
            values[name.strip()] = value.strip()
    return values


def test_every_setting_read_by_code_is_documented():
    missing = _referenced_settings() - set(_example())
    test_only = {"SOC_STATEFUL_SECURITY_SECRET"}  # in-test fixture name, not a setting
    assert missing - test_only == set()


def test_example_contains_no_secret_values():
    for name, value in _example().items():
        if SECRET_NAME.search(name) and not name.endswith("KEY_ID"):
            assert value == "", name


def test_promptfoo_is_pinned_with_lockfile_and_patched_overrides():
    package = json.loads((ROOT / "evaluations/promptfoo/package.json").read_text(encoding="utf-8"))
    lock = json.loads((ROOT / "evaluations/promptfoo/package-lock.json").read_text(encoding="utf-8"))
    assert package["private"] is True and package["devDependencies"] == {"promptfoo": "0.126.0"}
    assert package["overrides"] == {"cross-spawn": "7.1.2", "ws": "8.23.1"}
    assert lock["packages"]["node_modules/promptfoo"]["version"] == "0.126.0"
    versions = {path: item.get("version") for path, item in lock["packages"].items()}
    assert {v for p, v in versions.items() if p.endswith("node_modules/cross-spawn")} == {"7.1.2"}
    assert {v for p, v in versions.items() if p.endswith("node_modules/ws")} <= {"8.23.1"}


def test_pyrit_is_pinned_outside_application_requirements():
    assert (ROOT / "evaluations/pyrit/requirements-pyrit.txt").read_text(encoding="utf-8").split() == ["pyrit==1.2.1"]
    assert "pyrit" not in (ROOT / "requirements.txt").read_text(encoding="utf-8").lower()
    lock = ROOT / "evaluations/pyrit/requirements-pyrit.lock.txt"
    if lock.exists():
        lines = lock.read_text(encoding="utf-8-sig").split()
        assert "pyrit==1.2.1" in [line.lower() for line in lines]
        assert all("==" in line for line in lines)


def test_readme_reports_current_state_not_stale_checkpoint():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "8b041dd" not in readme and "727 tests" not in readme
    assert "all still open" in readme
    for link in re.findall(r"\]\((docs/[^)]+)\)", readme):
        assert (ROOT / link).is_file(), link


def test_gitignore_excludes_local_tool_installs_and_backups():
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").split()
    assert {"node_modules/", "*.bak", ".env", "logs/"} <= set(ignored)
