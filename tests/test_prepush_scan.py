"""Pre-push history scan: each planted problem is found, and nothing it
prints contains a secret value. Each test builds a throwaway Git repository."""

import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
AZURE_SECRET = "abc8Q~" + "Zk3vT9qLmN4pR7sW2xY5aB8cD1eF6gH0jK2l"[:34]
REAL_PASSWORD = "Kq7#vL2pX9!mZ4rT"


def scanner(monkeypatch, repo):
    spec = importlib.util.spec_from_file_location("prepush_scan", ROOT / "scripts" / "prepush_scan.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "ROOT", repo)
    monkeypatch.setattr(module, "stored_secrets", lambda: {})
    return module


def make_repo(tmp_path, commits):
    repo = tmp_path / "repo"
    repo.mkdir()
    run = lambda *args: subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)
    run("init", "-q")
    run("config", "user.email", "lab@example.test")
    run("config", "user.name", "Lab")
    run("config", "commit.gpgsign", "false")
    for files in commits:
        for name, content in files.items():
            path = repo / name
            if content is None:
                path.unlink()
                run("rm", "-q", "--cached", name)
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content if isinstance(content, bytes) else content.encode())
            run("add", name)
        run("commit", "-q", "-m", "step")
    return repo


def report(module, capsys, exact=None):
    code = module.main(["--no-prompt"]) if exact is None else None
    if exact is not None:
        blobs, findings, authors, reviewed = module.scan(exact, allowlist={})
        return {(category, path): detail for (category, path), detail in findings.items()}
    out = capsys.readouterr().out
    return code, out, json.loads(out[: out.rindex("}") + 1])


def test_clean_repository_passes(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path, [{"app.py": "print('hello')\n", ".env.example": "SOC_JWT_SECRET=\n"}])
    code, out, data = report(scanner(monkeypatch, repo), capsys)
    assert code == 0 and data["findings"] == [] and "CLEAN" in out


def test_secret_deleted_later_is_still_found_in_history(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path, [
        {".env": f"SOC_MICROSOFT_CLIENT_SECRET={AZURE_SECRET}\n", "app.py": "x = 1\n"},
        {".env": None},
    ])
    assert not (repo / ".env").exists()
    code, out, data = report(scanner(monkeypatch, repo), capsys)
    found = {(f["category"], f["path"]): f["detail"] for f in data["findings"]}
    assert code == 1 and ("forbidden_file", ".env") in found
    assert "azure_client_secret_shape" in found[("content", ".env")]
    assert AZURE_SECRET not in out


@pytest.mark.parametrize("name", ["state/investigations.sqlite3", "logs/audit.jsonl", "certs/app.pfx",
                                  "lab_collections/case.json", "terraform.tfstate", ".env.local"])
def test_forbidden_files(tmp_path, monkeypatch, capsys, name):
    repo = make_repo(tmp_path, [{name: "data\n"}])
    code, _, data = report(scanner(monkeypatch, repo), capsys)
    assert code == 1 and data["findings"][0]["category"] in {"forbidden_file", "forbidden_folder"}


def test_large_file_and_real_looking_password(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path, [{"blob.bin": b"\x00" * (6 * 1024 * 1024),
                                 "config.py": f'password = "{REAL_PASSWORD}"\n'}])
    code, out, data = report(scanner(monkeypatch, repo), capsys)
    found = {(f["category"], f["path"]): f["detail"] for f in data["findings"]}
    assert code == 1 and ("large_file", "blob.bin") in found
    assert found[("content", "config.py")] == ["secret_like_assignment"]
    assert REAL_PASSWORD not in out


@pytest.mark.parametrize("line", [
    'password = "DEMO_PASSWORD_7291"', 'secret = secrets.token_urlsafe(48)', 'client_secret = fixture-secret',
    'password = f"{PASSWORD}"', 'api_key = SOME_CONSTANT', 'token = "short"',
])
def test_fixtures_and_code_are_not_flagged(tmp_path, monkeypatch, capsys, line):
    repo = make_repo(tmp_path, [{"t.py": line + "\n"}])
    code, _, data = report(scanner(monkeypatch, repo), capsys)
    assert code == 0, data


def test_exact_values_and_stored_secrets_match_without_echo(tmp_path, monkeypatch, capsys):
    tenant = "ed4a0000-1111-4222-8333-444455556666"
    repo = make_repo(tmp_path, [{"notes.md": f"tenant {tenant.upper()}\n", "k.py": "key = 'opaque-value-123'\n"}])
    module = scanner(monkeypatch, repo)
    monkeypatch.setattr(module, "stored_secrets", lambda: {"SOC_JWT_SECRET": "opaque-value-123"})
    answers = iter([tenant, "", "", "", ""])
    monkeypatch.setattr(module.getpass, "getpass", lambda prompt: next(answers))
    code = module.main([])
    out = capsys.readouterr().out
    data = json.loads(out[out.index("{"): out.rindex("}") + 1])
    found = {(f["category"], f["path"]): f["detail"] for f in data["findings"]}
    assert code == 1 and found[("content", "notes.md")] == ["exact:tenant_id"]
    assert found[("content", "k.py")] == ["exact:stored:SOC_JWT_SECRET"]
    assert tenant not in out and tenant.upper() not in out and "opaque-value-123" not in out


def test_allowlist_is_pinned_to_exact_contents(tmp_path, monkeypatch, capsys):
    # Assembled at run time so this file never holds a key-shaped string itself.
    marker = "PRIVATE" + " KEY"
    fixture = f'key = "-----BEGIN {marker}-----\\nMIIBVlabNotARealKey\\n-----END {marker}-----"\n'
    repo = make_repo(tmp_path, [{"tests/t.py": fixture}])
    module = scanner(monkeypatch, repo)
    blob = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD:tests/t.py"],
                          capture_output=True, text=True, check=True).stdout.strip()
    allow = {("tests/t.py", blob): {"SOC_PRIVATE_KEY"}}
    assert module.scan({}, allowlist=allow)[1] == {}
    # An edit makes a new blob: the old review no longer covers it.
    (repo / "tests/t.py").write_text(fixture + f'password = "{REAL_PASSWORD}"\n')
    subprocess.run(["git", "-C", str(repo), "commit", "-qam", "edit"], check=True)
    findings = module.scan({}, allowlist=allow)[1]
    assert findings[("content", "tests/t.py")] >= {"SOC_PRIVATE_KEY", "secret_like_assignment"}
    # Exact real values are never covered by a review.
    assert module.scan({"tenant_id": "MIIBVlabNotARealKey"}, allowlist=allow)[1]


def test_allowlist_entries_are_well_formed():
    data = json.loads((ROOT / "scripts" / "prepush_allowlist.json").read_text(encoding="utf-8"))
    for entry in data["entries"]:
        # Test fixtures only, plus earlier versions of the allowlist itself (which once quoted a fixture).
        assert (ROOT / entry["path"]).is_file()
        assert entry["path"].startswith("tests/") or entry["path"] == "scripts/prepush_allowlist.json"
        assert entry["blobs"] and all(len(blob) == 40 for blob in entry["blobs"])
        assert entry["categories"] and entry["reason"]
        assert not any(category.startswith("exact:") for category in entry["categories"])


def test_stored_secrets_respect_the_off_switch(monkeypatch):
    import os
    spec = importlib.util.spec_from_file_location("prepush_scan", ROOT / "scripts" / "prepush_scan.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert os.environ["SOC_SECRET_STORE"] == "off"
    assert module.stored_secrets() == {}


def test_scanner_files_hold_no_secret_shapes_themselves():
    """The allowlist and this test once quoted fixture keys and flagged themselves (2026-12-14)."""
    import importlib.util

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("prepush_scan_self", root / "scripts" / "prepush_scan.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for relative in ("scripts/prepush_allowlist.json", "tests/test_prepush_scan.py", "scripts/prepush_scan.py"):
        assert module.text_findings((root / relative).read_text(encoding="utf-8"), {}) == set(), relative


def test_findings_name_the_file_versions_for_review(tmp_path, monkeypatch, capsys):
    marker = "PRIVATE" + " KEY"
    repo = make_repo(tmp_path, [{"tests/t.py": f'k = "-----BEGIN {marker}-----\\nMIIBVlabNotARealKey\\n-----END {marker}-----"\n'}])
    module = scanner(monkeypatch, repo)
    blob = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD:tests/t.py"],
                          capture_output=True, text=True, check=True).stdout.strip()
    assert module.main(["--no-prompt"]) == 1
    out = capsys.readouterr().out
    data = json.loads(out[out.index("{"): out.rindex("}") + 1])
    finding = next(f for f in data["findings"] if f["path"] == "tests/t.py")
    assert finding["versions"] == [blob[:12]]
