"""P6 secret store: OS credential store loading and the soc_secrets helper.

All tests use an in-memory fake store; the real credential store is never
touched (conftest also sets SOC_SECRET_STORE=off for the whole suite).
"""

import importlib.util
import os
from pathlib import Path

import pytest

import secret_store

ROOT = Path(__file__).resolve().parents[1]
JWT = "j" * 48
HEX = "ab" * 32


class FakeStore:
    def __init__(self, values=None, fail=False):
        self.values = dict(values or {})
        self.fail = fail

    def get_password(self, service, name):
        if self.fail:
            raise RuntimeError("locked")
        assert service == secret_store.SERVICE
        return self.values.get(name)

    def set_password(self, service, name, value):
        assert service == secret_store.SERVICE
        self.values[name] = value

    def delete_password(self, service, name):
        if name not in self.values:
            raise KeyError(name)
        del self.values[name]


@pytest.fixture
def store(monkeypatch):
    fake = FakeStore()
    monkeypatch.setattr(secret_store, "_backend", lambda: fake)
    return fake


def test_suite_never_reads_the_real_store():
    assert os.environ["SOC_SECRET_STORE"] == "off"
    assert secret_store.enabled() is False


def test_loads_missing_secrets_and_environment_wins(store):
    store.values.update(SOC_JWT_SECRET=JWT, SOC_CORRELATION_KEY=HEX, SOC_MICROSOFT_CLIENT_SECRET="from-store")
    environ = {"SOC_SECRET_STORE": "on", "SOC_MICROSOFT_CLIENT_SECRET": "from-shell"}
    sources = secret_store.load_into_environment(environ)
    assert environ["SOC_JWT_SECRET"] == JWT and environ["SOC_CORRELATION_KEY"] == HEX
    assert environ["SOC_MICROSOFT_CLIENT_SECRET"] == "from-shell"
    assert sources["SOC_JWT_SECRET"] == "credential_store"
    assert sources["SOC_MICROSOFT_CLIENT_SECRET"] == "environment"
    assert sources["SOC_AUDIT_INTEGRITY_KEY"] == "missing"
    assert JWT not in repr(sources) and HEX not in repr(sources)


def test_integrity_keys_need_their_companion_settings(store):
    store.values.update(SOC_AUDIT_INTEGRITY_KEY=HEX, SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_KEY=HEX)
    environ = {"SOC_SECRET_STORE": "on"}
    sources = secret_store.load_into_environment(environ)
    # Alone, these would make audit integrity or checkpoint freshness refuse to start.
    assert "SOC_AUDIT_INTEGRITY_KEY" not in environ
    assert "SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_KEY" not in environ
    assert sources["SOC_AUDIT_INTEGRITY_KEY"] == "stored_but_companion_settings_missing"
    environ.update(SOC_AUDIT_INTEGRITY_PATH="audit.jsonl", SOC_AUDIT_INTEGRITY_STREAM="lab",
                   SOC_ADAPTIVE_CHECKPOINT_KEY_ID="k1")
    secret_store.load_into_environment(environ)
    assert environ["SOC_AUDIT_INTEGRITY_KEY"] == HEX
    assert environ["SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_KEY"] == HEX


@pytest.mark.parametrize("setting", ["off", "OFF", "0", "false", "no"])
def test_disabled_store_loads_nothing(store, setting):
    store.values["SOC_JWT_SECRET"] = JWT
    environ = {"SOC_SECRET_STORE": setting}
    sources = secret_store.load_into_environment(environ)
    assert "SOC_JWT_SECRET" not in environ and sources["SOC_JWT_SECRET"] == "store_disabled"


def test_unavailable_or_failing_store_loads_nothing_and_does_not_raise(monkeypatch):
    monkeypatch.setattr(secret_store, "_backend", lambda: None)
    environ = {"SOC_SECRET_STORE": "on"}
    assert set(secret_store.load_into_environment(environ).values()) == {"store_unavailable"}
    monkeypatch.setattr(secret_store, "_backend", lambda: FakeStore({"SOC_JWT_SECRET": JWT}, fail=True))
    assert secret_store.load_into_environment(environ)["SOC_JWT_SECRET"] == "store_unavailable"
    assert "SOC_JWT_SECRET" not in environ


def _cli():
    spec = importlib.util.spec_from_file_location("soc_secrets", ROOT / "scripts" / "soc_secrets.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_cli_status_shows_names_never_values(store, capsys):
    store.values.update(SOC_JWT_SECRET=JWT, SOC_AUDIT_INTEGRITY_KEY=HEX)
    assert _cli().main(["status"], environ={"SOC_CORRELATION_KEY": HEX}) == 0
    out = capsys.readouterr().out
    assert "SOC_JWT_SECRET: stored=yes this_window=unset" in out
    assert "SOC_CORRELATION_KEY: stored=no this_window=set" in out
    assert "loads only when set: SOC_AUDIT_INTEGRITY_PATH" in out
    assert JWT not in out and HEX not in out


def test_cli_import_env_copies_and_validates(store, capsys):
    cli = _cli()
    assert cli.main(["import-env"], environ={"SOC_JWT_SECRET": JWT, "SOC_CORRELATION_KEY": HEX}) == 0
    assert store.values == {"SOC_JWT_SECRET": JWT, "SOC_CORRELATION_KEY": HEX}
    assert JWT not in capsys.readouterr().out
    with pytest.raises(SystemExit, match="64 hex"):
        cli.main(["import-env"], environ={"SOC_CORRELATION_KEY": "short"})


def test_cli_set_uses_hidden_input_and_rejects_bad_values(store, monkeypatch, capsys):
    cli = _cli()
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "  app-secret-value  ")
    assert cli.main(["set", "SOC_MICROSOFT_CLIENT_SECRET"], environ={}) == 0
    assert store.values["SOC_MICROSOFT_CLIENT_SECRET"] == "app-secret-value"
    assert "app-secret-value" not in capsys.readouterr().out
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "too short")
    with pytest.raises(SystemExit, match="at least 32"):
        cli.main(["set", "SOC_JWT_SECRET"], environ={})
    assert "SOC_JWT_SECRET" not in store.values
    with pytest.raises(SystemExit, match="not a managed secret"):
        cli.main(["set", "SOC_SOMETHING_ELSE"], environ={})


def test_cli_generate_refuses_silent_rotation(store, capsys):
    cli = _cli()
    assert cli.main(["generate", "SOC_CORRELATION_KEY"], environ={}) == 0
    first = store.values["SOC_CORRELATION_KEY"]
    assert len(first) == 64 and first not in capsys.readouterr().out
    with pytest.raises(SystemExit, match="key rotation"):
        cli.main(["generate", "SOC_CORRELATION_KEY"], environ={})
    assert store.values["SOC_CORRELATION_KEY"] == first
    assert cli.main(["generate", "SOC_CORRELATION_KEY", "--replace"], environ={}) == 0
    assert store.values["SOC_CORRELATION_KEY"] != first
    with pytest.raises(SystemExit, match="cannot be generated"):
        cli.main(["generate", "SOC_MICROSOFT_CLIENT_SECRET"], environ={})


def test_cli_delete(store, capsys):
    store.values["SOC_JWT_SECRET"] = JWT
    cli = _cli()
    assert cli.main(["delete", "SOC_JWT_SECRET"], environ={}) == 0
    assert "SOC_JWT_SECRET" not in store.values
    assert cli.main(["delete", "SOC_JWT_SECRET"], environ={}) == 0
    assert "not stored" in capsys.readouterr().out


@pytest.mark.parametrize("entry", [
    "main.py", "mcp_server.py", "microsoft_cloud_preflight.py",
    "verify_p4_multi_incident.py", "verify_p4_final_acceptance.py",
])
def test_entry_points_load_the_store_before_other_imports(entry):
    import ast
    tree = ast.parse((ROOT / entry).read_text(encoding="utf-8"))
    body = [node for node in tree.body if not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant))]
    assert isinstance(body[0], ast.Import) and body[0].names[0].name == "secret_store"
    call = body[1].value
    assert isinstance(call, ast.Call) and ast.unparse(call.func) == "secret_store.load_into_environment"


def test_managed_names_cover_every_formatted_secret():
    assert set(_cli().FORMATS) == set(secret_store.MANAGED)
