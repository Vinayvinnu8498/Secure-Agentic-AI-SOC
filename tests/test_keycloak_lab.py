"""P7 step 3b: the Keycloak lab realm, container and check script stay locked down.

These run without Keycloak. The real sign-in flow is checked on the user's
computer with `python scripts/keycloak_lab.py check`.
"""

import base64
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import keycloak_lab as lab  # noqa: E402

REALM = json.loads((ROOT / "keycloak" / "soc-realm.json").read_text(encoding="utf-8"))
CLIENT = REALM["clients"][0]
COMPOSE = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
KEYCLOAK_SERVICE = COMPOSE.split("\n  keycloak:\n")[1].split("\nvolumes:")[0]


def test_dashboard_client_allows_only_the_browser_flow_with_pkce():
    assert len(REALM["clients"]) == 1 and CLIENT["clientId"] == lab.CLIENT_ID
    assert CLIENT["publicClient"] is True                  # no client secret to leak from a web page
    assert CLIENT["standardFlowEnabled"] is True
    assert CLIENT["implicitFlowEnabled"] is False
    assert CLIENT["directAccessGrantsEnabled"] is False    # no password grant
    assert CLIENT["serviceAccountsEnabled"] is False
    assert CLIENT["attributes"]["pkce.code.challenge.method"] == "S256"
    assert CLIENT["attributes"]["oauth2.device.authorization.grant.enabled"] == "false"


def test_return_address_is_exact_with_no_wildcards():
    assert CLIENT["redirectUris"] == [lab.REDIRECT_URI] == ["http://127.0.0.1:8765/dashboard"]
    assert CLIENT["webOrigins"] == ["http://127.0.0.1:8765"]
    assert not any("*" in value for value in CLIENT["redirectUris"] + CLIENT["webOrigins"])


def test_tokens_carry_the_api_audience_and_are_rs256():
    mappers = [m for m in CLIENT["protocolMappers"] if m["protocolMapper"] == "oidc-audience-mapper"]
    assert len(mappers) == 1
    assert mappers[0]["config"]["included.custom.audience"] == "soc-review-api"
    assert mappers[0]["config"]["access.token.claim"] == "true"
    assert REALM["defaultSignatureAlgorithm"] == "RS256"
    assert CLIENT["attributes"]["access.token.signed.response.alg"] == "RS256"


def test_realm_is_closed_and_short_lived():
    assert REALM["realm"] == lab.REALM
    assert REALM["registrationAllowed"] is False
    assert REALM["bruteForceProtected"] is True
    assert REALM["accessTokenLifespan"] <= 300
    assert REALM["sslRequired"] == "external"
    assert "length(12)" in REALM["passwordPolicy"]
    assert {r["name"] for r in REALM["roles"]["realm"]} == {"security_analyst", "incident_manager"}


def test_test_users_cover_every_role_case_and_carry_no_passwords():
    users = {u["username"]: u for u in REALM["users"]}
    assert set(users) == set(lab.EXPECTED)
    for name, expected in lab.EXPECTED.items():
        assert "credentials" not in users[name]
        soc_roles = [r for r in users[name]["realmRoles"] if r in ("security_analyst", "incident_manager")]
        assert soc_roles == ([expected] if expected else soc_roles)
    assert set(users["both1"]["realmRoles"]) >= {"security_analyst", "incident_manager"}
    assert not any(r in ("security_analyst", "incident_manager") for r in users["norole1"]["realmRoles"])
    assert "password" not in json.dumps(REALM).lower().replace("passwordpolicy", "").replace(
        "resetpasswordallowed", "")


def test_keycloak_container_is_pinned_local_only_and_separate_from_soc_secrets():
    image = re.search(r"image:\s*(\S+)", KEYCLOAK_SERVICE).group(1)
    assert re.fullmatch(r"quay\.io/keycloak/keycloak:\d+\.\d+\.\d+", image), image   # exact version, never latest
    assert 'profiles: ["keycloak"]' in KEYCLOAK_SERVICE                             # off unless asked for
    assert '"127.0.0.1:8180:8080"' in KEYCLOAK_SERVICE
    assert "env_file: .env.keycloak" in KEYCLOAK_SERVICE and ".env.docker" not in KEYCLOAK_SERVICE
    assert "soc-realm.json:ro" in KEYCLOAK_SERVICE
    assert "cap_drop: [ALL]" in KEYCLOAK_SERVICE and "no-new-privileges:true" in KEYCLOAK_SERVICE
    assert "--hostname=http://localhost:8180" in KEYCLOAK_SERVICE
    assert lab.BASE_URL == "http://localhost:8180"


def test_pkce_pair_uses_s256():
    verifier, challenge = lab.pkce_pair()
    assert 43 <= len(verifier) <= 128
    expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    assert challenge == expected and lab.pkce_pair()[0] != verifier


def test_login_form_is_found_and_must_point_to_this_computer():
    page = ('<form id="kc-form-login" onsubmit="x" action="http://localhost:8180/realms/soc/login-actions/'
            'authenticate?session_code=a&amp;execution=b" method="post"></form>')
    assert lab.login_form_action(page).endswith("session_code=a&execution=b")
    with pytest.raises(lab.LabError):
        lab.login_form_action('<form id="kc-form-login" action="https://evil.example/steal"></form>')
    with pytest.raises(lab.LabError):
        lab.login_form_action("<html>no form</html>")


@pytest.mark.parametrize("location, message", [
    ("http://evil.example/dashboard?code=c&state=s", "back to the dashboard"),
    ("http://127.0.0.1:8765/dashboard?code=c&state=other", "state"),
    ("http://127.0.0.1:8765/dashboard?error=access_denied&state=s", "error"),
    ("http://127.0.0.1:8765/dashboard?state=s", "no authorization code"),
    (None, "back to the dashboard"),
])
def test_redirect_back_is_checked(location, message):
    with pytest.raises(lab.LabError, match=message):
        lab.code_from_redirect(location, "s")
    assert lab.code_from_redirect("http://127.0.0.1:8765/dashboard?state=s&code=abc", "s") == "abc"


@pytest.mark.parametrize("url", ["https://login.example.com", "http://192.168.1.5:8180", "ftp://localhost"])
def test_only_a_local_keycloak_is_contacted(url):
    with pytest.raises(lab.LabError):
        lab.require_local(url)


def test_init_env_creates_once_and_never_shows_the_password(tmp_path):
    target = tmp_path / ".env.keycloak"
    message = lab.init_env(target)
    values = lab.read_env_file(target)
    assert values["KC_BOOTSTRAP_ADMIN_USERNAME"] == lab.ADMIN_USER
    assert len(values["KC_BOOTSTRAP_ADMIN_PASSWORD"]) >= 24
    assert values["KC_BOOTSTRAP_ADMIN_PASSWORD"] not in message
    before = target.read_text()
    assert "unchanged" in lab.init_env(target) and target.read_text() == before


def test_missing_or_incomplete_env_file_is_a_clear_error(tmp_path):
    with pytest.raises(lab.LabError, match="init-env"):
        lab.read_env_file(tmp_path / "missing")
    (tmp_path / "partial").write_text("KC_BOOTSTRAP_ADMIN_USERNAME=x\n")
    with pytest.raises(lab.LabError, match="KC_BOOTSTRAP_ADMIN_PASSWORD"):
        lab.read_env_file(tmp_path / "partial")


def test_env_keycloak_is_ignored_by_git_and_the_image():
    assert ".env.*" in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    ignore = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert ".env.*" in ignore and "keycloak" in ignore


def test_check_without_keycloak_fails_closed_and_prints_no_secrets(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(lab, "ENV_FILE", tmp_path / ".env.keycloak")
    lab.init_env(lab.ENV_FILE)
    monkeypatch.setattr(lab, "BASE_URL", "http://127.0.0.1:9")
    monkeypatch.setattr(lab, "wait_until_ready", lambda seconds=180: (_ for _ in ()).throw(
        lab.LabError("cannot reach Keycloak")))
    secret = lab.read_env_file(lab.ENV_FILE)["KC_BOOTSTRAP_ADMIN_PASSWORD"]
    assert lab.main(["check"]) == 2
    printed = capsys.readouterr().out
    assert "ERROR: cannot reach Keycloak" in printed and secret not in printed


def test_script_help_runs_without_keycloak():
    result = subprocess.run([sys.executable, str(ROOT / "scripts" / "keycloak_lab.py"), "--help"],
                            capture_output=True, text=True, cwd=ROOT, timeout=60)
    assert result.returncode == 0 and "check" in result.stdout


def test_token_summary_shows_labels_but_never_the_token():
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    token = ".".join([part({"alg": "RS256"}), part({"iss": "http://localhost:8180/realms/master",
                      "aud": "kc-admin-api", "azp": "admin-cli", "scope": "profile", "iat": 1}), "SIGNATURE"])
    summary = lab.token_summary(token)
    assert "azp=admin-cli" in summary and "aud=kc-admin-api" in summary
    assert token not in summary and "SIGNATURE" not in summary
    assert lab.token_summary("garbage") == "token unreadable"


def test_admin_token_is_renewed_before_keycloak_expires_it(monkeypatch):
    issued = []
    monkeypatch.setattr(lab, "admin_token", lambda env: issued.append(1) or f"token-{len(issued)}")
    clock = [1000.0]
    monkeypatch.setattr(lab.time, "monotonic", lambda: clock[0])
    session = lab.AdminSession({})
    assert session.token() == "token-1" and session.token() == "token-1"
    clock[0] += lab.AdminSession.RENEW_AFTER + 1          # Keycloak admin tokens last 60 s
    assert session.token() == "token-2"
    assert lab.AdminSession.RENEW_AFTER < 60


def test_localhost_is_reached_over_ipv4_with_the_original_host_header(monkeypatch):
    seen = {}

    class FakeConnection:
        def __init__(self, host, port, timeout):
            seen["target"] = (host, port)

        def request(self, method, path, body=None, headers=None):
            seen["headers"] = headers

        def getresponse(self):
            class Response:
                status = 200

                def read(self):
                    return b"{}"

                def getheaders(self):
                    return []
            return Response()

        def close(self):
            pass

    monkeypatch.setattr(lab.http.client, "HTTPConnection", FakeConnection)
    lab.http_call("GET", "http://localhost:8180/realms/soc")
    assert seen["target"] == ("127.0.0.1", 8180)
    assert seen["headers"]["Host"] == "localhost:8180"
