"""P7 step 3c: the dashboard's Keycloak sign-in and the public /auth/config endpoint.

The real browser flow was run against Keycloak 26.8.2 (see docs/P7_KEYCLOAK.md);
these tests keep its safety rules from being lost later.
"""

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "dashboard.html").read_text(encoding="utf-8")
SCRIPT = PAGE.split("<script>")[-1]
CODE = "\n".join(line for line in SCRIPT.splitlines() if not line.lstrip().startswith("//"))
SSO = SCRIPT.split("// ---------------- Keycloak sign-in (P7 step 3c)")[1]


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setenv("SOC_JWT_SECRET", "x" * 48)
    for name in ("SOC_AUTH_MODE", "SOC_OIDC_ISSUER", "SOC_OIDC_CLIENT_ID", "SOC_OIDC_JWKS_URL", "SOC_OIDC_AUDIENCE"):
        monkeypatch.delenv(name, raising=False)
    import main
    return TestClient(main.app)


def test_auth_config_defaults_to_local_with_no_sign_in(client):
    r = client.get("/auth/config")
    assert r.status_code == 200 and r.json() == {"mode": "local", "oidc": None}
    assert r.headers["cache-control"] == "no-store"


def test_auth_config_describes_keycloak_without_secrets(client, monkeypatch):
    monkeypatch.setenv("SOC_AUTH_MODE", "both")
    monkeypatch.setenv("SOC_OIDC_ISSUER", "http://localhost:8180/realms/soc")
    monkeypatch.setenv("SOC_OIDC_CLIENT_ID", "soc-dashboard")
    body = client.get("/auth/config").json()
    assert body["mode"] == "both"
    oidc = body["oidc"]
    assert set(oidc) == {"issuer", "client_id", "authorization_endpoint", "token_endpoint",
                         "end_session_endpoint", "scope"}
    assert oidc["token_endpoint"] == "http://localhost:8180/realms/soc/protocol/openid-connect/token"
    text = str(body).lower()
    assert "secret" not in text and "password" not in text and "x" * 48 not in str(body)


@pytest.mark.parametrize("env", [
    {"SOC_AUTH_MODE": "oidc"},                                                     # issuer and client missing
    {"SOC_AUTH_MODE": "oidc", "SOC_OIDC_ISSUER": "http://idp.example.com/realms/soc",
     "SOC_OIDC_CLIENT_ID": "soc-dashboard"},                                       # plain http to a remote host
])
def test_auth_config_reports_bad_settings_without_details(client, monkeypatch, env):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    body = client.get("/auth/config").json()
    assert body["oidc"] is None and body["mode"] == "oidc"
    assert "example.com" not in str(body)


def test_invalid_mode_is_reported_not_crashed(client, monkeypatch):
    monkeypatch.setenv("SOC_AUTH_MODE", "admin")
    assert client.get("/auth/config").json() == {"mode": "invalid", "oidc": None}


def test_sign_in_uses_pkce_s256_and_checks_state():
    assert 'code_challenge_method: "S256"' in SSO
    assert 'crypto.subtle.digest("SHA-256"' in SSO and "crypto.getRandomValues" in SSO
    assert "pending.state !== params.get(\"state\")" in SSO
    assert "10 * 60 * 1000" in SSO                       # a stale sign-in attempt is refused
    assert "Math.random" not in SSO


def test_tokens_stay_in_memory_and_the_code_leaves_the_address_bar():
    assert "localStorage" not in CODE
    stores = re.findall(r"sessionStorage\.(\w+)\(([^,)]*)", CODE)
    assert stores and all(key.strip() == "PKCE_KEY" for _, key in stores)       # only the one-time PKCE data
    assert "sessionStorage.removeItem(PKCE_KEY)" in SSO
    assert SSO.index("history.replaceState") < SSO.index("sessionStorage.getItem(PKCE_KEY)")
    assert "document.cookie" not in CODE
    assert SSO.count('credentials:"omit"') >= 2


def test_display_name_is_never_used_for_decisions():
    # The role comes from the API's answer, not from anything decoded in the browser.
    assert 'who.role === "security_analyst"' in SSO
    assert "realm_access" not in SSO


def test_sign_in_panel_is_safe_markup_and_sidebar_links_ai_panel():
    assert 'id="sso-panel" hidden' in PAGE
    assert 'href="#ai-transparency"' in PAGE and 'id="ai-transparency"' in PAGE
    assert "innerHTML" not in SSO


def test_paste_caption_no_longer_contradicts_the_sign_in_panel():
    caption = PAGE.split('id="paste-caption">')[1].split("</p>")[0]
    assert "not SSO" not in caption and "local mode" in caption
