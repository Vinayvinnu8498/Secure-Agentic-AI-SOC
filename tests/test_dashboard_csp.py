"""P8 step 2: the dashboard is served with a strict Content-Security-Policy."""

import base64
import hashlib
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import dashboard_csp

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "dashboard.html").read_text(encoding="utf-8")
MARKUP = PAGE.split("<script>")[0]


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setenv("SOC_JWT_SECRET", "x" * 48)
    for name in ("SOC_AUTH_MODE", "SOC_OIDC_ISSUER", "SOC_OIDC_CLIENT_ID", "SOC_OIDC_JWKS_URL"):
        monkeypatch.delenv(name, raising=False)
    import main
    return TestClient(main.app)


def policy_of(response):
    return dict(part.strip().split(" ", 1) for part in response.headers["content-security-policy"].split(";"))


def expected_hash(kind):
    block = re.search(rf"<{kind}>(.*?)</{kind}>", PAGE, re.S).group(1).replace("\r\n", "\n")
    return "'sha256-" + base64.b64encode(hashlib.sha256(block.encode()).digest()).decode() + "'"


def test_policy_allows_only_the_pages_own_script_and_style(client):
    r = client.get("/dashboard")
    assert r.status_code == 200
    policy = policy_of(r)
    assert policy["default-src"] == "'none'"
    assert policy["script-src"] == expected_hash("script")
    assert policy["style-src"] == expected_hash("style")
    assert policy["connect-src"] == "'self'"
    assert policy["frame-ancestors"] == "'none'" and policy["base-uri"] == "'none'" and policy["object-src"] == "'none'"
    text = r.headers["content-security-policy"]
    assert "unsafe-inline" not in text and "unsafe-eval" not in text and "*" not in text


def test_other_security_headers(client):
    h = client.get("/dashboard").headers
    assert h["x-content-type-options"] == "nosniff"
    assert h["referrer-policy"] == "no-referrer"
    assert h["x-frame-options"] == "DENY"
    assert h["cache-control"] == "no-store"


def test_keycloak_origin_is_allowed_only_when_sign_in_is_on(client, monkeypatch):
    monkeypatch.setenv("SOC_AUTH_MODE", "both")
    monkeypatch.setenv("SOC_OIDC_ISSUER", "http://localhost:8180/realms/soc")
    monkeypatch.setenv("SOC_OIDC_CLIENT_ID", "soc-dashboard")
    assert policy_of(client.get("/dashboard"))["connect-src"] == "'self' http://localhost:8180"


def test_windows_line_endings_give_the_same_fingerprint_as_the_browser():
    lf = "<style>a{}\nb{}</style><script>let x = 1;\nlet y = 2;</script>"
    crlf = lf.replace("\n", "\r\n")
    for kind in ("script", "style"):
        assert dashboard_csp.block_hash(crlf, kind) == dashboard_csp.block_hash(lf, kind)


def test_a_second_inline_block_fails_closed():
    with pytest.raises(ValueError):
        dashboard_csp.build_policy("<style></style><script>a</script><script>b</script>", {})


def test_page_has_nothing_the_policy_would_have_to_loosen_for():
    assert PAGE.count("<script>") == 1 and PAGE.count("<style>") == 1
    assert 'style="' not in MARKUP                                  # style attributes need 'unsafe-inline'
    assert not re.search(r'\son[a-z]+="', MARKUP, re.I)            # inline event handlers
    assert "javascript:" not in PAGE
    script = PAGE.split("<script>")[-1]
    assert "eval(" not in script and "new Function" not in script and ".innerHTML" not in script
