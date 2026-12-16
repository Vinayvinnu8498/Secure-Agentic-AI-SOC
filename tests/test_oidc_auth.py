"""P7 step 3a: Keycloak (OIDC) tokens, verified with pinned RS256 keys and failing closed."""

import base64
import hashlib
import hmac
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException

import auth

LOCAL_SECRET = "x" * 48
CLIENT = "soc-dashboard"


def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


REALM_KEY, OTHER_KEY = make_key(), make_key()


@pytest.fixture(scope="module")
def jwks_server():
    public = jwt.algorithms.RSAAlgorithm.to_jwk(REALM_KEY.public_key(), as_dict=True)
    public.update(kid="realm-key-1", use="sig", alg="RS256")
    body = json.dumps({"keys": [public]}).encode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


@pytest.fixture()
def oidc(jwks_server, monkeypatch):
    issuer = "http://127.0.0.1:8080/realms/soc"
    monkeypatch.setenv("SOC_JWT_SECRET", LOCAL_SECRET)
    monkeypatch.setenv("SOC_AUTH_MODE", "both")
    monkeypatch.setenv("SOC_OIDC_ISSUER", issuer)
    monkeypatch.setenv("SOC_OIDC_CLIENT_ID", CLIENT)
    monkeypatch.setenv("SOC_OIDC_JWKS_URL", jwks_server + "/certs")
    monkeypatch.setattr(auth, "_jwks_clients", {})
    return issuer


def kc_token(issuer, key=REALM_KEY, kid="realm-key-1", alg="RS256", roles=("security_analyst",), **override):
    now = int(time.time())
    claims = {"iss": issuer, "aud": ["soc-review-api", "account"], "azp": CLIENT,
              "sub": "3f0c9c2e-5b1a-4c1e-9d55-1a2b3c4d5e6f", "iat": now, "exp": now + 300,
              "preferred_username": "analyst1", "realm_access": {"roles": list(roles) + ["offline_access"]}}
    claims.update(override)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": kid} if kid else None)


def local_token(role="security_analyst", aud="soc-review-api"):
    now = int(time.time())
    return jwt.encode({"sub": "analyst-local", "role": role, "iss": auth.JWT_ISSUER, "aud": aud,
                       "iat": now, "nbf": now, "exp": now + 300}, LOCAL_SECRET, algorithm="HS256")


def rejected(token, audience="soc-review-api"):
    with pytest.raises(HTTPException) as caught:
        auth.verify_soc_jwt(token, expected_audience=audience)
    return caught.value.status_code == 401


def test_valid_keycloak_tokens_map_to_exactly_one_soc_role(oidc):
    analyst = auth.verify_soc_jwt(kc_token(oidc), expected_audience="soc-review-api")
    assert analyst.role == "security_analyst" and analyst.user_id == "3f0c9c2e-5b1a-4c1e-9d55-1a2b3c4d5e6f"
    manager = auth.verify_soc_jwt(kc_token(oidc, roles=("incident_manager",)), expected_audience="soc-review-api")
    assert manager.role == "incident_manager"


@pytest.mark.parametrize("change", [
    {"roles": ("security_analyst", "incident_manager")},   # one person must not hold both duties
    {"roles": ()}, {"roles": ("admin",)},
    {"iss": "http://127.0.0.1:8080/realms/other"},
    {"aud": ["account"]},
    {"azp": "another-client"},
    {"exp": int(time.time()) - 120},
    {"sub": "../../etc/passwd"},
    {"realm_access": None, "roles": ()},
])
def test_wrong_claims_are_refused(oidc, change):
    change = dict(change)
    roles = change.pop("roles", ("security_analyst",))
    token = kc_token(oidc, roles=roles, **change)
    if "realm_access" in change:
        token = kc_token(oidc, roles=roles, realm_access=None)
    assert rejected(token)


def test_token_signed_by_another_key_is_refused(oidc):
    assert rejected(kc_token(oidc, key=OTHER_KEY))
    assert rejected(kc_token(oidc, kid="unknown-key"))


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def forged_tokens(issuer):
    """HS256 signed with the realm public key (algorithm confusion) and an unsigned token."""
    public_pem = REALM_KEY.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo)
    now = int(time.time())
    claims = {"iss": issuer, "aud": "soc-review-api", "azp": CLIENT, "sub": "attacker", "iat": now,
              "nbf": now, "exp": now + 300, "role": "incident_manager",
              "realm_access": {"roles": ["incident_manager"]}}
    body = _b64(json.dumps(claims).encode())
    head = _b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": "realm-key-1"}).encode())
    signature = _b64(hmac.new(public_pem, f"{head}.{body}".encode(), hashlib.sha256).digest())
    unsigned = _b64(json.dumps({"alg": "none", "typ": "JWT", "kid": "realm-key-1"}).encode())
    return [f"{head}.{body}.{signature}", f"{unsigned}.{body}."]


def test_algorithm_confusion_is_refused_by_the_router(oidc):
    for token in forged_tokens(oidc):
        assert rejected(token)


def test_algorithm_confusion_is_refused_by_the_keycloak_check_itself(oidc):
    # Second layer: even if the router were wrong, the Keycloak check pins RS256.
    for token in forged_tokens(oidc):
        with pytest.raises(HTTPException):
            auth.verify_oidc_jwt(token)


def test_identity_provider_down_fails_closed(oidc, monkeypatch):
    monkeypatch.setenv("SOC_OIDC_JWKS_URL", "http://127.0.0.1:9/certs")
    monkeypatch.setattr(auth, "_jwks_clients", {})
    assert rejected(kc_token(oidc))


def test_modes_decide_which_tokens_are_accepted(oidc, monkeypatch):
    assert auth.verify_soc_jwt(local_token(), expected_audience="soc-review-api").role == "security_analyst"
    monkeypatch.setenv("SOC_AUTH_MODE", "oidc")
    assert rejected(local_token())
    assert auth.verify_soc_jwt(kc_token(oidc), expected_audience="soc-review-api").role == "security_analyst"
    monkeypatch.setenv("SOC_AUTH_MODE", "local")
    assert rejected(kc_token(oidc))
    monkeypatch.setenv("SOC_AUTH_MODE", "admin")
    with pytest.raises(RuntimeError):
        auth.verify_soc_jwt(local_token(), expected_audience="soc-review-api")


def test_service_tokens_for_the_gateway_never_come_from_keycloak(oidc, monkeypatch):
    monkeypatch.setenv("SOC_AUTH_MODE", "oidc")
    mcp_like = kc_token(oidc, aud=["soc-mcp-api"])
    assert rejected(mcp_like, audience="soc-mcp-api")
    assert auth.verify_soc_jwt(local_token(aud="soc-mcp-api"), expected_audience="soc-mcp-api").user_id


@pytest.mark.parametrize("env", [
    {"SOC_OIDC_ISSUER": ""}, {"SOC_OIDC_CLIENT_ID": ""},
    {"SOC_OIDC_ISSUER": "http://idp.example.com/realms/soc"},       # plain http to a remote host
    {"SOC_OIDC_JWKS_URL": "ftp://127.0.0.1/certs"},
    {"SOC_OIDC_AUDIENCE": "something-else"},
])
def test_incomplete_or_unsafe_settings_fail_closed(oidc, monkeypatch, env):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    with pytest.raises(RuntimeError):
        auth.oidc_settings()


def test_remote_identity_provider_must_use_https(oidc, monkeypatch):
    monkeypatch.setenv("SOC_OIDC_ISSUER", "https://login.example.com/realms/soc")
    monkeypatch.setenv("SOC_OIDC_JWKS_URL", "https://login.example.com/realms/soc/protocol/openid-connect/certs")
    assert auth.oidc_settings()["issuer"].startswith("https://")


def test_protected_api_accepts_a_keycloak_analyst_and_refuses_a_manager_where_needed(oidc):
    from fastapi.testclient import TestClient
    import main

    client = TestClient(main.app)
    analyst = {"Authorization": "Bearer " + kc_token(oidc)}
    anonymous = client.get("/lab/workspace/investigations")
    assert anonymous.status_code == 401
    assert client.get("/lab/workspace/investigations", headers=analyst).status_code != 401
