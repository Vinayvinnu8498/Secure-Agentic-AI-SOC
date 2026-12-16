
import os
import re

import jwt
from jwt.exceptions import InvalidTokenError

from fastapi import Depends, HTTPException, status
from fastapi.security import (
    HTTPAuthorizationCredentials,
    HTTPBearer,
)

from review_service import ReviewerContext


# ---------------------------------------------
# Local Development JWT Configuration
# ---------------------------------------------

JWT_ALGORITHM = "HS256"
JWT_ISSUER = "secure-agentic-ai-soc-local"

# Existing FastAPI audience.
JWT_AUDIENCE = "soc-review-api"

# Reserved for the future protected MCP interface.
# MCP authentication is not active yet.
JWT_MCP_AUDIENCE = "soc-mcp-api"

bearer_scheme = HTTPBearer(auto_error=False)


# ---------------------------------------------
# Authentication Error
# ---------------------------------------------

def authentication_error():
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing authentication token",
        headers={"WWW-Authenticate": "Bearer"},
    )


# ---------------------------------------------
# Reusable JWT Verification
# ---------------------------------------------

# ---------------------------------------------
# Keycloak (OIDC) sign-in, P7 step 3
# ---------------------------------------------
#
# SOC_AUTH_MODE selects which user tokens the API accepts:
#   local (default)  locally issued HS256 tokens only (unchanged behaviour)
#   oidc             Keycloak RS256 tokens only
#   both             either, each verified only by its own pinned algorithm
# MCP service tokens (audience soc-mcp-api) are always local HS256 and are
# never accepted from the identity provider.

AUTH_MODES = ("local", "oidc", "both")
OIDC_ALGORITHM = "RS256"
SOC_ROLES = ("security_analyst", "incident_manager")
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "keycloak"}
_jwks_clients = {}


def auth_mode() -> str:
    mode = os.getenv("SOC_AUTH_MODE", "local").strip().lower() or "local"
    if mode not in AUTH_MODES:
        raise RuntimeError("SOC_AUTH_MODE must be local, oidc or both")
    return mode


def oidc_settings() -> dict:
    """All-or-nothing OIDC settings; any gap fails closed at first use."""
    from urllib.parse import urlsplit

    issuer = os.getenv("SOC_OIDC_ISSUER", "").strip()
    client_id = os.getenv("SOC_OIDC_CLIENT_ID", "").strip()
    audience = os.getenv("SOC_OIDC_AUDIENCE", JWT_AUDIENCE).strip()
    if not issuer or not client_id:
        raise RuntimeError("SOC_OIDC_ISSUER and SOC_OIDC_CLIENT_ID are required for SOC_AUTH_MODE oidc or both")
    jwks_url = os.getenv("SOC_OIDC_JWKS_URL", "").strip() or issuer.rstrip("/") + "/protocol/openid-connect/certs"
    for url in (issuer, jwks_url):
        parts = urlsplit(url)
        if parts.scheme not in ("https", "http") or not parts.hostname:
            raise RuntimeError("OIDC URLs must be http(s) URLs")
        # Plain http only to a local identity provider; anything remote must use https.
        if parts.scheme == "http" and parts.hostname not in _LOOPBACK_HOSTS:
            raise RuntimeError("OIDC over http is allowed only for a local identity provider")
    if audience != JWT_AUDIENCE:
        raise RuntimeError("SOC_OIDC_AUDIENCE must be the API audience")
    return {"issuer": issuer, "client_id": client_id, "audience": audience, "jwks_url": jwks_url}


def _jwks_client(url):
    client = _jwks_clients.get(url)
    if client is None:
        client = jwt.PyJWKClient(url, cache_keys=True, lifespan=300, timeout=5)
        _jwks_clients[url] = client
    return client


def public_auth_config() -> dict:
    """What the dashboard needs to start sign-in. Public by design: no secrets, no user data."""
    try:
        mode = auth_mode()
    except RuntimeError:
        return {"mode": "invalid", "oidc": None}
    if mode == "local":
        return {"mode": mode, "oidc": None}
    try:
        settings = oidc_settings()
    except RuntimeError:
        return {"mode": mode, "oidc": None, "problem": "sign-in settings incomplete or unsafe"}
    base = settings["issuer"].rstrip("/") + "/protocol/openid-connect"
    return {
        "mode": mode,
        "oidc": {
            "issuer": settings["issuer"],
            "client_id": settings["client_id"],
            "authorization_endpoint": base + "/auth",
            "token_endpoint": base + "/token",
            "end_session_endpoint": base + "/logout",
            "scope": "openid",
        },
    }


def verify_oidc_jwt(token: str) -> ReviewerContext:
    """Verify a Keycloak access token for the API audience. Any doubt is a 401."""
    settings = oidc_settings()
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != OIDC_ALGORITHM or not header.get("kid"):
            raise authentication_error()
        key = _jwks_client(settings["jwks_url"]).get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token,
            key,
            algorithms=[OIDC_ALGORITHM],   # pinned; never taken from the token
            issuer=settings["issuer"],
            audience=settings["audience"],
            leeway=30,
            options={"require": ["sub", "iss", "aud", "exp", "iat", "azp"]},
        )
    except (InvalidTokenError, jwt.PyJWKClientError):
        raise authentication_error()

    # Issued to our dashboard client, not to another client sharing the audience.
    if claims.get("azp") != settings["client_id"]:
        raise authentication_error()

    realm_roles = (claims.get("realm_access") or {}).get("roles")
    if not isinstance(realm_roles, list):
        raise authentication_error()
    held = [role for role in SOC_ROLES if role in realm_roles]
    # Exactly one SOC role: one person must not both investigate and approve.
    if len(held) != 1:
        raise authentication_error()

    user_id = claims.get("sub")
    if not isinstance(user_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", user_id):
        raise authentication_error()
    return ReviewerContext(user_id=user_id, role=held[0])


def verify_soc_jwt(
    token: str,
    *,
    expected_audience: str,
) -> ReviewerContext:

    if not isinstance(token, str) or not token.strip():
        raise authentication_error()
    mode = auth_mode()
    if expected_audience == JWT_AUDIENCE and mode != "local":
        try:
            algorithm = jwt.get_unverified_header(token).get("alg")
        except InvalidTokenError:
            raise authentication_error()
        if algorithm == OIDC_ALGORITHM:
            return verify_oidc_jwt(token)
        if mode == "oidc":
            raise authentication_error()
    return _verify_local_jwt(token, expected_audience=expected_audience)


def _verify_local_jwt(
    token: str,
    *,
    expected_audience: str,
) -> ReviewerContext:

    # Validate basic token and audience inputs.
    if (
        not isinstance(token, str)
        or not token.strip()
        or not isinstance(expected_audience, str)
        or expected_audience not in {
            JWT_AUDIENCE,
            JWT_MCP_AUDIENCE,
        }
    ):
        raise authentication_error()

    # Never hardcode signing secrets.
    secret = os.getenv("SOC_JWT_SECRET")

    if not secret or len(secret.encode("utf-8")) < 32:
        raise RuntimeError(
            "SOC_JWT_SECRET must be a strong configured secret"
        )

    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=[JWT_ALGORITHM],
            issuer=JWT_ISSUER,
            audience=expected_audience,
            options={
                "require": [
                    "sub",
                    "role",
                    "iss",
                    "aud",
                    "exp",
                    "iat",
                    "nbf",
                ]
            },
        )

    except InvalidTokenError:
        raise authentication_error()

    # Identity and role must come from
    # verified token claims.
    user_id = claims.get("sub")
    role = claims.get("role")

    if (
        not isinstance(user_id, str)
        or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", user_id)
        or not isinstance(role, str)
        or not role.strip()
    ):
        raise authentication_error()

    return ReviewerContext(
        user_id=user_id,
        role=role,
    )


# ---------------------------------------------
# Existing FastAPI Authentication Dependency
# ---------------------------------------------

def get_authenticated_reviewer(
    credentials: HTTPAuthorizationCredentials | None = Depends(
        bearer_scheme
    ),
) -> ReviewerContext:

    if credentials is None:
        raise authentication_error()

    return verify_soc_jwt(
        credentials.credentials,
        expected_audience=JWT_AUDIENCE,
    )
