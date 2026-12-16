"""P7 step 3b: run and check the local Keycloak sign-in server.

Run from the repository root with the venv active:

  python scripts\\keycloak_lab.py init-env          # creates .env.keycloak (admin login, never shown)
  docker compose --profile keycloak up -d keycloak
  python scripts\\keycloak_lab.py check             # real sign-in flow + API token checks
  python scripts\\keycloak_lab.py set-password analyst1   # choose a password for dashboard sign-in

Rules:
- Passwords and tokens are never printed or written to disk.
- `check` gives each test user a fresh random password that is used once and
  then forgotten, so nothing needs storing. Use `set-password` afterwards.
- Only a Keycloak on this computer is accepted.
"""

import argparse
import base64
import getpass
import hashlib
import http.client
import json
import os
import secrets
import sys
import time
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

BASE_URL = os.getenv("SOC_KEYCLOAK_URL", "http://localhost:8180")
REALM = "soc"
CLIENT_ID = "soc-dashboard"
REDIRECT_URI = "http://127.0.0.1:8765/dashboard"
ENV_FILE = ROOT / ".env.keycloak"
ADMIN_USER = "soc-admin"
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}

# username -> SOC role the API must grant, or None when the API must refuse.
EXPECTED = {
    "analyst1": "security_analyst",
    "manager1": "incident_manager",
    "both1": None,      # holds both roles: one person must not investigate and approve
    "norole1": None,    # signed in to Keycloak but has no SOC role
}


class LabError(Exception):
    """A step failed; the message never contains a password or token."""


# ---------------------------------------------------------------- helpers

def require_local(url):
    parts = urlsplit(url)
    if parts.scheme != "http" or parts.hostname not in LOCAL_HOSTS:
        raise LabError("only a Keycloak on this computer (http://localhost or 127.0.0.1) is allowed")
    return parts


def issuer(base=None):
    return (base or BASE_URL).rstrip("/") + f"/realms/{REALM}"


def pkce_pair():
    verifier = secrets.token_urlsafe(64)[:96]
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def http_call(method, url, form=None, json_body=None, token=None, cookies=None):
    """One request, no redirects followed. Returns (status, headers, body, new_cookies)."""
    parts = require_local(url)
    # Docker publishes on 127.0.0.1 only; Windows tries ::1 for "localhost" first and
    # waits about 2 seconds per request before falling back. Connect to IPv4 directly.
    target = "127.0.0.1" if parts.hostname == "localhost" else parts.hostname
    connection = http.client.HTTPConnection(target, parts.port or 80, timeout=15)
    path = parts.path + ("?" + parts.query if parts.query else "")
    headers = {"Accept": "application/json, text/html", "Host": parts.netloc}
    body = None
    if form is not None:
        body = urlencode(form)
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif json_body is not None:
        body = json.dumps(json_body)
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    if cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        data = response.read()
    except OSError:
        raise LabError(f"cannot reach Keycloak at {parts.scheme}://{parts.netloc} (is the container running?)")
    finally:
        connection.close()
    new_cookies = {}
    for name, value in response.getheaders():
        if name.lower() == "set-cookie":
            pair = value.split(";", 1)[0]
            if "=" in pair:
                key, val = pair.split("=", 1)
                new_cookies[key.strip()] = val.strip()
    return response.status, {k.lower(): v for k, v in response.getheaders()}, data, new_cookies


class _LoginForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.action = None

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "form" and values.get("id") == "kc-form-login":
            self.action = values.get("action")


def login_form_action(html):
    parser = _LoginForm()
    parser.feed(html)
    if not parser.action:
        raise LabError("Keycloak did not show its login form")
    require_local(parser.action)
    return parser.action


def code_from_redirect(location, expected_state):
    if not location or not location.startswith(REDIRECT_URI + "?"):
        raise LabError("Keycloak did not send the browser back to the dashboard address")
    query = parse_qs(urlsplit(location).query)
    if "error" in query:
        raise LabError("Keycloak returned an error: " + query["error"][0])
    if query.get("state") != [expected_state]:
        raise LabError("state value did not match (possible request forgery)")
    code = query.get("code", [""])[0]
    if not code:
        raise LabError("no authorization code returned")
    return code


def read_env_file(path=None):
    path = path or ENV_FILE
    if not path.exists():
        raise LabError(".env.keycloak not found; run: python scripts\\keycloak_lab.py init-env")
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    for key in ("KC_BOOTSTRAP_ADMIN_USERNAME", "KC_BOOTSTRAP_ADMIN_PASSWORD"):
        if not values.get(key):
            raise LabError(f".env.keycloak is missing {key}")
    return values


def init_env(path=None):
    path = path or ENV_FILE
    if path.exists():
        return f"{path.name} already exists; left unchanged"
    path.write_text(
        "# Keycloak lab admin login. Never commit, never share. Created by scripts/keycloak_lab.py.\n"
        f"KC_BOOTSTRAP_ADMIN_USERNAME={ADMIN_USER}\n"
        f"KC_BOOTSTRAP_ADMIN_PASSWORD={secrets.token_urlsafe(24)}\n",
        encoding="utf-8",
    )
    return f"created {path.name} with a random admin password (not shown)"


# ---------------------------------------------------------------- Keycloak steps

def wait_until_ready(seconds=180):
    deadline = time.monotonic() + seconds
    url = issuer() + "/.well-known/openid-configuration"
    while True:
        try:
            status, _, body, _ = http_call("GET", url)
            if status == 200:
                published = json.loads(body).get("issuer")
                if published != issuer():
                    raise LabError(f"Keycloak publishes issuer {published!r}, expected {issuer()!r}")
                return
        except LabError as error:
            if "issuer" in str(error):
                raise
        if time.monotonic() > deadline:
            raise LabError("Keycloak did not become ready (first start can take 1-2 minutes)")
        time.sleep(3)


def _request_admin_token(env, scope=None):
    form = {"grant_type": "password", "client_id": "admin-cli",
            "username": env["KC_BOOTSTRAP_ADMIN_USERNAME"], "password": env["KC_BOOTSTRAP_ADMIN_PASSWORD"]}
    if scope:
        form["scope"] = scope
    status, _, body, _ = http_call("POST", BASE_URL.rstrip("/") + "/realms/master/protocol/openid-connect/token",
                                   form=form)
    if status != 200:
        raise LabError(f"admin sign-in refused (HTTP {status}); was .env.keycloak changed after the first start?")
    return json.loads(body)["access_token"]


def token_summary(token):
    """Non-secret labels from a token (never the token): issuer, audience, client, scope, clock gap."""
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError):
        return "token unreadable"
    gap = int(time.time()) - int(claims.get("iat", 0))
    return (f"iss={claims.get('iss')} aud={claims.get('aud')} azp={claims.get('azp')} "
            f"scope={claims.get('scope')} seconds_since_issue={gap}")


def _admin_probe(token):
    url = BASE_URL.rstrip("/") + f"/admin/realms/{REALM}/users?max=1"
    status, headers, _, _ = http_call("GET", url, token=token)
    return status, headers.get("www-authenticate", "none")


class AdminSession:
    """Keycloak admin tokens live 60 seconds; renew well before that."""

    RENEW_AFTER = 30

    def __init__(self, env):
        self.env = env
        self._token = None
        self._issued = 0.0

    def token(self):
        if self._token is None or time.monotonic() - self._issued > self.RENEW_AFTER:
            self._token = admin_token(self.env)
            self._issued = time.monotonic()
        return self._token


def admin_token(env):
    """Admin token that the admin API accepts. Keycloak 26.8.2+ needs the kc-admin-api scope."""
    token = _request_admin_token(env)
    status, reason = _admin_probe(token)
    if status == 200:
        return token
    first = f"HTTP {status}; reason: {reason}; token: {token_summary(token)}"
    scoped = _request_admin_token(env, scope="kc-admin-api")
    status, reason = _admin_probe(scoped)
    if status == 200:
        print("note: admin API needed the kc-admin-api scope requested explicitly")
        return scoped
    raise LabError("admin API refused the admin token.\n  default request: " + first +
                   f"\n  with kc-admin-api: HTTP {status}; reason: {reason}; token: {token_summary(scoped)}")


def set_user_password(admin, username, password):
    base = BASE_URL.rstrip("/") + f"/admin/realms/{REALM}/users"
    token = admin.token()
    status, headers, body, _ = http_call("GET", f"{base}?{urlencode({'username': username, 'exact': 'true'})}",
                                         token=token)
    if status != 200:
        raise LabError(f"user lookup failed (HTTP {status}); reason: {headers.get('www-authenticate', 'none')}; "
                       f"token: {token_summary(token)}")
    users = json.loads(body)
    if len(users) != 1:
        raise LabError(f"user {username} not found in realm {REALM}")
    status, _, _, _ = http_call("PUT", f"{base}/{users[0]['id']}/reset-password", token=admin.token(),
                                json_body={"type": "password", "value": password, "temporary": False})
    if status != 204:
        raise LabError(f"password change for {username} refused (HTTP {status}); see the realm password policy")


def auth_url(state, challenge=None, redirect_uri=REDIRECT_URI):
    params = {"client_id": CLIENT_ID, "response_type": "code", "scope": "openid",
              "redirect_uri": redirect_uri, "state": state}
    if challenge:
        params.update(code_challenge=challenge, code_challenge_method="S256")
    return issuer() + "/protocol/openid-connect/auth?" + urlencode(params)


def sign_in(username, password, verifier_override=None):
    """The browser's Authorization Code + PKCE flow, done by hand. Returns the access token."""
    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(16)
    status, _, body, cookies = http_call("GET", auth_url(state, challenge))
    if status != 200:
        raise LabError(f"login page not shown (HTTP {status})")
    action = login_form_action(body.decode("utf-8", "replace"))
    status, headers, _, more = http_call("POST", action, cookies=cookies,
                                         form={"username": username, "password": password, "credentialId": ""})
    if status != 302:
        raise LabError(f"Keycloak refused the sign-in for {username} (HTTP {status})")
    code = code_from_redirect(headers.get("location"), state)
    status, _, body, _ = http_call("POST", issuer() + "/protocol/openid-connect/token", form={
        "grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT_URI,
        "client_id": CLIENT_ID, "code_verifier": verifier_override or verifier})
    if status != 200:
        raise LabError(f"code exchange refused (HTTP {status})")
    return json.loads(body)["access_token"]


def api_decision(token):
    """Run the API's own token check (auth.verify_soc_jwt) in Keycloak-only mode."""
    os.environ.update(SOC_AUTH_MODE="oidc", SOC_OIDC_ISSUER=issuer(), SOC_OIDC_CLIENT_ID=CLIENT_ID)
    os.environ.pop("SOC_OIDC_JWKS_URL", None)
    os.environ.pop("SOC_OIDC_AUDIENCE", None)
    import auth
    from fastapi import HTTPException

    try:
        return auth.verify_soc_jwt(token, expected_audience=auth.JWT_AUDIENCE).role
    except HTTPException:
        return None


# ---------------------------------------------------------------- commands

def run_check():
    env = read_env_file()
    results = []

    def record(name, passed, detail):
        results.append({"check": name, "result": "PASS" if passed else "FAIL", "detail": detail})

    started = time.monotonic()
    wait_until_ready()
    record("issuer", True, f"Keycloak ready, issuer {issuer()}")
    admin = AdminSession(env)

    for username, expected in EXPECTED.items():
        password = secrets.token_urlsafe(24)
        set_user_password(admin, username, password)
        token = sign_in(username, password)
        role = api_decision(token)
        wanted = expected or "refused"
        record(f"sign_in:{username}", role == expected, f"API decision {role or 'refused'}, expected {wanted}")

    # The browser flow must be the only way in, and only with PKCE and the exact address.
    status, _, _, _ = http_call("POST", issuer() + "/protocol/openid-connect/token", form={
        "grant_type": "password", "client_id": CLIENT_ID, "username": "analyst1", "password": "x" * 16})
    record("password_grant_disabled", status in (400, 401), f"HTTP {status}")

    status, headers, _, _ = http_call("GET", auth_url(secrets.token_urlsafe(8)))
    no_pkce_refused = status == 400 or (status == 302 and "error=" in headers.get("location", ""))
    record("pkce_required", no_pkce_refused, f"HTTP {status}")

    _, challenge = pkce_pair()
    status, headers, _, _ = http_call("GET", auth_url("s", challenge, redirect_uri="http://evil.example/cb"))
    record("redirect_locked", status == 400 and "evil" not in headers.get("location", ""), f"HTTP {status}")

    password = secrets.token_urlsafe(24)
    set_user_password(admin, "analyst1", password)
    try:
        sign_in("analyst1", password, verifier_override=pkce_pair()[0])
        record("pkce_verifier_checked", False, "a wrong verifier was accepted")
    except LabError as error:
        record("pkce_verifier_checked", "code exchange refused" in str(error), str(error))

    # Leave every test user with an unknown random password.
    for username in EXPECTED:
        set_user_password(admin, username, secrets.token_urlsafe(24))

    print(f"note: check took {time.monotonic() - started:.1f} seconds")
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description="Local Keycloak lab for the SOC dashboard sign-in")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init-env")
    sub.add_parser("check")
    setpw = sub.add_parser("set-password")
    setpw.add_argument("username", choices=sorted(EXPECTED))
    args = parser.parse_args(argv)

    try:
        require_local(BASE_URL)
        if args.command == "init-env":
            print(init_env())
            return 0
        if args.command == "set-password":
            first = getpass.getpass(f"New password for {args.username} (12+ characters): ")
            if len(first) < 12 or first != getpass.getpass("Type it again: "):
                raise LabError("passwords were shorter than 12 characters or did not match")
            wait_until_ready(30)
            set_user_password(AdminSession(read_env_file()), args.username, first)
            print(f"password set for {args.username} (not shown, not saved anywhere)")
            return 0
        results = run_check()
    except LabError as error:
        print("ERROR: " + str(error))
        return 2

    print(json.dumps(results, indent=2))
    failed = [r["check"] for r in results if r["result"] != "PASS"]
    if failed:
        print("RESULT: NOT CLEAN. Failed: " + ", ".join(failed))
        return 2
    print(f"RESULT: CLEAN. {len(results)} of {len(results)} checks passed. "
          "Test users now have unknown random passwords; use set-password before signing in.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
