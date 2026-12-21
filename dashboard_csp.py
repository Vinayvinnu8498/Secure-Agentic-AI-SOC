"""P8 step 2: Content-Security-Policy for the dashboard.

The page's one inline script and one style block are allowed by their SHA-256
fingerprints, computed from the file being served; nothing else may run. Hashes
are taken over the text as the browser sees it: the HTML parser turns CRLF into
LF before hashing, so a Windows checkout must be normalised the same way.
"""

import base64
import hashlib
import re
from urllib.parse import urlsplit

_BLOCK = {"script": re.compile(r"<script>(.*?)</script>", re.S), "style": re.compile(r"<style>(.*?)</style>", re.S)}


def _browser_text(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def block_hash(html: str, kind: str) -> str:
    blocks = _BLOCK[kind].findall(html)
    if len(blocks) != 1:
        raise ValueError(f"dashboard must contain exactly one inline <{kind}> block")
    digest = hashlib.sha256(_browser_text(blocks[0]).encode("utf-8")).digest()
    return "'sha256-" + base64.b64encode(digest).decode("ascii") + "'"


def _origin(url: str) -> str | None:
    parts = urlsplit(url or "")
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    return f"{parts.scheme}://{parts.netloc}"


def build_policy(html: str, auth_config: dict) -> str:
    connect = ["'self'"]
    oidc = auth_config.get("oidc") if isinstance(auth_config, dict) else None
    if isinstance(oidc, dict):
        origin = _origin(oidc.get("token_endpoint"))
        if origin and origin not in connect:
            connect.append(origin)      # the page exchanges and renews Keycloak tokens here
    return "; ".join([
        "default-src 'none'",
        "script-src " + block_hash(html, "script"),
        "style-src " + block_hash(html, "style"),
        "connect-src " + " ".join(connect),
        "img-src 'self'",
        "form-action 'self'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
        "object-src 'none'",
    ])


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",       # the sign-in code is briefly in the address bar on return
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}
