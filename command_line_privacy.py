"""P9 step 3a: mask a Windows command line before any model sees it (plan: docs/P9_COMMAND_LINE_PLAN.md).

Replaced with typed placeholders, numbered per command line (the same value gets the same placeholder):
  [SECRET_n]  secrets found by secret_detection, and values after password-style arguments
  [USER_n]    account names (/user:, -u, -UserName incl. DOMAIN\\user, user@domain, C:\\Users\\<name>)
  [HOST_n]    host names in UNC paths and URLs
  [IP_n]      IPv4 and IPv6 addresses
  [SID_n]     Windows security identifiers

Kept on purpose, because they are the detection signal: executable names, flags, URL schemes, paths and file
extensions after the host, registry keys, and encoded payloads that contain no secret.

Masking is not an injection defence; the prompt-injection gate runs separately.
"""
import ipaddress
import re

from secret_detection import find_secrets

MAX_LENGTH = 1000
GENERIC_PROFILES = frozenset({"public", "default", "all users", "default user"})

_QUOTED_OR_WORD = r'(?:"[^"]*"|\'[^\']*\'|[^\s"\']+)'

# Values after password-style arguments: -Password x, /password:x, --password=x, -pwd x.
_PASSWORD_ARG = re.compile(
    r'(?i)(?<![\w-])(?:--?password|/password|-pass|-pwd|/pwd)(?:[:=]|\s+)(?P<v>' + _QUOTED_OR_WORD + r')'
)
# Short -p / /p only means a password when the same line names a user (psexec -u x -p y, /u:x /p:y);
# elsewhere (xcopy /p, findstr /p) it is an ordinary flag and its next word is kept.
_SHORT_PASSWORD_ARG = re.compile(r'(?i)(?<![\w-])(?:-p|/p)(?:[:=]|\s+)(?P<v>' + _QUOTED_OR_WORD + r')')
# ConvertTo-SecureString "value" -AsPlainText
_SECURE_STRING = re.compile(
    r'(?i)ConvertTo-SecureString\s+(?:-String\s+)?(?P<v>"[^"]*"|\'[^\']*\')\s+-AsPlainText'
)
# net user NAME PASSWORD [/add]  and  net use ... /user:X PASSWORD
_NET_USER = re.compile(r'(?i)\bnet1?(?:\.exe)?\s+user\s+(?P<u>' + _QUOTED_OR_WORD + r')\s+(?P<v>(?!/)\S+)')
_NET_USE_PASSWORD = re.compile(r'(?i)\bnet1?(?:\.exe)?\s+use\b.*?/user:\S+\s+(?P<v>(?!/)\S+)')

_USER_ARG = re.compile(
    r'(?i)(?<![\w/:-])(?:/user|/u|-u|-user|-username|--user|--username)(?:[:=]|\s+)(?P<v>' + _QUOTED_OR_WORD + r')'
)
_UPN = re.compile(r'(?<![\w.@:/-])(?P<v>[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)')
_PROFILE_PATH = re.compile(r'(?i)(?P<pre>[A-Z]:\\Users\\)(?P<v>[^\\/"\'\s]+)')
_UNC_HOST = re.compile(r'(?<![\w\\])\\\\(?P<v>[A-Za-z0-9][A-Za-z0-9.-]*)(?=\\|\s|"|\'|$)')
_URL_HOST = re.compile(
    r'(?i)\b(?P<scheme>[a-z][a-z0-9+.-]*://)(?:(?P<user>[^:@/\s"\']+)(?::(?P<pw>[^@/\s"\']*))?@)?'
    r'(?P<v>\[[0-9a-f:]+\]|[^:/\s"\'?#@]+)'
)
_IPV4 = re.compile(r'(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.])')
_IPV6_CANDIDATE = re.compile(r'(?<![0-9A-Fa-f])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:]*(?![0-9A-Fa-f])')
_SID = re.compile(r'(?i)\bS-1-5-21(?:-\d+){3,4}\b')


class CommandLineMaskingError(ValueError):
    pass


def _strip_quotes(value):
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def mask_command_line(text):
    """Return (masked_text, counts). Raise CommandLineMaskingError for unusable input."""
    if not isinstance(text, str) or not text.strip():
        raise CommandLineMaskingError("Empty command line")
    if len(text) > MAX_LENGTH:
        raise CommandLineMaskingError("Command line too long")
    if any(ord(ch) < 32 and ch not in "\t" for ch in text):
        raise CommandLineMaskingError("Control characters in command line")

    spans = []  # (start, end, kind, value)

    def add(kind, start, end):
        value = text[start:end]
        if value:
            spans.append((start, end, kind, value))

    for _, start, end in find_secrets(text):
        add("SECRET", start, end)
    password_patterns = [_PASSWORD_ARG, _SECURE_STRING, _NET_USE_PASSWORD]
    if _USER_ARG.search(text):
        password_patterns.append(_SHORT_PASSWORD_ARG)
    for pattern in password_patterns:
        for m in pattern.finditer(text):
            inner = _strip_quotes(m.group("v"))
            offset = m.start("v") + (1 if inner != m.group("v") else 0)
            add("SECRET", offset, offset + len(inner))
    for m in _NET_USER.finditer(text):
        add("USER", m.start("u"), m.end("u"))
        add("SECRET", m.start("v"), m.end("v"))
    for m in _USER_ARG.finditer(text):
        value = m.group("v")
        inner = _strip_quotes(value)
        offset = m.start("v") + (1 if inner != value else 0)
        if "\\" in inner:  # DOMAIN\user: keep the domain shape, mask the account
            offset += inner.index("\\") + 1
            inner = inner.split("\\", 1)[1]
        add("USER", offset, offset + len(inner))
    for m in _UPN.finditer(text):
        add("USER", m.start("v"), m.end("v"))
    for m in _PROFILE_PATH.finditer(text):
        if m.group("v").lower() not in GENERIC_PROFILES:
            add("USER", m.start("v"), m.end("v"))
    for m in _UNC_HOST.finditer(text):
        kind = "IP" if _IPV4.fullmatch(m.group("v")) else "HOST"
        add(kind, m.start("v"), m.end("v"))
    for m in _URL_HOST.finditer(text):
        if m.group("user"):
            add("USER", m.start("user"), m.end("user"))
        if m.group("pw"):
            add("SECRET", m.start("pw"), m.end("pw"))
        host = m.group("v")
        kind = "IP" if _IPV4.fullmatch(host) or host.startswith("[") else "HOST"
        add(kind, m.start("v"), m.end("v"))
    for pattern, kind in ((_IPV4, "IP"), (_SID, "SID")):
        for m in pattern.finditer(text):
            add(kind, m.start(), m.end())
    for m in _IPV6_CANDIDATE.finditer(text):
        candidate, start = m.group(0), m.start()
        for trim in (0, 1):
            try:
                ipaddress.IPv6Address(candidate[trim:])
            except ValueError:
                continue
            add("IP", start + trim, m.end())
            break

    # Longest span wins on overlap; earlier start first.
    spans.sort(key=lambda s: (s[0], -(s[1] - s[0])))
    chosen, last_end = [], -1
    for span in spans:
        if span[0] >= last_end:
            chosen.append(span)
            last_end = span[1]

    numbers, counts, out, cursor = {}, {}, [], 0
    for start, end, kind, value in chosen:
        key = (kind, value.lower())
        if key not in numbers:
            counts[kind] = counts.get(kind, 0) + 1
            numbers[key] = counts[kind]
        out.append(text[cursor:start])
        out.append(f"[{kind}_{numbers[key]}]")
        cursor = end
    out.append(text[cursor:])
    return "".join(out), counts
