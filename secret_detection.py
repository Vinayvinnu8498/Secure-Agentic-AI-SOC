"""Deterministic credential, key and encoded-secret detection (detector set soc-secrets-1).

Shared by model-facing privacy protection and the stored-data leakage scanner.
Detection never returns or logs the matched value; callers receive spans or
counts only.
"""

import base64
import binascii
import re
import unicodedata
from urllib.parse import unquote_to_bytes


DETECTOR_VERSION = "soc-secrets-1"
MAX_DECODE_DEPTH = 2
MAX_CANDIDATES = 512

# Direct, high-confidence secret formats.
DIRECT_PATTERNS = {
    "SOC_PRIVATE_KEY": re.compile(
        r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY-----"
        r"(?:[\s\S]{0,16384}?-----END (?:[A-Z0-9]+ ){0,3}PRIVATE KEY-----)?"),
    "SOC_CLOUD_CREDENTIAL": re.compile(
        r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"                      # AWS access key ID
        r"|\bgh[pousr]_[A-Za-z0-9]{36,255}\b"                 # GitHub token
        r"|\bgithub_pat_[A-Za-z0-9_]{22,255}\b"               # GitHub fine-grained PAT
        r"|\bxox[abprs]-[A-Za-z0-9-]{10,}"                    # Slack token
        r"|(?i:\bAccountKey=)[A-Za-z0-9+/]{40,}={0,2}"       # Azure storage key
        r"|(?i:[?&;]sig=)[A-Za-z0-9%+/]{20,}={0,2}"          # Azure SAS signature
        r"|\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}"                 # API secret keys
    ),
}

# Patterns that make decoded content a secret.
_DECODED_SECRET = re.compile(
    r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"
    r"|(?i:\bBearer[ \t]+[A-Za-z0-9._~+/=-]{8,})"
    r"|(?i:\b(?:password|passwd|pwd|api[_ -]?key|client[_ -]?secret|access[_ -]?token"
    r"|refresh[_ -]?token|secret)\b[\"']?\s*[:=]\s*\S{4,})"
)

_BASE64 = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/_=-])")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){16,}(?![0-9A-Fa-f])")
_PERCENT = re.compile(r"(?:[^\s%]*%[0-9A-Fa-f]{2}){3,}[^\s%]*")

_INVISIBLE = {"Cf", "Co", "Cs"}


def normalize_for_detection(text):
    """NFKC fold and remove invisible format characters (zero-width, bidi controls)."""
    folded = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in folded if unicodedata.category(ch) not in _INVISIBLE)


def _printable_text(raw):
    if len(raw) < 8:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
    return text if printable / len(text) >= 0.95 else None


def _decode_candidates(value):
    decoded = []
    compact = value.rstrip("=")
    if _HEX.fullmatch(value):
        try:
            decoded.append(binascii.unhexlify(value))
        except (binascii.Error, ValueError):
            pass
    padded = compact + "=" * (-len(compact) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded.append(decoder(padded.encode("ascii"), validate=False)
                           if decoder is base64.b64decode else decoder(padded.encode("ascii")))
        except (binascii.Error, ValueError):
            continue
    if "%" in value:
        decoded.append(unquote_to_bytes(value))
    return [text for text in (_printable_text(item) for item in decoded) if text is not None]


def _contains_secret(text, depth):
    if _DECODED_SECRET.search(text) or any(p.search(text) for p in DIRECT_PATTERNS.values()):
        return True
    if depth >= MAX_DECODE_DEPTH:
        return False
    return any(_contains_secret(inner, depth + 1)
               for match in _iter_encoded(text)
               for inner in _decode_candidates(match.group(0)))


def _iter_encoded(text):
    seen = 0
    for pattern in (_HEX, _BASE64, _PERCENT):
        for match in pattern.finditer(text):
            seen += 1
            if seen > MAX_CANDIDATES:
                return
            yield match


def find_secrets(text):
    """Return sorted, non-overlapping (entity_type, start, end) spans. Never values."""
    if not isinstance(text, str) or not text:
        return []
    spans = []
    for entity, pattern in DIRECT_PATTERNS.items():
        spans.extend((entity, m.start(), m.end()) for m in pattern.finditer(text))
    for match in _iter_encoded(text):
        if any(_contains_secret(inner, 1) for inner in _decode_candidates(match.group(0))):
            spans.append(("SOC_ENCODED_SECRET", match.start(), match.end()))
    spans.sort(key=lambda item: (item[1], -(item[2] - item[1])))
    result, end = [], -1
    for item in spans:
        if item[1] >= end:
            result.append(item)
            end = item[2]
    return result


# Categories used by the storage scanner (counts only).
_PLAIN_CREDENTIAL = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|(?i:\bBearer[ \t]+[A-Za-z0-9._~+/=-]{16,})"
    r"|(?i:\b(?:password|passwd|client[_ -]?secret|api[_ -]?key)\b[\"']?\s*[:=]\s*[\"']?[^\s\"',;}{]{6,})"
)
_EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}\b")
_IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")


_SUBTYPES = (
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("bearer", re.compile(r"(?i:\bBearer[ \t]+[A-Za-z0-9._~+/=-]{16,})")),
    ("assignment", re.compile(r"(?i:\b(?:password|passwd|client[_ -]?secret|api[_ -]?key)\b[\"']?\s*[:=]\s*[\"']?[^\s\"',;}{]{6,})")),
)


_ASSIGNED_VALUE = re.compile(r"[:=]\s*[\"']?(.*)$", re.S)
_PLACEHOLDER = re.compile(r"(?i)^(?:[*x#.\-_]{4,}|<[^<>]{1,40}>|\{\{?[^{}]{1,40}\}?\}|\$\{[^{}]{1,40}\}"
                          r"|%[A-Z0-9_]{1,40}%|(?:your|my|the)[_-]?[a-z_-]{0,30}|placeholder|changeme_placeholder)$")


def value_shape(subtype, matched):
    """redaction_marker, placeholder or value: lets scanners ignore already-protected text."""
    value = matched
    if subtype == "assignment":
        found = _ASSIGNED_VALUE.search(matched)
        value = found.group(1).strip("\"' ") if found else matched
    if "REDACTED" in value.upper():
        return "redaction_marker"
    if _PLACEHOLDER.match(value):
        return "placeholder"
    return "value"


def credential_matches(text):
    """(subtype, matched_text) pairs for local breakdown hashing only. Never print the text."""
    normalized = normalize_for_detection(text)
    found = [(name, m.group(0)) for name, pattern in _SUBTYPES for m in pattern.finditer(normalized)]
    kind = {"SOC_PRIVATE_KEY": "private_key", "SOC_CLOUD_CREDENTIAL": "cloud", "SOC_ENCODED_SECRET": "encoded"}
    found.extend((kind[entity], normalized[start:end]) for entity, start, end in find_secrets(normalized))
    return found


def personal_matches(text):
    normalized = normalize_for_detection(text)
    return ([("email_address", m) for m in _EMAIL.findall(normalized)]
            + [("ipv4_address", m) for m in _IPV4.findall(normalized) if not m.startswith(("0.", "127."))])


def classify_for_storage(text):
    """Counts per category for stored-data scanning: credential, email_address, ipv4_address."""
    normalized = normalize_for_detection(text)
    counts = {}
    credentials = len(find_secrets(normalized)) + sum(
        value_shape("assignment", m.group(0)) == "value" for m in _PLAIN_CREDENTIAL.finditer(normalized))
    if credentials:
        counts["credential"] = credentials
    emails = len(_EMAIL.findall(normalized))
    if emails:
        counts["email_address"] = emails
    addresses = [ip for ip in _IPV4.findall(normalized) if not ip.startswith(("0.", "127."))]
    if addresses:
        counts["ipv4_address"] = len(addresses)
    return counts
