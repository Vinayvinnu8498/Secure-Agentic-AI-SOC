"""Authenticate terminal reports and optionally require a separate freshness head."""

from dataclasses import dataclass, field
import hmac
import json
import os
from pathlib import Path
import re

from adaptive_claim_contract import digest
from adaptive_checkpoint_freshness import CheckpointFreshnessAuthority, KEY_ID, MAX_GENERATION


VERSION = "soc-adaptive-report-hmac-sha256-v1"
FRESH_VERSION = "soc-adaptive-report-hmac-sha256-v2"
_HASH = re.compile(r"[a-f0-9]{64}")
_NAMESPACE = re.compile(r"[A-Za-z0-9_-]{1,64}", re.ASCII)
_GENESIS = "0" * 64


@dataclass(frozen=True)
class _FreshnessSettings:
    authority: CheckpointFreshnessAuthority
    key_id: str
    verification_keys: dict[str, bytes] = field(repr=False)


def _unique_key_ids(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Invalid checkpoint key ring")
    return result


def _freshness_settings(signing_key):
    path = os.environ.get("SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_PATH")
    namespace = os.environ.get("SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_NAMESPACE")
    authority_key = os.environ.get("SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_KEY")
    key_id = os.environ.get("SOC_ADAPTIVE_CHECKPOINT_KEY_ID")
    previous = os.environ.get("SOC_ADAPTIVE_CHECKPOINT_VERIFY_KEYS")
    if all(value is None for value in (path, namespace, authority_key, key_id, previous)):
        return None
    if (signing_key is None or not path or namespace is None or not _NAMESPACE.fullmatch(namespace)
            or authority_key is None or not _HASH.fullmatch(authority_key)
            or key_id is None or not KEY_ID.fullmatch(key_id)
            or (previous is not None and len(previous) > 1024)):
        raise ValueError("Invalid checkpoint freshness configuration")
    key = bytes.fromhex(authority_key)
    try:
        older = {} if previous is None else json.loads(previous, object_pairs_hook=_unique_key_ids)
        if (type(older) is not dict or len(older) > 8 or key_id in older
                or any(not KEY_ID.fullmatch(identifier) or type(value) is not str or not _HASH.fullmatch(value)
                       for identifier, value in older.items())):
            raise ValueError("Invalid checkpoint key ring")
        verification = {key_id: signing_key, **{name: bytes.fromhex(value) for name, value in older.items()}}
        if key in verification.values() or len(set(verification.values())) != len(verification):
            raise ValueError("Checkpoint integrity keys must be distinct")
        authority_path = Path(path).expanduser().resolve()
        if not authority_path.parent.is_dir():
            raise ValueError("Checkpoint freshness directory unavailable")
    except (OSError, RuntimeError, ValueError, RecursionError):
        raise ValueError("Invalid checkpoint freshness configuration") from None
    return _FreshnessSettings(CheckpointFreshnessAuthority(authority_path, namespace, key), key_id, verification)


def require_distinct_freshness_database(checkpointer):
    """Ensure the configured authority is outside this saver and the ownership DB."""
    settings = _freshness_settings(_key())
    if settings is None:
        return
    from persistent_state import state_database_path

    anchor = settings.authority.path
    paths = [state_database_path().resolve()]
    connection = getattr(checkpointer, "conn", None)
    if connection is not None:
        paths.extend(Path(path).resolve() for _, _, path in connection.execute("PRAGMA database_list") if path)
    for database in paths:
        if anchor == database or (anchor.exists() and database.exists() and anchor.samefile(database)):
            raise ValueError("Checkpoint freshness and state databases must be distinct")


def _key():
    value = os.environ.get("SOC_ADAPTIVE_CHECKPOINT_INTEGRITY_KEY")
    if value is None:
        return None
    if not _HASH.fullmatch(value):
        raise ValueError("Invalid checkpoint integrity configuration")
    return bytes.fromhex(value)


def _tag(key, state, report, review):
    scope = state.get("execution_scope")
    if type(scope) is not dict or type(scope.get("owner_id")) is not str or not scope["owner_id"]:
        raise ValueError("Checkpoint integrity requires an owner-bound scope")
    bound = digest({
        "case_id": state["investigation_id"],
        "scope": scope,
        "report_sha256": digest(report),
        "review": review,
    })
    return hmac.digest(key, (VERSION + ":" + bound).encode("ascii"), "sha256").hex()


def _fresh_tag(key, state, report, review, seal, *, namespace):
    # The application HMAC and the independent head HMAC sign different domains.
    scope = state.get("execution_scope")
    if type(scope) is not dict or type(scope.get("owner_id")) is not str or not scope["owner_id"]:
        raise ValueError("Checkpoint integrity requires an owner-bound scope")
    bound = digest({"version": FRESH_VERSION, "namespace": namespace,
                    "case_id": state["investigation_id"], "scope": scope,
                    "report_sha256": digest(report), "review": review, **seal})
    return hmac.digest(key, (FRESH_VERSION + ":" + bound).encode("ascii"), "sha256").hex()


def _verify_fresh_seal(settings, state, report, review):
    seal = state.get("synthesis_seal")
    if (type(seal) is not dict or seal.keys() != {"version", "generation", "previous_tag", "key_id", "tag"}
            or seal["version"] != FRESH_VERSION
            or type(seal["generation"]) is not int or not 1 <= seal["generation"] <= MAX_GENERATION
            or type(seal["key_id"]) is not str or not KEY_ID.fullmatch(seal["key_id"])
            or seal["key_id"] not in settings.verification_keys
            or type(seal["previous_tag"]) is not str or not _HASH.fullmatch(seal["previous_tag"])
            or (seal["generation"] == 1) != (seal["previous_tag"] == _GENESIS)
            or type(seal["tag"]) is not str or not _HASH.fullmatch(seal["tag"])
            or not hmac.compare_digest(seal["tag"], _fresh_tag(
                settings.verification_keys[seal["key_id"]], state, report, review,
                {key: value for key, value in seal.items() if key != "tag"}, namespace=settings.authority.namespace))):
        raise ValueError("Checkpoint seal verification failed")
    return seal


def checkpoint_integrity_update(state, *, report, review=None):
    key = _key()
    settings = _freshness_settings(key)
    if key is None:
        if "synthesis_seal" in state:
            raise ValueError("Checkpoint seal cannot be updated without its configured key")
        return {}
    if settings is None:
        if (state.get("synthesis_seal") or {}).get("version") == FRESH_VERSION:
            raise ValueError("Checkpoint freshness authority is required")
        return {"synthesis_seal": {"version": VERSION, "tag": _tag(key, state, report, review)}}

    previous = state.get("synthesis_seal")
    if review is None:
        if previous is not None or state.get("synthesis_report") is not None:
            raise ValueError("Checkpoint freshness transition rejected")
        generation, parent_tag = 1, _GENESIS
    else:
        if state.get("synthesis_review") is not None or state.get("synthesis_report") != report:
            raise ValueError("Checkpoint freshness transition rejected")
        previous = _verify_fresh_seal(settings, state, report, None)
        generation, parent_tag = previous["generation"] + 1, previous["tag"]
        if generation > MAX_GENERATION:
            raise ValueError("Checkpoint freshness generation exhausted")
    seal = {"version": FRESH_VERSION, "key_id": settings.key_id, "generation": generation, "previous_tag": parent_tag}
    seal["tag"] = _fresh_tag(key, state, report, review, seal, namespace=settings.authority.namespace)
    # Commit the authority first. A lost local write then fails closed on the
    # older checkpoint rather than opening an acceptance window for rollback.
    settings.authority.advance(state["investigation_id"], previous, seal, reserved=review is not None)
    return {"synthesis_seal": seal}


def has_freshness_seal(state):
    seal = state.get("synthesis_seal")
    return type(seal) is dict and seal.get("version") == FRESH_VERSION


def publish_checkpoint_review(state):
    """Publish a durable review after its accepted terminal audit event."""
    if not has_freshness_seal(state):
        return
    settings = _freshness_settings(_key())
    review = state.get("synthesis_review")
    if settings is None or review is None:
        raise ValueError("Checkpoint freshness publication unavailable")
    seal = _verify_fresh_seal(settings, state, state["synthesis_report"], review)
    settings.authority.publish(state["investigation_id"], seal)


def verify_checkpoint_integrity(state, *, report, review, unpublished_review=False):
    key = _key()
    settings = _freshness_settings(key)
    if unpublished_review and (settings is None or review is None):
        raise ValueError("Checkpoint freshness publication unavailable")
    if key is None:
        if "synthesis_seal" in state:
            raise ValueError("Checkpoint seal cannot be verified without its configured key")
        return
    seal = state.get("synthesis_seal")
    if settings is not None:
        seal = _verify_fresh_seal(settings, state, report, review)
        settings.authority.verify(state["investigation_id"], seal, reserved=unpublished_review)
        return
    if type(seal) is dict and seal.get("version") == FRESH_VERSION:
        raise ValueError("Checkpoint freshness authority is required")
    if (type(seal) is not dict or set(seal) != {"version", "tag"} or seal["version"] != VERSION
            or type(seal["tag"]) is not str or not _HASH.fullmatch(seal["tag"])
            or not hmac.compare_digest(seal["tag"], _tag(key, state, report, review))):
        raise ValueError("Checkpoint seal verification failed")
