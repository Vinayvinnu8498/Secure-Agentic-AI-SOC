"""Optional authentication of a reconciled terminal report and review decision."""

import hmac
import os
import re

from adaptive_claim_contract import digest


VERSION = "soc-adaptive-report-hmac-sha256-v1"
_HASH = re.compile(r"[a-f0-9]{64}")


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


def checkpoint_integrity_update(state, *, report, review=None):
    key = _key()
    if key is None:
        return {}
    return {"synthesis_seal": {"version": VERSION, "tag": _tag(key, state, report, review)}}


def verify_checkpoint_integrity(state, *, report, review):
    key = _key()
    if key is None:
        if "synthesis_seal" in state:
            raise ValueError("Checkpoint seal cannot be verified without its configured key")
        return
    seal = state.get("synthesis_seal")
    if (type(seal) is not dict or set(seal) != {"version", "tag"} or seal["version"] != VERSION
            or type(seal["tag"]) is not str or not _HASH.fullmatch(seal["tag"])
            or not hmac.compare_digest(seal["tag"], _tag(key, state, report, review))):
        raise ValueError("Checkpoint seal verification failed")
