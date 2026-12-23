"""GitHub CI runs #19 and #25 (2026-12-22): random IDs and timestamps were read as phone numbers.

About 1 in 750 random case IDs (e.g. 03023679-e489-...) and about 1 in 7 microsecond timestamps tripped the
privacy recognizer; admission then refused legitimate evidence. Only exact, system-generated formats under fixed
structural keys pass through unscanned; everything else is still scanned.
"""
import asyncio
from uuid import UUID

import pytest

import microsoft_runtime
import test_microsoft_runtime
from llm_client import _protect_alert_data
from test_microsoft_runtime import ACTOR, END, START, environment  # noqa: F401

BAD_ID = "03023679-e489-4b85-89ff-98e6e308f67d"
BAD_TIME = "2026-12-22T00:20:06.984769+00:00"


def test_known_bad_values_really_trip_the_recognizer():
    # Guards the test itself: if the recognizer changes, these values must be re-chosen.
    assert _protect_alert_data({"note": BAD_ID}) != {"note": BAD_ID}
    assert _protect_alert_data({"note": BAD_TIME}) != {"note": BAD_TIME}


@pytest.mark.parametrize("key", ["case_id", "thread_id", "investigation_id"])
def test_canonical_uuid4_under_structural_key_is_kept(key):
    assert _protect_alert_data({key: BAD_ID}) == {key: BAD_ID}


@pytest.mark.parametrize("key", ["event_time", "ingested_at", "acquired_at"])
def test_iso_timestamp_under_structural_key_is_kept(key):
    assert _protect_alert_data({key: BAD_TIME}) == {key: BAD_TIME}


@pytest.mark.parametrize("data", [
    {"case_id": "analyst.one@contoso.com"},
    {"case_id": BAD_ID.upper()},
    {"case_id": BAD_ID + " call 555 0100 123"},
    {"case_id": "03023679-e489-1b85-89ff-98e6e308f67d"},
    {"thread_id": "Call me at 555-201-3344"},
    {"ingested_at": BAD_TIME + " analyst.one@contoso.com"},
    {"event_time": "call 555 0100 123"},
])
def test_anything_else_under_those_keys_is_still_scanned(data):
    # Values chosen because the default policy does redact them under a neutral key (checked 2026-12-22).
    assert _protect_alert_data(data) != data


@pytest.fixture
def bad_thread_id(monkeypatch):
    monkeypatch.setattr(test_microsoft_runtime, "uuid4", lambda: UUID(BAD_ID))


def test_live_retrieval_with_unlucky_case_id_is_admitted(bad_thread_id, environment, monkeypatch):  # noqa: F811
    monkeypatch.setenv("SOC_CORRELATION_KEY", bytes(range(32)).hex())
    case = environment["thread_id"]
    assert case == BAD_ID
    gateway = microsoft_runtime.build_microsoft_gateway(ACTOR, case)
    payload = asyncio.run(gateway.retrieve(
        ACTOR, case_id=case, capability="entra_signins", start=START, end=END, limit=5,
    ))
    assert payload["qualified_evidence"]["case_id"] == BAD_ID
