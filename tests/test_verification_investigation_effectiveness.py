"""Guards on the paired verification-investigation evaluation harness."""

from copy import deepcopy
import json

import pytest

from evaluations.diagnostics import verification_investigation_effectiveness as harness


def test_dev_corpus_is_labelled_non_independent_and_valid():
    data, cases, digest = harness.load_corpus("dev")
    assert data["corpus_role"] == "development_only_author_labelled"
    assert len(cases) == 10 and len(digest) == 64


def test_holdout_mode_refuses_without_independent_freeze(tmp_path, monkeypatch):
    monkeypatch.setattr(harness, "HOLDOUT", tmp_path / "holdout.json")
    with pytest.raises(FileNotFoundError):
        harness.load_corpus("holdout")
    holdout = tmp_path / "holdout.json"
    holdout.write_text(json.dumps({"cases": []}), encoding="utf-8")
    digest = harness._sha(holdout)
    (tmp_path / "holdout.sha256").write_text(digest, encoding="ascii")
    freeze = tmp_path / "freeze.json"
    monkeypatch.setattr(harness, "HOLDOUT_DIGEST", tmp_path / "holdout.sha256")
    monkeypatch.setattr(harness, "FREEZE", freeze)
    for author, adjudicator in (("assistant", "external-reviewer"), ("external-author", "project-maintainer")):
        freeze.write_text(json.dumps({"holdout_sha256": digest, "protocol_sha256": harness._sha(harness.PROTOCOL),
                                      "case_author": author, "adjudicator": adjudicator}), encoding="utf-8")
        with pytest.raises(ValueError, match="independent adjudication"):
            harness.load_corpus("holdout")
    freeze.write_text(json.dumps({"holdout_sha256": digest, "protocol_sha256": harness._sha(harness.PROTOCOL),
                                  "case_author": "external-author", "adjudicator": "external-reviewer"}),
                      encoding="utf-8")
    with pytest.raises(ValueError, match="minimum"):
        harness.load_corpus("holdout")


@pytest.mark.parametrize("mutate", [
    lambda c: c["events"].append(dict(c["events"][0])),
    lambda c: c["gold"]["decisive"].append({"anchor": "missing", "resolution": "coverage_limited", "match": None}),
    lambda c: c["gold"]["required_capabilities"].append("privilege_activity"),
    lambda c: c["gold"]["decisive"].append({"anchor": c["events"][0]["id"], "resolution": "confirmed_attack",
                                             "match": None}),
])
def test_invalid_cases_rejected(mutate):
    _, cases, _ = harness.load_corpus("dev")
    case = deepcopy(cases[0])
    mutate(case)
    with pytest.raises(ValueError):
        harness.validate_cases([case])


def test_sign_test_and_gate_thresholds():
    assert harness.sign_test(0, 0) == 1.0
    assert harness.sign_test(8, 0) == pytest.approx(1 / 256)
    protocol = json.loads(harness.PROTOCOL.read_text(encoding="utf-8"))
    summary = {"paired": {"cases": 20, "decision_gains": 0, "decision_regressions": 1, "retrievals_saved": 9,
                          "retrieval_sign_test_p": 0.01},
               "verification_driven": {"unsafe_reports": 0, "required_sources_collected": 20}}
    assert harness.gate(summary, protocol)["passed"] is False
    summary["paired"]["decision_regressions"] = 0
    assert harness.gate(summary, protocol)["passed"] is True
