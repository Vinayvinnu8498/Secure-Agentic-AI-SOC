import json

import pytest

import analyst_brief as ab
from evaluations.diagnostics import analyst_brief_eval as evaluation
from evaluations.diagnostics import brief_holdout_cases as holdout


def test_frozen_holdout_matches_its_digest_and_seed():
    assert holdout.check()
    data = json.loads(holdout.CASES.read_text(encoding="utf-8"))
    assert data["seed"] == holdout.SEED and len(data["cases"]) == holdout.COUNT
    assert data["corpus_role"] == "brief_holdout_implementer_generated"


def test_digest_ignores_windows_line_endings(tmp_path):
    lf = tmp_path / "lf.json"
    crlf = tmp_path / "crlf.json"
    lf.write_bytes(b'{\n  "a": 1\n}\n')
    crlf.write_bytes(b'{\r\n  "a": 1\r\n}\r\n')
    assert holdout.digest(lf) == holdout.digest(crlf)


def test_holdout_ids_do_not_overlap_dev_cases():
    dev = json.loads(evaluation.CASES.read_text(encoding="utf-8"))["cases"]
    held = json.loads(holdout.CASES.read_text(encoding="utf-8"))["cases"]
    assert not {c["id"] for c in dev} & {c["id"] for c in held}


def test_generator_refuses_to_overwrite_the_frozen_file(capsys):
    assert holdout.main([]) == 1
    assert "Refusing" in capsys.readouterr().out


def test_holdout_run_refuses_when_result_exists(tmp_path, monkeypatch, capsys):
    result = tmp_path / "brief_holdout_result.json"
    result.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(evaluation, "HOLDOUT_RESULT", result)
    monkeypatch.setattr(evaluation, "evaluate", lambda **_: pytest.fail("must not run"))
    assert evaluation.main(["--holdout"]) == 1
    assert "runs once" in capsys.readouterr().out


def test_holdout_run_refuses_changed_cases(monkeypatch, capsys):
    monkeypatch.setattr(holdout, "check", lambda: False)
    monkeypatch.setattr(evaluation, "evaluate", lambda **_: pytest.fail("must not run"))
    assert evaluation.main(["--holdout"]) == 1
    assert "changed" in capsys.readouterr().out


@pytest.mark.parametrize("extra", [["--fake"], ["--limit", "2"], ["--attempt", "1"], ["--out", "x.json"]])
def test_holdout_run_takes_no_shortcuts(extra, monkeypatch):
    monkeypatch.setattr(evaluation, "evaluate", lambda **_: pytest.fail("must not run"))
    assert evaluation.main(["--holdout", *extra]) == 2


def test_harness_runs_every_holdout_case_and_the_template_passes():
    result = evaluation.evaluate(fake=True, cases_path=holdout.CASES)
    rows = result["rows"]
    assert len(rows) == holdout.COUNT
    assert result["summary"]["cases_with_questions"] >= 5
    for row in rows:
        # The fake draft is valid by construction; anything rejected here is a checker/template bug.
        assert row["source"] == "model" and row["recheck_clean"], row


def test_uncited_gap_sentence_is_allowed_only_when_nothing_can_be_cited():
    empty = {"questions": [], "stop_reason": "policy_rejected", "coverage_limited": True, "unresolved": [],
             "out_of_scope": [], "open_questions": [], "settled_questions": [], "gap_questions": [],
             "conclusion_established": False}
    template = ab.template_brief(empty)
    assert [s["kind"] for s in template] == ["summary", "gap"] and ab.validate(template, empty) == []
    with_label = dict(empty, questions=[{"label": "Q1", "basis": "b", "state": "settled",
                                         "resolution": "counterpart_source_not_authorized", "uncertainty": "u",
                                         "limit": "l", "anchors": [], "hypotheses": []}],
                      settled_questions=["Q1"], gap_questions=["Q1"], out_of_scope=["Q1"])
    sentences = [{"kind": "summary", "text": "The case needs analyst review.", "cites": ["Q1"]},
                 {"kind": "gap", "text": "Some evidence was outside the authorized scope.", "cites": []}]
    assert "missing_citation" in ab.validate(sentences, with_label)
