"""Analyst study remote kit: selection, packets, collection, blinded judging."""

import copy
import json

import pytest

from evaluations.analyst_study import analyst_study as study_tool
from evaluations.analyst_study import session_kit as kit
from evaluations.diagnostics import analyst_brief_eval

DEV = json.loads(analyst_brief_eval.CASES.read_text(encoding="utf-8"))


def holdout():
    data = copy.deepcopy(DEV)
    for case in data["cases"]:
        case["gold"]["disposition"] = "needs_more_evidence"
        case["gold"]["disposition_reason"] = "fixture"
    data["corpus_role"] = "independent_holdout"
    return data


def payload(html):
    raw = html.split('<script id="data" type="application/json">')[1].split("</script>")[0]
    return json.loads(raw.replace("<\\/", "</"))


@pytest.fixture(scope="module")
def built():
    data = holdout()
    selection = {"cases": {"C01": data["cases"][0]["id"], "C02": data["cases"][4]["id"],
                           "C03": data["cases"][9]["id"]}}
    study = study_tool.make_design(6, ["C01", "C02", "C03"])
    return data, selection, study, kit.build_packets(study, selection, data)


def test_selection_is_seeded_stratified_and_needs_gold_dispositions():
    data = holdout()
    first, second = kit.select_cases(data), kit.select_cases(data)
    assert first == second and len(first["cases"]) == 6
    chosen = {case["id"]: case for case in data["cases"] if case["id"] in first["cases"].values()}
    assert sum(bool(c["gold"]["decisive"]) for c in chosen.values()) >= 4
    del data["cases"][0]["gold"]["disposition"]
    with pytest.raises(ValueError, match="gold.disposition"):
        kit.select_cases(data)


def test_each_analyst_page_holds_only_their_sessions_and_no_gold(built):
    data, selection, study, pages = built
    for analyst, html in pages.items():
        content = payload(html)
        assert content["analyst"] == analyst and not content["trial"]
        assert [(s["case"], s["arm"], s["position"]) for s in content["sessions"]] == \
            [(s["case"], s["arm"], s["position"]) for s in study["schedule"][analyst]]
        text = json.dumps(content)
        assert "gold" not in text and "disposition_reason" not in text
        assert not any(case["id"] in text for case in data["cases"])    # holdout ids never shown


def test_every_arm_sees_the_same_evidence_and_only_assisted_arms_get_a_report(built):
    _, _, _, pages = built
    evidence = {}
    for html in pages.values():
        for session in payload(html)["sessions"]:
            evidence.setdefault(session["case"], []).append(json.dumps(session["evidence"], sort_keys=True))
            assert ("report" in session) == (session["arm"] != "manual")
            if session["arm"] == "verification_driven":
                assert "stop_explanation" in session["report"]
    assert all(len(set(views)) == 1 for views in evidence.values())


def test_reports_use_neutral_labels_not_internal_evidence_ids(built):
    _, _, _, pages = built
    text = json.dumps([payload(html) for html in pages.values()])
    assert "E3-" not in text and "ENT1-" not in text and "unlisted record" not in text


def test_disabled_native_links_hide_instance_keys():
    case = next(c for c in DEV["cases"] if not c["native_process_links"])
    rows = [r for r in kit.evidence_view(case)["records"] if "process_instance_key" in r]
    assert rows and {r["process_instance_key"] for r in rows} == {"(source does not report keys)"}


def test_failed_and_unauthorized_sources_are_shown_and_their_records_withheld():
    case = copy.deepcopy(DEV["cases"][0])
    case["fail_operations"] = ["defender_network_events"]
    view = kit.evidence_view(case)
    status = {s["source"]: s["status"] for s in view["sources"]}
    assert status["Defender network events"] == "query failed"
    assert status["Defender file events"] == "not authorized"
    assert not any(r["source"] == "Defender network events" for r in view["records"])


def _answers(study):
    files = []
    for analyst, sessions in study["schedule"].items():
        files.append({"analyst": analyst, "trial": False, "observations": [
            {"analyst": analyst, "case": s["case"], "arm": s["arm"], "position": s["position"],
             "disposition": "monitor", "cited_evidence_ids": ["R01"], "active_seconds": 300 + 10 * s["position"],
             "overrides": 0, "rework": False, "confidence": 3,
             "workload": {"mental": 40, "temporal": 40, "effort": 40, "frustration": 40}} for s in sessions]})
    return files


def test_full_pipeline_collects_judges_blind_and_analyses(built, tmp_path):
    data, selection, study, _ = built
    paths = []
    for index, answers in enumerate(_answers(study)):
        path = tmp_path / f"answers-{index}.json"
        path.write_text(json.dumps(answers), encoding="utf-8")
        paths.append(path)
    merged, problems = kit.collect(study, paths)
    assert problems == [] and len(merged["observations"]) == 18
    content = payload(kit.judge_page(merged, selection, data))
    assert all(set(item) == {"analyst", "case", "disposition", "cited"} for item in content["items"])
    blob = json.dumps(content)
    for word in ("manual", "deterministic", "verification_driven", "selective", "active_seconds"):
        assert word not in blob
    verdicts = tmp_path / "verdicts.json"
    verdicts.write_text(json.dumps({"adjudications": [
        {"analyst": i["analyst"], "case": i["case"], "adjudicator_blinded": True, "decision_correct": True,
         "error_severity": "none", "unsupported_claim_accepted": False} for i in content["items"]]}), encoding="utf-8")
    judged, problems = kit.collect_judging(merged, verdicts)
    assert problems == [] and len(judged["adjudications"]) == 18


def test_judge_page_waits_for_every_session(built):
    data, selection, study, _ = built
    with pytest.raises(ValueError, match="every scheduled session"):
        kit.judge_page(dict(study, observations=[]), selection, data)


def test_practice_answers_never_enter_the_study(built, tmp_path):
    _, _, study, _ = built
    path = tmp_path / "trial-answers.json"
    path.write_text(json.dumps({"analyst": "TRIAL", "trial": True, "observations": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="practice"):
        kit.collect(study, [path])


def test_trial_page_uses_brief_holdout_cases_not_study_cases():
    content = payload(kit.build_trial())
    assert content["trial"] and [s["case"] for s in content["sessions"]] == ["T01", "T02", "T03"]
    assert [s["arm"] for s in content["sessions"]] == ["manual", "deterministic", "verification_driven"]


def test_protocol_sign_off_records_the_hash_and_refuses_overwrite(tmp_path, capsys):
    out = tmp_path / "freeze.json"
    assert kit.main(["freeze-protocol", "--signed-by", "project owner", "--out", str(out)]) == 0
    frozen = json.loads(out.read_text(encoding="utf-8"))
    assert frozen["protocol_sha256"] == study_tool.sha256(study_tool.PROTOCOL)
    assert kit.main(["freeze-protocol", "--signed-by", "someone", "--out", str(out)]) == 1
    with pytest.raises(ValueError):
        kit.freeze_protocol("  ")


def test_packets_refuse_a_changed_holdout(tmp_path, capsys):
    hold = tmp_path / "hold.json"
    hold.write_text(json.dumps(holdout()), encoding="utf-8")
    selection = tmp_path / "selection.json"
    assert kit.main(["select", "--holdout", str(hold), "--out", str(selection)]) == 0
    hold.write_text(json.dumps(holdout()) + " ", encoding="utf-8")
    study = tmp_path / "study.json"
    study.write_text(json.dumps(study_tool.make_design(6, list(json.loads(selection.read_text())["cases"]))))
    assert kit.main(["packets", "--study", str(study), "--selection", str(selection), "--holdout", str(hold),
                     "--out-dir", str(tmp_path / "pages")]) == 1
    assert "changed" in capsys.readouterr().out


def test_pilot_runs_end_to_end_and_is_never_reported_as_acceptance(tmp_path):
    data = holdout()
    selection = kit.select_cases(data)
    study = kit.pilot_design(1, list(selection["cases"]))
    assert study["pilot"] and list(study["schedule"]) == ["P01"]
    sessions = study["schedule"]["P01"]
    assert {arm: sum(s["arm"] == arm for s in sessions) for arm in study_tool.ARMS} == \
        {"manual": 2, "deterministic": 2, "verification_driven": 2}
    pages = kit.build_packets(study, selection, data)
    assert list(pages) == ["P01"]
    answers = tmp_path / "answers-P01.json"
    answers.write_text(json.dumps({"analyst": "P01", "trial": False, "observations": [
        {"analyst": "P01", "case": s["case"], "arm": s["arm"], "position": s["position"], "disposition": "monitor",
         "cited_evidence_ids": ["R01"], "active_seconds": 400, "overrides": 0, "rework": False, "confidence": 3,
         "workload": {"mental": 40, "temporal": 40, "effort": 40, "frustration": 40}} for s in sessions]}))
    merged, problems = kit.collect(study, [answers])
    assert problems == []
    content = payload(kit.judge_page(merged, selection, data))
    verdicts = tmp_path / "verdicts.json"
    verdicts.write_text(json.dumps({"adjudications": [
        {"analyst": i["analyst"], "case": i["case"], "adjudicator_blinded": True, "decision_correct": True,
         "error_severity": "none", "unsupported_claim_accepted": False} for i in content["items"]]}))
    judged, problems = kit.collect_judging(merged, verdicts)
    assert problems == []
    summary = kit.pilot_summary(judged)
    assert summary["gate"] == "not applied" and "Not evidence" in summary["note"]
    assert summary["arms"]["manual"]["judged"] == 2
    # The full analysis refuses a pilot, and the pilot summary refuses a full study.
    with pytest.raises(ValueError):
        study_tool.analyze(judged, kit.freeze_protocol("project owner"))
    with pytest.raises(ValueError, match="pilot"):
        kit.pilot_summary(dict(judged, pilot=False))


def test_pilot_rules_still_catch_bad_sessions():
    selection = kit.select_cases(holdout())
    study = kit.pilot_design(1, list(selection["cases"]))
    bad = dict(study, observations=[{"analyst": "P01", "case": "C01", "arm": "manual", "position": 99,
                                     "disposition": "maybe", "cited_evidence_ids": [], "active_seconds": 0,
                                     "overrides": 0, "rework": False, "confidence": 9,
                                     "workload": {"mental": 1, "temporal": 1, "effort": 1, "frustration": 1}}])
    problems = kit._problems(bad)
    assert any("disposition" in p for p in problems) and any("confidence" in p for p in problems)
    with pytest.raises(ValueError):
        kit.pilot_design(6, list(selection["cases"]))


def test_report_building_survives_locked_scratch_files(monkeypatch):
    # Windows refuses to delete an open SQLite file. Simulate that: cleanup errors must not fail the kit.
    import shutil
    real = shutil.rmtree

    def locked(path, ignore_errors=False, **kwargs):
        if not ignore_errors:
            raise PermissionError("[WinError 32] file in use")
        return real(path, ignore_errors=True, **kwargs)

    monkeypatch.setattr(shutil, "rmtree", locked)
    view = kit.platform_report(DEV["cases"][0], "deterministic")
    assert view["assessment"]
