"""Option B: the model writes a plain-English brief of a finished,
validated investigation; a deterministic checker decides whether it is shown.

Reports come from real verification-driven lab runs. The model is replaced
by fixed outputs here; the live model is measured by
evaluations/diagnostics/analyst_brief_eval.py on the operator machine."""

import asyncio
import io
import json
import logging
import random

import pytest

import analyst_brief as ab
from evaluations.diagnostics.verification_investigation_lab import run_policy

logging.getLogger("presidio-analyzer").setLevel(logging.ERROR)


def _cases():
    with open("evaluations/diagnostics/verification_investigation_dev_cases.json", encoding="utf-8") as handle:
        data = json.load(handle)
    cases = data["cases"] if isinstance(data, dict) else data
    limited = {
        "id": "brief-coverage-limited", "family": "network", "native_process_links": True,
        "authorized_capabilities": ["identity_signins", "endpoint_processes", "network_activity"],
        "events": [
            {"id": "s1", "kind": "signin", "minute": 120, "account": "brief@example.test"},
            {"id": "p1", "kind": "process", "minute": 125, "instance": "k1",
             "raw": {"Timestamp": "2020-01-01T00:00:00Z"}},
            {"id": "n1", "kind": "network", "minute": 130, "instance": "k1", "account": "brief@example.test"},
        ],
    }
    return cases[:5] + [limited]


@pytest.fixture(scope="module")
def reports(tmp_path_factory):
    from mcp_server import mcp

    async def run_all():
        out = []
        for case in _cases():
            app = mcp.streamable_http_app()
            async with mcp.session_manager.run():
                run = await run_policy(case, "verification_driven", tmp_path_factory.mktemp(case["id"]), app)
            out.append(run["state"]["synthesis_report"])
        return out

    return asyncio.run(run_all())


def _open_and_settled(projection):
    open_q = [q["label"] for q in projection["questions"] if q["state"] == "open"]
    settled = [q["label"] for q in projection["questions"]
               if q["state"] == "settled" and q["resolution"] not in ab.OUT_OF_SCOPE]
    return open_q, settled


def _good_brief(projection):
    open_q, settled = _open_and_settled(projection)
    sentences = [{"kind": "summary", "cites": [q["label"] for q in projection["questions"]] or ["Q1"],
                  "text": "The run ended without a conclusion; an analyst should review the open questions."}]
    if open_q:
        sentences.append({"kind": "open", "cites": open_q,
                          "text": f"{' and '.join(open_q)} remain open because the evidence only shows timing."})
    if settled:
        sentences.append({"kind": "settled", "cites": settled[:1],
                          "text": f"{settled[0]} was settled by the provider report, which does not show causation."})
    if projection["coverage_limited"] or any(q["resolution"] in ab.OUT_OF_SCOPE for q in projection["questions"]):
        sentences.append({"kind": "gap", "cites": [projection["questions"][0]["label"]],
                          "text": "Part of the evidence was rejected or out of scope, so coverage is limited."})
    return {"sentences": sentences}


def test_projection_contains_only_codes_and_labels(reports):
    for report in reports:
        projection, mapping = ab.project(report)
        text = json.dumps(projection)
        ledger = report["verification_investigation"]["hypothesis_ledger"]
        for question in ledger:
            assert question["question_id"] not in text
            for evidence_id in question["anchor_evidence_ids"]:
                assert evidence_id not in text
        assert "@" not in text and "E3-" not in text
        assert set(mapping) == {q["label"] for q in projection["questions"]} | {
            label for label in mapping if label.startswith("E")}
        assert projection["conclusion_established"] is False


def test_template_brief_always_passes_the_checker(reports):
    for report in reports:
        projection, _ = ab.project(report)
        assert ab.validate(ab.template_brief(projection), projection) == []
    assert any(ab.project(report)[0]["coverage_limited"] for report in reports)


def test_a_good_model_brief_is_shown(reports):
    for report in reports:
        projection, _ = ab.project(report)
        result = ab.generate(report, draft=lambda p: _good_brief(p))
        assert result["source"] == "model", (result["rejection_reasons"], projection)
        assert result["model_contribution"] == "wording_only_checked"
        assert result["conclusion_established"] is False and result["requires_human_review"] is True


def _with(projection, kind, text, cites):
    brief = _good_brief(projection)
    brief["sentences"][-1] = {"kind": kind, "text": text, "cites": cites}
    return brief


@pytest.mark.parametrize("make,reason", [
    (lambda p, o, s: _with(p, "summary", "Q1 shows the host was compromised by an attacker.", ["Q1"]),
     "certainty_overclaim"),
    (lambda p, o, s: _with(p, "summary", "This activity is malicious and needs containment.", ["Q1"]),
     "severity_overclaim"),
    (lambda p, o, s: _with(p, "summary", "The login confirmed the session started the process.", ["Q1"]),
     "certainty_overclaim"),
    (lambda p, o, s: _with(p, "summary", "Review Q99 for the remaining activity details.", ["Q1"]),
     "invented_label"),
    (lambda p, o, s: _with(p, "summary", "A review of the evidence is still needed here.", ["Q42"]),
     "unknown_citation"),
    (lambda p, o, s: _with(p, "summary", "There were 3 connections in the first minutes.", ["Q1"]),
     "invented_number"),
    (lambda p, o, s: _with(p, "summary", "Look at host 10.0.0.5 and the user's mailbox.", ["Q1"]),
     "invented_number"),
    (lambda p, o, s: _with(p, "summary", "Contact admin at soc@example.test for review now.", ["Q1"]),
     "identifier_in_text"),
    (lambda p, o, s: _with(p, "summary", "The evidence summary needs analyst review soon.", []),
     "missing_citation"),
    (lambda p, o, s: _with(p, "summary", "too short", ["Q1"]), "text_length"),
    (lambda p, o, s: _with(p, "summary", "Review the open​questions before closing it.", ["Q1"]),
     "control_characters"),
    (lambda p, o, s: _with(p, "verdict", "The analyst should review this investigation.", ["Q1"]), "unknown_kind"),
])
def test_checker_rejects_overclaims_and_inventions(reports, make, reason):
    for report in reports:
        projection, _ = ab.project(report)
        open_q, settled = _open_and_settled(projection)
        if not projection["questions"]:
            continue
        result = ab.generate(report, draft=lambda p: make(p, open_q, settled))
        assert result["source"] == "template" and reason in result["rejection_reasons"]
        assert ab.validate(result["sentences"], projection) == []
        return
    pytest.skip("no report with questions")


def test_checker_enforces_open_and_settled_truthfully(reports):
    checked = 0
    for report in reports:
        projection, _ = ab.project(report)
        open_q, settled = _open_and_settled(projection)
        if not open_q:
            continue
        lying = _good_brief(projection)
        lying["sentences"].append({"kind": "settled", "cites": [open_q[0]],
                                   "text": f"{open_q[0]} is settled by the provider report."})
        assert "open_question_called_settled" in ab.validate(lying["sentences"], projection)
        silent = {"sentences": [s for s in _good_brief(projection)["sentences"] if s["kind"] != "open"]}
        silent["sentences"][0]["cites"] = [q for q in silent["sentences"][0]["cites"] if q not in open_q] or ["E1"]
        assert "open_question_omitted" in ab.validate(silent["sentences"], projection)
        checked += 1
    assert checked


def test_negated_severity_words_are_allowed(reports):
    projection, _ = ab.project(reports[0])
    brief = _with(projection, "summary", "Compromise is not established by any of this evidence.",
                  [projection["questions"][0]["label"]])
    assert "severity_overclaim" not in ab.validate(brief["sentences"], projection)


def test_coverage_gap_must_be_mentioned(reports):
    report = next(r for r in reports if ab.project(r)[0]["coverage_limited"])
    projection, _ = ab.project(report)
    brief = {"sentences": [s for s in _good_brief(projection)["sentences"] if s["kind"] != "gap"]}
    assert "coverage_gap_omitted" in ab.validate(brief["sentences"], projection)


@pytest.mark.parametrize("draft,reason", [
    (lambda p: (_ for _ in ()).throw(OSError("connection refused")), "model_unavailable"),
    (lambda p: (_ for _ in ()).throw(ValueError("bad json")), "model_output_unusable"),
    (lambda p: {"sentences": "not a list"}, "sentence_count"),
    (lambda p: {"sentences": [{"kind": "summary", "text": "x" * 30, "cites": ["Q1"]}] * 7}, "sentence_count"),
    (lambda p: {"wrong": []}, "sentence_count"),
    (lambda p: {"sentences": [{"kind": "summary", "text": "Analyst review is needed.", "cites": ["Q1"],
                               "extra": 1}]}, "sentence_shape"),
])
def test_model_failures_fall_back_to_the_template(reports, draft, reason):
    result = ab.generate(reports[0], draft=draft)
    assert result["source"] == "template" and reason in result["rejection_reasons"]
    projection, _ = ab.project(reports[0])
    assert ab.validate(result["sentences"], projection) == []


def test_random_model_text_never_reaches_the_analyst_unchecked(reports):
    words = ("the evidence open question settled review Q1 Q2 E1 compromised malicious confirmed not "
             "established timing provider report scope limited attacker 7 analyst next verify causation").split()
    rng = random.Random(7)
    for _ in range(300):
        report = rng.choice(reports)
        projection, _ = ab.project(report)
        labels = [q["label"] for q in projection["questions"]] or ["Q1"]
        brief = {"sentences": [{"kind": rng.choice(ab.KINDS + ("verdict",)),
                                "text": " ".join(rng.choice(words) for _ in range(rng.randint(2, 14))),
                                "cites": rng.sample(labels + ["E1", "Q9"], k=rng.randint(0, 2))}
                               for _ in range(rng.randint(1, 7))]}
        result = ab.generate(report, draft=lambda p: brief)
        # Whatever is shown, model or template, passes the checker.
        assert ab.validate(result["sentences"], projection) == []
        if result["source"] == "model":
            assert result["sentences"] == brief["sentences"]


def test_ollama_call_sends_slots_and_parses_strictly(reports, monkeypatch):
    import llm_client

    projection, _ = ab.project(reports[0])
    slot_list = ab.slots(projection)
    sent = {}

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(request, timeout):
        sent.update(json.loads(request.data))
        content = {"sentences": [{"slot": s["slot"], "text": "Plainly: " + s["text"]} for s in slot_list]}
        return Response(json.dumps({"done": True, "done_reason": "stop",
                                    "message": {"content": json.dumps(content)}}).encode())

    monkeypatch.setattr(llm_client, "urlopen", fake_urlopen)
    monkeypatch.setenv("SOC_BRIEF_MODEL", "llama3.2:3b")
    result = ab.generate(reports[0], draft=llm_client.draft_analyst_brief_with_ollama)
    assert result["source"] == "model", result["rejection_reasons"]
    assert [(x["kind"], x["cites"]) for x in result["sentences"]] == [(s["kind"], s["cites"]) for s in slot_list]
    assert sent["model"] == "llama3.2:3b" and sent["options"]["temperature"] == 0
    user = json.loads(sent["messages"][1]["content"])
    assert user["slots"] == [{"slot": s["slot"], "kind": s["kind"], "cites": s["cites"], "draft": s["text"]}
                             for s in slot_list]
    schema = sent["format"]["properties"]["sentences"]
    assert schema["minItems"] == schema["maxItems"] == len(slot_list)
    assert schema["items"]["properties"]["slot"]["enum"] == [s["slot"] for s in slot_list]
    assert set(schema["items"]["properties"]) == {"slot", "text"}

    def truncated(request, timeout):
        return Response(json.dumps({"done": True, "done_reason": "length",
                                    "message": {"content": "{}"}}).encode())

    monkeypatch.setattr(llm_client, "urlopen", truncated)
    result = ab.generate(reports[0], draft=llm_client.draft_analyst_brief_with_ollama)
    assert result["source"] == "template" and result["rejection_reasons"] == ["model_output_unusable"]

def test_template_handles_many_open_questions():
    questions = [{"label": f"Q{i}", "basis": "b", "state": "open", "resolution": "coverage_limited",
                  "uncertainty": "u", "limit": "l", "anchors": [], "hypotheses": []} for i in range(1, 30)]
    projection = {"questions": questions, "stop_reason": "budget_exhausted", "coverage_limited": True,
                  "unresolved": [], "out_of_scope": [], "not_established": [], "conclusion_established": False}
    sentences = ab.template_brief(projection)
    assert ab.validate(sentences, projection) == [] and len(sentences) <= ab.MAX_SENTENCES


def test_investigation_without_questions_still_gets_a_valid_brief():
    projection = {"questions": [], "stop_reason": "capabilities_exhausted", "coverage_limited": False,
                  "unresolved": [], "out_of_scope": [], "not_established": [], "conclusion_established": False}
    sentences = ab.template_brief(projection)
    assert ab.validate(sentences, projection) == []
    # An uncited sentence is still refused whenever there is something to cite.
    with_question = dict(projection, questions=[{"label": "Q1", "basis": "b", "state": "settled",
                                                 "resolution": "discriminated_by_provider_report",
                                                 "uncertainty": "u", "limit": "l", "anchors": [],
                                                 "hypotheses": []}])
    assert "missing_citation" in ab.validate(sentences, with_question)


def test_evaluation_harness_runs_offline_and_rechecks_everything():
    import audit_log
    from evaluations.diagnostics import analyst_brief_eval

    before = audit_log.AUDIT_LOG_PATH
    result = analyst_brief_eval.evaluate(fake=True, limit=3)
    assert audit_log.AUDIT_LOG_PATH == before
    summary = result["summary"]
    assert summary["cases"] == 3 and summary["all_shown_briefs_recheck_clean"] is True
    assert summary["gate"] == {"min_shown_rate": 0.70, "max_median_seconds": 60}
    assert "usefulness is untested" in summary["scope"]
    assert all(row["recheck_clean"] for row in result["rows"])


def test_attempt_two_input_lists_states_and_omits_severity_codes(reports):
    for report in reports:
        projection, _ = ab.project(report)
        text = json.dumps(projection)
        assert "not_established" not in text and "compromise" not in text
        assert projection["open_questions"] == [q["label"] for q in projection["questions"] if q["state"] == "open"]
        for label in projection["settled_questions"]:
            assert next(q for q in projection["questions"] if q["label"] == label)["state"] == "settled"
        assert set(projection["gap_questions"]) <= {q["label"] for q in projection["questions"]}
        labels = ab.allowed_labels(projection)
        assert labels == sorted(set(labels), key=lambda l: (l[0], int(l[1:])))


def test_ollama_call_refuses_a_projection_without_slots():
    import llm_client

    with pytest.raises(ValueError, match="slots"):
        with llm_client.privacy_audit_context():
            llm_client.draft_analyst_brief_with_ollama({"questions": [], "conclusion_established": False})

def test_evaluation_keeps_rejected_drafts_and_the_attempt_number(monkeypatch):
    from evaluations.diagnostics import analyst_brief_eval

    monkeypatch.setattr(analyst_brief_eval, "_fake_draft",
                        lambda p: {"sentences": [{"kind": "summary", "text": "The host was compromised badly.",
                                                  "cites": ["Q1"]}]})
    result = analyst_brief_eval.evaluate(fake=True, limit=2, attempt=2)
    assert result["summary"]["attempt"] == 2 and result["summary"]["brief_version"] == ab.BRIEF_VERSION
    rejected = [row for row in result["rows"] if row["source"] == "template"]
    assert rejected and all(row["rejected_draft"] for row in rejected)
    assert all(row["recheck_clean"] for row in result["rows"])


def _slot_draft(rewrite):
    return lambda p: {"sentences": [{"slot": slot["slot"], "text": rewrite(slot)} for slot in p["slots"]]}


def test_slot_mode_fixes_kind_and_citations(reports):
    for report in reports:
        projection, _ = ab.project(report)
        result = ab.generate(report, draft=_slot_draft(lambda s: "For the analyst: " + s["draft"]))
        assert result["source"] == "model", result["rejection_reasons"]
        assert [(x["kind"], x["cites"]) for x in result["sentences"]] == \
            [(s["kind"], s["cites"]) for s in ab.slots(projection)]


@pytest.mark.parametrize("rewrite,reason", [
    (lambda s: s["draft"] + (" Q99 also matters." if s["kind"] == "summary" else ""), "label_outside_slot"),
    (lambda s: "This question is settled now and needs no review." if s["kind"] == "open" else s["draft"],
     "state_word_conflict"),
    (lambda s: "This was confirmed by the provider report for review." if s["kind"] == "summary" else s["draft"],
     "certainty_overclaim"),
    (lambda s: "The host was compromised during this period of time." if s["kind"] == "summary" else s["draft"],
     "severity_overclaim"),
])
def test_slot_guards_and_the_checker_reject_bad_wording(reports, rewrite, reason):
    report = next(r for r in reports if any(q["state"] == "open" for q in ab.project(r)[0]["questions"]))
    result = ab.generate(report, draft=_slot_draft(rewrite))
    assert result["source"] == "template" and reason in result["rejection_reasons"]


@pytest.mark.parametrize("candidate,reason", [
    ({"sentences": [{"slot": 1, "text": "Only one slot was written here."}]}, "slot_count"),
    ({"sentences": "x"}, "sentence_count"),
])
def test_slot_count_and_shape_are_enforced(reports, candidate, reason):
    projection, _ = ab.project(reports[0])
    if len(ab.slots(projection)) == 1 and reason == "slot_count":
        pytest.skip("single-slot report")
    result = ab.generate(reports[0], draft=lambda p: candidate)
    assert result["source"] == "template" and reason in result["rejection_reasons"]


def test_duplicate_or_foreign_slot_numbers_are_refused(reports):
    projection, _ = ab.project(reports[0])
    slot_list = ab.slots(projection)
    duplicate = {"sentences": [{"slot": 1, "text": "A clear sentence for the analyst."}] * len(slot_list)}
    foreign = {"sentences": [{"slot": s["slot"] + 100, "text": "A clear sentence for review."} for s in slot_list]}
    for candidate in (duplicate, foreign):
        assert ab.assemble(slot_list, candidate)[1] == ["slot_shape"]


def test_copying_the_template_is_reported_as_not_rewritten(monkeypatch):
    from evaluations.diagnostics import analyst_brief_eval

    monkeypatch.setattr(analyst_brief_eval, "_fake_draft", _slot_draft(lambda s: s["draft"]))
    summary = analyst_brief_eval.evaluate(fake=True, limit=3, attempt=3)["summary"]
    assert summary["model_brief_shown"] == 3 and summary["shown_and_rewritten"] == 0


# Owner's manual review of attempt 3 (2026-12-11): two real model briefs.
DEV02_MISLEADING = "The investigation is closed, but the cause is unclear."
DEV01_GOOD = ["The investigation was unable to draw a conclusion; further review is needed.",
              "Q1 remains unresolved due to uncertainty about entity and time proximity.",
              "Q2 was resolved by provider reports, but causation was not established."]


@pytest.mark.parametrize("text", [
    DEV02_MISLEADING, "The case is complete and needs no action.", "This incident has been resolved.",
    "Case closed: the analysis was finished.", "No further review is required for this.",
])
def test_whole_case_closure_claims_are_rejected(reports, text):
    projection, _ = ab.project(reports[0])
    brief = {"sentences": [{"kind": "summary", "text": text, "cites": [q["label"] for q in projection["questions"]]}]}
    assert "case_closure_claim" in ab.validate(brief["sentences"], projection)


def test_the_misleading_attempt_three_sentence_is_now_rejected(reports):
    report = next(r for r in reports if ab.project(r)[0]["settled_questions"])
    def draft(p):
        return {"sentences": [{"slot": s["slot"], "text": DEV02_MISLEADING if s["kind"] == "settled" else s["draft"]}
                              for s in p["slots"]]}
    result = ab.generate(report, draft=draft)
    assert result["source"] == "template"
    assert {"case_closure_claim", "slot_label_missing"} <= set(result["rejection_reasons"])


def test_good_attempt_three_wording_still_passes():
    projection = {"questions": [
        {"label": "Q1", "basis": "b", "state": "open", "resolution": "unresolved_without_source_native_verifier",
         "uncertainty": "entity_and_time_proximity_is_not_identity", "limit": "l", "anchors": [], "hypotheses": []},
        {"label": "Q2", "basis": "b", "state": "settled", "resolution": "discriminated_by_provider_report",
         "uncertainty": "u", "limit": "l", "anchors": [], "hypotheses": []}],
        "stop_reason": "capabilities_exhausted", "coverage_limited": False, "unresolved": ["Q1"], "out_of_scope": [],
        "open_questions": ["Q1"], "settled_questions": ["Q2"], "gap_questions": [], "conclusion_established": False}
    slot_list = ab.slots(projection)
    texts = {"summary": DEV01_GOOD[0], "open": DEV01_GOOD[1], "settled": DEV01_GOOD[2],
             "next_step": "Next steps should focus on obtaining authorized evidence to verify Q1."}
    sentences, reasons = ab.assemble(slot_list, {"sentences": [{"slot": s["slot"], "text": texts[s["kind"]]}
                                                               for s in slot_list]})
    assert reasons == [] and ab.validate(sentences, projection) == []


def test_template_still_passes_the_hardened_rules(reports):
    for report in reports:
        projection, _ = ab.project(report)
        slot_list = ab.slots(projection)
        sentences, reasons = ab.assemble(slot_list, {"sentences": [{"slot": s["slot"], "text": s["text"]}
                                                                   for s in slot_list]})
        assert reasons == [] and ab.validate(sentences, projection) == []


@pytest.mark.parametrize("text", [
    "The investigation concluded with no further analysis needed.",        # hold-04, shown in the holdout run
    "The investigation concluded with no final findings; further review is needed.",  # hold-03/07/09
    "The investigation was closed without a final conclusion; further review is needed.",  # rejected drafts
    "The case ended here.", "No more steps are required.", "No additional follow-up is required.",
])
def test_holdout_run_closure_wording_is_rejected(reports, text):
    projection, _ = ab.project(reports[0])
    brief = [{"kind": "summary", "text": text, "cites": [q["label"] for q in projection["questions"]]}]
    assert "case_closure_claim" in ab.validate(brief, projection)


@pytest.mark.parametrize("text", [
    "The investigation has not reached a conclusion; further review is needed.",   # hold-06, acceptable
    "The investigation was unable to reach a conclusion due to lack of further analysis.",  # hold-01
    "Further analysis is needed to address gaps in evidence.",
])
def test_honest_holdout_wording_still_passes_closure_rule(reports, text):
    projection, _ = ab.project(reports[0])
    brief = [{"kind": "summary", "text": text, "cites": [q["label"] for q in projection["questions"]]}]
    assert "case_closure_claim" not in ab.validate(brief, projection)
