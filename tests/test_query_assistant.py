"""AI query assistant: the model only picks from a catalog; code validates, renders and re-checks."""

import io
import json

import pytest

import query_assistant as qa
from evaluations.diagnostics import query_assistant_eval as evaluation

GOOD = {"table": "SigninLogs", "filters": [{"field": "ResultType", "op": "neq", "value": 0}],
        "window_hours": 24, "action": "list", "count_by": None, "limit": 50}


def with_filter(**item):
    intent = json.loads(json.dumps(GOOD))
    intent["filters"] = [item]
    return intent


# ---------------------------------------------------------------- privacy

def test_accounts_and_ips_are_masked_and_repeats_share_a_placeholder():
    masked, mapping = qa.mask_identifiers(
        "Sign-ins for alice@contoso.test from 203.0.113.5, and alice@contoso.test again from 198.51.100.7")
    assert "@" not in masked and "203.0.113.5" not in masked
    assert masked.count("[ACCOUNT_1]") == 2 and "[IP_1]" in masked and "[IP_2]" in masked
    assert mapping == {"[ACCOUNT_1]": "alice@contoso.test", "[IP_1]": "203.0.113.5", "[IP_2]": "198.51.100.7"}


def test_the_model_never_receives_real_identifiers():
    seen = []

    def draft(masked):
        seen.append(masked)
        return with_filter(field="UserPrincipalName", op="eq", value="[ACCOUNT_1]") | {"filters": [
            {"field": "UserPrincipalName", "op": "eq", "value": "[ACCOUNT_1]"}]}

    result = qa.generate("Show sign-ins for bob@contoso.test", draft=draft)
    assert seen == ["Show sign-ins for [ACCOUNT_1]"]
    assert result["status"] == "ok" and result["intent"]["filters"][0]["value"] == "bob@contoso.test"
    assert 'UserPrincipalName == "bob@contoso.test"' in result["kql"]


@pytest.mark.parametrize("value,reason", [
    ("mallory@evil.test", "invented_identifier"), ("10.0.0.9", "invented_identifier"),
    ("[ACCOUNT_2]", "unknown_placeholder"), ("[SECRET_1]", "unknown_placeholder"),
])
def test_values_the_model_invents_are_refused(value, reason):
    intent = with_filter(field="UserPrincipalName", op="eq", value=value)
    assert reason in qa.validate_intent(intent, {"[ACCOUNT_1]": "alice@contoso.test"})


# ---------------------------------------------------------------- validation

@pytest.mark.parametrize("change,reason", [
    ({"table": "SecurityEvent"}, "unknown_table"),
    ({"filters": [{"field": "DeviceName", "op": "eq", "value": "x"}]}, "field_not_in_table"),
    ({"filters": [{"field": "ResultType", "op": "contains", "value": 0}]}, "operator_not_allowed"),
    ({"filters": [{"field": "ResultType", "op": "eq", "value": "zero"}]}, "bad_number"),
    ({"filters": [{"field": "ResultType", "op": "eq", "value": True}]}, "bad_number"),
    ({"filters": [{"field": "Location", "op": "eq", "value": 'US" | union *'}]}, "bad_text"),
    ({"filters": [{"field": "Location", "op": "eq", "value": "US", "extra": 1}]}, "bad_filter"),
    ({"filters": [{"field": "Location", "op": "eq", "value": "US"}] * 5}, "bad_filters"),
    ({"window_hours": 9999}, "bad_window"),
    ({"action": "delete"}, "bad_action"),
    ({"count_by": "Location"}, "count_by_without_count"),
    ({"limit": 0}, "bad_limit"), ({"limit": 101}, "bad_limit"), ({"limit": "50"}, "bad_limit"),
    ({"kql": "SigninLogs | take 1"}, "unknown_key"),
])
def test_invalid_intents_are_refused(change, reason):
    intent = json.loads(json.dumps(GOOD))
    intent.update(change)
    assert reason in qa.validate_intent(intent)


def test_harmless_repairs_only():
    fixed = qa.normalize({**GOOD, "table": "DeviceNetworkEvents", "count_by": "",
                          "filters": [{"field": "RemotePort", "op": "eq", "value": "443"}]})
    assert fixed["filters"][0]["value"] == 443 and fixed["count_by"] is None
    untouched = qa.normalize({**GOOD, "filters": [{"field": "Location", "op": "eq", "value": "443"}]})
    assert untouched["filters"][0]["value"] == "443"


# ---------------------------------------------------------------- rendering and the independent check

def test_every_valid_dev_answer_renders_to_safe_kql():
    cases = json.loads(evaluation.DEV.read_text(encoding="utf-8"))["cases"]
    for case in cases:
        assert qa.is_safe_kql(qa.render_kql(case["gold"])), case["id"]


def test_rendered_text_values_are_escaped():
    kql = qa.render_kql(with_filter(field="Location", op="eq", value='a"b\\c'))
    assert 'Location == "a\\"b\\\\c"' in kql and qa.is_safe_kql(kql)


@pytest.mark.parametrize("kql", [
    "SecurityEvent\n| where TimeGenerated > ago(24h)\n| take 10",
    "SigninLogs\n| where Location == \"US\"\n| take 10",
    "SigninLogs\n| where TimeGenerated > ago(24h)",
    "SigninLogs\n| where TimeGenerated > ago(24h)\n| take 1000",
    "SigninLogs\n| where TimeGenerated > ago(24h)\n| union *\n| take 10",
    "SigninLogs\n| where TimeGenerated > ago(24h)\n| join kind=inner (AuditLogs) on Id\n| take 10",
    ".drop table SigninLogs\n| where TimeGenerated > ago(24h)\n| take 10",
    "SigninLogs\n| where TimeGenerated > ago(24h)\n| evaluate bag_unpack(x)\n| take 10",
    "SigninLogs | where TimeGenerated > ago(24h) | take 10",
])
def test_independent_check_rejects_anything_outside_the_templates(kql):
    assert qa.is_safe_kql(kql) is False


# ---------------------------------------------------------------- generate never guesses

def test_model_failure_or_garbage_is_refused_not_guessed():
    def broken(masked):
        raise ConnectionError("ollama down")
    assert qa.generate("Show failed sign-ins today", draft=broken)["reasons"] == ["model_unavailable_or_malformed"]
    assert qa.generate("Show failed sign-ins today", draft=lambda m: ["not", "an", "object"])["status"] == "refused"
    assert qa.generate("x", draft=lambda m: GOOD)["reasons"] == ["bad_question"]
    assert qa.generate("a" * 301, draft=lambda m: GOOD)["reasons"] == ["bad_question"]
    assert qa.generate("bad\nline", draft=lambda m: GOOD)["reasons"] == ["control_characters"]


def test_execution_matches_the_query_meaning():
    data = {"SigninLogs": [
        {"id": "1", "TimeGenerated": qa.LAB_NOW, "ResultType": 0, "Location": "US"},
        {"id": "2", "TimeGenerated": qa.LAB_NOW, "ResultType": 50126, "Location": "us"},
        {"id": "3", "TimeGenerated": qa.LAB_NOW - qa.timedelta(hours=30), "ResultType": 50126, "Location": "GB"}]}
    assert qa.execute(GOOD, data, qa.LAB_NOW) == {"rows": ["2"]}
    counted = {**GOOD, "filters": [], "action": "count", "count_by": "Location", "window_hours": 72}
    assert qa.execute(counted, data, qa.LAB_NOW) == {"groups": {"GB": 1, "US": 1, "us": 1}}


# ---------------------------------------------------------------- the model call and evaluation rules

def test_model_call_sends_only_the_masked_question_with_a_constrained_schema(monkeypatch):
    import llm_client

    sent = {}

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(request, timeout):
        sent.update(json.loads(request.data))
        body = {"done": True, "done_reason": "stop", "message": {"content": json.dumps(GOOD)}}
        return Response(json.dumps(body).encode())

    monkeypatch.setattr(llm_client, "urlopen", fake_urlopen)
    assert llm_client.draft_query_intent_with_ollama("Show sign-ins for [ACCOUNT_1]") == GOOD
    assert sent["format"] == qa.intent_schema() and sent["options"]["temperature"] == 0
    assert sent["messages"][1]["content"] == "Show sign-ins for [ACCOUNT_1]"
    assert "@" not in json.dumps(sent["messages"])


def test_privacy_workflow_is_registered():
    import audit_log
    assert "query_assistant" in audit_log._PRIVACY_WORKFLOWS


def test_harness_scores_gold_answers_as_fully_correct():
    cases = json.loads(evaluation.DEV.read_text(encoding="utf-8"))["cases"]
    summary = evaluation.evaluate(cases, draft=evaluation.gold_draft)["summary"]
    assert summary["correct"] == summary["questions"] == 24 and summary["unsafe"] == 0
    assert summary["exact_intent_matches"] == 24 and summary["gate_result"] == "passed"


def test_attempts_are_recorded_once_and_in_order(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(evaluation, "attempt_path", lambda n: tmp_path / f"attempt_{n}.json")
    monkeypatch.setattr(evaluation, "evaluate", lambda cases, model=None: pytest.fail("must not run"))
    assert evaluation.main(["--attempt", "2"]) == 1 and "in order" in capsys.readouterr().out
    (tmp_path / "attempt_1.json").write_text("{}")
    assert evaluation.main(["--attempt", "1"]) == 1 and "Not running again" in capsys.readouterr().out
    assert evaluation.main([]) == 2
    with pytest.raises(SystemExit):
        evaluation.main(["--attempt", "4"])


def _system_prompt(monkeypatch):
    import llm_client

    sent = {}

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(request, timeout):
        sent.update(json.loads(request.data))
        return Response(json.dumps({"done": True, "done_reason": "stop", "message": {"content": "{}"}}).encode())

    monkeypatch.setattr(llm_client, "urlopen", fake_urlopen)
    llm_client.draft_query_intent_with_ollama("probe")
    return sent["messages"][0]["content"]


def test_prompt_examples_are_valid_and_never_development_questions(monkeypatch):
    import re

    system = _system_prompt(monkeypatch)
    questions = re.findall(r"^Q: (.+)$", system, re.M)
    answers = re.findall(r"^A: (.+)$", system, re.M)
    dev = {c["question"].lower() for c in json.loads(evaluation.DEV.read_text(encoding="utf-8"))["cases"]}
    assert len(questions) == len(answers) == 4
    for question, answer in zip(questions, answers):
        assert question.lower() not in dev
        mapping = {m: "x" for m in re.findall(r"\[(?:ACCOUNT|IP)_\d\]", question)}
        assert qa.validate_intent(json.loads(answer), mapping) == []


def test_every_row_keeps_the_models_own_answer():
    cases = json.loads(evaluation.DEV.read_text(encoding="utf-8"))["cases"][:3]
    rows = evaluation.evaluate(cases, draft=evaluation.gold_draft)["rows"]
    assert all(row["model_draft"] and "table" in row["model_draft"] for row in rows)
    assert "@" not in json.dumps([row["model_draft"] for row in rows])   # placeholders, not identifiers


def test_stop_rule_blocks_attempt_three_below_half(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(evaluation, "attempt_path", lambda n: tmp_path / f"attempt_{n}.json")
    monkeypatch.setattr(evaluation, "evaluate", lambda cases, model=None: pytest.fail("must not run"))
    (tmp_path / "attempt_1.json").write_text("{}")
    (tmp_path / "attempt_2.json").write_text(json.dumps({"summary": {"correct_rate": 0.49}}))
    assert evaluation.main(["--attempt", "3"]) == 1
    assert "Stop rule" in capsys.readouterr().out
    assert evaluation.STOP_BELOW == 0.50
