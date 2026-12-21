"""P8 1c: agent trace view, honest AI labels, and the hidden-element fix."""

import re
from pathlib import Path

import ai_transparency

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "dashboard.html").read_text(encoding="utf-8")
MARKUP, SCRIPT = PAGE.split("<script>")[0], PAGE.split("<script>")[-1]


def test_transparency_describes_what_the_model_really_does():
    rows = {row["feature"]: row for row in ai_transparency.ai_in_use()}
    # The model picks a focus; it does not write the report (soc_graph / evidence_claim_contract).
    assert "Drafts an analysis" not in str(rows)
    focus = rows["Report focus"]
    assert "written by rules" in focus["role"]
    assert any("one of the allowed options" in g for g in focus["guardrails"])
    # SOC-001 agentic mode does use the model to choose evidence, within limits.
    selection = rows["Evidence selection (SOC-001 lab, optional)"]
    assert selection["model"].startswith("local Ollama")
    assert "at most 3 evidence steps" in selection["guardrails"]
    assert rows["Microsoft investigation steps"]["model"] == "none (rules decide)"


def test_review_panel_never_calls_the_report_ai_written():
    assert "AI-generated content" not in PAGE
    assert "View protected AI report" not in PAGE and "Reject AI report" not in PAGE
    assert "written by rules from the admitted evidence" in MARKUP
    assert 'id="review-ai-choice"' in MARKUP and "data.ai_choice" in SCRIPT


def test_trace_view_is_built_safely_from_the_api_trace():
    render = SCRIPT.split("function renderPlanner(planner, requested) {")[1].split("function resetCaseUI")[0]
    assert "innerHTML" not in render
    assert "planner.trace_available !== true" in render          # no trace, no steps drawn
    assert "termination_reason" in render and "coverage" in render
    for reason in ("sufficient_evidence", "hard_limit_sufficient", "hard_limit_insufficient"):
        assert reason in SCRIPT
    assert "planner-result" not in PAGE                           # old buried list removed


def test_rules_panel_lists_only_rules_the_code_enforces():
    rules = re.findall(r"<li>([^<]+)</li>", MARKUP.split('aria-label="Rules the agent cannot break"')[1].split("</ul>")[0])
    assert rules == [
        "At most 3 evidence steps",
        "Only approved categories, never twice",
        "Cannot finish before collecting evidence; an early stop is corrected by policy",
        "A malformed choice quarantines the case",
        "Can only choose evidence, never take an action",
    ]
    graph = (ROOT / "soc_graph.py").read_text(encoding="utf-8")
    assert "MAX_PLANNER_CATEGORIES = 3" in graph
    assert "Unapproved or repeated evidence category" in graph
    assert "The model may not finish an investigation without evidence." in graph
    assert "A valid but premature finish is corrected by policy" in graph
    assert 'return _planner_quarantine("planner_decision_denied")' in graph


def test_hidden_elements_stay_hidden_whatever_their_style():
    # Found 2026-12-21 in the owner's Chrome: .button's display overrode [hidden], so Sign out showed.
    assert "[hidden]{display:none!important}" in PAGE
    assert 'id="sso-sign-out" hidden' in MARKUP


def test_wide_table_scrolls_only_on_small_screens():
    css = PAGE.split("<style>")[1].split("</style>")[0]
    small = css.split("@media (max-width:720px){")[1]
    assert ".table-box .t{min-width:680px}" in small
    assert ".table-box .t{min-width" not in css.split("@media (max-width:720px){")[0]


def test_ai_choice_names_the_real_focus_and_option_count():
    import json
    import main
    from evidence_claim_contract import compile_claim_contract
    from evidence_policy import eligible_mitre_techniques

    case = json.loads((ROOT / "Data" / "synthetic_case_001.json").read_text(encoding="utf-8"))
    contract = compile_claim_contract(case, eligible_mitre_techniques(case))
    choice = main.describe_ai_choice(contract, "authentication_followup")
    assert choice == {"hypothesis": contract.choices()["authentication_followup"].text,
                      "option_count": len(contract.choices())}
    assert choice["option_count"] == 4
    assert main.describe_ai_choice(contract, "not-a-focus") is None


def test_report_citations_wrap_instead_of_widening_the_page():
    # Found 2026-12-21 in the owner's Chrome: long "Cited evidence IDs" labels could not shrink, so the
    # page became 1,365 px wide in a 1,280 px window. Labels now stack under their text and wrap.
    css = PAGE.split("<style>")[1].split("</style>")[0]
    assert ".report-entry{display:flex;flex-direction:column;" in css
    assert "overflow-wrap:anywhere" in css.split(".report-entry small{")[1].split("}")[0]
    assert "min-width:0" in css.split(".side{")[1].split("}")[0]
    assert "AI report (unparsed text)" not in PAGE
