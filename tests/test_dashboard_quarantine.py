"""P8 1d: the quarantine view explains every reason code the API can return, safely."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "dashboard.html").read_text(encoding="utf-8")
SCRIPT = PAGE.split("<script>")[-1]
MAIN = (ROOT / "main.py").read_text(encoding="utf-8")


def api_reason_codes():
    body = MAIN.split("def build_safe_diagnostics")[1].split("\ndef ")[0]
    codes = set(re.findall(r'reasons\.append\("([A-Z_]+)"\)', body))
    codes |= set(re.findall(r'"[a-z_]+": "(PLANNER_[A-Z_]+)"', body))
    return codes


def test_every_api_reason_code_has_a_plain_explanation():
    codes = api_reason_codes()
    assert len(codes) >= 15
    table = SCRIPT.split("const QUARANTINE_REASONS = {")[1].split("};")[0]
    explained = set(re.findall(r"^\s*([A-Z_]+):", table, re.M))
    assert codes - explained == set()


def test_view_is_built_from_codes_and_counts_only():
    render = SCRIPT.split("function renderQuarantine(data) {")[1].split("\nfunction ")[0]
    assert "innerHTML" not in render
    assert "ai_analysis" not in render                     # never model text
    assert "d.reason_codes" in render and "evidence_issue_counts" in render
    assert 'data.action_executed === false ? "No"' in render


def test_view_never_claims_the_model_did_not_run():
    view = PAGE.split('id="quarantine-view"')[1].split("</section>")[0]
    # Some quarantines happen after the model answered, so the page must not say it never ran.
    assert "Not run" not in view and "nothing reached the AI" not in PAGE
    assert "None produced" in view and "Not shown" in view


def test_view_is_cleared_for_each_new_run():
    assert "function resetCaseUI() {\r\n  renderQuarantine(null);" in PAGE or \
           "function resetCaseUI() {\n  renderQuarantine(null);" in PAGE
    assert SCRIPT.count("renderQuarantine(data);") == 1
