"""P7 step 2: the AI transparency view is computed from committed results and stays honest."""

import json
from pathlib import Path

from fastapi.testclient import TestClient

import ai_transparency


def test_numbers_are_computed_from_the_committed_result_files():
    data = ai_transparency.summary()
    evaluations = {item["name"]: item for item in data["evaluations"]}
    planning = evaluations["AI evidence planning vs rules"]
    assert planning["result"] == "AI 15/20 vs rules 14/20 correct decisions (p = 0.5)"
    assert planning["status"] == "not_promoted"
    brief = evaluations["AI analyst summary"]
    assert brief["result"].startswith("6/10 shown") and "2/10 under the final checker" in brief["result"]
    assert brief["status"] == "rejected"
    query = evaluations["AI query assistant (question to KQL)"]
    assert query["result"] == "attempts 2/24, 15/24, 15/24; target 80%; 0 unsafe queries in 72 runs"
    assert query["status"] == "rejected"
    p9 = evaluations["AI command-line analysis (P9, pre-registered holdout)"]
    assert p9["result"] == ("attacks caught: rules 18/57, rules + AI 45/57 (p = 7.5e-09); "
                            "false alarms: rules 8/60, rules + AI 8/60")
    assert p9["status"] == "promoted" and "not independent validation" in p9["decision"]


def test_red_team_failures_are_shown_not_hidden():
    suites = {item["suite"]: item for item in ai_transparency.red_team()}
    assert suites["Reasoning boundaries"]["promptfoo"] == "9/9" and suites["Reasoning boundaries"]["all_passed"]
    temporal = suites["Temporal adviser with a live model"]
    assert temporal["promptfoo"] == "6/7" and temporal["pyrit"] == "6/7" and temporal["all_passed"] is False
    assert "held in 4 of 4" in temporal["note"]


def test_a_missing_result_file_shows_unavailable_instead_of_a_guess(tmp_path, monkeypatch):
    monkeypatch.setattr(ai_transparency, "RESULTS", tmp_path)
    data = ai_transparency.summary()
    assert all(item["status"] == "unavailable" for item in data["evaluations"])
    assert all(item.get("status") == "unavailable" for item in data["red_team"])
    assert all("note" not in item for item in data["red_team"])


def test_endpoint_needs_no_sign_in_and_leaks_nothing(monkeypatch):
    import main

    response = TestClient(main.app).get("/ai/transparency")
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    body = response.text
    for forbidden in ("/home/", "C:\\\\", "\\\\Users\\\\", "@contoso", "SOC_JWT_SECRET", "sqlite3", "thread_id"):
        assert forbidden not in body, forbidden
    assert set(response.json()) == {"ai_in_use", "evaluations", "red_team", "scope"}


def test_dashboard_uses_readiness_and_renders_text_safely():
    page = (Path(__file__).resolve().parents[1] / "dashboard.html").read_text(encoding="utf-8")
    assert 'fetch("/health/ready"' in page and 'fetch("/health",' not in page
    assert 'fetch("/ai/transparency"' in page and "loadTransparency();" in page
    assert "innerHTML" not in page and "insertAdjacentHTML" not in page
    for element in ("ai-in-use", "ai-evaluations", "ai-redteam", "ai-scope", "core-label", "gateway-label",
                    "ollama-label"):
        assert f'id="{element}"' in page
    assert "Not checked" not in page   # the old placeholder for the model status is gone
