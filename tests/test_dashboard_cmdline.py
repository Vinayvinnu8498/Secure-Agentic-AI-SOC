"""P9 step 6c: the dashboard's command-line review panel (static checks; live check on the laptop)."""
from pathlib import Path

PAGE = (Path(__file__).resolve().parents[1] / "dashboard.html").read_text(encoding="utf-8")


def test_panel_and_navigation_exist():
    for element in ("cmdline-review", "cmd-heading", "cmd-status-pill", "cmd-load", "cmd-ask", "cmd-lines",
                    "cmd-note"):
        assert f'id="{element}"' in PAGE, element
    assert '<a href="#cmdline-review">Command-line review</a>' in PAGE


def test_panel_uses_the_signed_in_analyst_token_and_both_routes():
    assert 'authorizedFetch("/lab/command-line-review", token, withAi ? { method: "POST" } : {})' in PAGE
    assert "const token = roleTokens.analyst;" in PAGE and "Sign in as an analyst first." in PAGE


def test_panel_shows_rules_and_ai_separately_and_admits_no_opinion():
    assert 'm.title + " (" + m.author + ")"' in PAGE          # Sigma author attribution (DRL 1.1)
    assert '"AI: no AI opinion"' in PAGE and '"Review (AI only)"' in PAGE
    assert "data.ai.notice" in PAGE                           # "advice only, cannot act" comes from the API


def test_page_stays_safe_for_the_strict_csp():
    assert "innerHTML" not in PAGE and "insertAdjacentHTML" not in PAGE
    assert PAGE.count("<script") == 1 and PAGE.count("<style") == 1
    assert " style=" not in PAGE and "onclick=" not in PAGE


def test_agent_controls_poll_and_decide_with_a_reason():
    for element in ("agent-status-pill", "agent-run", "cmd-agent-trace", "agent-summary", "agent-flagged",
                    "agent-decision", "agent-reason", "agent-approve", "agent-reject"):
        assert f'id="{element}"' in PAGE, element
    assert 'authorizedFetch("/lab/command-line-agent/runs", token, { method: "POST" })' in PAGE
    assert '"/lab/command-line-agent/runs/" + agentRunId + "/decision"' in PAGE
    assert 'if (!reason)' in PAGE and "setTimeout(pollAgent, 3000)" in PAGE
    assert "It takes no action." in PAGE
