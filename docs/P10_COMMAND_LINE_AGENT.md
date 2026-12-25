# P10: bounded command-line agent (SOC-003)

**Decision (owner, 2026-12-24): option A.** The agent uses the P9 command-line AI by itself, inside fixed limits.
The model only judges one masked line at a time; code-enforced policy decides every next step. Option B (the
model choosing actions) was not chosen: the earlier AI-planning test showed no gain over rules (p = 0.50) and
would need its own pre-registered test.

This is an integration step, not a new evaluation: the evidence that the AI helps is the P9 holdout result. No
new claim about detection quality is made here.

## Flow (`command_line_agent.py`, LangGraph)

1. **load**: the SOC-003 case file must match its pinned SHA-256; every line goes through the P9 intake (rules
   on the raw line, then masking). Any failure: **quarantine** `EVIDENCE_INTEGRITY_FAILED`.
2. **plan**: AI queue = lines the rules missed first, then rule-flagged lines (corroboration).
3. **review** (loop): one AI call per step on the next line. If the AI flags a line the rules missed, the agent
   moves lines within 30 minutes of it to the front of the queue (**escalation**). Stops when the queue is empty,
   after 12 AI calls, or after 420 s of AI time. A masked-text mismatch: **quarantine** `MASKING_MISMATCH`.
4. **report**: written by rules: flagged lines, who flagged each (rules / AI / both), Sigma titles with authors,
   the AI's exact quotes, lines not reviewed by the AI, lines with no AI opinion, the stop reason, and a priority
   (high: any AI-only flag or 3+ flagged lines; medium: any flag; low: none).
5. **human_review**: the run pauses. Only the analyst who started it may approve or reject, with a reason
   (1–300 characters). The agent takes **no action** on any system.

Checkpoints hold masked text only; the raw line is read from the pinned file for each model call and not stored.
Model down: each line gets "no AI opinion" and the report is rules-only.

## Honest label

"A bounded agent whose next steps are driven by AI judgements, under policy." Not: an autonomous agent, a
production SOC, or a model that chooses tools.

## Steps

- P10a: agent and tests (`tests/test_command_line_agent.py`, fake model). Done (`81411ee`).
- P10b: API (start a run, read it, decide it; owner-bound; audited).
- P10c: dashboard (run, trace, report, approve/reject).
- P10d: live check on the owner's laptop.

## P10b: API (2026-12-25)

`command_line_agent_runs.py`, three routes in `main.py`, audit types in `audit_log.py`,
`tests/test_command_line_agent_api.py` (6 tests).

- `POST /lab/command-line-agent/runs` (202): starts a run in one background thread; one run at a time (409).
- `GET /lab/command-line-agent/runs/{run_id}`: status, trace, report, decision. Only the analyst who started it;
  anyone else, or a malformed id, gets 404 (existence is not revealed).
- `POST /lab/command-line-agent/runs/{run_id}/decision`: `{"decision": "approve"|"reject", "reason": ...}`,
  strict body (422 otherwise); only while waiting for a decision (409 otherwise).
- Checkpoints go to the persistent state store (`cmdline-agent:<run_id>` threads). A run still in progress when
  the API stopped is shown as **interrupted** and never resumed silently.
- Audit: `command_line_agent_started` / `_completed` / `_quarantined` / `_failed` / `_decided`, using existing
  outcomes only, tool name `command_line_agent`. Investigator role required; `Cache-Control: no-store`.
- **Two bugs found and fixed while building this:**
  - 6b audit events were stored with tool name `[invalid_tool_name]`, because the new tool names were never added
    to the audit allow-list; the 6b test checked only the event type. Fixed, and the test now checks the tool name.
  - A start-up race: reading a run in the first instant after starting it returned 404 (no checkpoint yet). Seen
    once as a flaky test, reproduced on purpose by a new test that delays the first step, then fixed.

## P10c: dashboard (2026-12-25)

In the "Command-line review" section, a "Let the agent triage it" block: **Run agent** starts a run; the page
polls every 3 s and shows each step (load, plan, review per line with the AI's quotes, escalate, report), then the
rule-written report (each flagged line, who flagged it, rule titles with authors, AI quotes) and **Approve** /
**Reject** with a required reason. Status pill: running, waiting for your decision, approved, rejected,
quarantined, interrupted, failed. Text only; uses the signed-in analyst token. An existing layout test caught a
duplicate element id (`agent-trace`, already used by the P8 agent view); renamed to `cmd-agent-trace`.

## P10d: live check on the owner's laptop (2026-12-25, commit `e81bc6e`)

Real model (`qwen2.5:7b`, CPU). The owner signed in as `analyst1` in Claude's tab; Claude started the run, and
entered the owner's decision only after the owner said "approve".

- Trace: load (12 lines masked, rules flagged 6) → plan (the rules' 6 misses first) → PR-001 **no AI opinion** →
  PR-002, PR-008, PR-009 not flagged → **PR-011 AI flagged** (`del · /f · /q`) → **escalate**: nearby PR-010 and
  PR-012 moved to the front → PR-010 not flagged → **PR-012 AI flagged** (`odsync.exe · --connect · [IP_1]`) →
  PR-003 to PR-007 AI flagged (agreeing with the rules) → report.
- Report: "8 of 12 command lines need analyst review (2 flagged only by the AI). Priority high. Stop: all lines
  reviewed." Flagged by: rules and AI (PR-003 to 007), rules only (PR-010), AI only (PR-011, PR-012).
- Decision: **approved** by `analyst1`, reason "Log deletion and an unknown outbound program flagged; escalate the
  host to IR." Trace ends `human_review · approved`. No action was taken on any system.
- **Defect found:** PR-001, the first AI call of the run, got "no AI opinion": most likely the model load on CPU
  exceeded the 60 s per-call limit (not proven; the API log was not inspected). It did not change the outcome
  here (PR-001 is routine, and the report listed it as not reviewed by the AI), but a first line can matter.
  **Fixed after the check:** the first call of a run now allows 180 s, later calls 60 s; a test checks it. The
  fix has **not** yet been re-checked live.
- The MCP gateway was down during this check; the command-line agent does not use it.

**P10 status: complete** (agent, API, dashboard, live run with a real model and a human decision). Honest label
unchanged: a bounded agent whose next steps are driven by AI judgements, under policy.
