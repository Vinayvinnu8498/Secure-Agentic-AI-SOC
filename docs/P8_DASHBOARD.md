# P8 step 1 — Dashboard redesign

Owner feedback (2026-12-16): the dashboard looked generic and opened on empty states.
Design mock-up approved by the owner on 2026-12-17: analyst console, agent trace, quarantined case.
Mock-up content rules: case events and gaps from the committed synthetic case; AI numbers from committed results;
AI wording and trace step values marked as examples.

## 1a — New look and layout (built 2026-12-17)

- Same page, same script: every element the script uses is kept (84 IDs, case rows, pipeline steps, copilot form).
  `tests/test_dashboard_layout.py` fails if one goes missing or is duplicated.
- Layout: top bar (status, signed-in user, refresh); left rail (sections, case queue as cards); centre (case header
  with priority/status/action strip and the 5-step workflow, replay summary, run, copilot); right (sign-in, review and
  decision, system status); below (AI transparency, response workbench).
- Look: graphite background, amber for "needs the analyst", blue for AI content, monospace for IDs and times.
- No third-party requests: no web fonts or remote scripts (IBM Plex is used only if installed). This also prepares
  for a Content-Security-Policy.
- Only script change: the header shows the Keycloak user and resets on sign-out.
- Workflow step descriptions are hidden on screen but kept for screen readers.

Checked in the build workspace (Chromium, API in local mode): no page errors; case switching, analyst connect and
an SOC-001 run rendered (the run ended quarantined because this workspace has no model or lab evidence files);
phone width stacks correctly.

Not yet: evidence timeline (1b), agent trace view (1c), quarantine view (1d), live run with the model on the owner's
laptop.

1a committed as `f60cb36` (2026-12-21) after the owner checked it in their own browser; pre-push scan CLEAN (104 commits).

### Windows test run, 2026-12-21: one intermittent failure (open)

- Full suite on Windows: 1 failed, 1,936 passed, 30 skipped, in 6 min 7 s (the 16 Dec run took about 3 minutes).
- Failed: `tests/test_microsoft_snapshot_privacy.py::test_adaptive_snapshot_restore_response_and_segmented_audit_are_minimized`
  (`record_count` 0, expected 7). This P6 test does not touch the dashboard.
- Run alone right after: **5 passed in 12 s**. The same file passes in the Linux workspace on the same date.
- Likely cause, **not proven**: a time limit hit while the laptop was slow (the retrieval path has a 30 s gateway limit
  and 5 s database-lock limits). Kept open as a P6 item; if it fails again it is fixed before new work.

## 1b — Evidence timeline (built 2026-12-21)

- `GET /alerts/agent/investigations/{id}/evidence`: only for the analyst who owns the investigation (others get 404,
  no token 401); never cached.
- Built only from `validated_evidence_case`: the evidence that passed validation and the injection scan, i.e. what
  the model was allowed to read. A quarantined run returns 409, so blocked or raw evidence is never shown.
- Five fields per event (`event_id`, `time`, `source`, `type`, `details`), at most 200 events and 500 characters
  per field, plus the case's known gaps (`evidence_timeline.py`).
- Dashboard: "Evidence timeline" table and "What we can't tell yet" box, loaded after each run; rows are built with
  `textContent`. Sign-in card now states the active sign-in mode.
- Wording corrected before shipping: the first draft said a quarantined run meant "nothing reached the AI". A run
  can also be quarantined after the model answered (rejected output), so the page now says only that evidence from a
  quarantined run is not shown.

Checked in the build workspace: 12 new tests (owner only, 401/404, 409 for quarantined, unknown or missing
evidence, no extra fields, size limits, safe rendering). A real SOC-001 run here was quarantined
(`EVIDENCE_INTEGRITY_FAILED`; no model and no lab evidence store in this workspace) and the page showed the
quarantine message with no rows. The table drawing was then checked in a browser with the committed synthetic case
fed to the page (a drawing test, not a live run): 5 rows, 4 gaps, no page errors, phone width scrolls sideways.

Not yet: a live run with admitted evidence on the owner's laptop.

1b committed as `d823274` (2026-12-21); pre-push scan CLEAN (105 commits).

### 1b live run on the owner's laptop (2026-12-21)

- Keycloak sign-in as analyst1 (top bar: "analyst1 · security_analyst · Keycloak"), Ollama and the MCP gateway running.
- SOC-001 run reached analyst review. The evidence timeline showed the 5 admitted events (EV-001 to EV-005) and the
  4 known gaps from the real run.
- The protected report matched the timeline: 5 observations each citing its own event, one hedged hypothesis citing
  EV-001 to EV-003, ATT&CK candidate T1110, gaps and read-only next steps.
- Seen on the owner's desktop: the Detail column needed sideways scrolling (the phone-width rule also applied on a
  scaled desktop). Fixed in 1c.

## 1c — Agent trace view and honest AI labels (built 2026-12-21)

**Correction found while building 1c (owner's question: is the report really AI-written?).** In the evidence report
path the model does not write the report. The rules compile a claim contract of evidence-supported options from the
admitted evidence; the model only picks which option leads (`analyze_bounded_evidence_case_with_ollama`,
`evidence_claim_contract.render_claim_report`). For SOC-001 there are 4 options; the 21 Dec run chose
"authentication follow-up". Three places described this wrongly and are corrected:
- the AI transparency panel said "Alert analysis: Drafts an analysis of a validated alert" → now "Report focus", with
  the role stated exactly;
- the same panel said "Investigation steps: none (rules decide)" with no exception → true for Microsoft investigations
  only; SOC-001's optional evidence selection does use the model, within limits, and is now its own row;
- the dashboard said "AI-generated content", "View protected AI report", "Reject AI report" → reworded; the review
  panel now states "AI chose to lead with: … (1 of N allowed options)" from the API (`ai_choice` in the preview).

**Trace view.** When "Bounded agentic evidence selection" is on, the page shows each step the AI chose (category and
event IDs), the stop reason checked by policy, the coverage (successful sign-in seen, activity after sign-in seen,
still needed), and the rules the agent cannot break. Each rule was checked against `soc_graph.py`, and a test ties
the list to the code. The mock-up's "gateway checked role and case grant" on every step was dropped: in this path the
gateway is used only when the MCP option is on. The model's own reasoning text is never shown.

**Fixes.** `[hidden]` now always wins over a style's display (found by Claude in the owner's Chrome: Sign out showed
while signed out). The timeline's minimum width applies only on small screens.

Checked in the build workspace: 1,956 tests pass; the trace drawing was checked in a browser with a realistic API
answer (a drawing test, not a live run): 2 steps, stop "enough evidence", no page errors; Sign out hidden while
signed out.

### 1c live run on the owner's laptop (2026-12-21), checked by Claude in the owner's Chrome

- Owner signed in to Keycloak as analyst1 in the tab; Claude never typed the password.
- SOC-001 with bounded agentic evidence selection, Ollama and the MCP gateway running. Real trace: step 1 AI chose
  `authentication` (EV-001, EV-002, EV-003); step 2 AI chose `device` (EV-004); stop `sufficient_evidence`
  (successful sign-in seen, activity after sign-in seen, still needed: none). EV-005 (file) was not collected, and the
  timeline correctly showed 4 admitted events. The mock-up's example run happened to match this real run.
- Sign out was hidden while signed out (the `[hidden]` fix works in the owner's Chrome).
- The "AI chose to lead with" line did not appear. Claude checked `/ai/transparency` in the same Chrome and found the
  API still answering "Alert analysis": the API had not been restarted after the zip was installed, so the old Python
  code was running while the new page was served. Not a 1c defect; to be re-checked after a restart.
- **New defect found:** with the report loaded, the page was wider than the window. Reproduced in the workspace with
  the real SOC-001 report from `render_claim_report` (page 1,365 px in a 1,280 px window). Cause: the "Cited evidence
  IDs" labels could not shrink or wrap. Fixed: labels stack under their text and wrap; the side column may shrink.
  After the fix the page fits at 1,024, 1,280 and 1,440 px, and the "AI chose to lead with … (1 of 4 allowed
  options)" line showed with the new API code.
- Also seen: the readiness pill read "degraded" for a moment at page load while `/health/ready` reported all checks ok
  seconds later. Likely a short time limit on the model check while Ollama is busy; open, small.

1c committed as `f449b16` (2026-12-21) after the live check below; pre-push scan CLEAN (106 commits).

### 1c live re-check after the API restart (2026-12-21, Claude in the owner's Chrome)

- `/ai/transparency` now answered "Report focus": the new code was running.
- New SOC-001 agent run: same trace (authentication, then device, then `sufficient_evidence`).
- The review panel showed "AI chose to lead with: 'Repeated failed logins and a successful login may indicate
  unauthorized access; …' (1 of 3 allowed options)". Three, not four: the agent did not collect the file event, so the
  rules offered no file-access option. The option count follows the admitted evidence.
- No sideways page scroll with the report loaded: the overflow fix is installed.
- Only viewed; no decision was made by Claude.

## 1d — Quarantine view (built 2026-12-21)

Owner's choice (2026-12-21): quarantine view only. The injection test case (`CASE-001-PI-01`) stays in the tests: the
evidence gateway approves only SOC-001, and making the attack case runnable would change that security boundary.

- When a run is quarantined, a red "Quarantined" panel appears at the top of the case: each reason in plain English
  with its code, any evidence-problem counts, and "Report: none produced · Evidence: not shown · Action executed
  (from the API) · Analyst review: required".
- Built only from the API's fixed reason codes and counts, never model text. A test checks that every code
  `build_safe_diagnostics` can return (16) has an explanation.
- The mock-up's "AI analysis: not run" was dropped: some quarantines happen after the model answered.

Checked in the build workspace with a real run (no faked data): SOC-001 was quarantined with
`EVIDENCE_INTEGRITY_FAILED` because this workspace has no model; the panel explained it as "the model's answer was
missing or could not be verified", action executed No, no page errors, page fits at 1,280 px.

A live quarantine on the owner's laptop can be produced honestly by running SOC-001 with Ollama stopped (the model
call fails and the run must fail closed).

1d committed as `de6e692` (2026-12-21); pre-push scan CLEAN (107 commits).

### 1d live run on the owner's laptop (2026-12-21, Claude in the owner's Chrome)

- First attempt: the owner closed the Ollama window, but `/health/ready` still reported `local_model: ok` and the
  run reached review normally. Closing the window had left Ollama's background process running. No decision was
  made on that run.
- The owner then stopped every Ollama process (`Get-Process ollama* | Stop-Process`; nothing left running).
- SOC-001 run: **fail closed**. The red Quarantined panel showed `EVIDENCE_INTEGRITY_FAILED` ("the model's answer
  was missing or could not be verified"), Report none produced, Evidence not shown, Action executed No, Analyst
  review required. The decision gate said the case was not at the review checkpoint.
- Seen and fixed: the status box and the workflow line said "Completed" for this quarantined run. They now say
  "Quarantined" / "workflow finished, outcome quarantined".

## Step 1 closing record (2026-12-21)

**Built and checked live on the owner's laptop:** new analyst-console look (1a), evidence timeline (1b), agent trace
and honest AI labels (1c), quarantine view (1d). Commits `f60cb36`, `d823274`, `f449b16`, `de6e692`.

**Fixed along the way, each found by looking at the real page:** hidden buttons showing (Sign out), page wider than
the window with a report loaded, Detail column cut on a scaled desktop, "Completed" shown for a quarantined run.

**Corrected:** the product described the report as AI-written. The model only picks which evidence-backed option
leads; the rules write the text. The panel and the review now say so.

**Readiness flicker:** the page sometimes read "degraded" for a moment while `/health/ready` reported all checks ok
seconds later. The model check uses `127.0.0.1` (not the Windows IPv6 delay seen with Keycloak), so the likely cause
is a CPU-only Ollama answering slowly while busy. The optional check's limit is raised from 1.5 s to 3 s. Cause not
proven; to be watched.

**Still open after step 1:**
- No Content-Security-Policy (next: P8 step 2).
- The injection attack case is not runnable from the dashboard (owner's choice; it stays in the tests).
- The intermittent Windows test failure from 21 Dec (P6 snapshot test) stays open.
- Keycloak runs in development mode only.

