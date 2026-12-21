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
