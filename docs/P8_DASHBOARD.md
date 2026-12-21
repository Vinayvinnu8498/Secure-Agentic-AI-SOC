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
