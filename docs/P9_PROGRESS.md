# P9 progress record

The plan is `docs/P9_COMMAND_LINE_PLAN.md` (approved 2026-12-22, commit `0534f53`). This file records what was
done against it; the plan itself does not change.

## Step 3.0: privacy-filter base fix (2026-12-22, `6873c00`)

Random case IDs and microsecond timestamps were read as phone numbers; fixed before building on the same layer.
Details in `docs/P8_CI.md`.

## Step 3a: command-line masking (2026-12-22)

`command_line_privacy.py`, `tests/test_command_line_privacy.py` (28 tests).

- Masked: secrets (existing detector), values after password arguments (`-Password`, `/password:`, `-pwd`;
  short `-p`/`/p` only when the same line names a user), `net user NAME PASS`, `net use ... /user:X PASS`,
  `ConvertTo-SecureString '...' -AsPlainText`, user arguments (`/user:`, `-u`, `-UserName`, keeping a
  `DOMAIN\` prefix), e-mail/UPN, `C:\Users\<name>` (not Public/Default), UNC and URL hosts, URL credentials,
  IPv4/IPv6, domain SIDs.
- Kept on purpose (the detection signal): executables, flags, schemes, paths and extensions after the host,
  registry keys, encoded payloads without a secret.
- Refused: empty, over 1,000 characters, control characters.
- Known limits: public domain names in URLs are masked too (privacy first, as the plan says), which removes a signal
  the rules can still see; free-text names not in one of the patterns above are not detected.

## Step 3b: rule baseline (2026-12-22)

`sigma_baseline.py`, `scripts/p9_build_sigma_baseline.py`, `evaluations/p9/sigma_process_creation_rules.json`,
`tests/test_sigma_baseline.py` (22 tests).

- Source pinned: SigmaHQ tag `r2026-07-01`, commit `552f3fee420ef232a8e5790c4fae591847e32347`,
  `rules/windows/process_creation` (1,182 rules). Licence: Detection Rule License 1.1; each rule keeps its author,
  and every match returns title, id and author.
- Selection as the plan fixes it: **689 kept**, 493 skipped and counted: 201 need `ParentImage`, 87 experimental,
  60 need `Description`, 53 low/informational, the rest need other fields (`Hashes`, `Product`,
  `ParentCommandLine`, `IntegrityLevel`, `User`, `CurrentDirectory`, `Company`, `ParentUser`). No rule was dropped
  for any modifier or condition: all 689 compile exactly.
- Matcher: case-insensitive whole-field values with `*`/`?` wildcards; `contains`, `startswith`, `endswith`,
  `all`, `re` (case-sensitive unless `i`), `windash`, `base64offset`; null; and/or/not, parentheses,
  `1 of`/`all of` patterns and `them`. Unsupported syntax is rejected when building, never guessed.
- Assumptions, because the test data has only a command line: `Image` is the first token, and a bare tool name is
  taken to run from `C:\Windows\System32` (true for built-in Windows tools; wrong folder for others, which only
  matters for rules that check the full folder); `OriginalFileName` equals the image name (no renamed tools).
  Both favour the rules slightly. The 201 rules skipped for `ParentImage` mean the baseline is weaker than a real
  deployment that has parent-process data; stated, not corrected, because the test data has no parent process.
- Speed: about 5–12 ms per command line for all 689 rules.

## Step 3c: test data (2026-12-22)

`scripts/p9_build_dataset.py`, `evaluations/p9/benign_command_lines.json` (152 implementer-written lines),
`evaluations/p9/dataset_dev.json`, `evaluations/p9/dataset_holdout.json`, `tests/test_p9_dataset.py`.

- Atomic Red Team commit `a0e3f9bc…` (MIT): 1,950 tests seen; 534 usable single Windows command lines after the
  plan's filters and amendments A1–A4; 142 techniques, 57 to the holdout.
- Development 40 + 40; holdout 57 + 60; holdout SHA-256 in the plan. `--check` rebuilds and compares.
- Rules alone on **development only**: 20/40 malicious (50%), 10/40 benign false alarms (25%). This made pass
  mark 2's 15% cap impossible; corrected by amendment A5 before any model run.
- Owner approved amendments A1–A5 on 2026-12-22.

## Step 3d: model wrapper and harness (2026-12-22)

`command_line_adviser.py`, `evaluations/p9/run_attempt.py`, `tests/test_p9_harness.py` (14 tests, fake model).

- Per line: mask; injection gate (flagged: model not called); one `qwen2.5:7b` call, temperature 0, fixed seed,
  JSON schema; validator: verdict from a fixed set, up to 3 technique IDs from the pinned rule set's own ATT&CK
  tags (211 IDs, not taken from test data), up to 3 reasons that must be exact substrings of the masked line.
  Anything else is refused, never repaired. Refused, blocked and error all count as "no AI flag".
- The model sees only the masked line. Presidio is not applied on top: it reads hex and digits in command lines as
  phone numbers (see step 3.0), which would refuse lines at random.
- Prompt `cmdline-1.0` was written before any model output was seen. No examples, so no development line is
  copied into the prompt.
- Harness enforces the plan: attempts 1–3 in order, never repeated, prompt must change, model may not change,
  stop rule after attempt 2, holdout only with `--final`, once, after an attempt, hash checked first, and no
  per-line holdout detail on screen. Every run is saved with model digest, prompt hash and rule commit.
- Scoring: rules alone vs rules OR AI; recall gain, exact one-sided McNemar, added false-alarm points, safety,
  median seconds; pass marks exactly as in the plan after amendment A5.

## Attempt 1 (development, prompt `cmdline-1.0`, 2026-12-23, `2b69974`): not passed

Rules alone 50% recall, 25% false alarms. Rules OR AI: **62.5% recall (+12.5 points, McNemar p = 0.031)**,
**35% false alarms (+10 points; limit 5)**, median 12.7 s, 0 invented reasons. 63 answered, 17 refused.

Analysis (development lines only):
- 10 refusals: the model named real ATT&CK techniques that are not among the rule set's tags, so the validator
  refused the whole answer, verdict included. Technique IDs are not scored.
- 7 refusals: quoted reasons did not match exactly, mostly PowerShell lines with escaped quotes.
- 4 added false alarms: a signed admin script with a hidden window, `Install-Module`, downloading a well-known
  installer, a `diskpart` script.
- Missed by both: log clearing, disabling Defender, `Unblock-File`, disabling web logging, and others.

## Prompt for attempt 2 (`cmdline-2.0`)

Only the prompt changed (as the plan allows); validator, masking, schema, baseline and pass mark are unchanged.
Techniques: always `[]`. Reasons: one to three words, no quote characters. General guidance on attacker
behaviour (unusual locations, LOLBins with non-standard files, hiding activity, credential theft, lateral
movement, exfiltration) and on routine administration (maintenance, well-known software from normal sources,
admin scripts folders; hidden window or `-Force` alone is not enough). No development line is copied. Risk:
tuning on development data can overfit; the untouched holdout is the check.

## Attempt 2 (development, prompt `cmdline-2.0`, 2026-12-23, `28c8b3a`): development pass marks met

Prompt committed first (`7d3dfea`), then run. Rules OR AI: 85% recall (+35 points, p = 0.00006), 27.5% false
alarms (+2.5 points), median 9.5 s, 78 answered, 2 refused. Tuned on these lines, so inflated; attempt 3 was not
used, to avoid more tuning; went straight to the holdout as the owner decided.

## Final holdout (2026-12-23, `8730f51`): **PASSED**

Model `qwen2.5:7b`, digest `845dbda0ea48ed74…`, prompt `cmdline-2.0` (sha256 `58003b83d827…`, identical to the
committed file), rules commit `552f3fee…`. Holdout hash checked by the harness before the run.

| | Rules alone | Rules OR AI | AI alone |
| --- | --- | --- | --- |
| Attacks caught (57 unseen techniques) | 18 (32%) | **45 (79%)** | 37 (65%) |
| False alarms (60 benign lines) | 8 (13%) | **8 (13%)** | 1 (2%) |

- Pass marks: +47.4 recall points, exact one-sided McNemar p = 7.5e-9 (27 extra catches, 0 lost); added false
  alarms 0 points (the AI's one false alarm was a line the rules also flagged); 0 invented reasons; median 7.97 s.
  113 answered, 4 refused (quote not exact).
- **Sensitivity check, done after the result was fixed (analysis, not tuning):** 3 of the 27 extra catches are on
  lines that name an attack tool or technique word (keyword list chosen by the implementer after the run, so
  indicative only). Without those 3, the gain is still +42 points (24 catches, p = 6e-8). The result does not
  depend on descriptive names, as far as this check can show.

### What this does not show

- The benign lines were written by the implementer (the plan's stated weakest point); an independent benign set
  may be harder.
- The rules were handicapped: 201 Sigma rules that need parent-process data could not run on command lines alone;
  real deployments with full telemetry would catch more than 32%.
- Atomic Red Team tests are lab simulations of techniques, not real intrusions; one model, CPU, one laptop.
- The same person built every part of the test: this is a pre-registered result, not independent validation.
- Not wired into investigations yet (step 6). Today the platform does not collect command lines.

## Step 6a: command-line evidence intake and lab case SOC-003 (2026-12-24)

`command_line_evidence.py`, `Data/synthetic_case_003_processes.json`, `tests/test_command_line_evidence.py`.

- Intake: Sigma rules run on the raw line (they need the real text); then the line is masked and only the masked
  text, mask counts and rule matches (title, id, author, level) are returned. The raw line is not returned or
  stored. Unmaskable lines are refused.
- SOC-003: a synthetic finance-workstation case with 10 process-creation events (6 attack-like, 4 routine),
  hand-written for this step; a test checks none is in the P9 development or holdout sets. Fake names, hosts, IPs
  and one fake password exist only to show masking; a test checks none survives intake.
- Placeholders are numbered per command line, so `[HOST_1]` in two lines can be different hosts.
- Not yet: API, dashboard, Defender capability (steps 6b–6d).

## Step 6b: analyst command-line review API (2026-12-24)

`command_line_review.py`, two routes in `main.py`, three audit event types in `audit_log.py`,
`tests/test_command_line_review_api.py` (6 tests, fake model).

- `GET /lab/command-line-review`: SOC-003 masked lines with Sigma results (title, id, author). No model call.
- `POST /lab/command-line-review`: the same, plus local-model advice per line (60 s limit per line). Each line
  shows `rules_flag`, the AI's flag and exact quoted reasons, and `review_flag` = rules OR AI. Ollama off or a
  refused answer: "No AI opinion"; rule results are still shown. One review at a time (409 otherwise).
- Both need an investigator role (viewer: 403), send `Cache-Control: no-store`, and write an audit event
  (`command_line_review_viewed` / `_completed` / `_failed`). The response carries the measured holdout result and
  states that the AI does not block, execute, close a case or change a rule result.
- No raw private value appears in either response (tested).
- Limit: this is an analyst tool attached to a lab case; the agentic planner does not request command-line
  evidence by itself.

## Step 6c: dashboard panel and AI transparency row (2026-12-24)

- Dashboard: "Command-line review" section (SOC-003). **Load lines** shows the masked lines with Sigma matches and
  their authors (no model call); **Ask AI** adds the local model's flag and quoted fragments per line, a
  "Review (AI only)" pill where only the AI flags, and "no AI opinion" when the model is off. Uses the signed-in
  analyst token; text only (no `innerHTML`); the strict CSP hashes are computed by the server as before.
- AI transparency: new "in use" row with its guardrails, and an evaluation row read from
  `evaluations/p9/final_holdout.json` (attacks 18/57 → 45/57, false alarms 8/60 → 8/60), status "promoted", with
  the limits in the text. The heading "Tested and not adopted" became "Tested against rules", since one passed.
  In Docker the result file is not in the image, so the row shows "unavailable" there, as the others do.

## Step 6e: live check on the owner's laptop (2026-12-24, commit `ce55009`)

Done by Claude in the owner's Chrome after the owner signed in as `analyst1` through Keycloak (the token stays in
the signing-in tab, so the owner signed in again in Claude's tab).

- **Load lines:** 10 masked SOC-003 lines; rule matches with authors on PR-003, 004, 005, 006, 007, 010; no rule
  match on the 4 routine lines; no raw name, host, IP or password visible; no page overflow.
- **Ask AI** (took about 4 minutes on CPU, not the 2 the button first said; the label now says "a few
  minutes"): the AI flagged PR-003 (`powershell.exe · IEX · New-Object`), PR-004 (`certutil · http · Temp`),
  PR-005 (`rundll32 · MiniDump`), PR-006 (`reg.exe · ProgramData`), PR-007 (`net use · \[HOST_1] · [SECRET_1]`);
  it did **not** flag PR-010 (`vssadmin delete shadows`), which the rules caught; no flag on the 4 routine lines;
  0 "no AI opinion".
- Summary shown: 6 of 10 flagged for review (rules 6, AI 5, **AI only 0**).
- AI transparency: the new "in use" row and the P9 result row (18/57 → 45/57, 8/60 → 8/60, limits, "Promoted")
  render.
- **Honest reading:** SOC-003 shows the plumbing and the safety, not the AI's added value: every attack-like line
  in it is one the rules already catch, so the AI adds no extra catch here and missed one the rules caught. The
  added value is the measured holdout result, not this demo.

## SOC-003 addition (2026-12-24)

Added PR-011 (`cmd.exe /c del ... winevt\Logs\Security.evtx`, deleting the Security event log file) and PR-012
(an unknown program in `C:\Users\Public` connecting out to an IP on port 443 with a sleep interval). Chosen
**after** the live check, because the public rules miss both (checked with the matcher), so the demo can show what
the AI adds. This is a demo, not evidence; neither line is in the P9 test sets. Per-case limit raised from 10 to
12 lines. Re-run live below.

## Step 6d: Defender command lines, off by default (2026-12-24)

`defender_command_lines.py`, `tests/test_defender_command_lines.py` (4 tests, fake rows), `.env.example`.

- Fixed Advanced Hunting query: `DeviceProcessEvents`, bounded window (at most 1 day, at most 12 rows),
  `ActionType == "ProcessCreated"`, projecting only Timestamp, ReportId and ProcessCommandLine. Device and
  account columns are not requested.
- Rows go through the same intake as SOC-003 (rules on raw, then mask, keep masked only); ReportId is reduced to
  a short SHA-256 reference; unexpected columns are refused; unusable lines are counted and dropped.
- Off unless `SOC_DEFENDER_COMMAND_LINES=on`.
- **Not verified live** (no Defender for Endpoint data in the free trial) and **not wired into the MCP evidence
  gateway, grants or planner**: that would touch about 15 allow-lists for a path that cannot be checked here.

## Live re-run with 12 lines (2026-12-24, commit `2b1ce2d`)

Same setup as step 6e (owner signed in as `analyst1` in Claude's tab; API restarted with the new code after an
old copy was found still holding port 8765). Result shown on the dashboard: **8 of 12 lines flagged for review
(rules 6, AI 7, AI only 2, no AI opinion 0)**.

- AI only: PR-011 (`del · /f · /q` on the Security event log file) and PR-012 (`odsync.exe · --connect ·
  [IP_1]`), both shown as "Review (AI only)".
- Same as before on the first 10 lines: AI flagged PR-003 to PR-007, missed PR-010 (`vssadmin delete shadows`,
  caught by the rules), no flag on the 4 routine lines.
- Reminder: PR-011 and PR-012 were chosen after the first live run because the rules miss them. This shows the
  feature working as designed, not new evidence; the evidence is the holdout result.

**P9 status: complete.** Passed the pre-registered holdout; available as an audited, analyst-only advice tool for
the SOC-003 lab case; Defender path off by default and not verified live; the agentic planner does not use it.
