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
