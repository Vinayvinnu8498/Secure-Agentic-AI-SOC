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
