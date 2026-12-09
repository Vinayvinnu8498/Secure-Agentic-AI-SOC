# Analyst study (register item 7)

This is the executable protocol for the human comparison that register items
7 and 25 require. **No analyst has taken part yet.** The study is blocked by
an external dependency: it needs qualified analysts and a blinded adjudicator.

## What is fixed before anyone takes part

- `protocol.json`: arms, measures, blinding and the pass/fail gate. Its
  status is `proposed_requires_signoff`. The project owner (and ideally the
  adjudicator) must agree to the thresholds **before** enrolment. After
  sign-off, record its SHA-256 in a freeze file. The analysis refuses to run if
  the protocol changes afterwards.
- The gate: each assisted arm must show
  - accuracy no worse than manual by more than 10 percentage points (lower
    95% bound);
  - at least 20% less active time than manual (lower 95% bound);
  - no added critical errors;
  - zero accepted unsupported claims.

## Steps

1. Get the independent holdout cases first (`evaluations/independent_review`).
   The study uses those cases, never the dev cases.
2. Generate the schedule, for example with 6 analysts and 6 cases:

   ```powershell
   .\.venv\Scripts\python.exe evaluations\analyst_study\analyst_study.py design --analysts 6 --cases C01 C02 C03 C04 C05 C06 > study.json
   ```

3. Run the sessions in the scheduled order. Record each session in
   `observations`, and each blinded verdict in `adjudications`. The
   adjudicator never sees the arm.
4. Check the records: `analyst_study.py validate --study study.json`.
5. Analyse: `analyst_study.py analyze --study study.json --freeze freeze.json`.
   Keep the output whether the gate passes or fails.

Keep `study.json`, consent records and free-text notes **outside** this
repository. Commit only the sanitized analysis output.
