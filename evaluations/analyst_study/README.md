# Analyst study (register items 7 and 25)

The human comparison that register items 7 and 25 require: do analysts decide as well and faster with the
platform report than without it? **No analyst has taken part yet.**

## People

- **6 analysts: working SOC analysts only** (Tier 1-2 or equivalent). People in IT or other tech roles may
  do the **practice run**, but never count as study analysts. With fewer than 6 qualified analysts, the result
  is a labelled pilot, not acceptance.
- **1 case author and blind judge**, also a security practitioner, who never takes part as an analyst.
- Nobody involved sees the dev cases, the brief holdout cases or any results first.
- Consent and real names stay outside this repository. Analysts are A01..A06.

## Steps (everything is free; analysts install nothing)

Keep a private folder **outside** the repository, for example `C:\Users\you\study-private\`, for every file below
except the final analysis output.

1. **Case author** writes at least 20 cases using `evaluations/independent_review/REVIEWER_GUIDE.md`,
   including `gold.disposition` for every case. The owner validates the format:
   `python -m evaluations.diagnostics.verification_investigation_effectiveness --validate holdout.json`
2. **Owner signs off the thresholds** in `protocol.json` before anyone takes part:
   `python evaluations\analyst_study\session_kit.py freeze-protocol --signed-by "project owner" --out freeze.json`
3. **Select the 6 cases** (seeded, refuses to overwrite):
   `python evaluations\analyst_study\session_kit.py select --holdout holdout.json --out selection.json`
4. **Schedule** (Latin square), using the case codes printed by step 3:
   `python evaluations\analyst_study\analyst_study.py design --analysts 6 --cases C01 C02 C03 C04 C05 C06 > study.json`
5. **Practice run** (optional, recommended) with a non-study volunteer:
   `python evaluations\analyst_study\session_kit.py trial --out practice.html`
   It uses implementer-generated cases; practice answers are refused by `collect`.
6. **Analyst pages**: `python evaluations\analyst_study\session_kit.py packets --study study.json --selection selection.json --holdout holdout.json --out-dir pages`
   Send each analyst only their own `study-A0N.html`. They open it in a browser, work the 6 cases in order
   (about 2-3 hours, pauses allowed) and email back `answers-A0N.json`.
7. **Collect**: `python evaluations\analyst_study\session_kit.py collect --study study.json --answers answers-A01.json ... answers-A06.json`
8. **Judge page**: `python evaluations\analyst_study\session_kit.py judge-page --study study.json --selection selection.json --holdout holdout.json --out judge.html`
   Send only `judge.html` to the judge (never `study.json`: it shows the arms). They return `verdicts.json`.
9. **Collect verdicts**: `python evaluations\analyst_study\session_kit.py collect-judging --study study.json --verdicts verdicts.json`
10. **Analyse**: `python evaluations\analyst_study\analyst_study.py analyze --study study.json --freeze freeze.json > analysis.json`
    Commit only `analysis.json` and the freeze record. Keep the result whether the gate passes or fails.

## Pilot first (owner decision 2026-12-12)

Only 2 security practitioners are available now. The pilot uses **1 case author/judge + 1 analyst (P01)**.
It checks the kit with real people and gives first feedback. **It is not evidence that the platform helps
analysts**: no gate is applied, and the full analysis refuses a pilot. P01 does not take part in the full study;
the case author stays the judge and the same selected cases are reused.

- Steps 1 and 3 as above (cases, selection). Sign-off (step 2) can wait until the full study.
- Schedule: `python evaluations\analyst_study\session_kit.py pilot-design --analysts 1 --cases C01 C02 C03 C04 C05 C06 > pilot.json`
- Steps 6-9 as above with `--study pilot.json` (the page is `study-P01.html`).
- Summary: `python evaluations\analyst_study\session_kit.py pilot-summary --study pilot.json > pilot-summary.json`

## What each role sees

| Role | Sees | Never sees |
| --- | --- | --- |
| Analyst | Own sessions: the same evidence table in every arm; the platform report in assisted arms | Gold answers, other analysts, the holdout case IDs |
| Judge | Evidence, own gold answers, each answer's disposition and cited records | Arm, timing, analyst workload or confidence |

## Known limits

- Answer files are plain JSON; an analyst could edit theirs. The study relies on good faith.
- Timing counts only while a case is open and the tab is visible; it cannot detect someone looking away.
- The case author is also the judge, so their gold answers are not separately reviewed.
