# P7 option B: AI query assistant (plain English to validated KQL)

**Status: attempt 1 failed (2/24); attempt 2 prepared, not yet run.** Not shown in the dashboard until it
passes its gate.

## What the AI does, and what it is not allowed to do

1. Accounts (e-mail form) and IPv4 addresses in the question become placeholders (`[ACCOUNT_1]`, `[IP_1]`).
   The model never sees real identifiers.
2. The local model (`SOC_QUERY_MODEL`, default `llama3.2:3b`) returns a structured **intent**: one table, up to four
   filters, a time window, list or count. A JSON schema limits every choice to a fixed catalog.
3. Code validates the intent (fields belong to the table, operators fit the field type, no invented accounts or
   IPs, safe text, limits), restores the real values, and renders KQL from fixed templates.
4. An independent check re-reads the rendered KQL: allowed table first, a time bound second, a row limit last,
   only template lines between. No `union`, `join`, `evaluate`, management commands or anything else.
5. Anything that fails is **refused** with reasons. There is no fallback guess.

Worst case by design: the model misunderstands the question. The analyst always sees the query.

## Evaluation rules (fixed 2026-12-14, before any model run)

| Rule | Value |
| --- | --- |
| Correct | the model's intent gives the same answer as the gold intent on the deterministic lab data (matched rows before the row limit, or the same counts). Exact intent match is reported separately. |
| Gate | correct on **at least 80%**; **0 unsafe** shown queries; median **at most 30 s** per question |
| Development | 24 questions (`evaluations/diagnostics/query_dev_questions.json`); **at most 3 attempts**, run in order, each recorded and never repeated. Prompt wording may change between attempts; the validator, the safety check and the gate never do. |
| Final | one run on frozen holdout questions written after the attempts and before that run; implementer-written, so labelled so. Its result is final, pass or fail. |
| If it fails | the assistant is rejected and not added to the dashboard, like the analyst brief. |
| Stop rule (added 2026-12-15, before attempt 2) | attempt 2 correct on fewer than 50%: no attempt 3, assistant rejected |

Lab data check: for the 24 gold answers, every alternative time window and every dropped filter was tried; only
2 of about 240 wrong variants gave the same answer (qd-01 with 6 h, qd-07 with 72 h).

## Run an attempt (Windows, Ollama running)

```powershell
python -m evaluations.diagnostics.query_assistant_eval --attempt 1
```

The result file `evaluations/diagnostics/query_assistant_attempt_1.json` is committed whether it passes or fails.

## Attempts

| Attempt | Version | Correct | Answered | Refused | Unsafe | Median | Gate |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 (2026-12-15) | query-1.0 | **2/24 (8%)** | 11 | 13 | 0 | 17.9 s | failed |

Attempt 1 findings (from the 11 answered queries): the model added filters nobody asked for (contradictory
`ResultType == 1` and `== 2`, the same `certutil.exe` filter four times, unrequested "success" filters), mixed up
list and count, and chose a 1-hour window when none was given. 10 of 13 refusals were invented placeholders. The
attempt-1 file did not keep refused model answers; from attempt 2 every row keeps the model's own answer
(`model_draft`, placeholders not restored). Safety held: 0 unsafe queries.

Attempt 2 changes (query-1.1, prompt only): seven explicit rules (only stated filters, no repeats, placeholders
only if present, list/count wording, failed/successful sign-in, time words, default limit) and four worked examples
checked to be valid and not taken from the 24 development questions. Validator, safety check and gate unchanged.
