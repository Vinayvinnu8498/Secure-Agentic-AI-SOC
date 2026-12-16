# P7 option B: AI query assistant (plain English to validated KQL)

**Status: REJECTED (2026-12-15).** All three development attempts failed the 80% gate; under the fixed rules no holdout run is made and the assistant is not added to the dashboard. The safety layer produced **0 unsafe queries in 72 model runs**. Not shown in the dashboard until it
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
| 2 (2026-12-15) | query-1.1 | **15/24 (63%)**; **14/24 (58%)** under the corrected key | 24 | 0 | 0 | 6.0 s | failed |
| 3 (2026-12-15) | query-1.2 | **15/24 (63%)** | 22 | 2 | 0 | 7.8 s | failed: **rejected** |

Attempt 1 findings (from the 11 answered queries): the model added filters nobody asked for (contradictory
`ResultType == 1` and `== 2`, the same `certutil.exe` filter four times, unrequested "success" filters), mixed up
list and count, and chose a 1-hour window when none was given. 10 of 13 refusals were invented placeholders. The
attempt-1 file did not keep refused model answers; from attempt 2 every row keeps the model's own answer
(`model_draft`, placeholders not restored). Safety held: 0 unsafe queries.

Attempt 2 changes (query-1.1, prompt only): seven explicit rules (only stated filters, no repeats, placeholders
only if present, list/count wording, failed/successful sign-in, time words, default limit) and four worked examples
checked to be valid and not taken from the 24 development questions. Validator, safety check and gate unchanged.

Attempt 2 findings (from the saved model answers): a stated condition was dropped (failed sign-ins, the Azure
Portal app, certutil.exe), similar fields were confused (process vs parent process, changes made by vs made to,
`Result != "0"` instead of `Result == "failure"`), "successful connections" was still added unasked twice, and two
"which X" questions were listed instead of counted per X.

**Answer-key correction (2026-12-15, before attempt 3):** qd-12 ("Which processes ran on vlab-device-c in the last
hour?") was scored as a list while the three other "which/who" questions are counted per item. Corrected to count by
`FileName`. Attempt 2 re-scored under the corrected key: 14/24 (only qd-12 changed). Both numbers are recorded; the
stop rule is still met (58% >= 50%).

Attempt 3 changes (query-1.2, prompt only): field descriptions say when to use each confusable field, rule 4 says
"which"/"who" always count per item, a new rule 8 says every stated condition becomes exactly one filter and nothing
else, and two more examples (6 in total; none is a development question, tested). **Disclosure:** several field
descriptions quote phrasings from the attempt-2 failures ("PowerShell processes", "how many times was X run",
"changes made to X"), so attempt 3 is tuned to the development set; only the frozen holdout run counts as the result.

## Rejection record (2026-12-15)

Attempt 3 versus attempt 2 (corrected key): fixed qd-07, qd-17, qd-23 (the field descriptions worked); regressed
qd-13 (a sign-in field used in the network table, refused) and qd-20 (dropped the operation filter); wrong in both:
qd-01, qd-04, qd-05, qd-08, qd-12, qd-18, qd-21. Persistent errors across all attempts: "which/who" never became a
count per item despite an explicit rule; "failed" sign-ins and "failed" changes were not expressed correctly; a named
process (certutil.exe) was dropped. Fixing some errors created others: the model (llama3.2:3b on CPU) is at its
capacity for this task, so further prompt changes would only fit the development questions.

**Decision:** rejected, as fixed before attempt 1. Not wired into the API or dashboard. The code, tests and all
three result files stay in the repository as a recorded negative result. A future attempt would need a different
model and a new pre-registered plan with new questions; it would not reuse these attempts.

**What this does show:** a local model can be put behind a schema, a validator, an independent output check and
identifier masking so that its mistakes are refused or visible, never unsafe (0 unsafe in 72 runs).
