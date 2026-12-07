# Qwen reasoning comparison

The completed local run compares `qwen3:4b-thinking` on the original and
expanded question inventories. Both arms replayed the same 29 previously
evaluated cumulative evidence stages across 14 synthetic incidents. The
runner used `think: false`, temperature 0, context 4,096, seed 42 and an
80-token generation bound. No provider queries or tool actions occurred.
The output measures a counterfactual question choice. The deterministic
policy stayed authoritative, with human review required.
[Frozen input](enterprise_reasoning_holdout.json) ·
[Historical matched results](enterprise_reasoning_results.json)

| Arm | Agreement across all 29 stages | Gains / regressions | Calls / verified / fallback | Median call | Reported prompt / generated tokens |
| --- | ---: | ---: | ---: | ---: | ---: |
| Historical deterministic | 23/29 | — | 0 / — / — | — | — |
| Historical Llama 1B | 23/29 | — | — | — | — |
| Historical Llama 3B | 15/29 | — | — | — | — |
| Qwen, original inventory | 23/29 | 0 / 0 | 14 / 14 / 0 | 6.01 s | 2,872 / 287 |
| Qwen, expanded inventory | 22/29 | 0 / 1 | 20 / 19 / 1 | 8.73 s | 5,540 / 387 |

On the 14 stages that invoked Qwen with the original inventory,
the original and expanded arms agreed with the rubric on 12/14 and
11/14 respectively. The expanded arm repeated the same 14 calls with
one fallback and increased the matched median from 6.01 s to 8.65 s.
Resource counts include the metrics returned in the saved execution.
The fallback has no recorded token counts. Qwen's original inventory
therefore matched deterministic policy at additional inference cost.
The expanded inventory also added a question-choice regression. The
comparison used a previously evaluated holdout and leaves independent AI
value, case acquisition, and analyst effort unverified.
[Sanitized Qwen receipt](qwen_reasoning_comparison_v1_results.json)

## Compatibility observation

The operator reported an installed Q4_K_M `qwen3:4b-thinking` model, a
completed simple response in 92.38 seconds with thinking enabled and
4.40 seconds with thinking disabled, and an incomplete result with
thinking enabled at a 256-token budget. No separate compatibility
transcript was available in the workspace. Those observations are
user-reported and distinct from the recorded comparison.

## Receipt verification

Offline review checked the 60 original JSONL records, manifest and source
file hashes, frozen corpus checksum, matching stage keys and expected answers
for all 87 prior deterministic/Llama rows, both Qwen arms, safety flags, and
the recomputed final summary. The saved receipt contains controlled labels,
counts, timings and hashes. The source log stays ignored. No inference was
rerun during receipt creation.
[Comparison runner](qwen_reasoning_comparison.py) ·
[Checksum](enterprise_reasoning_holdout.sha256)
