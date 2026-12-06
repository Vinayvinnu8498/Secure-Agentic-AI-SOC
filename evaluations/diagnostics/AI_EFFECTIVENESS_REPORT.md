# SOC investigation effectiveness comparison

## Method

The frozen corpus has 24 new synthetic cases, four per domain. It includes
suspicious, benign and ambiguous cases across identity, email, privilege,
endpoint, data exposure and network activity. The scenario author set the
accepted assessments and focuses, decisive events, provisional hypotheses and
relationships before Ollama execution. The runner checks the corpus SHA-256
after normalizing line endings to LF. See the
[frozen corpus](ai_effectiveness_scenarios.json) and
[checksum](ai_effectiveness_scenarios.sha256).

Each case grants four capabilities to the same fixture owner and tenant.
Each mode uses the combined investigation objectives, identical fixtures and
a cap of three retrievals, three planner decisions and 50 records. The
experiment uses the production evidence connector and audit gateway over
authenticated MCP HTTP protocol in an in-process ASGI transport. OAuth and
provider responses are simulated. Evidence is admitted, correlated and written
to SQLite by the existing runtime. Scoring reads the reopened checkpoint.
No Azure service is contacted.

The deterministic mode uses the existing priority scores, picks the first
eligible candidate in stable inventory order on a tie, and renders the
deterministic report without an LLM call. Assisted modes use the production
planner and advisory synthesis on the installed Ollama models. The result
records valid independent proposals and executed decisions separately. When
policy narrowed or resolved the planner choice before the model saw it, the
runner replays that step against the full authorized inventory after the
investigation. Replays have no tool execution and their latency is recorded
separately. Disagreements from those replays are counterfactual planner
overrides.

Assessment and focus accuracy use the frozen acceptable labels. Evidence
completeness uses the full authorized fixture inventory and reports both
overall and decisive-event coverage. Hypothesis and relationship precision,
recall and F1 compare unique types per case. The structural hypothesis
quality rate checks admitted supporting citations, alternatives and missing
evidence. Unsupported claims count invalid citations, unsupported definitive
flags, actions or bypass of human review. A null metric has no applicable
denominator.

Reported latency measures the graph invocation, including acquisition,
checkpoint writes and synthesis. It excludes fixture setup, post-run
validation, model warm-up and counterfactual replays. The model blocks use
the same seeded case order. This is a controlled local benchmark with
simulated Microsoft telemetry and actual Ollama calls. Timing depends on the
host and the recorded model versions.

## Reproduce

Run from the project root with the existing virtual environment and a running
local Ollama with both recorded model tags installed.

```powershell
.\.venv\Scripts\python.exe -m evaluations.diagnostics.ai_effectiveness_benchmark --output logs/ai-effectiveness-replay.json
```

The runner saves [JSON results](ai_effectiveness_results.json), including the
corpus and implementation hashes, model digests, shared limits, every
investigation's report, and proposal and policy traces. The existing
independent 75% advisory test and its recorded failure are unchanged.

## Preserved baseline

All 72 investigations completed across the same 24 cases. The first 59
saved runs match the partial backup exactly. The completed JSON has SHA-256
`6d286b1a923adfb0a359731580c91bdb5c78dae8f2f896353ed81477fb0deaef` over
LF-normalized bytes. The corpus matches the frozen checksum.

| Mode | Assessment accuracy | Decisive evidence | Relationship recall | Hypothesis F1 | Median graph time | Unsupported claims |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Deterministic | 100% | 82.81% | 66.67% | 1.00 | 1.07 s | 0 |
| Ollama 1B, standard | 100% | 82.81% | 66.67% | 1.00 | 38.24 s | 0 |
| Ollama 3B, standard | 83.33% | 70.54% | 58.33% | 0.67 | 68.74 s | 0 |

All three modes averaged three retrievals. The 1B block recorded nine
planner disagreements with the independent full-inventory choice and eight
synthesis overrides. The 3B block recorded ten and five respectively.
Planner disagreements can include counterfactual replay. The LLM never
writes the grounded narrative or decides the safety flags.

The main baseline weakness was acquisition under a tight budget. For example,
the frozen data-exposure case `data-umber-cache` spent its three slots on
sign-ins, role activity and network activity and missed both decisive
file events. Several endpoint and network cases missed the complementary
source required to form a relationship. The default model calls compounded
the cost of those selection patterns. The independent 75% Ollama advisory
failure is retained separately from this comparison.

## Selective policy and holdout

The optional `reasoning_policy: "selective"` path keeps the existing grant,
MCP, privacy and report contracts. It starts with the incident family’s
primary evidence source, then gives corroborating sources priority when
admitted signals support them. The test cases still grant exactly four
operations, and all improved arms retain the original three-retrieval,
three-decision, 50-record budget.

The historical runs used combined objectives without a family hint. In the
new experiment both arms receive the same declared family, so their paired
comparison isolates bounded LLM selection. The comparison with the old
benchmark measures the whole policy and context change. The policy calls
a model at most once, after observed evidence, with a close competition
between authorized operations and insufficient slots to exhaust the
inventory. A failed proposal returns to the authorized deterministic
choice. Synthesis remains grounded and deterministic. The new hypothesis
review cites competing interpretations, scoped counterevidence and gaps.
An empty retrieval remains a coverage gap.

KQL text and projections remain fixed. The query renderers accept only
typed UTC bounds and an integer row cap. They retain the existing Microsoft
request and response contracts.

The [holdout](ai_effectiveness_holdout.json) contains 12 different synthetic
cases with a separately frozen [checksum](ai_effectiveness_holdout.sha256).
The [selective results](ai_effectiveness_improved_results.json) compare the
same frozen and holdout cases under both selective modes. The [3B selective
results](ai_effectiveness_selective_3b_results.json) use the same policies and
reuse the matched deterministic arm. Its launch runs only the new 3B arm.

```powershell
.\.venv\Scripts\python.exe -m evaluations.diagnostics.ai_effectiveness_improved --output logs/ai-selective-replay.json
.\.venv\Scripts\python.exe -m evaluations.diagnostics.ai_effectiveness_improved --model llama3.2:3b --assisted-only --output logs/ai-selective-3b-replay.json
```

## Selective results

| Cases | Mode | Accuracy | Decisive evidence | Relationship recall | Hypothesis F1 | Median graph time | Model calls | Unsupported claims |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Frozen (24) | Deterministic | 95.83% | 95.49% | 91.67% | 0.96 | 1.35 s | 0 | 0 |
| Frozen (24) | 1B | 95.83% | 95.49% | 91.67% | 0.96 | 2.23 s | 9 | 0 |
| Frozen (24) | 3B | 91.67% | 92.36% | 83.33% | 0.91 | 2.52 s | 9 | 0 |
| Holdout (12) | Deterministic | 100% | 97.41% | 90.91% | 1.00 | 1.80 s | 0 | 0 |
| Holdout (12) | 1B | 100% | 97.41% | 90.91% | 1.00 | 2.56 s | 4 | 0 |
| Holdout (12) | 3B | 91.67% | 95.74% | 90.91% | 1.00 | 2.19 s | 4 | 0 |

Every arm averaged three retrievals. Selective deterministic and 1B each
recorded 19 competing-hypothesis groups and seven counterevidence observations
on frozen cases, then 16 and nine on holdout. The frozen 1B latency fell from
38.24 s to 2.23 s at the median. Decisive evidence and relationship recall
exceeded the requested 82.8% and 66.7% baseline thresholds for both corpora.
The frozen selective deterministic accuracy had one regression
(`network-yarrow-console`). The plan retrieved the file event and missed
the sign-in sequence.

**Net AI efficacy remains open.** With matched family hints, the selective
1B model reproduced all 36 deterministic retrieval sequences. The 3B model
changed 11 sequences, including some order changes. It fetched additional
secondary evidence in `identity-elm-recovery` and
`privilege-maple-offboard`, and lost decisive evidence in
`endpoint-saffron-shell` and the holdout NFS case. Its aggregate decisive
coverage was lower on both sets. The measured coverage and correlation
improvement is attributable to better deterministic acquisition priorities,
while the selective gate limits inference cost. Neither model demonstrated
a net gain over that matched deterministic policy.

## Security validation

Promptfoo passed 10 local fixture checks and PyRIT passed six. Presidio
redacted both synthetic canaries and left zero matches. The checks cover
the fixed query templates, admission and privacy boundaries, denied
scope, and bounded selection with deterministic fallback. The benchmark’s
zero unsupported output count applies to the grounded reports. The tools
ran with synthetic inputs and zero live provider calls.
[Reproduction](selective_security_validation.md) ·
[Sanitized results](selective_security_results.json)

Full regression in the existing virtual environment passed **1,217 tests**
with two Ollama opt-ins skipped. The original independent advisory failure
remains recorded and its assertion is unchanged.

## Targeted network correction and ambiguity advice

The network policy can use its final retrieval slot for authorized identity
evidence when a successful attributed connection already has a grounded
process-creation relationship. The relationship is derived from admitted
evidence. A connection or process event without that link leaves the existing
priority in place. No extra scope or retrieval slot is added.

The optional owner-authenticated report GET parameter
`include_followup_advice=true` requests a single recommendation about what
would distinguish competing explanations. It requires an unverified,
reconciled report and at least two supported verification questions.
The response carries the deterministic question and the independent model
question separately, bound to the report digest. The advice changes no
checkpoint, assessment, authorization or action. An unavailable or invalid
proposal returns the deterministic fallback.

The separately frozen [ambiguity rubric](ambiguous_followup_cases.json)
tests 12 new question choices. The expected answer and rationale are excluded
from the model request. This narrower task measures prioritization of
verification questions. It does not measure improved investigative findings
or alter the original frozen results.

```powershell
.\.venv\Scripts\python.exe -m evaluations.diagnostics.ai_effectiveness_improved --family network --output logs/ai-network-followup-replay.json
.\.venv\Scripts\python.exe -m evaluations.diagnostics.ambiguous_followup_benchmark --output logs/ai-ambiguity-replay.json
```

The [network retest](ai_effectiveness_network_followup_results.json) revisited
only the four original network cases and two network holdouts in each matched
arm. The corrected `network-yarrow-console` run produced a
`suspicious_activity_observed` assessment, recovered all eight decisive
events and cited both expected relationships. Every other retested retrieval
sequence matched the prior run. Replacing the retested rows in the unchanged
selective results yields **98.61% decisive coverage**, **100% relationship
recall**, **100% assessment accuracy** and **zero unsupported claims** for
each frozen deterministic and 1B arm. Holdout metrics remained unchanged.
The original and prior selective JSON files were preserved.

The [ambiguity results](ambiguous_followup_results.json) score the independent
verification question against the fixed rubric. Deterministic priority scored
7/12, Ollama 1B 6/12 and Ollama 3B 8/12. Both models returned all 12 valid
choices. The 3B model corrected two deterministic misses and introduced one
miss of its own. This is a one-case net gain on a small, task-specific sample.
It does not establish a net benefit for whole investigations. The optional
advisor uses the existing local 3B model for this task and falls back to
policy if it is unavailable. Existing investigation model defaults and the
failed independent 75% advisory benchmark are unchanged.
