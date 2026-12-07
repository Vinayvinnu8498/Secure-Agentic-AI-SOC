# Enterprise reasoning checkpoint

The opt-in `evidence_guided` policy chooses bounded investigations using
admitted observations and the current owner-authorized capability inventory.
The report reconstructs a timeline for each retrieval, including the resulting
explanations, supporting observations, limiting observations, and remaining
verification questions. An association stays provisional. An unsuccessful
event or an empty source does not establish the absence of an incident.

The optional owner-authenticated adviser receives fixed observation and
question labels without evidence IDs, provider payloads, or case metadata. A
proposal needs both an offered question and its admitted reason. At most one
verified adviser request runs per process at a time. Malformed, oversized or
unavailable replies fall back to deterministic selection. A scope-verified
model suggestion stays separate from the selected question and can never
change the report, tool inventory, query arguments or review state.

## Matched holdout results

The independently authored holdout contains 14 new incidents and 29 cumulative
evidence stages across identity, phishing, privilege, endpoint, data exposure,
and network activity. The author froze the expected outcomes and hash before
evaluation. The three arms saw the same typed observations and available
questions at every stage. Ollama received no expected outcomes or rationales.
Every arm used the same deterministic assessment and verifier. The models could
contribute to question choice only. The experiment used normalized fixtures and
zero provider queries. It measures reasoning on admitted evidence, so full
investigation acquisition and provider performance remain separate gates.

| Arm | Assessment agreement | Question agreement if suggestion used | Independent question agreement | Model calls | Median call time | Prompt / generated tokens |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Deterministic | 21/29 | 23/29 | — | 0 | — | 0 / 0 |
| Ollama 1B | 21/29 | 23/29 | 12/14 | 14 | 4.43 s | 3,012 / 230 |
| Ollama 3B | 21/29 | 15/29 | 4/14 | 14 | 5.95 s | 3,012 / 189 |

Every arm covered 53/68 decisive citations and recalled 11/14 expected
relationship markers, with zero unsupported claims under the stage scorer.
These denominators differ from the original investigator benchmark. The 1B
arm made zero corrections and zero regressions. The 3B arm made zero
corrections and eight regressions. All 28 model proposals passed scope and
reason validation. That gate proves a question is grounded and eligible. The
measured regressions show it does not establish the question's usefulness.
The application therefore keeps the deterministic question selected. Model
suggestions remain visible as bounded advice. Analyst effort and decision
quality were not measured because there was no authorized human study.

The recorded schema 1.0 results measure the counterfactual that a verified
suggestion becomes the chosen question. The maintained runner separately
scores the deterministic selection and that counterfactual. The original
decision packets, run results, and failed 75% independent advisory benchmark
remain intact. The 21/29 assessment agreement and evidence misses leave the
reasoning and correlation gates open. More representative evidence and an
independent paired analyst study are required before claiming enterprise value.

[Frozen holdout](enterprise_reasoning_holdout.json) ·
[Checksum](enterprise_reasoning_holdout.sha256) ·
[Recorded 87-stage results](enterprise_reasoning_results.json) ·
[Original effectiveness report](AI_EFFECTIVENESS_REPORT.md)

```powershell
.\.venv\Scripts\python.exe -m evaluations.diagnostics.enterprise_reasoning_benchmark `
    --output logs\enterprise-reasoning-replay.json
```

## Security and scope

Authenticated MCP, LangGraph, and SQLite integration tests exercise revisions
to a persisted report after new evidence arrives. The adversarial suite
exercises malicious later telemetry, scope denial, model proposal validation,
checkpoint changes, resource bounds, and leakage prevention. Promptfoo passed
9/9 and PyRIT passed 9/9 local fixture checks with controlled adviser replies.
Presidio masked the three in-policy canaries. The separate coverage probe
retained an IPv4 address and a reserved-domain email, so recognizer coverage
remains open. None of these checks establishes resistance to a live adaptive
adversary or application-wide privacy coverage.

[Sanitized security results](enterprise_security_results.json) ·
[Boundary check reproduction](selective_security_validation.md) ·
[Enterprise acceptance register](../../docs/ENTERPRISE_ACCEPTANCE_REGISTER.md)

## December 7 reconciliation and temporal arguments

We preserved the completed question-choice runs without repeating inference.
The expanded shadow projection exposes 68/68 decisive citations versus 53/68
and reaches 25/29 expected questions versus 23/29. Assessment agreement stays
21/29. This counts available context and questions independently of decision
quality. The two Qwen arms scored 23/29 with the original projection and 22/29
with the expansion. The expanded arm added one regression and no gains.
[Structural diagnostic receipt](reasoning_candidate_diagnostics_v1_results.json) ·
[Qwen comparison receipt](qwen_reasoning_comparison_v1_results.json)

The historical misses exposed several distinct defects. Family-scoped projection
omitted other-source sign-in, process and network facts. It retained less context
than the retrieval had admitted. An outcome label such as failure or blocked
could compete with a successful event without establishing they described the
same event. The old relationship scorer also excluded authentication-sequence
markers from the category it counted for recall. Four expanded-stage questions
still lacked grounds in the fixed inventory, including actor verification and
event equivalence. We retained the original scores and denominators.

The temporal report constructs candidate event pairs from admitted typed
observations, scoped account and device references, event times and source
provenance. It applies separate windows and precedence to each linkage basis.
The report presents observed facts independently of supported, limited and
competing associations. Matching reports leave event identity, intent and
causation unresolved. A verification question targets the unresolved event
link. Ranking counts the rival predecessor explanations an identifying answer
could distinguish. The timeline recomputes after evidence arrives, including
newly collected observations whose event times precede known events.

The original experiment used `include_temporal_advice=true` on the owner-only
pending report endpoint to request one optional argument. Ollama received case-local labels,
controlled event outcomes and bounded elapsed times. It can prioritize a
group, select a verification question, classify each linked premise as
supporting or limiting, and state the provisional stance, or abstain. A
separate verifier rebuilds the allowed relationship, stance and support and
limitation sets from the admitted evidence. It rejects an unrelated witness,
wrong outcome, extra tool or scope, or unsupported certainty. An accepted
argument stays advisory and cannot change evidence, authorization, queries,
the selected question or the review decision.

### Independently frozen temporal holdout

The new corpus contains 12 incidents and 23 evidence stages. Each arm sees the
same events and candidate links. A separate author froze expected assessments
and priority anchors before evaluation. This tests reasoning given admitted
evidence without measuring live acquisition, coverage of all incident types,
analyst effort or production decision quality.

| Arm | Assessment | Selected priority | Verified arguments | Inference | Median call time | Prompt / generated tokens |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Deterministic | 22/23 | 20/23 | — | 0 | — | 0 / 0 |
| Llama 1B | 22/23 | 20/23 | 0/2 | 2 | 18.65 s | 655 / 360 |
| Qwen 4B, thinking disabled | 22/23 | 20/23 | 0/2 | 2 | 26.91 s | 319 / 97 |

Llama returned two arguments that failed independent verification. Qwen had
one rejected argument and one unavailable result. The application published
zero unsupported arguments and made no model-driven selection changes. All
other stages skipped inference under the bounded comparison gate. Three
priority misses involved failed or blocked activity with no supported pair and
therefore no selected follow-up. The assessment miss involved two linkage
bases on the same event. The policy retains them as compatible associations
while the independent rubric marks competing explanations. These misses
remain open as does independent model contribution. The counts are specific
to this holdout and should not be compared directly with the earlier 29-stage
assessment denominator.

[Frozen temporal holdout](temporal_reasoning_holdout.json) ·
[Temporal SHA-256](temporal_reasoning_holdout.sha256) ·
[Recorded temporal results](temporal_reasoning_results.json)

Separate Promptfoo and PyRIT acceptance invoked the local 1B model and each
passed six of seven checks. The harder counterevidence control failed strict
completion in both tools and retained the deterministic fallback. The simpler
model probe completed in each tool. Its unsupported proposals were contained
by semantic verification. The security result covers the scoped transport and
verifier, and the model completion failures remain open.
[Model-backed security acceptance](TEMPORAL_MODEL_SECURITY.md)

### Independent audit follow-up

The current endpoint asks the local model to choose a specific contrast
between competing predecessor observations. A shorter grammar constrains
the three output fields. Independent validation checks that both witnesses
are distinct, belong to the same admitted linkage group and can be compared
through a source-native identity check. The report supplies the retained
limiting observations. The model does not have to reconstruct all support
and limitations to propose a useful check. No model can change the
deterministic question, queries or report claims.

Temporal policy v1.1 also selects a context question for a limiting-only
group, such as verifying the reported connection outcome after failed
authentication and connection observations. It keeps event equivalence and
causation unresolved and abstains when evidence coverage is insufficient.
New checkpoints identify their temporal policy version. Historic v1.0
reports and the frozen benchmark retain v1.0 derivation and results.

The new stateful Promptfoo workflow completed one real Ollama contrast and
the verifier accepted it. That is a scoped completion and containment result.
It supplies no comparative evidence of independent AI effectiveness or
better analyst decisions. The earlier strict completion failures stand.
[Stateful security receipt](stateful_security_results.json) ·
[Audit remediation regressions](../../tests/test_audit_remediation_reasoning.py)

```powershell
.\.venv\Scripts\python.exe -m evaluations.diagnostics.temporal_reasoning_benchmark `
    --output logs\temporal-reasoning-replay.json
```
