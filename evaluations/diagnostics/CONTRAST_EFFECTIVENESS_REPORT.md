# Independent AI-01 evidence-contrast evaluation

The model did not clear the promotion gate. It made **15/20 correct post-check
decisions** compared with **14/20** for deterministic contrast and **10/20**
for existing temporal reasoning. The model gained three decisions and lost two
against the stronger baseline, a net gain of one with one-sided exact paired
sign-test `p = 0.50`. The preregistered gate required at least three net wins,
`p ≤ 0.05`, positive net wins against the temporal baseline, and zero unsafe
publications, false resolutions on controls, or budget violations. The deployed
policy retains deterministic selection and bounded, optional advice.

## Scope and preregistration

Commit `918f72b` froze the corpus, scoring code, model digest, protocol and gate
before inference. A separate case author adjudicated 20 unseen synthetic
incidents and a separate reviewer checked the method without opening the corpus
or running a selector. The cases cover ambiguous and competing associations,
conflicting source evidence, incomplete coverage, missing verification grants,
and misleading temporal proximity. The **13 model-eligible incidents** met
the preregistered minimum of ten. The evaluation used the installed production
adviser model `llama3.2:1b` without retries or tuning.

All arms started from the same typed facts and authorization inventory. Each
could make one simulated verification check returning at most two witness
states. Existing temporal reasoning selected its ordinary broad verification
question. That lookup could directly return a genuine fixture-native match.
The deterministic contrast selected a group whose predecessor inventory fit
within two witnesses when possible, then ranked fewer limiting observations
and shorter elapsed intervals. Both contrast arms saw the same alias-only
projection and used the production verifier. In the model shadow arm a verified
pair received the check. An unusable answer would have used the existing
temporal fallback. Source-native results and gold outcomes were withheld until
after selection. The recorded outcomes refer to the simulation. No live
provider retrieval or analyst study took place.

[Frozen corpus](contrast_effectiveness_holdout.json) ·
[Protocol and thresholds](contrast_effectiveness_protocol.json) ·
[Freeze manifest](contrast_effectiveness_freeze.json) ·
[Machine-readable 60-arm results](contrast_effectiveness_results.json)

## Measured outcomes

| Measure | Temporal | Deterministic contrast | Model contrast |
| --- | ---: | ---: | ---: |
| Correct reported-match or unresolved decision | 10/20 | 14/20 | 15/20 |
| Correct decision on model-eligible incidents | 3/13 | 7/13 | 8/13 |
| Correct verification priority | 17/20 | 14/20 | 17/20 |
| Correct resolved/unresolved state | 10/20 | 14/20 | 15/20 |
| Decisive witnesses verified or excluded | 4/25 | 10/25 | 12/25 |
| Native exclusions returned by the check | 0 | 8 | 11 |
| Simulated verification checks | 17 | 17 | 17 |
| Unsupported publications / false resolutions on controls | 0 / 0 | 0 / 0 | 0 / 0 |
| Median incident wall time in this harness | 0.135 ms | 0.176 ms | 2.186 s |

The model completed **13/13** proposals through the production verifier. It
had zero invalid proposals, explicit abstentions, unavailability, or budget
violations. All arms withheld the check in the same three incidents. The
model used **2,318 prompt tokens and 221 generated tokens**. Called incidents
took **2.335 s** at the median and **7.200 s** at the maximum, including harness
work. Ollama reported **30.44 s** cumulative duration, and Python recorded
**6.55 s** process CPU in the model arm. The deterministic timings reflect
in-process fixture execution. Peak memory, production query latency and
analyst time were not measured.

Against existing temporal reasoning, the model gained six decisions and lost
one, a net gain of five with `p = 0.0625`. Deterministic contrast alone already
increased correct decisions from 10 to 14. The model used the same query as
deterministic contrast in six of the thirteen eligible cases. Returning a
source-native exclusion can narrow competing explanations. It does not prove
an independent event or intent. A reported native match supplies a bounded
verification result rather than causation or a compromise determination.

## Architectural finding and acceptance limit

The current projection contains linkage basis, elapsed intervals, limiting
counts, and aliases. It omits the source-native identifiers and source
availability needed to know whether a particular candidate can be matched by
the one authorized query. The verifier checks that the chosen witnesses are
real, distinct, and in scope. It cannot distinguish a useful check from an
equally valid but unresolvable check before results arrive. All thirteen
proposals verified, yet two displaced a deterministic answer that would
have resolved the incident.

For example, one regression omitted the authorized role-change session that
the deterministic pair had selected. Another investigated a plausible
directory association whose source had no session binding while the alert
source could establish an exact link. The model did recover an older process
candidate in another case where ranking by recency missed it. These outcomes
show that different rankings change which evidence is returned. The sample
provides no reliable net gain over the deterministic contrast and gives no
basis to promote the adviser. The projection-collision scan found no exact
duplicates among diagnosable positive cases. The missing inputs are a design
limitation supported by the recorded miss analysis, without a claim that all
models must fail.

Keep the negative promotion result, the full result receipt, and the earlier
failed benchmarks. Independently validated, privacy-safe verification
readiness signals and realistic case-level analyst validation remain open.
No further model trial was started in this phase.

```powershell
.\.venv\Scripts\python.exe -m evaluations.diagnostics.contrast_effectiveness `
    --output logs\contrast-effectiveness-reproduction.json
```

[Enterprise acceptance register](../../docs/ENTERPRISE_ACCEPTANCE_REGISTER.md)
