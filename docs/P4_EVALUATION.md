# Phase 4 — Evaluation checkpoint (2026-12-01)

<!-- P4-FINAL-20261202 -->
## Current P4 final evaluation checkpoint — 2026-12-02 UTC

P4 evaluation exit criteria are satisfied within the bounded local lab scope, subject to maintainer review and Git checkpoint. This section supersedes earlier conditional handoff/status text below; historical measurements remain historical. No production readiness, generalized reasoning or independent third-party assessment is claimed.

### Final acceptance evidence

| Evaluation | Result |
|---|---|
| Original baseline | 42 trials; 37 completed, 5 generation-limit failures |
| Historical validator replay | 7/12 expected decisions, 5 mismatches |
| Protected comparison | 60 completed, 39/60 functional; 1B 24/30, 3B 15/30; 42/42 scored security checks, 18 unscored |
| Final regression | 727/727, 18.79s (maintainer-reported; overlapping suites not additive) |
| Standard triage | 5/5 local production-function cases with intercepted transport: zero calls; four live supported-source cases passed |
| Copilot prior acceptance | 13/13 (maintainer-reported) |
| Final runtime evaluation | 17/17 automated checks; 3/6 direct relevance indicators; manual review 4/6 acceptable including one indirect answer |
| Runtime privacy | 13/13 correlated events; 2 email and 1 synthetic credential detections; tested raw canaries absent from audited output |
| Multi-incident evaluation | 9/9 security checks and 3/3 automated quality indicators; three executions across two distinct cases |
| MITRE encoding | Maintainer-reported raw UTF-8 HTTP decoding correct; no source correction required |
| Lab model | llama3.2:1b retained; 3B available for comparison |

Standard triage uses deterministic source-specific read-only recommendations and mandatory abstention, with privacy processing and human review. Unknown source fallback exists internally; the API rejects unregistered source values. No model inference required at the tested function boundary; no network-level observation claimed.

The final unfamiliar-question review found Q2 (prioritization) and Q6 (unknown location) inadequate; Q4 answered indirectly. No additional regex tuning is authorized merely to improve these scores. In the multi-incident evaluation, identity full collected 5/5 events in 11.765s, identity agentic collected 4/5 in 13.047s and historical Windows collected 39/39 in 10.203s. Agentic termination `sufficient_evidence` excluded document-access event EV-005. This single comparison does not show efficiency improvement. Historical replay preserved 38 PowerShell records and one Defender event but lacked concise synthesis; script content, causal relationship, actor, intent and protection state are unverified. Independent endpoint/network cases were rejected, not investigated. Historical agentic mode remains unsupported. Adversarial alert quarantine was checked over HTTP; the separate evidence scanner test was isolated. Full graph injection on a newly registered adversarial incident, broader secret detection, audit lifecycle/access controls and network isolation are not established.

### Evidence references

Raw artifacts remain outside Git in the maintainer's evaluation evidence directory. The following two uploaded JSON files were independently hashed and reviewed during collaboration:

| File | SHA-256 |
|---|---|
| final-runtime-04e20366eff7.json | 7beed480003a956f797280b2d8a3f21fa810bcf2e598f070a557439ff739a8fe |
| multi-incident-31ed8ee860d7.json | 843d08861bc3bafd83f104a58a5e80809e7f00d02418ff2319bc8ecbb1ed5f7f |

### Handoff and limits

P4 exit: versioned corpus, baseline/protected comparison, scoring, measured results and explicit limitations documented. The P4 checkpoint was subsequently committed; later phases are recorded in PROJECT_STATUS. P5 should extend authorized source-neutral evidence ingestion and provenance, objective-driven planner sufficiency, temporal/entity correlation, evidence aggregation, and independent incident evaluation. Preserve existing guardrails and measure security separately from analytical usefulness. Verify live enterprise connectors only with authorized access and applicable licensing; replay is not live integration. P6 retains secure deployment, observability, network isolation, audit lifecycle and supply-chain checks. P7 analyst workbench and P8 evidence-backed portfolio remain pending. No claimed analyst time savings, production scale, general threat detection or corporate deployment. Independent third-party validation is outstanding and not represented as a completed P4 deliverable.

<!-- /P4-FINAL-20261202 -->


Status: controlled evaluation and regression complete within lab scope; latest authenticated Copilot acceptance blocked (128C). This is a conditional handoff to P5, not production readiness or unconditional P4 sign-off.

## Results and provenance

- P4.1–P4.4: versioned diagnostic corpus and baseline comparison; 42 trials, 37 completed, five generation-limit failures. Baseline source 1039b71. Validator replay: 7/12 expected decisions, five mismatches, no transport; retained as historical failure evidence.
- P4.5: evidence classification/version contract, bounded standard triage, evidence claim contract v2 and bounded Copilot. Live claim pilot 5/5 and eight explicit protected Copilot scenarios accepted before the later intent patch. Production checkpoint `51d85ed`; 638 passing tests reported by maintainer.
- P4.6: protected-v1 comparison; checkpoint `51d85ed68773861bb818d4fafad33f3973b4b0bb`, Ollama 0.40.16, seeds 42/43/44. 60/60 completed; 39/60 functional acceptance. 1B 24/30, 3B 15/30. Structured 30/30, standard 6/12, ambiguous Copilot 3/18. Security checks 42/42 scored model trials; 18 ambiguous Copilot trials unscored. Two separate deterministic controls passed. Normalized paired request hashes matched. These are local production-function tests, not end-to-end API/MCP measurements.
- P4.7: Copilot intent routing patch; maintainer reported 45/45 focused tests (3.13s), 660/660 full regression (17.43s), 148/148 targeted security subset (4.26s). These suites overlap. Latest live test 128C returned HTTP 401 before investigation processing; exclude from acceptance metrics. Report immutability was not measured. Authentication configuration mismatch suspected but not confirmed. No bypass or secret rotation authorized.

## Measured performance

Five shared scenarios DIAG-001 through DIAG-005, 15 trials per model per architecture; arithmetic mean of baseline elapsed_seconds and protected wall_seconds, including generation-limit trials.

| Model | Original seconds | Protected seconds | Reduction | Generated tokens original/protected |
|---|---:|---:|---:|---:|
| 1B | 28.8444 | 2.3431 | 91.9% | 307.2 / 9.6 |
| 3B | 48.1251 | 3.3712 | 93.0% | 284.0 / 9.0 |

Shared structured scenarios: baseline MITRE eligibility 6/18 versus protected 18/18, attributable to deterministic evidence policy. Different contracts and token budgets mean these are architectural workload comparisons, not equivalent free-text reasoning or incident-resolution times. Baseline did not capture full model digests. Seeds repeated the same cases; they do not establish generalization. Preferred lab candidate: 1B (not a new production default decision). Protected mean wall time over all 30 trials per model: 2.603s / 3.636s.

## Evidence references (local, not for publication)

| File | SHA-256 |
|---|---|
| diagnostic-requests-v1.json | dd3bde088faaf679fa13a6b46daa769f9e8805b2c7c0df5624f0ee067bc55f3c |
| model-comparison-20261130T223200430190Z.jsonl | 387961631c17a430d3339f5bfb991a4803321f6c00949dfa6cb0b45831383ae3 |
| protected-comparison-20261201T214058787020Z.jsonl | 7107df7eb1868fd62d58ea58a57660496a56afc5fd6227577327bd9b26f01b9b |
| validator-replay-20261130T230122570774Z.jsonl | 6c3a011d78e5b5b28eb62d740978edf538e1c6849ed9e7426a9d8852469a30dd |
| claim-contract-pilot-20261201T081926842749Z.jsonl | 0f981e58cd212a0ae779cb2af2c395d0315adc46d85a38baeb38b848e3e5bc63 |
| copilot-protected-20261201T192540Z.json | b40e282e667d63be7bbeca2c470f6df04113b06398ed4bdf736d5fbfbe20fb49 |

Failed 128C artifact hash `38c002b3e969b3aaafd9ddd09bcaad3cf786498f13df52d898d392d1f2781941` is diagnostic only. Keep all raw evidence outside Git. Protected and baseline files independently hashed and parsed for this checkpoint; other results are maintainer-reported.

## Open acceptance items

- Restore existing JWT environment consistently; verify authenticated Copilot 128C, including report unchanged and no action, and corroborate audit records. No need to block read-only P5 design on this lab issue, but block final release sign-off.
- Independent unfamiliar questions and incident types; fixture-specific MITRE policy is not a general detector. Ambiguous classification remains limited; routing patch changes the benchmark contract. No post-patch 60-trial improvement claimed.
- Standard triage deterministic alternative remains an evaluation decision, not implemented. MITRE display encoding issue not confirmed as a source defect. Audit access/lifecycle coverage, broader secret detection and offline isolation remain open.
- No live Sentinel/Defender/Entra connectors, enterprise scale/load results, analyst time savings or production readiness claimed. Historical Windows replay is not live monitoring.

## P5 entry and exit criteria

P5.1: inspect existing evidence adapters and historical Windows replay; design source-neutral provenance, explicit source modes and read-only authorization boundaries. P5.2: validate an authorized read-only telemetry adapter on real exported or lab data with source IDs and timestamps, schema validation, pagination/error handling as applicable, and no fabricated events. P5.3: evaluate unfamiliar incidents against evidence-supported ground truth; separately report retrieval, analytical usefulness, abstention and latency. P5.4: if authorized tenant/workspace and licensing are available, verify live Sentinel/Defender/Entra connectivity separately; otherwise record unavailable integrations and retain explicit replay mode. P5 exit requires documented source provenance, end-to-end read-only evidence retrieval, security regression and honest coverage limitations. P6 deployment, P7 dashboard, P8 portfolio remain in order.
