# Phase 4 — Evaluation checkpoint (2026-12-01)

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
