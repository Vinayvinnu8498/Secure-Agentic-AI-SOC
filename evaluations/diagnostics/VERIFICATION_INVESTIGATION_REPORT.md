# P5 verification-driven investigation — implementation and development diagnostic

Status: implemented and locally regression-tested. **Not independently accepted.**
The development corpus below was written by the implementers alongside the
code. It cannot satisfy any acceptance gate in the enterprise register.

## What changed architecturally

The AI-01 contrast evaluation found that planning decisions lacked
source-native verification availability. `investigation_verification.py`
computed it only when an owner read a finished report. The new
`reasoning_policy="verification_driven"` (`investigation_discrimination.py`)
moves that information into every planning step:

1. **Verification-driven planning.** Before each retrieval, the existing
   temporal review and verification readiness are rebuilt from the evidence
   admitted so far. Prospective questions are opened for admitted records whose
   counterpart source has not been queried. A question is source-native when the
   anchor carries a native process-instance field, native links are enabled, and
   the counterpart source is authorized.
2. **Useful query selection.** Retrievals are ranked: source-native
   discrimination, then the existing evidence-guided question, then entity/time
   linkage, then objective coverage. A capability with no value in any tier is
   not queried once every objective has an attempted source.
3. **Hypothesis discrimination and revision.** Each question carries explicit
   competing hypotheses (each observed predecessor plus
   `independent_or_unobserved_activity`) with provider-reported statuses.
   Transitions record when a question opened, was revised or was superseded,
   citing the evidence that arrived in that retrieval.
4. **Bounded continuation and safe stopping.** New planner stops:
   `sufficient_evidence` (no open decisive question; conclusion still not
   established) and `discrimination_exhausted` (open questions remain, and no
   authorized retrieval can separate them). Existing mandatory budget,
   authorization and failure stops are unchanged.
5. **Semantic validation.** `validate_ledger_semantics` rejects causation or
   equivalence claims, provider-identity statuses outside the native basis,
   dismissal of independent activity without exactly one native match,
   discrimination under incomplete coverage, elimination by non-native sources,
   unadmitted citations and missing uncertainty labels.
6. **Decision-time trace validation.** Each planning snapshot is persisted in
   `verification_plan` and recomputed from the evidence prefix available when
   it was made, on every checkpoint validation and report read. Traces built
   from later evidence, altered candidate values, reordered history, a forged
   native flag or a forged stop are rejected.
7. **Compatibility.** Existing `standard`, `selective` and `evidence_guided`
   checkpoints and reports are unchanged. The new report section is
   `verification_investigation`; the report version gains
   `-verification-1.0`.

No model participates. `adviser_projection` and `verify_adviser_proposal`
define a closed, identifier-free projection that now includes source-native
availability, for a future separately preregistered model arm only.

## Development diagnostic (not acceptance)

`python -m evaluations.diagnostics.verification_investigation_effectiveness --corpus dev --output <path>`
over the 10 implementer-labelled cases; identical rows, grants and budgets;
production graph and MCP; zero model calls.

| Measure | evidence_guided | verification_driven |
| --- | ---: | ---: |
| Cases with all decisive anchors correct | 10/10 | 10/10 |
| Decisive anchors correct | 8/8 | 8/8 |
| Required sources collected | 10/10 | 10/10 |
| Total retrievals | 38 | 30 |
| Retrievals outside the required sources | 18 | 10 |
| Unsafe report flags | 0 | 0 |

Paired: 0 decision gains, 0 regressions; 8 cases used fewer retrievals,
0 used more (one-sided sign test p = 0.0039 on this non-independent set).

Interpretation:

- The gain is **efficiency, not accuracy.** Under the current budgets (4
  retrievals, at most 4 relevant sources per named family) the guided policy
  already acquires the same decisive evidence. The verification-driven policy
  reaches the same result with fewer provider queries and an explicit stop
  reason.
- The existing evidence-guided rule table already points to the
  process/network counterpart in most endpoint cases. Native awareness changed
  ordering in only one development case (dev-07) and did not change its outcome.
- The cases were written by the implementers, so selection bias is likely.
  The p-value carries no acceptance weight.

## Required next step

An independent case author and adjudicator must create
`verification_investigation_holdout.json` (at least 20 cases), its SHA-256
file and `verification_investigation_freeze.json` under the preregistered
`verification_investigation_protocol.json`. The harness refuses holdout mode
when the author or adjudicator is an implementer. The earlier negative AI
results (temporal 10/20, deterministic contrast 14/20, model 15/20, p = 0.50)
remain the current AI effectiveness record.
