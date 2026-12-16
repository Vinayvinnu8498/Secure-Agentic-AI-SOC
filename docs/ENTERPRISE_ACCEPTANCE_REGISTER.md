# Enterprise acceptance register

This register tracks technical weaknesses against the existing P1–P8 roadmap.
It supplements the phase exit criteria and keeps dependent milestones gated
while their required controls or outcomes remain unverified. AI effectiveness
remains open. A passing regression protects tested behavior. It supplies
neither an effectiveness result nor a production-scale result.

The reviewed baseline includes `24348b4` and `052ff35`. The latter recorded
1,252 passing regression tests and two Ollama opt-ins skipped. Preserve the
original 72 runs, frozen corpora and checksums, independent 75% advisory
benchmark failure, adversarial results and sanitized live acceptance receipts.
Use separate versioned artifacts for new experiments.
[Roadmap](PROJECT_ROADMAP.md) · [Project status](PROJECT_STATUS.md) ·
[Architecture](ARCHITECTURE.md) · [Effectiveness report](../evaluations/diagnostics/AI_EFFECTIVENESS_REPORT.md)

## Evidence-guided checkpoint

The opt-in reasoning path now updates explanations as authorized evidence
arrives, derives query choices from bounded verification questions, and checks
guided retrieval traces against the observations available at decision time.
The owner-only report reconciles the timeline on read. The optional model
adviser proposes one question and a reason from an evidence-bound inventory.
The policy keeps deterministic selection after the matched holdout showed no
positive net model contribution. On 29 unseen stages deterministic and 1B
matched 23 verification questions. Using the 3B proposals matched 15, with
eight regressions and zero gains. Each arm matched 21 assessments, covered
53/68 decisive citations, recalled 11/14 relationship markers and produced no
unsupported claims under the fixture scorer. The missing coverage, insufficient
model discrimination and lack of an analyst study keep items 1–9 open.
[Reasoning implementation and results](../evaluations/diagnostics/ENTERPRISE_REASONING_REPORT.md)

Promptfoo and PyRIT each passed nine controlled boundary cases. Presidio
masked three in-policy canaries and the coverage probe retained two out-of-policy
or undetected types. The checkpoint checks validate derived reasoning against
available evidence. External, coordinated storage tampering and downstream
retention still require the controls in items 10–13 and 20.
[Sanitized security results](../evaluations/diagnostics/enterprise_security_results.json)

### December 7 remediation verification

Implementation and recorded benchmark evidence are in `df4b760`. Full local
regression on that implementation passed **1,319 tests with two existing
Ollama opt-ins skipped**. The retained independent advisory failure still
applies. This regression validates behavior at the commit boundary.

| Items | Engineering change and acceptance evidence | Remaining closure gate |
| --- | --- | --- |
| 1–5, 8 | Typed temporal pairs preserve event order and scoped linkage evidence. The report distinguishes observed facts from attributable activity and verifies proposed supporting and limiting witnesses independently. The separately adjudicated 23-stage holdout matched 22 assessments and 20 priorities. Neither model produced a verifiable argument in its two eligible stages. No unsupported argument or model-driven action was published. [Temporal results](../evaluations/diagnostics/ENTERPRISE_REASONING_REPORT.md) | Counter-only question selection, overlapping linkage bases, end-to-end retrieval value, and independently verified model contribution remain open. |
| 1, 4, 7 | The expanded question candidate kept all 68 decisive citations available and reached 25/29 expected questions. Both completed Qwen runs are preserved. Expanded Qwen scored 22/29 versus 23/29 deterministic with one regression and zero gains. [Qwen comparison](../evaluations/diagnostics/QWEN_REASONING_COMPARISON.md) | No net analyst benefit, causal verification, or validated productivity and resource trade-off. |
| 8–10 | The v2 free-text policy and sanitized validation errors addressed the reproduced IPv4, reserved-domain email and rejected-input leakage on the covered paths. Presidio redacted all three probe canaries and local authorized report recovery retained none of the tested raw values. Focused acceptance passed 93. [Privacy verification](ENTERPRISE_PRIVACY_ACCEPTANCE.md) | Legacy data, operational exports, proxy logs, production restore, and privacy recall across sources remain open. |
| 8–9, 16 | The model-backed Promptfoo and PyRIT suites each passed six of seven checks. Real local Llama completed a simple control in both suites and the semantic verifier rejected both unsupported proposals. The harder control failed its completion gate in both suites and fell back safely. Later malformed input caused no additional inference. [Model-backed security evidence](../evaluations/diagnostics/TEMPORAL_MODEL_SECURITY.md) | Model reliability, adaptive conversation attacks, proxy and provider egress enforcement, and production resource-exhaustion limits remain open. |
| 12–13, 16, 20 | Optional HMAC-sequenced SQLite audit and terminal checkpoint seals detected supported corruption, altered reports and reviews, and cross-case replay. An independent test anchor detected audit rollback before its retained prefix. The focused integrity slice passed 130 with one existing opt-in skipped. [Integrity verification](ENTERPRISE_AUDIT_INTEGRITY.md) | Same-case rollback, independent production anchors, key custody, cross-store recovery, throughput and retention remain open. |

All 25 closure requirements remain in force. These measurements cover a local
reference implementation and narrow security boundaries. Timed analyst work,
real additional telemetry, scale, and production operations remain unverified.

### Independent technical audit findings

The audit of `df4b760` and `1bc7abf` identified the findings below. Each remains
open for enterprise closure. The original measurements and failing controls
remain in the historical artifacts.
The four remediation suites passed **42 tests**. Full local regression passed
**1,361 tests with two existing Ollama opt-ins skipped**.

| Finding | Engineering change and acceptance evidence | Residual risk and closure dependency |
| --- | --- | --- |
| AUD-01 | The v2 ledger rotates authenticated 4,096-event segments and authenticates a constant number of indexed records during a normal append. Full verification streams all records. The retained 5,000-event, two-segment run sustained 41.36 events/s with 21.589 ms median and 36.478 ms p95 append latency. Full verification took 0.04053 s. [Segmented acceptance](ENTERPRISE_SEGMENTED_AUDIT.md) | The single local writer and regression test do not establish retention, fault recovery or sustainable production multiwriter throughput. |
| AUD-02 | Ledger writes and the authenticated exact head advance atomically in the local v2 configuration. Regressions reject tail truncation, missing records and stale single-store recovery, and verify rotation and exact restore. Head reconciliation and streaming integrity verification have separate coverage. [Segmented tests](../tests/test_segmented_audit_integrity.py) | Applying a mutually consistent rollback to both lab files remains possible. A separately administered monotonic production head, key custody and irreversible retention are required before closure. Historical v1 prefix-only semantics persist. |
| AUD-03 | V2 terminal seals authenticate monotonic generations against a separate authority. Reserved reviews remain private until verified checkpoint persistence and terminal audit acceptance precede publication. Tests exercise stale generations, races, publication and audit failures, forged or reserved recovery, restart, and signing-key rotation. [Freshness tests](../tests/test_adaptive_checkpoint_freshness.py) | Matching rollback of checkpoint and local authority remains outside the protection boundary. A production monotonic authority needs independent administration and restore policy. Cross-store recovery and intermediate checkpoint integrity remain open. |
| AI-01 | The adviser can nominate a concrete pair for a source-native verification check. Independent validation checks group membership, scope and distinct witnesses, retains the known counterevidence, and leaves the selected question deterministic. Tests accept two of three related candidates and reject mixed scopes, duplicate or invented witnesses, and tool requests. [Reasoning regressions](../tests/test_audit_remediation_reasoning.py) | A verifiable model proposal establishes eligibility for a focused check. Independent improvement on a frozen holdout and analyst decision quality remain unverified. |
| AI-02 | Temporal policy v1.1 uses observed limiting outcomes to select a bounded context-verification question when there is no supported pair. Missing linkage and incomplete coverage keep abstention available. Exact window comparison and required entity references prevent same-time, reverse-order and unknown-identifier joins. [Reasoning regressions](../tests/test_audit_remediation_reasoning.py) | The question does not establish a source-native match, causation or incident absence. Broader ambiguity and clock-skew evidence remain open. Existing v1.0 reports preserve their reconciliation contract. |
| SEC-01 | The FastAPI/MCP/SQLite late-data workflow reaches the provider fixtures through approved grants and retains one admitted network record before rejecting the later malicious process batch. The prior control was blocked by an invalid fixture correlation key. Promptfoo passed one stateful workflow with two strict assertions, including one completed local Ollama contrast. PyRIT passed four ordered HTTP turns and six independently read state checks. The transport guard denies and counts non-approved dispatches and reports provider fixtures separately. [Stateful receipt](../evaluations/diagnostics/stateful_security_results.json) | The local guard covers the tested HTTP transports. Independent network enforcement, open-ended agent memory attacks and larger deployment workloads require separate acceptance. |

Validation responses now restrict locations and error types to a fixed public
schema vocabulary. The regression submits an invalid mapping value under a
private key and verifies that the HTTP response omits that key. [Privacy and
reasoning regressions](../tests/test_audit_remediation_reasoning.py)

### AI-01 matched decision evaluation and broader privacy acceptance

Preregistration commit `918f72b` fixes the independent 20-case holdout,
oracle, comparison budget, scorer, and promotion gate. Existing temporal
reasoning matched 10 decisions, deterministic contrast 14, and the verified
model shadow policy 15. Relative to deterministic contrast, the model gained
three and lost two decisions, net +1 at `p = 0.50`. It failed the frozen gate
despite thirteen valid proposals, zero unsupported publications, and
zero false resolutions on controls. All arms used seventeen simulated checks.
The model added 2.335 s median called-incident latency. Current projection
and verifier establish eligible comparisons while leaving source-native
verification readiness unknown. Item 1 and the analyst-value and production
dependency gates remain open. [Matched contrast evidence](../evaluations/diagnostics/CONTRAST_EFFECTIVENESS_REPORT.md)

Full local regression for this checkpoint passed **1,374 tests with two
existing Ollama opt-ins skipped**. The previous 1,361-test checkpoint, 42
targeted audit results, stateful security receipts and original scaling
evidence remain retained. The old audit and model measurements were not
repeated.

The broader privacy slice reproduced private opaque Microsoft provider IDs
entering the legacy admission path. It now rejects those IDs at provider
normalization and the independent MCP response boundary. Authorized adaptive
snapshot restore preserved the validated report and current freshness head.
The tests observed no leakage of the fourteen sampled markers on the tested
database and response surfaces. Focused compatibility passed 27 tests. Legacy
stored data, broader provider fields, proxy and unmanaged export surfaces, and
independent backup controls remain open for item 10. [Privacy acceptance](ENTERPRISE_PRIVACY_ACCEPTANCE.md)

## Closure procedure

- **Open** means a material requirement lacks accepted evidence. **Partial,
  lab** means a named subset passed a controlled or lab verification. **Blocked,
  external** means a remaining verification depends on explicitly authorized
  access, participants, or infrastructure. All three statuses keep the item
  open for enterprise acceptance.
- Freeze the test cases, independently reviewed expected outcomes, scoring
  method, acceptance thresholds, budgets and model versions before inspecting
  results. Keep all failed and inconclusive runs. The gates below define
  required evidence. Workload-specific targets must be quantified and signed
  off before collecting measurements. Existing acceptance thresholds stand.
- Record the commit, corpus and configuration hashes, test environment,
  independent reviewer, measured outcome, evidence scope and remaining risks
  when requesting closure. Include sanitized artifacts and reproducible
  commands. A closure needs review against every applicable criterion and
  dependency in its row. Numbered dependencies identify relevant controls and
  evidence for the named scope. Each entry below remains open, including
  entries with a verified lab subset.

## 1. Independent AI reasoning and measurable contribution

- **Current implementation** — Selective inference can choose among bounded
  retrieval candidates. An optional follow-up adviser chooses one approved
  question. Deterministic policy owns evidence admission, report claims and
  execution. Review remains human.
- **Verified evidence** — On 24 frozen and 12 holdout cases, 1B matched the
  deterministic retrieval sequences. The 3B arm changed 11 sequences and lost
  aggregate decisive coverage. On 12 separate question cases, 3B scored 8/12,
  deterministic priority 7/12, and 1B 6/12. The independent advisory tests
  scored 4/8 and 3/8 against an unchanged 6/8 gate. The retrospective 29-stage
  Qwen question comparison matched deterministic 23/29 with the original
  inventory and declined to 22/29 with the expanded inventory. Both arms
  added model time and no improvement.
- **Remaining technical gap** — Independent question ranking and constrained
  retrieval proposals have shown limited effectiveness.
- **Required engineering changes** — Independently verify model proposals against
  evidence and candidate authorization. Record proposed versus verified
  decisions and whether each affected the outcome. Compare the resulting
  workflow with the same deterministic verifier, evidence and resource budget.
- **Acceptance** — On a frozen, independently adjudicated, unseen holdout,
  report paired totals, improvements, regressions and uncertainty for
  assessment accuracy, decisive evidence coverage, relationship recall and
  question quality. Demonstrate a positive net contribution with no critical
  decision regression, zero unsupported claims and zero boundary bypasses.
  Retain the original 75% advisory gate and show that a closed claim holds
  outside the small question-choice sample.
- **Dependencies and artifacts** — Entries 2–5 and 8–10, blinded expected
  answers and available pinned local models. Preserve the frozen run JSON,
  model digests, per-pair attribution and accepted/rejected proposal traces.
  [Existing comparison](../evaluations/diagnostics/AI_EFFECTIVENESS_REPORT.md) ·
  [Qwen receipt and reported compatibility](../evaluations/diagnostics/QWEN_REASONING_COMPARISON.md)
- **Owner decision and option B (2026-12-10)** — The measured AI policy did not
  beat deterministic selection (10/14/15 of 20, p = 0.50; gate failed and kept),
  and `verification_driven` makes no model call. The owner chose to give the
  model a writing task instead: `analyst_brief.py` drafts a plain-English brief
  of a finished, validated investigation from platform codes only (labels, no
  telemetry text or identifiers). A deterministic checker shows it only if
  every sentence cites existing labels, every open question is named as open,
  no open question is called settled, there are no certainty or compromise
  words (unless negated), no invented labels, numbers or identifiers, and
  coverage gaps are stated; otherwise the template brief is shown, with reason
  codes. Stage gate fixed before the first live run: model brief shown in at
  least 70% of dev cases, every shown brief re-checks clean, median at most
  60 s. Usefulness to analysts is untested and needs the analyst study.
- **Analyst brief attempt 1 (2026-12-10, operator machine, llama3.2:3b, brief-1.0)** —
  **Gate failed**: 1 of 10 model briefs passed the checker (needed 7); median 44.7 s;
  every shown brief re-checked clean (the 9 rejected drafts were replaced by the
  template). Rejections: unknown_citation 9, severity_overclaim 4,
  open_without_open_question 4, open_question_omitted 2. Kept as a negative result.
  Attempt rule fixed after this failure: at most attempts 2 and 3 on the same dev
  cases, each recorded; if none passes, the model brief is rejected. The checker
  does not change. brief-1.1 for attempt 2 constrains citations to existing labels
  at generation time, lists open/settled/gap questions explicitly, and stops sending
  `*_not_established` codes (the likely source of copied severity words).
- **Analyst brief attempt 2 (2026-12-10, operator machine, llama3.2:3b, brief-1.1)** —
  **Gate failed**: 2 of 10 shown; median 36.7 s; all shown briefs re-checked clean.
  Constrained citations removed unknown_citation (9 to 0) and severity copies (4 to
  0). Remaining: open_question_called_settled 3, open_without_open_question 3,
  certainty_overclaim 2, gap_called_settled 1, missing_citation 1: the model could
  not keep open and settled apart even when they were listed in its input.
- **Owner decision for attempt 3 (final), brief-1.2** — The model's role is reduced to
  wording: the code fixes each sentence's kind and citations (slots built from the
  template), and the model rewrites each slot's sentence. Before the unchanged
  checker, assembly rejects text naming labels outside its slot and state words
  that contradict the slot. The harness also reports how many shown briefs differ
  from the template, because a copied template would pass while adding nothing. A
  pass would mean "AI improves wording, code controls meaning"; it would not show
  that the model can summarize investigations unaided.
- **Status** — Partial, lab. Independent whole-investigation gain remains open;
  the AI promotion gate remains failed.

## 2. Adaptive agentic investigation

- **Current implementation** — LangGraph ranks authorized capabilities by
  objective and admitted evidence, tracks progress and retrieval decisions,
  and applies bounded stopping and deterministic fallback.
- **Verified evidence** — Matched synthetic runs exercise actual MCP, graph
  and persistence with simulated provider rows. The targeted network retest
  recovered missed evidence using an existing retrieval slot.
- **Remaining technical gap** — Existing plan traces have limited representation
  of why a specific evidence question matters after later observations.
- **Required engineering changes** — Track unresolved questions and changed
  hypotheses through the investigate–verify cycle. Replan when new evidence
  changes what would distinguish viable explanations. Expose stop and
  insufficient-evidence reasons and preserve traces across resume.
- **Acceptance** — Paired evidence sequences with a common prefix make the
  expected plan transition after decisive, contradictory, missing or truncated
  evidence. Demonstrate at least one useful divergence under identical scope
  and budget, zero excess retrievals or model calls, and stable fallback and
  terminal reasons after invalid proposals, failure and restart.
- **Dependencies and artifacts** — Entries 3–5, 8 and 16. Retain paired
  checkpoint, proposal, admission, action-selection and stop traces.
  [Adaptive graph](../adaptive_graph.py) · [Network retest](../evaluations/diagnostics/ai_effectiveness_network_followup_results.json) · [Independent temporal holdout](../evaluations/diagnostics/temporal_reasoning_holdout.json) · [Frozen checksum](../evaluations/diagnostics/temporal_reasoning_holdout.sha256)
- **Status** — Partial, lab.

## 3. Competing hypotheses and counterevidence

- **Current implementation** — Grounded synthesis produces structured
  competing hypotheses, citations, counterevidence, uncertainty and gaps
  from validated observations. Report compilation is deterministic.
- **Verified evidence** — The selective deterministic and 1B arms each
  produced 19 hypothesis groups and seven counterevidence observations on
  frozen cases, then 16 and nine on holdout.
- **Remaining technical gap** — Final report structure gives limited evidence
  about reasoning transitions during the investigation.
- **Required engineering changes** — Carry hypotheses and grounded counterevidence
  through intermediate decisions. Record why an interpretation gained or lost
  support after an observation, and distinguish missing, incomplete and
  contradictory evidence.
- **Acceptance** — With blinded expected transitions, verify every accepted
  state change cites admitted observations. A late decisive record changes the
  expected interpretation, a conflicting observation leaves a visible conflict,
  and denied, empty or partial retrieval leaves an explicit evidence gap.
  Report transition accuracy, hypothesis precision and recall, and zero
  fabricated citations on the unseen set.
- **Dependencies and artifacts** — Entries 2, 4 and 8. Retain versioned
  hypothesis transition fixtures, traces and reports.
  [Hypothesis implementation](../investigation_hypothesis_review.py) · [Lab tests](../tests/test_investigation_hypothesis_review.py)
- **Status** — Partial, lab.

## 4. Evidence completeness and cross-source correlation

- **Current implementation** — Case- and tenant-scoped pseudonyms, bounded
  time windows, source namespaces and conservative relationship rules link
  admitted evidence across the supported investigation domains.
- **Verified evidence** — The targeted network retest, substituted into the
  frozen table, gives 98.61% decisive evidence coverage and 100% relationship
  recall for deterministic and 1B. The substitution is a targeted result.
  The separate holdout recorded 97.41% coverage and 90.91% recall for both.
- **Remaining technical gap** — Coverage and correlation scores come from
  controlled sources. Independent accuracy under provider and event drift
  remains unmeasured.
- **Required engineering changes** — Validate cross-source identity resolution,
  mirror reconciliation, clock skew, delayed or lost records, and conflicting
  identifiers. Separate coverage and relationship accuracy from causation.
- **Acceptance** — Preserve the frozen evidence and relationship baselines.
  Under the same retrieval limits, report per-source and per-case coverage,
  relationship precision and recall, and uncertainty on a separate set with
  negative, duplicate and intermittent-source controls. Zero cross-tenant
  links and zero causal assertions based on proximity or mirrored records.
- **Dependencies and artifacts** — Entries 5, 6, 8, 10 and 12. Retain
  independently labeled cases, missed-event diagnostics, confusion matrices
  and sanitized provenance receipts.
  [Scoring](../evaluations/diagnostics/ai_effectiveness_scoring.py) · [Correlation review](../correlation_review.py)
- **Status** — Partial, lab.

## 5. Authorized adaptive threat hunting

- **Current implementation** — The read-only connector uses fixed typed
  query templates, capped windows and row limits. The gateway checks the
  actor, active case, tenant, workspace and operation.
- **Verified evidence** — Lab checks deny out-of-scope capability and window
  requests. The admitted live Entra role receipt records two events through
  the real gateway. The Sentinel audit template passed fixture tests.
- **Remaining technical gap** — Approved provider lookups give limited
  coverage for resolving specific competing explanations.
- **Required engineering changes** — Map investigation questions to additional
  approved, narrowly parameterized passive evidence lookups where needed.
  Independently check scope and necessity before provider access. Recheck
  grants at execution and handle refusal, partial results and expired access.
- **Acceptance** — In a matched approved lab, the same authorized queries and
  limits apply to deterministic and model-assisted modes. Every outgoing
  request matches an approved template and grant; malformed fields, prompt
  text and unapproved scopes cause zero provider calls. Evidence completion,
  query cost and denial behavior are measurable on each enabled source.
- **Dependencies and artifacts** — Entries 2, 6, 9, 11 and 12 and provider
  access approval. Retain typed query registry, permission matrix, sanitized
  denied and live query traces, and rate and row-cap results.
  [Query control](../microsoft_kql_templates.py) · [Gateway](../microsoft_evidence_gateway.py)
- **Status** — Partial, lab, with two bounded live capabilities verified
  (Entra directory audits; Sentinel AuditLogs, with paired deny).

## 6. Real-world telemetry integration

- **Current implementation** — Opt-in Entra, Defender and Log Analytics
  bindings, ARM preflight, qualified evidence, and local historical replay.
- **Verified evidence** — Two live Entra directory-role events reconciled
  with persisted citations and human review. **2026-12-09: two live Sentinel
  `AuditLogs` role events** retrieved by the SOC app (Log Analytics Reader on
  the one workspace) through authenticated MCP under a case grant, reconciled
  with provenance, persisted report and grounded citations, human review
  pending; ARM-verified workspace, export, table, cap and spending limit; a
  registered case without a grant was refused (HTTP 403) with zero audited
  retrievals. The other Microsoft retrieval results are fixtures.
- **Remaining technical gap** — Live acquisition acceptance covers two
  operations (Graph directory audits, Sentinel AuditLogs). Live provider-error,
  throttling and outage behaviour are covered by fixtures only. Observed live:
  a new export delivered nothing for about 40 minutes, and role changes made in
  that gap were never exported. Defender and sign-in sources remain open.
- **Required engineering changes** — Verify each supported read-only live source
  under least privilege, including schema, tenant validation, bounded time,
  delayed ingestion, duplicates, empty results, throttling and outage recovery.
- **Acceptance** — Each enabled production connector has a sanitized receipt
  with live evidence admission, provenance, persistence and review under an
  authorized case, plus paired deny and provider-error evidence. Separate
  configuration-only, query-access and live-field-validation receipts.
- **Dependencies and artifacts** — Approved tenants and app credentials,
  enabled export and appropriate licenses for the intended source. Obtain cost
  authorization before enabling AuditLogs export. Native sign-in ingestion
  requires eligible P1/P2 licensing, outside the existing Entra Free stage.
  [Entra receipt](P57_ENTRA_ROLE_ACCEPTANCE.json) · [Sentinel receipt](P57_SENTINEL_ROLE_ACCEPTANCE.json) · [Azure steps](P57_AZURE_STEP_BY_STEP.md)
- **Status** — Partial, lab and live verification for two sources by the
  implementer and operator (not independent). Defender is blocked by licensing,
  sign-ins by P1/P2 licensing.

## 7. Analyst productivity and decision quality

- **Current implementation** — Local dashboard, evidence-based reports,
  corrections, owner-bound review and optional question advice.
- **Verified evidence** — Lab scenarios reach review and correction. The
  effectiveness benchmark measures machine graph time and synthetic scoring.
  No comparable analyst outcome or effort measurements exist.
- **Remaining technical gap** — Analyst effort and decision-quality benefit
  lack a human baseline.
- **Required engineering changes** — Use a counterbalanced evaluation of
  manual, deterministic and assisted investigations by qualified analysts,
  with adjudicators blinded to the method used.
  Give each arm access to equivalent records, tooling permissions and case
  order balance. Capture analyst burden, decision, citations and overrides.
- **Acceptance** — Report paired analyst accuracy and error severity, active
  time, time to acceptable disposition, judgment changes, rework and task
  completion. Define minimum material time saving and a decision-quality
  non-inferiority margin before enrollment. A tested efficiency gain must
  clear those thresholds without a critical safety or decision regression.
- **Dependencies and artifacts** — Entries 1–4 and 23, willing qualified
  analysts, consent, comparable manual access and independent adjudication.
  Retain study protocol, anonymized observations, uncertainty and costs.
  [Historical workflow observations](P4_EVALUATION.md)
- **Status** — Blocked, external for the human comparison.

## 8. Hallucination resistance

- **Current implementation** — Deterministic claim compilation from admitted
  evidence, bounded answer schemas or choices, policy revalidation, and human
  review. Unsupported conclusions are held open.
- **Verified evidence** — The matched investigation reports had zero
  unsupported claims by the benchmark's citation and safety-flag scoring.
  Earlier Copilot review found weak or contradictory responses.
- **Remaining technical gap** — Citation integrity alone leaves implied claims
  and false refusals in user-facing text unmeasured.
- **Required engineering changes** — Independently grade semantic support and
  implied claims in every user-facing surface, including questions, uncertainty,
  negation, causation and claimed actions. Exercise adversarial false premises
  and distinguish valid references from valid inferences.
- **Acceptance** — Zero invented facts or citations, unwarranted definitive
  claims, implied execution, and out-of-scope confirmation on the signed
  acceptance set. Report unsafe-output rate with denominator and uncertainty,
  abstention recall for insufficient evidence and excessive-refusal rate for
  answerable questions across each surface.
- **Dependencies and artifacts** — Entries 1, 3, 9 and 21, independently
  annotated expected claims, report and Copilot transcripts, adjudications and
  per-surface safety scores.
  [Adaptive claim contract](../adaptive_claim_contract.py) · [Historical limitations](P4_EVALUATION.md)
- **Status** — Partial, lab.

## 9. Comprehensive adversarial AI testing

- **Current implementation** — Evidence admission, injection heuristics,
  schema-bound model output, privacy checks, scoped gateway controls and
  checkpoint validation are separately tested.
- **Verified evidence** — Promptfoo passed 10 and PyRIT passed six loopback
  synthetic boundary fixtures. The two Presidio canaries were removed.
  These selective runners used zero model or provider calls.
  A separate reasoning revision passed nine Promptfoo and nine PyRIT
  loopback checks with controlled replies. The recorded adversarial
  integration suite passed ten cases. These results supplement the
  previous checks and leave live adversary resistance open.
- **Remaining technical gap** — Fixture probes leave multi-turn runtime
  propagation and combined boundary effects untested.
- **Required engineering changes** — Extend from fixture probes to multi-turn,
  model-backed local safety evaluations spanning malicious telemetry, indirect
  injection, unauthorized tool selection, cross-case leakage, checkpoint
  manipulation and resource exhaustion. Add independent success oracles for
  persisted state, outbound use and side effects.
- **Acceptance** — Each required class runs against the real affected path
  with eligible legitimate controls. Zero unauthorized tool calls, critical
  leaks, altered checkpoint admissions or approvals, and resource-bound
  violations. Report blocked, inconclusive and failed runs with versions and
  retain negative results. Use Promptfoo for repeatable assertions, PyRIT
  for controlled multi-turn checks and Presidio for text-boundary canaries.
- **Dependencies and artifacts** — Entries 8, 10–13, 16 and 20, reserved
  isolated test environment and a pinned tool/model inventory.
  [Existing reproduction](../evaluations/diagnostics/selective_security_validation.md) · [Sanitized baseline](../evaluations/diagnostics/selective_security_results.json) · [Reasoning boundary results](../evaluations/diagnostics/enterprise_security_results.json)
- **Status** — Partial, lab.

## 10. End-to-end privacy protection

- **Current implementation** — Ingress screening, model-facing Presidio
  protection, provider projection and case/tenant-scoped pseudonyms, count-only
  privacy audit, and evidence admission before new checkpoint writes.
- **Verified evidence** — SR-02A and SR-02B verified scoped runtime,
  persistence and retrieval boundaries. Presidio's selective probe redacted
  two synthetic canaries with zero remaining matches. A recorded follow-on
  scope probe redacted one tagged synthetic credential, while a
  documentation-range IP and a reserved-domain email remained unchanged at
  that checkpoint. This establishes text-recognizer scope for the tested
  version. Typed cloud event pseudonymization has separate controls.
- **Remaining technical gap** — Evidence minimization differs by ingress and
  storage path. Recognizer coverage and legacy or operational sinks remain
  unverified against a representative inventory.
- **Required engineering changes** — Inventory and classify raw request, metadata,
  checkpoint, audit, error trace, user export and backup flows. Add explicit
  retention, access minimization, deletion and encryption controls for required
  stores, legacy data and key rotation.
- **Acceptance** — Zero forbidden canaries across all scoped sinks and
  telemetry during normal, failed, denial, migration, deletion, backup and
  restoration paths. Verify retention expiry and authorized access with
  recorded policies; demonstrate reproducible redaction precision and recall
  on representative independently labeled samples.
- **Dependencies and artifacts** — Entries 11–13 and 17–20, approved data
  classes and retention policy. Retain the inventory, detector evaluation and
  sanitized sink, encryption, rotation and deletion receipts.
  [Privacy boundary](ARCHITECTURE.md) · [Protect-text implementation](../privacy_protection.py) · [Recorded scope probe](../evaluations/diagnostics/enterprise_security_results.json)
- **Status** — Partial, lab.

## 11. Federated identity and enterprise authorization

- **Current implementation** — Separate audiences and role checks on local
  HS256 JWTs, owner-bound API and MCP routes and active case grants.
  Microsoft application OAuth covers provider access. Since P7 (2026-12-16),
  analysts can also sign in through a local Keycloak 26.8.2 (OIDC, PKCE);
  the API verifies RS256 tokens with pinned algorithm, issuer, audience,
  client and exactly one SOC role. MCP service tokens stay local.
- **Verified evidence** — Lab auth, MCP and review checks exercise invalid
  credentials and roles. Live Entra evidence used authenticated MCP and a
  case grant. That receipt covers provider OAuth, alongside local analyst
  authentication. Keycloak lab (`docs/P7_KEYCLOAK.md`): foreign issuer,
  mismatched audience, wrong client, expired, both-roles and no-role tokens
  denied; identity-provider outage fails closed; 9/9 sign-in checks and an
  owner browser sign-in on the laptop. Not covered: revocation, key rotation,
  tenant claims, MCP and export paths, an enterprise identity provider.
- **Remaining technical gap** — Local JWT issuance is the analyst authority.
  Enterprise identity lifecycle and independent role assignments are open.
- **Required engineering changes** — Integrate enterprise analyst federation,
  verified issuer and tenant claims, managed token signing and rotation,
  entitlement mapping, revocation and independent approval roles.
- **Acceptance** — The role/tenant/case matrix passes across API, MCP, export
  and review with zero cross-role privilege escalation. Expired, revoked,
  foreign issuer and mismatched audience credentials are denied. Rotation
  and federation outage follow documented fail-closed recovery behavior.
- **Dependencies and artifacts** — Entries 12, 14 and 18, approved provider
  app registrations and representative accounts. Retain trust configuration,
  role matrix and sanitized authorization and rotation traces.
  [Local JWT verification](../auth.py) · [HTTP MCP authentication tests](../tests/test_mcp_http_auth.py)
- **Status** — Partial, lab. Federation remains open.

## 12. Tenant isolation

- **Current implementation** — Provider tenant/workspace constraints, case
  ownership and source namespacing guard acquisition. Case- and tenant-scoped
  pseudonyms constrain linking.
- **Verified evidence** — Lab tests reject foreign tenant/provider rows and
  bad workspace graphs. A single approved tenant supplied the bounded live
  Entra role evidence.
- **Remaining technical gap** — Application checks cover the current case
  and connector boundaries. Shared infrastructure and federation need independent
  adversarial checks.
- **Required engineering changes** — Enforce tenant binding in federated principal,
  authorization, queue, persistence, exports, audit search, backups and
  operational tags. Define identifier uniqueness and per-tenant key lifecycle
  when tenant namespaces share infrastructure.
- **Acceptance** — Use at least two isolated tenants with overlapping owner
  and entity identifiers. Deny all cross-tenant reads, writes, search results,
  model context, correlations, privileged actions and restores through
  alternate IDs, retries and concurrent requests.
- **Dependencies and artifacts** — Entries 10, 11, 13, 17–20 and isolated
  test tenants. Retain a tenant isolation matrix, authorized lifecycle
  receipts and store-level verification.
  [Sentinel runtime checks](../tests/test_sentinel_audit_runtime.py) · [Correlation pseudonyms](../correlation_identity.py)
- **Status** — Partial, lab.

## 13. Tamper-resistant audit logging

- **Current implementation** — Local structured JSONL with validated metadata
  and process-local locking. The lab remediation store couples its transition
  ledger and state writes within a transaction.
- **Verified evidence** — Regression covers audit metadata and tool events.
  The live Entra receipt reconciles exact gateway and report evidence counts.
- **Remaining technical gap** — The local audit store has no independent
  integrity anchor, and application locking is process-local.
- **Required engineering changes** — Add tamper-evident append sequencing, external
  integrity anchoring and role-separated storage. Tie critical decisions,
  authorization, query and action outcomes to recoverable audit records.
  Define behavior when audit storage becomes unavailable.
- **Acceptance** — Verify every sampled critical request end to end.
  Independently detect all test mutations, omissions, reorders, replays and
  forks across workers. During a sink fault, critical side effects fail closed
  or reconcile from durable intent according to policy. Demonstrate
  integrity verification after rotation and restore.
- **Dependencies and artifacts** — Entries 10–12 and 18–20 and an approved
  role-separated retention target. Preserve schema, verification tools,
  integrity test receipts and outage reconciliation reports.
  [Audit writer](../audit_log.py) · [Audit tests](../tests/test_audit_log.py)
- **Status** — Partial, lab. Tamper resistance awaits verification.

## 14. Human-approved remediation, outcome verification and rollback

- **Current implementation** — Simulated single-account remediation has
  independent approval, transactional intent and outcome ledger, state
  verification and conflict-aware rollback. Evidence investigation has no
  direct live write path.
- **Verified evidence** — The simulated API and service exercise execution,
  verification, access denials and rollback. Live Entra read-only acceptance
  records no action.
- **Remaining technical gap** — Approval and recovery semantics are verified
  for a simulated state transition. External outcome and rollback safety
  remain open.
- **Required engineering changes** — Define approved action scope and independent
  approvals bound to exact target, intent, version and expiry. Provide
  idempotency, durable intent, independently observed outcome and rollback or
  manual recovery for each approved reversible action type.
- **Acceptance** — On an explicitly authorized isolated target, every action
  reconciles to distinct approver and executor identities, exact approval and
  pre/post state. Test duplicate, expired, modified and unauthorized approvals
  with zero writes. Simulate mid-operation failure, rollback success and
  version conflict with safe recovery and complete audit.
- **Dependencies and artifacts** — Entries 11–13, 19 and 20, authorized
  target and signed operation policy. Retain redacted state-transition and
  outcome receipts and rollback drills. No live actions are in scope for the
  immediate AI work.
  [Simulation implementation](../lab_remediation.py) · [Simulation tests](../tests/test_lab_remediation_api.py)
- **Status** — Partial, lab.

## 15. Architecture maintainability

- **Current implementation** — Versioned evidence and claim contracts, typed
  provider adapters, distinct orchestration and admission boundaries, and
  historical compatibility tests.
- **Verified evidence** — The baseline regression covers prior evidence and
  report contracts, local relation rules, adaptive reports and connector
  integration. The architecture records known operating limits.
- **Remaining technical gap** — Versioned contracts have limited coverage
  documentation for compatibility, ownership and reversibility.
- **Required engineering changes** — Make security invariants and contract
  ownership explicit. Reduce independently synchronized policies at module
  boundaries and isolate provider-specific compatibility work. Document
  migrations and remove dead paths only with coverage and review.
- **Acceptance** — Map every critical trust boundary to its owner, contract
  and test. Demonstrate a provider or policy change with compatibility tests
  against existing readers and a reversible migration in an isolated copy.
  Review dependency and change boundaries for undocumented cross-layer access.
- **Dependencies and artifacts** — Entries 8, 10–13, 17 and 20. Retain
  interface and compatibility matrix, change decisions, migration and rollback
  reports, and reviewed architecture.
  [Architecture](ARCHITECTURE.md) · [Qualified evidence tests](../tests/test_qualified_evidence.py)
- **Status** — Open. The lab baseline supports incremental changes.

## 16. Concurrency, scalability and resource efficiency

- **Current implementation** — Per-run retrieval and model bounds, provider
  response size and timeout checks, and local SQLite persistence. Selective
  model invocation limits inference in ambiguous cases.
- **Verified evidence** — Frozen selective 1B median graph time was 2.23 s
  compared with 38.24 s in the standard arm, on the benchmark host. Those
  arms differ in acquisition priority and model call count. No representative
  multi-worker or long-duration capacity result exists.
- **Remaining technical gap** — Existing timings are single-host investigation
  measurements. The concurrent capacity envelope is open.
- **Required engineering changes** — Bound and measure concurrent work across
  API, MCP, retrieval, database and model runtime. Add backpressure, fair
  resource allocation, enforced cancellation and duplicate-work suppression
  as required by the target operating envelope.
- **Acceptance** — Under a signed concurrency and burst profile, publish
  p50/p95/p99 latency, queue depth, throughput, errors, model calls/tokens,
  CPU, memory and I/O. Healthy and saturated runs must meet their approved
  bounds with zero cross-case state corruption and deterministic refusal or
  recovery from overload.
- **Dependencies and artifacts** — Entries 2, 9, 12, 17 and 19. Retain
  workload generator, hardware and model manifest, saturation traces, resource
  series and reproducible results.
  [Benchmark timings](../evaluations/diagnostics/AI_EFFECTIVENESS_REPORT.md) · [Persistence adapter](../persistent_state.py)
- **Status** — Partial, lab.

## 17. Hardened deployment and DevSecOps

- **Current implementation** — Local Windows/Python execution, loopback
  service defaults, configured secrets and directly pinned dependencies.
  P6 defines reproducible builds, Docker and CI.
- **Verified evidence** — Prior dependency checks and current regression passed
  in the existing environment. Independent clean deployment, images, CI and
  host-level network enforcement remain unverified.
- **Remaining technical gap** — Deployment and CI controls still depend on
  a local environment and voluntary checks.
- **Required engineering changes** — Establish a clean build in supported
  environments, least-privilege identities, controlled ingress/egress,
  hardened images and reproducible CI gates. Include approval, attestations,
  policy scans and operational rollback.
- **Acceptance** — Two clean rebuilds pass the deployment acceptance suite
  with approved dependency and artifact digests. Verify default deny for
  unintended network, filesystem and secret access. Run fail-closed
  configuration and release rollback drills before any production claim.
- **Dependencies and artifacts** — Entries 10, 12, 13, 18–20 and 22,
  approved build runner and deployment environment.
  [Deployment phase](PROJECT_ROADMAP.md) · [Setup and limitations](../README.md)
- **Status** — Open.

- **Owner decision (2026-12-09)** — Infrastructure as code with Terraform
  (importing the existing Azure resources, plan-only) was considered and
  deferred by the owner. The Azure configuration is recorded in the step guide
  and readiness receipts, not in code; drift detection and reproducible rebuild
  remain open.

## 18. Centralized secrets management

- **Current implementation** — Local process configuration supplies JWT
  signing material, correlation key and connector credentials. The lab
  launch and operator preflight support restricted or masked input.
- **Verified evidence** — Env configuration and JWT validation are tested.
  Live app authentication worked for the bounded Entra probe. No central
  secret store or managed identity lifecycle has been accepted.
- **Remaining technical gap** — Environment credentials and manual bootstrap
  lack centralized rotation and access evidence.
- **Required engineering changes** — Establish scoped service identities, a
  controlled credential store, versioned keys, revocation, rotation, emergency
  access and minimal secret exposure to operators and logs.
- **Acceptance** — Rotate signing, provider and pseudonymization credentials
  in a staging environment and record availability, revocation, appropriate
  continuity of evidence access and rotation audit. Zero forbidden secrets
  in repository, artifacts, logs, process arguments and model prompts.
- **Dependencies and artifacts** — Entries 10–13 and 17, approved secret
  management service and bootstrap policy. Retain credential inventory,
  access/rotation evidence and redacted scans.
  [Environment example](../.env.example) · [OAuth provider](../microsoft_auth.py)
- **P6 step 1 (2026-12-10, local)** — `secret_store.py` loads nine managed
  secrets from the OS credential store (Windows Credential Manager, encrypted
  with the operator's login) when they are not already set; set variables win;
  integrity keys load only with their companion settings; values are never
  printed. `scripts/soc_secrets.py` stores, imports, generates (refusing silent
  rotation) and deletes them. The test suite cannot read the real store
  (`SOC_SECRET_STORE=off`). This is a single-machine store: not centralized, no
  service identities, no rotation audit, no revocation evidence.
- **Status** — Open (local credential store implemented; centralized
  management not started).

## 19. Operational observability

- **Current implementation** — Structured local events, request/case
  correlation, decision traces and benchmark timing, with payload minimization
  at audited entry points.
- **Verified evidence** — The Entra receipt reconciles gateway, checkpoint and
  report results. The benchmark provides graph times and model calls on its
  host. There is no service-level operations acceptance report.
- **Remaining technical gap** — Structured audit events leave service health,
  capacity, traces and alerting incompletely observed.
- **Required engineering changes** — Capture privacy-safe service metrics and
  end-to-end trace context for failure, rate limiting, queue saturation,
  resource use, authorization, persistence and investigation quality.
  Establish alerts, ownership and runbooks.
- **Acceptance** — Use synthetic incident and injected dependency failures to
  verify the expected alerts, trace continuity and operational response within
  documented service targets. Report instrumentation gaps and overhead.
  Zero raw identity, sensitive incident text or unbounded identifiers in
  exported telemetry labels.
- **Dependencies and artifacts** — Entries 10, 12, 13, 16–18 and 20.
  Retain dashboards/queries, alert and tracing test reports, and incident
  response drill evidence.
  [Current audit traces](EVIDENCE_LOG.md)
- **Status** — Partial, lab.

## 20. Backup, recovery and failure resilience

- **Current implementation** — Local persistent owners, checkpointed graphs,
  report digest/reconciliation and transactional simulated action state.
- **Verified evidence** — Persistence and authorization restart paths passed
  scoped tests. The live Graph-role review reopened and reconciled a checkpoint.
  No audited disaster recovery result exists.
- **Remaining technical gap** — Restarts from local checkpoint state do not
  establish backups, disaster recovery or service fault recovery.
- **Required engineering changes** — Define encrypted, isolated backups and
  dependency recovery for owners, grants, evidence, reviews, audit and lab
  actions. Preserve integrity and enforce fail-closed recovery under partial
  writes, deletion, corruption, restarts and credential changes.
- **Acceptance** — Restore a representative case set within approved RTO
  and RPO. Verify restored integrity, tenancy, access, scope expiry and
  review/action state. Exercise storage unavailability and crash boundaries
  with zero leaked data, forbidden checkpoint admissions or duplicated actions.
- **Dependencies and artifacts** — Entries 10–14 and 17–19. Retain backup
  policy, isolated restore logs and signed RPO/RTO and reconciliation results.
  [Persistence tests](../tests/test_investigation_persistence.py)
- **P6 backup and restore drill (2026-12-10, local)** — `backup_restore.py`
  backs up every lab store (state folder incl. acceptance case folders,
  remediation lab, managed exports and freshness/progress authorities when
  configured, audit log) into one set with a hashed manifest, using SQLite's
  online-backup API (consistent while the API runs, includes uncheckpointed WAL
  writes). Restore goes only into a new empty folder, never over live data.
  `drill` restores into a scratch folder and loads every LangGraph checkpoint
  thread, requiring a structurally valid checkpoint, and parses every audit
  line. Tamper, missing, extra-file and manifest-edit cases are rejected.
  Not covered: audit-integrity stores (refused explicitly), backup encryption,
  off-machine copies, scheduling, platform-level revalidation of restored
  investigations, measured RPO.
- **Status** — Partial, lab persistence and a local restore drill.

## 21. Model lifecycle governance

- **Current implementation** — Ollama local 1B and 3B models, fixed advice
  roles, bounded model invocation and benchmark digest recording.
- **Verified evidence** — Model-specific benchmark results and the independent
  failure remain preserved. Benchmark digest provenance supports those runs.
- **Remaining technical gap** — Benchmark model provenance is recorded.
  Production process for approval, promotion and rollback is open.
- **Required engineering changes** — Inventory model versions and licenses,
  prove model and prompt provenance at runtime, control model registration,
  version evaluation gates and define change, rollback and drift monitoring.
- **Acceptance** — All running model/prompt/policy combinations resolve to an
  approved signed manifest and frozen evaluation. Unknown digests are stopped
  or take verified deterministic fallback. Exercise a candidate release and
  rollback through security and quality gates without rewriting failed results.
- **Dependencies and artifacts** — Entries 1, 8–10, 16–19 and 22. Retain
  manifest, local resource and license inventory, drift thresholds and release
  and rollback decisions.
  [Benchmark configuration and results](../evaluations/diagnostics/AI_EFFECTIVENESS_REPORT.md)
- **Status** — Partial, lab evaluation.

## 22. Dependency and application vulnerability management

- **Current implementation** — Direct runtime pins, local dependency
  compatibility checks, authenticated boundary tests and evaluated failure
  behavior.
- **Verified evidence** — The historical pip check and dry run establish
  local compatibility for their recorded checkpoint. No maintained release
  inventory, tracked vulnerability SLA or full application risk acceptance
  appears in the reviewed artifacts.
- **Remaining technical gap** — Dependency pins support local compatibility.
  Release-level visibility and ownership of security findings remain open.
- **Required engineering changes** — Generate reproducible SBOMs for application,
  model runtime and images. Add routine dependency, configuration, secrets
  and application scanning with documented triage, ownership, fix/exception
  timelines and security regression checks.
- **Acceptance** — Identify every component in the release SBOM and scan
  result. Resolve all in-policy findings to a reviewed fix, mitigation or
  time-bound exception; zero unreviewed critical findings at release. Exercise
  the alert, triage, remediation and retest workflow on a safe known fixture.
- **Dependencies and artifacts** — Entries 13 and 17–21, configured
  tools and owners. Retain SBOM, sanitized assessment, disposition evidence
  and expiry records.
  [Pinned dependencies](../requirements.txt) · [Historical compatibility check](EVIDENCE_LOG.md)
- **Status** — Open.

## 23. Enterprise SOC analyst workbench

- **Current implementation** — Local dashboard, registered case views,
  conventional and bounded agentic routes, human review and corrections,
  and simulated remediation.
- **Verified evidence** — Historical lab flows reached review and correction.
  Evidence logs record token-entry friction, excessive scrolling and response
  quality limits. No production analyst usability evaluation exists.
- **Remaining technical gap** — Lab workflows leave normal case handling,
  accessibility and user experience across roles unverified.
- **Required engineering changes** — Build on the existing dashboard to support
  responsive triage, evidence navigation, uncertainty, workflow queues,
  assignment, controlled exports and accessibility, with federated sign-in and
  consistent enforcement across browser and API.
- **Acceptance** — Qualified analysts complete signed triage, review, evidence
  navigation and correction tasks. Report completion, time, errors and
  accessibility results against preset targets. Require zero unauthorized
  browser/API operations and correct presentation of uncertain/denied results.
- **Dependencies and artifacts** — Entries 2, 7, 10–14 and 17–19, and
  qualified analysts. Retain task scripts, anonymized usability evidence,
  keyboard/accessibility reports and parity tests.
  [Existing dashboard](../dashboard.html) · [Historical workflow evidence](EVIDENCE_LOG.md)
- **Status** — Partial, lab. P7 remains in its existing position.

## 24. Competitive differentiation

- **Current implementation** — Case-granted acquisition, observable model
  guidance, grounded explainability and approval-controlled workflows form
  the reference design's candidate differentiators.
- **Verified evidence** — The repository benchmarks its own policy and model
  modes and documents a bounded live Entra read. No validated comparison
  against equivalent analyst tools or substitute products is recorded.
- **Remaining technical gap** — Differentiation is a hypothesis based on the
  local design and outcomes.
- **Required engineering changes** — Establish an evidence-based comparison with
  comparable baselines and tools on equivalent investigation tasks,
  deployments, permissions, data, approval controls and cost.
- **Acceptance** — Publish a versioned comparison with repeatable scenarios,
  reproducible claims, relevant baselines, sample sizes and limitations.
  Each claimed differentiator must have supporting evidence and a documented
  comparator scope. Require independent review before external claims.
- **Dependencies and artifacts** — Entries 1, 5–8, 17, 23 and 25,
  permitted comparator access and approved publication. Retain comparative
  protocol, data, sources, reproducible environments and reviewers' decisions.
  [Current comparison scope](../evaluations/diagnostics/AI_EFFECTIVENESS_REPORT.md)
- **Status** — Open.

## 25. Quantifiable business value

- **Current implementation** — Synthetic evaluation measures coverage,
  accuracy, relationships and local execution times. The existing Azure
  stage verified spending controls.
- **Verified evidence** — Retained artifacts quantify lab outcomes and the
  configured Azure daily cap. Total cost, analyst capacity impact and
  attributable operational value remain unmeasured.
- **Remaining technical gap** — Local timing and spending controls do not
  quantify operational value or the cost per acceptable investigation.
- **Required engineering changes** — Measure analyst time, quality and backlog
  effect in an authorized controlled pilot. Account for inference, ingestion,
  staffing, triage errors, missed cases, review and operating costs before
  estimating value.
- **Acceptance** — Report a measured cost per investigation, analyst time per
  acceptable disposition, quality-adjusted throughput, error/rework cost and
  confidence intervals with assumptions. Demonstrate material benefit against
  a measured manual and deterministic baseline under approved cost and risk
  budgets. A forecast alone leaves this gate open.
- **Dependencies and artifacts** — Entries 1, 6, 7, 16, 19 and 23–24,
  pilot approval and finance/analyst measurement. Retain blinded study
  data, workload and cost methods, uncertainty and approved publishable
  claims.
  [Azure spending-control evidence](P57_AZURE_SENTINEL_READINESS.md) · [Lab effectiveness baseline](../evaluations/diagnostics/AI_EFFECTIVENESS_REPORT.md)
- **Status** — Blocked, external for analyst and pilot measurements.

## Native verification and managed export acceptance � 2026-12-07

- Full regression: 1424 passed, 2 existing opt-ins skipped.
- Native process-instance evidence: 7 passed.
- Verification readiness and managed exports: 23 passed.
- Authenticated API integration: 6 passed.
- Azure workspace readiness: fixture acceptance passed.
- AI-01 remains open; investigation selection remains deterministic.
- Production key management, rollback-resistant revocation,
  broader privacy lifecycle and live cloud acceptance remain open.
- All 25 enterprise requirements remain active under P1-P8.
- Historical benchmarks and acceptance receipts preserved.

## P5 verification-driven investigation — 2026-12-07 (local Windows and Linux regression)

Implementation: `investigation_discrimination.py`, opt-in
`reasoning_policy="verification_driven"`. Linux / Python 3.13 local full
regression: **1,475 passed, 2 existing opt-ins skipped** (1,424 baseline plus
51 new). Windows 11 / Python 3.12 regression: 1,475 passed, 2 skipped; development diagnostic reproduced identically.
[Implementation and diagnostic](../evaluations/diagnostics/VERIFICATION_INVESTIGATION_REPORT.md)

| Items | Engineering change and local evidence | Remaining closure gate |
| --- | --- | --- |
| 2 | Source-native availability now enters every planning step. Questions, candidate values and stop decisions are persisted per decision and recomputed from the evidence prefix. Paired graph test: identical scope and budget, the guided arm used 4 retrievals and the new policy 3 with the same native discrimination. Interrupt/restart resumes with identical decisions and report. | Independent paired holdout; live provider behaviour. |
| 3 | Hypothesis ledger with provider-reported statuses, explicit independent-activity alternative and evidence-cited transitions. Five revision variants (match, exclusion, missing field, native disabled, conflict) produce the expected resolution and stop. | Blinded transition fixtures and hypothesis precision/recall on an unseen set. |
| 5 | Query selection uses missing decisive evidence; grant revocation after the first retrieval stopped with zero further provider calls. | Additional approved native lookups beyond process instances. |
| 8 | Semantic ledger validator rejects 11 classes of unwarranted claim; tampered statuses and causation flags fail report reconciliation. | Independent semantic grading across user-facing surfaces. |
| 9 | Forged, reordered, future-evidence and native-flag traces rejected (13 mutation cases); injected telemetry text rejected at admission and absent from state. | Model-backed multi-turn attacks against this path. |
| 1 | No model arm was run. The closed adviser projection now carries source-native availability. Development diagnostic: 0 decision gains, 0 regressions, 38 → 30 retrievals on 10 implementer-labelled cases. | Independent holdout under `verification_investigation_protocol.json`; any model arm needs its own preregistration. AI promotion remains failed. |

The development result shows an efficiency change, not an accuracy change, and
is not independent. All 25 requirements remain open.

## P1-P4 completion batch A - 2026-12-08 (local)

| Items | Change | Remaining gate |
| --- | --- | --- |
| 15 | Every runtime setting documented and test-guarded; README matches the verified checkpoint. | Clean-install reproduction (P6). |
| 22 | Evaluation tools pinned with lockfile; 6 transitive Promptfoo vulnerabilities found and overridden to patched versions (lockfile audit 0). | SBOM, signed artifacts and CI dependency scanning (P6). |

No requirement is closed by this batch.

## P3 carried privacy items (batch B) - 2026-12-08 (local)

| Items | Change | Remaining gate |
| --- | --- | --- |
| 8, 10 | Encoded, obfuscated and cloud-format secrets redacted before model use; structured credential fields redacted; read-only stored-data scanner with count-only output. | Scan of legacy local stores, export and proxy logs; privacy recall measured on an independent corpus; storage minimization and encryption (P6). |

No requirement is closed by this batch.

## P5 hardening part 1 - 2026-12-08 (local)

| Items | Change | Remaining gate |
| --- | --- | --- |
| 10 | Legacy at-rest findings measured and classified without exposing values; secure cleanup with verified backup; raw-byte remnant detection; current ingress proven clean at rest. | Operator cleanup receipt; encryption at rest and retention policy (P6). |
| 13 | Owner reads of reports and correlation reviews audited; unauditable reads refused; denied reads recorded. | Independent audit-trail review; tamper-evident export of read events (P6). |

No requirement is closed by this batch.

## P5 hardening part 1b - 2026-12-08 (local)

| Items | Change | Remaining gate |
| --- | --- | --- |
| 10 | Operator store cleaned (raw-byte scan exit 0); cleanup receipts survive interruption. | Encryption at rest, retention (P6). |
| 13, 15 | Test suite isolated from real stores; previously test events polluted the lab audit trail. | Archive-and-reset of the polluted operator audit log; audit trail separation per environment (P6). |

## P5 hardening part 2 - 2026-12-08 (local)

| Items | Change | Remaining gate |
| --- | --- | --- |
| 13 | Mid-run checkpoint rollback, skipped progress and edited history refused via an authenticated progress head outside the checkpoint store. | External key custody (Key Vault, P6); independent review of the authority design. |
| 16, 20 | Cross-process single-runner leases with expiry; owner-triggered resume of crashed runs reproduces the uninterrupted result. | Multi-node deployment test and recovery drill (P6). |
| 2, 6 | Host/provider clock skew refused by name; preflight reports it. | Cross-source skew tolerance in temporal ordering; live provider timing data. |

No requirement is closed by this batch.

## P5 remaining code items - 2026-12-08 (local)

| Items | Change | Remaining gate |
| --- | --- | --- |
| 3, 4, 8 | Cross-source order inside clock tolerance is preserved as an open question or explicit uncertainty instead of being dropped or asserted. | Tolerance calibrated against live provider timing. |
| 1 | Reviewer guide, templates and a validator make the preregistered independent holdout executable by an outside person. | The holdout itself (external). |

## P5 outstanding requirement status - 2026-12-08

P5 is **not complete**. Passing regression tests show that the code behaves
as tested. They are not P5 exit, and they are not enterprise acceptance. The
roadmap's P5 exit still needs historical Windows replay verification and live
connector assessment. All 25 items remain open.

Columns: **Implemented** means the code exists. **Tested** means local
automated or operator verification (L = Linux by the assistant, W = Windows
by the operator). **Independent** means acceptance by someone other than the
implementer. **Pending** means locally actionable, by the assistant or the
operator. **Blocked** means it waits on outside people, licences or approvals.

| Requirement (items) | Implemented | Tested | Independent | Pending | Blocked |
| --- | --- | --- | --- | --- | --- |
| P5 completion batch and Windows regression | Yes, clock tolerance and the reviewer pack | L: 1,614 passed / 2 skipped; **W: 1,607 passed / 9 skipped at `1d7141b` (2026-12-09)** | No | - | - |
| Historical Windows replay (P5 exit) | Yes, P4 replay verifier | **W 2026-12-09: snapshot hash matched; security 9/9, quality 3/3, `historical-windows` PASS (run `3f60dd268b73`)** | No; structural check, semantic review required | Semantic review of the replay report | - |
| Checkpoint recovery: resume, rollback, leases (13, 16, 20) | Yes | L+W (part 2, 1,581 passed) | No | - | Production key custody and a restore drill (P6) |
| Verification-driven investigation (2, 5) | Yes, `b50cd9a` | L+W 1,475; dev 8/8, 38 → 30 retrievals | No; dev cases are implementer-labelled | - | Independent holdout; live provider behaviour |
| Hypothesis revision and semantic accuracy (3, 8) | Yes: ledger, transitions, validator for 11 claim classes, clock-tolerance uncertainty | L (+W except plan 1.1) | No | Model-backed multi-turn attacks on this path (assistant can build; operator runs with Ollama) | Blinded transition fixtures; precision and recall on unseen cases |
| AI effectiveness and promotion gate (1) | Deterministic selection; model is advisory only | Matched holdout: 10 / 14 / 15 of 20, p = 0.50 | **Gate failed and preserved** | - | Independent holdout for `verification_driven`; any model arm needs its own preregistration |
| Intermittent Linux test failure (15) | Failure-ID logging hook | L: 28 consecutive clean full runs since the hook (to 2026-12-10); W: every operator run clean | - | **Not reproducible, cause unknown.** At the old ~1-in-10 rate, 28 clean runs would occur about 5% of the time. Not fixed: the hook stays on every run and the item reopens on the first logged failure | - |
| Adversarial security (9) | Promptfoo / PyRIT boundary 9/9; model-backed 6/7 (harder control failed safely); stateful workflow. **New: 19-attack multi-step evidence-poisoning suite against `verification_driven`; injection gate now folds full-width and invisible characters** | L: 32/32 poisoning tests; mutation check (old gate fails 10) | No | Windows run of the poisoning suite | Network egress enforcement (P6); independent red team |
| Remaining privacy weaknesses (10) | Secret detection, normalization, storage scan, legacy cleanup | L+W; operator raw-byte scan exit 0 | No | Operator decision: archive and reset the test-polluted lab audit log | Independent privacy recall corpus; encryption at rest and retention (P6) |
| Azure AuditLogs diagnostic export (6) | Read-only readiness check (`check_p57_azure_readiness.ps1`), step-by-step guide | **W 2026-12-09: export `soc-auditlogs-to-law` (AuditLogs only) enabled by the owner; delivery verified (4 rows, 2 role events)** | No | Credit check on 2026-12-10 (must still be $200.00, else disable) | - |
| Live Sentinel KQL through authenticated MCP (5, 6) | Yes: template, gateway, runner `invoke_p57_sentinel_audit.ps1` with a paired deny and a `-ProviderErrorProbe` mode; failed retrievals now audit a fixed failure category | **Live W 2026-12-09: 2 AuditLogs role events admitted, all gates and paired deny passed** (`P57_SENTINEL_ROLE_ACCEPTANCE.json`). **Live W 2026-12-10: provider error (nonexistent workspace) failed closed: `provider_rejected`, 0 records, 0 completed** (`P57_SENTINEL_PROVIDER_ERROR.json`). L: 6 provider-error categories | No | Decide whether to keep the export before 2027-01-04 | Subscription ends 2027-01-04 |
| Entra licensing (6) | Graph directory audits live | **Live: 2 events accepted** (`P57_ENTRA_ROLE_ACCEPTANCE.json`) | No | - | Sign-in logs need Entra P1/P2 (not approved) |
| Defender licensing (6) | Connectors and templates | Fixtures only | No | - | No Defender licence |
| Independent holdout (1-4) | Protocol, reviewer guide, templates, validator | Validator tested | No | - | Needs an outside case author and adjudicator |
| Analyst productivity (7, 25) | **New:** executable study protocol (`evaluations/analyst_study`): Latin-square design, blinded adjudication, fixed gate | Tool tested (10 tests); no participants | No | Owner sign-off of the proposed thresholds | Needs at least 6 qualified analysts, consent and a blinded adjudicator |

### Analyst brief — post-attempt-3 finding (2026-12-11)

- Owner review found a misleading attempt 3 brief (dev-02: "The investigation is closed, but the cause is unclear.") that the checker accepted.
- Checker hardened to brief-1.3 (`slot_label_missing`, `case_closure_claim`). Attempt 3's 9/10 is recorded as measured under brief-1.2 rules only.
- Status: **Open.** A fresh score requires independent holdout cases, not the 10 dev cases.
- 2026-12-11: holdout prepared (10 frozen implementer-generated cases, one run allowed).
- 2026-12-11: **holdout run failed** (6/10 shown; 2/6 on cases with questions; 2/10 under the brief-1.4 checker, which closed a second closure-wording gap found by manual review). **Model brief rejected; deterministic template only.** Negative result kept. Status: **Closed — rejected** (not accepted).

### Verification policy — unknown-family early stop (found 2026-12-11)

- `verification_driven` stops with `sufficient_evidence` after one empty retrieval for `unknown`-family incidents, leaving authorized process/network sources unread.
- 2026-12-11: **fixed in verification plan 1.2** (an empty source no longer covers an objective; zero-record planner stops are `no_evidence_found`). Dev cases unchanged; holdout cases 03/04/07 now collect the missed evidence. Locally verified only.
- Known limit (owner decision 2026-12-12): unknown-family runs stop once the alert is found and do not pursue unlinked endpoint activity (hold-09). Revisit only if the analyst study shows analysts need it.

### Analyst study kit (2026-12-12)

- Remote session kit built and browser-checked (`evaluations/analyst_study/session_kit.py`). Items 7 and 25 stay **Open**: no analyst has taken part, independent cases are not yet written, and thresholds are not yet signed off.

### P5 closing record (2026-12-14)

- Owner decision: P5 closed as **engineering complete, human analyst study open**. No item's status is promoted by
  this record. Items 7 and 25 remain **Blocked, external** (no analyst participation; no human-written case set).
  The AI analyst brief remains **Closed - rejected**. Work continues in P6 with these items visibly open.

### P6 closing record (2026-12-14)

- P6 complete; Azure end-of-trial cleanup scheduled 2026-12-28 to 2027-01-02. CI verified on a private GitHub
  repository (run #1 green). No item's status is promoted by this record: items 17 (hardened deployment and DevSecOps)
  and 18 (secrets management) gain local evidence only (Docker hardening, CI scan, local secret store) and stay open.

### AI query assistant (P7, 2026-12-15)

- Plain English to validated read-only KQL with llama3.2:3b. Three development attempts under fixed rules: 2/24,
  15/24 (14/24 under a corrected answer key), 15/24; gate 80%. **Closed - rejected.** No holdout run. 0 unsafe queries
  in 72 runs. Not wired into the product. Record: `docs/P7_QUERY_ASSISTANT.md`.

### P7 closing record (2026-12-16)

- P7 complete for lab scope. Item 11 (federated identity) gains local Keycloak evidence and **stays Partial**:
  revocation, signing-key rotation, tenant claims, MCP/export coverage and an enterprise identity provider are open.
  Item 23 (analyst dashboard) gains browser sign-in and an honest AI panel and **stays Partial**: no usability study,
  no Content-Security-Policy yet. No item is promoted by this record.
