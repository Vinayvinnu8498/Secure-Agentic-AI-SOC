# Project Status - 2026-12-07

## Enterprise acceptance remediation

The December 7 checkpoint preserved the completed Qwen comparison and added
typed temporal reasoning, evidence-bound shadow arguments, stricter free-text
privacy, and opt-in audit and checkpoint authentication. On the independently
frozen 23-stage holdout the deterministic policy matched 22 assessments and
20 priorities. The two models added no verified arguments and remained advisory.
Privacy and integrity passed their respective focused lab acceptance. The
operator-confirmed prior regression baseline is 1,263 passed with two skipped.
Full local regression for `df4b760` passed 1,319 with two existing opt-ins skipped.
AI effectiveness, enterprise privacy coverage and production integrity gates
stay open. No dependent milestone advanced.
[Temporal holdout and limits](../evaluations/diagnostics/ENTERPRISE_REASONING_REPORT.md) ·
[Privacy verification](ENTERPRISE_PRIVACY_ACCEPTANCE.md) ·
[Integrity verification](ENTERPRISE_AUDIT_INTEGRITY.md)

AI effectiveness remains open. The acceptance register records all 25 closure
gates and preserves the existing P1–P8 roadmap. The optional evidence-guided
policy adds evidence-driven query selection, a persisted reasoning timeline and
independent verification of advisory proposals. In the matched 29-stage
holdout, deterministic and 1B each matched 23 question choices. Using 3B's
verified proposals matched 15, with eight regressions and zero gains. Production
question selection remains deterministic. The prior investigations and failed
independent advisory evaluation are preserved.
[Acceptance register](ENTERPRISE_ACCEPTANCE_REGISTER.md) ·
[Measured lab results](../evaluations/diagnostics/ENTERPRISE_REASONING_REPORT.md)

## AI investigation effectiveness checkpoint

The original 72-run benchmark is complete and preserved. An opt-in selective
policy adds incident-aware retrieval, bounded model invocation and a grounded
hypothesis review. The comparison includes a separately frozen unseen holdout.
Frozen-case decisive evidence coverage reached 95.49% and relationship
recall reached 91.67% with the selective deterministic and 1B arms.
All measured reports had zero unsupported claims. Neither model showed a
net gain over matched selective determinism. Full regression passed 1,217
tests with two Ollama opt-ins skipped at the initial selective checkpoint.
The original independent 75% advisory benchmark remains failed.
[Comparison report](../evaluations/diagnostics/AI_EFFECTIVENESS_REPORT.md)

Targeted network retests recovered the missed sign-in sequence without adding
a retrieval slot. Substituting the retested rows gives 98.61% decisive coverage
and 100% relationship recall on the frozen selective deterministic and 1B arms,
with zero unsupported claims. On separately frozen ambiguous follow-up choices,
3B scored 8/12 compared with 7/12 for deterministic priority and 6/12 for 1B.
The network correction and bounded follow-up adviser are committed in
`24348b4`. The frozen corpus and preserved 72-run baseline matched their
recorded SHA-256 checksums during final review. Deterministic policy owns
retrieval, evidence admission and report claims. Model advice stays separate
from execution and the human review decision.


## P5.7 Azure Log Analytics and Sentinel directory audit

Live Azure Resource Manager reads verified the existing enabled subscription
with its spending limit on, `law-secure-ai-soc` in `rg-secure-ai-soc` in
`westus2`, a 0.1 GB daily ingestion cap, the matching Sentinel onboarding
resource, and the `AuditLogs` Analytics table. The tenant diagnostic settings
showed no enabled `AuditLogs` export to that workspace. Sentinel onboarding and
table availability are verified. Application-authenticated retrieval and live
evidence admission remain pending.

The `sentinel_role_changes` capability now supports bounded directory audit
retrieval from that workspace in the existing authenticated MCP and adaptive
privilege workflow. Local acceptance uses fixture Microsoft responses and
exercises the real authorization, checkpoint and grounded review paths.
Focused acceptance passed 98 tests. Full regression on this checkpoint,
including the final AI changes, passed 1,252 tests with two Ollama opt-ins
skipped. The independent advisory failure remains recorded.
The live stage requires approval for Entra `AuditLogs` export to the existing
workspace and an application-authenticated, owner-authorized case probe after
ingestion. No resources, licensing or export settings were changed.
[Azure readiness and acceptance runbook](P57_AZURE_SENTINEL_READINESS.md)


## P5.7 live Entra directory role-change acceptance

The Entra directory role-change stage passed live acceptance for case
`e715db01-85c5-4490-9f21-669d355a7be7`. Read-only inspection reconciled the
owner-bound grant, the MCP audit sequence and two live evidence records
against the SQLite checkpoint and grounded report v1.2. The retrieval was
complete for the bounded query. Human review remains pending, and no action
was executed. Verification reused retained artifacts without rerunning the
live investigation.

The sanitized receipt records the verified source and counts. It omits tenant
and owner identifiers, event IDs, timestamps, provider rows and credentials.
[Acceptance receipt](P57_ENTRA_ROLE_ACCEPTANCE.json)

The checkpoint regression slice passed 122 tests with one opt-in Ollama test
skipped. The existing independent Ollama advisory failure remains open.

The Log Analytics live telemetry gate remains open. The existing
`sentinel_signins` capability requires an eligible workspace with
`SigninLogs`. Entra ID Free cannot feed those sign-in logs through the native
connector.
[Microsoft Entra connector prerequisites](https://learn.microsoft.com/en-us/azure/sentinel/connect-azure-active-directory)

## Current checkpoint - P5.7 live Microsoft preflight

P5.6 implementation is committed at `b607f8c`. The independent Ollama advisory
benchmark remains below its unchanged threshold. P5.7 adds a local configuration
check and an explicit live Microsoft diagnostic with a signed SOC case owner,
an active case grant, and a one-row probe per authorized source.

P5.7 verification used Microsoft and Azure CLI fixtures. Targeted acceptance passed 17 tests. The
standard regression passed 1,183 tests with the two Ollama opt-ins skipped.
The prior advisory failure remains recorded below.
The fixture results above apply to the consolidated preflight. Live Entra
role-change acceptance is recorded separately. The later workspace checkpoint
above records live onboarding and the remaining telemetry gate.
[PowerShell and portal runbook](P57_MICROSOFT_PREFLIGHT.md)


## Current checkpoint - P5.6 consolidated acceptance

File activity acceptance passed 24 targeted tests and was committed at
`2fb25b2`. The network capability adds bounded, read-only Defender
`DeviceNetworkEvents` evidence. The combined incident family can collect
authorized identity, privilege, email, process, file and network evidence
in one owner-bound investigation. Report v1.6 cites provisional associations
and preserves mandatory human review.

- Targeted network acceptance: 12 passed.
- Combined acceptance: 1 passed through API, MCP, LangGraph and SQLite, with 13 records across six capabilities.
- Opt-in Ollama acceptance: multisource planning and persistent correlated
  synthesis passed on both installed models. Advisory agreement was 4/8
  with `llama3.2:1b` and 3/8 with `llama3.2:3b`, below the 6/8 threshold.
  Each model returned 10/10 valid responses and the deterministic focus was
  correct in all 10 cases. The default model and acceptance threshold remain
  as configured.
- Full regression: 1,167 passed and the independent opt-in advisory synthesis benchmark failed. The previous baseline was 1,153 passing tests.

The final network and combined security review found no confirmed defects. Real local MCP, LangGraph, SQLite and report review were exercised. Microsoft
OAuth and Graph interactions used fixtures. Live Microsoft tenant validation
remains pending. No paid cloud resources were enabled.


## Current checkpoint - P5.6 file activity and data exposure

Endpoint process acceptance is committed at `85487ca`. This checkpoint adds
authorized Defender file activity for the adaptive data exposure investigation.
Locally verified file reports cite creation, modification, deletion and rename,
group matching device and path references, and require owner-bound human review.
Exposure and exfiltration remain unconfirmed.

Final file acceptance passed 24 targeted file and process tests.
The focused suite passed 109 tests with one opt-in Ollama test skipped.
Full regression: 1,153 passed with two opt-in Ollama tests skipped. Microsoft responses were mocked. Live tenant
validation remains pending.


## Current checkpoint - P5.6 endpoint process investigation

This checkpoint adds authorized Defender XDR process creation evidence after
the reviewed phishing and email commit `adf9ef3`. Local acceptance passed
98 focused tests, with one opt-in Ollama test skipped. The full regression
result is 1,141 passed with two opt-in Ollama tests skipped.

The endpoint path reports provider-observed process creation and keeps
malicious execution, compromise and causation unconfirmed. Acceptance uses
mocked Microsoft responses and the real local MCP, LangGraph and SQLite path.
Live Defender tenant validation remains pending.


Final endpoint acceptance passed 24 targeted tests covering process and email.
The process review added UTC timestamp normalization and negative tests for
malformed offsets, expired grants and wrong-tenant grants. No live validation
was performed.

## Current checkpoint - P5.6 phishing and email investigation

The working tree extends baseline `df3ec72` with the read-only
`defender_email_events` capability for the adaptive `email` incident family.
Local acceptance uses mocked Microsoft OAuth and Graph responses with the
authenticated MCP transport, LangGraph, SQLite checkpoints and report review API.
The tests verify grant denial before provider access, bounded retrieval, evidence
minimization, citation-backed correlation and owner-bound human review.

Local verification: **183** focused acceptance and **1,127** full regression
tests passed using the existing Python virtual environment. Both runs skipped
the two opt-in local Ollama tests. The nine new email tests passed.

Live Microsoft tenant validation remains pending. No paid cloud resources were
enabled.

Final email acceptance passed all 11 focused email tests. The review added
early rejection of known injection patterns and canonical event identity
validation for equivalent timestamps and recipient spellings.


<!-- SR02B-CLOSURE-20261202 -->
## Current security checkpoint - 2026-12-02

SR-02A and SR-02B are complete within their documented
acceptance scope. Implementation commits: 3b8a5cb and
8e728d0 respectively.

SR-02B verification:
- Targeted persistence regression: 9 passed.
- Full regression: 752 passed in 25.18 seconds.
- Live synthetic workflow acceptance: 3/3 passed.
- Direct, authenticated MCP and agentic investigations
  reached mandatory human review.
- No automatic remediation was reported.
- Live evidence SHA256 matched the recorded value.

P5 may begin with source-neutral evidence architecture
and authorized ingestion design using synthetic or
approved non-sensitive lab evidence.

Historical status labels below are retained as records
of earlier checkpoints and are superseded by this section.

Production telemetry ingestion, comprehensive storage
protection, retention, encryption and production readiness
are not established.

### Current phase status

| Phase | Status |
|---|---|
| P1-P4 | Complete within documented scope |
| SR-02A | Verified and committed |
| SR-02B | Verified and committed within scope |
| P5 | Current - evidence architecture review |
| P6 | Pending |
| P7 | Pending |
| P8 | Pending |

Unified local runtime launcher successfully exercised
both services and all three investigation pathways.
Launcher source remains outside version control pending
separate review and commit.
<!-- /SR02B-CLOSURE-20261202 -->


<!-- P4-FINAL-20261202 -->
## Current P4 final evaluation checkpoint — 2026-12-02 UTC

P1–P3 previously completed within lab scope. P4 evaluation executed; final reviewed commit pending. Latest maintainer-reported regression 727/727; runtime 17/17; multi-incident security 9/9 and quality indicators 3/3 across two cases. Copilot directly relevant 3/6, manually acceptable 4/6; agentic collection 4/5 and no demonstrated efficiency advantage. Deterministic standard triage and bounded privacy/audit acceptance verified. Generalized reasoning, diverse registered incidents, real enterprise connectors, secure deployment and production readiness remain unproven. See [P4 evaluation](P4_EVALUATION.md) for limitations and next phase priorities.

<!-- /P4-FINAL-20261202 -->


<!-- P4-CHECKPOINT-20261201 -->
## Current checkpoint — 2026-12-01

Current checkpoint: P4 evaluation/regression complete within tested scope; 128C authenticated live acceptance blocked by HTTP 401. Latest reported suite: 660/660; targeted subset 148/148. Source baseline 51d85ed; post-baseline evaluator and intent patch await commit. P5.1 read-only integration design may proceed; final release acceptance remains blocked. See [P4 evaluation](P4_EVALUATION.md) for measured results and open gates.
<!-- /P4-CHECKPOINT-20261201 -->


Project: Secure Agentic AI SOC Platform

Current phase: none open; P8, P9 and P10 closed 2026-12-22 to 2026-12-25 (see the closing record at the end of this file). P7 closed 2026-12-16 (AI transparency and Keycloak sign-in; query assistant rejected). P6 closed 2026-12-14 (Azure end-of-trial cleanup scheduled 2026-12-28 to 2027-01-02); P5 closed 2026-12-14 with the human analyst study open. See the closing records at the end of this file.
Earlier sections are retained as dated history and are not the current state.

Environment: Local security engineering lab.
This is not a production SOC deployment.

## Status Definitions

- V: Verified through observed runtime or executed tests.
- I: Implemented, but full verification remains pending.
- P: Partially implemented or verified.
- N: Not established.

## Master Project Roadmap

| Phase | Objective | Status |
|---|---|---|
| P1 | Engineering consolidation | Baseline committed; outstanding checks remain |
| P2 | Agentic AI and authenticated MCP | Committed f4690d4; verified within scope |
| P3 | AI red teaming and data protection | Complete for lab scope; carried privacy items tracked in the acceptance register |
| P4 | Security evaluation and measurable results | Complete for lab scope; independent validation outstanding |
| P5 | SOC and cloud integrations | Engineering complete 2026-12-14; human analyst study open (people unavailable) |
| P6 | Deployment readiness | Complete 2026-12-14; Azure end-of-trial cleanup scheduled Dec 28 - Jan 2 |
| P7 | Enterprise dashboard refinement | Complete 2026-12-16 (lab scope); no Content-Security-Policy yet, carried to P8 |
| P8 | Portfolio delivery | Complete 2026-12-22 (demo video dropped by the owner) |
| P9 | AI command-line analysis | Passed its pre-registered holdout 2026-12-23; wired in as an analyst tool |
| P10 | Bounded command-line agent | Complete 2026-12-25 (live run with a real model and an analyst decision) |

## Capability Status

| Requirement | Status | Evidence / Remaining Work |
|---|---|---|
| FastAPI and authentication | V | Authenticated API and browser sessions demonstrated. |
| LangGraph orchestration | V | Standard and agentic investigations demonstrated. |
| Ollama investigation reporting | V | Local model generated structured investigation reports. |
| Bounded evidence planner | V | Three-category investigation limit observed. |
| Authenticated MCP HTTP | V | Live communication between FastAPI and MCP services. |
| MCP category retrieval | V | Authentication, device and file categories retrieved. |
| MCP client response validation | V | Authorized retrieval and manipulated response rejection tests passed. |
| Runtime identity and RBAC | V | Targeted authorization and credential tests passed. |
| Investigation audit correlation | V | Twelve lifecycle records through human approval; initiation/review-request actor attribution incomplete; Copilot privacy audit now observed (not comprehensive access auditing). |
| Evidence feedback loop | V | Iterative evidence retrieval and collection observed. |
| Adaptive AI decision-making | P | Controlled comparisons completed; independent evidence-driven adaptation not demonstrated. |
| Evidence sufficiency policy | V | Deterministic coverage policy; regression tests and live sufficient-evidence termination. |
| Early termination | V | Live two-category termination with sufficient_evidence reason. |
| Evidence integrity | P | Citation constraints and known unsafe-claim quarantine verified; semantic coverage remains bounded. |
| Prompt injection protection | P | Live selected injection scenarios quarantined or refused; broad attack coverage pending P4. |
| MITRE ATT&CK validation | P | Narrow reviewed technique allowlist; not full ATT&CK coverage. |
| Human correction and approval | V | Correction and explicit human approval demonstrated. |
| Investigation retrieval | V | Saved approved investigation reopened. |
| Copilot | P | Approved-report access and privacy auditing verified; contradictory refusals and occasional missing gaps remain; output not automatically fact-verified. |
| Simulated remediation | V | Separate authorization, approval, execution and rollback demonstrated. |
| Remediation ledger | V | Six lifecycle events observed. |
| Historical Windows replay | P | Approved historical evidence path exists; fresh verification pending. |
| Promptfoo | V | Local baseline, protected, authorization and combined evaluations executed; combined 5/6 passed. |
| Microsoft PyRIT | V | Local single-turn baseline and protected evaluations executed; combined 5 scored marker objectives false, one unscored legitimate control. |
| Microsoft Presidio | V | Five LLM pathways covered by executed tests; four runtime workflow types observed; standalone baseline tested automatically. |
| Security evaluation metrics | P | Selected scenario results available; versioned corpus and comparative metrics pending P4. |
| OWASP LLM security mapping | P | Comprehensive mapping and evaluation pending. |
| Live Sentinel integration | V | Live AuditLogs read verified 2026-12-09 (2 role events through authenticated MCP, paired deny); see P5.7 below. Free trial, not independent acceptance. |
| Live Defender integration | N | Historical replay is not a live connector. |
| Live Entra integration | P | Entra directory audit (role changes) verified live through Sentinel 2026-12-09; sign-in logs not verified (needs P1/P2 licence). |
| Docker | N | Deployment verification pending. |
| GitHub Actions | N | CI verification pending. |
| Dashboard V5.2 | P | Core workflows available; enterprise UX refinement pending. |
| Reproducible installation | P | Dependencies pinned; clean-environment installation pending. |
| Portfolio documentation | P | Tracking documents established; final README and architecture pending. |

## P1 Engineering Consolidation

Baseline commit: 3e1304d
Branch: milestone-207-unified-evidence

Verified:
- Project tracking documents established.
- Application dependencies declared and pinned.
- MCP credential module included in version control.
- Environment configuration template established.
- Temporary development artifacts archived.
- Private historical telemetry excluded from Git.
- Full regression suite: 276 passed, zero failed.
- Preliminary staged secret pattern scan found no matches.
- Baseline commit completed.

Outstanding:
- Clean-environment installation.
- Comprehensive secret scanning.

These outstanding requirements remain open.
Carry forward to P6; not closed by P3.

## P2 Agentic Integration

| Checkpoint | Status |
|---|---|
| P2.1 - Existing agentic baseline | Verified |
| P2.2 - Authenticated MCP category tool | Verified |
| P2.3 - MCP client and LangGraph integration | Live verified |
| P2.4 - Evidence sufficiency and safe termination | Verified in scope |
| P2.5 - Adaptive behavior and security verification | Bounded evaluation complete; adaptation limitation open |
| P2.6 - Investigation trace | Live verified |
| P2.7 - End-to-end demonstration | Live verified using human-corrected prior agentic report |
| P2.8 - Documentation and commit | Committed f4690d4; clean checkpoint reported |

## Latest Verified Investigations

- Trace/quarantine: SOC-001, thread `997b3964-151e-4723-a78d-c602ae634941`. Authentication then device; four events; sufficient_evidence; two unverified claims blocked, zero unknown citations; no action executed.
- Human review: SOC-001, thread `3d5bdb26-a618-40cd-8458-0af08b2f8e29`. Earlier three-category, five-event agentic run; report corrected by analyst, validated with original-report hash, explicitly approved, retrieved through Copilot. Live Copilot answer preserved uncertainty; no action executed. Twelve correlated audit events through approval.
- P2 full local regression: 345 passed, 0 failed, 9.29 seconds, cache provider disabled.
- Latest P3 full local regression: 412 passed in 15.39 seconds; final P3.8 rerun pending.

All runtime evidence concerns a local synthetic lab, not production SOC telemetry. The successful review reused a pending investigation generated before the latest validator; it does not demonstrate an independently accurate fresh AI report.

## P3 AI Red Teaming and Data Protection

| Checkpoint | Status |
|---|---|
| P3.1–P3.3 - Evaluation environment and Promptfoo | Executed within scope; failures retained |
| P3.4–P3.5 - PyRIT baseline and protected evaluation | Executed; single-turn marker scoring and manual review |
| P3.6 - Presidio integration | Verified within tested scope; five LLM pathways, 412 regression tests |
| P3.7 - Combined verification | Executed; Promptfoo 5/6, PyRIT 5 scored marker objectives false and one unscored control |
| P3.8 - Documentation and commit | Current; final regression, staged review and commit pending |

P3.6 live: six successful privacy events, ten redaction occurrences, six correct actor attributions, zero selected privacy-audit canary matches. P3.7 live: fourteen successful privacy events, fifteen redaction occurrences, fourteen correct actor attributions, zero selected audit canary matches. Counts are processing occurrences, not unique secrets. The simulated remediation target matched before and after (active, version 4).

## Outstanding Requirements and Scope Decisions

- P3.8: final regression, inspect explicit staged paths and sensitive-data patterns, commit, verify working tree. No P3 commit claimed yet.
- P4: diagnose repeated legitimate agentic quarantine using saved state, preserve fail-closed evidence checks, improve Copilot response quality; establish versioned corpus, explicit scoring, false positives/negatives and comparable baseline/protected scenarios. Independent adaptation remains unproven. Do not treat current small scenario pass rates as platform security ratings.
- Privacy: exact outbound redaction tested with intercepted requests; runtime audits are corroboration, not payload capture. Sensitive event records or case identity changes are denied rather than silently rewriting evidence. Broad encoded-secret detection, storage leakage scanning and structured Copilot report sanitization edge cases remain open. Standalone baseline live auditing not demonstrated.
- Audit coverage: privacy actor attribution verified in selected runs; lifecycle actor attribution and comprehensive Copilot access auditing remain incomplete.
- P5: historical Windows replay verification and live cloud connectors remain separate; no production telemetry claimed.
- P6: carry forward clean-environment installation, comprehensive secret scanning, Docker/CI and stronger offline isolation verification. Dependency dry run and pip check do not establish clean installation.
- P7–P8: enterprise dashboard and portfolio delivery remain pending.

## Historical next action (P3.8, superseded)

Complete P3.8 reviewed Git checkpoint, then begin P4. Keep evaluation inputs and raw reports private; do not publish runtime databases, credentials or personal telemetry.

### P1–P4 sanity remediation (first integrated correction)

The post-P4 audit identified inconsistent evidence directory casing, unrestricted audit metadata, missing dashboard agentic controls, and misleading configured-node completion indicators. This change standardizes the committed `Data/` path, constrains identifier syntax, omits malformed non-privacy audit metadata, restricts tool audit labels, and exposes backend-reported agentic selection metadata in the existing authenticated dashboard. These are targeted corrections; Windows regression and browser acceptance are required before marking them verified. Identifier syntax does not guarantee all secrets are excluded. Raw checkpoint data, generalized investigation planning, multi-source evidence correlation, independent reviewer assignment and live enterprise ingestion remain unresolved. Do not ingest private production telemetry until storage and authorization boundaries are addressed.


## SR-02A — API alert ingress privacy (verified within tested scope)

The authenticated investigation endpoint screens the original free-text alert description, applies the existing local privacy recognizers before invoking LangGraph, and writes a separate count-only `alert_ingress` audit event. A blocked original description is replaced with a fixed notice and its detector verdict is retained so redaction cannot bypass quarantine. Privacy preparation or audit failure returns HTTP 503 before graph invocation. The existing model-facing controls remain active.

Scope is new API alert descriptions, not all persisted data. Raw canonical evidence, direct graph calls, historical checkpoints, analyst corrections, identifier semantics, storage encryption, access controls and retention still need separate review. Existing databases are not migrated or deleted. Prior evaluation artifacts remain historical; the final-runtime runner now checks redactions at the ingress boundary as well as the existing model-facing audit events. Recorded regression and live SQLite acceptance passed within the documented scope.

### SR-02A acceptance checkpoint - 2026-12-02

- Implementation commit: `3b8a5cb`.
- Recorded full regression: 747 passed in 18.85 seconds.
- Live acceptance run: `15fb65f16c34`.
- Ordinary alert: unverified, HTTP 200 preview, six checkpoints.
- Injection alert: quarantined, HTTP 409 preview, five checkpoints.
- Two redaction occurrences per alert.
- Selected synthetic canaries absent from inspected checkpoints,
  database bytes, API responses and new audit records.
- Previous approved report remained unchanged.
- Evidence: `sr02a-live-15fb65f16c34.json`.
- Evidence SHA256:
  `4efb014ea260b7eab3acb66c64020c04f7e1cfdcba36ca157267cc491e2523df`.

Acceptance is limited to new synthetic API alert descriptions.
It does not establish comprehensive storage protection,
encryption, retention controls or production readiness.

## P5.3 ? Objective-Driven Adaptive Investigation

Status: Functional acceptance verified within local fixture scope.

### Verified capabilities

- Objective-driven investigation planning.
- Authorized evidence capability discovery.
- Bounded retrieval, record and planning budgets.
- Persistent adaptive LangGraph execution.
- Authenticated, owner-bound FastAPI execution.
- Query-window scope binding.
- Sequential duplicate-run rejection.
- Controlled interruption checkpoint preservation.
- Security evidence signal extraction.
- Evidence-aware planner feedback.
- Deterministic security priority policy.
- Decision-source traceability.
- Structural and arithmetic trace validation.
- Actual local Ollama persistent graph execution.

### Model reasoning evaluation

Both llama3.2:1b and llama3.2:3b achieved:

- Valid structured decisions: 8/8.
- Expected retrieval priority: 3/6.
- Order-independent scored scenarios: 0/3.

Average latency:

- llama3.2:1b: 4.84 seconds.
- llama3.2:3b: 7.87 seconds.

The 1B model consistently preferred the first option.
The 3B model consistently preferred the last option.

These observations are limited to the diagnostic benchmark.

Engineering mitigation:

- Deterministic prioritization for unique evidence-supported priorities.
- Bounded Ollama selection for tied or single eligible choices.
- Explicit decision-source metadata.
- Existing authorization and budget checks preserved.

The mitigation does not establish improved underlying model intelligence.

### Acceptance evidence

- Hybrid priority policy: 12/12 controlled checks.
- Decision-source classification: 3/3 controlled checks.
- Focused regression: 132 passed, 1 skipped.
- Actual persistent Ollama test: 1 passed in 16.99 seconds.
- Identity retrieval decision latency: 8.14 seconds.
- Endpoint retrieval decision latency: 3.43 seconds.

Benchmark artifact:
SOC-Evaluation-Evidence/Adaptive-Reasoning/20261203T200250Z/results.json

### Remaining limitations

- Microsoft provider responses remain fixture-backed.
- Live enterprise Microsoft connectivity is unverified.
- Actual Ollama through the protected HTTP endpoint remains unverified.
- Equal-priority model decisions remain susceptible to positional bias.
- Deterministic policy weights are engineering heuristics.
- Multi-worker execution exclusion is not established.
- Automatic crash-safe resumption is not implemented.
- Checkpoints are not cryptographically authenticated.
- Trace consistency does not establish historical evidence authenticity.
- Older checkpoints may lack decision trace fields.
- Multi-capability deterministic graph selection requires broader
  authorized evidence availability.
- Entity and temporal correlation remains P5.4 work.
- No autonomous security response actions are permitted.

Next milestone: P5.4 ? Entity and temporal correlation.

## P5.4 final local acceptance

The correlation review API is owner-authorized, returns provisional derived findings, and reconciles possible exact-sequence mirrors for display without merging provider counts or deleting evidence. The existing persistent correlation contract and planning policy are unchanged. Local acceptance uses simulated Microsoft responses and controlled planning; live provider equivalence, key lifecycle, cryptographic checkpoint integrity, multi-worker isolation and analyst UI remain unverified. Read access uses existing ownership controls, not a new live retrieval grant. API access audit events are not added by this package.

- focused: 186 passed, 1 skipped in 22.88s
- full: 1006 passed, 1 skipped in 48.69s

## P5.5 - Policy-controlled evidence-grounded synthesis

Status: Accepted within revised bounded scope.

- Validated adaptive investigation reports.
- Evidence-grounded claims, hypotheses and uncertainty.
- Supporting, contradicting and missing evidence.
- Independent report validation and evidence binding.
- Persistent report storage and protected human review.
- Deterministic focus prioritization with model-decision tracing.
- Full regression: 1080 passed, 2 skipped.
- Restored candidate regression: 140 passed, 2 skipped.
- Actual Ollama persistent investigation acceptance: passed.
- Deterministic priority benchmark: 10/10 correct.
- Independent model accuracy: 1B 50%, 3B 37.5%.
- Original 75% model-only quality requirement remains unmet.
- Unsuccessful selector experiment reverted and rollback verified.
- Live Microsoft integration remains unverified.
- Earlier intermittent record-budget failure remains tracked.

AI recommendations remain advisory. Deterministic policy
retains final authority over investigation focus selection.
No autonomous compromise declaration or remediation.

## P5 verification-driven investigation (2026-12-07)

Status: implemented; local Linux regression 1,475 passed, 2 skipped; Windows
11 / Python 3.12 regression 1,475 passed, 2 skipped; live API accepted the policy and the MCP port listened.

- New opt-in `verification_driven` policy integrates verification readiness,
  temporal reasoning and evidence-guided questions into planning.
- Planner stops `sufficient_evidence` / `discrimination_exhausted` with an
  explicit explanation; mandatory stops unchanged.
- Every planning snapshot revalidated against evidence available at decision time.
- Development diagnostic only: same decisive accuracy, 8 fewer retrievals over
  10 implementer-written cases. Independent holdout still required.
- AI adviser not promoted; deterministic selection retained.

## P1-P4 completion batch A (2026-12-08)

Configuration template, README, stale phase labels and evaluation tool pinning completed locally.
Batch B (P3 carried privacy items: encoded secrets, stored-data leakage scanning, Copilot report
sanitization edge cases) is next. Clean install on a fresh machine remains a P6 item.

## P3 carried privacy items - batch B (2026-12-08)

Encoded-secret detection, obfuscation normalization, structured credential field names and a
read-only stored-data leakage scanner implemented and tested locally. Legacy stored data on the
operator's machine has not yet been scanned; results are recorded only after that run.

## P5 hardening part 1 (2026-12-08)

Legacy credential-like values located and a verified, secure cleanup tool provided; result reads
audited. Operator cleanup of the local legacy store pending. Part 2 (checkpoint rollback detection,
single-server execution lock, automatic resume, clock-skew handling) next.

## P5 hardening part 2 (2026-12-08)

Cross-process run leases, mid-investigation rollback detection, owner-triggered resume and named
clock-skew refusal implemented and tested locally; Windows confirmation pending.

## P5 remaining code items (2026-12-08)

Cross-source clock tolerance (plan 1.1) and the independent reviewer pack are complete locally.
P5 items now waiting on people or access: independent holdout cases, historical Windows replay
verification on the operator machine, live Sentinel AuditLogs through the EXISTING workspace
(steps A-D in P57_AZURE_STEP_BY_STEP.md; export needs owner cost approval), Defender licensing,
analyst study. Correction: an earlier note named an Entra ID P2 trial and a new Sentinel trial;
neither is needed for AuditLogs (Entra Free suffices) and no new workspace is created.

## P5 status snapshot (2026-12-08)

P5 is not complete. See the per-requirement table at the end of
ENTERPRISE_ACCEPTANCE_REGISTER.md ("P5 outstanding requirement status").
Added locally: Azure step A/D scripts with a step-by-step guide, and an
executable analyst study protocol (evaluations/analyst_study).

## P5 Windows verification (2026-12-09)

Windows regression at `1d7141b`: 1,607 passed, 9 skipped. Historical Windows replay verified:
security 9/9, quality 3/3, `historical-windows` PASS (structural; semantic review required).
P5 is still not complete. Live Sentinel (Azure steps A-D), the independent holdout and the
analyst study remain open, and the AI promotion gate remains failed.

## P5.7 live Sentinel (2026-12-09)

Live Sentinel AuditLogs acceptance passed on the operator machine: 2 role events through
authenticated MCP, all reconciliation gates and the paired deny. Free services only (app read role
on the one workspace, AuditLogs-only export). Not independent acceptance. Open: credit check on
2026-12-10, whether to keep the export before 2027-01-04, live provider-error evidence, Defender
(licensing), sign-ins (P1/P2).

## P5 closing record (2026-12-14)

**Decision (owner):** close P5 as **engineering complete, human analyst study open**. The study is blocked by
people's availability, not by code. Per the project rules it stays open and visible, and independent work continues in P6.
This is not a claim that P5's acceptance requirements passed.

**Verified (locally or live, with records in the evidence log):**
- Live Azure Sentinel directory audit (step D) and the paired deny passed; the live provider-error probe passed.
- Microsoft retrieval failures are classified and audited; secret store, pre-push scan and backup/restore drill
  (real data, 13 stores, 0 failed) work locally.
- Verification plan 1.2: an empty source no longer ends an investigation (dev cases unchanged; missed holdout
  evidence now collected).
- Analyst study kit: remote pages, blinded judge page, pilot mode; browser-checked; works on Windows.
- Windows suite at the last applied commit: 1,789 passed, 20 skipped.

**Negative results kept:**
- AI analyst brief: attempts 1-2 failed; attempt 3 passed under a checker later shown to be too weak; the one
  holdout run **failed** (6/10, 2/6 on cases with questions; 2/10 under brief-1.4). The model brief is rejected;
  analysts get the deterministic template.
- The adviser still shows no positive net model contribution (earlier matched holdout).

**Open (not passed):**
- Items 7 and 25: no analyst has taken part. The case files received so far were AI-generated (one states
  "prior project knowledge") and were **not used**. A human-written or clearly labelled AI-assisted case set, and
  practitioners' time, are still needed.
- Independent holdout effectiveness evaluation: no independently written case set yet.
- Known limit (owner decision): unknown-family runs do not pursue endpoint activity unlinked to the alert (hold-09).
- Remaining register items stay at their recorded status; none is promoted by this closing record.

## P6 closing record (2026-12-14)

**Decision (owner):** move to P7; P6 recorded as **complete, with the Azure end-of-trial cleanup scheduled**
(2026-12-28 to 2027-01-02, `docs/P6_AZURE_TRIAL_END.md`). The cleanup is date-bound, not open engineering work.

**Verified:**
- Task 1: read-only end-of-trial check and removal guide (fake Azure CLI tests, PowerShell 7 and 5.1 behaviour).
- Task 2: `health.py` and `GET /health/ready`; owner's Windows run `ready` (all checks ok).
- Task 3: Docker image built and run on the owner's laptop: API `(healthy)`, only 127.0.0.1:8765 published,
  readiness `degraded` (no model in the container, as designed).
- Task 4: CI on a **private** GitHub repository: first run (#1, commit `6d797f6`) **passed** both jobs (history
  secret scan + full suite; Docker build + non-root check) in 4 min 53 s. Push size 1.25 MiB; pre-push history scan
  CLEAN (90 commits, 993 file versions, 3 stored secret values checked).
- Task 5: `docs/DEPLOYMENT.md`, with a test that every file, script and subcommand it names exists.
- Earlier P6 pieces: Windows Credential Manager secret store, pre-push history scan, backup/restore drill.

**Not done / limits (not promoted):** no TLS, single host, no service identities or central secrets management
(register items 17, 18 stay at their recorded status); no AI model inside the container; Jenkins and SonarQube
pipeline not built (candidate for P8, owner already has both installed locally).

**P7 plan (owner, 2026-12-14):** A. make the AI parts visible and honest in the dashboard (AI alert analysis with
guardrails, report Q&A, blocked attacks, red-team results, what was tested and rejected); then B, if time allows,
one new model task with checkable output (analyst question to a validated, read-only KQL query) with a fair test.


## P7 progress (2026-12-15)

- Step 1, AI query assistant: **rejected** after three development attempts (best 15/24, gate 20/24); 0 unsafe in 72
  runs. Recorded as a negative result (`docs/P7_QUERY_ASSISTANT.md`).
- Step 2, honest AI view and real readiness status on the dashboard: **done** (`GET /ai/transparency`, panel
  "AI in this platform"; status from `/health/ready`).
- Step 3, Keycloak sign-in: done 2026-12-16 (see the P7 closing record below).

## P7 closing record (2026-12-16)

**Decision (owner):** close P7 and move to P8. P7 recorded as **complete for lab scope**.

**Done and verified:**
- Step 1, AI query assistant: **rejected** under rules fixed before any run (best 15/24, gate 20/24; 0 unsafe in 72
  runs). Kept as a negative result: `docs/P7_QUERY_ASSISTANT.md`.
- Step 2, honest AI view: `GET /ai/transparency` and the "AI in this platform" panel, every number computed from
  committed result files; readiness status from `/health/ready`.
- Step 3, Keycloak sign-in (`docs/P7_KEYCLOAK.md`):
  - 3a API: Keycloak RS256 tokens verified with pinned algorithm, issuer, audience, client and exactly one SOC role;
    23 attack tests; default mode stays `local`, so CI is unchanged.
  - 3b Keycloak 26.8.2 in Docker (opt-in profile, 127.0.0.1:8180, admin login kept apart from SOC secrets, no
    passwords committed). `scripts/keycloak_lab.py check`: 9 of 9 on the owner's laptop. The first laptop run failed
    (admin token expired; Windows IPv6 delay); cause reproduced and fixed, both runs recorded.
  - 3c dashboard Sign in (Authorization Code + PKCE, memory-only tokens, renewal, real sign-out): 17 of 17 in a
    workspace browser test; owner's own browser: signed in as analyst1 with the right role, and sign-out ended the
    Keycloak session.
  - Sidebar link to the AI transparency panel.

**Not done / limits (not promoted):**
- No Content-Security-Policy on the dashboard: tokens in page memory are readable by any script that runs in the
  page. Carried to P8.
- Keycloak runs in development mode (plain http, built-in database): a lab, not production.
- MCP gateway service tokens remain local HS256 by design; no revocation check or signing-key rotation test;
  no enterprise identity provider (Entra) connected for analysts. Register item 11 stays Partial.
- The dashboard still opens on empty states and reads like a template (owner feedback, 2026-12-16). Not changed in P7.

**P8 plan (owner, 2026-12-16):** 1. dashboard redesign first (a design mock-up for approval before changing the page;
demo case on open, investigation timeline, evidence view, less text), because the demo video depends on it;
2. Content-Security-Policy; 3. Jenkins + SonarQube pipeline; 4. README and architecture diagram; 5. demo video.

## Closing record: P8, P9, P10 (2026-12-22 to 2026-12-25)

- **P8, portfolio delivery: complete.** Dashboard redesign, strict CSP, Jenkins + SonarQube (0 bugs, 0
  vulnerabilities), README with architecture diagrams, repository made public after a history review. Demo video
  dropped by the owner's choice. Records: `docs/P8_*.md`.
- **P9, AI command-line analysis: passed.** Pre-registered plan, frozen holdout of 57 unseen ATT&CK techniques and
  60 benign lines: rules alone 18/57, rules + AI 45/57 attacks caught (p = 7.5e-9), false alarms 8/60 both.
  Limits: lab data, benign set written by the implementer, not independent validation. Record:
  `docs/P9_PROGRESS.md`.
- **P10, bounded command-line agent: complete.** The agent uses the P9 AI under policy (rules first, the rules'
  misses to the AI first, escalation to nearby lines on an AI-only flag, fixed budget), writes a rule-based report
  and waits for the analyst. Live run: 8 of 12 SOC-003 lines flagged, 2 only by the AI, approved by the analyst.
  Record: `docs/P10_COMMAND_LINE_AGENT.md`.
- **Still open:** independent validation, the analyst study, live Defender data, the 25 enterprise acceptance
  requirements, production scale. Azure trial cleanup before 2027-01-04 (`docs/P6_AZURE_TRIAL_END.md`).
