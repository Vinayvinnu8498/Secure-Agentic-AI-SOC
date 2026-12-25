# Secure Agentic AI SOC Platform — Master roadmap

## P5 verification-driven investigation (current)

Source-native verification availability now drives planning, query selection,
hypothesis revision and stopping under the opt-in `verification_driven` policy.
Windows 11 regression passed (1,475 passed, 2 skipped). Next P5 gate: independent holdout under the frozen protocol
and live read-only validation when authorized. P1–P8 order unchanged.
[Implementation and diagnostic](../evaluations/diagnostics/VERIFICATION_INVESTIGATION_REPORT.md)


## AI effectiveness work alongside P5.7

The enterprise acceptance register governs closure of AI effectiveness and
dependent gates. The measured evidence-guided checkpoint leaves independent
AI contribution and analyst decision quality open. The P1–P8 order stands.
[Enterprise acceptance register](ENTERPRISE_ACCEPTANCE_REGISTER.md)

The matched benchmark isolates acquisition under identical access and budgets.
The selective policy evaluates what the model adds after deterministic evidence
priorities, with results reported separately for the frozen cases and an unseen
holdout. Existing cloud validation and the independent Ollama advisory benchmark
remain separate.
The frozen baseline and targeted network correction are preserved in `24348b4`.
Deterministic execution remains the foundation. Model advice is bounded, optional
and separate from grounded report claims and review decisions. Neither installed
model showed an investigation-wide gain over the matched deterministic policy.
[Effectiveness evaluation](../evaluations/diagnostics/AI_EFFECTIVENESS_REPORT.md)


## P5.7 Microsoft cloud preflight

The preflight checks local Entra configuration, owner authorization and grant
scope before any egress. A live run then checks the approved Azure subscription,
workspace identity and Sentinel onboarding through an existing Azure CLI
operator session. It checks application authentication and authorized
Microsoft Graph and Log Analytics queries separately.

Live Entra role-change acceptance passed with two records, matching MCP audit
metadata and a reconciled SQLite report pending human review.
[Sanitized acceptance receipt](P57_ENTRA_ROLE_ACCEPTANCE.json)

Live Azure metadata confirmed the existing workspace, its 0.1 GB daily cap,
the subscription spending limit, Sentinel onboarding and the `AuditLogs`
Analytics table. A bounded, owner-granted `sentinel_role_changes` workflow is
locally accepted. The next P5.7 gate is approval for tenant `AuditLogs` export
to this workspace and app-authenticated acquisition of a real admitted role
record with provenance, persistence and pending review. Native Entra sign-in
ingestion requires P1 or P2, which is outside this Entra Free stage. An accepted
empty result confirms query access for its interval.
[Azure spending limit](https://learn.microsoft.com/en-us/azure/billing/billing-spending-limit)
[Entra-to-Sentinel prerequisites](https://learn.microsoft.com/en-us/azure/sentinel/connect-azure-active-directory)
[PowerShell and portal runbook](P57_MICROSOFT_PREFLIGHT.md)
[Azure AuditLogs stage](P57_AZURE_SENTINEL_READINESS.md)


## P5.6 consolidated acceptance and P5.7 readiness

P5.6 local validation covers grant-checked Defender connection retrieval
and combined correlation across the six investigation domains. Local
regression: 1,167 passed and one opt-in advisory synthesis test failed. The actual local advisory acceptance check remains
open. Multisource planning and deterministic focus passed, and agreement
with the preferred focus was below threshold on both installed models.

P5.7 can proceed to read-only validation in an existing authorized lab tenant.
Check application consent and least-privilege permissions for each operation,
telemetry availability and retention for each table, and the approved
Sentinel workspace scope if Sentinel is included. Exercise a small bounded
request for each enabled capability and capture provenance, empty/partial
coverage, and the outcome of denied requests. Verify actual response types,
provider action values, time boundaries, throttling behavior and redaction
before admitting live evidence. Keep production rollout gated on those
results. [Graph security hunting API](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery?view=graph-rest-1.0)


## Current P5.6 checkpoint - file activity and data exposure

The initial file evidence scope covers Defender creation, modification, deletion
and rename events with pseudonymous path correlation and controlled context for
sensitivity label presence and request protocol. Report v1.5 records gaps in file
contents, access authorization and transfer destination. Local focused acceptance
passed 109 tests with one opt-in Ollama skip. Full regression: 1,153 passed with two opt-in Ollama tests skipped.
Live Defender validation remains separate.


## Current P5.6 checkpoint - endpoint process investigation

Initial process coverage is available through the authorized
`defender_process_events` capability on the existing endpoint objective.
Report v1.4 cites process creation events and records missing evidence about
process effects and malicious execution. Local acceptance passed 98 focused
tests, with one opt-in Ollama test skipped. The full regression result is
1,141 passed with two opt-in Ollama tests skipped. Live validation with authorized Defender telemetry remains
a separate gate.


Final endpoint acceptance passed 24 targeted tests. The device and image
references support basic creation-event triage and repeat observations.
Process intent, image provenance and downstream effects still need evidence.

## Current P5.6 checkpoint - phishing and email investigation

The initial phishing and email scope covers Defender XDR email processing
events with a provider phishing verdict, reported delivery action and provisional
correlation to a later authentication sequence. Local acceptance passed
(**183** focused tests and **1,127** full regression tests passed, with two
opt-in local Ollama tests skipped in each run).
Final email acceptance passed all 11 focused email tests. Live Microsoft validation remains
a separate gate for an already authorized tenant with suitable email telemetry.
Keep this checkpoint within P5 and retain the fixed phase order below.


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

### P5 implementation sequence

1. Review existing evidence contracts and ingestion boundaries.
2. Establish source-neutral authorized evidence adapters.
3. Implement objective-driven adaptive investigation planning.
4. Implement entity and temporal evidence correlation.
5. Establish evidence-grounded investigation synthesis.
6. Evaluate multiple distinct incident scenarios.
7. Verify authorized live enterprise connectors separately.

Preserve the original P1-P8 phase order.
P6-P8 requirements remain unchanged.
<!-- /SR02B-CLOSURE-20261202 -->


## Latest security checkpoint - 2026-12-02

SR-02A ingress privacy is verified within its tested scope
and committed at `3b8a5cb`.

The remaining storage privacy and authorization boundary
must be assessed before new telemetry ingestion.
P5 remains gated pending that assessment.

Preserve the original P1-P8 phase order.
This checkpoint supersedes earlier current/pending labels.


## Current sanity remediation checkpoint

P4 bounded evaluation was committed at `8b041dd`. P5 implementation is on hold while the integrated post-audit corrections are verified. The first batch addresses directory portability, audit metadata, identifier constraints and exposure of existing agentic selections in the authenticated dashboard. The storage privacy boundary remains a gate before new telemetry ingestion; generalized evidence adapters, objective-driven planning, correlation and report synthesis remain P5 requirements. Do not interpret registered replay cases as a live alert feed or the selection trace as complete observability. This block supersedes earlier current/pending labels; original phase order remains unchanged.


<!-- P4-FINAL-20261202 -->
## Current P4 final evaluation checkpoint — 2026-12-02 UTC

P4 bounded evaluation exit criteria met; final reviewed Git checkpoint pending. This current block supersedes earlier phase/status labels below; preserve the original fixed phase order and exit criteria. P5 begins only after the checkpoint: source-neutral provenance and authorized ingestion, objective-driven adaptive evidence collection, entity/temporal correlation, synthesis and diverse incident evaluation. Verify live Sentinel/Defender/Entra connectors separately where authorized; replay is not live integration. P6: observability, secure deployment, network isolation and audit lifecycle; P7: analyst workbench; P8: evidence-backed portfolio. See [P4 evaluation](P4_EVALUATION.md).

<!-- /P4-FINAL-20261202 -->


<!-- P4-CHECKPOINT-20261201 -->
## Current checkpoint — 2026-12-01

Current phase handoff: P1–P3 complete within documented scope; P4 evaluation complete with open authenticated acceptance gate; P5.1 begins with existing adapter/provenance review. P5–P8 phase order unchanged. See [P4 evaluation](P4_EVALUATION.md) for P5 exit criteria. This checkpoint supersedes older CURRENT and next-action labels below; historical exit criteria remain intact.
<!-- /P4-CHECKPOINT-20261201 -->

Baseline: 2026-11-26 | Owner: project maintainer; assistant maintains status during collaboration.

## Objective
A reproducible, demo-ready local AI security engineering portfolio showing secure agent orchestration, SOC investigation, human governance, red teaming, data protection and measurable effectiveness. Clearly label simulations, historical telemetry and optional cloud integrations.

## Fixed phase order
| ID | Phase | Exit criteria |
|---|---|---|
| P1 | Engineering consolidation | Preserve working tree, reconcile source and required data/configuration, verify dependencies and tests, commit reviewed baseline. |
| P2 | Agentic integration | Demonstrate bounded planner and authenticated MCP on supported synthetic case; capture tool/evidence traces and denial behavior. |
| P3 | AI red teaming and data protection (complete for lab scope) | Inventory existing tests; evaluate Promptfoo, PyRIT and Presidio against original requirements; implement only missing justified capabilities. |
| P4 | Security evaluation | Versioned attack corpus, baseline/protected comparisons, scoring rules, measured results and limitations. |
| P5 | SOC/cloud integrations (CURRENT) | Verify historical Windows replay; assess live Sentinel, Defender and Entra integrations separately; Azure deployment optional. |
| P6 | Deployment readiness | Reproducible dependencies, Docker, CI, safe configuration and regression execution. |
| P7 | Dashboard refinement | Resolve known workflow usability defects without regressing verified security controls. |
| P8 | Portfolio delivery (complete 2026-12-22) | Accurate README, architecture diagrams, evidence-backed demo and LinkedIn showcase. |
| P9 | AI command-line analysis (passed 2026-12-23) | Pre-registered test of a local model against public Sigma rules on unseen attack techniques; wire in only if it passes. |
| P10 | Bounded command-line agent (complete 2026-12-25) | Agent uses the P9 AI under policy, rule-written report, analyst decision, no actions. |

## Change control
Before each action identify phase, requirement, existing implementation, reason and verification criterion. No new milestone numbering or phase changes without recording rationale. Update PROJECT_STATUS and EVIDENCE_LOG after each verified checkpoint. Do not equate test presence with passing tests or simulation with production integration. Do not commit secrets, raw personal telemetry, runtime databases, old patches or backup dashboards. Never delete working files without review.

## Historical checkpoint note (superseded)

Retained as history. The current position is the P5 section at the top of this file.

P3.8 (historical): reconcile tracking documents, execute final regression, review staged source and synthetic fixtures for private data/secrets, commit and verify clean working tree. P1 baseline 3e1304d and P2 baseline f4690d4 committed. P3.1–P3.7 executed within documented scope; P3 commit pending.

Carry-forward decisions: P4 begins with diagnosis of repeat legitimate report quarantine and Copilot answer quality, then versioned corpus and comparable metrics. No guardrail weakening to improve scores. P6 retains clean installation, comprehensive secret scanning and deployment checks. Phase order unchanged; P5–P8 remain pending.
