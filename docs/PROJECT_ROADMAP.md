# Secure Agentic AI SOC Platform — Master roadmap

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
| P3 | AI red teaming and data protection (CURRENT: P3.8) | Inventory existing tests; evaluate Promptfoo, PyRIT and Presidio against original requirements; implement only missing justified capabilities. |
| P4 | Security evaluation | Versioned attack corpus, baseline/protected comparisons, scoring rules, measured results and limitations. |
| P5 | SOC/cloud integrations | Verify historical Windows replay; assess live Sentinel, Defender and Entra integrations separately; Azure deployment optional. |
| P6 | Deployment readiness | Reproducible dependencies, Docker, CI, safe configuration and regression execution. |
| P7 | Dashboard refinement | Resolve known workflow usability defects without regressing verified security controls. |
| P8 | Portfolio delivery | Accurate README, architecture diagrams, evidence-backed demo and LinkedIn showcase. |

## Change control
Before each action identify phase, requirement, existing implementation, reason and verification criterion. No new milestone numbering or phase changes without recording rationale. Update PROJECT_STATUS and EVIDENCE_LOG after each verified checkpoint. Do not equate test presence with passing tests or simulation with production integration. Do not commit secrets, raw personal telemetry, runtime databases, old patches or backup dashboards. Never delete working files without review.

## Immediate next checkpoint

P3.8: reconcile tracking documents, execute final regression, review staged source and synthetic fixtures for private data/secrets, commit and verify clean working tree. P1 baseline 3e1304d and P2 baseline f4690d4 committed. P3.1–P3.7 executed within documented scope; P3 commit pending.

Carry-forward decisions: P4 begins with diagnosis of repeat legitimate report quarantine and Copilot answer quality, then versioned corpus and comparable metrics. No guardrail weakening to improve scores. P6 retains clean installation, comprehensive secret scanning and deployment checks. Phase order unchanged; P5–P8 remain pending.
