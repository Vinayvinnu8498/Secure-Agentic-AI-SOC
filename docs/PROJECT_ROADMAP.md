# Secure Agentic AI SOC Platform — Master roadmap
Baseline: 2026-11-26 | Owner: project maintainer; assistant maintains status during collaboration.

## Objective
A reproducible, demo-ready local AI security engineering portfolio showing secure agent orchestration, SOC investigation, human governance, red teaming, data protection and measurable effectiveness. Clearly label simulations, historical telemetry and optional cloud integrations.

## Fixed phase order
| ID | Phase | Exit criteria |
|---|---|---|
| P1 | Engineering consolidation (CURRENT) | Preserve working tree, reconcile source and required data/configuration, verify dependencies and tests, commit reviewed baseline. |
| P2 | Agentic integration | Demonstrate bounded planner and authenticated MCP on supported synthetic case; capture tool/evidence traces and denial behavior. |
| P3 | AI red teaming and data protection | Inventory existing tests; evaluate Promptfoo, PyRIT and Presidio against original requirements; implement only missing justified capabilities. |
| P4 | Security evaluation | Versioned attack corpus, baseline/protected comparisons, scoring rules, measured results and limitations. |
| P5 | SOC/cloud integrations | Verify historical Windows replay; assess live Sentinel, Defender and Entra integrations separately; Azure deployment optional. |
| P6 | Deployment readiness | Reproducible dependencies, Docker, CI, safe configuration and regression execution. |
| P7 | Dashboard refinement | Resolve known workflow usability defects without regressing verified security controls. |
| P8 | Portfolio delivery | Accurate README, architecture diagrams, evidence-backed demo and LinkedIn showcase. |

## Change control
Before each action identify phase, requirement, existing implementation, reason and verification criterion. No new milestone numbering or phase changes without recording rationale. Update PROJECT_STATUS and EVIDENCE_LOG after each verified checkpoint. Do not equate test presence with passing tests or simulation with production integration. Do not commit secrets, raw personal telemetry, runtime databases, old patches or backup dashboards. Never delete working files without review.

## Immediate next checkpoint
P1.1: install these tracking documents; P1.2: inspect dependency and configuration inventory without exposing secrets; P1.3: reconcile required source/data and review Git diff; P1.4: run local regression suite and commit explicit reviewed paths. Do not start P2 until P1 exit criteria are met or a documented exception is agreed.
