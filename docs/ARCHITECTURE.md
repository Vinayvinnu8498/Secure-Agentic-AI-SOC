# Architecture — local-lab baseline, 2026-11-30

## Selective investigation policy

The opt-in `reasoning_policy: "evidence_guided"` builds on the same owner grant,
capability registry, MCP contract and retrieval budget. It projects admitted
records and existing correlations onto a fixed observation vocabulary. When a
verification question maps to a currently eligible read capability, the planner
can select that capability. Other cases use deterministic selective priority.
The persisted report reconstructs the question and explanation timeline from
evidence arrival order. The read path revalidates the timeline and guided
retrieval bases from admitted evidence. The optional local model gets only
typed labels and offers advice independently of deterministic selection.
The temporal review builds typed, case- and tenant-scoped event pairs with
explicit order and bounded linkage bases. It keeps supporting and limiting
predecessors distinct, and the temporal assistant must cite the exact sets
and retain uncertainty in its proposed argument. Checkpoint authentication and
a bounded audit ledger are separate opt-in lab controls. Independently held
rollback anchors and production-grade storage remain open.
[Reasoning design and limits](../evaluations/diagnostics/ENTERPRISE_REASONING_REPORT.md)
[Audit and checkpoint integrity](ENTERPRISE_AUDIT_INTEGRITY.md)

The adaptive request can opt into `reasoning_policy: "selective"`.
The planner ranks the authorized inventory using the incident family and
admitted evidence signals. It may issue at most one bounded model call for
a close decision where the remaining tool budget prevents collecting every
candidate. Rejected advice falls back to deterministic priority. The policy
persists its selection trace and adds ground-cited competing interpretations,
counterevidence and missing-evidence items to the report. Existing persisted
reports and the standard mode retain their contracts.

Defender and Log Analytics connectors use fixed templates with validated
UTC bounds and a bounded record limit. Tool discovery and gateway
authorization remain unchanged. [Evaluation and limitations](../evaluations/diagnostics/AI_EFFECTIVENESS_REPORT.md)

The network policy preserves a final-slot identity check when admitted evidence
links an attributed successful connection to process creation. The optional
report query parameter `include_followup_advice=true` lets the owner request a
bounded 3B recommendation among verification questions derived from a reconciled
pending report. The model question stays separate from the policy question and
does not modify the report or the review decision.


## P5.7 Microsoft preflight boundary

`microsoft_cloud_preflight.py` defaults to local checks. It verifies the signed
reviewer token with the existing review API audience and uses the evidence
gateway to validate the owner, tenant, workspace, capability and time scope.
Live evidence checks reuse the same token provider, connector, audit events
and admission rules. Every evidence query is fixed and capped at one row.
The diagnostic emits status labels and counts instead of evidence payloads.

Azure CLI uses an existing operator session for fixed ARM metadata reads.
Subscription tenant and workspace customer ID must match before the app queries
the workspace. Graph and Log Analytics app authentication are separate from
effective permission, and an admitted sample is separate from both. Configuration
checks never consult Azure CLI or the Microsoft token endpoints.

The directory role-change stage is live-verified. An Entra-only case grant
admitted two records through authenticated MCP with directory audit provenance.
Read-only verification reconciled the persisted report and its two citations
with the audit count. The report remains pending human review.
[Sanitized acceptance receipt](P57_ENTRA_ROLE_ACCEPTANCE.json)
[PowerShell and portal runbook](P57_MICROSOFT_PREFLIGHT.md)


### Log Analytics directory audit

`sentinel_role_changes` requires explicit enablement and a case owner grant
for the configured Entra tenant and workspace. Its fixed `AuditLogs` query
accepts directory-role add and remove operations, bounds `ActivityDateTime`
to a half-open UTC window of at most 24 hours, and caps retrieval at 100 rows.
The provider timespan also limits `TimeGenerated`, so delayed ingestion can
leave a bounded result empty. Preflight checks that the operator's ARM
subscription and workspace metadata match the configured scope before trying
the application query. Its staged probe caps retrieval at one row.

The workspace adapter validates the response schema, event tenant, timestamp
and injection boundaries before qualification. It retains tenant- and
case-scoped event and account references, fixed operation and result labels,
and a tenant/workspace provenance namespace. Identical normalized results
collapse and conflicting records for an event fail admission. The adaptive
privilege path persists qualified evidence through authenticated MCP and
rebuilds grounded citations for human review. A reported role operation
leaves approval, actual privilege and compromise unresolved. Graph and
workspace records can reflect the same upstream Entra audit event.

Live Azure control-plane reads confirmed Sentinel onboarding and the existing
Analytics table. The workspace had no enabled tenant `AuditLogs` export, so
Microsoft app authentication and live evidence through this workspace remain
separate acceptance gates. [Azure readiness runbook](P57_AZURE_SENTINEL_READINESS.md)


## P5.6 network evidence and combined investigations

The `defender_network_events` operation uses the same read-only Microsoft Graph
Security hunting endpoint and owner-bound case grant as the other Defender
sources. The fixed `DeviceNetworkEvents` query admits reported connection
successes and failures over a half-open window of at most 24 hours and up to
100 rows. It projects event time, device and report identity, action, remote
endpoint and protocol, and initiating image and account names. Normalization
retains tenant- and case-scoped device, IP, image, and account references,
plus controlled outcome, port and protocol. Raw identifiers stay within
acquisition. Schema, UTC timestamps, provenance, duplicates, time bounds,
privacy and injection checks apply before checkpoint admission. [Defender
network schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table)

The `combined` family uses the configured capabilities intersected with the
active case grant and a server-selected cap of eight retrievals, eight planner
decisions and 400 records. Each capability is attempted at most once per
investigation. LangGraph checkpoints qualified evidence and recovers the
same deterministic report and correlation from SQLite for human review.

Existing same-account authentication associations cover delivered email
and later role changes. A new network observation can link to a prior
authentication sequence within 30 minutes via the reported initiating account,
or to prior process creation within ten minutes via the same Defender device
and image references. A successful TCP connection can link to a file operation
within five minutes via the same device and a compatible reported SMB or NFS
service port. Each association cites its supporting observations. Image names
can describe multiple process instances, and compatible service activity
leaves session and file transfer identity unresolved. Report v1.6 keeps
malicious execution, compromise, lateral movement, exposure and exfiltration
unconfirmed whenever those claims are in scope.

Local acceptance exercised mocked Microsoft acquisition through the real
MCP, graph, checkpoint and review path. Full regression: 1,167 passed and one opt-in advisory synthesis test failed.
Actual Ollama tests verified multi-source planning and deterministic
report focus. Both installed models missed the advisory agreement threshold.
Live Microsoft consent, telemetry and query behavior remain P5.7 validation
work.


## P5.6 file activity evidence

The `defender_file_events` operation requires explicit connector enablement and
an active, owner-bound case grant. It runs a fixed, read-only Microsoft Graph
Security hunting query over `DeviceFileEvents` with a half-open window of at most
24 hours and a maximum of 100 rows. The action filter admits individual creation,
modification, deletion and rename events. Results at the row cap are partial.
[Defender XDR DeviceFileEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table)

The query computes a digest of the reported folder and file name in Graph.
The adapter replaces the digest with a tenant- and case-scoped HMAC before MCP
admission and scopes the Defender device reference the same way. Protocol is
reduced to local, SMB, NFS or unknown. The projection limits sensitivity
context to reported label presence.

LangGraph admits qualified evidence and persists the case checkpoint in SQLite.
Correlation groups repeated observations at the same reported path on the
same device in the admitted case. Reuse of a path can involve different file
objects. Report v1.5 cites each observed operation and requires owner-bound human
review. Label presence or SMB/NFS activity alone leaves exposure, unauthorized
access and exfiltration unconfirmed.

Local acceptance passed 109 focused tests with one opt-in Ollama test skipped.
Full regression: 1,153 passed with two opt-in Ollama tests skipped. Tests use mocked Microsoft OAuth and Graph
responses and real local MCP, LangGraph, SQLite and report review logic.


## P5.6 endpoint process evidence

The optional `defender_process_events` operation requires explicit connector
configuration and an active, owner-bound case grant. It queries the Graph
Security hunting endpoint with a fixed read-only `DeviceProcessEvents`
projection, a `ProcessCreated` filter, a half-open window of at most 24 hours,
and a maximum of 100 rows. Results at the row cap are partial. [Microsoft
DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

The query projects event time, Defender device ID, report counter, action
type and image name. Device and image references are tenant- and case-scoped
HMACs. The event reference uses the device, report counter and canonical
timestamp. Command lines, paths, hostnames and account names are outside
the projection. Duplicate or malformed results fail admission, and known
injection patterns are rejected before normalization.

The endpoint objective can collect process telemetry independently of
Defender alerts. Report v1.4 cites admitted process creation events and
requires human review. A creation event leaves image intent, process
effects, causal linkage and malicious execution unconfirmed. The model
receives controlled metadata and choices.

Local acceptance passed 98 focused tests with one opt-in Ollama test
skipped. The full regression result is 1,141 passed with two opt-in Ollama tests skipped. Microsoft OAuth
and Graph were mocked. Live tenant permissions and telemetry availability
await validation.


Final endpoint acceptance passed 24 targeted tests. Event identity preserves
100-nanosecond timestamp precision, and the existing evidence contract stores
UTC event times at microsecond precision. Case-scoped device and image keys
provide repeat-observation context for triage. Image names, arguments and
paths are unavailable to the report, so it cannot determine process intent
or identify an image by name.

## P5.6 phishing and email evidence

Configure `defender_email_events` in `SOC_MICROSOFT_CAPABILITIES` and in the
owner-bound case grant to make the operation available. The existing MCP gateway
enforces role, owner, tenant, capability, time window and audit. The connector
calls Microsoft Graph Security `POST /v1.0/security/runHuntingQuery` with a fixed
`EmailEvents` projection and a provider phishing verdict filter. The query
accepts up to 100 rows over a half-open time window of up to 24 hours. Results
at the row limit are reported as partial. The documented Graph application
permission is `ThreatHunting.Read.All`. [Graph runHuntingQuery reference](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery?view=graph-rest-1.0)

The connector projects identifiers, recipient address, timestamp, threat verdict
and delivery action. Only tenant- and case-scoped HMAC references and controlled
values survive normalization. Message bodies, subjects, sender details, URLs and
attachments are outside the query. Qualified evidence passes privacy and prompt
injection admission before crossing MCP and is validated again before entering
LangGraph state.

The adaptive email objective can prioritize authorized sign-in evidence after
a provider phishing verdict. Correlation requires reported delivery, a matching
same-tenant recipient address and sign-in UPN reference, and an authentication
sequence that starts after the email event and ends within 30 minutes. Report
contract v1.3 cites the admitted observations, records coverage and evidence
gaps, and requires owner-bound human review. An association leaves recipient
ownership, user interaction, compromise and causation unresolved.

Local acceptance used fixed OAuth, Graph and model fixtures with real MCP
protocol handling, LangGraph, SQLite and API review. **183** focused acceptance
and **1,127** full regression tests passed. Both runs skipped the two opt-in
local Ollama tests. Live tenant permissions and
Defender email telemetry availability await validation.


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

### Updated persistence and authorization boundary

Authenticated API investigation ownership is registered
before graph execution. Ownership storage failures deny
investigation startup.

Retrieval admission checks protect new direct and MCP
retrieval outputs before graph checkpoint writes.
Sensitive or unsafe retrieved representations are denied
rather than silently modifying canonical evidence.

Existing downstream validation, privacy processing,
quarantine and human review controls remain active.

The unified Windows launcher manages both local services
with shared process-local signing configuration and
short-lived credentials.

General MCP transport exception handling remains a
reliability improvement for P6. The observed runtime
failure was resolved by consolidated service startup;
its original protocol rejection was not independently
isolated.
<!-- /SR02B-CLOSURE-20261202 -->


<!-- P4-FINAL-20261202 -->
## Current P4 final evaluation checkpoint — 2026-12-02 UTC

Current implementation: deterministic privacy-audited standard triage (soc-policy-standard-triage-v2), source-specific read-only recommendations and mandatory MITRE abstention; versioned validated evidence and bounded claim rendering; question-only bounded model classification for ambiguous Copilot questions, deterministic explicit routing; authenticated MCP and bounded agentic planner; persistent human-controlled review and audit. Llama 3.2 1B retained as local lab model. Only two registered evidence cases demonstrated; historical Windows replay is not live telemetry. Objective-driven planning, correlation, synthesis, enterprise connectors, observability and secure deployment are future enhancements, not implemented architecture. See [P4 evaluation](P4_EVALUATION.md).

<!-- /P4-FINAL-20261202 -->


<!-- P4-CHECKPOINT-20261201 -->
## Current checkpoint — 2026-12-01

Current P4 architecture: versioned validated evidence and eligibility policy; bounded model focus/recommendation selection followed by deterministic evidence-grounded rendering; privacy and audit fail-closed processing; bounded Copilot sends only sanitized ambiguous questions to local model, explicit intents route deterministically; human review and approval retained, historical reports readable but legacy approval/Copilot policy restricted. No live corporate connector or generalized threat detector claimed. See [P4 evaluation](P4_EVALUATION.md).
<!-- /P4-CHECKPOINT-20261201 -->


## Component flow

> **Historical (2026-12-01).** This diagram predates the claim contract: today the model only picks one
> allowed report focus and rules write the report. The current diagram is in the [README](../README.md).

```mermaid
flowchart TD
  UI[Dashboard V5.2] --> API[FastAPI]
  PF[Promptfoo local evaluation] -. HTTP tests .-> API
  PY[PyRIT local adversarial evaluation] -. HTTP tests .-> API
  API --> AUTH[JWT and RBAC]
  AUTH --> GRAPH[LangGraph]
  GRAPH --> INPUT[Input security gate]
  INPUT --> PLAN[Bounded category planner]
  PLAN --> PRIV[Local Presidio privacy policy]
  PRIV --> OLL[Local Ollama]
  PLAN --> MCP[Authenticated MCP category retrieval]
  MCP --> GATE[Authorized evidence gateway]
  INPUT --> GATE
  GATE --> SEC[Evidence reconciliation and injection gate]
  SEC --> PRIV
  INPUT --> PRIV
  OLL --> GUARD[Report integrity and guardrails]
  GUARD --> REVIEW[Protected human review and correction]
  GUARD --> QUAR[Quarantine]
  REVIEW --> STORE[SQLite checkpoints and ownership]
  STORE --> COP[Approved-report Copilot]
  COP --> PRIV
  PRIV --> AUDIT[Privacy count audit records]
  REVIEW --> PROP[Simulated remediation proposal]
  PROP --> MANAGER[Separate manager authorization]
  MANAGER --> EXEC[Analyst execution]
  EXEC --> ROLL[Manager rollback]
  PROP --> LEDGER[SQLite action ledger]
  EXEC --> LEDGER
  ROLL --> LEDGER
```

Diagram is a logical overview, not a literal graph edge specification. Standard, planner, structured report and Copilot calls share the privacy policy; planner responses return to deterministic graph policy, Copilot responses return to the authorized analyst, not the report guardrail path. Standalone evidence baseline also uses privacy protection. Direct gateway retrieval exists in non-MCP configurations; authenticated MCP mode must not silently fall back to it.

## Source anchors

- main.py: authenticated investigation, approved-report Copilot, human review, remediation and workspace routes.
- dashboard.html: existing local workbench; enterprise UX verification remains P7.
- soc_graph.py: input gate, bounded planner, evidence retrieval and reconciliation, security gate, investigation, guardrails and review interruption.
- mcp_server.py, mcp_credentials.py, tool_gateway.py: authenticated MCP HTTP, short-lived scoped credentials, authorized category retrieval and evidence gateway.
- auth.py/authz.py: JWT verification and role authorization. Never document secret values.
- llm_client.py and evidence_baseline.py: local Ollama calls; privacy protection before model processing.
- privacy_protection.py: local Presidio/spaCy recognition and redaction. Structured event or case identity changes are denied, not substituted into authoritative evidence.
- audit_log.py: structured lifecycle and privacy count events; separate from remediation ledger.
- persistent_state.py and lab_remediation.py: SQLite checkpoints, ownership, simulated target and action ledger.
- evaluations/promptfoo and evaluations/pyrit: external evaluation clients, not production runtime dependencies. Raw reports stored privately outside repository.

## Boundaries and limitations

The LLM proposes analysis/category choices; deterministic authorization and evidence policy control retrieval. Human correction and approval are separate; remediation requires separate proposal, manager decision, execution and rollback. Local synthetic cases and historical Windows replay are not live Sentinel/Defender/Entra integration. No production storage encryption or multi-worker guarantee. Privacy redaction is bounded to tested recognizers and model inputs; raw source evidence and local checkpoints are not claimed sanitized. Privacy audit counts are not outbound payload capture. Copilot output is not automatically fact-verified. Repeated legitimate agentic quarantine and contradictory Copilot refusals remain open. Local identities simulate role separation, not independent operators.

## Reproducibility gaps

Runtime dependencies are pinned, including JWT, LangGraph, MCP and Presidio/spaCy model. Local pip check and dependency dry run passed; 412-test regression observed before final checkpoint. Clean installation, OS-level offline isolation, comprehensive secret scanning, Docker and CI remain unverified. Historical data and raw evaluation reports remain private. Final README and portfolio diagrams follow later phases.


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

## P5.3 ? Hybrid Adaptive Investigation Architecture

The adaptive investigation workflow combines:

1. Authenticated investigation ownership.
2. Administrator-authorized evidence grants.
3. Trusted objective and budget construction.
4. Persistent LangGraph planning and retrieval nodes.
5. Qualified evidence validation.
6. Deterministic security signal extraction.
7. Evidence-supported retrieval prioritization.
8. Bounded Ollama selection.
9. Decision-source trace persistence.
10. Explicit human review requirements.

The protected adaptive execution endpoint is:

POST /alerts/agent/investigations/{thread_id}/adaptive

The endpoint does not accept caller-controlled budgets or credentials.
It returns investigation metadata rather than raw evidence batches.

### Decision policy

Security observations are converted into controlled signal labels.
The deterministic priority policy considers only previously authorized
retrieval options.

A unique positive priority selects the retrieval directly.
Tied priorities permit bounded model selection.
Single-option selection retains model validation.

Every successful selection records:

- Decision source.
- Priority score.
- Supporting signal categories.
- Candidate count.
- Highest-priority candidate count.
- Policy version.

The persistent graph stores pending trace metadata before retrieval.
Completed retrieval attempts retain the corresponding trace.

These records explain the selection mechanism, not internal LLM
reasoning or authenticated historical evidence provenance.

### Security boundaries

Authorization is rechecked before evidence acquisition.
Model outputs cannot introduce new evidence capabilities.
Raw telemetry is excluded from signal summaries.
Aggregate observations do not establish compromise or causation.
Interrupted runs cannot automatically restart.
Human review remains mandatory.

## P5.4 final local acceptance

The correlation review API is owner-authorized, returns provisional derived findings, and reconciles possible exact-sequence mirrors for display without merging provider counts or deleting evidence. The existing persistent correlation contract and planning policy are unchanged. Local acceptance uses simulated Microsoft responses and controlled planning; live provider equivalence, key lifecycle, cryptographic checkpoint integrity, multi-worker isolation and analyst UI remain unverified. Read access uses existing ownership controls, not a new live retrieval grant. API access audit events are not added by this package.

- focused: 186 passed, 1 skipped in 22.88s
- full: 1006 passed, 1 skipped in 48.69s

## P5.5 - Adaptive investigation synthesis boundary

Validated qualified evidence and P5.4 correlation findings
feed a deterministic adaptive claim contract.

Ollama proposes an eligible investigation focus.
Deterministic evidence policy establishes the selected focus
and records agreement, override or model failure.

Reports preserve observed facts, hypotheses, counterevidence,
missing evidence and correlation limitations.

Independent report reconciliation, evidence binding,
authenticated analyst access and human review protect the
report lifecycle.

Existing MCP authorization, evidence admission, privacy,
correlation and planning controls remain unchanged.

Independent model prioritization remains below the original
quality threshold. Policy-controlled synthesis is accepted
within the revised bounded scope, not as proof of autonomous
AI reasoning accuracy.

## Verification-driven adaptive investigation

`planning_node` → `investigation_discrimination.plan_step` (policy
`verification_driven`): rebuild temporal review and verification readiness
from the admitted evidence prefix → hypothesis ledger → rank authorized,
unattempted capabilities (source-native, evidence question, linkage, coverage)
→ select or stop. The snapshot is stored in `verification_plan`.
`validate_adaptive_checkpoint` recomputes each snapshot from its prefix. The
claim contract adds `verification_investigation` (ledger, transitions, stop
explanation, preserved uncertainty). No model call; human review required.
