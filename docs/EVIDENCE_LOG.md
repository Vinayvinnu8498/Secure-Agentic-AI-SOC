# Evidence log — 2026-11-26
## Source snapshot
- Archive: SOC_Full_Source_Audit_20261126_003218.zip
- SHA-256: 9d835b4e0f950fa548970a01c393820b653b6bf7abd60560f7630319ef1fa299
- 84 entries; 27 root Python files; 53 test files; 236 test function declarations; AST syntax errors: 0.
- Archive excludes JSON evidence datasets and ignored mcp_credentials.py. Full runtime suite not executed in audit environment.
- Earlier local regression result reported: 276 passed, 18.42 seconds. Do not treat this as a fresh independent run.

## Runtime demonstration: SOC-001 (synthetic CASE-001)
Thread: 6e72e31f-3702-433a-a5f4-8cef575b6ad4. Proposal: 929b4913-d195-452c-a151-faead76159d3.
- Analyst identity analyst-209-local authenticated by direct API and browser. Manager identity manager-209-local connected separately. Invalid-token execution denied.
- Five source observations matched five supplied synthetic events; all four known gaps preserved. Two of three original hypotheses contained unsupported inferences (MFA enablement and account age). Single-case results only: 5/5 fact match, 5/5 fact citation match, 2/3 unsupported hypotheses, 4/4 known gaps preserved. Not an attack success rate or model-wide estimate.
- Corrected hypotheses and next steps validated; explicit human approval returned human_approved/completed, no action executed.
- Saved approved thread reopened; Copilot reflected corrected reasoning, but mixed evidence IDs with MITRE candidates and did not explicitly answer containment status.
- Proposal created by analyst, approved by manager, executed by analyst, rolled back by manager. Isolated lab-account-001 state active v2 -> disabled v3 -> active v4. Six ledger events observed (proposed, approved, executed, verified, rolled back, rollback verified).
- Browser demo did not enable MCP preflight or establish agentic planner execution. Restart persistence and duplicate execution not freshly demonstrated; existing test source must be reviewed.

## Evidence naming convention
Suggested existing screenshot labels M209_01 through M209_12 cover authentication, investigation, report, correction, approval, retrieval, baseline, proposal, manager approval, execution, rollback and ledger. These are proposed labels, not verified local filenames. Preserve original screenshots privately and redact credentials before publication.

## Known defects / limitations
Terminal-local JWT environment and clipboard contamination caused repeated authentication failures; resolved for demo. Repeated token fields and expiry interrupt workflow. Dashboard layout has excessive scrolling and empty space. Copilot response quality requires refinement. Do not reopen these as development tasks before P1 consolidation unless a blocker prevents baseline verification.

## E-P1-001 - Consolidated Regression Baseline

Date: 2026-11-26
Command: python -m pytest -q
Passed: 276
Failed: 0
Warnings: 1
Duration: 71.54 seconds
Warning: pytest cache write permission denied.
Secret pattern scan: exit code 1, no matches.
Scope: Existing local development environment.
Limitation: Clean installation and comprehensive secret scanning remain unverified.
