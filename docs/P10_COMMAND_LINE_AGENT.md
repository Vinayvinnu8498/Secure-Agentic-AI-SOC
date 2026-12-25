# P10: bounded command-line agent (SOC-003)

**Decision (owner, 2026-12-24): option A.** The agent uses the P9 command-line AI by itself, inside fixed limits.
The model only judges one masked line at a time; code-enforced policy decides every next step. Option B (the
model choosing actions) was not chosen: the earlier AI-planning test showed no gain over rules (p = 0.50) and
would need its own pre-registered test.

This is an integration step, not a new evaluation: the evidence that the AI helps is the P9 holdout result. No
new claim about detection quality is made here.

## Flow (`command_line_agent.py`, LangGraph)

1. **load**: the SOC-003 case file must match its pinned SHA-256; every line goes through the P9 intake (rules
   on the raw line, then masking). Any failure: **quarantine** `EVIDENCE_INTEGRITY_FAILED`.
2. **plan**: AI queue = lines the rules missed first, then rule-flagged lines (corroboration).
3. **review** (loop): one AI call per step on the next line. If the AI flags a line the rules missed, the agent
   moves lines within 30 minutes of it to the front of the queue (**escalation**). Stops when the queue is empty,
   after 12 AI calls, or after 420 s of AI time. A masked-text mismatch: **quarantine** `MASKING_MISMATCH`.
4. **report**: written by rules: flagged lines, who flagged each (rules / AI / both), Sigma titles with authors,
   the AI's exact quotes, lines not reviewed by the AI, lines with no AI opinion, the stop reason, and a priority
   (high: any AI-only flag or 3+ flagged lines; medium: any flag; low: none).
5. **human_review**: the run pauses. Only the analyst who started it may approve or reject, with a reason
   (1–300 characters). The agent takes **no action** on any system.

Checkpoints hold masked text only; the raw line is read from the pinned file for each model call and not stored.
Model down: each line gets "no AI opinion" and the report is rules-only.

## Honest label

"A bounded agent whose next steps are driven by AI judgements, under policy." Not: an autonomous agent, a
production SOC, or a model that chooses tools.

## Steps

- P10a: agent and tests (`tests/test_command_line_agent.py`, fake model). **This step.**
- P10b: API (start a run, read it, decide it; owner-bound; audited).
- P10c: dashboard (run, trace, report, approve/reject).
- P10d: live check on the owner's laptop.
