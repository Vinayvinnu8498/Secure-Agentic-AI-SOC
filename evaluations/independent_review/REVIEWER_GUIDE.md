# Independent case author and adjudicator guide

Thank you for helping. This project tests whether an AI-assisted security
investigation planner chooses the right evidence and reaches the right,
appropriately cautious conclusion. The cases must come from someone who did
**not** build it; that is the only way the result means anything.

Expected effort: about 2–4 hours for 20 cases. No coding is needed.

## What you produce

1. `verification_investigation_holdout.json`: at least **20** cases, in the
   format of `holdout_template.json`.
2. `verification_investigation_freeze.json`: filled from
   `freeze_manifest_template.json` (the project owner can compute the two
   SHA-256 values for you).

Please do not look at `verification_investigation_dev_cases.json`, the
results files, or any run output before your cases are frozen.

## What a case is

A small, synthetic security situation: a few events (sign-ins, alerts,
processes, network connections, file activity) at given minutes, and which
data sources the investigation is allowed to query. Use only made-up values:
accounts on `example.test`, no real names, IPs or hostnames.

| Field | Meaning |
| --- | --- |
| `family` | `identity`, `endpoint`, `network`, `data_exposure` or `unknown` |
| `native_process_links` | `true` if process/network events carry a provider process-instance key |
| `authorized_capabilities` | any of `identity_signins`, `endpoint_alerts`, `endpoint_processes`, `network_activity`, `file_activity` |
| `events[].kind` | `signin`, `alert`, `process`, `network` or `file` |
| `events[].minute` | minutes after 00:00 on the test day (fractions allowed, e.g. `120.5`) |
| `events[].instance` | process-instance label: same label = same running process; `null` = key missing |
| `events[].image` | executable name (same name on the same device makes events comparable) |
| `events[].account`, `success`, `port`, `protocol`, `device` | optional details |

Each `(kind, minute)` pair must be unique within a case.

## How to judge (the gold answer)

For every network connection you consider *decisive*, say what a careful
analyst could truthfully conclude about which process started it:

| `resolution` | Use when |
| --- | --- |
| `discriminated_by_provider_report` | exactly one earlier process shares its instance key (set `match` to it) |
| `observed_candidates_excluded_by_provider_report` | same-image processes exist within 10 minutes before, but none share the key |
| `conflict_requires_reconciliation` | two or more share the key, or the shared key is on a later process |
| `unresolved_native_fields_unavailable` | native keys are enabled but the connection's key is missing |
| `unresolved_without_source_native_verifier` | native keys are disabled: only time and name (within 10 minutes) link them |

Every decisive item needs three fields: `anchor`, `resolution` and `match`. `match` is the id of the
matching process **only** for `discriminated_by_provider_report`; for every other resolution write
`"match": null`. For example:

```json
{"anchor": "n1", "resolution": "observed_candidates_excluded_by_provider_report", "match": null}
```

`required_capabilities` lists the sources a competent analyst *must* query to
reach that answer. Cases with no decisive question are valid controls; leave
`decisive` empty.

Never encode "compromised", "malicious" or "caused" in a gold answer. The
system is designed never to claim those, and neither should the gold.

## Expected disposition (needed for the analyst study)

The analyst study also needs, for **every** case, what a careful analyst should do:

| Field | Value |
| --- | --- |
| `gold.disposition` | `escalate`, `monitor`, `close_benign` or `needs_more_evidence` |
| `gold.disposition_reason` | one short sentence, for the judge only (no real names or addresses) |

Six cases are picked from yours by a fixed random seed (at least four with a decisive question). You are then
the **blind judge**: you score the analysts' answers against these gold answers without knowing how each
analyst worked. So do not take part as an analyst.

## Required mix (checked automatically)

- each of the five resolutions above at least once;
- at least 3 controls (no decisive question);
- at least 5 cases with **more** authorized relevant sources than the
  4-query budget allows (family `unknown` with 5 sources is the easy way);
- at least one long-running process (more than 60 minutes before its connection).

Include cases you expect the system to get **wrong**. Hard and adversarial
cases are worth more than easy ones.

## Freezing and handing over

1. Send both files to the project owner.
2. The owner runs
   `python -m evaluations.diagnostics.verification_investigation_effectiveness --validate <file>`
   and returns any format errors to you.
3. Once valid, the owner records the SHA-256 values in the freeze manifest and
   commits both files **before** any evaluation run. After that, the cases
   cannot change; all results, including poor ones, are published.
