# Segmented audit integrity acceptance

## AUD-01 and AUD-02

The original authenticated sink caps its v1 ledger at 4,096 records and scans
the chain before each write. Its detached prefix records an independently
retained historical position. Deleting an unanchored suffix can leave a valid
shorter v1 chain. Existing v1 data and its verification behavior remain
available for historical use.

The v2 sink rotates after 4,096 records or upon activation of a new event key.
Each authenticated segment descriptor binds its sequence base, previous event
tag, stream and event key ID. Each event commits to its descriptor, global
sequence, previous event and payload. Normal appends authenticate a fixed
number of indexed records and serialize one durable transaction. A new key
activation also checks that the ID never appeared in an earlier segment.
Full verification streams both indexed tables in order and authenticates every
record and rotation without reloading the ledger into memory.

The ledger compares the final event and segment with the exact sequence and
tags in a separate head authority file. The head has its own authentication
key and advances in the same SQLite transaction as the event and any segment
creation. Tail deletion or a stale restoration of one file fails closed on
both verification and append. Audit sequence reflects commit order and remains
monotonic across wall-clock changes. The append fast path does not scan
historical event payloads. An independent full verification run detects
historical modifications away from the checked head and predecessor.
[SQLite attached transactions](https://www.sqlite.org/lang_attach.html) ·
[SQLite multi-file atomic commit](https://www.sqlite.org/atomiccommit.html)

## Lab initialization and verification

Choose two new, distinct database files on one trusted local storage volume.
Both use rollback journals with FULL synchronization. The sink rejects WAL,
missing storage, inconsistent state and incomplete integrity configuration.
Give a new v2 ledger its own stream ID and retain the existing v1 ledger and
its verified head separately. In-place migration is outside this control.

Set these values in each participating app process using a private configuration
channel. Keys are 32 random bytes encoded as 64 lowercase hexadecimal digits.
The head key must be distinct from all event keys. Keep secrets out of
arguments, audit records and source control.

| Setting | Purpose |
| --- | --- |
| `SOC_AUDIT_INTEGRITY_PATH` | New audit ledger path |
| `SOC_AUDIT_INTEGRITY_STREAM` | Unique stream ID for the named ledger |
| `SOC_AUDIT_INTEGRITY_KEY` | Current event signing and verification key |
| `SOC_AUDIT_INTEGRITY_HEAD_PATH` | Separate exact-head database path |
| `SOC_AUDIT_INTEGRITY_HEAD_KEY` | Separate key for the trusted head |
| `SOC_AUDIT_INTEGRITY_KEY_ID` | Active event key ID, `primary` by default |
| `SOC_AUDIT_INTEGRITY_PREVIOUS_KEYS` | Optional private JSON mapping of up to 16 earlier IDs to their verification keys |

The v1 `SOC_AUDIT_INTEGRITY_ANCHOR_PATH` setting is incompatible with v2.
Initialize once before app startup. Initialization refuses existing storage.
Verification emits metadata and no evidence payloads or keys.

```powershell
.\.venv\Scripts\python.exe -m audit_integrity --initialize-segmented
.\.venv\Scripts\python.exe -m audit_integrity
```

Rotate the event key by provisioning a new ID and key and retaining old IDs
in the private verification mapping. Authorize the configuration consistently
before resuming writers. The next append closes the old segment and starts
one under the new key. Reactivating a retired ID fails. Removing history keys
blocks verification of their segments. The authority key is fixed for a
stream, so rotate it by establishing a separately authorized new stream and
retaining independently verified history. Authority-key migration and
production retention are separate operational gates.

## Trust and recovery limits

This implementation authenticates an exact head under the configured local
trust boundary. Both files remain app-accessible for the atomic lab commit.
A valid same-position restoration of both files can pass verification.
Compromise of both the storage boundary and keys can also forge an accepted
history. Production needs a separately controlled monotonic authority that
retains the latest accepted stream and position, denies rewind and reset, and
mediates an authenticated compare-and-advance or equivalent protocol. Role
separation, key custody, retention and coordinated restoration have not been
validated in production.

Local recovery with writers stopped can restore a verified ledger snapshot
that matches the retained authority and resume at the next sequence. It
cannot establish freshness by restoring the authority from an older copy.
Audit and checkpoint state still commit independently, including intent and
completion events. Test results cover SQLite rollback of an uncommitted
two-store operation and separate-process reopen. Power-loss qualification,
cross-store recovery objectives, and sustained multiwriter performance
remain open.

## Verification evidence

The focused tests exercise the legacy assertions and v2 rotation, full-chain
corruption detection, tail deletion, stale restoration of each store,
exact restore and resume, event-key rotation, uncommitted recovery, competing
writers and a separate-process verifier. The benchmark appends real synthetic
records to temporary local stores. It reports durable single-writer append
rate, latency quantiles and full verification time without exposing stored
events or keys.

The preserved 5,000-event run crossed the rotation boundary into two segments.
It sustained **41.36 durable events/s**, with **21.589 ms** median and
**36.478 ms** p95 append latency. Full verification took **0.04053 s**.
The original `logs/audit-integrity-scaling-v1.json` is retained locally. The
separately measured 12,289-event run crossed four segments at 35.01 events/s,
with 42.096 ms p95 append latency and 0.278816 s full verification. These are
local, single-writer, synthetic runs on Windows with SQLite FULL durability.
[5,000-event receipt](../evaluations/diagnostics/audit_integrity_scaling_5000_results.json) ·
[12,289-event receipt](../evaluations/diagnostics/audit_integrity_scaling_results.json)

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_audit_integrity.py tests/test_segmented_audit_integrity.py
.\.venv\Scripts\python.exe -m evaluations.diagnostics.audit_integrity_scaling `
    --output logs/audit-integrity-scaling-replay.json
```

[Legacy regression](../tests/test_audit_integrity.py) ·
[Segmented regression](../tests/test_segmented_audit_integrity.py) ·
[Enterprise acceptance register](ENTERPRISE_ACCEPTANCE_REGISTER.md)
