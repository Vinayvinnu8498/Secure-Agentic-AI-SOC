# Enterprise audit integrity lab control

The existing JSONL writer validates event metadata. Filesystem access can still
change or remove records. The optional authenticated audit sink stores the same
validated events in a separate SQLite database. In v1, each HMAC-SHA-256 tag commits
to the stream identifier, sequence number, previous tag and serialized event.
The database verifier checks the bounded chain before each append. A single
SQLite writer transaction serializes local writers and only returns success
after commit. The separate read-only verifier reports the head without exposing
event payloads or the key. Legacy readers and existing JSONL files are preserved.
The v2 sink rotates authenticated segments and reconciles every append against
an exact retained head. Use a separate stream and database for the v2 lab.
[Segmented audit verification](ENTERPRISE_SEGMENTED_AUDIT.md)

## Legacy v1 lab configuration and verification

Configure all participating processes consistently. Give each ledger segment a
unique `SOC_AUDIT_INTEGRITY_STREAM` with at most 64 ASCII letters, digits,
hyphens or underscores. Set `SOC_AUDIT_INTEGRITY_PATH` to a new database path
in an access-controlled local directory. Inject `SOC_AUDIT_INTEGRITY_KEY`, a
dedicated random 32-byte key encoded as 64 lowercase hexadecimal characters,
using the existing secure process environment. Keep the key out of source,
shell history, command arguments, audit artifacts, and the database. Configure
the storage permissions before enabling the sink. The database retains the
existing audit fields, including scoped identifiers, without encrypting them.

Run the verifier from the trusted local environment.

```powershell
.\.venv\Scripts\python.exe -m audit_integrity
```

A successful verification returns the version, stream, sequence and tag. Once
the first event is retained, an authorized operator can record that JSON as a
detached prefix anchor in storage controlled by an independent account. Give
the application read access only and set `SOC_AUDIT_INTEGRITY_ANCHOR_PATH` to
the approved anchor. The writer and verifier require the approved sequence and
tag to match the stored prefix. Advance the anchor using independently verified
heads and atomic replacement under the same separation of duties. The service
does not create or update anchors. These lab checks use a separate fixture file
to test the comparison. They do not verify production-role separation.

A missing or mismatched configured anchor, malformed ledger, write failure or
partial integrity configuration fails closed at the writer. Independent
monitoring must also detect configuration removal or diversion. An approved
prefix detects rollback before its sequence. A valid unanchored suffix may be
removed without detection. A party controlling both the key and retained state
can rewrite the chain. Independent timestamping, retention, key custody and
immutable or remotely held anchors remain enterprise dependencies.

The lab bounds each segment to 4,096 events and each event to 4,096 bytes.
Verification scans the segment and a full segment rejects further writes. Size,
contention, throughput, retention and independently reconciled segment rotation
remain open. The existing Entra and Sentinel audit-verification scripts read the
legacy JSONL path. Use separate lab execution when validating the SQLite sink.

## Adaptive checkpoint authentication

Set `SOC_ADAPTIVE_CHECKPOINT_INTEGRITY_KEY` to a separate random 32-byte key
encoded as 64 lowercase hexadecimal characters in the private process
environment. The terminal checkpoint binds its case, owner and execution window
to the reconciled report and review state. The report digest commits to the
admitted evidence and retrieval history. A human review updates the decision
and seal in the same checkpoint write. Reads and reviews reject missing or
invalid seals while the key is configured. A sealed checkpoint also refuses
reads without the key. Use an isolated state path when enabling this control.
Historical unsigned checkpoints remain available in the existing unconfigured
lab mode and are never silently authenticated after the fact.

The seal does not encrypt report or review contents or expose the key or tag in
the report API. It authenticates terminal report state within the configured
trust boundary. A valid older snapshot for the same case can still be replayed
unless its latest sealed revision is anchored outside the checkpoint store.
The legacy seal-only mode therefore remains subject to same-case replay. The
opt-in freshness authority below rejects an older generation against the
current authoritative head.

### AUD-03 checkpoint freshness and publication

The v2 terminal seal authenticates the namespace, generation, predecessor, key
ID, case, owner, window, report and review. The separate freshness authority
authenticates and compare-and-sets the exact head, including publication state.
Sequence governs freshness regardless of the review timestamp. A restored
checkpoint has to match the latest published head. The report API returns a
sanitized unavailable response for missing, invalid, stale or reserved state.

Set `SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_PATH` to a distinct database in an
access-controlled directory and configure a unique
`SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_NAMESPACE`. Inject a separate random
32-byte `SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_KEY` as lowercase hex alongside
the terminal signing key. Set `SOC_ADAPTIVE_CHECKPOINT_KEY_ID` for the active
signing key. `SOC_ADAPTIVE_CHECKPOINT_VERIFY_KEYS` optionally carries up to
eight prior IDs and keys through private configuration. Preserve keys still
needed to verify current saved seals. The authority key remains fixed for a
namespace and should use independent custody in production. Historical v1
seals remain readable with their supported legacy configuration. The freshness
configuration never falls back to v1.

A review writes its audit intent, reserves the authenticated next generation,
saves and reconciles the exact checkpoint, writes the terminal audit event,
and then publishes the head. Failure after reservation leaves both the older
generation and the unpublished review unavailable. Normal report reads and
review retries cannot publish it. A restored published snapshot must still
reconcile to the retained head. There is no automatic repair or publication by
rewinding the authority. An operator must independently reconcile the exact
checkpoint and accepted audit evidence before designing a recovery procedure.

The fixture authority is a local SQLite store and retains the latest lab head.
Its path and signing key differ from those used by the checkpoint. Production
rollback protection requires an authority whose admin and restore boundaries
are independent of the application and checkpoint store, using authenticated
monotonic compare-and-set and a recovery policy that prevents rewinds even when
both local stores are restored. Cross-store atomicity, intermediate checkpoint
authentication, authority-key rotation, and production recovery targets remain
open.
[Freshness and publication tests](../tests/test_adaptive_checkpoint_freshness.py)

## Acceptance evidence

The focused tests cover modified fields, removed or renumbered rows, replayed
records, a wrong key or stream, a rollback before the retained anchor, a missing
or forged anchor, invalid configuration, uncommitted recovery, competing
writers, and verification from a new process. The verifier exposes only bounded
metadata and generic failures. Application report and checkpoint validation
remains a separate control. The checkpoint tests cover coherently changed
evidence and reports, a forged review, cross-case replay, removed and changed
seals, and reopening a persisted owner-authenticated report and review. These
checks leave production restore RTO/RPO and cross-store reconciliation open.

[Audit integrity tests](../tests/test_audit_integrity.py) ·
[Checkpoint integrity tests](../tests/test_adaptive_checkpoint_integrity.py) ·
[Enterprise acceptance register](ENTERPRISE_ACCEPTANCE_REGISTER.md)
