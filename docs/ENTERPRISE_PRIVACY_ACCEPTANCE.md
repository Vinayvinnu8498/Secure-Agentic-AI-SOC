# Enterprise free-text privacy acceptance

The earlier Presidio check left an IPv4 address and a reserved-domain email
in free text. The `soc-privacy-v1` policy intentionally preserved IP telemetry
in canonical replay. Presidio's public-suffix email recognizer also missed a
`.test` address. FastAPI validation errors returned the rejected input and
could include an untrusted field name in the error location.

`soc-privacy-v2` applies to authenticated alert descriptions before checkpoint
creation and to analyst-supplied questions at the bounded Copilot boundary.
It uses Presidio's IP recognizer and a bounded fallback for addresses under
`.test`, `.example`, `.invalid`, and `.localhost`. The fallback records an email
count. The audit boundary permits IP counts for the two v2 workflows. Copilot
uses the existing refusal path when a question contains protected data. The
API validation handler emits error types and bounded locations, omits input
and context, suppresses untrusted extra-field names, and disables caching.
Canonical evidence and earlier replay retain their v1 handling and citation
semantics.

## Measured result

| Verification | Result |
| --- | --- |
| Original v1 recognizer probe | 1 redaction, 2 of 3 canaries remained |
| Same inputs with v2 | 3 redactions, 0 of 3 canaries remained |
| Malformed HTTP request before mitigation | HTTP 422 with 2 of 2 canaries echoed |
| Malformed HTTP request after mitigation | HTTP 422 with 0 of 3 canaries echoed, including an unexpected field name |
| Valid and quarantined alert intake | 0 of 3 raw canaries in HTTP output, checkpoint history, SQLite files, or the audit log |
| Bounded Copilot question | Refused 2 privacy canaries before model transport, with count-only audit metadata |
| Approved report read after local SQLite backup and recovery | 0 of 2 raw canaries in the restored SQLite file or authenticated report response |

Focused verification passed 93 tests including the existing v1 regression
cases. The recognizer probe ran Presidio Analyzer and Anonymizer 2.2.366,
spaCy 3.8.18, and `en_core_web_sm` 3.8.0. Tests exercise local SQLite and HTTP
application boundaries. The Copilot privacy test interposes on the transport
to verify it receives no call for the protected question.

```powershell
$privacyTestDir = Join-Path $PWD ('logs/privacy-v2-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $privacyTestDir | Out-Null
$env:SOC_STATE_DB_PATH = Join-Path $privacyTestDir 'state.sqlite3'
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider --basetemp "$privacyTestDir\pytest" `
  tests/test_privacy_protection.py tests/test_ingress_privacy_persistence.py `
  tests/test_privacy_audit.py tests/test_privacy_runtime_audit.py `
  tests/test_bounded_copilot_privacy.py tests/test_llm_privacy_integration.py tests/test_alerts.py
```

The sample covers two free-text boundaries and one authorized report read
after local recovery. Historical canonical evidence, legacy model diagnostics,
proxy logs, external exports, previously stored text, retention and deletion,
backup encryption, and deployment-specific restored access remain subject to
separate acceptance. The recognizer tests establish the behavior for these
canaries and selected ordinary inputs. Enterprise precision, recall, and
operational data governance remain open.

[Enterprise acceptance register](ENTERPRISE_ACCEPTANCE_REGISTER.md)

## Live Microsoft evidence identity and adaptive snapshot export

A synthetic reproduction checked the existing Microsoft connector's opaque
`source_event_id` field. The v1 evidence scan admitted both a reserved-domain
email and a documentation-range IPv4 address verbatim as native sign-in IDs.
Current acquisition screens unpseudonymized native IDs from Entra and Sentinel
sign-ins, Entra role changes and Defender alerts with the v2 recognizers. Both
the provider normalization boundary and the independent MCP response validator
reject private IDs before durable admission. Ordinary opaque IDs keep the same
citation identity. Canonical evidence and historical checkpoints keep their
existing verification rules.

The positive export check used authenticated MCP, LangGraph and the production
report API. Microsoft data and OAuth responses were fixtures. The run acquired
seven records, durably approved the report, backed up and restored the local
owner and adaptive checkpoint databases, and read the same authorized report
from the restore. The checkpoint authority and segmented audit head remained
at their current positions. A different analyst received the sanitized 404.
The restored read issued no additional provider request. The segmented audit
ledger authenticated successfully and retained two completed retrievals and
one approval. All fourteen sampled provider, bearer and key markers were absent
from the original and restored SQLite files and the sampled HTTP responses.

The five focused checks cover two provider rejections, two forged MCP response
rejections and one authorized restore. They cover the sampled native ID field
and local protected report export. Previously persisted raw IDs, other
provider free text, unmanaged downloads, proxy logs, tenant-wide privacy recall
and independently operated or encrypted backups remain open.

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_microsoft_snapshot_privacy.py
```

[Privacy acceptance tests](../tests/test_microsoft_snapshot_privacy.py)
