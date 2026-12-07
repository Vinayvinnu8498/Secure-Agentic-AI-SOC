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
