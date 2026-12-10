# P6 step 1: secrets in Windows Credential Manager

**Problem.** The SOC secrets lived in PowerShell session variables. Every new
window lost them (on 2026-12-09 the replay verifier failed with `KeyError:
'SOC_JWT_SECRET'` in a second window), and keeping them in a profile script
means plain-text files.

**Change.** The API, MCP server, preflight and P4 verifiers now call
`secret_store.load_into_environment()` first. It fills any managed secret that
is **not already set** from Windows Credential Manager, which is encrypted with
your Windows login. Anything you set in the shell still wins.

Managed: `SOC_JWT_SECRET`, `SOC_CORRELATION_KEY`, `SOC_MICROSOFT_CLIENT_SECRET`,
the audit-integrity keys and the checkpoint-integrity keys. Integrity keys load
only when their path and key-ID settings are present, because a key alone makes
that subsystem refuse to start. Key IDs and paths are not secrets and stay in
normal settings.

## One-time setup

1. Install the library (free):

   ```powershell
   .\.venv\Scripts\python.exe -m pip install keyring==25.6.0
   ```

2. Open the PowerShell window where your secrets are **currently set** (the
   one you start the SOC API from) and copy them into the store:

   ```powershell
   .\.venv\Scripts\python.exe scripts\soc_secrets.py import-env
   ```

   Expected: `copied: SOC_JWT_SECRET, SOC_CORRELATION_KEY` (and any others
   that are set). No values are printed.

3. Check:

   ```powershell
   .\.venv\Scripts\python.exe scripts\soc_secrets.py status
   ```

4. Test in a **new** window, with nothing set: start the SOC API with the usual
   command. It should start and accept the usual tokens.

5. If your secrets were set by a PowerShell profile script or a text file,
   remove them from there now. The store replaces them.

## Other commands

| Command | Use |
| --- | --- |
| `soc_secrets.py set SOC_MICROSOFT_CLIENT_SECRET` | Store the app secret (hidden input) |
| `soc_secrets.py generate SOC_JWT_SECRET` | Create a new strong value. Refuses if one is stored; `--replace` rotates it (old tokens stop working) |
| `soc_secrets.py delete NAME` | Remove one |
| `$env:SOC_SECRET_STORE='off'` | Disable loading for this window |

**Never** run `generate --replace` on `SOC_CORRELATION_KEY` or an integrity key
unless you intend a rotation: a new correlation key changes every pseudonym,
and a new integrity key cannot verify what the old one signed.

## Limits

This is a local, single-machine store. It is not the centralized secrets
management that register item 18 requires (service identities, rotation and
revocation evidence, access audit). The P5.7 acceptance runners still prompt
for the client secret and set their own values, which take precedence.
