# P5.7 Azure steps A–D: plain step-by-step guide

This guide finishes live Microsoft Sentinel acceptance using the **existing**
Azure resources. Nothing here creates a workspace, a subscription or a
license. Steps that change anything are marked **CHANGE**, and each one needs
your explicit approval first.

| Existing resource | Value |
|---|---|
| Subscription | Azure Free Trial (credit expires 4 January 2027) |
| Resource group | `rg-secure-ai-soc` |
| Log Analytics workspace | `law-secure-ai-soc`, West US 2, 0.1 GB daily cap, 30-day retention |
| Microsoft Sentinel | Enabled on that workspace |
| Already accepted | Live Entra role changes through authenticated MCP ([receipt](P57_ENTRA_ROLE_ACCEPTANCE.json)) |
| Still open | Live Sentinel `AuditLogs` evidence (this guide) |

Target: finish by **28 December 2026**. The Free Trial subscription is
disabled when the credit expires, so the live window closes on 4 January.

## Why the app's workspace role matters

Your SOC app reads Sentinel with its **own** identity (client ID and secret),
not with your sign-in. The app's existing Graph permission `AuditLog.Read.All`
covers Entra, but **not** the Log Analytics workspace. The workspace uses
Azure roles (RBAC). If the app has no role there, step D fails with
`query_access_denied`, even when everything else is correct. Step A checks
this **before** you turn on any billed export.

## Before you start: find the four IDs

Copy them into a private text file on your PC. **Never** paste them into
chat, commits or screenshots.

1. **Directory (tenant) ID.** Go to <https://entra.microsoft.com>, then
   **Entra ID → Overview**, and copy **Tenant ID**.
2. **Subscription ID.** Go to <https://portal.azure.com>, search
   **Subscriptions**, open the Free Trial subscription, and copy
   **Subscription ID**.
3. **Workspace ID.** In the Azure portal, search **Log Analytics
   workspaces**, open **law-secure-ai-soc → Overview**, and copy
   **Workspace ID**. It is a GUID. Do not use the long resource ID.
4. **SOC app client ID.** In the Entra admin center, open **Entra ID → App
   registrations → All applications**, open the SOC app you used for the
   Entra acceptance, and copy **Application (client) ID**.

Also check **Certificates & secrets** on the same app. The client secret's
**Expires** date must be in the future. If it has expired, stop and tell
Claude. A new secret is a credential change.

## Step A: read-only check (no cost, no changes)

Open PowerShell in the repository folder:

```powershell
Set-Location -LiteralPath 'C:\Users\vdommata1\Desktop\Secure-Agentic-AI-SOC'
& .\check_p57_azure_readiness.ps1
```

Paste the four IDs when asked. If a browser window opens, sign in with your
Azure admin account. The prompts echo the IDs you type, so share only the
lines **below** `----- COPY FROM HERE (no identifiers below this line) -----`.

**Expected output before step B:**

```text
----- COPY FROM HERE (no identifiers below this line) -----
subscription: enabled
spending_limit: on
offer: free_trial
workspace: succeeded
region: westus2
pricing_tier: PerGB2018
daily_cap_gb: 0.1
ingestion_status: RespectQuota
retention_days: 30
sentinel_onboarding: verified
auditlogs_export: not_enabled
signinlogs_export: not_enabled
auditlogs_table_plan: Analytics
app_roles_on_workspace: Log Analytics Reader
app_query_access: present
NEXT: ...
```

| `NEXT:` line | Meaning |
|---|---|
| `READY FOR STEP B` | Everything verified. Step B needs your approval. |
| `BLOCKED before step B` | The app has no workspace role. See A3. |
| `Check the SOC app role in the portal` | The script could not read role assignments. See A3. |
| `STOP: ...` | Subscription disabled, spending limit off, wrong cap or missing workspace. Do not continue. Send the output to Claude. |

### A1. Portal cross-checks (read-only, about 3 minutes)

- **Credit left.** In the Azure portal, open **Cost Management + Billing →
  Azure credits** (or the subscription's **Overview**). Note the remaining
  credit. Keep this number private. Tell Claude only "credit OK" or "credit low".
- **Sentinel free trial.** In the Defender portal (<https://security.microsoft.com>),
  or in the Azure portal under **Microsoft Sentinel → law-secure-ai-soc →
  News & guides → Free trial**, note the days left. If the trial has ended,
  ingestion is billed per GB. The 0.1 GB daily cap and the spending limit
  still bound the cost.
- **Entra license.** Under **Entra ID → Overview**, the license should read
  **Microsoft Entra ID Free**. Free is enough for `AuditLogs`.

### A2. Export status in the portal (if the script printed `unverified`)

In the Entra admin center, open **Entra ID → Monitoring & health → Diagnostic
settings**. Look for a setting that sends **AuditLogs** to
`law-secure-ai-soc`. Record whether one exists. Do not change it.

### A3. App role on the workspace (if not `present`)

In the Azure portal, open **Log Analytics workspaces → law-secure-ai-soc →
Access control (IAM) → Check access**. Search for the SOC app by name and
note its roles. Any of these allows queries: **Log Analytics Reader**,
**Reader**, **Microsoft Sentinel Reader**, **Log Analytics Contributor**,
**Contributor** or **Owner**. The first is the narrowest built-in role.

If it has none, adding one is a **permission change**. Claude will not ask
you to do it without your approval. The two options are:

| Option | Scope | Least privilege |
|---|---|---|
| **Log Analytics Reader** on `law-secure-ai-soc` only (recommended for this lab) | All tables in this one workspace | Good. The workspace holds only lab data. |
| Custom role limited to the `AuditLogs` table | One table | Strictest. More setup steps. |

**CHANGE, only after you approve.** To add Log Analytics Reader:

1. On the workspace, open **Access control (IAM) → + Add → Add role assignment**.
2. On the **Role** tab, search **Log Analytics Reader**, select it, then **Next**.
3. On the **Members** tab, choose **User, group, or service principal** →
   **+ Select members**. Search for the SOC app's name, select it, then
   **Select**.
4. Select **Review + assign** twice. This takes effect within about 5 minutes.
5. Run step A again. Expect `app_query_access: present`.

Role assignments cost nothing.

## Step B: turn on AuditLogs export (CHANGE, billed, needs approval)

Do this only after step A says `READY FOR STEP B` **and** you have told
Claude "approve AuditLogs export".

1. Go to <https://entra.microsoft.com>, then **Entra ID → Monitoring & health
   → Diagnostic settings**.
2. Select **+ Add diagnostic setting**.
3. **Diagnostic setting name:** `soc-auditlogs-to-law`.
4. Under **Logs → Categories**, tick **AuditLogs only**. Leave every other
   box empty, especially **SignInLogs**, which needs P1/P2.
5. Under **Destination details**, tick **Send to Log Analytics workspace**.
   For **Subscription**, choose the Free Trial. For **Log Analytics
   workspace**, choose `law-secure-ai-soc`.
6. Select **Save**.
7. Run step A again. Expect `auditlogs_export: enabled`.

**Cost.** Each audit event is a few KB, so a lab tenant produces far below
the 0.1 GB daily cap. At most, the cap limits ingestion to about 0.1 GB a
day. The cap can be slightly exceeded, and the spending limit is the final
backstop. Only events that happen **after** this save reach the workspace.

**Optional, free:** add a budget alert. In the Azure portal, open **Cost
Management + Billing → Cost Management → Budgets → + Add**. Use the Free
Trial scope, a $5 monthly amount, and an email alert at 80%. This creates a
budget object and is a change, so only do it if you want it.

## Step C: create one fresh role-change event (CHANGE in Entra, no cost)

The export only carries new events, so make one. Use a **lab test user**,
not your own admin account.

1. In the Entra admin center, open **Entra ID → Roles & admins → Roles &
   admins**.
2. Search for **Reports Reader**, a read-only role, and open it.
3. Select **+ Add assignments**, choose the lab test user, then **Add**.
4. Wait about 1 minute. Then tick the same user on that role's page and
   select **Remove assignments → Yes**.
5. Note the time on your clock. Wait **30 minutes**.
6. Run step A again.
   - `NEXT: WAIT` means the events haven't arrived yet. Wait another 30
     minutes and re-run. Do not repeat the role change before 2 hours.
   - `NEXT: READY FOR STEP D` means the events arrived. Copy the
     `suggested_step_d_start` and `suggested_step_d_end` lines.

## Step D: live Sentinel acceptance through the platform (read-only)

1. **Stop** the SOC API and MCP windows if they are running. Press Ctrl+C in
   each. The script starts its own isolated copies on ports 8765 and 8766.
2. Make sure Ollama is running. `ollama list` should show `llama3.2:1b`.
3. Run:

```powershell
Set-Location -LiteralPath 'C:\Users\vdommata1\Desktop\Secure-Agentic-AI-SOC'
& .\invoke_p57_sentinel_audit.ps1
```

4. Enter the tenant ID, client ID, subscription ID and workspace ID. Enter
   the start and end from step A, type `AUTHORIZE`, then enter the app's
   client secret at the masked prompt.
5. It takes 1–3 minutes. The script:
   - checks the existing workspace (read-only);
   - runs a one-row query-access probe on a separate case;
   - runs the full authenticated MCP investigation;
   - reloads the persisted report and reconciles citations and the audit log;
   - checks that a case with no grant is refused.

**Expected success output:**

```json
{
  "case_id": "<new random lab case id>",
  "capability": "sentinel_role_changes",
  "acquisition_kind": "live_query",
  "source_system": "Microsoft Sentinel",
  "record_count": 1,
  "workspace_configuration_verified": true,
  "query_access": "verified_by_query",
  "authenticated_mcp": true,
  "evidence_provenance": true,
  "persisted_report": true,
  "grounded_citations": true,
  "paired_deny": { "ungranted_case_http_status": 403, "audited_retrievals": 0 },
  "human_review_pending": true,
  "conclusion_established": false,
  "action_executed": false
}
```

`record_count` may be 1 or 2. Send the JSON block to Claude; it holds no
tenant, subscription, workspace or app IDs (`case_id` is a random local lab ID). Claude
records it as the sanitized acceptance receipt and updates the register.

**If it fails,** the output shows `status` and fixed `diagnostics` labels:

| `status` | Meaning | What to do |
|---|---|---|
| `local_port_conflict` | The SOC API or MCP is still running | Close those windows and re-run |
| `local_ollama_unavailable` | Ollama is not running | Run `ollama serve` in another window |
| `configuration_preflight` | Local grant or keys were refused | Send the output to Claude |
| `workspace_readiness` | Export, table, cap or spending limit did not verify | Re-run step A and send both outputs |
| `query_access_denied` | The app has no workspace role (see A3) | Send the output to Claude. Do not retry repeatedly. |
| `clock_skew` | Your PC clock is off | **Settings → Time & language → Sync now**, then re-run |
| `no_matching_role_activity` | Query works but nothing is in the window | Check the window against step A's suggestion |
| `retrieval_incomplete`, `persisted_report_verification`, `mcp_audit_verification`, `paired_deny_verification` | A platform gate refused the result | Send the output to Claude. This is a real finding. |

Each attempt uses fresh lab cases, so re-running is safe.

## After step D

- Claude adds `docs/P57_SENTINEL_ROLE_ACCEPTANCE.json` and updates register
  entries 5 and 6.
- **Your decision before 4 January:** keep the diagnostic setting, or delete
  it (**Diagnostic settings → soc-auditlogs-to-law → Edit setting → Delete**)
  to stop further ingestion. Deleting it does not affect the recorded
  evidence.

## What this proves, and what stays open

| Proven by a successful step D | Still open after step D |
|---|---|
| Live Sentinel `AuditLogs` evidence admitted through authenticated MCP, under a case grant | Live provider-error and throttling behaviour (covered by fixture tests only) |
| Provenance, persisted report, grounded citations, human review pending | Delayed-ingestion and outage recovery against live Azure |
| ARM-verified workspace, spending limit and cap | Sign-in logs through Sentinel (needs Entra P1/P2, not approved) |
| Paired deny on an ungranted case with no retrieval | Defender sources (licensing) |
| | Independent acceptance and production readiness |

These receipts come from **local verification**. They support, but do not
replace, independent acceptance in the
[register](ENTERPRISE_ACCEPTANCE_REGISTER.md).
