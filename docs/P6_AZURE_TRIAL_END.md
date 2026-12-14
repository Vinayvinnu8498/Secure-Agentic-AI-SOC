# P6 task 1: ending the Azure Free Trial cleanly

The Free Trial subscription ends on **2027-01-04**. Microsoft then **disables** it to prevent charges, and later
deletes it with its data, unless it is upgraded to pay-as-you-go (paid, needs the owner's approval).

**What does not go away by itself:** the app registration `Secure-Agentic-AI-SOC`, its client secret, and the Entra
diagnostic setting `soc-auditlogs-to-law` belong to **Entra ID**, not to the subscription. They stay after the
trial ends. A forgotten client secret is a live credential, so these are removed by hand.

## Decision (recommended): let the trial expire, remove everything first

| Option | Cost | Recommendation |
| --- | --- | --- |
| Let the trial expire | Free | **Yes.** The live tests are already recorded in `docs/P57_*.json` and the evidence log. |
| Upgrade to pay-as-you-go | Paid after Jan 4 | No, unless you want live demos after Jan 4. Needs your explicit approval. |

After cleanup, the live Azure path in the code stays in the repository with its tests and fixtures. It simply has
no tenant to talk to. The portfolio says "verified live on a Free Trial in December 2026"; it never says "running".

## When

Between **2026-12-28 and 2027-01-02**, after any last live demo you want. Do not wait for Jan 4: once the
subscription is disabled, the portal may stop showing some of it, while the Entra items stay.

## Steps (one at a time; each one is a deliberate removal)

**Step 1. Before: run the read-only check.**

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
& .\check_p6_azure_trial_end.ps1
```

Copy only the part below `----- COPY FROM HERE -----` and send it to Claude. Expect `NEXT: NOT CLEAN YET`.

**Step 2. Stop the log export.** Entra admin center → Monitoring & health → Diagnostic settings →
`soc-auditlogs-to-law` → Edit setting → **Delete**.

**Step 3. Delete the client secret.** Entra admin center → App registrations → `Secure-Agentic-AI-SOC` →
Certificates & secrets → Client secrets → **Delete** each one. From this moment the app cannot sign in.

**Step 4. Delete the resource group.** Azure portal → Resource groups → `rg-secure-ai-soc` → **Delete resource
group** → type the name to confirm. This removes the Log Analytics workspace, its collected audit logs, Sentinel,
and the app's Log Analytics Reader role on it. Deletion can take several minutes.

**Step 5. Delete the app registration.** App registrations → `Secure-Agentic-AI-SOC` → **Delete**. Entra keeps
deleted apps restorable for 30 days under "Deleted applications"; nothing else is needed.

**Step 6. Remove the local copy of the secret** (in the project folder, with the virtual environment active):

```powershell
python scripts\soc_secrets.py delete SOC_MICROSOFT_CLIENT_SECRET
python scripts\soc_secrets.py status
```

Also delete `SOC_MICROSOFT_CLIENT_SECRET` from any `.env` file you made. `.env` is never committed.

**Step 7. After: run the check again.**

```powershell
& .\check_p6_azure_trial_end.ps1
```

Expect `NEXT: CLEAN`. Send that output to Claude; it is recorded in the evidence log.

## Not touched

- The Entra tenant itself and your own sign-in account (free, needed to sign in to Azure at all).
- Microsoft's 30 to 90 day data retention for disabled subscriptions: not under our control.

## If something looks wrong

- `spending limit is not On` while the subscription is enabled: stop and tell Claude before anything else.
- `COULD NOT CHECK`: your account may lack read rights, or the trial is already disabled. Send the output.
