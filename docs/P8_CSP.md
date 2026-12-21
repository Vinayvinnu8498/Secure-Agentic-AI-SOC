# P8 step 2 — Content-Security-Policy for the dashboard

Status: **built 2026-12-21; checked in the build workspace; live check on the owner's laptop pending.**

Closes, for the dashboard, the gap recorded in the P7 closing record: tokens in page memory could be read by any
script that ran in the page, and there was no Content-Security-Policy.

## What the server sends with `/dashboard`

```
default-src 'none'; script-src 'sha256-…'; style-src 'sha256-…'; connect-src 'self' [Keycloak origin];
img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'
```
plus `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cache-Control: no-store`.

- The page's one script and one style block are allowed **by SHA-256 fingerprint**, computed by `dashboard_csp.py`
  from the exact file served. No `unsafe-inline`, no `unsafe-eval`, no wildcards.
- Fingerprints are taken over the text as the browser sees it: the HTML parser turns Windows CRLF into LF before
  hashing, so the server normalises the same way. Hashing the raw Windows file would have blocked the whole page.
- The Keycloak origin is added to `connect-src` only when Keycloak sign-in is on (token exchange and renewal).
- `Referrer-Policy: no-referrer`: on return from Keycloak the one-time sign-in code is briefly in the address bar.
- If the page ever gains a second inline script or style block, the server refuses to serve it (500) rather than
  loosening the policy.

## Page changes

- The 23 inline `style="…"` attributes were moved into named styles in the style block (a strict policy blocks style
  attributes). Spacing changed by at most a few pixels.
- The page already had no inline event handlers, no `eval`, no `innerHTML` and no `javascript:` links; a test keeps it so.

## How it was checked (build workspace, 2026-12-21)

- Chromium with the policy enforced, API in local mode: script ran, styles applied, transparency panel, analyst
  connect, SOC-001 run (quarantined here: no model), quarantine panel and copilot all worked. **0 policy violations,
  0 page errors.**
- Attack simulation in the same browser: an injected `<script>` did not run; an injected `onerror` handler did not
  run; an injected `style` attribute was not applied; `fetch` to an outside site was blocked. The browser reported 6
  violations.
- Keycloak 26.8.2 with the API in `both` mode: the full sign-in browser test passed **17 of 17** under the policy
  (sign-in, token exchange, sign-out, both-roles refused, forged return rejected), with no violations.
- My own test helper first failed because it evaluated a string as JavaScript; the policy refused it. Rewritten to
  poll from outside the page.
- 6 new tests (`tests/test_dashboard_csp.py`).

## Not covered

- Only `/dashboard` gets this policy. FastAPI's `/docs` page loads its scripts from a CDN and is left as it is
  (local lab only).
- A policy limits damage from injected code; it does not prove the page has no injection bug.
