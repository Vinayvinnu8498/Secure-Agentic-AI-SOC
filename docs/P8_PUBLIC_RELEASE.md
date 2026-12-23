# Making the repository public: review record

Owner decision (2026-12-22): prepare the repository to be public as a portfolio project. Demo video dropped.

## Checks done before making it public

- Current files, read by Claude: no tenant, subscription, workspace or app IDs. Long hex IDs in the docs are random
  local lab case/thread numbers. Email addresses in code are fake test data. Azure resource names are generic.
- The owner's Windows username appeared in 5 commands in 3 Azure docs; replaced with `$HOME` (commit `a393a89`).
  Older commits still contain it; the owner accepted that (rewriting history was judged not worth the risk).
- Full history scan on the owner's laptop (2026-12-22, 119 commits, 1,126 file versions) with the owner's real
  tenant, subscription, workspace and app client IDs and email typed as hidden input, plus the 3 stored secrets:
  **CLEAN**. Values were never shown to Claude.
- Commit author email: a GitHub noreply address (owner checked; one author email in the history).
- Laptop: owner's own, so there's no employer publishing question.
- Licence: none (all rights reserved), stated in the README.

## Still the owner's step

GitHub → repository **Settings** → **General** → **Danger Zone** → **Change visibility** → **Make public**.
Claude does not change repository settings.

After it is public (free for public repositories, optional): Settings → **Code security** → turn on secret scanning
and push protection.
