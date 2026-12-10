# Pushing this repository safely

Until it is pushed, the only copy of this project is on one laptop. Push only
to a **private** repository you own, and only after the history scan is clean.

## 1. Scan all history (every file in every commit)

```powershell
.\.venv\Scripts\python.exe scripts\prepush_scan.py
```

It asks, with hidden input, for your tenant, subscription, workspace and app IDs
and your e-mail address. Press Enter to skip any. It also checks the secrets in
Windows Credential Manager automatically. It prints only categories, paths and
counts, never a value.

- `RESULT: CLEAN` means continue to step 2.
- `RESULT: REVIEW NEEDED` means send the output to Claude. Do not push. A
  secret found in history must be removed by rewriting history *before* the
  first push; once pushed, treat it as exposed and rotate it.

Reviewed test fixtures are listed in `scripts/prepush_allowlist.json`, pinned to
exact file versions. Any edit to such a file is flagged again.

## 2. Check what will be pushed

```powershell
git status --short; git count-objects -vH
```

`git status` should show no unexpected files. `size-pack` should be a few MB.

## 3. Create an empty private repository and push

Create the repository in your Git host's web page: **Private**, and **no**
README, licence or .gitignore (the repository must be empty). Then:

```powershell
git remote add origin <your repository URL>
git push -u origin milestone-207-unified-evidence
```

Re-run the scan before every later push.

## Notes

- Commit author e-mail addresses are part of history. GitHub can hide yours
  (Settings > Emails > "Keep my email addresses private"); the scan reports how
  many distinct addresses exist.
- Lab databases, audit logs, `lab_collections/` and evidence files are not in
  Git (see `.gitignore`) and must be backed up separately (P6 backup drill).
