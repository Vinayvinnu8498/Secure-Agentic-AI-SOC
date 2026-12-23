# P6 task 4: automatic checks on GitHub (CI)

`.github/workflows/ci.yml` runs on every push and pull request once the project is in a **private** GitHub
repository. **Status: running on GitHub on every push** (checked 2026-12-22: runs #1–#21, 20 green; #19 was a
real flaky bug, see `docs/P8_CI.md`).

| Job | What it does | About |
| --- | --- | --- |
| `scan-and-test` | installs the pinned requirements, runs `prepush_scan.py` over the **whole history**, then the full test suite | 5-8 min |
| `docker-build` | builds the image (never pushed anywhere) and checks it runs as the unprivileged user | 3-5 min |

Safety: read-only `contents` permission, no repository secrets, credentials not kept after checkout, Linux runners
only (Windows minutes cost twice as much), older runs on the same branch are cancelled, every job has a time limit.

Cost: private repositories on GitHub Free get a monthly allowance; Linux runners use it most slowly. About 10-13
runner minutes per push. Check *Settings → Billing* after the first few pushes.

Checked before the first push: a fresh clone of the repository passes the history scan (CLEAN) and the full suite,
so no test depends on files that exist only on the owner's laptop.

## First push (later, when you decide)

1. Run `python scripts\prepush_scan.py --no-prompt` and get `RESULT: CLEAN`.
2. Create an **empty private** repository on GitHub (no README, no licence).
3. Push and open the *Actions* tab; both jobs should turn green. Send the result to Claude; it is recorded then.
