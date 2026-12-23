# P8 step 3 — Local Jenkins + SonarQube pipeline

Status: **working on the owner's laptop (first green run 2026-12-22, build #2).** Committed `28a4c56`.

## What it is

- **This project's own** Jenkins and SonarQube (owner's choice, 2026-12-21). New volumes `soc_jenkins_home`,
  `soc_sonar_*`; the owner's older `jenkins_home`, `jenkins_data` and `sonar_data` volumes are not touched.
- Opt-in: `docker compose --profile ci …`. Ports on this computer only: Jenkins `127.0.0.1:8090`, SonarQube
  `127.0.0.1:9000`.
- Jenkins `2.580.3-lts-jdk21` (newest LTS, 25 Nov 2026) with Python, git and SonarScanner CLI `8.5.0.16571`
  (download checked against the published SHA-256; the build stops if the checksum file is missing or wrong).
  Set up by Configuration as Code: no setup wizard, no self sign-up, no anonymous access, one pipeline job.
  Plugins are installed by name at image build time (newest compatible versions, not pinned).
- SonarQube Community Build `26.12.0.136340` (free; 26.10 and earlier trusted compromised certificate authorities).
  Built-in database: fine for a lab, not for production. Development settings avoid the WSL2 memory setting.
- No Docker socket inside Jenkins (that would give Jenkins control of the computer's Docker).

## The pipeline (`Jenkinsfile`)

Checkout (full history) → Install → **Secret and large-file scan** → **Tests and coverage** (JUnit results and a
coverage report) → **SonarQube analysis** → **Quality gate** (the build fails if SonarQube's gate fails).
Same environment as GitHub CI (`SOC_SECRET_STORE=off`). No deploy step, no cloud credentials.

Measured in the build workspace with the pipeline's exact test command: 1,969 passed, 30 skipped; application
line coverage **86.6%** (9,564 of 11,039 lines; tests, evaluations, scripts and docs excluded).

## First-time setup (owner, once)

Tokens are typed only into Jenkins, SonarQube and GitHub screens. Never paste them into chat or a file.

1. `python scripts\ci_lab.py init-env` — choose the Jenkins admin password (12+ characters, typed hidden).
   User name: `soc-ci-admin`. Stored only in `.env.ci` (git-ignored).
2. `docker compose --profile ci up -d --build jenkins sonarqube` — first time downloads about 2 GB and builds.
3. `python scripts\ci_lab.py check` — repeat until both say PASS (SonarQube can take 2–3 minutes).
4. **SonarQube** `http://127.0.0.1:9000`: log in `admin` / `admin`; it forces a new password.
   - `http://127.0.0.1:9000/account/security` → generate a **Global Analysis** token. Copy it for step 6.
   - Find this project's Docker network range:
     `docker network inspect secure-ai-soc_default --format "{{(index .IPAM.Config 0).Subnet}}"`.
     In `http://127.0.0.1:9000/admin/settings?category=security`, add **only that range** under "Allowed
     addresses" for webhooks. Keep "Enable local webhooks validation" **on**. (SonarQube blocks webhooks to private
     addresses by default, and `jenkins` is a private Docker address.)
   - `http://127.0.0.1:9000/admin/webhooks` → Create: name `jenkins`,
     URL `http://jenkins:8080/sonarqube-webhook/`. The dialog can be taller than the window and hide its Create
     button: press **Enter** in the URL field to submit.
   - If the network is ever recreated (`docker compose down`), its range may change: the quality-gate step then
     waits until its timeout. Update the allowed range.
5. **GitHub**: Settings → Developer settings → Fine-grained tokens → Generate: only this repository,
   permission **Contents: Read-only**, a short expiry (for example 30 days).
6. **Jenkins** `http://127.0.0.1:8090`, log in as `soc-ci-admin`. Manage Jenkins → Credentials → System →
   Global credentials → Add:
   - Username with password: your GitHub user name + the GitHub token, **ID `github-read`**.
   - Secret text: the SonarQube token, **ID `sonar-token`**.
7. Open the job **secure-agentic-ai-soc** → **Build Now**.

## Laptop run 1 (2026-12-21)

- `init-env`: first attempt refused (passwords under 12 characters or not matching; nothing written), second created
  `.env.ci`.
- Build: SonarQube image pulled; Jenkins image built in 47 s. The scanner download **passed its SHA-256 check**
  (SonarSource publishes the `.sha256` file), and the plugins installed. Four new `soc_*` volumes were created.
- SonarQube started. **Jenkins could not start: port 8080 was already in use** on the laptop (process 8980, listening
  on all addresses; most likely the owner's other Jenkins). Not a Windows reserved range (checked with `netsh`).
- Fix: this project's Jenkins is published on `127.0.0.1:8090` instead. Inside Docker it still listens on 8080, so the
  SonarQube webhook URL `http://jenkins:8080/sonarqube-webhook/` is unchanged. The other program was left alone.

## Laptop runs 2–3 (2026-12-21/22)

- SonarQube set up by the owner (new admin password, analysis token). Webhook validation kept on; allowed address
  `172.23.0.0/16` (this project's Docker network only) and the webhook created by Claude in the owner's Chrome with
  the owner's explicit approval. The owner's dialog could not be submitted because its Create button was below the
  window; Enter submitted it.
- Credentials `github-read` (fine-grained, this repository only, Contents read-only, 30 days) and `sonar-token`
  were entered by the owner in Jenkins. Claude never saw either token.
- Build #1: **failed** — "Jenkinsfile not found". The step 3 files were not yet pushed (Jenkins reads the Jenkinsfile
  from GitHub). The GitHub credential worked. Fixed by committing `28a4c56` first.
- Build #2: **SUCCESS** in about 6 minutes. Secret scan CLEAN (110 commits); **1,979 passed**; coverage and JUnit
  reports imported by SonarQube; analysis successful; **quality gate OK** (answer received 9 s after analysis, so
  the webhook works). On a first analysis the default gate has no earlier baseline, so OK there proves little.

## First SonarQube findings and what was done (2026-12-22)

Measured on build #2: 21,484 lines, 1,979 tests, coverage 82.3%, duplication 0.1%, 2 code smells, 0 security
hotspots, **1 vulnerability (security rating D)**, **20 bugs (reliability rating C)**.

- **Vulnerability `docker:S6470`, `Dockerfile` line 23, `COPY . .`.** No secret was in the image: `.dockerignore`
  excluded them, and tests check that list. But a deny-list misses any new sensitive file someone forgets to add.
  **Fixed:** the image now copies an allow-list (`*.py`, `dashboard.html`, `Data/`); `.dockerignore` stays as a
  second layer. Computed contents: 106 Python files, `dashboard.html`, 3 synthetic case files. A test forbids a
  whole-folder copy.
- **20 bugs `python:S6663`, `lab_remediation.py`.** False positives: rows are `sqlite3.Row`, which supports column
  names; SonarQube read them as tuples. **Cleaned up** rather than muted: rows read by `_proposal` and the two
  post-change target checks are converted to plain dicts. Same behaviour (1,980 tests pass).
- Laptop rebuild of the allow-list image (2026-12-22, commit `f7e3eec`): built; `/app` held only the Python
  files, `dashboard.html`, `Data/`, `logs/` and `requirements.txt`; `import main, mcp_server` OK.
  **It also held `start_soc_lab.py`**, the owner's untracked local launcher: a `*.py` copy takes every root
  `.py` file in the folder, tracked or not. (The old `COPY . .` copied it too.) Now listed in `.dockerignore`,
  with a test. Jenkins is not affected (it builds from git), but local builds were.
- Rebuilt after the fix: `start_soc_lab.py` gone from `/app`.
- Container start test (laptop, 2026-12-22): after stopping the API that was running outside Docker, `mcp` and
  `api` started; `/health/ready` answered `degraded` with only `local_model: failed` and `mcp_gateway: ok`. That
  matches the known Docker limit in `docs/P6_DOCKER.md` (Ollama on `127.0.0.1` is not reachable from inside a
  container). Proven: start-up and readiness checks. **Not proven:** a full investigation run inside the container.
- Side finding: the API outside Docker showed `degraded` because `mcp_gateway` was failed — the MCP gateway was not
  running next to it. Likely explanation for at least some earlier "degraded" readings; not proven for all.

## Laptop run 4 — build #3 (2026-12-22)

- Started by Claude in the owner's Chrome after the owner signed in to Jenkins. Commit `8c02031`.
- **SUCCESS** in about 8.7 minutes. Secret scan CLEAN; **1,981 passed, 30 skipped**; coverage report imported;
  analysis successful; quality gate OK (now judged against the build #2 baseline).
- SonarQube after build #3: **bugs 0 (reliability A)**, **vulnerabilities 0 (security A)**, security hotspots 0,
  code smells 2 (maintainability A), coverage 82.3%, duplication 0.1%, 21,486 lines, 1,981 tests.

## Step 3 status: closed for its scope

Locally verified: Jenkins runs scan → tests → coverage → SonarQube → quality gate from GitHub on every manual
build, and the first findings are fixed, not muted. Open, and **not** claimed done:

- Python version mismatch and 1,869 unclosed-database warnings: found here, being fixed in the next section.
- 2 code smells left. Builds start by hand (no GitHub webhook: Jenkins is on localhost only). Both local only.
- Webhook allowed-address range tied to the current Docker network (see setup step 4).

## CI follow-up fixes (2026-12-22, commit `58969c5`, verified on the laptop)

- **CI now runs Python 3.12**, the version the app image and GitHub CI use. The Jenkins image copies Python from
  the official `python:3.12-slim-trixie` image (same Debian release as Jenkins) and checks at build time that
  `ssl`, `sqlite3`, `ctypes`, `venv` and friends import. The pipeline makes its venv with `python3.12 --clear`
  and fails if the version is not 3.12. A test checks the app image and CI use the same minor version.
- **Unclosed database connections fixed.** Cause, measured with a connection tracker over the whole suite: 1,870
  connections never closed (matches the CI count). 1,796 came from one line, `PersistentInvestigationOwners`
  setup in `persistent_state.py`; 36 from `LabRemediationStore` setup; the rest from tests. All used
  `with sqlite3.connect(...) as db:`, which commits but **does not close**. Now `closing(...)`. After the fix:
  **4** left, all checkpointers created by tests (production closes its per-request ones in `finally`; the one in
  `soc_graph.py` lives for the whole process). A static test forbids the bad pattern in application code.
- Laptop check of a possible slowdown: one full laptop run took 26.5 min (usually ~3 min). An A/B on
  `tests/test_microsoft_runtime.py` (the heaviest user of the changed code) gave old 14.93 s, new 13.69 s, so
  the change did not cause it; the laptop was slow for another reason.
- Jenkins image rebuilt on the laptop: built, import checks passed, `python3.12 --version` = **3.12.16**.
- **Build #4: SUCCESS** (about 11.8 min). Log shows `python3.12 -m venv --clear` and coverage on
  `python 3.12.16`; secret scan CLEAN; **1,983 passed, 30 skipped, 1 warning** (a deprecation notice inside
  FastAPI's own telemetry code, not ours); **0** "unclosed database" lines (build #3: 1,869); log 30 KB (build #3:
  1.25 MB); quality gate OK. SonarQube: bugs 0, vulnerabilities 0, hotspots 0, code smells 2, coverage 82.3%.

## Honest limits

- If the quality gate step waits until its 10-minute timeout, the webhook in step 4 is missing or wrong.
- The local lab tests are slow on a busy laptop; stop Ollama and Keycloak while the pipeline runs if needed.

## GitHub CI check and a real bug it caught (2026-12-22)

- Checked in the owner's Chrome (read-only): GitHub Actions has run on every push, runs #1–#21. **20 green.**
- **Run #19 failed** on a docs-only commit (`6c5d8ee`), 3 tests, all with "Sensitive evidence admission denied".
  The same code passed in runs #18 and #20, so this was a flaky failure, and it was not ignored.
- **Cause:** the Microsoft evidence path stamps each acquisition with the current time, including microseconds
  (e.g. `...T00:20:06.984769`). The privacy filter sometimes reads those digits as a **phone number**; admission
  then refuses the whole batch. Measured: 55 of 400 random times of day (about 1 in 7) were flagged; whole-second
  times: 0 of 6,000. So about 1 in 7 **live** Microsoft acquisitions would have been refused at random.
- **Fix:** acquisition and default ingestion times are whole seconds (`microsoft_evidence.py`, `safe_evidence.py`).
  New test freezes the clock on a known bad value; it fails without the fix and passes with it.
- Lesson recorded: a flaky test can be a real product bug. The earlier "repeated legitimate agentic quarantine"
  open item is **not** shown to have this cause; not claimed.

## Second flaky run, same root cause class (2026-12-22)

- GitHub **run #25** failed on a docs-only commit (`a393a89`): `test_process_mcp_adaptive_investigation` got
  `insufficient_evidence` instead of `inconclusive`.
- **Cause:** the random case ID. About **1 in 750** random IDs (measured: 4 of 3,000), e.g.
  `03023679-e489-...`, contain digit groups the privacy recognizer reads as a phone number; admission then refused the
  evidence. Reproduced exactly by forcing that ID into the test. In live use: about 1 in 750 investigations would
  lose evidence at random. Whether this explains the older "occasional unexpected quarantine" item is **not proven**.
- **Fix (`llm_client.py`):** under the structural keys `case_id`, `thread_id`, `investigation_id` an exact
  lowercase UUIDv4 passes unscanned; under `event_time`, `ingested_at`, `acquired_at` an exact ISO-8601 timestamp
  passes unscanned. Any other value under those keys, and every other field, is still scanned as before.
- **Proof:** whole suite run with every test-generated case ID forced to an unlucky value: **34 failures without the
  fix, 0 with it**. New `tests/test_structural_privacy_fields.py` (15 tests) fails 7 without the fix and passes with
  it, and checks that non-matching values under those keys are still redacted. Full suite: 1,999 passed, 30 skipped.
