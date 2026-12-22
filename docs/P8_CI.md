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
- Container start test: not yet done (port 8765 was still held by the API running outside Docker).
- Next pipeline run should confirm the ratings; recorded when it happens.

## Honest limits

- If the quality gate step waits until its 10-minute timeout, the webhook in step 4 is missing or wrong.
- The local lab tests are slow on a busy laptop; stop Ollama and Keycloak while the pipeline runs if needed.
