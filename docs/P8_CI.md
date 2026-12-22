# P8 step 3 — Local Jenkins + SonarQube pipeline

Status: **built 2026-12-21; files checked in the build workspace only.** Jenkins and SonarQube could not be
downloaded there, so the first real run is on the owner's laptop.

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
   - My Account → Security → generate a **Global Analysis** token. Copy it for step 6.
   - Administration → Configuration → Webhooks → Create: name `jenkins`,
     URL `http://jenkins:8080/sonarqube-webhook/` (lets Jenkins learn the quality-gate result).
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

## Honest limits

- Not yet run anywhere: the first laptop run may need fixes (plugin versions, SonarQube start-up time).
- If the quality gate step waits until its 10-minute timeout, the webhook in step 4 is missing or wrong.
- The local lab tests are slow on a busy laptop; stop Ollama and Keycloak while the pipeline runs if needed.
