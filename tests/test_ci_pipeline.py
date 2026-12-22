"""P8 step 3: the local Jenkins + SonarQube pipeline keeps its safety rules.

Jenkins and SonarQube are not run here; the owner's laptop is the real check (docs/P8_CI.md).
"""

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
JENKINSFILE = (ROOT / "Jenkinsfile").read_text(encoding="utf-8")
DOCKERFILE = (ROOT / "ci" / "jenkins" / "Dockerfile").read_text(encoding="utf-8")
CASC = (ROOT / "ci" / "jenkins" / "casc.yaml").read_text(encoding="utf-8")
COMPOSE = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
SONAR = (ROOT / "sonar-project.properties").read_text(encoding="utf-8")
CI_SERVICES = COMPOSE.split("\n  jenkins:\n")[1].split("\nvolumes:")[0]

sys.path.insert(0, str(ROOT / "scripts"))
import ci_lab  # noqa: E402


def test_pipeline_runs_the_same_gates_as_github_ci_plus_sonarqube():
    stages = re.findall(r"stage\('([^']+)'\)", JENKINSFILE)
    assert stages == ["Checkout (full history)", "Install", "Secret and large-file scan",
                      "Tests and coverage", "SonarQube analysis", "Quality gate"]
    assert "prepush_scan.py --no-prompt" in JENKINSFILE
    assert "--junitxml=reports/junit.xml" in JENKINSFILE and "--cov-report=xml:reports/coverage.xml" in JENKINSFILE
    assert "waitForQualityGate abortPipeline: true" in JENKINSFILE
    assert "SOC_SECRET_STORE = 'off'" in JENKINSFILE
    assert "git fetch --unshallow" in JENKINSFILE                 # full history for the secret scan


def test_no_secrets_or_deploy_in_the_pipeline_files():
    for text in (JENKINSFILE, CASC, DOCKERFILE, SONAR):
        assert not re.search(r"(ghp_|github_pat_|squ_|sqa_)[A-Za-z0-9]", text)
        assert "sonar.login" not in text and "sonar.token=" not in text
    assert "deploy" not in JENKINSFILE.lower().replace("no deploy step", "")
    assert '"${JENKINS_ADMIN_PASSWORD}"' in CASC                   # from .env.ci, never in the file
    assert "credentials('github-read')" in CASC and 'credentialsId: "sonar-token"' in CASC


def test_jenkins_image_is_pinned_and_checks_the_scanner_download():
    assert re.search(r"^FROM jenkins/jenkins:\d+\.\d+\.\d+-lts-jdk21$", DOCKERFILE, re.M)
    assert "ARG SCANNER_VERSION=8.5.0.16571" in DOCKERFILE
    assert "sha256sum -c -" in DOCKERFILE and 'test "${#expected}" -eq 64' in DOCKERFILE
    assert "runSetupWizard=false" in DOCKERFILE
    assert "allowsSignup: false" in CASC and "allowAnonymousRead: false" in CASC


def test_ci_tests_the_python_version_the_app_ships_with():
    # Found in Jenkins build #3 (2026-12-22): Debian trixie's python3 is 3.13; the app image and GitHub CI use 3.12.
    app_from = re.search(r"^FROM python:(\d+\.\d+)-", (ROOT / "Dockerfile").read_text(encoding="utf-8"), re.M)
    ci_from = re.search(r"^FROM python:(\d+\.\d+)-slim-trixie AS py312$", DOCKERFILE, re.M)
    assert app_from and ci_from and app_from.group(1) == ci_from.group(1) == "3.12"
    assert "COPY --from=py312 /usr/local/ /usr/local/" in DOCKERFILE
    assert "python3.12 -m venv --clear .venv-ci" in JENKINSFILE
    assert "sys.version_info[:2] == (3, 12)" in JENKINSFILE
    assert "python3 -m venv" not in JENKINSFILE


def test_ci_services_are_opt_in_local_and_separate_from_old_data():
    assert CI_SERVICES.count('profiles: ["ci"]') == 2
    assert re.search(r"image: sonarqube:\d+\.\d+\.\d+\.\d+-community", CI_SERVICES)
    ports = re.findall(r'-\s*"([^"]+)"', CI_SERVICES)
    assert ports == ["127.0.0.1:8090:8080", "127.0.0.1:9000:9000"]
    assert "docker.sock" not in COMPOSE                            # Jenkins never controls the host's Docker
    assert "env_file: .env.ci" in CI_SERVICES and ".env.docker" not in CI_SERVICES
    assert "- soc_jenkins_home:/var/jenkins_home" in CI_SERVICES
    assert "- soc_sonar_data:/opt/sonarqube/data" in CI_SERVICES
    assert not re.search(r"^\s+- (jenkins_home|jenkins_data|sonar_data):", CI_SERVICES, re.M)
    assert "external: true" not in COMPOSE


def test_reports_and_ci_env_stay_out_of_git_and_the_image():
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert "reports/" in gitignore and ".env.*" in gitignore and ".coverage" in gitignore
    for entry in ("ci", "reports", ".coverage", "Jenkinsfile", ".env.*"):
        assert entry in dockerignore


def test_sonar_analyses_the_application_not_tests_or_data():
    assert "sonar.projectKey=secure-agentic-ai-soc" in SONAR
    excluded = SONAR.split("sonar.exclusions=")[1].splitlines()[0]
    for part in ("tests/**", "evaluations/**", "Data/**", "lab_collections/**", ".venv*/**"):
        assert part in excluded
    assert (ROOT / "ci" / "requirements-ci.txt").read_text().strip() == "pytest-cov==7.1.0"


def test_init_env_asks_twice_hides_the_password_and_never_overwrites(tmp_path, capsys):
    answers = iter(["correct horse battery", "correct horse battery"])
    target = tmp_path / ".env.ci"
    message = ci_lab.init_env(target, ask=lambda prompt: next(answers))
    assert "correct horse" not in message
    assert "JENKINS_ADMIN_PASSWORD=correct horse battery" in target.read_text()
    assert "unchanged" in ci_lab.init_env(target, ask=lambda p: "x")


@pytest.mark.parametrize("pair", [("short", "short"), ("long enough one", "different one!"), ("has $ dollar sign", "has $ dollar sign")])
def test_init_env_refuses_bad_passwords_and_writes_nothing(tmp_path, pair):
    answers = iter(pair)
    target = tmp_path / ".env.ci"
    with pytest.raises(SystemExit):
        ci_lab.init_env(target, ask=lambda prompt: next(answers))
    assert not target.exists()
