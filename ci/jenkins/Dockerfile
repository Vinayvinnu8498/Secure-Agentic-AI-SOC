# P8 step 3: this project's own Jenkins (not the owner's older Jenkins volumes).
# Python 3.12 comes from the official image built on the same Debian (trixie) as this Jenkins image, so CI tests
# the same minor version the app ships with (app image and GitHub CI: 3.12). Debian trixie's own python3 is 3.13.
FROM python:3.12-slim-trixie AS py312

FROM jenkins/jenkins:2.580.3-lts-jdk21

USER root
# git for checkout, curl/unzip for the scanner download. Debian's python3 is installed only for the shared
# libraries Python needs (ssl, sqlite, ffi, ...); the pipeline never uses it.
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 git curl unzip ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Python 3.12 into /usr/local (merges with Jenkins' own /usr/local/bin scripts; no names overlap).
COPY --from=py312 /usr/local/ /usr/local/
RUN ldconfig \
 && python3.12 -c "import ssl, sqlite3, ctypes, lzma, bz2, zlib, uuid, ensurepip, venv, sys; assert sys.version_info[:2] == (3, 12); print(sys.version)" \
 && python3.12 -m venv /tmp/venv-check && rm -rf /tmp/venv-check

# SonarScanner CLI, pinned; the published SHA-256 is checked before unpacking.
ARG SCANNER_VERSION=8.5.0.16571
RUN curl -fsSLo /tmp/scanner.zip \
      "https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-${SCANNER_VERSION}-linux-x64.zip" \
 && curl -fsSLo /tmp/scanner.zip.sha256 \
      "https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-${SCANNER_VERSION}-linux-x64.zip.sha256" \
 && expected="$(cut -d' ' -f1 /tmp/scanner.zip.sha256 | tr -d '\r\n')" \
 && test "${#expected}" -eq 64 \
 && echo "${expected}  /tmp/scanner.zip" | sha256sum -c - \
 && unzip -q /tmp/scanner.zip -d /opt \
 && ln -s /opt/sonar-scanner-${SCANNER_VERSION}-linux-x64/bin/sonar-scanner /usr/local/bin/sonar-scanner \
 && rm -f /tmp/scanner.zip /tmp/scanner.zip.sha256

USER jenkins
COPY --chown=jenkins:jenkins plugins.txt /usr/share/jenkins/ref/plugins.txt
RUN jenkins-plugin-cli --plugin-file /usr/share/jenkins/ref/plugins.txt
COPY --chown=jenkins:jenkins casc.yaml /usr/share/jenkins/ref/casc.yaml

# Configuration as Code instead of the setup wizard.
ENV JAVA_OPTS="-Djenkins.install.runSetupWizard=false" \
    CASC_JENKINS_CONFIG=/usr/share/jenkins/ref/casc.yaml
