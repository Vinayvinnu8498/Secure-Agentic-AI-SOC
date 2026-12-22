# P8 step 3: this project's own Jenkins (not the owner's older Jenkins volumes).
FROM jenkins/jenkins:2.580.3-lts-jdk21

USER root
# Python for the test suite, git for checkout, curl/unzip for the scanner download.
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv python3-pip git curl unzip ca-certificates \
 && rm -rf /var/lib/apt/lists/*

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
