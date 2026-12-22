// P8 step 3: local Jenkins pipeline. Mirrors .github/workflows/ci.yml and adds SonarQube.
// No deploy step, no cloud credentials. GitHub and SonarQube tokens live only in Jenkins credentials.
pipeline {
  agent any
  options {
    timeout(time: 45, unit: 'MINUTES')
    timestamps()
    disableConcurrentBuilds()
    buildDiscarder(logRotator(numToKeepStr: '20'))
  }
  environment {
    SOC_SECRET_STORE = 'off'
    PYTHONDONTWRITEBYTECODE = '1'
    PIP_DISABLE_PIP_VERSION_CHECK = '1'
  }
  stages {
    stage('Checkout (full history)') {
      steps {
        checkout scm
        // The secret scan reads every commit, so make sure the clone is not shallow.
        sh 'git rev-parse --is-shallow-repository | grep -qx false || git fetch --unshallow'
      }
    }
    stage('Install') {
      steps {
        sh '''
          # 3.12, the version the app ships with. --clear drops a venv left from an older Python.
          python3.12 -m venv --clear .venv-ci
          . .venv-ci/bin/activate
          python -c "import sys; assert sys.version_info[:2] == (3, 12), sys.version; print(sys.version)"
          python -m pip install -q -r requirements.txt -r ci/requirements-ci.txt
        '''
      }
    }
    stage('Secret and large-file scan') {
      steps {
        sh '. .venv-ci/bin/activate && python scripts/prepush_scan.py --no-prompt'
      }
    }
    stage('Tests and coverage') {
      steps {
        sh '''
          . .venv-ci/bin/activate
          rm -rf reports
          python -m pytest -q --junitxml=reports/junit.xml \
            --cov --cov-config=ci/coveragerc --cov-report=xml:reports/coverage.xml
        '''
      }
      post {
        always { junit allowEmptyResults: false, testResults: 'reports/junit.xml' }
      }
    }
    stage('SonarQube analysis') {
      steps {
        withSonarQubeEnv('soc-sonarqube') {
          sh 'sonar-scanner -Dsonar.projectVersion=${GIT_COMMIT}'
        }
      }
    }
    stage('Quality gate') {
      steps {
        timeout(time: 10, unit: 'MINUTES') {
          waitForQualityGate abortPipeline: true
        }
      }
    }
  }
  post {
    always { archiveArtifacts artifacts: 'reports/coverage.xml', allowEmptyArchive: true }
  }
}
