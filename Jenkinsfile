// Sunshine local Jenkins build/test + channel-aware publish.
//
// Channels:
//   - JOB_NAME containing "-stg"  -> stg  (/pkgs/sunshine/stg/commits/<sha7>, stg/latest)
//   - JOB_NAME containing "-prod" -> prod (/pkgs/sunshine/<tag>, latest, versions.json)
//   - otherwise                   -> edge legacy (/pkgs/sunshine/commits/<sha7>, edge/latest)
// Explicit CHANNEL parameter overrides the inference.
//
// Production publish always requires manual Jenkins input approval. Build and
// test stages run before approval. The repo has gtest unit tests built as
// build/tests/test_sunshine.exe (CMake enable_testing() is present but no
// add_test() entries are registered, so ctest would find 0 tests); the binary
// is executed directly, matching the repository's GitHub Windows workflow.
// There are no macOS jobs.
pipeline {
  agent none
  options { timestamps(); disableConcurrentBuilds() }
  triggers { pollSCM('H/2 * * * *') }
  parameters {
    choice(name: 'CHANNEL', choices: ['auto', 'stg', 'prod', 'edge'],
      description: 'Publish channel. auto = infer -stg/-prod from JOB_NAME, otherwise legacy edge.')
  }
  stages {
    stage('Build and test (MSYS2 UCRT64)') {
      agent { label 'windows-msys2' }
      steps {
        checkout scm
        writeFile file: 'ci-build-sunshine.sh', text: '''set -euo pipefail
export MSYSTEM=UCRT64
export PATH="/ucrt64/bin:/usr/bin:/bin:$PATH"
export NSISDIR=/ucrt64/share/nsis
git submodule sync --recursive >/dev/null 2>&1 || true
if [ ! -f third-party/moonlight-common-c/CMakeLists.txt ]; then
  git submodule update --init --recursive --jobs 8
fi
TAG="$(git describe --tags --abbrev=0 2>/dev/null || echo v0.0.0)"
EXACT="$(git describe --tags --exact-match 2>/dev/null || echo)"
DESC="$(git describe --tags --always 2>/dev/null || echo)"
COMMIT="$(git rev-parse HEAD)"
SHORT="$(git rev-parse --short=7 HEAD)"
printf 'TAG=%s\\nEXACT=%s\\nDESC=%s\\nCOMMIT=%s\\nSHORT=%s\\n' "$TAG" "$EXACT" "$DESC" "$COMMIT" "$SHORT" > ci-meta.properties
export BUILD_VERSION="$TAG"
export COMMIT="$COMMIT"
cmake -B build -G Ninja -S . -DCMAKE_BUILD_TYPE=RelWithDebInfo -DBUILD_DOCS=OFF -DSUNSHINE_ASSETS_DIR=assets -DSUNSHINE_PUBLISHER_NAME=LegionGames -DSUNSHINE_PUBLISHER_WEBSITE=https://legiongames.ru -DSUNSHINE_PUBLISHER_ISSUE_URL=https://legiongames.ru
ninja -C build
mkdir -p artifacts
( cd build/tests && ./test_sunshine.exe --gtest_color=yes --gtest_output=xml:../../artifacts/test_results.xml )
cd build
cpack -G NSIS
cpack -G ZIP
mv ./cpack_artifacts/Sunshine.exe ../artifacts/Sunshine-Windows-AMD64-installer.exe
mv ./cpack_artifacts/Sunshine.zip ../artifacts/Sunshine-Windows-AMD64-portable.zip
'''
        bat "C:\\msys64\\usr\\bin\\bash.exe -c \"tr -d '\\r' < ci-build-sunshine.sh > .ci-build.sh && bash -eo pipefail .ci-build.sh\""
        junit testResults: 'artifacts/test_results.xml', allowEmptyResults: true
        archiveArtifacts artifacts: 'artifacts/**, ci-meta.properties', fingerprint: true
        stash name: 'artifacts', includes: 'artifacts/**, ci-meta.properties'
      }
    }
    stage('Publish (channel-aware)') {
      agent { label 'controller' }
      steps {
        checkout scm
        unstash 'artifacts'
        script {
          def meta = readProperties file: 'ci-meta.properties'
          def tag      = (meta.TAG ?: '').trim()
          def exact    = (meta.EXACT ?: '').trim()
          def desc     = (meta.DESC ?: '').trim()
          def sha      = (meta.SHORT ?: '').trim()
          def full     = (meta.COMMIT ?: '').trim()
          if (!sha) { error 'No commit SHA available.' }
          def jobName = (env.JOB_NAME ?: '')
          def inferred = jobName.contains('-stg') ? 'stg' : (jobName.contains('-prod') ? 'prod' : 'edge')
          def channel = (params.CHANNEL && params.CHANNEL != 'auto') ? params.CHANNEL : inferred
          def buildNo = (env.BUILD_NUMBER ?: '0').trim()
          if (channel == 'prod') {
            if (!exact || !exact.startsWith('v')) {
              error "Production publish requires an exact v* tag commit; current exact tag is '${exact}'. Use the promote job for already-built artifacts."
            }
            timeout(time: 72, unit: 'HOURS') {
              input message: "Approve Sunshine PRODUCTION publish ${exact} (commit ${sha}, build ${buildNo}) to /pkgs/sunshine/${exact} + latest?",
                    ok: 'Approve production publish'
            }
            tag = exact
          }
          def verNoV = tag.startsWith('v') ? tag.substring(1) : (tag ?: '0.0.0')
          echo "Publishing Sunshine channel=${channel} tag=${tag} exact=${exact} commit=${sha} build=${buildNo}"
          withEnv([
            "SUNSHINE_CHANNEL=${channel}",
            "SUNSHINE_TAG=${tag}",
            "SUNSHINE_EXACT=${exact}",
            "SUNSHINE_DESC=${desc}",
            "SUNSHINE_COMMIT=${full}",
            "SUNSHINE_SHORT=${sha}",
            "SUNSHINE_BUILD=${buildNo}",
            "SUNSHINE_VERSION=${verNoV}"
          ]) {
            sh '''#!/bin/bash
set -euo pipefail
export TAG="$SUNSHINE_TAG"
export EXACT="$SUNSHINE_EXACT"
export DESC="$SUNSHINE_DESC"
export COMMIT="$SUNSHINE_COMMIT"
export SHORT="$SUNSHINE_SHORT"
export BUILD_NUMBER="$SUNSHINE_BUILD"
case "$SUNSHINE_CHANNEL" in
  stg)
    bash scripts/ci/sunshine_pkgs.sh publish-stg artifacts
    ;;
  edge)
    bash scripts/ci/sunshine_pkgs.sh publish-edge artifacts
    ;;
  prod)
    bash scripts/ci/sunshine_pkgs.sh publish-prod artifacts "$SUNSHINE_TAG" "$SUNSHINE_SHORT" "$SUNSHINE_COMMIT" "$SUNSHINE_DESC" "$SUNSHINE_BUILD"
    ;;
  *)
    echo "unknown channel: $SUNSHINE_CHANNEL" >&2
    exit 2
    ;;
esac
echo "Published channel=${SUNSHINE_CHANNEL} tag=${SUNSHINE_TAG} version=${SUNSHINE_VERSION} commit=${SUNSHINE_SHORT} build=${SUNSHINE_BUILD}"
'''
          }
        }
      }
    }
  }
}
