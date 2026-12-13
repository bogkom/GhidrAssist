#!/usr/bin/env bash
# Deterministic GA-17 CI regression: fake Gradle wrapper, no Maven requests.
set -euo pipefail
if [[ "${GITHUB_ACTIONS:-}" != "true" || -z "${RUNNER_TEMP:-}" ]]; then
  echo "Run the GA-17 retry self-test only in GitHub Actions" >&2
  exit 2
fi
fixture="${RUNNER_TEMP%/}/ghidra/ghidra_12.1.4_PUBLIC"
mkdir -p "$fixture/support/gradle"
cat > "$fixture/support/gradle/gradle-wrapper.properties" <<'PROPS'
distributionUrl=https\://services.gradle.org/distributions/gradle-9.7.1-bin.zip
distributionSha256Sum=acd53f1edaf02f1a8ff99879f8a34b302661a057d9b063ae9e35b552f804d20a
networkTimeout=120000
retries=2
retryBackOffMs=1000
PROPS
cat > "$fixture/support/gradle/gradlew" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" != "--no-daemon buildExtension" ]]; then exit 41; fi
count="$(cat "$MOCK_COUNT")"
echo "$((count+1))" > "$MOCK_COUNT"
case "$MOCK_MODE" in
  recover) if [[ "$count" -ge 1 ]]; then exit 0; fi ;;
  recover-late) if [[ "$count" -ge 3 ]]; then exit 0; fi ;;
  recover-fifth) if [[ "$count" -ge 4 ]]; then exit 0; fi ;;
  throttle) ;;
  mass-missing-recover)
    if [[ "$count" -ge 1 ]]; then exit 0; fi
    echo "Could not determine the dependencies of task ':buildModuleHelp'."
    echo "Could not resolve all files for configuration ':runtimeClasspath'."
    echo "Could not find com.fasterxml.jackson.core:jackson-databind:2.15.0."
    echo "Could not find io.reactivex.rxjava3:rxjava:3.1.9."
    echo "Could not find org.apache.lucene:lucene-core:9.11.1."
    echo "Could not find org.apache.pdfbox:pdfbox:3.0.8."
    exit 42 ;;
  mass-missing)
    echo "Could not determine the dependencies of task ':buildModuleHelp'."
    echo "Could not resolve all files for configuration ':runtimeClasspath'."
    echo "Could not find com.fasterxml.jackson.core:jackson-databind:2.15.0."
    echo "Could not find io.reactivex.rxjava3:rxjava:3.1.9."
    echo "Could not find org.apache.lucene:lucene-core:9.11.1."
    echo "Could not find org.apache.pdfbox:pdfbox:3.0.8."
    exit 43 ;;
  mass-missing-compile)
    echo "Could not resolve all files for configuration ':runtimeClasspath'."
    echo "Could not find com.fasterxml.jackson.core:jackson-databind:2.15.0."
    echo "Could not find io.reactivex.rxjava3:rxjava:3.1.9."
    echo "Could not find org.apache.lucene:lucene-core:9.11.1."
    echo "Could not find org.apache.pdfbox:pdfbox:3.0.8."
    echo 'Source.java:1: error: cannot find symbol'
    exit 44 ;;
  compile)
    echo 'Source.java:1: error: cannot find symbol'
    exit 31 ;;
  missing)
    echo "Could not find com.example:wrong:0.0.0."
    exit 32 ;;
  mixed)
    echo "Could not resolve all files for configuration ':runtimeClasspath'."
    echo "Received status code 429 from server: Too Many Requests"
    echo 'Source.java:1: error: cannot find symbol'
    exit 34 ;;
  test-mixed)
    echo "Could not resolve all files for configuration ':runtimeClasspath'."
    echo "Received status code 429 from server: Too Many Requests"
    echo "Execution failed for task ':test'."
    echo "There were failing tests."
    exit 35 ;;
  config-mixed)
    echo "Could not determine the dependencies of task ':buildModuleHelp'."
    echo "HTTP response code 429"
    echo "A problem occurred evaluating root project 'GhidrAssist'."
    echo "Could not find method bogus() for arguments [] on root project."
    exit 36 ;;
  auth-mixed)
    echo "Could not resolve all files for configuration ':runtimeClasspath'."
    echo "Received status code 429 from server: Too Many Requests"
    echo "Received status code 401 from server: Unauthorized"
    exit 37 ;;
  missing-mixed)
    echo "Could not resolve all files for configuration ':runtimeClasspath'."
    echo "Received status code 429 from server: Too Many Requests"
    echo "Could not find com.example:wrong:0.0.0."
    exit 38 ;;
  tls-mixed)
    echo "Could not resolve all files for configuration ':runtimeClasspath'."
    echo "Received status code 429 from server: Too Many Requests"
    echo "javax.net.ssl.SSLHandshakeException: PKIX path building failed"
    exit 39 ;;
  *) exit 40 ;;
esac
echo "Could not resolve all files for configuration ':runtimeClasspath'."
echo "Received status code 429 from server: Too Many Requests"
exit 33
MOCK
chmod +x "$fixture/support/gradle/gradlew"
stub="$RUNNER_TEMP/ga17-stub-bin"
mkdir -p "$stub"
cat > "$stub/sleep" <<'SLEEP'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$1" >> "$MOCK_SLEEP_LOG"
exit 0
SLEEP
chmod +x "$stub/sleep"
export PATH="$stub:$PATH"
export MOCK_COUNT="$RUNNER_TEMP/ga17-count.txt"
export MOCK_SLEEP_LOG="$RUNNER_TEMP/ga17-sleeps.txt"
# Freeze GitHub run identity so retry jitter is deterministic in this
# no-network regression. Seed: 1000 + 1*37 = 1037.
export GITHUB_RUN_ID=1000
export GITHUB_RUN_ATTEMPT=1
export GITHUB_EVENT_NAME=workflow_dispatch
assert_case() {
  local scenario="$1" expected_status="$2" expected_count="$3" expected_sleeps="$4"
  export MOCK_MODE="$scenario"
  echo 0 > "$MOCK_COUNT"
  : > "$MOCK_SLEEP_LOG"
  local result=0
  bash tools/ci/ghidra-gradle-build-extension-retry.sh "$fixture" \
    > "$RUNNER_TEMP/ga17-$scenario.log" 2>&1 || result="$?"
  local actual_sleeps
  actual_sleeps="$(paste -sd' ' "$MOCK_SLEEP_LOG")"
  if [[ "$result" != "$expected_status" ||
        "$(cat "$MOCK_COUNT")" != "$expected_count" ||
        "$actual_sleeps" != "$expected_sleeps" ]]; then
    cat "$RUNNER_TEMP/ga17-$scenario.log" >&2
    echo "GA-17 $scenario: expected status=$expected_status calls=$expected_count sleeps='$expected_sleeps'; got status=$result calls=$(cat "$MOCK_COUNT") sleeps='$actual_sleeps'" >&2
    exit 1
  fi
}
assert_case recover 0 2 "39"
assert_case recover-late 0 4 "39 61 128"
assert_case recover-fifth 0 5 "39 61 128 240"
assert_case throttle 1 5 "39 61 128 240"
assert_case mass-missing-recover 0 2 "39"
assert_case mass-missing 1 5 "39 61 128 240"

# Adjacent workflow-run IDs must not retry in lockstep. With run 1001 the
# first retry shifts by one second while product/error classification is equal.
export GITHUB_RUN_ID=1001
assert_case recover 0 2 "40"
export GITHUB_RUN_ID=1000

# Only pull_request fan-out is staggered. The stagger is deterministic,
# bounded to 0..900 seconds and deliberately separates adjacent run IDs.
# It precedes even a non-transient build; no retry sleep is added after failure.
export GITHUB_EVENT_NAME=pull_request
assert_case compile 1 1 "386"
export GITHUB_RUN_ID=1001
assert_case compile 1 1 "753"
export GITHUB_RUN_ID=1000
export GITHUB_EVENT_NAME=workflow_dispatch

assert_case compile 1 1 ""
assert_case mass-missing-compile 1 1 ""
assert_case missing 1 1 ""
assert_case mixed 1 1 ""
assert_case test-mixed 1 1 ""
assert_case config-mixed 1 1 ""
assert_case auth-mixed 1 1 ""
assert_case missing-mixed 1 1 ""
assert_case tls-mixed 1 1 ""
props="$fixture/support/gradle/gradle-wrapper.properties"
restore_props() {
  cat > "$props" <<'PROPS'
distributionUrl=https\://services.gradle.org/distributions/gradle-9.7.1-bin.zip
distributionSha256Sum=acd53f1edaf02f1a8ff99879f8a34b302661a057d9b063ae9e35b552f804d20a
networkTimeout=120000
retries=2
retryBackOffMs=1000
PROPS
}

# The retry helper independently re-attests the prepared wrapper policy.
# Missing/wrong/duplicated values must fail before invoking Gradle or sleeping.
sed -i 's/^distributionSha256Sum=.*/distributionSha256Sum=UNPINNED/' "$props"
assert_case recover 2 0 ""
restore_props
printf 'distributionSha256Sum=%s\n' \
  'acd53f1edaf02f1a8ff99879f8a34b302661a057d9b063ae9e35b552f804d20a' >> "$props"
assert_case recover 2 0 ""

restore_props
printf 'distributionUrl=https://services.gradle.org/distributions/gradle-9.7.1-bin.zip\n' >> "$props"
assert_case recover 2 0 ""
restore_props
sed -i 's/gradle-9.7.1-bin.zip/gradle-9.8.0-bin.zip/' "$props"
assert_case recover 2 0 ""

for mutation in timeout retries backoff; do
  restore_props
  case "$mutation" in
    timeout) sed -i 's/^networkTimeout=.*/networkTimeout=10000/' "$props" ;;
    retries) sed -i 's/^retries=.*/retries=0/' "$props" ;;
    backoff) sed -i 's/^retryBackOffMs=.*/retryBackOffMs=500/' "$props" ;;
  esac
  assert_case recover 2 0 ""
done

restore_props
printf 'networkTimeout=120000\n' >> "$props"
assert_case recover 2 0 ""
restore_props
printf 'retries=2\n' >> "$props"
assert_case recover 2 0 ""
restore_props
printf 'retryBackOffMs=1000\n' >> "$props"
assert_case recover 2 0 ""

# Current extension dependencies are all pinned Maven Central artifacts.
# Match executable Gradle statements only. Do NOT strip // comments with sed:
# the canonical HTTPS URL itself contains // and would be truncated.
if grep -Eq '^[[:space:]]*mavenCentral[[:space:]]*\(' build.gradle ||
     [[ "$(grep -Ec "^[[:space:]]*url[[:space:]]*=[[:space:]]*uri\('https://repo1\.maven\.org/maven2'\)[[:space:]]*$" build.gradle)" != "1" ]] ||
     grep -Eq "^[[:space:]]*url[[:space:]]*=.*jitpack\.io|^[[:space:]]*maven[[:space:]]*\{[^#]*jitpack\.io" build.gradle; then
  echo "GA-17 resolver policy: expected direct repo1 Maven Central only" >&2
  exit 1
fi

echo "GA-17 bounded dependency-transient retry / prepared-wrapper attestation PASS"
