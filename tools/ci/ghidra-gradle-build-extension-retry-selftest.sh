#!/usr/bin/env bash
# Deterministic GA-17 CI regression: fake Gradle wrapper, no Maven requests.
set -euo pipefail
if [[ "${GITHUB_ACTIONS:-}" != "true" || -z "${RUNNER_TEMP:-}" ]]; then
  echo "Run the GA-17 retry self-test only in GitHub Actions" >&2
  exit 2
fi
fixture="${RUNNER_TEMP%/}/ghidra/ghidra_12.1.4_PUBLIC"
mkdir -p "$fixture/support/gradle"
printf 'distributionSha256Sum=%s\n' \
  'acd53f1edaf02f1a8ff99879f8a34b302661a057d9b063ae9e35b552f804d20a' \
  > "$fixture/support/gradle/gradle-wrapper.properties"
cat > "$fixture/support/gradle/gradlew" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$*" != "--no-daemon buildExtension" ]]; then exit 41; fi
count="$(cat "$MOCK_COUNT")"
echo "$((count+1))" > "$MOCK_COUNT"
case "$MOCK_MODE" in
  recover) if [[ "$count" -ge 1 ]]; then exit 0; fi ;;
  throttle) ;;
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
printf '#!/usr/bin/env bash\nexit 0\n' > "$stub/sleep"
chmod +x "$stub/sleep"
export PATH="$stub:$PATH"
export MOCK_COUNT="$RUNNER_TEMP/ga17-count.txt"
assert_case() {
  local scenario="$1" expected_status="$2" expected_count="$3"
  export MOCK_MODE="$scenario"
  echo 0 > "$MOCK_COUNT"
  local result=0
  bash tools/ci/ghidra-gradle-build-extension-retry.sh "$fixture" \
    > "$RUNNER_TEMP/ga17-$scenario.log" 2>&1 || result="$?"
  if [[ "$result" != "$expected_status" ||
        "$(cat "$MOCK_COUNT")" != "$expected_count" ]]; then
    cat "$RUNNER_TEMP/ga17-$scenario.log" >&2
    echo "GA-17 $scenario: expected status $expected_status and $expected_count calls, got $result and $(cat "$MOCK_COUNT")" >&2
    exit 1
  fi
}
assert_case recover 0 2
assert_case throttle 1 3
assert_case compile 1 1
assert_case missing 1 1
assert_case mixed 1 1
assert_case test-mixed 1 1
assert_case config-mixed 1 1
assert_case auth-mixed 1 1
assert_case missing-mixed 1 1
assert_case tls-mixed 1 1
# A wrapper without the exact SHA-256 pin must not be executed.
sed -i 's/^distributionSha256Sum=.*/distributionSha256Sum=UNPINNED/' \
  "$fixture/support/gradle/gradle-wrapper.properties"
assert_case recover 2 0
echo "GA-17 bounded dependency-429 retry / negative controls PASS"
