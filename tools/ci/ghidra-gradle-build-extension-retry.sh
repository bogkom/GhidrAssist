#!/usr/bin/env bash
# GA-17: retry ONLY bounded transient dependency-resolution failures in an
# isolated, pinned Ghidra 12.1.4 PUBLIC GitHub Actions build. This includes
# explicit Maven Central HTTP 429 and a repository-wide "not found" collapse
# affecting many pinned coordinates at once. A compile, test, configuration,
# real missing dependency, authentication or integrity error remains immediate.
# Invoke after ghidra-gradle-ci-network.sh (which validates the wrapper pin).
set -euo pipefail
if [[ "${GITHUB_ACTIONS:-}" != "true" || -z "${RUNNER_TEMP:-}" || $# -ne 1 ]]; then
  echo "GA-17 retry requires isolated GitHub Actions and one Ghidra root" >&2
  exit 2
fi
root="${1%/}"
if [[ "$root" != "${RUNNER_TEMP%/}/ghidra/ghidra_12.1.4_PUBLIC" ||
      ! -d "$root" || -L "$root" || -L "$root/support" ||
      -L "$root/support/gradle" ]]; then
  echo "Refusing an unpinned or redirected Ghidra installation" >&2
  exit 2
fi
wrapper="$root/support/gradle/gradlew"
props="$root/support/gradle/gradle-wrapper.properties"
pin="acd53f1edaf02f1a8ff99879f8a34b302661a057d9b063ae9e35b552f804d20a"
canonical_url_escaped='distributionUrl=https\://services.gradle.org/distributions/gradle-9.7.1-bin.zip'
canonical_url_plain='distributionUrl=https://services.gradle.org/distributions/gradle-9.7.1-bin.zip'
if [[ ! -f "$wrapper" || ! -x "$wrapper" || -L "$wrapper" ||
      ! -f "$props" || -L "$props" ]]; then
  echo "Unpinned or missing isolated Gradle wrapper" >&2
  exit 2
fi

# This helper is intentionally downstream of ghidra-gradle-ci-network.sh.
# Re-attest the exact prepared wrapper policy here so a future workflow cannot
# accidentally skip bootstrap, retain an ambiguous duplicate property, or
# substitute another Gradle distribution while still receiving retry behavior.
if [[ "$(grep -c '^distributionUrl=' "$props" || true)" != "1" ]]; then
  echo "Ambiguous or missing Gradle distribution URL" >&2
  exit 2
fi
url="$(grep '^distributionUrl=' "$props")"
if [[ "$url" != "$canonical_url_escaped" && "$url" != "$canonical_url_plain" ]]; then
  echo "Unexpected Ghidra 12.1.4 Gradle distribution" >&2
  exit 2
fi
if [[ "$(grep -c '^distributionSha256Sum=' "$props" || true)" != "1" ]] ||
      ! grep -Fxq "distributionSha256Sum=$pin" "$props"; then
  echo "Ambiguous or unpinned Gradle distribution checksum" >&2
  exit 2
fi
for expected in     'networkTimeout=120000'     'retries=2'     'retryBackOffMs=1000'; do
  key="${expected%%=*}"
  if [[ "$(grep -c "^${key}=" "$props" || true)" != "1" ]] ||
        ! grep -Fxq "$expected" "$props"; then
    echo "Missing, ambiguous or unexpected prepared Gradle network policy: $key" >&2
    exit 2
  fi
done
log="$(mktemp "${RUNNER_TEMP%/}/ghidrassist-ga17-gradle.XXXXXXXX")"
trap 'rm -f -- "$log"' EXIT
# Parallel pull-request workflows often hit the same Maven throttle and,
# without a per-run offset, retry at 15/30/60 seconds in lockstep. Derive a
# small deterministic jitter from GitHub's immutable run identity so sibling
# workflow runs spread their retries without introducing untestable randomness.
run_id="${GITHUB_RUN_ID:-0}"
run_attempt="${GITHUB_RUN_ATTEMPT:-1}"
[[ "$run_id" =~ ^[0-9]+$ ]] || run_id=0
[[ "$run_attempt" =~ ^[0-9]+$ ]] || run_attempt=1
retry_seed=$(( (run_id % 1000003) + (run_attempt % 1000) * 37 ))

# Pull requests can fan out into 40-50+ independent extension builds. One
# minute was too narrow in practice and still produced Maven Central retry
# herds. Spread the initial fan-out over a bounded three-minute window.
# Sequential GitHub run IDs advance by 73 modulo 181, so neighboring workflow
# runs are deliberately far apart instead of clustering in adjacent seconds.
if [[ "${GITHUB_EVENT_NAME:-}" == "pull_request" ]]; then
  initial_stagger="$(( (retry_seed * 73 + 19) % 181 ))"
  if ((initial_stagger>0)); then
    echo "GA-17: pull-request Gradle fan-out stagger ${initial_stagger}s" >&2
    sleep "$initial_stagger"
  fi
fi

max_attempts=5
for attempt in $(seq 1 "$max_attempts"); do
  : > "$log"
  echo "GA-17: isolated pinned Gradle buildExtension attempt $attempt/$max_attempts"
  if "$wrapper" --no-daemon buildExtension 2>&1 | tee "$log"; then
    exit 0
  fi
  # Retry only a dependency-resolution transient. Besides an explicit 429,
  # GitHub-hosted runners have occasionally reported many unrelated, known
  # Maven Central artifacts as "Could not find" in one resolution pass without
  # exposing the upstream HTTP status. Four or more distinct missing
  # coordinates in the same runtimeClasspath/dependency failure are treated as
  # a repository-wide transient; one/few missing coordinates remain a genuine
  # configuration/dependency failure and are never retried.
  hard_non_transient='(^|[[:space:]])error:|Compilation failed|Execution failed for task|There were failing tests|Tests failed|Task .* not found|Could not find method|Could not get unknown property|A problem occurred evaluating|Could not compile (build|settings) file|Received status code (400|401|403|404|405|409|410|422) from server|HTTP response code (400|401|403|404|405|409|410|422)|PKIX path building failed|SSLHandshakeException'
  resolution_context=false
  grep -Eq 'Could not resolve all files for configuration|Could not determine the dependencies of task' "$log" &&
    resolution_context=true
  explicit_429=false
  grep -Eq 'Received status code 429 from server|HTTP response code 429' "$log" &&
    explicit_429=true
  missing_count="$(grep -Ec 'Could not find [[:alnum:]_.-]+:[[:alnum:]_.-]+:[[:alnum:]_.+-]+' "$log" || true)"
  mass_missing=false
  if [[ "$missing_count" =~ ^[0-9]+$ ]] && ((missing_count>=4)); then
    mass_missing=true
  fi
  if [[ "$resolution_context" != true ]] ||
      grep -Eq "$hard_non_transient" "$log" ||
      { [[ "$explicit_429" != true ]] && [[ "$mass_missing" != true ]]; } ||
      { ((missing_count>0 && missing_count<4)); }; then
    echo "GA-17: build failed outside bounded dependency transient policy; no retry" >&2
    exit 1
  fi
  if ((attempt==max_attempts)); then
    echo "GA-17: dependency transient persisted after $max_attempts bounded attempts" >&2
    exit 1
  fi
  if [[ "$explicit_429" == true ]]; then
    echo "GA-17: confirmed transient dependency HTTP 429; retrying same pinned build" >&2
  else
    echo "GA-17: confirmed repository-wide dependency miss ($missing_count coordinates); retrying same pinned build" >&2
  fi
  # Real network backoff only after a confirmed dependency transient. Keep the
  # exponential base, then add a small run-scoped deterministic offset so
  # dozens of sibling workflows do not form a synchronized retry herd.
  # Four sleeps before the fifth attempt are bounded to 15/30/60/120 + 0..14s.
  base_delay="$((15 << (attempt-1)))"
  jitter="$(( (retry_seed + attempt * 7) % 15 ))"
  delay="$((base_delay + jitter))"
  echo "GA-17: dependency-429 cool-down ${delay}s (base=${base_delay}s jitter=${jitter}s)" >&2
  sleep "$delay"
done
exit 1
