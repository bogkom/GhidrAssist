#!/usr/bin/env bash
# GA-17: retry ONLY transient Maven Central HTTP 429 resolution failures in
# an isolated, pinned Ghidra 12.1.4 PUBLIC GitHub Actions build. A compile,
# test, configuration or integrity error must keep its original failure.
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
if [[ ! -f "$wrapper" || ! -x "$wrapper" || -L "$wrapper" ||
      ! -f "$props" || -L "$props" ]] ||
      ! grep -Fxq "distributionSha256Sum=$pin" "$props"; then
  echo "Unpinned or missing isolated Gradle wrapper" >&2
  exit 2
fi
log="$(mktemp "${RUNNER_TEMP%/}/ghidrassist-ga17-gradle.XXXXXXXX")"
trap 'rm -f -- "$log"' EXIT
for attempt in 1 2 3; do
  : > "$log"
  echo "GA-17: isolated pinned Gradle buildExtension attempt $attempt/3"
  if "$wrapper" --no-daemon buildExtension 2>&1 | tee "$log"; then
    exit 0
  fi
  # Do NOT hide Java compilation errors, test failures, arbitrary repository
  # omissions or authentication errors behind a success-shaped retry.
  if ! grep -Eq 'Received status code 429 from server|HTTP response code 429' "$log" ||
      ! grep -Eq 'Could not resolve all files for configuration|Could not determine the dependencies of task' "$log" ||
      grep -Eq '(^|[[:space:]])error:|Compilation failed|Execution failed for task.*compile' "$log"; then
    echo "GA-17: build failed for reasons other than isolated dependency HTTP 429; no retry" >&2
    exit 1
  fi
  if ((attempt==3)); then
    echo "GA-17: dependency HTTP 429 persisted after three bounded attempts" >&2
    exit 1
  fi
  echo "GA-17: confirmed transient dependency HTTP 429; retrying same pinned build" >&2
  # Real network backoff only on an explicit dependency 429; a test harness
  # stubs sleep via PATH so deterministic tests do not wait or use the network.
  sleep "$((attempt*12))"
done
exit 1
