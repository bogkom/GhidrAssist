#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
helper="$root/tools/ci/fetch-pinned-ghidra-12.1.4.sh"
url="https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip"
sha="ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db"

bash -n "$helper"
grep -Fq -- '--retry-all-errors' "$helper"
grep -Fq -- '--retry 5' "$helper"
grep -Fq -- '--retry-delay 2' "$helper"
grep -Fq -- '--connect-timeout 20' "$helper"
grep -Fq -- '--max-time 300' "$helper"
grep -Fq "$url" "$helper"
grep -Fq "$sha" "$helper"

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
fake="$tmp/fakebin"
mkdir -p "$fake"

cat > "$fake/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$@" > "$RUNNER_TEMP/curl.args"
out=""
prev=""
for arg in "$@"; do
  if [[ "$prev" == "-o" ]]; then out="$arg"; fi
  prev="$arg"
done
[[ -n "$out" ]]
printf 'synthetic pinned archive bytes' > "$out"
EOF

cat > "$fake/sha256sum" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "${1:-}" == "-c" && "${2:-}" == "-" ]]
IFS= read -r line
[[ "$(cat "${line#*  }")" == "synthetic pinned archive bytes" ]]
case "$line" in
  "ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db  "*"/ghidra.zip.partial."*) ;;
  *) echo "unexpected SHA receipt: $line" >&2; exit 1 ;;
esac
EOF

cat > "$fake/unzip" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
dest=""
prev=""
for arg in "$@"; do
  if [[ "$prev" == "-d" ]]; then dest="$arg"; fi
  prev="$arg"
done
[[ -n "$dest" ]]
mkdir -p "$dest/ghidra_12.1.4_PUBLIC/support/gradle"
printf '#!/usr/bin/env bash\nexit 0\n' > "$dest/ghidra_12.1.4_PUBLIC/support/gradle/gradlew"
chmod +x "$dest/ghidra_12.1.4_PUBLIC/support/gradle/gradlew"
EOF
chmod +x "$fake/curl" "$fake/sha256sum" "$fake/unzip"

run="$tmp/run-success"
mkdir -p "$run"
envfile="$run/github-env"
: > "$envfile"
SAVE_PINNED_ARCHIVE=true PATH="$fake:$PATH" GITHUB_ACTIONS=true RUNNER_TEMP="$run" GITHUB_ENV="$envfile" bash "$helper"

grep -Fxq -- '--retry-all-errors' "$run/curl.args"
grep -Fxq -- '--retry' "$run/curl.args"
grep -Fxq -- '5' "$run/curl.args"
grep -Fxq -- '--retry-delay' "$run/curl.args"
grep -Fxq -- '2' "$run/curl.args"
grep -Fxq -- "$url" "$run/curl.args"
grep -Fxq "GHIDRA_INSTALL_DIR=$run/ghidra/ghidra_12.1.4_PUBLIC" "$envfile"
test -x "$run/ghidra/ghidra_12.1.4_PUBLIC/support/gradle/gradlew"
test -f "$run/ghidra.zip"
if find "$run" -maxdepth 1 -name 'ghidra.zip.partial.*' | grep -q .; then
  echo "partial archive leaked after successful fetch" >&2
  exit 1
fi

set +e
GITHUB_ACTIONS=false RUNNER_TEMP="$tmp/no-actions" GITHUB_ENV="$tmp/no-actions-env" bash "$helper" >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" -eq 2 ]]

failfake="$tmp/failbin"
mkdir -p "$failfake"
cat > "$failfake/curl" <<'EOF'
#!/usr/bin/env bash
exit 56
EOF
chmod +x "$failfake/curl"
failrun="$tmp/run-fail"
mkdir -p "$failrun"
failenv="$failrun/github-env"
: > "$failenv"
set +e
PATH="$failfake:$PATH" GITHUB_ACTIONS=true RUNNER_TEMP="$failrun" GITHUB_ENV="$failenv" bash "$helper" >/dev/null 2>&1
rc=$?
set -e
[[ "$rc" -eq 56 ]]
[[ ! -s "$failenv" ]]
[[ ! -e "$failrun/ghidra.zip" ]]
[[ ! -e "$failrun/ghidra" ]]
if find "$failrun" -maxdepth 1 -name 'ghidra.zip.partial.*' | grep -q .; then
  echo "partial archive leaked after failed fetch" >&2
  exit 1
fi

hit="$tmp/hit"
mkdir "$hit"
cp "$run/pinned-ghidra.zip" "$hit/"
PATH="$failfake:$fake:$PATH" GITHUB_ACTIONS=true RUNNER_TEMP="$hit" GITHUB_ENV="$hit/env" bash "$helper"
cmp "$hit/ghidra.zip" "$run/ghidra.zip"
bad="$tmp/bad"
mkdir "$bad"
echo corrupt > "$bad/pinned-ghidra.zip"
if PATH="$fake:$PATH" GITHUB_ACTIONS=true RUNNER_TEMP="$bad" GITHUB_ENV="$bad/env" bash "$helper"; then
  exit 1
fi
[[ ! -e "$bad/ghidra" && ! -s "$bad/env" ]]
echo "fetch-pinned-ghidra-12.1.4-selftest OK"
