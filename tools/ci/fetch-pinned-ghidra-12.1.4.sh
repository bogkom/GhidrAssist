#!/usr/bin/env bash
# GA-17: fetch ONLY the SHA-256-pinned official Ghidra 12.1.4 PUBLIC archive
# into an isolated GitHub Actions runner directory. Retry bounded transient
# transfer failures (including curl 56 connection resets) without weakening
# the archive identity check.
set -euo pipefail

if [[ "${GITHUB_ACTIONS:-}" != "true" || -z "${RUNNER_TEMP:-}" ||
      -z "${GITHUB_ENV:-}" || $# -ne 0 ]]; then
  echo "GA-17 pinned Ghidra fetch requires isolated GitHub Actions" >&2
  exit 2
fi

url="https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip"
sha="ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db"
zip="${RUNNER_TEMP%/}/ghidra.zip"
root_parent="${RUNNER_TEMP%/}/ghidra"
root="${root_parent}/ghidra_12.1.4_PUBLIC"
partial="${zip}.partial.$$"

case "$zip" in
  "${RUNNER_TEMP%/}/ghidra.zip") ;;
  *) echo "Refusing Ghidra archive outside RUNNER_TEMP" >&2; exit 2 ;;
esac
if [[ -L "$zip" || -L "$root_parent" ]]; then
  echo "Refusing redirected Ghidra CI paths" >&2
  exit 2
fi
if [[ -e "$zip" || -e "$root_parent" ]]; then
  echo "Refusing preexisting Ghidra CI paths" >&2
  exit 2
fi

cleanup() { rm -f -- "$partial"; }
trap cleanup EXIT

# Only archive bytes are shared. Always verify the private copy before extraction.
cached="${RUNNER_TEMP%/}/pinned-ghidra.zip"
if [[ -f "$cached" && ! -L "$cached" ]]; then
  cp -- "$cached" "$partial"
else
  curl -fLsS \
    --retry 5 \
    --retry-all-errors \
    --retry-delay 2 \
    --connect-timeout 20 \
    --max-time 300 \
    -o "$partial" "$url"

fi
printf '%s  %s\n' "$sha" "$partial" | sha256sum -c -
mv -f -- "$partial" "$zip"
if [[ "${SAVE_PINNED_ARCHIVE:-}" == true && ! -e "$cached" && ! -L "$cached" ]]; then
  cp -- "$zip" "$cached"
fi
mkdir -p -- "$root_parent"
unzip -q "$zip" -d "$root_parent"

if [[ ! -d "$root" || -L "$root" ||
      ! -x "$root/support/gradle/gradlew" ]]; then
  echo "Pinned Ghidra archive did not produce expected 12.1.4 layout" >&2
  exit 2
fi

printf 'GHIDRA_INSTALL_DIR=%s\n' "$root" >> "$GITHUB_ENV"
echo "GA-17: pinned Ghidra 12.1.4 PUBLIC fetched and SHA-256 verified"
