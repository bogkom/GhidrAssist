#!/usr/bin/env python3
"""GA-17 repository-wide immutable provenance contract for workflow uses: references."""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

WORKFLOW_DIR = Path(".github/workflows")
MIN_WORKFLOWS = 121
USES_RE = re.compile(r"\buses:\s*([^\s#]+)")
FULL_GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DOCKER_DIGEST_RE = re.compile(r"^docker://[^@\s]+@sha256:[0-9a-f]{64}$")


def classify_use(target: str) -> str:
    if target.startswith("./"):
        return "local"

    if target.startswith("docker://"):
        if not DOCKER_DIGEST_RE.fullmatch(target):
            raise ValueError("docker uses: reference must use an immutable sha256 digest")
        return "docker"

    repository, separator, ref = target.rpartition("@")
    if not separator or "/" not in repository:
        raise ValueError("external uses: reference must be owner/repository[/path]@<40-hex-sha>")
    if not FULL_GIT_SHA_RE.fullmatch(ref):
        raise ValueError("external uses: reference must be pinned to a full 40-hex commit SHA")
    return "github"


def run_negative_controls() -> list[str]:
    sha = "0123456789abcdef0123456789abcdef01234567"
    digest = "a" * 64
    accepted = (
        ("./.github/workflows/shared-ghidra-headless.yml", "local"),
        (f"actions/checkout@{sha}", "github"),
        (f"owner/repo/.github/workflows/reusable.yml@{sha}", "github"),
        (f"docker://ghcr.io/example/image@sha256:{digest}", "docker"),
    )
    failures: list[str] = []
    for target, expected in accepted:
        try:
            actual = classify_use(target)
        except ValueError as exc:
            failures.append(f"negative-control accepted case {target!r} raised {exc}")
            continue
        if actual != expected:
            failures.append(
                f"negative-control accepted case {target!r}: expected {expected}, found {actual}"
            )

    rejected = (
        "actions/checkout@v7",
        "actions/checkout@main",
        "owner/repo/.github/workflows/reusable.yml@main",
        "docker://alpine:3.20",
        "actions/checkout",
        "${{",
    )
    for target in rejected:
        try:
            classify_use(target)
        except ValueError:
            continue
        failures.append(f"negative-control rejected case unexpectedly accepted: {target!r}")
    return failures


def workflow_paths() -> list[Path]:
    return sorted(WORKFLOW_DIR.glob("*.yml")) + sorted(WORKFLOW_DIR.glob("*.yaml"))


def main() -> int:
    paths = workflow_paths()
    failures = run_negative_controls()
    counts: Counter[str] = Counter()

    if len(paths) < MIN_WORKFLOWS:
        failures.append(
            f"workflow discovery unexpectedly shrank: expected at least {MIN_WORKFLOWS}, found {len(paths)}"
        )

    for path in paths:
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            code = line.split("#", 1)[0]
            match = USES_RE.search(code)
            if not match:
                continue
            target = match.group(1)
            try:
                kind = classify_use(target)
            except ValueError as exc:
                failures.append(f"{path}:{line_no}: {target!r}: {exc}")
                continue
            counts[kind] += 1

    total = sum(counts.values())
    if total == 0:
        failures.append("no workflow uses: references found")

    if failures:
        print("GA-17 immutable action provenance contract FAILED", file=sys.stderr)
        for failure in failures:
            print(f" - {failure}", file=sys.stderr)
        return 1

    print(
        "GA-17 immutable action provenance contract PASS: "
        f"workflows={len(paths)} uses={total} local={counts['local']} "
        f"github_sha={counts['github']} docker_digest={counts['docker']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
