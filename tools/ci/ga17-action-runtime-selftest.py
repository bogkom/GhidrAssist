#!/usr/bin/env python3
"""GA-17 source contract for first-party GitHub Actions runtime generations."""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

WORKFLOWS = Path(".github/workflows")
EXPECTED_TAGS = {
    "actions/checkout": "v7",
    "actions/setup-java": "v6",
    "actions/setup-python": "v7",
    "actions/cache": "v6",
    "actions/cache/restore": "v6",
    "actions/cache/save": "v6",
    "actions/upload-artifact": "v7",
    "actions/download-artifact": "v8",
}
EXPECTED_COUNTS = {
    "actions/checkout": 130,
    "actions/setup-java": 126,
    "actions/setup-python": 7,
    "actions/cache": 0,
    "actions/cache/restore": 43,
    "actions/cache/save": 1,
    "actions/upload-artifact": 45,
    "actions/download-artifact": 44,
}
USES_RE = re.compile(
    r"\buses:\s*(actions/(?:checkout|setup-java|setup-python|cache(?:/(?:restore|save))?|upload-artifact|download-artifact))@([^\s#]+)"
)


def main() -> int:
    counts: Counter[str] = Counter()
    failures: list[str] = []

    workflow_paths = sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))
    if not workflow_paths:
        failures.append("no workflow files found")

    for path in workflow_paths:
        text = path.read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), start=1):
            for action, tag in USES_RE.findall(line):
                counts[action] += 1
                expected = EXPECTED_TAGS[action]
                if tag != expected:
                    failures.append(
                        f"{path}:{line_no}: {action}@{tag} != required {action}@{expected}"
                    )

    for action, expected_count in EXPECTED_COUNTS.items():
        actual = counts[action]
        if actual != expected_count:
            failures.append(
                f"{action}: expected {expected_count} uses after migration, found {actual}"
            )

    if failures:
        print("GA-17 official action runtime contract FAILED", file=sys.stderr)
        for failure in failures:
            print(f" - {failure}", file=sys.stderr)
        return 1

    rendered = ", ".join(
        f"{action}@{EXPECTED_TAGS[action]}={counts[action]}"
        for action in EXPECTED_TAGS
    )
    print(f"GA-17 official action runtime contract PASS: {rendered}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
