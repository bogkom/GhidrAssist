#!/usr/bin/env python3
"""GA-17 source contract for first-party GitHub Actions runtime generations."""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

WORKFLOWS = Path(".github/workflows")
EXPECTED_REFS = {
    "actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1",
    "actions/setup-java": "d1374f8ac74474200d16ef8ecee22c7ae7a51880",
    "actions/setup-python": "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
    "actions/cache": "55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
    "actions/cache/restore": "55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
    "actions/cache/save": "55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
    "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    "actions/download-artifact": "9000827ccba6bdab643e8b6fd33ac0654aef8333",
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
                expected = EXPECTED_REFS[action]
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
        f"{action}@{EXPECTED_REFS[action]}={counts[action]}"
        for action in EXPECTED_REFS
    )
    print(f"GA-17 official action runtime contract PASS: {rendered}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
