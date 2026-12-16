#!/usr/bin/env python3
"""GA-17 repository-wide runner timeout and token-authority contract."""

from __future__ import annotations

import re
import sys
from pathlib import Path

WORKFLOW_DIR = Path(".github/workflows")
MIN_WORKFLOWS = 121
MAX_TIMEOUT_MINUTES = 60
MIN_CHECKOUTS = 130
PINNED_RUNNER = "ubuntu-26.04"
MANUAL_RELEASE = "publish-ghidra-release.yml"
WRITE_SCOPES = (
    "actions",
    "attestations",
    "checks",
    "contents",
    "deployments",
    "discussions",
    "id-token",
    "issues",
    "packages",
    "pages",
    "pull-requests",
    "repository-projects",
    "security-events",
    "statuses",
)


def workflow_paths() -> list[Path]:
    return sorted(WORKFLOW_DIR.glob("*.yml")) + sorted(WORKFLOW_DIR.glob("*.yaml"))


def audit_jobs(path: Path, text: str, failures: list[str]) -> int:
    lines = text.splitlines()
    top_permissions = any(re.match(r"^permissions:\s*(?:$|\S)", line) for line in lines)
    in_jobs = False
    current: dict[str, object] | None = None
    jobs: list[dict[str, object]] = []

    for line_no, line in enumerate(lines, start=1):
        if line == "jobs:":
            in_jobs = True
            continue
        if in_jobs and line and not line.startswith((" ", "#")):
            in_jobs = False
            current = None
        if not in_jobs:
            continue

        job_match = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if job_match:
            if current is not None:
                jobs.append(current)
            current = {
                "id": job_match.group(1),
                "line": line_no,
                "runner": None,
                "timeout": None,
                "permissions": False,
            }
            continue
        if current is None:
            continue

        runner_match = re.match(r"^    runs-on:\s*(.+?)\s*$", line)
        if runner_match:
            current["runner"] = runner_match.group(1)
        timeout_match = re.match(r"^    timeout-minutes:\s*([0-9]+)\s*(?:#.*)?$", line)
        if timeout_match:
            current["timeout"] = int(timeout_match.group(1))
        if re.match(r"^    permissions:\s*(?:$|\S)", line):
            current["permissions"] = True

    if current is not None:
        jobs.append(current)

    runner_jobs = 0
    for job in jobs:
        if job["runner"] is None:
            continue
        runner_jobs += 1
        job_id = str(job["id"])
        runner = str(job["runner"])
        if runner != PINNED_RUNNER:
            failures.append(
                f"{path}:{job_id}: runs-on={runner!r}; required pinned {PINNED_RUNNER!r}"
            )
        timeout = job["timeout"]
        if timeout is None:
            failures.append(f"{path}:{job_id}: runs-on job has no timeout-minutes")
        elif not (1 <= int(timeout) <= MAX_TIMEOUT_MINUTES):
            failures.append(
                f"{path}:{job_id}: timeout-minutes={timeout} outside 1..{MAX_TIMEOUT_MINUTES}"
            )
        if not top_permissions and not job["permissions"]:
            failures.append(
                f"{path}:{job_id}: GITHUB_TOKEN permissions are implicit; declare workflow or job permissions"
            )
    return runner_jobs



def audit_checkout_credentials(path: Path, text: str, failures: list[str]) -> int:
    lines = text.splitlines()
    checkout_count = 0

    for index, line in enumerate(lines):
        if "uses: actions/checkout@" not in line:
            continue
        checkout_count += 1
        step_indent = len(line) - len(line.lstrip())
        block: list[str] = []
        for child in lines[index + 1:]:
            if not child.strip():
                block.append(child)
                continue
            child_indent = len(child) - len(child.lstrip())
            if child_indent <= step_indent:
                break
            block.append(child)

        persist = [
            child.strip().split(":", 1)[1].strip()
            for child in block
            if child.strip().startswith("persist-credentials:")
        ]
        if persist != ["false"]:
            failures.append(
                f"{path}: checkout at line {index + 1} must set exactly "
                f"persist-credentials: false, found {persist}"
            )

    if re.search(r"(?m)^\s*git\s+(?:push|tag|commit)\b", text):
        failures.append(f"{path}: workflow git mutation requires explicit security review")
    if path.name != MANUAL_RELEASE and re.search(r"(?m)^\s*gh\s+release\b", text):
        failures.append(f"{path}: gh release is allowed only in manual release workflow")
    return checkout_count

def audit_authority(path: Path, text: str, failures: list[str]) -> None:
    if re.search(r"(?m)^\s*permissions:\s*write-all\s*$", text):
        failures.append(f"{path}: permissions: write-all is forbidden")

    scopes = "|".join(re.escape(scope) for scope in WRITE_SCOPES)
    writes = re.findall(rf"(?m)^\s+({scopes}):\s*write\s*$", text)

    if path.name != MANUAL_RELEASE and writes:
        failures.append(f"{path}: write token authority outside manual release workflow: {writes}")

    if path.name == MANUAL_RELEASE:
        if writes != ["contents"]:
            failures.append(
                f"{path}: manual release must have exactly one contents: write authority, found {writes}"
            )
        for forbidden in ("pull_request:", "pull_request_target:", "push:", "workflow_call:", "workflow_run:"):
            if re.search(rf"(?m)^  {re.escape(forbidden)}\s*$", text):
                failures.append(f"{path}: manual release must not expose {forbidden}")
        if not re.search(r"(?m)^  workflow_dispatch:\s*$", text):
            failures.append(f"{path}: manual release must remain workflow_dispatch-only")

    for privileged_trigger in ("pull_request_target:", "workflow_run:"):
        if re.search(rf"(?m)^  {re.escape(privileged_trigger)}\s*$", text):
            failures.append(f"{path}: privileged trigger {privileged_trigger} is forbidden")

    if re.search(r"(?m)^\s*runs-on:\s*(?:\[\s*)?self-hosted\b", text):
        failures.append(f"{path}: self-hosted runner is outside the verified GA-17 CI boundary")


def main() -> int:
    paths = workflow_paths()
    failures: list[str] = []
    if len(paths) < MIN_WORKFLOWS:
        failures.append(
            f"workflow discovery unexpectedly shrank: expected at least {MIN_WORKFLOWS}, found {len(paths)}"
        )

    runner_jobs = 0
    checkout_count = 0
    for path in paths:
        text = path.read_text(encoding="utf-8")
        runner_jobs += audit_jobs(path, text, failures)
        checkout_count += audit_checkout_credentials(path, text, failures)
        audit_authority(path, text, failures)

    if checkout_count < MIN_CHECKOUTS:
        failures.append(
            f"checkout discovery unexpectedly shrank: expected at least {MIN_CHECKOUTS}, found {checkout_count}"
        )

    if failures:
        print("GA-17 workflow job boundary contract FAILED", file=sys.stderr)
        for failure in failures:
            print(f" - {failure}", file=sys.stderr)
        return 1

    print(
        "GA-17 workflow job boundary contract PASS: "
        f"workflows={len(paths)} runner_jobs={runner_jobs} checkout_steps={checkout_count} "
        f"runner={PINNED_RUNNER} max_timeout={MAX_TIMEOUT_MINUTES}m"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
