#!/usr/bin/env python3
"""Dynamic source contract for every genuine-Ghidra extension-build workflow."""
from pathlib import Path
import fnmatch
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_DIR = ROOT / ".github" / "workflows"
SHARED = "shared-ghidra-headless.yml"
NO_HEADLESS_STATUS_MARKER = {
    SHARED,
    "ga11-real-headless-vectors.yml",
    "ga15-ga18-real-react-jsonrpc-cli-e2e.yml",
    "ga09-codebrowser-listing-gui.yml",
    "ga15-ga18-react-cancel-switch-e2e.yml",
    "ga18-review-copy.yml",
    "hardware-extension-build.yml",
    "isolated-gui-regression.yml",
    "ga13-receipt-failclosed.yml",
    "plugin-package-registration-tests.yml",
    "publish-ghidra-release.yml",
    "ga12-isolated-project-copy.yml",
    "hardware-vector-reset-correlation.yml",
}
NETWORK = 'bash tools/ci/ghidra-gradle-ci-network.sh "$GHIDRA_INSTALL_DIR"'
RETRY = 'bash tools/ci/ghidra-gradle-build-extension-retry.sh "$GHIDRA_INSTALL_DIR"'
FETCH = 'bash tools/ci/fetch-pinned-ghidra-12.1.4.sh'
ARCHIVE_CACHE_PATH = 'path: ${{ runner.temp }}/pinned-ghidra.zip'
ARCHIVE_CACHE_KEY = "key: ghidra-linux-${{ hashFiles('tools/ci/fetch-pinned-ghidra-12.1.4.sh') }}"
PIN = 'ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db'
ROOT_LINE = 'GHIDRA_DIR="$RUNNER_TEMP/ghidra/ghidra_12.1.4_PUBLIC"'
NETWORK_TRIGGER = "- 'tools/ci/ghidra-gradle-ci-network.sh'"
RETRY_TRIGGER = "- 'tools/ci/ghidra-gradle-build-extension-retry.sh'"
FETCH_TRIGGER = "- 'tools/ci/fetch-pinned-ghidra-12.1.4.sh'"
SHARED_BUILD_BATCH_2 = {
    "ga14-real-two-program-ghidra.yml",
    "ga11-real-headless-vectors.yml",
    "ga05-ga08-real-ghidra-pointer-approval.yml",
    "ga13-receipt-restart-headless.yml",
}
SHARED_BUILD_BATCH_3 = {
    "ga12-durable-real-ghidra-restart.yml",
    "ga12-real-midfunction-restart.yml",
    "ga12-durable-function-restart.yml",
    "ga12-v2-native-jvm-source-restore.yml",
}
SHARED_BUILD_BATCH_4 = {
    "hardware-extension-build.yml",
}
SHARED_BUILD_BATCH_5 = {
    "ga15-ga18-react-cancel-switch-e2e.yml",
    "ga15-ga18-real-react-jsonrpc-cli-e2e.yml",
    "ga12-ga15-agentic-real-ghidra.yml",
}
SHARED_BUILD_BATCH_6 = {
    "ga01-reset-interior-headless.yml",
    "ga12-isolated-project-copy.yml",
}
SHARED_BUILD_BATCH_7 = {
    "hardware-vector-reset-correlation.yml",
}
SHARED_BUILD_BATCH_8 = {
    "ga09-codebrowser-listing-gui.yml",
    "isolated-gui-regression.yml",
    "ga18-review-copy.yml",
}
SHARED_BUILD_BATCH_9 = {
    "ga13-receipt-failclosed.yml",
    "plugin-package-registration-tests.yml",
}
STANDALONE_PUSH_BUILD_CACHE = {
    "ga01-reset-interior-headless.yml",
    "ga12-isolated-project-copy.yml",
    "hardware-extension-build.yml",
    "hardware-vector-reset-correlation.yml",
    "isolated-gui-regression.yml",
    "plugin-package-registration-tests.yml",
}

MANUAL_RELEASE_WORKFLOW = "publish-ghidra-release.yml"

MIGRATED_FETCH_WORKFLOWS = {
    "ga05-ga08-real-ghidra-pointer-approval.yml",
    "hardware-extension-build.yml",
    "ga11-real-headless-vectors.yml",
    "ga11-real-relocated-vbr-headless.yml",
    "hardware-vector-reset-correlation.yml",
    "ga01-reset-interior-headless.yml",
    "ga02-real-branch-returns-headless.yml",
    "ga02-real-indexed-twohop-headless.yml",
    "ga02-real-indirect-jsr-headless.yml",
    "ga02-indirect-call-reset-xref-headless.yml",
    "ga02-real-callsite-argument-flow.yml",
    "ga02-real-scaled-wrap-twohop-headless.yml",
    "ga02-real-twohop-headless.yml",
    "ga02-ga11-real-joint-ghidra.yml",
    "ga02-ga12-real-ghidra-integration.yml",
    "ga02-real-indirect-bounded-headless.yml",
    "ga02-real-leaf-returns-headless.yml",
    "ga09-codebrowser-listing-gui.yml",
    "ga12-durable-real-ghidra-restart.yml",
    "ga12-ga15-agentic-real-ghidra.yml",
    "ga12-isolated-project-copy.yml",
    "ga12-real-function-partial-resume.yml",
    "ga12-real-midfunction-restart.yml",
    "ga13-receipt-restart-headless.yml",
    "ga14-real-two-program-ghidra.yml",
    "ga15-ga18-react-cancel-switch-e2e.yml",
    "ga15-ga18-real-react-jsonrpc-cli-e2e.yml",
    "ga18-review-copy.yml",
    "isolated-gui-regression.yml",
    "ga13-receipt-failclosed.yml",
    "plugin-package-registration-tests.yml",
    "publish-ghidra-release.yml",
    "ga12-durable-function-restart.yml",
    "ga12-v2-native-jvm-source-restore.yml",
    "ga18-four-mmio-boundaries-headless.yml",
    "ga18-package-a-headless.yml",
    "ga18-package-b-headless.yml",
    "ga18-real-cfg-revision-headless.yml",
    "ga18-real-hardware-headless.yml",
    "ga18-real-mmio-source-headless.yml",
    "ga18-real-source-ambiguity-headless.yml",
    "ga18-seven-hardware-gates-headless.yml",
    "ga18-three-register-ambiguities-headless.yml",
}

def extension_build_workflows():
    """Return every workflow that builds, or claims to use, the shared build helper."""
    found = {}
    for path in sorted(WORKFLOW_DIR.glob("*.yml")):
        body = path.read_text(encoding="utf-8")
        if "buildExtension" in body or RETRY in body:
            found[path.name] = body
    return found

class PinnedWorkflowContract(unittest.TestCase):
    def test_dynamic_discovery_covers_existing_migrated_set(self):
        found = extension_build_workflows()
        self.assertGreaterEqual(
            len(found), 35,
            "dynamic audit unexpectedly lost previously migrated Ghidra build workflows")
        self.assertTrue(
            NO_HEADLESS_STATUS_MARKER.issubset(found),
            "an explicit no-status-marker exception no longer names a build workflow")
        self.assertTrue(
            MIGRATED_FETCH_WORKFLOWS.issubset(found),
            "historical shared-fetch migration list must name existing build workflows")

    def test_shared_build_batches_route_exact_artifact_consumers(self):
        shared=(WORKFLOW_DIR / SHARED).read_text(encoding="utf-8")
        for name in sorted(SHARED_BUILD_BATCH_2 | SHARED_BUILD_BATCH_3 | SHARED_BUILD_BATCH_4 | SHARED_BUILD_BATCH_5 | SHARED_BUILD_BATCH_6 | SHARED_BUILD_BATCH_7 | SHARED_BUILD_BATCH_8 | SHARED_BUILD_BATCH_9):
            with self.subTest(workflow=name):
                body=(WORKFLOW_DIR / name).read_text(encoding="utf-8")
                route=name.removesuffix(".yml")
                self.assertIn("  workflow_call:", body)
                self.assertIn("  workflow_dispatch:", body)
                self.assertNotIn("  pull_request:", body)
                self.assertIn("actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333", body)
                self.assertIn("if: inputs.artifact != ''", body)
                self.assertIn("if: inputs.artifact == ''", body)
                self.assertIn('[[ "$EXPECTED" =~ ^[0-9a-f]{64}$ ]]', body)
                self.assertIn(' = "$EXPECTED"', body)
                self.assertIn("uses: ./.github/workflows/" + name, shared)
                self.assertIn("'" + route + "'", shared)
                self.assertIn("- '.github/workflows/" + name + "'", shared)

    def test_shared_agentic_batch_has_caller_owned_pr_concurrency(self):
        for name in sorted(SHARED_BUILD_BATCH_5):
            with self.subTest(workflow=name):
                body=(WORKFLOW_DIR / name).read_text(encoding="utf-8")
                self.assertIn("  workflow_call:", body)
                self.assertIn("  workflow_dispatch:", body)
                self.assertNotIn("  pull_request:", body)
                self.assertNotIn("\nconcurrency:\n", body)
                self.assertIn("actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333", body)
                self.assertIn("if: inputs.artifact == ''", body)

    def test_shared_reset_reopen_batch_preserves_non_pr_fallback(self):
        for name in sorted(SHARED_BUILD_BATCH_6 | SHARED_BUILD_BATCH_7):
            with self.subTest(workflow=name):
                body=(WORKFLOW_DIR / name).read_text(encoding="utf-8")
                self.assertIn("  workflow_call:", body)
                self.assertIn("  workflow_dispatch:", body)
                self.assertIn("  push:", body)
                self.assertNotIn("  pull_request:", body)
                self.assertNotIn("\nconcurrency:\n", body)
                self.assertIn("actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333", body)
                self.assertIn("if: inputs.artifact != ''", body)
                self.assertIn("if: inputs.artifact == ''", body)

    def test_shared_gui_batch_has_caller_owned_pr_concurrency(self):
        for name in sorted(SHARED_BUILD_BATCH_8):
            with self.subTest(workflow=name):
                body=(WORKFLOW_DIR / name).read_text(encoding="utf-8")
                self.assertIn("  workflow_call:", body)
                self.assertIn("  workflow_dispatch:", body)
                self.assertNotIn("  pull_request:", body)
                self.assertNotIn("\nconcurrency:\n", body)
                self.assertIn("actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333", body)
                self.assertIn("if: inputs.artifact != ''", body)
                self.assertIn("if: inputs.artifact == ''", body)
        self.assertIn(
            "  push:",
            (WORKFLOW_DIR / "isolated-gui-regression.yml").read_text(encoding="utf-8"))
        self.assertNotIn(
            "  push:",
            (WORKFLOW_DIR / "ga09-codebrowser-listing-gui.yml").read_text(encoding="utf-8"))
        self.assertNotIn(
            "  push:",
            (WORKFLOW_DIR / "ga18-review-copy.yml").read_text(encoding="utf-8"))

    def test_shared_packaging_release_batch_preserves_authority_boundaries(self):
        for name in sorted(SHARED_BUILD_BATCH_9):
            with self.subTest(workflow=name):
                body=(WORKFLOW_DIR / name).read_text(encoding="utf-8")
                self.assertIn("  workflow_call:", body)
                self.assertIn("  workflow_dispatch:", body)
                self.assertNotIn("  pull_request:", body)
                self.assertNotIn("\nconcurrency:\n", body)
                self.assertIn("actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333", body)
                self.assertIn("if: inputs.artifact != ''", body)
                self.assertIn("if: inputs.artifact == ''", body)
        plugin=(WORKFLOW_DIR / "plugin-package-registration-tests.yml").read_text(encoding="utf-8")
        receipt=(WORKFLOW_DIR / "ga13-receipt-failclosed.yml").read_text(encoding="utf-8")
        release=(WORKFLOW_DIR / MANUAL_RELEASE_WORKFLOW).read_text(encoding="utf-8")
        shared=(WORKFLOW_DIR / SHARED).read_text(encoding="utf-8")
        self.assertIn("  push:", plugin)
        self.assertNotIn("  push:", receipt)

        # Publication stays outside the reusable workflow graph. PR validation
        # is a read-only native job in the shared caller; the release workflow
        # itself remains manual-only and cannot be invoked by workflow_call.
        self.assertIn("  workflow_dispatch:", release)
        self.assertNotIn("  workflow_call:", release)
        self.assertNotIn("  pull_request:", release)
        self.assertNotIn("  push:", release)
        self.assertIn("if: github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/master'", release)
        self.assertIn("contents: write", release)
        self.assertIn("gh release create", release)
        self.assertIn("Validate manual release request", release)
        self.assertIn("Release already exists; versions are immutable by policy", release)

        self.assertIn("publish-ghidra-release-validation:", shared)
        self.assertIn("'publish-ghidra-release': [", shared)
        self.assertIn("- '.github/workflows/publish-ghidra-release.yml'", shared)
        self.assertIn("Validate release candidate from shared exact-head build", shared)
        self.assertIn("GhidrAssist-release-candidate-", shared)
        self.assertIn("sha256sum -c SHA256SUMS.txt", shared)
        self.assertIn('[[ "$EXPECTED" =~ ^[0-9a-f]{64}$ ]]', shared)
        release_job=shared[shared.index("  publish-ghidra-release-validation:"):
                           shared.index("  ga02-ga11-real-joint-ghidra:")]
        self.assertIn("contents: read", release_job)
        self.assertNotIn("contents: write", release_job)
        self.assertNotIn("gh release create", release_job)

    def test_reusable_consumers_restore_shared_pinned_ghidra_archive(self):
        found=extension_build_workflows()
        shared=found[SHARED]
        self.assertEqual(shared.count("actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9"), 1)
        self.assertEqual(shared.count("actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6"), 1)
        self.assertEqual(shared.count(ARCHIVE_CACHE_PATH), 2)
        self.assertEqual(shared.count(ARCHIVE_CACHE_KEY), 2)
        self.assertLess(shared.index(ARCHIVE_CACHE_PATH), shared.index(FETCH))

        for name, body in found.items():
            if name in {SHARED, MANUAL_RELEASE_WORKFLOW}:
                continue
            with self.subTest(workflow=name):
                self.assertIn("  workflow_call:", body)
                self.assertEqual(body.count(ARCHIVE_CACHE_PATH), 1)
                self.assertEqual(body.count(ARCHIVE_CACHE_KEY), 1)
                self.assertLess(body.index(ARCHIVE_CACHE_PATH), body.index(FETCH))
                # The shared build is the only cache producer. Consumers restore
                # opportunistically and retain the fetch helper's verified
                # network fallback when the cache is absent or unavailable.
                self.assertNotIn("actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6", body)

    def test_no_private_pull_request_extension_build_can_reappear(self):
        found=extension_build_workflows()
        shared=(WORKFLOW_DIR / SHARED).read_text(encoding="utf-8")
        for name, body in found.items():
            with self.subTest(workflow=name):
                if name == SHARED:
                    self.assertIn("  pull_request:", body)
                    continue
                if name == MANUAL_RELEASE_WORKFLOW:
                    self.assertIn("  workflow_dispatch:", body)
                    self.assertNotIn("  pull_request:", body)
                    self.assertNotIn("  workflow_call:", body)
                    continue

                # Every other extension build is a reusable consumer. Its PR
                # execution must be owned by the one shared caller so adding a
                # new build workflow cannot silently recreate the old 40-50
                # independent buildExtension fan-out.
                self.assertIn("  workflow_call:", body)
                self.assertNotIn("  pull_request:", body)
                self.assertIn("uses: ./.github/workflows/" + name, shared)
                self.assertIn("- '.github/workflows/" + name + "'", shared)
                self.assertIn("actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333", body)
                self.assertIn("if: inputs.artifact == ''", body)

        private_pr_builds=[
            name for name, body in found.items()
            if "  pull_request:" in body
        ]
        self.assertEqual(private_pr_builds, [SHARED])

    def test_shared_build_infrastructure_changes_force_full_matrix(self):
        shared=(WORKFLOW_DIR / SHARED).read_text(encoding="utf-8")
        for token in (
                "global_fanout = {",
                "'.github/workflows/shared-ghidra-headless.yml'",
                "'tools/ci/fetch-pinned-ghidra-12.1.4.sh'",
                "'tools/ci/ghidra-gradle-ci-network.sh'",
                "'tools/ci/ghidra-gradle-build-extension-retry.sh'",
                "not changed.intersection(global_fanout)"):
            self.assertIn(token, shared)

    def test_standalone_push_builds_restore_gradle_dependency_cache(self):
        cached_java25 = re.compile(
            r"java-version: '25'\\n[ \\t]+cache: gradle\\n"
            r"[ \\t]+cache-dependency-path: '\\*\\*/\\*.gradle\\*'")
        for name in sorted(STANDALONE_PUSH_BUILD_CACHE):
            with self.subTest(workflow=name):
                body=(WORKFLOW_DIR / name).read_text(encoding="utf-8")
                self.assertIn("  push:", body)
                self.assertIn("if: inputs.artifact == ''", body)
                self.assertRegex(body, cached_java25)

    def test_shared_hardware_integration_preserves_push_and_manual_fallback(self):
        body=(WORKFLOW_DIR / "hardware-extension-build.yml").read_text(encoding="utf-8")
        self.assertIn("  workflow_call:", body)
        self.assertIn("  workflow_dispatch:", body)
        self.assertIn("  push:", body)
        self.assertNotIn("  pull_request:", body)
        self.assertNotIn("\nconcurrency:\n", body)
        self.assertIn("actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333", body)
        self.assertIn("if: inputs.artifact == ''", body)
        self.assertIn(' = "$EXPECTED"', body)

    def test_shared_router_matches_ga12_glob_paths_without_full_fallback(self):
        shared=(WORKFLOW_DIR / SHARED).read_text(encoding="utf-8")
        for token in (
                "import fnmatch, json, os, subprocess",
                "def matches(path, patterns):",
                "fnmatch.fnmatchcase(path, pattern)",
                "matches(path, known_patterns) for path in changed"):
            self.assertIn(token, shared)
        examples = (
            ("tests/ga12_durable/nested/fixture.bin", "tests/ga12_durable/**"),
            ("tests/ga12_midfunction/case.json", "tests/ga12_midfunction/**"),
            ("tests/ga12_function_durable/run.py", "tests/ga12_function_durable/**"),
        )
        for path, pattern in examples:
            with self.subTest(path=path, pattern=pattern):
                self.assertTrue(fnmatch.fnmatchcase(path, pattern))
        self.assertFalse(fnmatch.fnmatchcase(
            "tests/ga11_headless/run.py", "tests/ga12_midfunction/**"))

    def test_every_extension_build_is_pinned_and_uses_bounded_retry(self):
        for name, body in extension_build_workflows().items():
            with self.subTest(workflow=name):
                for line in (NETWORK, RETRY):
                    self.assertEqual(body.count(line), 1, line)
                self.assertIn("java-version: '25'", body)
                triggers = body
                if "  workflow_call:" in body:
                    triggers = (WORKFLOW_DIR / SHARED).read_text(encoding="utf-8")
                    self.assertIn("uses: ./.github/workflows/" + name, triggers)
                    self.assertIn("actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333", body)
                    self.assertIn("if: inputs.artifact == ''", body)
                    self.assertIn(' = "$EXPECTED"', body)
                if name != MANUAL_RELEASE_WORKFLOW:
                    self.assertIn(NETWORK_TRIGGER, triggers)
                    self.assertIn(RETRY_TRIGGER, triggers)
                else:
                    self.assertIn("  workflow_dispatch:", body)
                    self.assertNotIn("  pull_request:", body)
                    self.assertNotIn("  workflow_call:", body)
                # No extension-build workflow may retain a second inline
                # Ghidra download/pin implementation. The shared helper is the
                # single GA-17 transport boundary for every genuine build.
                self.assertEqual(body.count(FETCH), 1, FETCH)
                if name != MANUAL_RELEASE_WORKFLOW:
                    self.assertIn(FETCH_TRIGGER, triggers)
                self.assertNotIn(PIN, body)
                self.assertNotIn(ROOT_LINE, body)
                self.assertNotIn("ghidra_12.1.4_PUBLIC_20260921.zip", body)
                self.assertNotIn("unzip -q \"$RUNNER_TEMP/ghidra.zip\"", body)
                self.assertLess(body.index(FETCH), body.index(NETWORK))
                self.assertLess(body.index(NETWORK), body.index(RETRY))
                normalized = body.replace("\\\n", " ")
                raw_build = re.search(
                    r'(?:gradlew"|gradlew)\\s+(?:--[A-Za-z0-9._=-]+\\s+)*buildExtension\\b',
                    normalized)
                self.assertIsNone(
                    raw_build,
                    "raw Gradle buildExtension must not bypass the bounded retry helper")
                if name not in NO_HEADLESS_STATUS_MARKER:
                    self.assertIn("PASSED_SYNTHETIC_REAL_GHIDRA_HEADLESS", body)
                # Only saving an optional cache may fail without failing the job.
                if name == SHARED:
                    body = body.replace("continue-on-error: true\n        uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6", "")
                self.assertNotIn("continue-on-error: true", body)

if __name__ == "__main__":
    unittest.main(verbosity=2)
