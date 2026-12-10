#!/usr/bin/env python3
"""Dynamic source contract for every genuine-Ghidra extension-build workflow."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_DIR = ROOT / ".github" / "workflows"
NO_HEADLESS_STATUS_MARKER = {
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
PIN = 'ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db'
ROOT_LINE = 'GHIDRA_DIR="$RUNNER_TEMP/ghidra/ghidra_12.1.4_PUBLIC"'
NETWORK_TRIGGER = "- 'tools/ci/ghidra-gradle-ci-network.sh'"
RETRY_TRIGGER = "- 'tools/ci/ghidra-gradle-build-extension-retry.sh'"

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

    def test_every_extension_build_is_pinned_and_uses_bounded_retry(self):
        for name, body in extension_build_workflows().items():
            with self.subTest(workflow=name):
                for line in (PIN, ROOT_LINE, NETWORK, RETRY):
                    self.assertEqual(body.count(line), 1, line)
                self.assertIn("ghidra_12.1.4_PUBLIC_20260921.zip", body)
                self.assertIn("java-version: '25'", body)
                self.assertLess(body.index(PIN), body.index("unzip -q"))
                self.assertLess(body.index("unzip -q"), body.index(ROOT_LINE))
                self.assertLess(body.index(ROOT_LINE), body.index(NETWORK))
                self.assertLess(body.index(NETWORK), body.index(RETRY))
                normalized = body.replace("\\\n", " ")
                raw_build = re.search(
                    r'(?:gradlew"|gradlew)\\s+(?:--[A-Za-z0-9._=-]+\\s+)*buildExtension\\b',
                    normalized)
                self.assertIsNone(
                    raw_build,
                    "raw Gradle buildExtension must not bypass the bounded retry helper")
                self.assertIn(NETWORK_TRIGGER, body)
                self.assertIn(RETRY_TRIGGER, body)
                if name not in NO_HEADLESS_STATUS_MARKER:
                    self.assertIn("PASSED_SYNTHETIC_REAL_GHIDRA_HEADLESS", body)
                self.assertNotIn("continue-on-error: true", body)

if __name__ == "__main__":
    unittest.main(verbosity=2)
