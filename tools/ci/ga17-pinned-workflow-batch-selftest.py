#!/usr/bin/env python3
"""Source contract for the thirty-five migrated, genuine-Ghidra workflows."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = [
    "ga18-package-a-headless.yml",
    "ga18-package-b-headless.yml",
    "ga18-real-hardware-headless.yml",
    "ga18-four-mmio-boundaries-headless.yml",
    "ga18-seven-hardware-gates-headless.yml",
    "ga18-three-register-ambiguities-headless.yml",
    "ga18-real-mmio-source-headless.yml",
    "ga18-real-source-ambiguity-headless.yml",
    "ga18-real-cfg-revision-headless.yml",
    "ga12-real-function-partial-resume.yml",
    "ga02-real-leaf-returns-headless.yml",
    "ga02-ga12-real-ghidra-integration.yml",
    "ga02-real-branch-returns-headless.yml",
    "ga11-real-headless-vectors.yml",
    "ga11-real-relocated-vbr-headless.yml",
    "ga15-ga18-real-react-jsonrpc-cli-e2e.yml",
    "ga09-codebrowser-listing-gui.yml",
    "ga01-reset-interior-headless.yml",
    "ga02-real-indirect-bounded-headless.yml",
    "ga02-real-indirect-jsr-headless.yml",
    "ga02-ga11-real-joint-ghidra.yml",
    "ga05-ga08-real-ghidra-pointer-approval.yml",
    "ga12-durable-real-ghidra-restart.yml",
    "ga12-ga15-agentic-real-ghidra.yml",
    "ga12-real-midfunction-restart.yml",
    "ga12-v2-native-jvm-source-restore.yml",
    "ga13-receipt-restart-headless.yml",
    "ga15-ga18-react-cancel-switch-e2e.yml",
    "ga18-review-copy.yml",
    "hardware-extension-build.yml",
    "isolated-gui-regression.yml",
    "ga12-durable-function-restart.yml",
    "ga13-receipt-failclosed.yml",
    "plugin-package-registration-tests.yml",
    "publish-ghidra-release.yml"
]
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
}
NETWORK = 'bash tools/ci/ghidra-gradle-ci-network.sh "$GHIDRA_INSTALL_DIR"'
RETRY = 'bash tools/ci/ghidra-gradle-build-extension-retry.sh "$GHIDRA_INSTALL_DIR"'
PIN = 'ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db'
ROOT_LINE = 'GHIDRA_DIR="$RUNNER_TEMP/ghidra/ghidra_12.1.4_PUBLIC"'

class PinnedWorkflowContract(unittest.TestCase):
    def test_exact_pinned_build_and_triggers(self):
        for name in WORKFLOWS:
            with self.subTest(workflow=name):
                body = (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
                for line in (PIN, ROOT_LINE, NETWORK, RETRY):
                    self.assertEqual(body.count(line), 1, line)
                self.assertIn("ghidra_12.1.4_PUBLIC_20260921.zip", body)
                self.assertIn("java-version: '25'", body)
                self.assertLess(body.index(PIN), body.index("unzip -q"))
                self.assertLess(body.index("unzip -q"), body.index(ROOT_LINE))
                self.assertLess(body.index(ROOT_LINE), body.index(NETWORK))
                self.assertLess(body.index(NETWORK), body.index(RETRY))
                self.assertNotIn('gradlew" --no-daemon buildExtension', body)
                self.assertIn("- 'tools/ci/ghidra-gradle-ci-network.sh'", body)
                self.assertIn("- 'tools/ci/ghidra-gradle-build-extension-retry.sh'", body)
                if name not in NO_HEADLESS_STATUS_MARKER:
                    self.assertIn('PASSED_SYNTHETIC_REAL_GHIDRA_HEADLESS', body)
                self.assertNotIn('continue-on-error: true', body)

if __name__ == "__main__":
    unittest.main(verbosity=2)
