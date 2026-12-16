"""Source-only contract for GA-12 genuine isolated Ghidra Actions lane."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class GenuineWorkflowContract(unittest.TestCase):
    def test_java25_real_headless_lane_is_required(self):
        workflow = (ROOT / ".github/workflows/ga12-isolated-project-copy.yml").read_text()
        self.assertIn("genuine-project-reopen:", workflow)
        self.assertIn("java-version: '25'", workflow)
        self.assertIn("bash tools/ci/fetch-pinned-ghidra-12.1.4.sh", workflow)
        self.assertIn("bash scripts/ga12-genuine-reopen-smoke.sh", workflow)
        self.assertIn("GA12_GENUINE_REOPEN_PASS", workflow)
        self.assertIn("GA12_CORRUPT_RESTORE_REJECTED", workflow)
        self.assertIn("actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9", workflow)

    def test_pinned_ghidra_distribution_and_bounded_dependency_recovery(self):
        workflow = (ROOT / ".github/workflows/ga12-isolated-project-copy.yml").read_text()
        shared = (ROOT / ".github/workflows/shared-ghidra-headless.yml").read_text()
        fetch = "bash tools/ci/fetch-pinned-ghidra-12.1.4.sh"
        network = 'bash tools/ci/ghidra-gradle-ci-network.sh "$GHIDRA_INSTALL_DIR"'
        retry = 'bash tools/ci/ghidra-gradle-build-extension-retry.sh "$GHIDRA_INSTALL_DIR"'
        self.assertEqual(workflow.count(fetch), 1)
        self.assertIn(network, workflow)
        self.assertIn(retry, workflow)
        self.assertLess(workflow.index(fetch), workflow.index(network))
        self.assertLess(workflow.index(network), workflow.index(retry))

        # Pull-request trigger ownership moved to the shared exact-head caller.
        # The reusable consumer keeps only workflow_call/manual/push entry points,
        # while common helper changes must still select this GA-12 route.
        self.assertIn("  workflow_call:", workflow)
        self.assertIn("  workflow_dispatch:", workflow)
        self.assertNotIn("  pull_request:", workflow)
        route = shared.split("'ga12-isolated-project-copy': [", 1)[1].split("],", 1)[0]
        for trigger in (
            "tools/ci/fetch-pinned-ghidra-12.1.4.sh",
            "tools/ci/ghidra-gradle-ci-network.sh",
            "tools/ci/ghidra-gradle-build-extension-retry.sh",
        ):
            self.assertIn(trigger, shared)
            self.assertIn(trigger, route)
        self.assertIn("uses: ./.github/workflows/ga12-isolated-project-copy.yml", shared)

        self.assertNotIn("ghidra_12.1.4_PUBLIC_20260921.zip", workflow)
        self.assertNotIn("ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db", workflow)
        self.assertNotIn('GHIDRA_DIR="$RUNNER_TEMP/ghidra/ghidra_12.1.4_PUBLIC"', workflow)
        self.assertNotIn('"$GHIDRA_INSTALL_DIR/support/gradle/gradlew" --no-daemon buildExtension', workflow)
        self.assertEqual(workflow.count("'tools/ci/ghidra-gradle-build-extension-retry.sh'"), 0)

    def test_persisted_database_annotation_is_seeded_then_verified(self):
        script = (ROOT / "scripts/ga12-genuine-reopen-smoke.sh").read_text()
        witness = (ROOT / "ghidra_scripts/GA12VerifyRestoredProgram.java").read_text()
        self.assertIn("ga12-synthetic.bin seed", script)
        self.assertIn("ga12-synthetic.bin verify", script)
        self.assertIn("GA12_ANALYSIS_SEEDED", script)
        self.assertIn("GA12_ANALYSIS_PERSISTED_PASS", script)
        self.assertIn("GA12_SYNTHETIC_PERSISTED_ANALYSIS_V1", witness)
        self.assertIn("getComment(CodeUnit.PLATE_COMMENT, start)", witness)
        self.assertIn("setComment(start, CodeUnit.PLATE_COMMENT, marker)", witness)
        self.assertIn("persisted annotation missing or changed", witness)

    def test_genuine_harness_reopens_without_import_and_rejects_corruption(self):
        script = (ROOT / "scripts/ga12-genuine-reopen-smoke.sh").read_text()
        self.assertIn("-import", script)
        self.assertIn("-process ga12-synthetic.bin", script)
        self.assertIn("--authorize-isolated-restore", script)
        self.assertIn('test -e "$WORK/should-not-exist"', script)
        self.assertIn("GA12VerifyRestoredProgram.java", script)


if __name__ == "__main__":
    unittest.main()
