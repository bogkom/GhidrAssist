"""Guard the real-Ghidra workflow's embedded Python and evidence uploader."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/hardware-vector-reset-correlation.yml"
FETCH_HELPER = ROOT / "tools/ci/fetch-pinned-ghidra-12.1.4.sh"

class WorkflowContract(unittest.TestCase):
    def test_inline_python_is_syntactically_complete(self):
        lines = WORKFLOW.read_text().splitlines()
        blocks = []
        for i, line in enumerate(lines):
            if line.strip().endswith("python3 - <<'PY'"):
                body = []
                for next_line in lines[i + 1:]:
                    if next_line == "          PY":
                        break
                    if not next_line.startswith("          "):
                        self.fail("Python heredoc escaped YAML run block")
                    body.append(next_line[10:])
                else:
                    self.fail("Unterminated Python heredoc")
                blocks.append("\n".join(body))
        self.assertGreaterEqual(len(blocks), 3)
        for block in blocks:
            compile(block, "<workflow-inline-python>", "exec")

    def test_pinned_release_and_dependency_retry_are_fail_closed(self):
        workflow = WORKFLOW.read_text()
        shared = (ROOT / ".github/workflows/shared-ghidra-headless.yml").read_text()
        helper = FETCH_HELPER.read_text()

        fetch = "bash tools/ci/fetch-pinned-ghidra-12.1.4.sh"
        network = 'bash tools/ci/ghidra-gradle-ci-network.sh "$GHIDRA_INSTALL_DIR"'
        retry = 'bash tools/ci/ghidra-gradle-build-extension-retry.sh "$GHIDRA_INSTALL_DIR"'
        self.assertEqual(workflow.count(fetch), 1)
        # The helper path also appears in the pinned-archive cache key.
        # Count the actual push-path trigger entry, not every quoted occurrence.
        self.assertEqual(workflow.count("- 'tools/ci/fetch-pinned-ghidra-12.1.4.sh'"), 1)
        self.assertNotIn("  pull_request:", workflow)
        self.assertNotIn("\nconcurrency:\n", workflow)
        self.assertIn("  workflow_call:", workflow)
        self.assertIn("  workflow_dispatch:", workflow)
        self.assertIn("  push:", workflow)
        self.assertIn("actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333", workflow)
        self.assertIn("if: inputs.artifact != ''", workflow)
        self.assertIn("if: inputs.artifact == ''", workflow)

        route = shared.split("'hardware-vector-reset-correlation': [", 1)[1].split("],", 1)[0]
        for trigger in (
            "tools/ci/fetch-pinned-ghidra-12.1.4.sh",
            "tools/ci/ghidra-gradle-ci-network.sh",
            "tools/ci/ghidra-gradle-build-extension-retry.sh",
            "tests/test_ga01_runtime_workflow_contract.py",
        ):
            self.assertIn(trigger, shared)
            self.assertIn(trigger, route)
        self.assertIn("uses: ./.github/workflows/hardware-vector-reset-correlation.yml", shared)

        self.assertNotIn("ghidra_12.1.4_PUBLIC_20260921.zip", workflow)
        self.assertNotIn("ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db", workflow)

        self.assertIn("ghidra_12.1.4_PUBLIC_20260921.zip", helper)
        self.assertIn("ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db", helper)
        self.assertIn("sha256sum -c -", helper)
        self.assertIn("--retry-all-errors", helper)
        self.assertIn("--retry 5", helper)
        self.assertIn('root="${root_parent}/ghidra_12.1.4_PUBLIC"', helper)
        self.assertIn("GHIDRA_INSTALL_DIR=%s", helper)

        self.assertIn(network, workflow)
        self.assertIn(retry, workflow)
        self.assertLess(workflow.index(fetch), workflow.index(network))
        self.assertLess(workflow.index(network), workflow.index(retry))
        self.assertNotIn('"$GHIDRA_INSTALL_DIR/support/gradle/gradlew" --no-daemon buildExtension', workflow)
        self.assertEqual(workflow.count("'tools/ci/ghidra-gradle-build-extension-retry.sh'"), 1)

    def test_runtime_witness_parses_ghidra_log_padding_without_accepting_duplicates(self):
        workflow = WORKFLOW.read_text()
        match = re.search(r"matches = re\.findall\((.+?), log, re\.M\)", workflow)
        self.assertIsNotNone(match)
        expression = match.group(1)
        # This is the same literal regex expression executed by the CI heredoc.
        import ast
        pattern = ast.literal_eval(expression)
        path = "/tmp/isolated/GhidrAssist/lib/GhidrAssist.jar"
        valid = "INFO  GA18VerifyDecodedEffectSites.java> GA01_RUNTIME_DECODER_JAR=" + path + " (GhidraScript)  "
        self.assertEqual(re.findall(pattern, valid, re.M), [path])
        self.assertEqual(re.findall(pattern, "GA18VerifyDecodedEffectSites.java> GA01_RUNTIME_DECODER_JAR=" + path, re.M), [path])
        self.assertEqual(re.findall(pattern, valid + "\n" + valid, re.M), [path, path])
        self.assertEqual(re.findall(pattern, "INFO    GA18VerifyDecodedEffectSites.java> GA01_RUNTIME_DECODER_JAR=" + path + " (GhidraScript)", re.M), [path])
        self.assertEqual(re.findall(pattern, "INFO  GA18VerifyDecodedEffectSites.java> GA01_RUNTIME_DECODER_JAR=" + path + " (GhidraScript) extra", re.M), [])
        self.assertEqual(re.findall(pattern, "GA18VerifyDecodedEffectSites.java> GA01_RUNTIME_DECODER_JAR=\n", re.M), [])
        self.assertEqual(re.findall(pattern, "GA01_RUNTIME_DECODER_JAR=" + path, re.M), [])
        self.assertEqual(re.findall(pattern, "INFO  Unrelated.java> GA01_RUNTIME_DECODER_JAR=" + path, re.M), [])

    def test_provenance_step_is_complete_and_uploader_is_outside_python(self):
        text = WORKFLOW.read_text()
        step = text.split("      - name: Verify runtime decoder class came from exact installed extension", 1)[1]
        script, uploader = step.split("      - name: Preserve genuine Ghidra evidence even on failure", 1)
        self.assertEqual(script.count("python3 - <<'PY'"), 1)
        self.assertEqual(script.count("\n          PY\n"), 1)
        self.assertNotIn("actions/upload-artifact", script)
        self.assertEqual(uploader.count("uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"), 1)
        self.assertEqual(text.count("      - name: Preserve genuine Ghidra evidence even on failure"), 1)
        self.assertNotIn("matches = re.findall", uploader)
        self.assertNotIn("raise SystemExit", uploader)
        self.assertNotIn("          PY", uploader)
        self.assertEqual(text.count("GA01_RUNTIME_CLASS_ORIGIN_PASS"), 1)

    def test_uploader_is_final_workflow_step_without_stray_tail(self):
        text = WORKFLOW.read_text()
        uploader = text.split("      - name: Preserve genuine Ghidra evidence even on failure", 1)[1]
        self.assertTrue(uploader.rstrip().endswith("if-no-files-found: warn"))
        self.assertEqual(uploader.count("if-no-files-found: warn"), 1)
        # An unindented Python fragment after the uploader invalidates workflow YAML.
        self.assertTrue(all(line.startswith("          ") or not line.strip()
                            for line in uploader.splitlines()
                            if line.strip().startswith(("if-no-files-found:", "path:", "${{"))))

    def test_runtime_provenance_and_failure_artifact(self):
        text = WORKFLOW.read_text()
        self.assertEqual(text.count("GA01_RUNTIME_CLASS_ORIGIN_PASS"), 1)
        self.assertEqual(text.count("name: Preserve genuine Ghidra evidence even on failure"), 1)
        self.assertIn("if: always()", text)
        self.assertIn("GA01_RUNTIME_DECODER_JAR=", text)
        self.assertIn("loaded.is_relative_to(install)", text)
        self.assertIn("HardwareGhidraEffectSiteDecoder.class", text)

if __name__ == "__main__":
    unittest.main()
