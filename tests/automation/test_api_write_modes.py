"""Fail-closed write-mode contract (full Ghidra native CI runs separately)."""
import ast
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[2]

class WriteModes(unittest.TestCase):
    def test_launcher_mode_is_explicit(self):
        launcher=(ROOT/"tools/ghidrassist-agent-start").read_text()
        ast.parse(launcher)
        self.assertIn('default="read-only"',launcher)
        self.assertIn('choices=("read-only","auto-safe","full-control")',launcher)
        self.assertIn('args.write_mode == "full-control"',launcher)
        self.assertIn('args.write_mode == "auto-safe" and not (args.synthetic_writes or args.review_copy)',launcher)
        self.assertIn('args.synthetic_writes and args.write_mode == "read-only"',launcher)
        self.assertIn("ghidrassist.automation.writeMode=",launcher)
        self.assertIn("ghidrassist.automation.reviewCopySha256=",launcher)
        self.assertIn("ghidrassist.automation.project=",launcher)
        self.assertIn("ghidrassist.automation.openProgram=",launcher)

    def test_write_calls_share_policy_and_remain_synthetic(self):
        policy=(ROOT/"src/main/java/ghidrassist/automation/AutomationWritePolicy.java").read_text()
        hw=(ROOT/"src/main/java/ghidrassist/ui/tabs/HardwareAnalysisTab.java").read_text()
        binding=(ROOT/"src/main/java/ghidrassist/automation/AutomationAgenticBinding.java").read_text()
        server=(ROOT/"src/main/java/ghidrassist/automation/AutomationServer.java").read_text()
        self.assertIn("READ_ONLY, AUTO_SAFE, FULL_CONTROL",policy)
        self.assertIn('Boolean.getBoolean("ghidrassist.automation.syntheticWrites")',policy)
        self.assertIn('"ghidrassist.automation.project"',policy)
        self.assertIn('"ghidrassist.automation.openProgram"',policy)
        self.assertIn("mode()!=Mode.AUTO_SAFE",policy)
        self.assertIn('Boolean.getBoolean("ghidrassist.automation.reviewCopy")',policy)
        self.assertIn('!"synthetic-mmio.bin".equals(expectedProgram)',policy)
        self.assertIn("project.getProjectLocator().getLocation()",policy)
        self.assertIn('!("/"+expectedProgram).equals(actualProgram)',policy)
        self.assertIn('"synthetic-mmio.bin".equals(program.getName())',policy)
        self.assertIn("Production agent writes not enabled",policy)
        self.assertEqual(hw.count("AutomationWritePolicy.requireSyntheticSafe("),3)
        self.assertGreaterEqual(hw.count("program,plugin.getTool().getProject())"),3)
        self.assertEqual(binding.count("AutomationWritePolicy.requireSyntheticSafe("),1)
        self.assertIn("program,plugin.getTool().getProject())",binding)
        self.assertNotIn("requireSyntheticSafe(program);",hw+binding)
        self.assertIn('"production_writes_enabled",false',server)
        self.assertIn('"synthetic_write_pilot_authorized",syntheticAuthorized',server)
        self.assertIn('"write_mode",AutomationWritePolicy.mode().name()',server)

if __name__=="__main__":
    unittest.main()
