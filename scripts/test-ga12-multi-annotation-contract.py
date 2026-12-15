#!/usr/bin/env python3
"""Source-level contract for comments and user-defined label persistence.

This does not replace the Java 25 genuine Ghidra reopen acceptance.
"""
from pathlib import Path

source = (Path(__file__).resolve().parents[1] / "ghidra_scripts" / "GA12VerifyRestoredProgram.java").read_text()
for required in (
    'CodeUnit.PLATE_COMMENT, start',
    'CodeUnit.EOL_COMMENT, secondSite',
    'start.add(2)',
    'getComment(CodeUnit.EOL_COMMENT, secondSite)',
    'setComment(secondSite, CodeUnit.EOL_COMMENT, secondMarker)',
    '!marker.equals(observed) || !secondMarker.equals(secondObserved)',
    'GA12_ANALYSIS_PERSISTED_PASS',
    'start.add(4)',
    'getPrimarySymbol(labelSite)',
    'createLabel(labelSite, labelName, true)',
    'labelObserved.getSource() != SourceType.USER_DEFINED',
    'seededLabel.getSource() != SourceType.USER_DEFINED',
    '|| labelObserved != null',
):
    assert required in source, f"missing GA-12 second-site contract: {required}"
# The negative genuine-headless invocation must be one command, not split by
# doubled backslashes. A shell syntax check alone cannot detect this regression.
smoke = (Path(__file__).resolve().parent / "ga12-genuine-reopen-smoke.sh").read_text()
assert "GA12_SEED_FAIL: annotation already present" in smoke
assert 'GA12_EXISTING_ANALYSIS_RESEED_REJECTED' in smoke
assert (chr(92) * 2 + chr(10)) not in smoke, "double backslash before newline splits genuine headless command"
assert '-postScript GA12VerifyRestoredProgram.java ga12-synthetic.bin seed' in smoke
assert 'GA12_UNAUTHORIZED_RESTORE_REJECTED' in smoke
assert 'GA12_NEGATIVE_FAIL: unauthorized restore created destination' in smoke
assert '--destination "$WORK/unauthorized"' in smoke
assert 'GA12_REJECTED_RESEED_NONMUTATION_PASS' in smoke
assert 'GA12_NEGATIVE_FAIL: rejected reseed changed persisted analysis' in smoke
assert 'post-rejection.log' in smoke
assert smoke.count('-postScript GA12VerifyRestoredProgram.java ga12-synthetic.bin verify') == 10
# Restored, post-rejection, tampered-copy, and pristine-after-tamper checks must each use a fresh process.
for witness in ('reopen.log', 'post-rejection.log', 'tamper-rejected.log', 'pristine-after-tamper.log', 'label-tamper-rejected.log', 'pristine-after-label-tamper.log'):
    assert witness in smoke, f'missing independent verify log: {witness}'
assert smoke.index('GA12_EXISTING_ANALYSIS_RESEED_REJECTED') < smoke.index('post-rejection.log')
assert 'args[1].equals("tamper")' in source
assert '"GA12_INTENTIONALLY_TAMPERED"' in source
assert 'GA12_TAMPER_APPLIED' in source
assert 'GA12_TAMPER_DETECTION_PASS' in smoke
assert 'GA12_TAMPER_ISOLATION_PASS' in smoke
assert smoke.index('GA12_TAMPER_DETECTION_PASS') < smoke.index('pristine-after-tamper.log')
assert 'GA12_NEGATIVE_FAIL: verifier accepted tampered analysis' in smoke
assert '-postScript GA12VerifyRestoredProgram.java ga12-synthetic.bin tamper' in smoke
assert 'tamper-rejected.log' in smoke
assert smoke.index('GA12_TAMPER_APPLIED') < smoke.index('GA12_TAMPER_DETECTION_PASS')
assert 'args[1].equals("tamper-label")' in source
assert 'labelObserved.setName("GA12_INTENTIONALLY_RENAMED", SourceType.USER_DEFINED)' in source
assert 'GA12_LABEL_TAMPER_APPLIED' in source and 'GA12_LABEL_TAMPER_APPLIED' in smoke
assert 'GA12_LABEL_TAMPER_DETECTION_PASS' in smoke
assert 'GA12_LABEL_TAMPER_ISOLATION_PASS' in smoke
assert smoke.index('GA12_LABEL_TAMPER_DETECTION_PASS') < smoke.index('pristine-after-label-tamper.log')
assert '-postScript GA12VerifyRestoredProgram.java ga12-synthetic.bin tamper-label' in smoke
cycle = (Path(__file__).resolve().parents[1] / "ghidra_scripts" / "GA12AuthorizedAnnotationCycle.java").read_text()
for token in ("GA12_AUTHORIZATION_REJECTED", "GA12_APPLY_PRECONDITION_REJECTED",
              "GA12_ROLLBACK_PRECONDITION_REJECTED", "GA12_AUTHORIZED_APPLY_PASS",
              "GA12_APPLIED_REOPEN_PASS", "GA12_AUTHORIZED_ROLLBACK_PASS"):
    assert token in cycle, f"missing authorized cycle gate: {token}"
assert 'private static final String FIXTURE = "ga12-synthetic.bin"' in cycle
assert '!FIXTURE.equals(args[0]) || !FIXTURE.equals(currentProgram.getName())' in cycle
assert "GA12_UNRELATED_ANALYSIS_CHANGED" in cycle
assert "GA12_UNRELATED_ANALYSIS_REJECTION_NONMUTATION_PASS" in smoke
assert smoke.index("cycle-unrelated-rejected.log") < smoke.index("cycle-unrelated-reopen.log") < smoke.index("cycle_run apply")
assert "label.getSource() != SourceType.USER_DEFINED" in cycle
assert '"GA12_SYNTHETIC_PERSISTED_ANALYSIS_V1".equals(plate)' in cycle
assert "GA12_UNAUTHORIZED_APPLY_NONMUTATION_PASS" in smoke
assert "GA12_AUTHORIZED_PERSISTED_CYCLE_PASS" in smoke
for phase in ("APPLY", "ROLLBACK"):
    assert f"GA12_DUPLICATE_{phase}_NONMUTATION_PASS" in smoke
    assert f"GA12_{phase}_PRECONDITION_REJECTED" in smoke
assert smoke.index("cycle-duplicate-apply.log") < smoke.index("cycle-after-duplicate-apply.log") < smoke.index("cycle_run rollback")
assert smoke.index("cycle-duplicate-rollback.log") < smoke.index("cycle-after-duplicate-rollback.log")
assert smoke.index("GA12_UNAUTHORIZED_APPLY_NONMUTATION_PASS") < smoke.index("cycle_run apply")
assert smoke.index("cycle_run apply") < smoke.index("cycle_run verify-applied") < smoke.index("cycle_run rollback")
# The CI acceptance must actually execute this contract and require each genuine
# negative-path witness, not merely the final positive reopen marker.
workflow_root = Path(__file__).resolve().parents[1] / ".github" / "workflows"
workflow = (workflow_root / "ga12-isolated-project-copy.yml").read_text()
shared_workflow = (workflow_root / "shared-ghidra-headless.yml").read_text()
assert "python3 scripts/test-ga12-multi-annotation-contract.py" in workflow
# The reusable GA-12 workflow executes the contract; its former PR path filter
# now belongs to the shared exact-head caller and must remain routed there.
assert "'scripts/test-ga12-multi-annotation-contract.py'" in shared_workflow
assert "'ga12-isolated-project-copy': [" in shared_workflow
for marker in (
    "GA12_UNAUTHORIZED_RESTORE_REJECTED",
    "GA12_REJECTED_RESEED_NONMUTATION_PASS",
    "GA12_TAMPER_DETECTION_PASS",
    "GA12_TAMPER_ISOLATION_PASS",
    "GA12_LABEL_TAMPER_DETECTION_PASS",
    "GA12_LABEL_TAMPER_ISOLATION_PASS",
    "GA12_UNAUTHORIZED_APPLY_NONMUTATION_PASS",
    "GA12_UNRELATED_ANALYSIS_REJECTION_NONMUTATION_PASS",
    "GA12_AUTHORIZED_PERSISTED_CYCLE_PASS",
    "GA12_DUPLICATE_APPLY_NONMUTATION_PASS",
    "GA12_DUPLICATE_ROLLBACK_NONMUTATION_PASS",
):
    assert marker in workflow, f"CI does not require genuine witness: {marker}"
assert "grep -Fxq \"$marker\" \"$RUNNER_TEMP/ga12-reopen.log\"" in workflow
# Guard against malformed YAML block scalars swallowing later steps, and
# against duplicated smoke/upload steps. A previous edit accidentally joined
# a grep expression and the following step header on one physical line.
assert workflow.count("      - name: Build full GhidrAssist extension with Java 25") == 1
assert workflow.count("      - name: Genuine synthetic CPU32 import snapshot corruption rejection restore and reopen") == 1
assert workflow.count("      - name: Upload synthetic Ghidra execution evidence") == 1
assert workflow.count("bash scripts/ga12-genuine-reopen-smoke.sh | tee") == 1
# The digest receipt now has two mutually exclusive producers (shared artifact
# verification or standalone local build) plus one upload reference. Freeze
# both branches explicitly so artifact reuse cannot remove the standalone
# fallback, and the fallback cannot bypass shared SHA-256 attestation.
assert workflow.count("ga12-extension.sha256") == 3
shared_verify = workflow.split("      - name: Verify shared extension before GA-12 isolated reopen", 1)[1].split("      - name: Build full GhidrAssist extension with Java 25", 1)[0]
build_step = workflow.split("      - name: Build full GhidrAssist extension with Java 25", 1)[1].split("      - name: Genuine synthetic", 1)[0]
upload_step = workflow.split("      - name: Upload synthetic Ghidra execution evidence", 1)[1]
assert "if: inputs.artifact != ''" in shared_verify
assert "if: inputs.artifact == ''" in build_step
for producer in (shared_verify, build_step):
    assert 'sha256sum "${zips[0]}" | tee "$RUNNER_TEMP/ga12-extension.sha256"' in producer
assert "${{ runner.temp }}/ga12-extension.sha256" in upload_step
assert 'echo GA12_FULL_JAVA25_EXTENSION_BUILD_PASS' in workflow
assert 'unzip -Z1 "${zips[0]}" | grep -Eq' in workflow
assert "grep -Eq" in workflow
assert build_step.count("        shell: bash") == 1
assert build_step.count("        run: |") == 1
assert "unzip -Z1" in build_step
assert "grep -Eq " + chr(39) + chr(92) + ".jar$" + chr(39) in build_step, "JAR matcher must use one regex escape"
assert "grep -Eq " + chr(39) + chr(92) * 2 + ".jar$" + chr(39) not in build_step, "double-escaped regex would miss JAR"
print("GA12_ANALYSIS_OBJECTS_SOURCE_PASS")
