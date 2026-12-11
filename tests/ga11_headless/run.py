#!/usr/bin/env python3
"""Run real Ghidra 12.1.4 PUBLIC GA-11 service integration on ONLY synthetic files."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

SOURCE=Path(__file__).with_name("Ga11VectorHeadlessMain.java")

def digest(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for part in iter(lambda:f.read(1024*1024),b""):
            h.update(part)
    return h.hexdigest()

def fixture(path, short=False):
    data=bytearray(48 if short else 4096)
    def word(slot,value):
        if 4*slot+4<=len(data):
            data[slot*4:slot*4+4]=value.to_bytes(4,"big")
    word(0,0x1000)
    word(1,0x400)
    word(2,0x400)  # Real Ghidra function entry
    word(3,0x402)  # Interior of same Function body
    word(4,0x600)  # Mapped nonfunction
    word(5,0x9000) # Unmapped
    word(6,0x401)  # Odd
    word(7,0)
    word(8,0xffffffff)
    if not short:
        for n in range(20,55):
            word(n,0x9000+2*n)  # >32 nonempty entries forces row cap
        data[0x400:0x406]=bytes.fromhex("4e714e714e75")
        # Separate synthetic MMIO routine for optional GA-18 hardware checks.
        data[0x500:0x50a]=bytes.fromhex("33fc40ca00fffa004e75")
        # Conditional CSBAR source candidates: two contradictory complete
        # words plus a real register-indirect STORE with UNKNOWN A0 target.
        data[0x520:0x52a]=bytes.fromhex("33fc387c00fffa4c4e75")
        data[0x530:0x53a]=bytes.fromhex("33fc387e00fffa4c4e75")
        data[0x540:0x544]=bytes.fromhex("30804e75")
    path.write_bytes(data)

def install(zip_path,target):
    with zipfile.ZipFile(zip_path) as z:
        paths=z.infolist()
        if len(paths)>10000 or not any(
                i.filename=="GhidrAssist/extension.properties" for i in paths):
            raise ValueError("Incomplete extension ZIP")
        count=0
        for i in paths:
            path=i.filename
            mode=(i.external_attr>>16)&0o170000
            if (not path.startswith("GhidrAssist/") or
                    ".." in Path(path).parts or "\\" in path or ":" in path
                    or path.startswith("/") or mode==0o120000):
                raise ValueError("Unsafe extension ZIP path")
            count+=i.file_size
            if count>250*1024*1024:raise ValueError("Oversized extension")
        props=z.read("GhidrAssist/extension.properties").decode("utf-8")
        if not re.search(r"(?m)^version=12\.1\.4\s*$",props):
            raise ValueError("Extension version must be 12.1.4")
        z.extractall(target)
    jar=target/"GhidrAssist/lib/GhidrAssist.jar"
    if not jar.is_file() or jar.stat().st_size<1024:
        raise ValueError("Extension jar missing")
    return jar

def call(command,cwd,env,log,timeout=180):
    with log.open("x",encoding="utf-8") as out:
        result=subprocess.run(command,cwd=cwd,env=env,
                              stdout=out,stderr=subprocess.STDOUT,
                              timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"Command failed exit={result.returncode}: {log.name}")

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra",required=True)
    parser.add_argument("--java-home",required=True)
    parser.add_argument("--extension-zip",required=True)
    parser.add_argument("--extension-sha256",required=True)
    parser.add_argument("--output",required=True)
    parser.add_argument("--strict-entry",action="store_true")
    parser.add_argument("--ga18-mode",choices=("none","overview","cache","startup","csbar","revision","simcr-alternatives","csbar-width",
                        "csbar-independent","csbar-identical","csbar-unknown-word",
                        "simcr-partial","vector-edit-undo","reset-interior","cache-program-isolation",
                        "generic-profile","trambar-source","csbar-mm0-reject",
                        "mmio-read-reference","csbar-csor-conditional",
                        "simcr-mm0-literal","trambar-unknown","csor-alternatives",
                        "branch-simcr","call-barrier","leaf-return","moveq-return","call-context","joint-source","two-hop","two-hop-indexed","two-hop-indexed-wrap","indirect-adjacent","indirect-bounded","indirect-reset-xref","branch-leaf","branch-cache","cancel-incomplete",
                        "function-stage-resume","function-rename","scoped-variable","agentic-evidence","receipt-restart",
                        "apply-preserve","provenance-csv","movec-vbr","vbr-relocation",
                        "ga14-two-program"),
                        default="none",help="Run GA-07/12 or GA-02/03 genuine headless source-evidence checks")
    args=parser.parse_args()
    out=Path(args.output).absolute()
    if out.is_symlink() or (out.exists() and
        (not out.is_dir() or any(out.iterdir()))):
        parser.error("output must be an empty ordinary directory")
    out.mkdir(parents=True,exist_ok=True)
    summary={"schema":1,"status":"BLOCKED","synthetic_only":True,
             "supervisor_ack":False,"strict_entry":args.strict_entry}
    try:
        ghidra=Path(args.ghidra).resolve(strict=True)
        java=Path(args.java_home).resolve(strict=True)
        package=Path(args.extension_zip).resolve(strict=True)
        if not ghidra.name.startswith("ghidra_12.1.4_PUBLIC"):
            raise ValueError("Wrong Ghidra installation")
        sha=digest(package)
        if sha!=args.extension_sha256.lower():
            raise ValueError("Actual extension ZIP SHA-256 does not match CI build")
        summary["extension_sha256"]=sha
        with tempfile.TemporaryDirectory(prefix="ga11-headless-") as temp:
            work=Path(temp)
            for name in ("home","cache","project","classes"):
                (work/name).mkdir()
            settings=work/"settings"
            ext=settings/("ci-ghidra")/"ghidra_12.1.4_PUBLIC"/"Extensions"
            ext.mkdir(parents=True)
            jar=install(package,ext)
            fixture(work/"vectors-full.bin")
            fixture(work/"vectors-short.bin",short=True)
            import_files=["vectors-full.bin","vectors-short.bin"]
            if args.ga18_mode=="ga14-two-program":
                compare=work/"vectors-compare.bin"
                fixture(compare)
                # Distinct original-import SHA without private firmware bytes.
                data=bytearray(compare.read_bytes())
                data[0x700]=0x5a
                compare.write_bytes(data)
                import_files.append("vectors-compare.bin")
            env=dict(os.environ)
            env["USER"]="ci"
            env["JAVA_HOME"]=str(java)
            env["PATH"]=str(java/"bin")+os.pathsep+env.get("PATH","")
            env["JAVA_TOOL_OPTIONS"]=(
                f"-Dapplication.settingsdir={settings} "
                f"-Dapplication.cachedir={work/'cache'} "
                f"-Duser.home={work/'home'} -Djava.awt.headless=true")
            headless=ghidra/"support/analyzeHeadless"
            for file in import_files:
                call([str(headless),str(work/"project"),"Ga11Vectors",
                     "-import",str(work/file),"-loader","BinaryLoader",
                     "-processor","68000:BE:32:CPU32","-cspec","default",
                     "-noanalysis"],work,env,out/(file+".import.log"))
            check=work/"project/Ga11Vectors.gpr"
            if not check.is_file():
                raise RuntimeError("Ghidra headless importer did not create project")
            jars=sorted(set(ghidra.rglob("*.jar"))|set(ext.rglob("*.jar")))
            cp=os.pathsep.join(str(x) for x in jars)
            call([str(java/"bin/javac"),"-cp",cp,"-d",
                  str(work/"classes"),str(SOURCE)],work,env,out/"compile.log")
            java_base=[str(java/"bin/java"),
                  "-Djava.system.class.loader=ghidra.GhidraClassLoader",
                  "-Djava.awt.headless=true",
                  f"-Dapplication.settingsdir={settings}",
                  f"-Dapplication.cachedir={work/'cache'}",
                  f"-Duser.home={work/'home'}",
                  "-cp",str(work/"classes")+os.pathsep+cp,
                  "Ga11VectorHeadlessMain",str(ghidra),str(work/"project")]
            if args.ga18_mode=="receipt-restart":
                # Separate Java/Ghidra processes share the SAME isolated
                # on-disk Program DB. Import happens exactly once.
                phase=out/"receipt-first-jvm"
                phase.mkdir()
                call(java_base+[str(phase),str(args.strict_entry).lower(),
                     "receipt-restart-write"],work,env,phase/"integration.log",
                     timeout=240)
                first=json.loads((phase/"result.json").read_text())
                if (first.get("state")!="PASSED_SYNTHETIC_REAL_GHIDRA_HEADLESS"
                    or first.get("rename_receipt_first_jvm_saved") is not True
                    or first.get("rename_receipt_first_jvm_source") is not True
                    or first.get("ga13_pointer_restart_first_jvm_saved") is not True
                    or first.get("ga13_pointer_restart_typed_current") is not True):
                    raise RuntimeError("First Ghidra JVM did not save rename receipt")
                summary["ga13_first_jvm_saved"]=True
                mode="receipt-restart-read"
            else:
                mode=args.ga18_mode
            call(java_base+[str(out),str(args.strict_entry).lower(),mode],
                 work,env,out/"integration.log",timeout=240)
            proof=json.loads((out/"result.json").read_text())
            if args.ga18_mode=="receipt-restart":
                # Both independently launched Java/Ghidra JVMs must report
                # the SAME saved per-function record, not just the fact
                # that some record exists after a second launch.
                for field in ("ga13_receipt_before","ga13_receipt_after",
                              "ga13_receipt_revision","ga13_receipt_source_sha"):
                    if field not in first or first[field]!=proof.get(field):
                        raise RuntimeError("Cross-JVM receipt changed: "+field)
                if (not isinstance(first.get("ga13_process_pid"),int)
                    or not isinstance(proof.get("ga13_process_pid"),int)
                    or first["ga13_process_pid"]==proof["ga13_process_pid"]):
                    raise RuntimeError("Ghidra restart did not use two JVM PIDs")
                if (proof.get("ga13_pointer_restart_second_jvm_verified") is not True
                    or proof.get("ga13_pointer_restart_typed_current") is not True
                    or first.get("ga13_pointer_restart_source") !=
                       proof.get("ga13_pointer_restart_source")
                    or first.get("ga13_pointer_restart_type_use") !=
                       proof.get("ga13_pointer_restart_type_use")
                    or not first.get("ga13_pointer_restart_type_use")):
                    raise RuntimeError("Second JVM lost pointer variable receipts")
                summary["ga13_pointer_receipts_survive_restart"]=True
                summary["ga13_pointer_type_use_cross_jvm"]=True
                summary["ga13_matching_persisted_fields"]=4
                summary["ga13_different_process_pids"]=True
            required=("function_entry_and_body_verified",
                      "production_flow_integration_verified",
                      "read_only_analyze_verified","no_runtime_vbr_isr_claim")
            if proof.get("state")!="PASSED_SYNTHETIC_REAL_GHIDRA_HEADLESS":
                raise RuntimeError("Missing genuine Ghidra integration PASS")
            for key in required:
                if proof.get(key) is not True:
                    raise RuntimeError("Missing proof: "+key)
            if proof.get("truncated_image_unreadable")!=244:
                raise RuntimeError("Missing truncated mapping proof")
            if args.ga18_mode != "none":
                mode_fields={
                    "overview":("synthetic_simcr_detected",
                        "overview_three_parts_verified","cpu32_scope_conservative"),
                    "cache":("cfg_stage_first_computed","cfg_stage_cache_reused",
                        "cfg_stage_clear_invalidated","cfg_stage_scope_isolated"),
                    "startup":("simcr_real_listing_pcode_verified",
                        "simcr_local_first_only_verified",
                        "listing_cfg_reconciliation_verified"),
                    "csbar":("csbar_real_literal_proposal_manual_only",
                        "csbar_real_conflicting_literals_blocked",
                        "unknown_store_all_cs_windows_blocked"),
                    "simcr-alternatives":("simcr_real_two_literals_detected",
                        "simcr_same_function_alternatives",
                        "simcr_write_once_runtime_unknown",
                        "simcr_alternatives_read_only"),
                    "csbar-width":("csbar_real_byte_store_detected",
                        "csbar_partial_width_rejected",
                        "csbar_positive_control_retained",
                        "csbar_width_read_only"),
                    "csbar-independent":(
                        "csbar_two_registers_independently_detected",
                        "csbar_distinct_windows_not_combined",
                        "csbar_independent_scan_read_only"),
                    "csbar-identical":(
                        "csbar_identical_sources_collapsed_to_candidate",
                        "csbar_two_distinct_site_origins",
                        "csbar_repeated_source_read_only"),
                    "csbar-unknown-word":(
                        "csbar_unknown_word_real_pcode",
                        "csbar_unknown_word_blocks_proposal",
                        "csbar_unknown_word_read_only"),
                    "simcr-partial":(
                        "simcr_real_partial_and_word_decoded",
                        "simcr_partial_unknown_alternative",
                        "simcr_partial_runtime_mm_unproven",
                        "simcr_partial_read_only"),
                    "vector-edit-undo":(
                        "vector_real_edit_reclassified",
                        "vector_native_undo_restored",
                        "vector_runtime_vbr_unproven",
                        "vector_scan_after_undo_read_only"),
                    "reset-interior":(
                        "reset_exact_entry_real_jsr_visible",
                        "reset_interior_real_function_not_entry",
                        "reset_interior_no_false_mmio_reachability",
                        "reset_interior_revision_cache_conservative",
                        "reset_interior_read_only"),
                    "cache-program-isolation":(
                        "cache_real_two_programs_isolated",
                        "cache_each_revision_reused_only_locally",
                        "cache_wrong_identity_fail_closed",
                        "cache_cross_program_read_only"),
                    "generic-profile":(
                        "generic_cpu32_kept_address_only",
                        "generic_mc68332_csbar_proposals_disabled",
                        "generic_model_switch_read_only"),
                    "trambar-source":(
                        "trambar_real_word_literal_decoded",
                        "trambar_conditional_window_only",
                        "trambar_real_analysis_read_only"),
                    "csbar-mm0-reject":(
                        "csbar_mm0_actual_source_decoded",
                        "csbar_mm0_unsafe_review_rejected",
                        "csbar_mm0_analysis_read_only"),
                    "mmio-read-reference":(
                        "mmio_real_read_disassembled",
                        "mmio_read_not_cfg_store",
                        "mmio_read_does_not_change_review",
                        "mmio_read_analysis_read_only"),
                    "csbar-csor-conditional":(
                        "csbar_csor_real_sources_detected",
                        "csbar_csor_not_active_cs_map",
                        "csbar_csor_review_manual_only",
                        "csbar_csor_analysis_read_only"),
                    "simcr-mm0-literal":(
                        "simcr_mm0_real_word_zero_detected",
                        "simcr_mm0_source_not_runtime_latch",
                        "simcr_mm0_scan_read_only"),
                    "trambar-unknown":(
                        "trambar_unknown_real_word_detected",
                        "trambar_unknown_no_ram_window",
                        "trambar_unknown_scan_read_only"),
                    "csor-alternatives":(
                        "csor_two_real_words_detected",
                        "csor_conflicting_alternatives_preserved",
                        "csor_no_active_map_inferred",
                        "csor_alternative_scan_read_only"),
                    "branch-simcr":(
                        "branch_real_cfg_two_sources",
                        "branch_local_first_alternatives",
                        "branch_runtime_mm_unknown","branch_read_only"),
                    "call-barrier":(
                        "call_real_jsr_barrier","call_clobbered_pointer_not_reused",
                        "call_alias_blocks_review","call_read_only"),
                    "branch-leaf":(
                        "branch_leaf_real_convergent_proven",
                        "branch_leaf_disagreeing_address_unknown",
                        "branch_leaf_call_history_uncertain",
                        "branch_leaf_generic_cpu32_conservative",
                        "branch_leaf_program_read_only"),
                    "branch-cache":(
                        "branch_leaf_real_convergent_proven",
                        "branch_leaf_disagreeing_address_unknown",
                        "branch_leaf_call_history_uncertain",
                        "branch_leaf_generic_cpu32_conservative",
                        "branch_leaf_program_read_only",
                        "cross_track_real_branch_source_proven",
                        "cross_track_real_function_checkpoints",
                        "cross_track_real_completed_stage_reused",
                        "cross_track_real_invalidate_recomputed",
                        "cross_track_real_program_read_only"),
                    "two-hop":(
                        "twohop_real_nested_jsr_decoded",
                        "twohop_independent_a0_d0",
                        "twohop_unknown_alias_not_promoted",
                        "twohop_not_review_apply",
                        "twohop_repeat_deterministic",
                        "twohop_generic_profile_conservative",
                        "twohop_read_only",
                        "twohop_actual_listing_revision_invalidation",
                        "twohop_actual_listing_rollback_safe",
                        "twohop_real_source_provenance_no_stale_apply",
                        "twohop_real_branch_convergence",
                        "twohop_real_multiple_leaf_functions",
                        "twohop_real_multiple_store_sites"),
                    "two-hop-indexed":(
                        "twohop_indexed_real_cpu32_decoded",
                        "twohop_indexed_real_nested_jsr",
                        "twohop_indexed_signed_word",
                        "twohop_indexed_context_isolation",
                        "twohop_indexed_unknown_d1",
                        "twohop_indexed_not_review_apply",
                        "twohop_indexed_repeat_deterministic",
                        "twohop_indexed_generic_cpu32_safe",
                        "twohop_indexed_read_only"),
                    "two-hop-indexed-wrap":(
                        "twohop_wrap_cpu32_index_scaled2",
                        "twohop_wrap_real_two_jsrs",
                        "twohop_wrap_signed_word_not_long",
                        "twohop_wrap_simcr_bus24",
                        "twohop_wrap_csbar_context_isolated",
                        "twohop_wrap_unknown_d1",
                        "twohop_wrap_never_review_apply",
                        "twohop_wrap_replay_deterministic",
                        "twohop_wrap_generic_cpu32_conservative",
                        "twohop_wrap_program_read_only"),
                    "indirect-adjacent":(
                        "indirect_adjacent_nop_call_xref_denied",
                        "indirect_adjacent_real_jsr",
                        "indirect_adjacent_shared_api_proof",
                        "indirect_adjacent_exact_function",
                        "indirect_adjacent_three_unknowns",
                        "indirect_adjacent_not_direct_cfg",
                        "indirect_adjacent_not_review_apply",
                        "indirect_adjacent_static_only",
                        "indirect_adjacent_repeat_deterministic",
                        "indirect_adjacent_generic_cpu32_safe",
                        "indirect_adjacent_untrusted_xref_unknown",
                        "indirect_adjacent_byte_proof_preserved",
                        "indirect_adjacent_program_read_only"),
                    "indirect-reset-xref":(
                        "indirect_reset_real_cpu32_computed",
                        "indirect_reset_untrusted_user_xref",
                        "indirect_reset_direct_positive_control",
                        "indirect_reset_no_false_mmio_isr",
                        "indirect_reset_mmio_unknown_propagated",
                        "indirect_reset_revision_cache_safe",
                        "indirect_reset_read_only_analysis"),
                    "indirect-bounded":(
                        "indirect_bounded_real_cpu32_jsrs",
                        "indirect_bounded_shared_api_bytes",
                        "indirect_bounded_nop_moveq",
                        "indirect_bounded_nop_only",
                        "indirect_bounded_three_unknowns",
                        "indirect_bounded_not_direct_cfg",
                        "indirect_bounded_not_review_apply",
                        "indirect_bounded_replay_deterministic",
                        "indirect_bounded_generic_cpu32_safe",
                        "indirect_bounded_program_read_only"),
                    "joint-source":(
                        "arg_direct_call_real_ghidra",
                        "arg_independent_call_sites",
                        "arg_unknown_alias_not_promoted",
                        "arg_not_review_apply",
                        "arg_generic_profile_conservative",
                        "arg_read_only",
                        "joint_onehop_vbr_same_program",
                        "joint_uncertainty_no_implicit_apply",
                        "joint_relocated_vector_classification",
                        "joint_generic_profile_off",
                        "joint_program_read_only"),
                    "call-context":(
                        "arg_direct_call_real_ghidra",
                        "arg_independent_call_sites",
                        "arg_unknown_alias_not_promoted",
                        "arg_not_review_apply",
                        "arg_generic_profile_conservative",
                        "arg_read_only"),
                    "leaf-return":(
                        "leaf_real_direct_return_constants",
                        "leaf_real_call_barrier_history_unknown",
                        "leaf_real_unproved_call_keeps_alias",
                        "leaf_real_generic_profile_conservative",
                        "leaf_real_program_read_only"),
                    "moveq-return":(
                        "moveq_real_cpu32_two_byte_opcode",
                        "moveq_real_signed_d0_return",
                        "moveq_real_four_byte_leaf",
                        "moveq_real_rte_rejected",
                        "moveq_real_simcr_may_source_only",
                        "moveq_real_generic_profile_conservative",
                        "moveq_real_program_read_only"),
                    "cancel-incomplete":(
                        "cancel_real_scan_mid_traversal",
                        "cancel_incomplete_rag_not_published",
                        "cancel_clean_retry_computed",
                        "cancel_complete_stage_reused",
                        "cancel_real_program_unchanged"),
                    "function-stage-resume":(
                        "function_stage_real_partial_cancelled",
                        "function_stage_completed_before_cancel",
                        "function_stage_retry_reused",
                        "function_stage_full_then_reused",
                        "function_stage_explicit_clear_invalidated",
                        "function_stage_no_partial_rag_or_edits"),
                    "function-rename":(
                        "rename_real_functions_and_collision",
                        "rename_atomic_rollback",
                        "rename_transactional_two_function_apply",
                        "rename_native_undo_restored",
                        "ga13_rename_audit_csv_live_revision",
                        "ga13_rename_audit_csv_undo_refusal",
                        "ga13_rename_audit_csv_redo_fresh"),
                    "agentic-evidence":(
                        "agentic_real_program_bounded_pages",
                        "agentic_real_program_revision_guard",
                        "agentic_source_incomplete_remains_explicit",
                        "agentic_read_only_revision_unchanged"),
                    "scoped-variable":(
                        "scoped_v2_type_use_receipts",
                        "scoped_real_pointer_param_local",
                        "scoped_atomic_rejection",
                        "scoped_explicit_apply",
                        "scoped_native_undo_redo",
                        "scoped_stale_revision_rejected",
                        "scoped_multi_function_namespace_independent",
                        "scoped_multi_function_duplicate_ordinal_rejected",
                        "scoped_multi_function_atomic_failure",
                        "scoped_multi_function_apply_undo_redo",
                        "scoped_multi_function_stale_replay_rejected",
                        "scoped_variable_approval_receipts",
                        "scoped_variable_receipt_undo_redo",
                        "scoped_variable_receipt_revision_stale",
                        "scoped_multifunction_receipt_rollback"),
                    "receipt-restart":(
                        "rename_receipt_second_jvm_reopened",
                        "rename_receipt_saved_name_and_source",
                        "rename_receipt_restart_read_only",
                        "ga13_pointer_restart_second_jvm_verified"),
                    "apply-preserve":(
                        "apply_real_label_protected",
                        "apply_real_typed_data_preserved",
                        "apply_existing_code_protected",
                        "apply_native_undo_restored"),
                    "provenance-csv":(
                        "provenance_actual_source_types",
                        "provenance_authorship_not_invented",
                        "provenance_csv_formula_escaped",
                        "provenance_csv_read_only"),
                    "vbr-relocation":(
                        "ga11_high_cpu32_vbr_no_alias",
                        "vbr_relocation_real_movec_decoded",
                        "vbr_relocation_exact_and_interior",
                        "vbr_relocation_edit_invalidates",
                        "vbr_relocation_undo_restores",
                        "vbr_relocation_generic_cpu32_not_device_profile",
                        "vbr_relocation_read_only"),
                    "movec-vbr":(
                        "movec_actual_cpu32_decoded",
                        "movec_source_vbr_recognized",
                        "movec_runtime_vbr_unknown",
                        "movec_vector_scan_read_only"),
                    "ga14-two-program":(
                        "ga14_two_program_distinct_sources",
                        "ga14_two_program_register_delta",
                        "ga14_two_program_byte_register_delta",
                        "ga14_two_program_vbr_delta",
                        "ga14_source_scoped_cs_not_merged",
                        "ga14_two_program_read_only"),
                    "revision":("revision_real_edit_invalidated",
                        "revision_stale_capture_rejected",
                        "revision_undo_invalidated",
                        "revision_redo_invalidated",
                        "revision_original_bytes_restored",
                        "revision_import_sha_stable"),
                }
                required_extra=mode_fields[args.ga18_mode]+(
                    "read_only_analysis_verified",)
                for key in required_extra:
                    if proof.get(key) is not True:
                        raise RuntimeError("Missing GA-18 real Ghidra proof: "+key)
                summary["ga18_mode"]=args.ga18_mode
                summary["ga18_hardware_verified"]=True
                if args.ga18_mode=="receipt-restart":
                    summary["ga13_distinct_ghidra_jvms"]=2
                    summary["ga13_same_saved_project_reopened"]=True
            summary.update({"status":"PASSED_SYNTHETIC_REAL_GHIDRA_HEADLESS",
                            "ghidra_version":"12.1.4",
                            "validated_fields":list(required),
                            "source":"self-built extension and synthetic fixture"})
    except (OSError,ValueError,RuntimeError,subprocess.TimeoutExpired,
            zipfile.BadZipFile) as exc:
        summary["reason"]=str(exc)[:400]
    (out/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary,indent=2))
    return 0 if summary["status"]=="PASSED_SYNTHETIC_REAL_GHIDRA_HEADLESS" else 1

if __name__=="__main__":
    sys.exit(main())
