#!/usr/bin/env python3
"""Real Ghidra 12.1.4 CodeBrowser test on two synthetic firmware images ONLY."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import struct
import zlib
import subprocess
import sys
import tempfile
import zipfile
import uuid
import stat
import time

from assertion_audit import validate_files, sha256 as byte_sha256
from gui06_protocol import verify as verify_bridge, reserve_run, read_private_capture

ROOT = Path(__file__).resolve().parents[2]
VERSION = "12.1.4"
SRC = ROOT / "tests/codebrowser_harness/CodeBrowserMmioMain.java"


def sha256(file):
    h=hashlib.sha256()
    with file.open("rb") as f:
        for part in iter(lambda:f.read(1024*1024),b""):
            h.update(part)
    return h.hexdigest()


def fixture(path, with_simcr):
    data=bytearray(1024)
    data[:8]=bytes.fromhex("0000100000000020")
    # Synthetic 68000: MOVE.W #$40CA,($00FFFA00).L ; RTS.
    data[0x20:0x2a]=(bytes.fromhex("33fc40ca00fffa004e75") if with_simcr
                       else bytes.fromhex("4e714e714e75"))
    # Separate disconnected MC68332 SYNCR literal candidate, not a
    # reachable reset path or executed peripheral clock configuration.
    if with_simcr:
        data[0x30:0x3a]=bytes.fromhex("33fcd08400fffa044e75")
        # Real CPU32: MOVEA.L #$00FFFA00,A0; MOVE.W #$40CA,(A0); RTS
        # This is a real two-instruction register-to-MMIO dataflow.
        data[0x40:0x4c]=bytes.fromhex("207c00fffa0030bc40ca4e75")
        # GA-04/07 real 68000 instruction: MOVE.W #$F803,
        # ($00FFFA4C).L; RTS. CSBAR0 only, no CSOR0 or CSPAR0 source.
        # The one-word MC68332 MM1 snapshot may decode a conditional
        # 64 KiB CS0 range, but NEVER asserts hardware activation.
        data[0x50:0x5a]=bytes.fromhex("33fcf80300fffa4c4e75")
        # Same pointer, then unknown A1 STORE; later A0 write.
        # An unresolved address must poison earlier MMIO state, not
        # masquerade as a second confirmed SIMCR configuration.
        data[0x60:0x74]=bytes.fromhex(
            "207c00fffa0030bc40ca32bc123430bc48484e75")
        # Independent MC68332 periodic interrupt control literal candidate:
        # MOVE.W #$07FF,($00FFFA22).L ; RTS. Static source only; neither
        # interrupt activation nor ISR execution is established.
        data[0x74:0x7e]=bytes.fromhex("33fc07ff00fffa224e75")
        # CPU32: A0=SIMCR, full SIMCR word, then overlapping high byte, then full word
        # write to SIMCR. A byte write is a candidate, not a known word.
        data[0x80:0x94]=bytes.fromhex(
            "207c00fffa0030bc40ca10bc00aa30bc48484e75")
        # Independent MC68332 periodic interrupt timer literal candidate:
        # MOVE.W #$01A5,($00FFFA24).L ; RTS. Static source only; no running
        # timer, actual period or interrupt activity is established.
        data[0x94:0x9e]=bytes.fromhex("33fc01a500fffa244e75")
        # Real 22-instruction Listing CFG. The first JVM interrupts after
        # one 16-iteration slice; the second JVM resumes the worklist.
        # MOVEA.L #$00FFFA00,A0; 17*NOP; MOVE.W #$4848,(A0); RTS.
        data[0xa0:0xce]=(bytes.fromhex("207c00fffa00")+
                         bytes.fromhex("4e71")*17+
                         bytes.fromhex("30bc48484e75"))
        # Real CPU32 branch joining two conflicting address-register
        # definitions: A0=SIMCR or A0=CSBAR7 before a single MOVE.W.
        # Source topology (static, not executed):
        # D0 MOVEA.L SIMCR,A0; D6 BNE.S E0; D8 MOVEA.L CSBAR7,A0;
        # DE BRA.S E6; E0 MOVEA.L SIMCR,A0; E6 MOVE.W #40CA,(A0); EA RTS.
        data[0xd0:0xec]=bytes.fromhex(
            "207c00fffa006608207c00fffa686006"
            "207c00fffa0030bc40ca4e75")
        # Independent MC68332 SYPCR full-register literal candidate:
        # MOVE.B #$AC,($00FFFA21).L ; RTS. Static source only; write-once
        # acceptance and watchdog/monitor execution are not established.
        data[0x10:0x1a]=bytes.fromhex("13fc00ac00fffa214e75")
        # Eight independent MC68332 Port E/F full-byte literal candidates.
        # Static source only: latch values, active directions, bus-control,
        # IRQ and MODCLK electrical state are NOT established.
        port_writes=(
            (0x100,0x81,0x00fffa11), # PORTE0
            (0x110,0x42,0x00fffa13), # PORTE1
            (0x120,0x81,0x00fffa15), # DDRE
            (0x130,0x81,0x00fffa17), # PEPAR
            (0x140,0x81,0x00fffa19), # PORTF0
            (0x150,0x42,0x00fffa1b), # PORTF1
            (0x160,0x81,0x00fffa1d), # DDRF
            (0x170,0x81,0x00fffa1f), # PFPAR
        )
        for pc,value,address in port_writes:
            data[pc:pc+10]=bytes.fromhex(
                f"13fc00{value:02x}{address:08x}4e75")
        # Independent MC68332 RSR address read candidate:
        # MOVE.B ($00FFFA07).L,D0 ; RTS. This is only a static source
        # reference; no live RSR byte or actual reset cause is observed.
        data[0x180:0x188]=bytes.fromhex("103900fffa074e75")
        # SWSR source-order candidates. First function has 55 -> NOP -> AA;
        # second has the reversed AA -> NOP -> 55 order. These are static
        # source bytes only; no watchdog execution/timing/success is implied.
        data[0x190:0x1a4]=bytes.fromhex(
            "13fc005500fffa274e7113fc00aa00fffa274e75")
        data[0x1b0:0x1c4]=bytes.fromhex(
            "13fc00aa00fffa274e7113fc005500fffa274e75")
        # TPU geometry-only references. No TPU field/value/channel semantics:
        # exact control-register start and final conventional parameter word.
        data[0x1d0:0x1da]=bytes.fromhex("33fc123400fffe004e75")
        data[0x1e0:0x1ea]=bytes.fromhex("33fc567800fffffe4e75")
        # QSM geometry-only references across control, QSPI and queue RAM.
        # No register value, serial activity or queue content is inferred.
        data[0x200:0x20a]=bytes.fromhex("33fc123400fffc004e75") # QSMCR
        data[0x210:0x21a]=bytes.fromhex("33fc567800fffc184e75") # SPCR0
        data[0x220:0x22a]=bytes.fromhex("13fc009a00fffd4f4e75") # CR15
        # TPURAM control-block geometry-only references. These literals do
        # not establish active base, test mode, RAM contents or runtime state.
        data[0x230:0x23a]=bytes.fromhex("33fc111100fffb004e75") # TRAMMCR
        data[0x240:0x24a]=bytes.fromhex("33fc222200fffb024e75") # TRAMTST
        data[0x250:0x25a]=bytes.fromhex("33fc333300fffb044e75") # TRAMBAR
        # Independent MC68332 CSPAR source words. Raw shared chip-select
        # pin-assignment candidates only; no active pin state is inferred.
        data[0x260:0x26a]=bytes.fromhex("33fc2f7f00fffa444e75") # CSPAR0
        data[0x270:0x27a]=bytes.fromhex("33fc00aa00fffa464e75") # CSPAR1
        # Nine Table D-2 SIM auxiliary geometry-only sources. These literals
        # are intentionally not decoded as test/control semantics.
        sim_aux=(
            (0x280,0x1234,0x00fffa02,16), # SIMTR
            (0x290,0x2345,0x00fffa08,16), # SIMTRE
            (0x2a0,0x3456,0x00fffa30,16), # TSTMSRA
            (0x2b0,0x4567,0x00fffa32,16), # TSTMSRB
            (0x2c0,0x5678,0x00fffa34,16), # TSTSC
            (0x2d0,0x6789,0x00fffa36,16), # TSTRC
            (0x2e0,0x789a,0x00fffa38,16), # CREG
            (0x2f0,0x89ab,0x00fffa3a,16), # DREG
            (0x300,0x005a,0x00fffa41,8),  # PORTC
        )
        for pc,value,address,width in sim_aux:
            if width==16:
                data[pc:pc+10]=bytes.fromhex(
                    f"33fc{value:04x}{address:08x}4e75")
            else:
                data[pc:pc+10]=bytes.fromhex(
                    f"13fc00{value:02x}{address:08x}4e75")
        # TPU CFSR0 geometry-only source used to prove direct-register RAG
        # focus without requiring the word "TPU" in the user query.
        data[0x310:0x31a]=bytes.fromhex("33fc9abc00fffe0c4e75")
    path.write_bytes(data)


def zip_extension(source, destination):
    with zipfile.ZipFile(source) as z:
        names=z.namelist()
        if len(names)>10000 or "GhidrAssist/extension.properties" not in names:
            raise ValueError("Not a complete GhidrAssist extension ZIP")
        total=0
        for info in z.infolist():
            path=info.filename
            mode=(info.external_attr>>16)&0o170000
            if (not path.startswith("GhidrAssist/") or
                    path.startswith("/") or ".." in Path(path).parts or
                    "\\" in path or ":" in path or mode==0o120000):
                raise ValueError("Unsafe ZIP member")
            total+=info.file_size
            if total>250*1024*1024:
                raise ValueError("Oversized extension")
        props=z.read("GhidrAssist/extension.properties").decode("utf-8")
        if not re.search(r"(?m)^version=12\.1\.4\s*$",props):
            raise ValueError("Not a Ghidra 12.1.4 extension")
        z.extractall(destination)
    jar=destination/"GhidrAssist/lib/GhidrAssist.jar"
    if not jar.is_file() or jar.stat().st_size<1024:
        raise ValueError("GhidrAssist.jar missing from extension")


def subprocess_checked(cmd, cwd, env, log, timeout):
    with log.open("x") as stream:
        p=subprocess.run(cmd,cwd=cwd,env=env,stdout=stream,
                         stderr=subprocess.STDOUT,timeout=timeout)
    if p.returncode:
        raise RuntimeError(f"Command failed: {log.name}, exit={p.returncode}")


def validate_cua_hold(hold,captured,run_id):
    """Necessary host-window lifecycle integrity, NEVER native CUA/ACK proof."""
    checks={
        "result":hold.get("result")=="LIVE_CUA_WINDOW_RELEASED_STRUCTURAL_ONLY",
        "run_id":hold.get("run_id")==run_id,
        "native_cua":hold.get("native_cua_verified") is False,
        "native_ack":hold.get("native_nonce_ack") is False,
        "supervisor_ack":hold.get("supervisor_ack") is False,
        "formal_pass":hold.get("formal_gui_pass") is False,
        "pre_xid":hold.get("pre_window_id")==captured.get("window_id"),
        "post_xid":hold.get("post_window_id")==captured.get("window_id"),
        "program":hold.get("program")=="synthetic-mmio.bin",
        "address":hold.get("address")=="0x00000020",
        "listing":hold.get("function")=="FUN_00000020",
        "decompiler":hold.get("decompiler_function")=="FUN_00000020",
        "fresh_run":hold.get("source_run_id_reused") is False,
    }
    failed=[key for key,ok in checks.items() if not ok]
    if failed:
        raise RuntimeError("BLOCKED_CUA_HOLD_INVALID_POST_STATE: "+",".join(failed))
    return True


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ghidra",required=True)
    ap.add_argument("--java-home",required=True)
    ap.add_argument("--extension-zip",required=True)
    ap.add_argument("--extension-sha256")
    ap.add_argument("--output",required=True)
    ap.add_argument("--timeout",type=int,default=300)
    ap.add_argument("--bridge-mode",choices=("off","ci","host"),default="off")
    ap.add_argument("--bridge-timeout",type=int,default=60)
    ap.add_argument("--automation-probe",action="store_true")
    ap.add_argument("--agentic-react-probe",action="store_true",
                    help="Actual ReAct/real Ghidra read-only tool/HTTP CLI model-free CI")
    ap.add_argument("--agentic-react-scenario",
                    choices=("normal","cancel","switch"),default="normal")
    ap.add_argument("--source-pairs-probe",action="store_true",
                    help="Live CodeBrowser source-pair pagination and versioned checkpoint test")
    ap.add_argument("--review-copy-probe",action="store_true",help="Separate isolated project-copy Review/Apply/Undo HTTP test")
    ap.add_argument("--review-copy-bad-sha",action="store_true",help="Verify invalid copy identity prevents Review before any edit")
    ap.add_argument("--cua-live",action="store_true",
                    help="Bounded live synthetic window for separate future native CUA")
    ap.add_argument("--cua-timeout",type=int,default=30)
    ap.add_argument("--cua-ci-response",choices=("none","release","unavailable",
                                                 "window-changed"),default="none",
                    help="CI-only synthetic host response; never a native CUA proof")
    args=ap.parse_args()
    if args.source_pairs_probe and (not args.automation_probe or
            args.review_copy_probe or args.agentic_react_probe or
            args.bridge_mode!="off" or args.cua_live):
        ap.error("--source-pairs-probe requires ordinary Automation probe, not review/agentic/CUA")
    if args.review_copy_bad_sha and not args.review_copy_probe:
        ap.error("--review-copy-bad-sha requires --review-copy-probe")
    if args.agentic_react_scenario!="normal" and not args.agentic_react_probe:
        ap.error("non-default ReAct scenario requires --agentic-react-probe")
    if args.agentic_react_probe and (not args.automation_probe or
            args.review_copy_probe or args.bridge_mode!="off" or args.cua_live):
        ap.error("--agentic-react-probe requires --automation-probe, no Review/CUA/bridge")
    if args.review_copy_probe and (not args.automation_probe or args.bridge_mode!="off" or args.cua_live):
        ap.error("--review-copy-probe requires --automation-probe, with bridge and CUA disabled")
    if args.timeout<90 or args.timeout>900:
        ap.error("timeout must be 90..900 seconds")
    if not 5<=args.bridge_timeout<=180:
        ap.error("bridge-timeout must be 5..180 seconds")
    if args.cua_live and args.bridge_mode!="off":
        ap.error("CUA hold is a separate mode; no previous X11 bridge replay")
    if not 5<=args.cua_timeout<=180:
        ap.error("cua-timeout must be 5..180 seconds")
    if args.cua_ci_response!="none" and not args.cua_live:
        ap.error("CI response requires --cua-live")
    run_id=uuid.uuid4().hex
    bridged=args.bridge_mode!="off" or args.cua_live
    target=Path(args.output).expanduser().absolute()
    if bridged:
        # Live output is a strict owner-private ga18-gui workspace.
        if (target.is_symlink() or not target.is_dir() or
                target.stat().st_uid!=os.getuid() or
                stat.S_IMODE(target.stat().st_mode)&0o077):
            ap.error("bridge requires existing owner-private 0700 workspace")
        evidence=target/"evidence"
        if evidence.exists():
            if (evidence.is_symlink() or not evidence.is_dir() or
                    evidence.stat().st_uid!=os.getuid() or
                    stat.S_IMODE(evidence.stat().st_mode)&0o077):
                ap.error("unsafe evidence root")
        else:
            evidence.mkdir(mode=0o700)
        try:
            out=reserve_run(target,run_id)
        except ValueError as exc:
            ap.error(str(exc))
    else:
        out=target
        if out.is_symlink() or (out.exists() and
                (not out.is_dir() or any(out.iterdir()))):
            ap.error("output must be empty non-symlink directory")
        out.mkdir(parents=True,exist_ok=True)
    os.umask(0o077)
    result={"schema":1,"status":"BLOCKED","test":"synthetic-codebrowser",
            "run_id":run_id,"bridge_mode":args.bridge_mode,
            "supervisor_ack":False,"human_visual_readback":"NOT_PERFORMED"}
    try:
        ghidra=Path(args.ghidra).resolve(strict=True)
        java=Path(args.java_home).resolve(strict=True)
        archive=Path(args.extension_zip).resolve(strict=True)
        if not ghidra.name.startswith("ghidra_12.1.4_PUBLIC"):
            raise RuntimeError("Ghidra 12.1.4 PUBLIC required")
        if not os.environ.get("DISPLAY"):
            raise RuntimeError("BLOCKED: no X11 DISPLAY")
        actual_sha=sha256(archive)
        if args.extension_sha256 and actual_sha!=args.extension_sha256.lower():
            raise RuntimeError("Extension ZIP SHA-256 mismatch")
        result["extension_sha256"]=actual_sha
        with tempfile.TemporaryDirectory(prefix="ga-codebrowser-only-") as root:
            work=Path(root)
            for name in ("home","project","cache","classes","index"):
                (work/name).mkdir()
            settings=work/"settings"
            user=os.environ.get("USER","ghidra-ci")
            ext=settings/(user+"-ghidra")/"ghidra_12.1.4_PUBLIC"/"Extensions"
            ext.mkdir(parents=True)
            zip_extension(archive,ext)
            fixture(work/"synthetic-mmio.bin",True)
            fixture(work/"guard-other.bin",False)
            if args.source_pairs_probe:
                subprocess_checked([sys.executable,
                    str(ROOT/"tools/generate-synthetic-reset-indirect-vbr.py"),
                    "--output",str(work/"synthetic-reset-indirect-vbr.bin")],
                    work,os.environ,out/"source-pairs-generator.log",30)
            env=dict(os.environ)
            env["JAVA_HOME"]=str(java)
            env["PATH"]=str(java/"bin")+os.pathsep+env.get("PATH","")
            env["JAVA_TOOL_OPTIONS"]=(
                f"-Dapplication.settingsdir={settings} "
                f"-Dapplication.cachedir={work/'cache'} "
                f"-Duser.home={work/'home'}")
            headless=ghidra/"support/analyzeHeadless"
            imports=["synthetic-mmio.bin","guard-other.bin"]
            if args.source_pairs_probe:
                imports.append("synthetic-reset-indirect-vbr.bin")
            for name in imports:
                cmd=[str(headless),str(work/"project"),"CodeBrowserFixture",
                     "-import",str(work/name),"-loader","BinaryLoader",
                     "-processor","68000:BE:32:CPU32","-cspec","default",
                     "-noanalysis"]
                subprocess_checked(cmd,work,env,out/(name+".import.log"),180)
            project=work/"project"/"CodeBrowserFixture.gpr"
            if not project.is_file():
                raise RuntimeError("Synthetic Ghidra project was not created")
            case_id="synthetic-codebrowser-001"
            conf={"ghidra":str(ghidra),"project_dir":str(work/"project"),
                  "index":str(work/"index"),"run_id":run_id,"case_id":case_id,
                  "bridge_timeout":args.bridge_timeout if args.bridge_mode!="off" else 0,
                  "cua_hold_seconds":args.cua_timeout if args.cua_live else 0,
                  "automation_probe":args.automation_probe,
                  "source_pairs_probe":args.source_pairs_probe,
                  "agentic_react_probe":args.agentic_react_probe,
                  "agentic_react_scenario":args.agentic_react_scenario}
            conf_path=work/"config.json"
            conf_path.write_text(json.dumps(conf),encoding="utf-8")
            jars=sorted(set(ghidra.rglob("*.jar")) | set(ext.rglob("*.jar")))
            cp=os.pathsep.join(map(str,jars))
            subprocess_checked([str(java/"bin/javac"),"-cp",cp,
                "-d",str(work/"classes"),str(SRC),
                str(SRC.parent/"CodeBrowserAssertionReceipt.java"),
                str(SRC.parent/"CodeBrowserCuaHold.java"),
                str(SRC.parent/"Ga15ScriptedReActFixture.java"),
                str(SRC.parent/"Ga12InterruptedCfgRestartFixture.java")],
                work,env,out/"compile.log",120)
            if args.automation_probe:
                # Exercise the production opt-in HTTP server in the same JVM
                # as the existing real Swing/CodeBrowser fixture.
                token=uuid.uuid4().hex+uuid.uuid4().hex
                env["JAVA_TOOL_OPTIONS"] += (
                    " -Dghidrassist.automation.enabled=true"
                    " -Dghidrassist.automation.ready="+str(out/"api-ready.json")+
                    " -Dghidrassist.automation.allowProgramSwitch=true")
                if args.review_copy_probe:
                    env["JAVA_TOOL_OPTIONS"] += (
                        " -Dghidrassist.automation.writeMode=AUTO_SAFE"
                        " -Dghidrassist.automation.reviewCopy=true"
                        " -Dghidrassist.automation.reviewCopyProject="+str(project)+
                        " -Dghidrassist.automation.reviewCopyProgram=/synthetic-mmio.bin"
                        " -Dghidrassist.automation.reviewCopySha256="+
                        ("0"*64 if args.review_copy_bad_sha else sha256(work/"synthetic-mmio.bin")))
                else:
                    env["JAVA_TOOL_OPTIONS"] += (
                        " -Dghidrassist.automation.syntheticWrites=true"
                        " -Dghidrassist.automation.project="+str(project)+
                        " -Dghidrassist.automation.openProgram=synthetic-mmio.bin")
                    if args.agentic_react_probe and args.agentic_react_scenario=="normal":
                        # Deliberately isolated opt-in sidecar creation; the
                        # production API remains disabled by default.
                        env["JAVA_TOOL_OPTIONS"] += (
                            " -Dghidrassist.automation.agenticBindingCreate=true"
                            " -Dghidrassist.automation.agenticBindingDir="+str(out))
            if args.automation_probe:
                env["GHIDRASSIST_AUTOMATION_TOKEN"]=token
            cmd=[str(java/"bin/java"),
                 "-Djava.system.class.loader=ghidra.GhidraClassLoader",
                 "-Djava.awt.headless=false",
                 f"-Dapplication.settingsdir={settings}",
                 f"-Dapplication.cachedir={work/'cache'}",
                 f"-Duser.home={work/'home'}",
                 "-cp",str(work/"classes")+os.pathsep+cp,
                 "CodeBrowserMmioMain",str(conf_path),str(out)]
            with (out/"java.log").open("x") as log:
                process=subprocess.Popen(cmd,cwd=work,env=env,
                    stdout=log,stderr=subprocess.STDOUT,
                    start_new_session=True)
                observer=None
                try:
                    if args.automation_probe:
                        # Wait for the actual production server before dispatching.
                        deadline=time.monotonic()+45
                        while not (out/"api-ready.json").is_file():
                            if process.poll() is not None:
                                raise RuntimeError("Ghidra exited before HTTP Automation ready")
                            if time.monotonic()>deadline:
                                raise RuntimeError("HTTP Automation readiness timed out")
                            time.sleep(0.05)
                        receipt=json.loads((out/"api-ready.json").read_text())
                        if receipt.get("schema")!=3 or not receipt.get("port"):
                            raise RuntimeError("Invalid HTTP Automation ready receipt")
                        from urllib.request import Request,urlopen
                        payload=json.dumps({"method":"ui.snapshot","params":{}}).encode()
                        request=Request(
                            "http://127.0.0.1:%d/rpc"%receipt["port"],data=payload,
                            headers={"Authorization":"Bearer "+token,
                                     "Content-Type":"application/json"},method="POST")
                        with urlopen(request,timeout=20) as reply:
                            snapshot=json.loads(reply.read())
                        if (snapshot.get("schema")!=3 or
                                snapshot.get("program")!="synthetic-mmio.bin" or
                                "hardware" not in snapshot.get("ui",{})):
                            raise RuntimeError("Production HTTP Swing snapshot invalid")
                        (out/"api-snapshot.json").write_text(json.dumps(snapshot,indent=2))
                        if args.agentic_react_probe:
                            # Create the short-lived bearer receipt only
                            # inside disposable private fixture workspace;
                            # never place it in the uploaded evidence output.
                            private_session=work/"ga15-react-session.json"
                            fd=os.open(private_session,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                            with os.fdopen(fd,"w",encoding="utf-8") as private:
                                json.dump({"schema":3,"port":receipt["port"],"token":token},private)
                            subprocess_checked(
                                [sys.executable,str(SRC.parent/"ga15_react_api_cli_controller.py"),
                                 "--session",str(private_session),"--output",str(out),
                                 "--scenario",args.agentic_react_scenario],
                                work,env,out/"ga15-react-controller.log",180)
                            e2e=json.loads((out/"ga15-react-e2e.json").read_text())
                            if (not e2e.get("real_react_execution") or
                                    not e2e.get("real_http_bearer_401") or
                                    not e2e.get("scenario_passed") or
                                    e2e.get("scenario")!=args.agentic_react_scenario):
                                raise RuntimeError("Actual ReAct+HTTP+CLI source proof incomplete")
                            if args.agentic_react_scenario=="normal" and (
                                    not e2e.get("offline_no_session_verify_and_read") or
                                    e2e.get("tool_calls")!=1):
                                raise RuntimeError("Actual ReAct+HTTP+CLI source proof incomplete")
                        def http_call(method,params=None):
                            message=json.dumps({"method":method,"params":params or {}}).encode()
                            trace_method=method.encode(
                                "ascii","backslashreplace").decode("ascii")
                            call=Request(
                                "http://127.0.0.1:%d/rpc"%receipt["port"],
                                data=message,
                                headers={"Authorization":"Bearer "+token,
                                         "Content-Type":"application/json"},
                                method="POST")
                            try:
                                with urlopen(call,timeout=30) as reply:
                                    data=json.loads(reply.read())
                                if args.source_pairs_probe:
                                    with (out/"source-pairs-rpc-methods.log").open("a") as trace:
                                        trace.write(trace_method+" OK"+chr(10))
                                return data
                            except HTTPError as failure:
                                if args.source_pairs_probe:
                                    with (out/"source-pairs-rpc-methods.log").open("a") as trace:
                                        trace.write(trace_method+" HTTP "+str(failure.code)+chr(10))
                                raise
                        # Idempotent same-project open, with no reload/DB edit.
                        current_open=http_call("project.program.open",
                            {"path":"/synthetic-mmio.bin"})
                        if (current_open.get("opened_program")!="synthetic-mmio.bin" or
                                current_open.get("active") is not True):
                            raise RuntimeError("Project program-open did not preserve active fixture")
                        from urllib.error import HTTPError
                        for unsafe_path in ("/../guard-other.bin","/missing.bin"):
                            try:
                                http_call("project.program.open",{"path":unsafe_path})
                            except HTTPError as error:
                                if error.code!=400: raise
                            else:
                                raise RuntimeError("Unsafe/missing project program path accepted")
                        # Every method has a closed parameter-name schema.
                        # Unknown fields must fail before endpoint execution rather
                        # than being silently ignored as a successful request.
                        schema_probe_address=http_call(
                            "listing.snapshot").get("address")
                        if not schema_probe_address:
                            raise RuntimeError(
                                "Missing Listing address for strict parameter probe")
                        unknown_param_routes=(
                            ("session.status",{"unexpected":True}),
                            ("listing.snapshot",{"unexpected":"ignored-before"}),
                            ("listing.range",{
                                "address":schema_probe_address,"offset":0,"limit":1,
                                "adress":schema_probe_address}),
                            ("project.program.open",{
                                "path":"/synthetic-mmio.bin","approved":True}),
                        )
                        unknown_denials=0
                        for method,bad_params in unknown_param_routes:
                            try:
                                http_call(method,bad_params)
                            except HTTPError as error:
                                if error.code!=400: raise
                            else:
                                raise RuntimeError(
                                    "Unknown Automation parameter was ignored: "+
                                    method+" "+str(bad_params))
                            unknown_denials+=1
                        if unknown_denials!=len(unknown_param_routes):
                            raise RuntimeError(
                                "Missing strict Automation parameter denials")
                        print("GA-18 CLOSED RPC PARAM SCHEMAS REAL HTTP PASS")

                        policy=http_call("session.status")
                        if (policy.get("write_mode")!="AUTO_SAFE" or
                                policy.get("production_writes_enabled") is not False or
                                policy.get("synthetic_write_pilot_enabled") is not (not args.review_copy_probe) or
                                policy.get("synthetic_write_pilot_authorized") is not
                                (not args.review_copy_probe) or
                                policy.get("review_copy_enabled") is not args.review_copy_probe or
                                policy.get("review_copy_authorized") is not
                                (args.review_copy_probe and not args.review_copy_bad_sha)):
                            raise RuntimeError("Synthetic write policy not correctly scoped: "+str(policy))
                        started=http_call("hardware.analyze")
                        if started.get("schema")!=3:
                            raise RuntimeError("HTTP Analyze failed")
                        deadline=time.monotonic()+45
                        while True:
                            state=http_call("hardware.task").get("task",{})
                            if state.get("state")=="COMPLETED":
                                break
                            if state.get("state")!="RUNNING" or time.monotonic()>deadline:
                                raise RuntimeError("HTTP hardware task did not complete: "+str(state))
                            time.sleep(0.08)
                        rows=http_call("hardware.mmio.rows",
                                       {"filter":"  SIMCR  ","offset":0,"limit":1})
                        table=rows.get("table",{})
                        if (table.get("total")!=1 or len(table.get("rows",[]))!=1 or
                                table.get("returned")!=1 or
                                table.get("next_offset")!=1 or
                                table.get("has_more") is not False or
                                table.get("filter")!="simcr" or
                                not isinstance(table.get("program_revision"),int) or
                                not isinstance(table.get("generation"),str)):
                            raise RuntimeError("Expected one fenced source-only SIMCR MMIO site: "+str(table))
                        mmio_revision=table["program_revision"]
                        mmio_generation=table["generation"]
                        mmio_filter=table["filter"]
                        mmio_end=http_call("hardware.mmio.rows",{
                            "filter":"SIMCR","offset":1,"limit":1,
                            "expected_revision":mmio_revision,
                            "expected_generation":mmio_generation,
                            "expected_filter":mmio_filter}).get("table",{})
                        if (mmio_end.get("rows")!=[] or
                                mmio_end.get("program_revision")!=mmio_revision or
                                mmio_end.get("generation")!=mmio_generation or
                                mmio_end.get("filter")!=mmio_filter or
                                mmio_end.get("next_offset")!=1 or
                                mmio_end.get("has_more") is not False):
                            raise RuntimeError("Anchored MMIO terminal page invalid: "+str(mmio_end))
                        for invalid in (
                            {"filter":"SIMCR","offset":1,"limit":1,
                             "expected_revision":mmio_revision,
                             "expected_generation":mmio_generation},
                            {"filter":"SYNCR","offset":1,"limit":1,
                             "expected_revision":mmio_revision,
                             "expected_generation":mmio_generation,
                             "expected_filter":mmio_filter},
                            {"filter":"SIMCR","offset":1,"limit":1,
                             "expected_revision":mmio_revision+1,
                             "expected_generation":mmio_generation,
                             "expected_filter":mmio_filter},
                            {"filter":"SIMCR","offset":1,"limit":1,
                             "expected_revision":mmio_revision,
                             "expected_generation":
                                "00000000-0000-0000-0000-000000000001",
                             "expected_filter":mmio_filter}):
                            try:
                                http_call("hardware.mmio.rows",invalid)
                            except HTTPError as error:
                                if error.code!=400: raise
                            else:
                                raise RuntimeError(
                                    "Unbound/stale MMIO continuation accepted: "+str(invalid))
                        site=table["rows"][0]
                        if site.get("register")!="SIMCR":
                            raise RuntimeError("Wrong MMIO register in HTTP table")
                        pc=site["pc"]
                        navigated=http_call("listing.goto",{"address":pc})
                        if navigated.get("requested_address","").lower()!=pc.lower().removeprefix("0x"):
                            raise RuntimeError("HTTP Listing navigation mismatch: "+str(navigated))
                        listing=http_call("listing.snapshot")
                        if int(listing.get("address","0"),16)!=int(pc,16):
                            raise RuntimeError("HTTP Listing did not reach SIMCR reference")
                        # GA-18 new read-only Listing pages through the live
                        # production HTTP server, not a reflective helper call.
                        page=http_call("listing.range",
                            {"address":pc,"offset":0,"limit":1}).get("listing_range",{})
                        instruction=page.get("rows",[])
                        if (page.get("returned")!=1 or len(instruction)!=1 or
                                int(instruction[0].get("instruction_address","0"),16)!=int(pc,16) or
                                not instruction[0].get("decoded") or
                                not instruction[0].get("bytes_hex") or
                                page.get("offset_unit")!="decoded_instructions"):
                            raise RuntimeError("HTTP Listing range invalid: "+str(page))
                        revision=page["revision"]
                        next_page=http_call("listing.range",
                            {"address":pc,"offset":1,"limit":1,
                             "expected_revision":revision}).get("listing_range",{})
                        if next_page.get("offset")!=1 or next_page.get("revision")!=revision:
                            raise RuntimeError("HTTP Listing page cursor/revision mismatch")
                        high_listing=http_call("listing.range",{
                            "address":pc,"offset":4097,"limit":1,
                            "expected_revision":revision}).get("listing_range",{})
                        if (high_listing.get("offset")!=4097 or
                                high_listing.get("rows")!=[] or
                                high_listing.get("has_more") is not False or
                                high_listing.get("total_known") is not True or
                                not isinstance(high_listing.get("total"),int)):
                            raise RuntimeError(
                                "Listing range did not expose post-4096 bounded offset: "+
                                str(high_listing))
                        from urllib.error import HTTPError
                        for invalid in (
                            {"address":pc,"offset":0,"limit":65},
                            {"address":pc,"offset":4160,"limit":1,
                             "expected_revision":revision},
                            {"address":pc,"offset":0,"limit":1,
                             "expected_revision":revision+1}):
                            try:
                                http_call("listing.range",invalid)
                            except HTTPError as error:
                                if error.code!=400: raise
                            else:
                                raise RuntimeError("Invalid Listing range request was accepted")

                        active=http_call("function.snapshot").get("function",{})
                        entry=active.get("entry")
                        if not entry:
                            raise RuntimeError("No real Ghidra function at current Listing site")
                        refs=http_call("function.xrefs.body",
                            {"direction":"outgoing","offset":0,"limit":100,
                             "expected_revision":revision,
                             "expected_entry":entry}).get("body_xrefs",{})
                        if (refs.get("entry")!=entry or refs.get("revision")!=revision or
                                refs.get("direction")!="outgoing"):
                            raise RuntimeError("HTTP whole-function XREF identity mismatch")
                        if not any(
                                row.get("direction")=="outgoing" and
                                row.get("source_in_body") is True and
                                int(row.get("to","0"),16)==0xFFFA00
                                for row in refs.get("rows",[])):
                            raise RuntimeError("HTTP body XREF missing real static SIMCR write")
                        body_next=refs.get("next_offset")
                        if not isinstance(body_next,int) or body_next<=0:
                            raise RuntimeError("HTTP body XREF did not publish a usable next offset")
                        body_terminal=http_call("function.xrefs.body",{
                            "direction":"outgoing","offset":body_next,"limit":1,
                            "expected_revision":revision,
                            "expected_entry":entry,
                            "expected_direction":"outgoing"}).get("body_xrefs",{})
                        if (body_terminal.get("entry")!=entry or
                                body_terminal.get("revision")!=revision or
                                body_terminal.get("direction")!="outgoing" or
                                body_terminal.get("offset")!=body_next):
                            raise RuntimeError(
                                "HTTP anchored body XREF continuation changed source identity")
                        if refs.get("total_known") is True and not refs.get("has_more"):
                            if (body_terminal.get("rows")!=[] or
                                    body_terminal.get("has_more") is not False):
                                raise RuntimeError(
                                    "HTTP body XREF terminal page was not stable and empty")
                        high_offset=http_call("function.xrefs.body",{
                            "direction":"outgoing","offset":4097,"limit":1,
                            "expected_revision":revision,
                            "expected_entry":entry,
                            "expected_direction":"outgoing"}).get("body_xrefs",{})
                        if (high_offset.get("offset")!=4097 or
                                high_offset.get("rows")!=[] or
                                high_offset.get("has_more") is not False or
                                high_offset.get("total_known") is not True or
                                high_offset.get("total")!=refs.get("total")):
                            raise RuntimeError(
                                "HTTP body XREF did not expose post-4096 bounded offset")
                        for changed_direction in ("incoming","both"):
                            try:
                                http_call("function.xrefs.body",{
                                    "direction":changed_direction,
                                    "offset":1,"limit":1,
                                    "expected_revision":revision,
                                    "expected_entry":entry,
                                    "expected_direction":"outgoing"})
                            except HTTPError as error:
                                if error.code!=400: raise
                            else:
                                raise RuntimeError(
                                    "Body XREF continuation accepted changed direction: "+
                                    changed_direction)
                        try:
                            http_call("function.xrefs.body",{
                                "direction":"outgoing","offset":1,"limit":1,
                                "expected_revision":revision,
                                "expected_entry":entry})
                        except HTTPError as error:
                            if error.code!=400: raise
                        else:
                            raise RuntimeError(
                                "Body XREF continuation accepted without direction receipt")
                        for invalid in (
                            {"direction":"outgoing","offset":0,"limit":101},
                            {"direction":"outgoing","offset":8192,"limit":1,
                             "expected_revision":revision,
                             "expected_entry":entry,
                             "expected_direction":"outgoing"},
                            {"direction":"outgoing","offset":0,"limit":1,
                             "expected_entry":"not-the-current-entry"},
                            {"direction":"outgoing","offset":0,"limit":1,
                             "expected_revision":revision+1}):
                            try:
                                http_call("function.xrefs.body",invalid)
                            except HTTPError as error:
                                if error.code!=400: raise
                            else:
                                raise RuntimeError("Invalid body XREF request was accepted")
                        # GA-12/15/18: real, authenticated public JSON-RPC
                        # must refuse noncanonical expected revisions and
                        # missing page identity without leaking mixed evidence.
                        malformed=(str(revision),revision+0.5,True,False,
                                   None,[],{},-1,2**63,1e100)
                        refused=0
                        for method,base in (
                            ("listing.range",
                                {"address":pc,"offset":1,"limit":1}),
                            ("function.xrefs.body",
                                {"direction":"outgoing","offset":1,"limit":1,
                                 "expected_entry":entry,
                                 "expected_direction":"outgoing"})):
                            for value in malformed:
                                bad={**base,"expected_revision":value}
                                try:
                                    http_call(method,bad)
                                except HTTPError as error:
                                    if error.code!=400:raise
                                else:
                                    raise RuntimeError(
                                        "Coerced Program revision accepted: "+
                                        method+" "+str(value))
                                refused+=1
                            for bad in (base,{**base,"expected_revision":revision,
                                             **({"expected_entry":""}
                                                if method=="function.xrefs.body"
                                                else {})}):
                                if method=="listing.range" and "expected_revision" in bad:
                                    continue
                                try:
                                    http_call(method,bad)
                                except HTTPError as error:
                                    if error.code!=400:raise
                                else:
                                    raise RuntimeError(
                                        "Unbound continuation accepted: "+str(bad))
                                refused+=1
                        if refused<22:
                            raise RuntimeError("Expected strict pagination negative coverage")
                        print("GA-12/15 RPC CANONICAL REVISION AND PAGE IDENTITY PASS")
                        print("PASS: production HTTP Listing range + function body XREF guards")
                        # Production HTTP traversal, same actual CodeBrowser Program.
                        paths_reply=http_call("analysis.paths",
                            {"origin":"reset","max_depth":4,"offset":0,"limit":10})
                        graph=paths_reply.get("paths",{})
                        if (graph.get("root","").lower().removeprefix("0x")!="00000020" or
                                graph.get("reachable_count")!=1 or
                                graph.get("total_paths")!=1 or
                                len(graph.get("paths",[]))!=1):
                            raise RuntimeError("HTTP direct-call traversal invalid: "+str(graph))
                        evidence=graph["paths"][0]
                        if (int(evidence.get("write_site","0"),16)!=0x20 or
                                int(evidence.get("mmio_target","0"),16)!=0xFFFA00 or
                                evidence.get("call_sites")!=[]):
                            raise RuntimeError("HTTP MMIO write evidence invalid: "+str(evidence))
                        second_page=http_call("analysis.paths",
                            {"origin":graph["origin"],
                             "max_depth":graph["max_depth"],
                             "offset":1,"limit":1,
                             "expected_revision":graph["revision"],
                             "expected_root":graph["root"],
                             "expected_origin":graph["origin"],
                             "expected_max_depth":graph["max_depth"]}).get("paths",{})
                        if (second_page.get("total_paths")!=1 or
                                second_page.get("paths")!=[] or
                                second_page.get("root")!=graph["root"] or
                                second_page.get("revision")!=graph["revision"] or
                                second_page.get("next_offset")!=1 or
                                second_page.get("has_more") is not False):
                            raise RuntimeError("HTTP anchored paths pagination invalid")
                        # Read-only Review gates: make the generic CPU32
                        # precondition explicit because earlier probes may
                        # have selected MC68332 in this same CodeBrowser.
                        generic=http_call("hardware.profile.select",
                                          {"profile":"CPU32_SURVEY"})
                        if "CPU32" not in generic.get("ui",{}).get(
                                "hardware",{}).get("profile",""):
                            raise RuntimeError("Explicit generic CPU32 profile not selected")
                        # Generic CPU32 must not inherit MC68332 proposals;
                        # explicit profile selection does not edit the database.
                        from urllib.error import HTTPError
                        try:
                            http_call("hardware.review.preview",{"offset":0,"limit":10})
                        except HTTPError as error:
                            if error.code != 400:
                                raise
                        else:
                            raise RuntimeError("Generic CPU32 received concrete Review proposals")
                        selected=http_call("hardware.profile.select",
                                           {"profile":"MC68332_USER_SELECTED"})
                        if "MC68332" not in selected.get("ui",{}).get("hardware",{}).get("profile",""):
                            raise RuntimeError("Explicit hardware profile not selected")
                        http_call("hardware.analyze")
                        deadline=time.monotonic()+45
                        while True:
                            review_task=http_call("hardware.task").get("task",{})
                            if review_task.get("state")=="COMPLETED":
                                break
                            if review_task.get("state")!="RUNNING" or time.monotonic()>deadline:
                                raise RuntimeError("MC68332 Review prerequisite analysis incomplete")
                            time.sleep(0.08)
                        try:
                            http_call("hardware.mmio.rows",{
                                "filter":"SIMCR","offset":1,"limit":1,
                                "expected_revision":mmio_revision,
                                "expected_generation":mmio_generation,
                                "expected_filter":mmio_filter})
                        except HTTPError as error:
                            if error.code!=400: raise
                        else:
                            raise RuntimeError(
                                "New Analyze revived an old CPU32 MMIO generation")
                        if args.source_pairs_probe:
                            # A THIRD isolated real CPU32 Program (not the GUI
                            # MMIO baseline) supplies two disassembled JSR/MOVEC
                            # source pairs to the actual production HTTP server.
                            opened=http_call("project.program.open",
                                {"path":"/synthetic-reset-indirect-vbr.bin"})
                            if (opened.get("opened_program")!="synthetic-reset-indirect-vbr.bin"
                                    or opened.get("active") is not True):
                                raise RuntimeError("Native source-pair Program did not activate")
                            http_call("hardware.profile.select",
                                {"profile":"CPU32_SURVEY"})
                            http_call("hardware.analyze")
                            deadline=time.monotonic()+60
                            while True:
                                task=http_call("hardware.task").get("task",{})
                                if task.get("state")=="COMPLETED": break
                                if task.get("state")!="RUNNING" or time.monotonic()>deadline:
                                    raise RuntimeError("Generic native source fixture Analyze failed: "+str(task))
                                time.sleep(0.07)
                            try:
                                http_call("hardware.source_pairs.page",{"offset":0,"limit":1})
                            except HTTPError as error:
                                if error.code!=400: raise
                            else:
                                raise RuntimeError("Generic CPU32 inherited MC68332 source inventory")
                            http_call("hardware.profile.select",
                                {"profile":"MC68332_USER_SELECTED"})
                            http_call("hardware.analyze")
                            deadline=time.monotonic()+60
                            while True:
                                task=http_call("hardware.task").get("task",{})
                                if task.get("state")=="COMPLETED": break
                                if task.get("state")!="RUNNING" or time.monotonic()>deadline:
                                    raise RuntimeError("Native MCU source fixture Analyze failed: "+str(task))
                                time.sleep(0.07)
                            p1=http_call("hardware.source_pairs.page",
                                {"offset":0,"limit":1})["source_pairs"]
                            source_report_first=http_call("analysis.report",
                                {"format":"markdown","offset":0,"limit":64})["report"]
                            if (not source_report_first.get("generation") or
                                    source_report_first.get("program_path")!=
                                    "/synthetic-reset-indirect-vbr.bin"):
                                raise RuntimeError("Real source report missing Program binding")
                            if (p1.get("schema")!=1 or p1.get("total_pairs")!=2
                                    or p1.get("offset")!=0 or p1.get("next_offset")!=1
                                    or p1.get("has_more") is not True
                                    or p1.get("omitted_indirect")!=1
                                    or p1.get("displayed")!=1
                                    or p1.get("profile")!="MC68332_USER_SELECTED"
                                    or not isinstance(p1.get("generation"),str)
                                    or p1.get("stage_epoch",-1)<0
                                    or p1["rows"][0].get("indirectPc")!=0x138
                                    or p1["rows"][0].get("vbrPc")!=0x144):
                                raise RuntimeError("Native source-pairs first HTTP page invalid: "+str(p1))
                            params={"offset":1,"limit":1,
                                "expected_revision":p1["revision"],
                                "expected_generation":p1["generation"]}
                            p2=http_call("hardware.source_pairs.page",params)["source_pairs"]
                            if (p2.get("total_pairs")!=2 or p2.get("displayed")!=1
                                    or p2.get("has_more") is not False
                                    or p2.get("next_offset")!=2
                                    or p2.get("generation")!=p1["generation"]
                                    or p2["rows"][0].get("indirectPc")!=0x206
                                    or p2["rows"][0].get("vbrPc")!=0x208):
                                raise RuntimeError("Native source-pairs second HTTP page invalid: "+str(p2))
                            pend=http_call("hardware.source_pairs.page",
                                {"offset":2,"limit":1,
                                 "expected_revision":p1["revision"],
                                 "expected_generation":p1["generation"]})["source_pairs"]
                            if pend.get("rows")!=[] or pend.get("has_more") is not False:
                                raise RuntimeError("End of source inventory was not empty")
                            for bad_params in (
                                    {"offset":1,"limit":1},
                                    {"offset":0,"limit":33},
                                    {**params,"expected_revision":p1["revision"]+1},
                                    {**params,"expected_generation":"forged-old-generation"}):
                                try:
                                    http_call("hardware.source_pairs.page",bad_params)
                                except HTTPError as error:
                                    if error.code!=400: raise
                                else:
                                    raise RuntimeError("Untrusted source pair cursor accepted: "+
                                                       str(bad_params))
                            # Real static source cursor: noncanonical JSON
                            # revisions, non-UUID generation/run, missing
                            # identity and out-of-range integers are denied.
                            invalid_revision=(str(p1["revision"]),
                                p1["revision"]+0.5,True,None,[],{},
                                -1,2**63,1e100)
                            invalid_generation=(True,None,[],{},1234,
                                "old-generation",p1["generation"]+"-extra")
                            refused=0
                            for value in invalid_revision:
                                bad={**params,"expected_revision":value}
                                try:
                                    http_call("hardware.source_pairs.page",bad)
                                except HTTPError as error:
                                    if error.code!=400:raise
                                else:
                                    raise RuntimeError(
                                        "Invalid source revision accepted: "+str(value))
                                refused+=1
                            for value in invalid_generation:
                                bad={**params,"expected_generation":value}
                                try:
                                    http_call("hardware.source_pairs.page",bad)
                                except HTTPError as error:
                                    if error.code!=400:raise
                                else:
                                    raise RuntimeError(
                                        "Invalid source generation accepted: "+str(value))
                                refused+=1
                            if refused!=len(invalid_revision)+len(invalid_generation):
                                raise RuntimeError("Missing strict source-pair denial")
                            print("GA-12 SOURCE PAIRS EXACT REVISION/UUID PASS")
                            for field in ("offset","limit"):
                                for value in ("1",1.5,True,None,[],{},-1,
                                              2**31,1e100):
                                    untrusted={**params,field:value}
                                    try:
                                        http_call("hardware.source_pairs.page",untrusted)
                                    except HTTPError as error:
                                        if error.code!=400:raise
                                    else:
                                        raise RuntimeError(
                                            "Noncanonical source page accepted: "+str(untrusted))
                            print("GA-12 SOURCE-PAIR STRICT JSON PAGE LIMITS PASS")
                            # Exercise actual installed CLI, versioned local
                            # no-overwrite checkpoint and offline verifier.
                            private=work/"ga18-source-pairs-session.json"
                            fd=os.open(private,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                            with os.fdopen(fd,"w",encoding="utf-8") as handle:
                                json.dump({"schema":3,"port":receipt["port"],"token":token},handle)
                            agent=str(ROOT/"tools/ghidrassist-agent")
                            # The shipped CLI must preserve the opaque report
                            # cursor verbatim; not reinterpret it as a number.
                            subprocess_checked([sys.executable,agent,"--session",
                                str(private),"report","--offset","1",
                                "--limit","64","--expected-report-revision",
                                source_report_first["revision"],
                                "--expected-generation",
                                source_report_first["generation"]],
                                work,env,out/"report-cursor-cli-valid.json",30)
                            cli_page=json.loads((out/"report-cursor-cli-valid.json").read_text())
                            if (cli_page.get("report",{}).get("generation")!=
                                    source_report_first["generation"]):
                                raise RuntimeError("Real CLI report cursor changed")
                            incomplete=subprocess.run([sys.executable,agent,
                                "--session",str(private),"report",
                                "--offset","1","--limit","64"],
                                cwd=work,env=env,capture_output=True,text=True,
                                timeout=30)
                            if incomplete.returncode==0:
                                raise RuntimeError("CLI accepted unbound report continuation")
                            source_checkpoint=out/"source-pairs-v1-checkpoint.json"
                            subprocess_checked([sys.executable,agent,"--session",
                                str(private),"source-pairs-checkpoint","--output",
                                str(source_checkpoint),"--page-size","1"],
                                work,env,out/"source-pairs-cli-export.log",60)
                            subprocess_checked([sys.executable,agent,"--session",
                                str(private),"source-pairs-verify","--input",
                                str(source_checkpoint)],
                                work,env,out/"source-pairs-cli-verify.log",30)
                            # Full hardware report is captured through
                            # MULTIPLE real bearer RPC pages; no Ghidra Apply
                            # or file writes inside the server. The CLI must
                            # verify the same Program/generation at the final
                            # end-of-report sentinel before atomic local save.
                            report_checkpoint=out/"real-hardware-report-checkpoint.json"
                            subprocess_checked([sys.executable,agent,"--session",
                                str(private),"report-checkpoint","--output",
                                str(report_checkpoint),"--format","markdown",
                                "--page-size","128"],work,env,
                                out/"report-checkpoint-cli-save.log",60)
                            subprocess_checked([sys.executable,agent,"--session",
                                str(out/"missing-offline-session.json"),
                                "report-checkpoint-verify","--input",
                                str(report_checkpoint)],work,env,
                                out/"report-checkpoint-cli-verify.log",30)
                            offline_report=json.loads(
                                (out/"report-checkpoint-cli-verify.log").read_text())
                            report_record=json.loads(report_checkpoint.read_text())
                            if (not offline_report["verified"] or
                                    not offline_report["complete"] or
                                    offline_report["apply_authorized"] or
                                    offline_report["model_state_restored"] or
                                    offline_report["report_generation"]!=
                                    source_report_first["generation"] or
                                    len(report_record["payload"]["content"])<=128 or
                                    report_record["payload"]["metadata"]["program_path"]!=
                                    "/synthetic-reset-indirect-vbr.bin"):
                                raise RuntimeError("Incomplete or stale full report checkpoint")
                            duplicate_report=subprocess.run(
                                [sys.executable,agent,"--session",str(private),
                                 "report-checkpoint","--output",
                                 str(report_checkpoint),"--format","markdown",
                                 "--page-size","128"],
                                cwd=work,env=env,capture_output=True,
                                text=True,timeout=60)
                            if duplicate_report.returncode==0:
                                raise RuntimeError("Report checkpoint unexpectedly overwritten")
                            print("GA-12 REAL GHIDRA MULTIPAGE ATOMIC REPORT SNAPSHOT PASS")
                            # Atomic cross-format snapshot: all three
                            # report SHA digests are captured in one Ghidra
                            # EDT call before and after the paged extraction.
                            shared_manifest=http_call(
                                "analysis.report.manifest",{})["manifest"]
                            if (shared_manifest["program_path"]!=
                                    "/synthetic-reset-indirect-vbr.bin" or
                                    set(shared_manifest["formats"])!=
                                    {"markdown","config_csv","names_csv"} or
                                    shared_manifest["formats"]["markdown"]["generation"]!=
                                    source_report_first["generation"]):
                                raise RuntimeError(
                                    "Hardware three-format manifest lacks source identity")
                            try:
                                http_call("analysis.report.manifest",{"apply_authorized":True})
                            except HTTPError as error:
                                if error.code!=400:raise
                            else:
                                raise RuntimeError(
                                    "Read-only manifest accepted privileged request")
                            report_set=out/"real-hardware-report-set.json"
                            subprocess_checked([sys.executable,agent,"--session",
                                str(private),"report-set-checkpoint",
                                "--output",str(report_set),"--page-size","128"],
                                work,env,out/"report-set-cli-capture.log",70)
                            subprocess_checked([sys.executable,agent,"--session",
                                str(out/"nonexistent-report-set-session.json"),
                                "report-set-verify","--input",str(report_set)],
                                work,env,out/"report-set-cli-verify.log",30)
                            checked_set=json.loads(
                                (out/"report-set-cli-verify.log").read_text())
                            saved_set=json.loads(report_set.read_text())
                            if (not checked_set["verified"] or
                                    checked_set["apply_authorized"] or
                                    checked_set["model_state_restored"] or
                                    checked_set["program_path"]!=
                                    "/synthetic-reset-indirect-vbr.bin" or
                                    set(checked_set["formats"])!=
                                    {"markdown","config_csv","names_csv"} or
                                    saved_set["payload"]["manifest"]!=shared_manifest or
                                    not all(isinstance(
                                        saved_set["payload"]["reports"][fmt],str)
                                        for fmt in checked_set["formats"])):
                                raise RuntimeError(
                                    "Actual Ghidra combined report receipt incomplete")
                            duplicate_set=subprocess.run(
                                [sys.executable,agent,"--session",str(private),
                                 "report-set-checkpoint","--output",str(report_set),
                                 "--page-size","128"],
                                cwd=work,env=env,capture_output=True,text=True,
                                timeout=70)
                            if duplicate_set.returncode==0:
                                raise RuntimeError("Report-set snapshot overwritten")
                            print("GA-12 REAL GHIDRA THREE-REPORT ATOMIC SET PASS")

                            offline=json.loads((out/"source-pairs-cli-verify.log").read_text())
                            if (offline.get("verified") is not True or
                                    offline.get("total_pairs")!=2 or
                                    offline.get("bounded_source_complete") is not False or
                                    offline.get("resume_authorized") is not False):
                                raise RuntimeError("Local native checkpoint claimed false completeness")
                            # Repeated writes are denied, never replace saved proof.
                            duplicate=subprocess.run([sys.executable,agent,
                                "--session",str(private),"source-pairs-checkpoint",
                                "--output",str(source_checkpoint),"--page-size","1"],
                                cwd=work,env=env,capture_output=True,text=True,timeout=60)
                            if duplicate.returncode==0:
                                raise RuntimeError("Source-pair checkpoint overwrote prior result")
                            # Program selection itself must retire a cursor
                            # even when the original source bytes are unchanged.
                            http_call("project.program.open",{"path":"/guard-other.bin"})
                            try:
                                http_call("analysis.report.manifest",{})
                            except HTTPError as error:
                                if error.code!=400:raise
                            else:
                                raise RuntimeError(
                                    "Manifest leaked after switching Ghidra Program")
                            try:
                                http_call("analysis.export",{
                                    "format":"markdown","offset":1,"limit":64,
                                    "expected_revision":source_report_first["revision"],
                                    "expected_generation":source_report_first["generation"]})
                            except HTTPError as error:
                                if error.code!=400:raise
                            else:
                                raise RuntimeError("Old report leaked after Program switch")
                            try:
                                http_call("hardware.source_pairs.page",params)
                            except HTTPError as error:
                                if error.code!=400:raise
                            else:
                                raise RuntimeError("Source page leaked after Program switch")
                            http_call("project.program.open",
                                {"path":"/synthetic-reset-indirect-vbr.bin"})
                            http_call("hardware.profile.select",
                                {"profile":"MC68332_USER_SELECTED"})
                            http_call("hardware.analyze")
                            deadline=time.monotonic()+60
                            while True:
                                task=http_call("hardware.task").get("task",{})
                                if task.get("state")=="COMPLETED": break
                                if task.get("state")!="RUNNING" or time.monotonic()>deadline:
                                    raise RuntimeError("Source generation restart failed: "+str(task))
                                time.sleep(0.07)
                            fresh=http_call("hardware.source_pairs.page",
                                {"offset":0,"limit":1})["source_pairs"]
                            fresh_report=http_call("analysis.report",
                                {"format":"markdown","offset":0,"limit":64})["report"]
                            fresh_manifest=http_call(
                                "analysis.report.manifest",{})["manifest"]
                            if (fresh_manifest["program_revision"]!=
                                    shared_manifest["program_revision"] or
                                    fresh_manifest["formats"]["markdown"]["generation"]==
                                    shared_manifest["formats"]["markdown"]["generation"]):
                                raise RuntimeError(
                                    "Same-input Analyze resurrected a previous report manifest")
                            if (fresh_report["program_revision"]!=
                                    source_report_first["program_revision"] or
                                    fresh_report["generation"]==
                                    source_report_first["generation"]):
                                raise RuntimeError(
                                    "Rerun with same Program revision revived old report generation")
                            try:
                                http_call("analysis.report",{
                                    "format":"markdown","offset":1,"limit":64,
                                    "expected_revision":source_report_first["revision"],
                                    "expected_generation":source_report_first["generation"]})
                            except HTTPError as error:
                                if error.code!=400:raise
                            else:
                                raise RuntimeError(
                                    "Old report cursor reused after same-input Analyze rerun")
                            if fresh.get("generation")==p1["generation"]:
                                raise RuntimeError("New Analyze revived old source-pair cursor")
                            try:
                                http_call("hardware.source_pairs.page",params)
                            except HTTPError as error:
                                if error.code!=400:raise
                            else:
                                raise RuntimeError("Old source pair cursor accepted after new analysis")
                            (out/"source-pairs-real-rpc.json").write_text(json.dumps({
                                "schema":1,"real_codebrowser":True,
                                "real_bearer_jsonrpc":True,"native_program":
                                    "synthetic-reset-indirect-vbr.bin",
                                "original_revision":p1["revision"],
                                "source_generation_changed":True,
                                "all_observed_rows":[p1["rows"][0],p2["rows"][0]],
                                "omitted_indirect":1,"total_pairs":2,
                                "generic_cpu32_denied":True,
                                "malformed_cursors_denied":True,
                                "switched_program_denied":True,
                                "local_checkpoint_sha256":offline["payload_sha256"],
                                "local_checkpoint_complete":False,
                                "no_production_write":True},indent=2))
                            # Restore the baseline program, profile and
                            # complete analysis for all existing GUI assertions.
                            http_call("project.program.open",
                                {"path":"/synthetic-mmio.bin"})
                            http_call("hardware.profile.select",
                                {"profile":"MC68332_USER_SELECTED"})
                            http_call("hardware.analyze")
                            deadline=time.monotonic()+60
                            while True:
                                task=http_call("hardware.task").get("task",{})
                                if task.get("state")=="COMPLETED": break
                                if task.get("state")!="RUNNING" or time.monotonic()>deadline:
                                    raise RuntimeError("Original CodeBrowser analysis not restored")
                                time.sleep(0.07)
                        # Real CodeBrowser / HTTP API: safe control and evidence
                        # endpoints (never mutate the Ghidra database).
                        changed=http_call("ui.tab.select",{"tab":"Hardware Analysis"})
                        if changed.get("ui",{}).get("selected_tab")!="Hardware Analysis":
                            raise RuntimeError("Tab selection did not reach Swing UI")
                        try:
                            http_call("ui.tab.select",{"tab":"nonexistent"})
                        except HTTPError as error:
                            if error.code!=400: raise
                        else:
                            raise RuntimeError("Unknown UI tab was accepted")
                        report_first=None
                        for method in ("analysis.report","analysis.export"):
                            page=http_call(method,{"format":"markdown","offset":0,"limit":128}).get("report",{})
                            if (page.get("format")!="markdown" or
                                    not 0<len(page.get("text",""))<=128 or
                                    page.get("total_characters",0)<len(page["text"]) or
                                    not isinstance(page.get("revision"),str) or
                                    not isinstance(page.get("generation"),str) or
                                    page.get("stage_epoch",-1)<0 or
                                    not page.get("import_sha256") or
                                    page.get("profile")!="MC68332_USER_SELECTED" or
                                    page.get("program_path")!="/synthetic-mmio.bin"):
                                raise RuntimeError("Hardware evidence page invalid: "+str(page))
                            if report_first is None:
                                report_first=page
                            elif page["generation"]!=report_first["generation"]:
                                raise RuntimeError("Report/export served different generations")
                            cursor={"expected_revision":page["revision"],
                                    "expected_generation":page["generation"]}
                            end=http_call(method,{"format":"markdown",
                                "offset":page["total_characters"],"limit":128,
                                **cursor}).get("report",{})
                            if (end.get("text")!="" or end.get("more") is not False or
                                    end.get("generation")!=page["generation"]):
                                raise RuntimeError("End-of-report page invalid")
                            for bad in (
                                {"format":"markdown","offset":1,"limit":128},
                                {"format":"markdown","offset":1,"limit":128,
                                 "expected_revision":page["revision"]},
                                {"format":"markdown","offset":1,"limit":128,
                                 "expected_generation":page["generation"]},
                                {"format":"markdown","offset":1,"limit":128,
                                 **{**cursor,"expected_revision":page["revision"]+"-old"}},
                                {"format":"markdown","offset":1,"limit":128,
                                 **{**cursor,"expected_generation":
                                    "00000000-0000-0000-0000-000000000000"}},
                                {"format":"markdown","offset":1,"limit":128,
                                 **{**cursor,"expected_revision":0}},
                                {"format":"markdown","offset":1,"limit":128,
                                 **{**cursor,"expected_generation":True}}):
                                try:
                                    http_call(method,bad)
                                except HTTPError as error:
                                    if error.code!=400:raise
                                else:
                                    raise RuntimeError(
                                        "Unbound or malformed report page accepted: "+str(bad))
                        for format_name in ("config_csv","names_csv"):
                            first=http_call("analysis.report",
                                {"format":format_name,"offset":0,"limit":64})["report"]
                            if (first["generation"]==report_first["generation"] or
                                    first["format"]!=format_name):
                                raise RuntimeError("Report format shared a stale cursor")
                            try:
                                http_call("analysis.report",{
                                    "format":format_name,"offset":1,"limit":64,
                                    "expected_revision":first["revision"],
                                    "expected_generation":report_first["generation"]})
                            except HTTPError as error:
                                if error.code!=400:raise
                            else:
                                raise RuntimeError("Cross-format report cursor accepted")
                        try:
                            http_call("analysis.report",{"format":"markdown","offset":0,"limit":8193})
                        except HTTPError as error:
                            if error.code!=400: raise
                        else:
                            raise RuntimeError("Unbounded report page was accepted")
                        # Same real bearer-authenticated CodeBrowser API:
                        # NO endpoint may coerce a quoted, fractional,
                        # Boolean, null, container, negative or overflowing
                        # page selector through Gson getAsInt().
                        page_routes=(
                            ("analysis.report",{"format":"markdown"}),
                            ("analysis.export",{"format":"markdown"}),
                            ("hardware.mmio.rows",{"filter":"SIMCR"}),
                            ("hardware.review.preview",{}),
                            ("listing.range",{"address":pc}),
                            ("function.xrefs.body",{"direction":"outgoing"}),
                            ("function.xrefs",{}),
                            ("decompiler.status",{}),
                            ("analysis.paths",{"origin":"reset","max_depth":4}),
                        )
                        illegal_page_values=("1",1.5,True,False,None,[],{},
                                             -1,2**31,1e100)
                        page_denials=0
                        for method,base in page_routes:
                            for field in ("offset","limit"):
                                for value in illegal_page_values:
                                    args_page={**base,"offset":0,"limit":1,field:value}
                                    try:
                                        http_call(method,args_page)
                                    except HTTPError as error:
                                        if error.code!=400:raise
                                    else:
                                        raise RuntimeError(
                                            "Noncanonical paged RPC accepted: "+
                                            method+" "+field+" "+str(value))
                                    page_denials+=1
                        if page_denials!=len(page_routes)*2*len(illegal_page_values):
                            raise RuntimeError("Missing deterministic page selector denials")
                        print("GA-12/18 BOUNDED JSON OFFSET/LIMIT 180 REAL RPC DENIALS PASS")

                        # String selectors are actual bounded JSON strings.
                        # Gson getAsString() would otherwise coerce numbers and
                        # booleans; numeric Listing addresses are especially
                        # dangerous because e.g. 32 can parse as a real address.
                        string_routes=(
                            ("listing.range",{"offset":0,"limit":1},"address"),
                            ("listing.goto",{},"address"),
                            ("analysis.paths",{"offset":0,"limit":1,
                                               "max_depth":4},"origin"),
                            ("function.xrefs",{"offset":0,"limit":1},
                                               "expected_entry"),
                            ("function.mmio.refs",{"offset":0,"limit":1},
                                                   "expected_entry"),
                            ("ui.tab.select",{},"tab"),
                            ("project.program.open",{},"path"),
                            ("ui.table.select",{"row":0},"table"),
                            ("analysis.report",{"offset":0,"limit":1},"format"),
                            ("hardware.profile.select",{},"profile"),
                        )
                        illegal_string_values=(32,1.5,True,False,None,[],{})
                        string_denials=0
                        for method,base,field in string_routes:
                            for value in illegal_string_values:
                                try:
                                    http_call(method,{**base,field:value})
                                except HTTPError as error:
                                    if error.code!=400: raise
                                else:
                                    raise RuntimeError(
                                        "Non-string RPC selector was coerced: "+
                                        method+" "+field+" "+str(value))
                                string_denials+=1
                        if string_denials!=len(string_routes)*len(illegal_string_values):
                            raise RuntimeError("Missing canonical string selector denials")

                        oversized_strings=(
                            ("listing.range",{"offset":0,"limit":1},
                                "address","A"*129),
                            ("ui.tab.select",{},"tab","T"*129),
                            ("project.program.open",{},"path","/"+("p"*1024)),
                            ("analysis.report",{"offset":0,"limit":1},
                                "format","f"*33),
                            ("hardware.profile.select",{},"profile","p"*65),
                        )
                        for method,base,field,value in oversized_strings:
                            try:
                                http_call(method,{**base,field:value})
                            except HTTPError as error:
                                if error.code!=400: raise
                            else:
                                raise RuntimeError(
                                    "Oversized RPC selector was accepted: "+
                                    method+" "+field)
                        try:
                            http_call("m"*65,{})
                        except HTTPError as error:
                            if error.code!=400: raise
                        else:
                            raise RuntimeError("Oversized RPC method name was accepted")
                        print("GA-18 CANONICAL STRING SELECTOR REAL RPC DENIALS PASS: "+
                              str(string_denials+len(oversized_strings)+1))

                        # JSON escapes can encode an isolated UTF-16 surrogate
                        # even though the transport bytes themselves are ASCII.
                        # Reject it before any Ghidra/path/UI consumer sees it.
                        malformed_selector="bad\ud800"
                        try:
                            http_call("listing.range",{
                                "address":malformed_selector,
                                "offset":0,"limit":1})
                        except HTTPError as error:
                            if error.code!=400: raise
                        else:
                            raise RuntimeError(
                                "Malformed UTF-16 selector was accepted")
                        try:
                            http_call("bad\ud800",{})
                        except HTTPError as error:
                            if error.code!=400: raise
                        else:
                            raise RuntimeError(
                                "Malformed UTF-16 RPC method was accepted")

                        # Invalid UTF-8 bytes must be rejected, not silently
                        # replacement-decoded into U+FFFD by java.lang.String.
                        malformed_bytes=(
                            b'{"method":"session.status","params":{"x":"' +
                            bytes([0xff]) + b'"}}')
                        malformed_request=Request(
                            "http://127.0.0.1:%d/rpc"%receipt["port"],
                            data=malformed_bytes,
                            headers={"Authorization":"Bearer "+token,
                                     "Content-Type":"application/json"},
                            method="POST")
                        try:
                            with urlopen(malformed_request,timeout=30) as reply:
                                reply.read()
                        except HTTPError as error:
                            if error.code!=400: raise
                        else:
                            raise RuntimeError(
                                "Malformed UTF-8 Automation request was accepted")
                        print("GA-18 STRICT UNICODE RPC INPUT 3 REAL DENIALS PASS")

                        canonical_payload=b'{"method":"session.status","params":{}}'
                        canonical_base="http://127.0.0.1:%d"%receipt["port"]

                        # The canonical media type may carry an explicit UTF-8
                        # charset parameter and must still reach the RPC.
                        charset_request=Request(
                            canonical_base+"/rpc",
                            data=canonical_payload,
                            headers={"Authorization":"Bearer "+token,
                                     "Content-Type":"application/json; charset=utf-8"},
                            method="POST")
                        with urlopen(charset_request,timeout=30) as reply:
                            charset_reply=json.loads(reply.read())
                        if charset_reply.get("status")!="READY":
                            raise RuntimeError(
                                "Canonical JSON charset request did not reach RPC")

                        for label,url,content_type in (
                            ("query-alias",canonical_base+"/rpc?alias=1",
                             "application/json"),
                            ("wrong-media-type",canonical_base+"/rpc",
                             "text/plain"),
                        ):
                            envelope_request=Request(
                                url,data=canonical_payload,
                                headers={"Authorization":"Bearer "+token,
                                         "Content-Type":content_type},
                                method="POST")
                            try:
                                with urlopen(envelope_request,timeout=30) as reply:
                                    reply.read()
                            except HTTPError as error:
                                if error.code!=400: raise
                            else:
                                raise RuntimeError(
                                    "Noncanonical HTTP RPC envelope accepted: "+label)
                        print("GA-18 CANONICAL HTTP ENVELOPE 2 REAL DENIALS PASS")

                        # A declared oversize body is knowably invalid from
                        # headers alone. Do not spend one of the bounded RPC
                        # workers waiting for a slow/missing request body.
                        with socket.create_connection(
                                ("127.0.0.1",receipt["port"]),timeout=5) as raw_rpc:
                            raw_rpc.settimeout(5)
                            raw_rpc.sendall((
                                "POST /rpc HTTP/1.1\r\n"
                                "Host: 127.0.0.1\r\n"
                                "Authorization: Bearer "+token+"\r\n"
                                "Content-Type: application/json\r\n"
                                "Content-Length: 65537\r\n"
                                "\r\n").encode("ascii"))
                            first_line=b""
                            while b"\r\n" not in first_line:
                                chunk=raw_rpc.recv(256)
                                if not chunk:
                                    break
                                first_line+=chunk
                                if len(first_line)>1024:
                                    raise RuntimeError(
                                        "Oversize Content-Length response header unbounded")
                        if (not first_line.startswith(b"HTTP/1.1 400 ") or
                                b"connection: close" not in first_line.lower()):
                            raise RuntimeError(
                                "Oversize declared RPC body was not rejected with connection close: "+
                                repr(first_line[:320]))
                        print("GA-18 OVERSIZE CONTENT-LENGTH FAIL-FAST REAL HTTP PASS")

                        # Keep valid HTTP/1.1 chunked framing, but never accept
                        # a request that presents two competing body lengths.
                        chunked_payload=b'{"method":"session.status","params":{}}'
                        with socket.create_connection(
                                ("127.0.0.1",receipt["port"]),timeout=5) as raw_rpc:
                            raw_rpc.settimeout(5)
                            head=(
                                "POST /rpc HTTP/1.1\r\n"
                                "Host: 127.0.0.1\r\n"
                                "Authorization: Bearer "+token+"\r\n"
                                "Content-Type: application/json\r\n"
                                "Transfer-Encoding: chunked\r\n"
                                "Connection: close\r\n\r\n").encode("ascii")
                            body=(
                                ("%X\r\n"%len(chunked_payload)).encode("ascii")+
                                chunked_payload+b"\r\n0\r\n\r\n")
                            raw_rpc.sendall(head+body)
                            response=b""
                            while len(response)<65536:
                                part=raw_rpc.recv(4096)
                                if not part: break
                                response+=part
                        if (not response.startswith(b"HTTP/1.1 200 ") or
                                b'"status":"READY"' not in response):
                            raise RuntimeError(
                                "Canonical chunked Automation RPC rejected: "+
                                repr(response[:320]))

                        oversized_chunk=b"x"*(65536+1)
                        with socket.create_connection(
                                ("127.0.0.1",receipt["port"]),timeout=5) as raw_rpc:
                            raw_rpc.settimeout(5)
                            head=(
                                "POST /rpc HTTP/1.1\r\n"
                                "Host: 127.0.0.1\r\n"
                                "Authorization: Bearer "+token+"\r\n"
                                "Content-Type: application/json\r\n"
                                "Transfer-Encoding: chunked\r\n"
                                "\r\n").encode("ascii")
                            body=(
                                ("%X\r\n"%len(oversized_chunk)).encode("ascii")+
                                oversized_chunk+b"\r\n0\r\n\r\n")
                            raw_rpc.sendall(head+body)
                            oversized_response=b""
                            while b"\r\n\r\n" not in oversized_response:
                                part=raw_rpc.recv(512)
                                if not part: break
                                oversized_response+=part
                                if len(oversized_response)>4096:
                                    raise RuntimeError(
                                        "Oversized chunked response header unbounded")
                        if (not oversized_response.startswith(b"HTTP/1.1 400 ") or
                                b"connection: close" not in oversized_response.lower()):
                            raise RuntimeError(
                                "Oversized chunked RPC body did not force close: "+
                                repr(oversized_response[:320]))

                        with socket.create_connection(
                                ("127.0.0.1",receipt["port"]),timeout=5) as raw_rpc:
                            raw_rpc.settimeout(5)
                            raw_rpc.sendall((
                                "POST /rpc HTTP/1.1\r\n"
                                "Host: 127.0.0.1\r\n"
                                "Authorization: Bearer "+token+"\r\n"
                                "Content-Type: application/json\r\n"
                                "Transfer-Encoding: chunked\r\n"
                                "Content-Length: "+str(len(chunked_payload))+"\r\n"
                                "\r\n").encode("ascii")+
                                ("%X\r\n"%len(chunked_payload)).encode("ascii")+
                                chunked_payload+b"\r\n0\r\n\r\n")
                            mixed=b""
                            while b"\r\n" not in mixed:
                                part=raw_rpc.recv(256)
                                if not part: break
                                mixed+=part
                                if len(mixed)>1024:
                                    raise RuntimeError(
                                        "Mixed-framing response header unbounded")
                        if (not mixed.startswith(b"HTTP/1.1 400 ") or
                                b"connection: close" not in mixed.lower()):
                            raise RuntimeError(
                                "Ambiguous framing was not rejected with connection close: "+
                                repr(mixed[:320]))
                        print("GA-18 UNAMBIGUOUS HTTP FRAMING REAL RPC PASS")

                        # Request JSON must have one structural interpretation
                        # before method dispatch. Raw fixtures are necessary:
                        # json.dumps() cannot emit duplicate object keys.
                        ambiguous_requests=(
                            ("duplicate-method",
                             b'{"method":"session.status","method":"listing.snapshot","params":{}}'),
                            ("escaped-duplicate-method",
                             b'{"method":"session.status","m\\u0065thod":"listing.snapshot","params":{}}'),
                            ("duplicate-address",
                             b'{"method":"listing.range","params":{"address":"00000020","\\u0061ddress":"00000022","offset":0,"limit":1}}'),
                            ("unknown-root-field",
                             b'{"method":"session.status","params":{},"extra":1}'),
                            ("params-not-object",
                             b'{"method":"session.status","params":[]}'),
                            ("root-not-object",b'[]'),
                            ("nonfinite-number",
                             b'{"method":"session.status","params":{"ignored":NaN}}'),
                            ("trailing-json",
                             b'{"method":"session.status","params":{}} {}'),
                            ("oversized-integer",
                             b'{"method":"session.status","params":{"ignored":'+
                             b'9'*65+b'}}'),
                            ("excessive-nesting",
                             b'{"method":"session.status","params":{"ignored":'+
                             b'['*70+b'0'+b']'*70+b'}}'),
                        )
                        for label,payload in ambiguous_requests:
                            structural_request=Request(
                                canonical_base+"/rpc",
                                data=payload,
                                headers={"Authorization":"Bearer "+token,
                                         "Content-Type":"application/json"},
                                method="POST")
                            try:
                                with urlopen(structural_request,timeout=30) as reply:
                                    reply.read()
                            except HTTPError as error:
                                if error.code!=400: raise
                            else:
                                raise RuntimeError(
                                    "Ambiguous/unbounded JSON request accepted: "+label)
                        print("GA-18 UNAMBIGUOUS JSON REQUEST 10 REAL DENIALS PASS")
                        try:
                            http_call("hardware.cancel")
                        except HTTPError as error:
                            if error.code!=400: raise
                        else:
                            raise RuntimeError("Cancellation incorrectly accepted without a task")
                        reviewed=http_call("hardware.review.preview",{"offset":0,"limit":10})
                        proposals=reviewed.get("review",{})
                        if (not proposals.get("total") or not proposals.get("rows") or
                                "PREVIEW ONLY" not in proposals.get("scope","") or
                                not isinstance(proposals.get("program_revision"),int) or
                                not isinstance(proposals.get("generation"),str) or
                                proposals.get("returned")!=len(proposals.get("rows",[])) or
                                proposals.get("next_offset")!=len(proposals.get("rows",[]))):
                            raise RuntimeError("Concrete fenced read-only Review failed: "+str(proposals))
                        review_revision=proposals["program_revision"]
                        review_generation=proposals["generation"]
                        review_page=http_call("hardware.review.preview",{
                            "offset":1,"limit":1,
                            "expected_revision":review_revision,
                            "expected_generation":review_generation}).get("review",{})
                        if (review_page.get("program_revision")!=review_revision or
                                review_page.get("generation")!=review_generation or
                                review_page.get("offset")!=1 or
                                review_page.get("returned")!=len(review_page.get("rows",[])) or
                                review_page.get("next_offset")!=
                                    1+len(review_page.get("rows",[]))):
                            raise RuntimeError("Anchored Review continuation invalid: "+str(review_page))
                        for invalid in (
                            {"offset":1,"limit":1,
                             "expected_revision":review_revision},
                            {"offset":1,"limit":1,
                             "expected_revision":review_revision+1,
                             "expected_generation":review_generation},
                            {"offset":1,"limit":1,
                             "expected_revision":review_revision,
                             "expected_generation":
                                "00000000-0000-0000-0000-000000000001"}):
                            try:
                                http_call("hardware.review.preview",invalid)
                            except HTTPError as error:
                                if error.code!=400: raise
                            else:
                                raise RuntimeError(
                                    "Unbound/stale Review continuation accepted: "+str(invalid))
                        selected_row=http_call("ui.table.select",
                            {"table":"hardware.mmio","row":0}).get("selection",{})
                        if (selected_row.get("table")!="hardware.mmio" or
                                selected_row.get("row")!=0 or
                                selected_row.get("selected") is not True or
                                not selected_row.get("pc")):
                            raise RuntimeError("MMIO JTable selection failed: "+str(selected_row))
                        try:
                            http_call("ui.table.select",{"table":"hardware.mmio","row":999999})
                        except HTTPError as error:
                            if error.code!=400: raise
                        else:
                            raise RuntimeError("Out-of-range JTable selection accepted")
                        # GA-08/12/18: requests touching UI row selection or
                        # guarded Review/Apply preparation must never coerce
                        # noncanonical JSON indices or mint approval tokens.
                        invalid_indices=("0",1.5,True,False,None,[],{},
                                         -1,4097,2**31,1e100)
                        strict_index_denials=0
                        for method,field,base in (
                            ("hardware.review.prepare","index",{}),
                            ("hardware.apply.prepare","index",{}),
                            ("ui.table.select","row",{"table":"hardware.mmio"})):
                            for value in invalid_indices:
                                try:
                                    http_call(method,{**base,field:value})
                                except HTTPError as error:
                                    if error.code!=400:raise
                                else:
                                    raise RuntimeError(
                                        "Noncanonical Review/UI index accepted: "+
                                        method+" "+str(value))
                                strict_index_denials+=1
                            try:
                                http_call(method,base)
                            except HTTPError as error:
                                if error.code!=400:raise
                            else:
                                raise RuntimeError(
                                    "Missing Review/UI index silently accepted: "+method)
                            strict_index_denials+=1
                        if strict_index_denials!=36:
                            raise RuntimeError("Missing strict Review index regression")
                        print("GA-08/12/18 REAL JSON-RPC STRICT ROW/INDEX 36 DENIALS PASS")
                        candidates=[row for row in proposals["rows"]
                                    if row.get("kind")=="MEMORY" and row.get("state")=="READY"
                                    and row.get("selected_by_default") and
                                    not row.get("name","").startswith("CS") and
                                    "CANDIDATE" not in row.get("name","")]
                        if not candidates:
                            raise RuntimeError("No safe synthetic memory item for Apply")
                        chosen=candidates[0]
                        if args.review_copy_bad_sha:
                            from urllib.error import HTTPError
                            try:
                                http_call("hardware.review.prepare",{"index":chosen["index"]})
                            except HTTPError as error:
                                response=error.read().decode("utf-8",errors="replace")
                                if error.code!=400 or "copy receipt" not in response:
                                    raise RuntimeError("Incorrect denial for source SHA mismatch: "+response)
                            else:
                                raise RuntimeError("Untrusted project copy SHA was accepted")
                            if http_call("session.status").get("review_copy_authorized") is not False:
                                raise RuntimeError("Mismatched copy remains authorized")
                            result.update(status="EXPECTED_REVIEW_COPY_SHA_DENIAL",
                                          synthetic_only=True,database_edits=False,
                                          source_identity_denied=True)
                            return 0
                        prepare_method=("hardware.review.prepare" if args.review_copy_probe else "hardware.apply.prepare")
                        apply_method=("hardware.review.apply" if args.review_copy_probe else "hardware.apply.commit")
                        undo_method=("hardware.review.undo" if args.review_copy_probe else "hardware.apply.undo")
                        # A previously valid report cursor must never
                        # survive an actual isolated synthetic Apply/Undo.
                        report_before_apply=http_call(
                            "analysis.report.manifest",{})["manifest"]
                        if (report_before_apply["program_path"]!="/synthetic-mmio.bin" or
                                set(report_before_apply["formats"])!=
                                {"markdown","config_csv","names_csv"}):
                            raise RuntimeError("Missing pre-Apply native report manifest")
                        prepared=http_call(prepare_method,{"index":chosen["index"]})["approval"]
                        if args.review_copy_probe:
                            if (prepared.get("project_program_path")!="/synthetic-mmio.bin" or
                                    prepared.get("source_sha256","").lower()!=sha256(work/"synthetic-mmio.bin") or
                                    "WORKING COPY" not in prepared.get("scope","") or
                                    prepared.get("preflight_state")!="READY" or
                                    prepared.get("planned_changes")!=1 or
                                    prepared.get("applied") is not False or
                                    not prepared.get("preflight_description")):
                                raise RuntimeError("Review-copy approval was not tied to exact source/program")

                        try:
                            http_call(apply_method,{"token":"invalid","name":prepared["name"]})
                        except HTTPError as error:
                            if error.code!=400: raise
                        else:
                            raise RuntimeError("Wrong approval token accepted")
                        try:
                            http_call(apply_method,
                                      {"token":prepared["token"],"name":prepared["name"]})
                        except HTTPError as error:
                            if error.code!=400: raise
                        else:
                            raise RuntimeError("Consumed approval token accepted")
                        prepared=http_call(prepare_method,{"index":chosen["index"]})["approval"]
                        applied=http_call(apply_method,
                                          {"token":prepared["token"],"name":prepared["name"]})["apply"]
                        if applied.get("changed")!=1 or applied.get("skipped")!=0:
                            raise RuntimeError("Synthetic Apply outcome mismatch")
                        for method,payload in (
                            ("analysis.report.manifest",{}),
                            ("analysis.export",{
                                "format":"markdown","offset":1,"limit":64,
                                "expected_revision":report_before_apply["revision"],
                                "expected_generation":
                                    report_before_apply["formats"]["markdown"]["generation"]})):
                            try:
                                http_call(method,payload)
                            except HTTPError as error:
                                if error.code!=400:raise
                            else:
                                raise RuntimeError(
                                    "Actual Ghidra Apply retained stale report: "+method)
                        if args.review_copy_probe and (
                                applied.get("revision_before")!=prepared.get("revision") or
                                applied.get("revision_after")==applied.get("revision_before") or
                                applied.get("source_sha256","").lower()!=sha256(work/"synthetic-mmio.bin") or
                                "WORKING COPY" not in applied.get("scope","")):
                            raise RuntimeError("Review-copy Apply transaction receipt invalid: "+str(applied))
                        # Ensure the transaction actually mapped memory, and
                        # Undo actually removed that new block (not just a flag).
                        region_start=chosen["location"].split("..",1)[0]
                        created=http_call("listing.goto",{"address":region_start})
                        if not created.get("requested_address"):
                            raise RuntimeError("Applied region is not mapped")
                        try:
                            http_call(prepare_method,{"index":chosen["index"]})
                        except HTTPError as error:
                            if error.code!=400: raise
                        else:
                            raise RuntimeError("Stacked Apply was not blocked")
                        undid=http_call(undo_method)["undo"]
                        if undid.get("undone") is not True:
                            raise RuntimeError("Synthetic Ghidra Undo unsuccessful")
                        for method,payload in (
                            ("analysis.report.manifest",{}),
                            ("analysis.export",{
                                "format":"markdown","offset":1,"limit":64,
                                "expected_revision":report_before_apply["revision"],
                                "expected_generation":
                                    report_before_apply["formats"]["markdown"]["generation"]})):
                            try:
                                http_call(method,payload)
                            except HTTPError as error:
                                if error.code!=400:raise
                            else:
                                raise RuntimeError(
                                    "Ghidra Undo revived retired report token: "+method)
                        print("GA-08/12 REAL SYNTHETIC APPLY/UNDO RETIRED ALL REPORT CURSORS PASS")
                        if args.review_copy_probe and (
                                undid.get("revision_before")!=applied.get("revision_after") or
                                undid.get("revision_after")==undid.get("revision_before") or
                                undid.get("project_program_path")!="/synthetic-mmio.bin"):
                            raise RuntimeError("Review-copy Undo receipt invalid: "+str(undid))
                        try:
                            http_call("listing.goto",{"address":region_start})
                        except HTTPError as error:
                            if error.code!=400: raise
                        else:
                            raise RuntimeError("Undo left synthetic module memory mapped")
                        try:
                            http_call(undo_method)
                        except HTTPError as error:
                            if error.code!=400: raise
                        else:
                            raise RuntimeError("Second Undo incorrectly succeeded")
                        (out/"api-apply-undo.json").write_text(json.dumps(
                            {"schema":3,"approval_name":prepared["name"],"apply":applied,
                             "undo":undid,"wrong_token_rejected":True,
                             "consumed_token_rejected":True,"second_undo_rejected":True},indent=2))
                        http_call("hardware.profile.select",{"profile":"CPU32_SURVEY"})
                        (out/"api-review-preview.json").write_text(json.dumps(
                            {"schema":3,"concrete_preview":proposals,
                             "generic_blocked":True,"database_edits":False},indent=2))

                        active=http_call("function.snapshot").get("function",{})
                        if (active.get("entry") not in ("00000020","0x00000020") or
                                active.get("name")!="FUN_00000020" or
                                active.get("body_addresses",0)<1):
                            raise RuntimeError("Active CodeBrowser function mismatch: "+str(active))
                        links=http_call("function.xrefs",{"offset":0,"limit":10}).get("xrefs",{})
                        if (links.get("entry") not in ("00000020","0x00000020") or
                                links.get("rows") is None or links.get("limit")!=10):
                            raise RuntimeError("Active function XREF snapshot invalid: "+str(links))
                        high_entry=http_call("function.xrefs",{
                            "offset":8001,"limit":1,
                            "expected_revision":links.get("revision"),
                            "expected_entry":links.get("entry")}).get("xrefs",{})
                        if (high_entry.get("offset")!=8001 or
                                high_entry.get("rows")!=[] or
                                high_entry.get("has_more") is not False or
                                high_entry.get("total_known") is not True or
                                high_entry.get("total")!=links.get("total")):
                            raise RuntimeError(
                                "Entry XREF did not expose post-8000 bounded offset: "+
                                str(high_entry))
                        try:
                            http_call("function.xrefs",{
                                "offset":8192,"limit":1,
                                "expected_revision":links.get("revision"),
                                "expected_entry":links.get("entry")})
                        except HTTPError as error:
                            if error.code!=400: raise
                        else:
                            raise RuntimeError("Entry XREF accepted offset beyond scan budget")
                        (out/"api-function-xrefs.json").write_text(json.dumps(
                            {"schema":3,"function":active,"xrefs":links,
                             "post_8000_page":high_entry},indent=2))
                        requested=http_call("decompiler.start").get("decompiler",{})
                        task_id=requested.get("task_id")
                        if requested.get("state")!="RUNNING" or not task_id:
                            raise RuntimeError("Decompiler task did not start")
                        decomp={}
                        for _ in range(40):
                            decomp=http_call("decompiler.status",{
                                "task_id":task_id,"offset":0,"limit":128
                            }).get("decompiler",{})
                            if decomp.get("state")!="RUNNING":
                                break
                            time.sleep(0.25)
                        if decomp.get("state")!="COMPLETED":
                            raise RuntimeError("Decompiler task not complete: "+str(decomp))
                        if ("FUN_00000020" not in decomp.get("text","") and
                                not decomp.get("total_characters",0)>0):
                            raise RuntimeError("Decompiler empty function result")
                        if (len(decomp.get("text",""))>128 or
                                decomp.get("task_id")!=task_id or
                                decomp.get("source_characters_known") is not True or
                                not isinstance(decomp.get("source_characters"),int) or
                                decomp.get("source_characters",0)<
                                    decomp.get("retained_characters",0) or
                                decomp.get("returned")!=len(decomp.get("text","")) or
                                decomp.get("next_offset")!=len(decomp.get("text",""))):
                            raise RuntimeError(
                                "Decompiler bounded/loss-aware first page invalid: "+str(decomp))
                        tail=http_call("decompiler.status",{
                            "task_id":task_id,
                            "offset":decomp["retained_characters"],
                            "limit":128}).get("decompiler",{})
                        if (tail.get("text")!="" or tail.get("returned")!=0 or
                                tail.get("has_more") is not False or
                                tail.get("task_id")!=task_id):
                            raise RuntimeError("Decompiler anchored end page invalid: "+str(tail))
                        if decomp["retained_characters"]>0:
                            try:
                                http_call("decompiler.status",{
                                    "offset":decomp["retained_characters"],
                                    "limit":1})
                            except HTTPError as error:
                                if error.code!=400: raise
                            else:
                                raise RuntimeError(
                                    "Unanchored Decompiler continuation was accepted")
                        wrong_task=task_id[:-1]+("0" if task_id[-1]!="0" else "1")
                        try:
                            http_call("decompiler.status",{
                                "task_id":wrong_task,"offset":0,"limit":1})
                        except HTTPError as error:
                            if error.code!=400: raise
                        else:
                            raise RuntimeError("Wrong Decompiler task UUID accepted")
                        (out/"api-decompiler.json").write_text(json.dumps(
                            {"schema":3,"task":requested,"first_page":decomp,
                             "end_page":tail,"unanchored_continuation_rejected":True,
                             "wrong_task_rejected":True},indent=2))
                        merged=http_call("analysis.bundle").get("analysis",{})
                        if (merged.get("entry") not in ("00000020","0x00000020") or
                                merged.get("name")!="FUN_00000020" or
                                not isinstance(merged.get("incoming_entry_xrefs"),list) or
                                not isinstance(merged.get("mmio_reference_candidates"),list) or
                                merged.get("decompiler",{}).get("state")!="RUNNING"):
                            raise RuntimeError("Unified analysis bundle invalid: "+str(merged))
                        (out/"api-analysis-bundle.json").write_text(json.dumps(
                            {"schema":3,"bundle":merged},indent=2))
                        (out/"api-hardware-e2e.json").write_text(json.dumps(
                            {"schema":3,"task":state,"mmio":table,
                             "navigation":navigated,"listing":listing},indent=2))

                        with (out/"automation-controller.log").open("x") as controller_log:
                            observer=subprocess.Popen(
                                [sys.executable,str(SRC.parent/"automation_controller.py"),
                                 "--directory",str(out)],cwd=work,env=env,
                                stdout=controller_log,stderr=subprocess.STDOUT,
                                start_new_session=True)
                        code=process.wait(timeout=args.timeout)
                    elif args.cua_live and args.cua_ci_response!="none":
                        with (out/"cua-observer.log").open("x") as observer_log:
                            observer=subprocess.Popen(
                                [sys.executable,str(SRC.parent/"ci_cua_observer.py"),
                                 "--workspace",str(target),"--run-id",run_id,
                                 "--mode",args.cua_ci_response,
                                 "--timeout",str(args.cua_timeout)],
                                cwd=work,env=env,stdout=observer_log,
                                stderr=subprocess.STDOUT,start_new_session=True)
                        code=process.wait(timeout=args.timeout)
                    elif args.bridge_mode=="ci":
                        # Distinct disposable CI process observes live X11.
                        # Actual Wyse bridge remains Supervisor-owned.
                        with (out/"observer.log").open("x") as observer_log:
                            observer=subprocess.Popen(
                                [sys.executable,str(SRC.parent/"ci_x11_observer.py"),
                                 "--workspace",str(target),"--run-id",run_id,
                                 "--timeout",str(args.bridge_timeout)],
                                cwd=work,env=env,stdout=observer_log,
                                stderr=subprocess.STDOUT,start_new_session=True)
                            code=process.wait(timeout=args.timeout)
                    else:
                        code=process.wait(timeout=args.timeout)
                    if code:
                        raise RuntimeError(f"Real CodeBrowser Java test exit {code}")
                    if observer is not None and observer.wait(timeout=10):
                        raise RuntimeError("CI external X11 observer failed")
                finally:
                    if observer is not None:
                        with contextlib.suppress(ProcessLookupError):
                            os.killpg(observer.pid,signal.SIGTERM)
                        with contextlib.suppress(ProcessLookupError):
                            os.killpg(observer.pid,signal.SIGKILL)
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(process.pid,signal.SIGTERM)
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(process.pid,signal.SIGKILL)
            if args.automation_probe and args.agentic_react_probe and args.agentic_react_scenario=="normal":
                # The *original* CodeBrowser JVM is terminated above. Keep
                # the same isolated project and synthetic binary, but start a
                # genuinely fresh JVM/process with its own Ghidra application,
                # Program objects, in-memory Agentic registry and Query UI.
                # The previous automation Bearer must not enter the reboot.
                restart_env=dict(env)
                restart_env.pop("GHIDRASSIST_AUTOMATION_TOKEN",None)
                restart_env["JAVA_TOOL_OPTIONS"]=restart_env["JAVA_TOOL_OPTIONS"].replace(
                    " -Dghidrassist.automation.enabled=true","")
                restart_env["JAVA_TOOL_OPTIONS"]=restart_env["JAVA_TOOL_OPTIONS"].replace(
                    " -Dghidrassist.automation.ready="+str(out/"api-ready.json"),"")
                restart_env["JAVA_TOOL_OPTIONS"]=restart_env["JAVA_TOOL_OPTIONS"].replace(
                    " -Dghidrassist.automation.allowProgramSwitch=true","")
                restart_env["JAVA_TOOL_OPTIONS"]=restart_env["JAVA_TOOL_OPTIONS"].replace(
                    " -Dghidrassist.automation.syntheticWrites=true","")
                restart_env["JAVA_TOOL_OPTIONS"]=restart_env["JAVA_TOOL_OPTIONS"].replace(
                    " -Dghidrassist.automation.agenticBindingCreate=true","")
                restart_env["JAVA_TOOL_OPTIONS"]=restart_env["JAVA_TOOL_OPTIONS"].replace(
                    " -Dghidrassist.automation.agenticBindingDir="+str(out),"")
                with (out/"ga15-restart-java.log").open("x") as log:
                    reboot=subprocess.Popen(cmd+["agentic-restore"],
                        cwd=work,env=restart_env,stdout=log,
                        stderr=subprocess.STDOUT,start_new_session=True)
                    try:
                        code=reboot.wait(timeout=min(args.timeout,180))
                        if code:
                            raise RuntimeError(
                                f"New CodeBrowser JVM Agentic restart failed: {code}")
                    finally:
                        with contextlib.suppress(ProcessLookupError):
                            os.killpg(reboot.pid,signal.SIGTERM)
                        with contextlib.suppress(ProcessLookupError):
                            os.killpg(reboot.pid,signal.SIGKILL)
                verification=json.loads((out/"ga15-restarted-ghidra.json").read_text())
                for key in ("real_new_jvm","real_codebrowser_reopened",
                            "real_synthetic_program_reopened",
                            "import_sha256_verified","revision_compared",
                            "stale_run_registry_absent",
                            "old_review_draft_rejected",
                            "no_inherited_accept_all","no_inherited_task_policy",
                            "no_automatic_plan_or_model_run",
                            "new_review_still_required",
                            "wrong_program_refused",
                            "new_review_started_only_after_import",
                            "new_checkpoint_saved_in_new_jvm",
                            "ga12_cfg_fixed_point_restored_after_restart"):
                    if verification.get(key) is not True:
                        raise RuntimeError(
                            "GA-12 real Program restart invalid: "+key)
                before=json.loads((out/"ga12-interrupted-cfg-before-restart.json").read_text())
                after=json.loads((out/"ga12-interrupted-cfg-after-restart.json").read_text())
                for key in ("real_first_jvm","deliberately_cancelled",
                            "partial_worklist_saved","partial_not_review_evidence"):
                    if before.get(key) is not True:
                        raise RuntimeError("GA-12 interrupted CFG first JVM: "+key)
                for key in ("real_second_jvm","real_ghidra_program_reopened",
                            "source_identity_matches","partial_restored",
                            "cold_result_exact_match",
                            "indirect_mmio_static_evidence_retained",
                            "completed_stage_persisted","changed_input_refused",
                            "changed_analyzer_refused","changed_profile_refused",
                            "changed_language_refused","changed_cfg_refused",
                            "changed_budget_refused","no_production_apply"):
                    if after.get(key) is not True:
                        raise RuntimeError("GA-12 CFG restart mismatch: "+key)
                if (before["full_input_sha256"]!=after["full_input_sha256"] or
                        before["import_sha256"]!=after["import_sha256"]):
                    raise RuntimeError("GA-12 CFG source identity changed across JVMs")
                continued=json.loads((out/"ga15-post-restart-continuation.json").read_text())
                for key in ("new_review_from_saved_checkpoint",
                            "actual_approve_plan_button","native_readonly_tool_executed",
                            "new_react_success","distinct_new_run",
                            "new_checkpoint_created"):
                    if continued.get(key) is not True:
                        raise RuntimeError("GA-12 post-restart ReAct missing: "+key)
                if continued.get("fresh_chat_id",0)<=0:
                    raise RuntimeError("No newly reviewed chat after restart")
                if not (out/"ga15-post-restart-checkpoint.json").is_file():
                    raise RuntimeError("New checkpoint not saved after reviewed task")
                (out/"ga15-restarted-python-check.json").write_text(
                    json.dumps({"schema":1,"new_jvm":True,"same_program_sha":True,
                        "revision_identical":verification["revision_identical"],
                        "old_review_rejected":True,
                        "new_review_required":True},indent=2)+"\\n")
            if args.automation_probe:
                observed=json.loads((out/"automation-java-result.json").read_text())
                final=json.loads((out/"automation-4-response.json").read_text())
                if (observed.get("external_automation_probe") is not True or
                        observed.get("automation_protocol_schema")!=2 or
                        final.get("schema")!=2 or final.get("sequence")!=4 or
                        final.get("action")!="listing.snapshot" or
                        int(final.get("listing_address","0"),16)!=0x20):
                    raise RuntimeError("External v2 automation contract incomplete")
                result.update(status="PASSED_HARDWARE_AUTOMATION_V2",
                              ghidra_version=VERSION,synthetic_only=True,
                              automation_protocol_schema=2,
                              assertions=["ui.snapshot","hardware.analyze",
                                          "listing.goto","listing.snapshot"],
                              supervisor_ack=False,formal_gui_pass=False)
                (out/"result.json").write_text(json.dumps(result,indent=2)+"\\n",
                                              encoding="utf-8")
                print(json.dumps(result,indent=2))
                return 0
            if not (out/"tool-template.xml").is_file():
                raise RuntimeError("Persisted GhidraTool template XML missing")
            # A completely new JVM/application initialization must read the
            # saved template; same-process reloading alone is insufficient.
            with (out/"restart-java.log").open("x") as restart_log:
                restarted=subprocess.Popen(cmd+["restore"],cwd=work,env=env,
                    stdout=restart_log,stderr=subprocess.STDOUT,
                    start_new_session=True)
                try:
                    code=restarted.wait(timeout=args.timeout)
                    if code:
                        raise RuntimeError(
                            f"Restarted CodeBrowser Java test exit {code}")
                finally:
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(restarted.pid,signal.SIGTERM)
                    with contextlib.suppress(ProcessLookupError):
                        os.killpg(restarted.pid,signal.SIGKILL)
            restart=json.loads((out/"restart-results.json")
                               .read_text(encoding="utf-8"))
            for name in ("restart_process_verified","codebrowser_restored",
                         "ghidrassist_restored","no_repeated_plugin_prompt"):
                if restart.get(name) is not True:
                    raise RuntimeError("CodeBrowser restart failed: "+name)
            data=json.loads((out/"gui-results.json").read_text(encoding="utf-8"))
            # Receipt is emitted from the SAME Java JVM that navigated to
            # the actual synthetic Listing and captured the unmodified X11 PNG.
            # The verification here is structural consistency, NOT trusted
            # provenance, semantic visual readback or native GUI acceptance.
            try:
                proof=validate_files(out/"codebrowser-assertions.json",
                                     out/"ghidra-window.png",
                                     case_id=case_id,run_id=run_id)
            except ValueError as error:
                # Synthetic-only Ghidra window metadata, no private data.
                observed=json.loads((out/"codebrowser-assertions.json")
                                    .read_text(encoding="utf-8"))
                raise RuntimeError(
                    f"Assertion receipt invalid: {error}; X11={observed.get('window_id')!r}, "
                    f"WM_CLASS={observed.get('window_class')!r}, "
                    f"full_title={observed.get('window_title')!r}") from error
            if args.automation_probe:
                snapshot=json.loads((out/"automation-response.json").read_text())
                if not (snapshot.get("selected_tab")=="Hardware Analysis" and
                        snapshot.get("program")=="synthetic-mmio.bin" and
                        snapshot.get("mmio_enabled") is True and
                        snapshot.get("edt") is True):
                    raise RuntimeError("External hardware automation snapshot failed")
                result["hardware_automation_pilot"]="PASS"
            if args.cua_live:
                hold=json.loads((out/"cua-live-result.json").read_text())
                captured=json.loads((out/"codebrowser-assertions.json").read_text())
                validate_cua_hold(hold,captured,run_id)
                result["live_cua_hold_result"]=hold["result"]
            if args.bridge_mode!="off":
                ready=json.loads((out/"capture-ready.json").read_text())
                receipt=json.loads((out/"codebrowser-assertions.json").read_text())
                host_dir=evidence/("pilot-x11-"+run_id)
                bridge,bridge_json_raw,bridge_png_raw=read_private_capture(
                    evidence,run_id)
                verified=verify_bridge(
                    ready,receipt,bridge,bridge_png_raw,run_id)
                if not verified["structurally_correlated"]:
                    raise RuntimeError("GUI-06 structural correlation missing")
                # Four hashes are candidate pins only; the actual Supervisor
                # must independently hash the two original sources on host.
                digest_manifest={
                    "schema":1,"kind":"ga18-gui06-original-four-sha256",
                    "case_id":case_id,"run_id":run_id,
                    "window_id":receipt["window_id"],
                    "harness_json_sha256":sha256(out/"codebrowser-assertions.json"),
                    "harness_png_sha256":sha256(out/"ghidra-window.png"),
                    "bridge_json_sha256":byte_sha256(bridge_json_raw),
                    "bridge_png_sha256":byte_sha256(bridge_png_raw),
                    "independently_pinned_by_supervisor":False,
                    "visual_readback_verified":False,
                    "supervisor_ack":False,"formal_gui_pass":False,
                }
                (out/"four-original-sha256.json").write_text(
                    json.dumps(digest_manifest,indent=2)+"\n",
                    encoding="utf-8")
                saved_manifest=json.loads(
                    (out/"four-original-sha256.json").read_text(encoding="utf-8"))
                checks={
                    "harness_json_sha256":sha256(out/"codebrowser-assertions.json"),
                    "harness_png_sha256":sha256(out/"ghidra-window.png"),
                    "bridge_json_sha256":byte_sha256(bridge_json_raw),
                    "bridge_png_sha256":byte_sha256(bridge_png_raw),
                }
                if any(saved_manifest[key]!=value
                       for key,value in checks.items()):
                    raise RuntimeError("Four-source digest verification failed")
                # Reject a bridge that replaces any original after validation.
                _,rechecked_json,rechecked_png=read_private_capture(
                    evidence,run_id)
                if (rechecked_json!=bridge_json_raw or
                        rechecked_png!=bridge_png_raw):
                    raise RuntimeError("Bridge originals changed after verification")
                result["external_capture_correlated_structurally"]=True
                result["external_png_sha256"]=bridge["captured_screenshot_sha256"]
            if not proof["structural_evidence_consistent"]:
                raise RuntimeError("Incomplete in-process CodeBrowser receipt")
            original=out/"ghidra-window.png"
            # Legacy screenshot path must have identical original bytes.
            if sha256(original)!=sha256(out/"codebrowser-x11.png"):
                raise RuntimeError("Original X11 screenshot and compatibility copy differ")
            if data.get("same_run_receipt_created") is not True:
                raise RuntimeError("CodeBrowser did not emit authenticated-in-run receipt")
            # Independently check real X11 Robot screenshot evidence.
            # The PNG contents are still NOT a human/model visual readback.
            shot=out/"codebrowser-x11.png"
            raw=shot.read_bytes()
            if len(raw)<4096 or raw[:8]!=b"\x89PNG\r\n\x1a\n":
                raise RuntimeError("Missing or invalid real X11 PNG screenshot")
            length=struct.unpack(">I",raw[8:12])[0]
            if length!=13 or raw[12:16]!=b"IHDR":
                raise RuntimeError("X11 screenshot missing bounded PNG IHDR")
            if (zlib.crc32(raw[12:29]) & 0xffffffff)!=struct.unpack(
                    ">I",raw[29:33])[0]:
                raise RuntimeError("X11 screenshot IHDR checksum invalid")
            width,height=struct.unpack(">II",raw[16:24])
            if (width<640 or height<400 or width>8192 or height>8192 or
                    data.get("x11_screenshot_width")!=width or
                    data.get("x11_screenshot_height")!=height or
                    data.get("x11_screenshot_sha256")!=sha256(shot)):
                raise RuntimeError("X11 screenshot SHA-256 / dimensions invalid")
            if data.get("visual_readback_verified") is not False or (
                    data.get("human_visual_readback")!="NOT_PERFORMED"):
                raise RuntimeError("Synthetic screenshot cannot claim human visual verification")
            expected=("synthetic_simcr_site","synthetic_sypcr_full_byte_sourced",
                      "synthetic_picr_pitr_full_word_sourced",
                      "synthetic_port_ef_full_byte_sourced",
                      "synthetic_rsr_read_reference_sourced",
                      "synthetic_swsr_service_source_sourced",
                      "synthetic_tpu_geometry_sources_sourced",
                      "synthetic_direct_peripheral_register_rag",
                      "synthetic_qsm_geometry_sources_sourced",
                      "synthetic_tpuram_geometry_sources_sourced",
                      "synthetic_cspar_source_rows_sourced",
                      "synthetic_sim_aux_geometry_sources_sourced",
                      "synthetic_geometry_only_startup_isolation",
                      "hardware_analyze_gui",
                      "ga020315_report_capability_caveat_verified",
                      "overview_full_export_rag_consistent",
                      "ga04_real_cs_table_source_verified",
                      "ga04_focused_cs_rag_table_verified",
                      "ga07_report_manifest_pages_consistent",
                      "listing_navigation",
                      "ga09_sorted_view_model_goto_verified",
                      "stale_go_to_rejected",
                      "stale_double_click_rejected",
                      "listing_remained_second_program",
                      "read_only_analyze",
                      "agent_opener_codebrowser_recursion_blocked",
                       "agent_opener_restored_program_reused",
                       "synthetic_apply_undo_redo_verified",
                      "review_gui_cancel_no_change",
                      "review_gui_consent_and_undo_redo_verified",
                      "cs_review_never_auto_selected",
                      "conflict_alias_cs_windows_blocked",
                      "tool_template_saved",
                      "extension_metadata_serialized",
                      "tool_template_reloaded",
                      "no_new_extension_prompt_on_restore",
                      "window_identity_verified",
                      "codebrowser_listing_verified",
                      "x11_screenshot_captured")
            for name in expected:
                if data.get(name) is not True:
                    raise RuntimeError("Missing actual GUI evidence: "+name)
            if data.get("application_headless") or data.get("awt_headless"):
                raise RuntimeError("Headless simulation is not real CodeBrowser")
            result.update({"status":("LIVE_CUA_WINDOW_RELEASED_STRUCTURAL_ONLY"
                                     if args.cua_live else
                                     "PASSED_SYNTHETIC_CODEBROWSER"),
                           "ghidra_version":VERSION,
                           "synthetic_only":True,"assertions":list(expected),
                           "restart_process_verified":True,
                           "no_repeated_plugin_prompt":True,
                           "window_identity_verified":True,
                           "codebrowser_listing_verified":True,
                           "x11_screenshot_sha256":sha256(shot),
                           "x11_capture_proof_verified":True,
                           "assertions_report_sha256":sha256(out/"codebrowser-assertions.json"),
                           "same_run_structural_receipt":True,
                           "case_id":case_id,"run_id":run_id,
                           "trusted_ghidra_provenance_verified":False,
                           "same_run_semantics_verified":False,
                           "visual_readback_verified":False,
                           "supervisor_ack":False,"formal_gui_pass":False})
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired,
            zipfile.BadZipFile) as error:
        result["reason"]=str(error)[:400]
    finally:
        (out/"result.json").write_text(json.dumps(result,indent=2)+"\n",
                                       encoding="utf-8")
    print(json.dumps(result,indent=2))
    return 0 if result["status"] in (
        "PASSED_SYNTHETIC_CODEBROWSER",
        "LIVE_CUA_WINDOW_RELEASED_STRUCTURAL_ONLY") else 1


if __name__=="__main__":
    sys.exit(main())
