#!/usr/bin/env python3
"""Launcher contract: syntax, fixed-path option and fail-closed arguments."""
import ast
import io
import importlib.machinery
import json
import os
import pathlib
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[2]
LAUNCHER = ROOT / "tools/ghidrassist-agent-start"
WRAPPER = ROOT / "tools/ga18-wyse-test.sh"



def load_launcher():
    loader=importlib.machinery.SourceFileLoader("ghidrassist_launcher_receipts",str(LAUNCHER))
    module=types.ModuleType(loader.name)
    module.__file__=str(LAUNCHER)
    loader.exec_module(module)
    return module


class LauncherContract(unittest.TestCase):
    def test_parses(self):
        ast.parse(LAUNCHER.read_text(encoding="utf-8"))

    def test_native_active_project_dispatch(self):
        code = LAUNCHER.read_text(encoding="utf-8")
        self.assertIn('ghidrassist.automation.openProgram', code)
        self.assertIn('command.append(str(args.project.expanduser().resolve()))', code)
        self.assertIn('observed.get("program_writable") is not True', code)
        self.assertIn('session_file.unlink()', code)
        self.assertIn('GHIDRASSIST_AUTOMATION_TOKEN', code)

    def test_orphan_ready_is_archived_only_for_missing_pid(self):
        code = LAUNCHER.read_text(encoding="utf-8")
        self.assertIn("os.kill(pid, 0)", code)
        self.assertIn("except ProcessLookupError:", code)
        self.assertIn("ready.rename(target)", code)
        self.assertIn("Readiness PID is still running", code)
        self.assertIn("Readiness receipt invalid", code)
        self.assertIn('archive = _prepare_private_real_directory(', code)
        self.assertIn('"Readiness diagnostics directory"', code)

    def test_local_receipt_json_nesting_is_bounded_and_ready_poll_fails_closed(self):
        launcher=load_launcher()
        accepted=(
            '{"schema":3,"port":37351,"pid":1234,"x":' +
            '['*63 + '0' + ']'*63 + '}').encode()
        parsed=launcher._parse_unambiguous_json(accepted)
        self.assertEqual(parsed["schema"],3)

        excessive=(
            '{"schema":3,"port":37351,"pid":1234,"x":' +
            '['*64 + '0' + ']'*64 + '}').encode()
        with self.assertRaisesRegex(ValueError,"nesting exceeds 64"):
            launcher._parse_unambiguous_json(excessive)

        with tempfile.TemporaryDirectory() as folder:
            ready=pathlib.Path(folder)/"session.ready"
            ready.write_bytes(excessive)
            self.assertIsNone(launcher._read_ready_candidate(ready),
                "deep new readiness receipt must be treated as not ready")
            with self.assertRaisesRegex(ValueError,"nesting exceeds 64"):
                launcher._validated_ready_receipt(ready)

        with self.assertRaisesRegex(ValueError,"Malformed Automation"):
            launcher._parse_unambiguous_json(b'{"schema":3,\xff}')

    def test_private_session_requires_complete_identity_before_removal_or_publish(self):
        launcher=load_launcher()
        valid={"schema":3,"port":37351,"pid":1234,
               "token":"a"*64,"mode":"test"}
        self.assertEqual(launcher._validate_session_record(dict(valid)),valid)

        invalid=[
            dict(valid,schema="3"),
            dict(valid,port=0),
            dict(valid,port=65536),
            dict(valid,pid=0),
            dict(valid,token="a"*63),
            dict(valid,token="A"*64),
            dict(valid,token="g"*64),
            dict(valid,mode="auto-safe"),
        ]
        for record in invalid:
            with self.subTest(record=record):
                with self.assertRaisesRegex(ValueError,"Invalid Automation session"):
                    launcher._validate_session_record(record)

        with tempfile.TemporaryDirectory() as folder:
            root=pathlib.Path(folder)
            receipt=root/"session.json"
            receipt.write_text(json.dumps(valid),encoding="utf-8")
            receipt.chmod(0o600)
            self.assertEqual(
                launcher._validated_session_receipt(receipt),valid)

            malformed=dict(valid,token="bad")
            receipt.write_text(json.dumps(malformed),encoding="utf-8")
            receipt.chmod(0o600)
            with self.assertRaisesRegex(ValueError,"Invalid Automation session"):
                launcher._validated_session_receipt(receipt)

            target=root/"new-session.json"
            with self.assertRaisesRegex(ValueError,"Invalid Automation session"):
                launcher._publish_private_session_receipt(target,malformed)
            self.assertFalse(target.exists(),
                "invalid bearer session must fail before publication")

        code=LAUNCHER.read_text(encoding="utf-8")
        existing=code.split("if os.path.lexists(session_file):",1)[1].split(
            "ready = session_file.with_suffix",1)[0]
        self.assertIn("_validated_session_receipt(session_file)",existing)
        self.assertNotIn("_read_local_receipt(session_file",existing)

    @unittest.skipUnless(os.name == "posix", "POSIX receipt file contract")
    def test_local_receipts_are_regular_and_session_is_private(self):
        launcher=load_launcher()
        with tempfile.TemporaryDirectory() as folder:
            root=pathlib.Path(folder)
            receipt=root/"session.json"
            payload={"schema":3,"port":37351,"pid":1234}
            receipt.write_text(json.dumps(payload),encoding="utf-8")
            receipt.chmod(0o600)
            self.assertEqual(
                launcher._read_local_receipt(receipt,private=True),payload)

            receipt.chmod(0o644)
            with self.assertRaisesRegex(ValueError,"permissions must be private"):
                launcher._read_local_receipt(receipt,private=True)
            self.assertEqual(
                launcher._read_local_receipt(receipt,private=False),payload)
            receipt.chmod(0o600)

            link=root/"session-link.json"
            link.symlink_to(receipt)
            with self.assertRaisesRegex(ValueError,"regular file"):
                launcher._read_local_receipt(link,private=True)

            broken=root/"broken-session.json"
            broken.symlink_to(root/"missing-target.json")
            self.assertTrue(os.path.lexists(broken))
            self.assertFalse(broken.exists())
            with self.assertRaisesRegex(ValueError,"regular file"):
                launcher._read_local_receipt(broken,private=True)

            directory=root/"session-dir"
            directory.mkdir()
            with self.assertRaisesRegex(ValueError,"regular file"):
                launcher._read_local_receipt(directory)

            fifo=root/"session-fifo"
            os.mkfifo(fifo,0o600)
            with self.assertRaisesRegex(ValueError,"regular file"):
                launcher._read_local_receipt(fifo)

        code=LAUNCHER.read_text(encoding="utf-8")
        self.assertIn("_validated_session_receipt(session_file)",code)
        self.assertIn(
            "_read_local_receipt(path, private=True)",
            code.split("def _validated_session_receipt",1)[1].split(
                "def _validated_ready_receipt",1)[0])
        self.assertIn("if os.path.lexists(session_file):",code)
        self.assertIn("if os.path.lexists(ready):",code)
        self.assertIn('getattr(os, "O_NOFOLLOW", 0)',code)
        self.assertIn("(before.st_dev, before.st_ino)",code)

    @unittest.skipUnless(os.name == "posix", "POSIX launcher state directory contract")
    def test_launcher_state_directory_is_private_and_not_symlinked(self):
        launcher=load_launcher()
        with tempfile.TemporaryDirectory() as folder:
            root=pathlib.Path(folder)
            state=root/"state"
            prepared=launcher._prepare_private_real_directory(
                state,"Session directory")
            self.assertEqual(prepared,state)
            self.assertTrue(state.is_dir())
            self.assertEqual(state.stat().st_mode & 0o777,0o700)

            real=root/"real-state"
            real.mkdir()
            original_mode=real.stat().st_mode & 0o777
            linked=root/"linked-state"
            linked.symlink_to(real,target_is_directory=True)
            with self.assertRaisesRegex(ValueError,"not a symlink"):
                launcher._prepare_private_real_directory(
                    linked,"Session directory")
            self.assertEqual(real.stat().st_mode & 0o777,original_mode,
                "refusal must occur before chmod follows the symlink")

        code=LAUNCHER.read_text(encoding="utf-8")
        self.assertIn("_prepare_private_real_directory(\n        session_file.parent",code)
        self.assertIn('session_parent / "reports" / "diagnostics"',code)

    @unittest.skipUnless(os.name == "posix", "POSIX session publication fence")
    def test_session_receipt_refuses_parent_directory_swap(self):
        launcher=load_launcher()
        with tempfile.TemporaryDirectory() as folder:
            root=pathlib.Path(folder)
            state=root/"state"
            state.mkdir()
            moved=root/"state-moved"
            target=state/"session.json"
            payload={"schema":3,"port":37351,"pid":1234,
                     "token":"a"*64,"mode":"test"}
            real_link=os.link

            def swap_then_link(source,destination,**kwargs):
                state.rename(moved)
                state.mkdir()
                return real_link(source,destination,**kwargs)

            with patch.object(launcher.os,"link",side_effect=swap_then_link):
                with self.assertRaisesRegex(
                        ValueError,"Session directory changed during publication"):
                    launcher._publish_private_session_receipt(target,payload)

            self.assertFalse(target.exists())
            self.assertFalse((moved/"session.json").exists())
            self.assertEqual(list(state.iterdir()),[])
            self.assertEqual(list(moved.iterdir()),[])

        code=LAUNCHER.read_text(encoding="utf-8")
        publisher=code.split(
            "def _publish_private_session_receipt",1)[1].split(
            "\ndef verify_patched_project_opener",1)[0]
        self.assertIn("src_dir_fd=directory_fd",publisher)
        self.assertIn("dst_dir_fd=directory_fd",publisher)
        self.assertGreaterEqual(
            publisher.count("directory_path_is_stable()"),2)
        self.assertIn(
            "_publish_private_session_receipt(session_file, session)",code)
        self.assertNotIn(
            "os.open(session_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY",code)

    def test_nonposix_session_publication_is_atomic_and_no_overwrite(self):
        launcher=load_launcher()
        with tempfile.TemporaryDirectory() as folder:
            root=pathlib.Path(folder)
            target=root/"session.json"
            payload={"schema":3,"port":37351,"pid":1234,
                     "token":"a"*64,"mode":"test"}
            raw=(json.dumps(payload,separators=(",",":"))+"\n").encode("utf-8")
            real_link=os.link
            link_observations=[]

            def observe_link(source,destination,*args,**kwargs):
                destination=pathlib.Path(destination)
                link_observations.append((
                    pathlib.Path(source).read_bytes(),
                    destination.exists()))
                return real_link(source,destination,*args,**kwargs)

            with patch.object(launcher.os,"link",side_effect=observe_link):
                launcher._publish_private_session_receipt_fallback(
                    target,root,raw)

            self.assertTrue(target.is_file())
            published=json.loads(target.read_text(encoding="utf-8"))
            self.assertEqual(published,payload)
            self.assertEqual(len(link_observations),1)
            self.assertFalse(link_observations[0][1],
                "final session path must be absent before publication link")
            self.assertEqual(json.loads(link_observations[0][0]),payload)
            self.assertEqual(
                list(root.glob(".ghidrassist-session-*.tmp")),[])

            original=target.read_bytes()
            with self.assertRaises(FileExistsError):
                launcher._publish_private_session_receipt_fallback(
                    target,root,
                    (json.dumps(dict(payload,port=37352))+"\n").encode())
            self.assertEqual(target.read_bytes(),original,
                "existing session must not be replaced")

        code=LAUNCHER.read_text(encoding="utf-8")
        publisher=code.split(
            "def _publish_private_session_receipt_fallback",1)[1].split(
            "\ndef _authenticated_ready_status",1)[0]
        self.assertIn("os.link(temporary, destination)",publisher)
        self.assertIn("os.fsync(stream.fileno())",publisher)
        self.assertIn(
            "return _publish_private_session_receipt_fallback(destination,parent,raw)",
            code)

    def test_every_ready_receipt_requires_authenticated_server_status(self):
        launcher=load_launcher()
        record={"schema":3,"port":37351,"pid":1234}
        token="a"*64
        calls=[]

        def ready(request,timeout):
            calls.append(request)
            self.assertEqual(timeout,2)
            self.assertEqual(request.full_url,"http://127.0.0.1:37351/rpc")
            self.assertEqual(request.get_header("Authorization"),"Bearer "+token)
            self.assertEqual(request.get_method(),"POST")
            return io.BytesIO(
                b'{"schema":3,"status":"READY","server_pid":1234,'
                b'"program":"","program_writable":false}')

        with patch.object(launcher,"urlopen",side_effect=ready):
            observed=launcher._authenticated_ready_status(record,token)
        self.assertEqual(observed["status"],"READY")
        self.assertEqual(len(calls),1)

        with patch.object(
                launcher,"urlopen",
                return_value=io.BytesIO(
                    b'{"schema":3,"status":"STARTING","server_pid":1234}')):
            with self.assertRaisesRegex(ValueError,"authenticate readiness"):
                launcher._authenticated_ready_status(record,token)

        for forged in (
                b'{"schema":3,"status":"READY"}',
                b'{"schema":3,"status":"READY","server_pid":9999}',
                b'{"schema":3,"status":"READY","server_pid":"1234"}'):
            with self.subTest(forged=forged), patch.object(
                    launcher,"urlopen",return_value=io.BytesIO(forged)):
                with self.assertRaisesRegex(
                        ValueError,"process identity"):
                    launcher._authenticated_ready_status(record,token)

        with patch.object(
                launcher,"urlopen",
                return_value=io.BytesIO(
                    b'{"schema":3,"status":"READY","server_pid":1234,'
                    b'"program":"other.bin","program_writable":true}')):
            with self.assertRaisesRegex(ValueError,"Program is not active"):
                launcher._authenticated_ready_status(
                    record,token,"synthetic-mmio.bin")

        code=LAUNCHER.read_text(encoding="utf-8")
        loop=code.split("for attempt in range(600):",1)[1]
        self.assertIn(
            "_authenticated_ready_status(record,token,args.program)",loop)
        probe_prefix=loop.split(
            "_authenticated_ready_status(record,token,args.program)",1)[0]
        self.assertNotIn("if args.program:",probe_prefix[-300:])

    def test_new_ready_candidate_can_be_transiently_incomplete(self):
        launcher=load_launcher()
        with tempfile.TemporaryDirectory() as folder:
            ready=pathlib.Path(folder)/"session.ready"
            ready.write_bytes(b'{"schema":3,"port":37351')
            self.assertIsNone(launcher._read_ready_candidate(ready))

            ready.write_text(json.dumps(
                {"schema":3,"port":37351,"pid":1234}),encoding="utf-8")
            self.assertEqual(
                launcher._read_ready_candidate(ready),
                {"schema":3,"port":37351,"pid":1234})

            ready.write_text(json.dumps(
                {"schema":3,"port":0,"pid":1234}),encoding="utf-8")
            self.assertIsNone(launcher._read_ready_candidate(ready))
            with self.assertRaisesRegex(ValueError,"Invalid GhidrAssist ready receipt"):
                launcher._validated_ready_receipt(ready)

        code=LAUNCHER.read_text(encoding="utf-8")
        loop=code.split("for attempt in range(600):",1)[1]
        self.assertIn("record=_read_ready_candidate(ready)",loop)
        self.assertIn("if record is None:",loop)
        preflight=code.split("if os.path.lexists(ready):",1)[1].split(
            "if args.program:",1)[0]
        self.assertIn("receipt=_validated_ready_receipt(ready)",preflight)

    def test_manager_is_isolated_from_automation(self):
        code = WRAPPER.read_text(encoding="utf-8")
        manager = code.split("  manager)")[1].split("    ;;", 1)[0]
        self.assertIn('"$GHIDRA/ghidraRun"', manager)
        self.assertNotIn("ghidrassist-agent-start", manager)
        self.assertNotIn("--synthetic-writes", manager)

    def test_wyse_wrapper_pins_synthetic_program(self):
        code = WRAPPER.read_text(encoding="utf-8")
        self.assertIn('--program synthetic-mmio.bin', code)
        self.assertIn('--mode test', code)


if __name__ == "__main__":
    unittest.main()
