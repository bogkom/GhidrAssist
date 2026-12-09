#!/usr/bin/env python3
"""GA-18 local session, launcher and wire-response refusal (synthetic only)."""
import importlib.machinery
import io
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]


def load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    module = types.ModuleType(name)
    module.__file__ = str(path)
    loader.exec_module(module)
    return module


client = load(ROOT / "tools/ghidrassist-agent", "ga18_strict_wire_client")
launcher = load(ROOT / "tools/ghidrassist-agent-start", "ga18_strict_wire_launcher")
TOKEN = "a" * 64


class SessionAndWire(unittest.TestCase):
    def test_valid_generated_minimal_and_extended_sessions(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "session.json"
            for value in (
                {"schema": 3, "port": 37351, "token": TOKEN},
                {"schema": 3, "port": 37351, "token": TOKEN,
                 "pid": 1234, "mode": "test", "write_mode": "READ_ONLY"},
            ):
                target.write_text(json.dumps(value), encoding="utf-8")
                target.chmod(0o600)
                self.assertEqual(client.load_session(target), value)
                self.assertEqual(launcher._read_local_receipt(target), value)

    def test_client_rejects_bad_port_token_duplicate_and_oversized_receipt(self):
        cases = [
            {"schema": True, "port": 37351, "token": TOKEN},
            {"schema": 3, "port": True, "token": TOKEN},
            {"schema": 3, "port": 37351.5, "token": TOKEN},
            {"schema": 3, "port": "37351", "token": TOKEN},
            {"schema": 3, "port": 65536, "token": TOKEN},
            {"schema": 3, "port": 0, "token": TOKEN},
            {"schema": 3, "port": 37351, "token": ""},
            {"schema": 3, "port": 37351, "token": "a" * 32},
            {"schema": 3, "port": 37351, "token": "a" * 63},
            {"schema": 3, "port": 37351, "token": "a" * 65},
            {"schema": 3, "port": 37351, "token": "A" * 64},
            {"schema": 3, "port": 37351, "token": "g" * 64},
            {"schema": 3, "port": 37351, "token": "bad\\r\\nBearer"},
            {"schema": 3, "port": 37351, "token": {"secret": TOKEN}},
        ]
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "session.json"
            for data in cases:
                with self.subTest(data=data):
                    file.write_text(json.dumps(data), encoding="utf-8")
                    file.chmod(0o600)
                    with self.assertRaises(ValueError):
                        client.load_session(file)
            raw = json.dumps({"schema": 3, "port": 37351,
                              "token": TOKEN})
            injections = [
                raw.replace('"port": 37351',
                            '"port": true, "port": 37351'),
                raw.replace('"token":',
                            '"\\u0074oken": "forged", "token":'),
                raw.replace('"schema": 3', '"schema": 3.0, "schema": 3'),
            ]
            for forged in injections:
                with self.subTest(forged=forged[:80]):
                    file.write_text(forged, encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "Duplicate"):
                        client.load_session(file)
            file.write_bytes(raw.encode() + b" " * client.SESSION_MAX_BYTES)
            with self.assertRaisesRegex(ValueError, "oversized"):
                client.load_session(file)

    @unittest.skipUnless(os.name == "posix", "POSIX receipt permissions")
    def test_client_refuses_symlink_special_and_public_session_receipts(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            target = root / "session.json"
            target.write_text(json.dumps(
                {"schema": 3, "port": 37351, "token": TOKEN}),
                encoding="utf-8")
            target.chmod(0o600)
            self.assertEqual(client.load_session(target)["token"], TOKEN)

            link = root / "session-link.json"
            link.symlink_to(target)
            with self.assertRaisesRegex(ValueError, "regular file"):
                client.load_session(link)

            target.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "permissions must be private"):
                client.load_session(target)
            target.chmod(0o600)

            directory = root / "session-dir"
            directory.mkdir()
            with self.assertRaisesRegex(ValueError, "regular file"):
                client.load_session(directory)

            fifo = root / "session-fifo"
            os.mkfifo(fifo, 0o600)
            with self.assertRaisesRegex(ValueError, "regular file"):
                client.load_session(fifo)

    @unittest.skipUnless(os.name == "posix", "POSIX offline evidence file contract")
    def test_offline_checkpoint_reads_refuse_symlink_and_special_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            evidence = root / "evidence.json"
            evidence.write_bytes(b'{"payload":"untrusted"}')
            evidence.chmod(0o644)
            self.assertEqual(
                client._read_regular_local_file(
                    evidence, 128, "Offline checkpoint"),
                b'{"payload":"untrusted"}')

            link = root / "evidence-link.json"
            link.symlink_to(evidence)
            with self.assertRaisesRegex(ValueError, "regular file"):
                client._read_regular_local_file(
                    link, 128, "Offline checkpoint")

            directory = root / "evidence-dir"
            directory.mkdir()
            with self.assertRaisesRegex(ValueError, "regular file"):
                client._read_regular_local_file(
                    directory, 128, "Offline checkpoint")

            fifo = root / "evidence-fifo"
            os.mkfifo(fifo, 0o600)
            with self.assertRaisesRegex(ValueError, "regular file"):
                client._read_regular_local_file(
                    fifo, 128, "Offline checkpoint")

        source = (ROOT / "tools" / "ghidrassist-agent").read_text()
        self.assertNotIn('.open("rb")', source)
        self.assertEqual(source.count("_read_regular_local_file("), 7)
        for function in (
                "verify_source_pairs_checkpoint",
                "verify_report_checkpoint",
                "verify_report_set_checkpoint",
                "load_verified_agentic_payload",
                "_load_history_checkpoint"):
            body = source.split("def " + function, 1)[1].split("\ndef ", 1)[0]
            self.assertIn("_read_regular_local_file(", body)

    def test_private_checkpoint_publication_is_exclusive_and_private(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            target = root / "receipt.json"
            published = client._publish_private_checkpoint(
                target, b'{"ok":true}\n', ".checkpoint-test-",
                "checkpoint directory must be real")
            self.assertEqual(published, target)
            self.assertEqual(target.read_bytes(), b'{"ok":true}\n')
            if os.name == "posix":
                self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertEqual(list(root.glob(".checkpoint-test-*")), [])

            with self.assertRaises(FileExistsError):
                client._publish_private_checkpoint(
                    target, b"replacement", ".checkpoint-test-",
                    "checkpoint directory must be real")
            self.assertEqual(target.read_bytes(), b'{"ok":true}\n')
            self.assertEqual(list(root.glob(".checkpoint-test-*")), [])

            if os.name == "posix":
                protected = root / "protected.json"
                protected.write_bytes(b"do-not-change")
                linked_target = root / "linked-target.json"
                linked_target.symlink_to(protected)
                with self.assertRaises(FileExistsError):
                    client._publish_private_checkpoint(
                        linked_target, b"replacement", ".checkpoint-test-",
                        "checkpoint directory must be real")
                self.assertTrue(linked_target.is_symlink())
                self.assertEqual(protected.read_bytes(), b"do-not-change")
                self.assertEqual(list(root.glob(".checkpoint-test-*")), [])

    @unittest.skipUnless(os.name == "posix", "POSIX directory inode publication fence")
    def test_private_checkpoint_refuses_directory_swap_during_publish(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            verified = root / "verified"
            verified.mkdir()
            target = verified / "receipt.json"
            moved = root / "verified-moved"
            real_link = os.link

            def swap_then_link(source, destination, **kwargs):
                verified.rename(moved)
                verified.mkdir()
                return real_link(source, destination, **kwargs)

            with patch.object(client.os, "link", side_effect=swap_then_link):
                with self.assertRaisesRegex(
                        ValueError, "checkpoint directory must stay on one inode"):
                    client._publish_private_checkpoint(
                        target, b'{"ok":true}\n', ".checkpoint-race-",
                        "checkpoint directory must stay on one inode")

            self.assertFalse(target.exists())
            self.assertFalse((moved / "receipt.json").exists())
            self.assertEqual(list(verified.iterdir()), [])
            self.assertEqual(list(moved.iterdir()), [])

        source = (ROOT / "tools" / "ghidrassist-agent").read_text()
        publisher = source.split(
            "def _publish_private_checkpoint", 1)[1].split(
            "\ndef _source_pairs_metadata", 1)[0]
        self.assertIn("dir_fd=directory_fd", publisher)
        self.assertIn("src_dir_fd=directory_fd", publisher)
        self.assertIn("dst_dir_fd=directory_fd", publisher)
        self.assertGreaterEqual(
            publisher.count("directory_path_is_stable()"), 2)

    @unittest.skipUnless(os.name == "posix", "POSIX symlink output guard")
    def test_checkpoint_publishers_refuse_symlinked_output_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            real = root / "real"
            real.mkdir()
            linked = root / "linked"
            linked.symlink_to(real, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "must be real"):
                client._publish_private_checkpoint(
                    linked / "receipt.json", b"evidence",
                    ".checkpoint-test-", "checkpoint directory must be real")
            self.assertFalse((real / "receipt.json").exists())
            self.assertEqual(list(real.iterdir()), [])

        source = (ROOT / "tools" / "ghidrassist-agent").read_text()
        source_writer = source.split(
            "def capture_source_pairs_checkpoint", 1)[1].split(
            "def verify_source_pairs_checkpoint", 1)[0]
        self.assertIn("_publish_private_checkpoint(", source_writer)
        self.assertIn("not be symlink", source_writer)
        self.assertEqual(source.count("tempfile.mkstemp("), 1)
        self.assertEqual(source.count("_publish_private_checkpoint("), 7)

    def test_server_and_client_share_wire_byte_ceilings(self):
        policy=(ROOT/"src/main/java/ghidrassist/automation/AutomationTransportPolicy.java").read_text()
        server=(ROOT/"src/main/java/ghidrassist/automation/AutomationServer.java").read_text()
        self.assertIn(
            "public static final int MAX_REQUEST_BYTES="+
            str(client.RPC_REQUEST_MAX_BYTES), policy)
        self.assertIn(
            "public static final int MAX_RESPONSE_BYTES="+
            str(client.RPC_RESPONSE_MAX_BYTES), policy)
        self.assertIn("AutomationTransportPolicy.requireRequestBytes(raw.length)",server)
        self.assertIn('result.addProperty("server_pid",ProcessHandle.current().pid())',server)
        self.assertIn("AutomationReadyReceiptPublisher.publish(target,receipt)",server)
        self.assertNotIn("Files.writeString(target, JSON.toJson(new Ready",server)
        self.assertGreaterEqual(
            server.count("encodeBoundedResponse("),3,
            "helper declaration, successful reply and problem reply must be bounded")
        self.assertNotIn("readNBytes(65537)",server)
        self.assertNotIn("response.length > 1048576",server)

    def test_rpc_one_bounded_loopback_request_accepts_normal_object(self):
        session = {"port": 37351, "token": TOKEN}
        def response(request, timeout):
            self.assertEqual(timeout, 45)
            self.assertEqual(request.full_url, "http://127.0.0.1:37351/rpc")
            self.assertEqual(request.get_method(), "POST")
            self.assertEqual(request.get_header("Authorization"), "Bearer " + TOKEN)
            self.assertEqual(request.get_header("Content-type"), "application/json")
            self.assertEqual(json.loads(request.data),
                             {"method": "session.status", "params": {}})
            return io.BytesIO(b'{"status":"READY","schema":3}')
        with patch.object(client, "urlopen", side_effect=response):
            self.assertEqual(client.rpc(session, "session.status"),
                             {"status": "READY", "schema": 3})

    def test_rpc_refuses_nonobject_and_oversized_request_before_transport(self):
        session = {"port": 37351, "token": TOKEN}
        for params in ("", [], (), 0, False):
            with self.subTest(params=params), patch.object(
                    client, "urlopen") as transport:
                with self.assertRaisesRegex(ValueError, "params must be an object"):
                    client.rpc(session, "session.status", params)
                transport.assert_not_called()

        oversized = {"blob": "X" * client.RPC_REQUEST_MAX_BYTES}
        with patch.object(client, "urlopen") as transport:
            with self.assertRaisesRegex(ValueError, "Oversized Automation JSON-RPC request"):
                client.rpc(session, "session.status", oversized)
            transport.assert_not_called()

        seen = {}
        def response(request, timeout):
            seen["bytes"] = len(request.data)
            return io.BytesIO(b'{"ok":true}')
        with patch.object(client, "urlopen", side_effect=response):
            reply = client.rpc(session, "session.status", {"probe": "ok"})
        self.assertEqual(reply, {"ok": True})
        self.assertLessEqual(seen["bytes"], client.RPC_REQUEST_MAX_BYTES)

    def test_rpc_refuses_ambiguous_invalid_and_oversized_response(self):
        session = {"port": 37351, "token": TOKEN}
        data = [
            b'{"result":1, "result":2}',
            b'{"\\u0072esult":1, "result":2}',
            b'{"result":NaN}',
            b'{"result":1e99999}',
            b'{"result":true}'+b" " * client.RPC_RESPONSE_MAX_BYTES,
            b'["not an object"]',
            b'{"result":"\\xff"}',
            b"[" * 66 + b"]" * 66,
            b'',
        ]
        for raw in data:
            with self.subTest(length=len(raw), fragment=raw[:32]):
                with patch.object(client, "urlopen",
                                  return_value=io.BytesIO(raw)):
                    with self.assertRaises(ValueError):
                        client.rpc(session, "status", {})
        with patch.object(client, "urlopen",
                          return_value=io.BytesIO(b'{"ok":true}')):
            with self.assertRaises(ValueError):
                client.rpc(session, "method", {"bad": float("nan")})

    def test_launcher_receipts_refuse_duplicate_keys_and_bad_payloads(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "ready.json"
            valid = {"schema": 3, "port": 37243, "pid": 1234}
            file.write_text(json.dumps(valid), encoding="utf-8")
            self.assertEqual(launcher._read_local_receipt(file), valid)
            for raw in (
                b'{"schema":3,"port":1,"port":37243,"pid":1234}',
                b'{"schema":3,"port":1,"pid":NaN}',
                b'{"schema":3,"port":1,"pid":1e99999}',
                b'{"schema":3,"port":1,"pid":' + b"9" * 65 + b"}",
                b'[]',
                b'{"ok":true}' + b" " * launcher.LOCAL_RECEIPT_MAX_BYTES,
            ):
                with self.subTest(raw=raw[:48]):
                    file.write_bytes(raw)
                    with self.assertRaises(ValueError):
                        launcher._read_local_receipt(file)
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                launcher._parse_unambiguous_json(
                    b'{"\\u0070id":-1,"pid":1234}')


if __name__ == "__main__":
    unittest.main(verbosity=2)
