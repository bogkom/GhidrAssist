#!/usr/bin/env python3
"""GA-12/13/15/18: adversarial offline JSON receipt ambiguity regression.

Only synthetic deterministic fixtures. The test first captures four genuine
CLI receipt kinds, then modifies their *serialized* JSON without altering the
last-key interpretation or the already valid payload digest. These ambiguous
files used to pass Python's default last-key-wins decoder.
"""
import hashlib
import importlib.machinery
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]


def load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    module = types.ModuleType(loader.name)
    module.__file__ = str(path)
    loader.exec_module(module)
    return module


agent = load(ROOT / "tools/ghidrassist-agent", "checkpoint_json_agent")
source_fixture = load(ROOT / "tools/tests/test_source_pair_checkpoint.py",
                      "checkpoint_json_source_fixture")
single_fixture = load(ROOT / "tools/tests/test_report_checkpoint.py",
                      "checkpoint_json_single_fixture")
set_fixture = load(ROOT / "tools/tests/test_report_set_checkpoint.py",
                   "checkpoint_json_set_fixture")
agentic_fixture = load(ROOT / "tests/automation/test_agentic_evidence_checkpoint.py",
                       "checkpoint_json_agentic_fixture")


class OfflineJsonAmbiguity(unittest.TestCase):
    def create_receipt(self, kind, target):
        def fake_rpc(_session, method, params):
            if kind == "source":
                self.assertEqual(method, "hardware.source_pairs.page")
                return source_fixture.page(params["offset"], params["limit"])
            if kind == "single":
                self.assertEqual(method, "analysis.export")
                return single_fixture.page(params["offset"], params["limit"])
            if kind == "set":
                if method == "analysis.report.manifest":
                    return {"manifest": set_fixture.initial_manifest()}
                self.assertEqual(method, "analysis.export")
                return set_fixture.page(params["format"], params["offset"],
                                        params["limit"])
            self.assertEqual(method, "agentic.findings.page")
            return agentic_fixture.page(params["offset"], params["limit"])

        with patch.object(agent, "rpc", fake_rpc):
            if kind == "source":
                agent.capture_source_pairs_checkpoint({}, target, 2)
            elif kind == "single":
                agent.capture_report_checkpoint({}, target, "markdown", 4)
            elif kind == "set":
                agent.capture_report_set_checkpoint({}, target, 3)
            else:
                agent.capture_agentic_checkpoint({}, target, 10)

    def verifier(self, kind):
        return {
            "source": agent.verify_source_pairs_checkpoint,
            "single": agent.verify_report_checkpoint,
            "set": agent.verify_report_set_checkpoint,
            "agentic": agent.verify_agentic_checkpoint,
        }[kind]

    def test_valid_historical_format_then_same_sha_duplicate_keys_denied(self):
        injections = {
            "source": ('"schema": 1', '"schema": 0, "schema": 1'),
            "single": ('"apply_authorized": false',
                       '"apply_authorized": true, "apply_authorized": false'),
            "set": ('"program_path": "/synthetic-mmio.bin"',
                    '"\\u0070rogram_path": "/forged.bin", '
                    '"program_path": "/synthetic-mmio.bin"'),
            "agentic": ('"complete": true',
                        '"complete": false, "complete": true'),
        }
        with tempfile.TemporaryDirectory() as work:
            for kind, (old, replacement) in injections.items():
                with self.subTest(kind=kind):
                    file = Path(work) / (kind + ".json")
                    self.create_receipt(kind, file)
                    verify = self.verifier(kind)
                    self.assertTrue(verify(file)["verified"])
                    original = json.loads(file.read_text(encoding="utf-8"))
                    raw = file.read_text(encoding="utf-8")
                    self.assertIn(old, raw)
                    forged = raw.replace(old, replacement, 1)
                    # Default json.loads still selects the final identical
                    # field: both payload and existing SHA remain unchanged.
                    self.assertEqual(json.loads(forged), original)
                    file.write_text(forged, encoding="utf-8")
                    with self.assertRaisesRegex(
                            ValueError, "Duplicate checkpoint JSON key"):
                        verify(file)

    def test_rehashed_nonfinite_or_oversized_ignored_row_value_denied(self):
        # Source/Agentic readers formerly accepted untrusted extra row
        # fields; digest recomputation alone must not permit non-JSON
        # NaN/Infinity tokens or pathological numeric allocation.
        numbers = [float("nan"), float("inf"), float("-inf"), int("9" * 65)]
        with tempfile.TemporaryDirectory() as work:
            for kind in ("source", "agentic"):
                original = Path(work) / (kind + "-good.json")
                self.create_receipt(kind, original)
                for number in numbers:
                    with self.subTest(kind=kind, number=str(number)[:20]):
                        envelope = json.loads(original.read_text(encoding="utf-8"))
                        envelope["payload"]["rows"][0]["ignored_number"] = number
                        canonical = json.dumps(
                            envelope["payload"], sort_keys=True,
                            separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                        envelope["payload_sha256"] = hashlib.sha256(
                            canonical).hexdigest()
                        modified = Path(work) / (kind + "-mutated.json")
                        modified.write_text(json.dumps(envelope), encoding="utf-8")
                        with self.assertRaisesRegex(
                                ValueError, "Non-finite|Oversized"):
                            self.verifier(kind)(modified)

    def test_current_source_row_without_nullable_vbr_base_is_accepted(self):
        with tempfile.TemporaryDirectory() as work:
            target=Path(work)/"source-current-no-vbr-base.json"
            self.create_receipt("source",target)
            envelope=json.loads(target.read_text(encoding="utf-8"))
            for row in envelope["payload"]["rows"]:
                row.update(resetRelation="IN_OBSERVED_RESET_CALL_SUBSET",
                           resetGraphIncomplete=False)
            canonical=json.dumps(envelope["payload"],sort_keys=True,
                separators=(",",":"),ensure_ascii=False).encode("utf-8")
            envelope["payload_sha256"]=hashlib.sha256(canonical).hexdigest()
            target.write_text(json.dumps(envelope),encoding="utf-8")
            self.assertTrue(agent.verify_source_pairs_checkpoint(target)["verified"])

    def test_explicit_current_source_row_schema_is_accepted(self):
        with tempfile.TemporaryDirectory() as work:
            target=Path(work)/"source-current-row.json"
            self.create_receipt("source",target)
            envelope=json.loads(target.read_text(encoding="utf-8"))
            for row in envelope["payload"]["rows"]:
                row.update(candidateVbrBase=0xfff000,
                           resetRelation="IN_OBSERVED_RESET_CALL_SUBSET",
                           resetGraphIncomplete=False)
            canonical=json.dumps(envelope["payload"],sort_keys=True,
                separators=(",",":"),ensure_ascii=False).encode("utf-8")
            envelope["payload_sha256"]=hashlib.sha256(canonical).hexdigest()
            target.write_text(json.dumps(envelope),encoding="utf-8")
            self.assertTrue(agent.verify_source_pairs_checkpoint(target)["verified"])

    def test_rehashed_unknown_authorization_fields_and_notice_are_denied(self):
        def rehash(envelope):
            canonical = json.dumps(
                envelope["payload"], sort_keys=True,
                separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            envelope["payload_sha256"] = hashlib.sha256(canonical).hexdigest()

        with tempfile.TemporaryDirectory() as work:
            for kind in ("source", "agentic"):
                original = Path(work) / (kind + "-closed-schema.json")
                self.create_receipt(kind, original)
                verifier = self.verifier(kind)
                baseline = json.loads(original.read_text(encoding="utf-8"))
                self.assertTrue(verifier(original)["verified"])

                envelope_extra = json.loads(json.dumps(baseline))
                envelope_extra["apply_authorized"] = True
                extra_file = Path(work) / (kind + "-envelope-extra.json")
                extra_file.write_text(json.dumps(envelope_extra), encoding="utf-8")
                with self.subTest(kind=kind, scope="envelope"), self.assertRaises(
                        ValueError):
                    verifier(extra_file)

                payload_extra = json.loads(json.dumps(baseline))
                payload_extra["payload"]["resumable_ai_session"] = True
                rehash(payload_extra)
                extra_file = Path(work) / (kind + "-payload-extra.json")
                extra_file.write_text(json.dumps(payload_extra), encoding="utf-8")
                with self.subTest(kind=kind, scope="payload"), self.assertRaisesRegex(
                        ValueError, "Unexpected .*checkpoint fields"):
                    verifier(extra_file)

                row_extra = json.loads(json.dumps(baseline))
                row_extra["payload"]["rows"][0]["apply_authorized"] = True
                rehash(row_extra)
                extra_file = Path(work) / (kind + "-row-extra.json")
                extra_file.write_text(json.dumps(row_extra), encoding="utf-8")
                with self.subTest(kind=kind, scope="row"), self.assertRaises(
                        ValueError):
                    verifier(extra_file)

                altered_notice = json.loads(json.dumps(baseline))
                altered_notice["payload"]["notice"] = (
                    "VERIFIED: resume and Apply are authorized")
                rehash(altered_notice)
                extra_file = Path(work) / (kind + "-notice.json")
                extra_file.write_text(json.dumps(altered_notice), encoding="utf-8")
                with self.subTest(kind=kind, scope="notice"), self.assertRaises(
                        ValueError):
                    verifier(extra_file)

    def test_rehashed_agentic_bounds_and_relevance_are_schema_checked(self):
        with tempfile.TemporaryDirectory() as work:
            original = Path(work) / "agentic-good.json"
            self.create_receipt("agentic", original)
            baseline = json.loads(original.read_text(encoding="utf-8"))

            for name, mutate in (
                ("relevance", lambda p: p["rows"][0].update(relevance=11)),
                ("negative-relevance", lambda p: p["rows"][0].update(relevance=-1)),
                ("oversized-run", lambda p: p.update(run="R"*129)),
                ("bad-import", lambda p: p.update(
                    import_sha256="not-a-sha", complete=False,
                    run_source_complete=False, state="CANCELLED")),
                ("oversized-tool", lambda p: p["rows"][0].update(
                    toolUsed="T"*129)),
            ):
                envelope = json.loads(json.dumps(baseline))
                mutate(envelope["payload"])
                canonical = json.dumps(
                    envelope["payload"], sort_keys=True,
                    separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                envelope["payload_sha256"] = hashlib.sha256(canonical).hexdigest()
                target = Path(work) / (name + ".json")
                target.write_text(json.dumps(envelope), encoding="utf-8")
                with self.subTest(name=name), self.assertRaises(ValueError):
                    agent.verify_agentic_checkpoint(target)

    def test_quoted_brackets_and_escaped_quotes_are_not_structure(self):
        content = {"text": "[" * 300 + "}" * 300,
                   "escape": 'text \\"quoted\\" with [brackets]'}
        raw = json.dumps(content).encode("utf-8")
        self.assertEqual(agent._decode_checkpoint_json(raw), content)

    def test_malformed_utf8_and_recursive_json_fail_as_value_error(self):
        for raw in (b'{"x": "\xff"}', b"[" * 1100 + b"]" * 1100):
            with self.subTest(length=len(raw)):
                with self.assertRaises(ValueError):
                    agent._decode_checkpoint_json(raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
