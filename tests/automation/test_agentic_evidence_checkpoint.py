"""Deterministic local Automation Agentic evidence handoff; no LLM or Ghidra."""
import hashlib
import importlib.machinery
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
AGENT = ROOT / "tools" / "ghidrassist-agent"
loader = importlib.machinery.SourceFileLoader("ghidrassist_cli_agentic",str(AGENT))
cli = types.ModuleType(loader.name)
loader.exec_module(cli)


def page(offset, limit, *, state="SUCCESS", incomplete=False, evicted=0,
         revision=7, run="test-opaque-run", terminal_source=True):
    rows = [
        {"fact": "first fact", "evidence": "source 0x100",
         "toolUsed": "listing", "relevance": 9, "timestamp": 1},
        {"fact": "second fact", "evidence": "source 0x200",
         "toolUsed": "listing", "relevance": 6, "timestamp": 2},
        {"fact": "third fact", "evidence": "source 0x300",
         "toolUsed": "xrefs", "relevance": 3, "timestamp": 3},
    ]
    subset=rows[offset:offset+limit]
    run_complete=terminal_source and state=="SUCCESS" and not incomplete and evicted==0
    return {"read_only": True, "agentic": {
        "run": run, "programRevision": 12, "importSha256":"a"*64,
        "state":state,"complete": offset==0 and offset+limit>=3 and run_complete,
        "runSourceComplete":run_complete,
        "findings":{
            "revision":revision,"offset":offset,"limit":limit,
            "retainedCount":3,"acceptedCount":3+evicted,
            "evictedCount":evicted,"sourceIncomplete":incomplete,
            "hasMore":offset+limit<3,"complete":offset==0 and offset+limit>=3,
            "rows":subset,
        }
    }}


class LocalAgenticCheckpoint(unittest.TestCase):
    def test_production_react_and_server_are_wired_without_model_rpc(self):
        root=ROOT/"src/main/java/ghidrassist"
        orchestrator=(root/"agent/react/ReActOrchestrator.java").read_text()
        server=(root/"automation/AutomationServer.java").read_text()
        registry=(root/"agent/react/AgenticEvidenceRegistry.java").read_text()
        for source,required in (
            (orchestrator,"AgenticEvidenceRegistry.shared().begin"),
            (orchestrator,"AgenticEvidenceRegistry.shared().finish"),
            (server,'"agentic.findings.page".equals(method)'),
            (server,'"agentic.history.page".equals(method)'),
            (server,'registry.historyPage(program,revision,program.getExecutableSHA256()'),
            (server,'result.add("agentic",JSON.toJsonTree(page))'),
            (server,'result.addProperty("read_only",true)'),
            (registry,'bound.owner.get()!=owner'),
            (registry,'expectedFindingsRevision'),
        ):
            self.assertIn(required,source)
        self.assertIn('"agentic-findings":"agentic.findings.page"',AGENT.read_text())
        self.assertIn('"agentic-history":"agentic.history.page"',AGENT.read_text())

    def test_agentic_history_cli_uses_same_exact_cursor_and_read_only_rpc(self):
        # Exercise the actual argparse action, not a copied query builder.
        # The local mock only validates client routing; genuine Ghidra and
        # HTTP/Bearer behavior remain independently covered by Java/CI.
        import contextlib
        import io
        import sys
        calls=[]
        def fake_rpc(session,method,args):
            self.assertEqual(session,{"token":"synthetic-only"})
            self.assertEqual(method,"agentic.history.page")
            calls.append(dict(args))
            return {"read_only":True,"agentic":{"state":"RUNNING",
                "history":{"revision":7,"rows":[{"ordinal":2,
                "summary":"untrusted source"}],"historyIncomplete":False,
                "sourceIncomplete":False}}}
        with patch.object(cli,"load_session",return_value={"token":"synthetic-only"}), \
                patch.object(cli,"rpc",fake_rpc), \
                patch.object(sys,"argv",["ghidrassist-agent","agentic-history",
                    "--offset","1","--limit","1",
                    "--expected-run","11111111-1111-4111-8111-111111111111",
                    "--expected-findings-revision","7",
                    "--expected-revision","12"]):
            output=io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(cli.main(),0)
        self.assertEqual(len(calls),1)
        self.assertEqual(calls[0],{"offset":1,"limit":1,
            "expected_run":"11111111-1111-4111-8111-111111111111",
            "expected_findings_revision":7,"expected_program_revision":12})
        response=json.loads(output.getvalue())
        self.assertTrue(response["read_only"])
        self.assertEqual(response["agentic"]["history"]["rows"][0]["ordinal"],2)
        self.assertFalse(response["agentic"]["history"]["historyIncomplete"])
        self.assertNotIn("complete",response["agentic"],
            "Iteration history alone must not certify terminal evidence")
        for missing in (
            ["--offset","1","--limit","1"],
            ["--offset","1","--limit","1",
             "--expected-run","11111111-1111-4111-8111-111111111111"],
            ["--offset","1","--limit","1",
             "--expected-run","11111111-1111-4111-8111-111111111111",
             "--expected-findings-revision","7"],
        ):
            with self.subTest(missing=missing), \
                    patch.object(cli,"load_session") as load, \
                    patch.object(cli,"rpc") as rpc, \
                    patch.object(sys,"argv",["ghidrassist-agent",
                        "agentic-history",*missing]), \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    cli.main()
                # Existing CLI loads the local session before this
                # parser gate, but malformed cursors must NEVER reach RPC.
                load.assert_called_once()
                rpc.assert_not_called()

    def test_multi_page_complete_and_atomic_no_overwrite(self):
        calls=[]
        def rpc(_session,method,args):
            self.assertEqual(method,"agentic.findings.page")
            calls.append(dict(args))
            return page(args["offset"],args["limit"])
        with tempfile.TemporaryDirectory() as work,patch.object(cli,"rpc",rpc):
            target=Path(work)/"checkpoint.json"
            status=cli.capture_agentic_checkpoint({"token":"never-export"},target,2)
            self.assertTrue(status["complete"])
            self.assertEqual(status["retained_count"],3)
            self.assertEqual(target.stat().st_mode & 0o777,0o600)
            payload=json.loads(target.read_text())
            self.assertEqual(payload["payload"]["state"],"SUCCESS")
            self.assertTrue(payload["payload"]["complete"])
            self.assertEqual(len(payload["payload"]["rows"]),3)
            self.assertNotIn("never-export",target.read_text())
            canonical=json.dumps(payload["payload"],sort_keys=True,
                separators=(",",":"),ensure_ascii=False).encode()
            self.assertEqual(payload["payload_sha256"],
                hashlib.sha256(canonical).hexdigest())
            self.assertEqual(calls[1]["expected_run"],"test-opaque-run")
            self.assertEqual(calls[1]["expected_program_revision"],12)
            self.assertEqual(calls[1]["expected_findings_revision"],7)
            with self.assertRaises(FileExistsError):
                cli.capture_agentic_checkpoint({},target,2)
            self.assertEqual(json.loads(target.read_text()),payload)
            verified=cli.verify_agentic_checkpoint(target)
            self.assertTrue(verified["verified"] and verified["complete"])
            self.assertEqual(verified["retained_count"],3)
            first_page=cli.read_agentic_checkpoint_page(target,0,2)
            self.assertEqual([x["fact"] for x in first_page["rows"]],
                ["first fact","second fact"])
            self.assertTrue(first_page["has_more"])
            self.assertFalse(first_page["page_complete"])
            self.assertTrue(first_page["source_complete"])
            last_page=cli.read_agentic_checkpoint_page(target,2,2)
            self.assertEqual(len(last_page["rows"]),1)
            self.assertFalse(last_page["has_more"])
            self.assertFalse(last_page["page_complete"])
            entire=cli.read_agentic_checkpoint_page(target,0,10)
            self.assertTrue(entire["page_complete"])
            self.assertTrue(entire["offline"] and entire["read_only"])
            # Client can browse a saved checkpoint without an active
            # Ghidra session receipt or network request, even after restart.
            import subprocess
            proc=subprocess.run(["python3",str(AGENT),"--session",
                str(Path(work)/"nonexistent-session.json"),"agentic-read",
                "--input",str(target),"--offset","1","--limit","1"],
                capture_output=True,text=True,check=True)
            offline=json.loads(proc.stdout)
            self.assertTrue(offline["offline"])
            self.assertEqual(offline["rows"][0]["fact"],"second fact")
            for offset,limit in ((-1,1),(0,0),(0,101),(1000001,1)):
                with self.assertRaises(ValueError):
                    cli.read_agentic_checkpoint_page(target,offset,limit)
            self.assertEqual(cli.read_agentic_checkpoint_page(target,999,2)["rows"],[])
            tampered=payload.copy()
            tampered["payload"]=dict(payload["payload"],state="CANCELLED")
            target.write_text(json.dumps(tampered))
            with self.assertRaises(ValueError):
                cli.verify_agentic_checkpoint(target)

    def test_legacy_agentic_checkpoint_without_run_source_receipt_remains_bounded(self):
        with tempfile.TemporaryDirectory() as work:
            target=Path(work)/"legacy-agentic.json"
            with patch.object(cli,"rpc",lambda _,__,args:page(
                    args["offset"],args["limit"])):
                cli.capture_agentic_checkpoint({},target,3)
            envelope=json.loads(target.read_text())
            envelope["payload"].pop("run_source_complete")
            # Legacy format cannot manufacture a stronger receipt; its
            # historical complete flag still has to satisfy all row/state
            # completeness gates.
            canonical=json.dumps(envelope["payload"],sort_keys=True,
                separators=(",",":"),ensure_ascii=False).encode()
            envelope["payload_sha256"]=hashlib.sha256(canonical).hexdigest()
            target.write_text(json.dumps(envelope))
            verified=cli.verify_agentic_checkpoint(target)
            self.assertTrue(verified["verified"])
            self.assertTrue(verified["complete"])
            self.assertEqual(verified["retained_count"],3)
            page0=cli.read_agentic_checkpoint_page(target,0,2)
            self.assertTrue(page0["source_complete"])
            self.assertTrue(page0["has_more"])
            self.assertFalse(page0["page_complete"])

    def test_legacy_lineage_notice_remains_explicitly_supported(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)
            parent=root/"parent.json"
            child=root/"legacy-lineage.json"
            with patch.object(cli,"rpc",lambda _,__,args:page(
                    args["offset"],args["limit"],run="parent-run")):
                cli.capture_agentic_checkpoint({},parent,3)
            with patch.object(cli,"rpc",lambda _,__,args:page(
                    args["offset"],args["limit"],run="child-run")):
                cli.capture_agentic_checkpoint({},child,3,parent)
            envelope=json.loads(child.read_text())
            envelope["payload"].pop("run_source_complete")
            envelope["payload"]["notice"]="New reviewed findings, never restored AI state"
            canonical=json.dumps(envelope["payload"],sort_keys=True,
                separators=(",",":"),ensure_ascii=False).encode()
            envelope["payload_sha256"]=hashlib.sha256(canonical).hexdigest()
            child.write_text(json.dumps(envelope))
            verified=cli.verify_agentic_checkpoint(child)
            self.assertTrue(verified["verified"] and verified["complete"])
            self.assertTrue(cli.verify_agentic_lineage(child,parent)["verified"])

    def test_historical_parent_lineage_is_read_only_and_bound_to_exact_source(self):
        import subprocess
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)
            parent=root/"previous.json"
            child=root/"new-independent.json"
            def report(run,args):
                # A stable run still must honor explicit terminal page cursor.
                return page(args["offset"],args["limit"],run=run)
            with patch.object(cli,"rpc",lambda _s,_m,args:report("historical-run",args)):
                cli.capture_agentic_checkpoint({},parent,100)
            with patch.object(cli,"rpc",lambda _s,_m,args:report("new-run",args)):
                saved=cli.capture_agentic_checkpoint({},child,100,parent)
            self.assertTrue(saved["complete"])
            linked=cli.verify_agentic_lineage(child,parent)
            self.assertTrue(linked["verified"] and linked["lineage_matches"])
            self.assertTrue(linked["new_independent_run"] and linked["read_only"])
            self.assertFalse(linked["authorizes_tools"])
            self.assertFalse(linked["authorizes_apply"])
            self.assertFalse(linked["model_state_restored"])
            self.assertEqual(linked["parent_run"],"historical-run")
            self.assertEqual(linked["child_run"],"new-run")
            self.assertEqual(cli.read_agentic_checkpoint_page(child,0,10)
                ["rows"][0]["fact"],"first fact")
            result=subprocess.run(["python3",str(AGENT),"--session",
                str(root/"absent-session.json"),"agentic-lineage-verify",
                "--input",str(child),"--parent",str(parent)],
                capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertTrue(json.loads(result.stdout)["lineage_matches"])
            other=root/"unrelated.json"
            with patch.object(cli,"rpc",lambda _s,_m,args:report("other-run",args)):
                cli.capture_agentic_checkpoint({},other,100)
            with self.assertRaises(ValueError):
                cli.verify_agentic_lineage(child,other)
            with self.assertRaises(ValueError):
                cli.verify_agentic_lineage(child,child)
            for changed in ("run","import_sha256"):
                data=json.loads(child.read_text())
                data["payload"][changed] = ("historical-run" if changed=="run"
                    else "b"*64)
                raw=json.dumps(data["payload"],sort_keys=True,
                    separators=(",",":"),ensure_ascii=False).encode()
                data["payload_sha256"]=hashlib.sha256(raw).hexdigest()
                forged=root/("forged-"+changed+".json")
                forged.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    cli.verify_agentic_lineage(forged,parent)
            for bad in ("parent_checkpoint_sha256","parent_run","continuation_kind"):
                data=json.loads(child.read_text())
                data["payload"].pop(bad)
                raw=json.dumps(data["payload"],sort_keys=True,
                    separators=(",",":"),ensure_ascii=False).encode()
                data["payload_sha256"]=hashlib.sha256(raw).hexdigest()
                forged=root/("missing-"+bad+".json")
                forged.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    cli.load_verified_agentic_payload(forged)
            with patch.object(cli,"rpc",lambda _s,_m,args:report("new-run",args)):
                with self.assertRaises(ValueError):
                    cli.capture_agentic_checkpoint({},root/"same-run.json",100,child)
            # Changed firmware import cannot inherit the older source hash.
            def changed_firmware(_s,_m,args):
                current=report("changed-firmware-run",args)
                current["agentic"]["importSha256"]="b"*64
                return current
            with patch.object(cli,"rpc",changed_firmware):
                with self.assertRaises(ValueError):
                    cli.capture_agentic_checkpoint(
                        {},root/"wrong-firmware.json",100,parent)
            self.assertFalse((root/"wrong-firmware.json").exists())

    def test_three_generation_chain_and_unapproved_new_review(self):
        import subprocess
        with tempfile.TemporaryDirectory() as work:
            directory=Path(work)
            root=directory/"root.json"
            middle=directory/"middle.json"
            newest=directory/"newest.json"
            for name,path,parent in (
                    ("run-0",root,None),("run-1",middle,root),
                    ("run-2",newest,middle)):
                with patch.object(cli,"rpc",
                        lambda _s,_m,args,name=name:page(
                            args["offset"],args["limit"],run=name)):
                    cli.capture_agentic_checkpoint({},path,2,parent)
            result=cli.verify_agentic_lineage_chain(newest,[root,middle])
            self.assertTrue(result["verified"])
            self.assertTrue(result["read_only"])
            self.assertEqual(result["runs"],["run-0","run-1","run-2"])
            self.assertEqual(result["chain_length"],3)
            self.assertEqual(len(result["chain_sha256"]),64)
            self.assertFalse(result["authorizes_tools"])
            self.assertFalse(result["authorizes_apply"])
            self.assertFalse(result["old_approvals_inherited"])
            self.assertFalse(result["model_state_restored"])
            self.assertEqual(result["checkpoints"][-1]["run"],"run-2")
            self.assertEqual(result["checkpoints"][0]["program_revision"],12)
            offline=subprocess.run(["python3",str(AGENT),"--session",
                str(directory/"nonexistent-session.json"),
                "agentic-lineage-chain-verify","--input",str(newest),
                "--ancestor",str(root),"--ancestor",str(middle)],
                text=True,capture_output=True)
            self.assertEqual(offline.returncode,0,offline.stderr)
            self.assertEqual(json.loads(offline.stdout)["chain_sha256"],
                result["chain_sha256"])
            # A linked checkpoint without its COMPLETE ancestry cannot
            # seed a new review, even if its current evidence matches Ghidra.
            def live(_s,method,args):
                self.assertEqual(method,"agentic.findings.page")
                response=page(args["offset"],args["limit"],run="run-2")
                response["read_only"]=True
                return response
            review=directory/"new-review.json"
            with patch.object(cli,"rpc",live):
                with self.assertRaises(ValueError):
                    cli.create_agentic_review_draft({},
                        newest,review,"New independent source analysis")
                self.assertFalse(review.exists())
                status=cli.create_agentic_review_draft({},
                    newest,review,"New independent source analysis",
                    [root,middle])
            self.assertFalse(status["new_review_approved"])
            self.assertFalse(status["authorizes_tools"]
                if "authorizes_tools" in status else
                status["tool_execution_authorized"])
            draft=json.loads(review.read_text())["payload"]
            self.assertTrue(draft["historical_chain_verified"])
            self.assertEqual(draft["historical_chain_length"],3)
            self.assertEqual(draft["historical_chain_sha256"],
                result["chain_sha256"])
            self.assertEqual(draft["state"],"AWAITING_NEW_REVIEW")
            self.assertFalse(draft["old_plan_inherited"])
            self.assertFalse(draft["apply_authorized"])
            self.assertFalse(draft["resumable_ai_session"])

    def test_lineage_chain_rejects_hidden_parent_duplicates_and_rehashed_forgery(self):
        import subprocess
        with tempfile.TemporaryDirectory() as work:
            directory=Path(work)
            root=directory/"root.json"
            middle=directory/"middle.json"
            newest=directory/"newest.json"
            for name,path,parent in (
                    ("run-a",root,None),("run-b",middle,root),
                    ("run-c",newest,middle)):
                with patch.object(cli,"rpc",
                        lambda _s,_m,args,name=name:page(
                            args["offset"],args["limit"],run=name)):
                    cli.capture_agentic_checkpoint({},path,3,parent)
            for ancestors in (
                    [],[middle],[root],[middle,root],
                    [root,root],[root,middle,middle],
                    [root]*16,[newest,middle]):
                with self.subTest(ancestors=ancestors),self.assertRaises(ValueError):
                    cli.verify_agentic_lineage_chain(newest,ancestors)
            with self.assertRaises(ValueError):
                cli.verify_agentic_lineage_chain(root,[middle])
            for field,value in (
                    ("run","run-a"),
                    ("parent_run","run-a"),
                    ("parent_checkpoint_sha256","b"*64),
                    ("import_sha256","b"*64),
                    ("source_incomplete",True),
                    ("complete",False)):
                forged=directory/("changed-"+field+".json")
                blob=json.loads(newest.read_text())
                blob["payload"][field]=value
                canonical=json.dumps(blob["payload"],sort_keys=True,
                    separators=(",",":"),ensure_ascii=False).encode()
                blob["payload_sha256"]=hashlib.sha256(canonical).hexdigest()
                forged.write_text(json.dumps(blob))
                with self.subTest(field=field),self.assertRaises(ValueError):
                    cli.verify_agentic_lineage_chain(forged,[root,middle])
            # A legacy two-file lineage comparison alone cannot establish a
            # fully rooted chain if the parent itself already has a parent.
            self.assertTrue(cli.verify_agentic_lineage(newest,middle)["verified"])
            with self.assertRaises(ValueError):
                cli.verify_agentic_lineage_chain(newest,[middle])
            bad=subprocess.run(["python3",str(AGENT),"--session",
                str(directory/"absent-session.json"),
                "agentic-lineage-chain-verify","--input",str(newest),
                "--ancestor",str(middle)],capture_output=True,text=True)
            self.assertNotEqual(bad.returncode,0)
            self.assertIn("refused",bad.stderr)
            self.assertEqual(
                cli.verify_agentic_lineage_chain(newest,[root,middle])
                ["runs"],["run-a","run-b","run-c"])

    def test_offline_null_evidence_and_false_complete_forgery_rejected(self):
        with tempfile.TemporaryDirectory() as work:
            target=Path(work)/"nullable.json"
            with patch.object(cli,"rpc",lambda _,__,args:page(
                    args["offset"],args["limit"])):
                cli.capture_agentic_checkpoint({},target,3)
            data=json.loads(target.read_text())
            data["payload"]["rows"][0]["evidence"]=None
            canonical=json.dumps(data["payload"],sort_keys=True,
                separators=(",",":"),ensure_ascii=False).encode()
            data["payload_sha256"]=hashlib.sha256(canonical).hexdigest()
            target.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "False-complete"):
                cli.read_agentic_checkpoint_page(target,0,1)
            # Legacy incomplete evidence remains inspectable as historical
            # data, but cannot acquire a complete source-checkpoint claim.
            data["payload"]["complete"]=False
            canonical=json.dumps(data["payload"],sort_keys=True,
                separators=(",",":"),ensure_ascii=False).encode()
            data["payload_sha256"]=hashlib.sha256(canonical).hexdigest()
            target.write_text(json.dumps(data))
            historical=cli.read_agentic_checkpoint_page(target,0,1)
            self.assertIsNone(historical["rows"][0]["evidence"])
            self.assertFalse(historical["source_complete"])
            data["payload"]["complete"]=True
            data["payload"]["state"]="CANCELLED"
            canonical=json.dumps(data["payload"],sort_keys=True,
                separators=(",",":"),ensure_ascii=False).encode()
            data["payload_sha256"]=hashlib.sha256(canonical).hexdigest()
            target.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                cli.read_agentic_checkpoint_page(target,0,1)

    def test_rehashed_attribution_gaps_never_certify_complete_checkpoint(self):
        # Metadata-only SUCCESS and a recomputed digest are not proof of
        # evidence provenance. Fact-only/blank-tool rows are still safe to
        # inspect when explicitly downgraded to an incomplete archive.
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)
            source=root/"good.json"
            with patch.object(cli,"rpc",lambda _s,_m,args:page(
                    args["offset"],args["limit"])):
                cli.capture_agentic_checkpoint({},source,2)
            for field,missing in (
                    ("fact",None),("fact","   "),
                    ("evidence",None),("evidence",""),
                    ("evidence","   "),("toolUsed",None),
                    ("toolUsed","")):
                with self.subTest(field=field,missing=missing):
                    data=json.loads(source.read_text())
                    data["payload"]["rows"][0][field]=missing
                    encoded=json.dumps(data["payload"],sort_keys=True,
                        separators=(",",":"),ensure_ascii=False).encode()
                    data["payload_sha256"]=hashlib.sha256(encoded).hexdigest()
                    result=root/(field+"-missing.json")
                    result.write_text(json.dumps(data))
                    with self.assertRaisesRegex(ValueError,"False-complete"):
                        cli.verify_agentic_checkpoint(result)
                    with self.assertRaises(ValueError):
                        cli.check_agentic_resume_preflight({},result)
                    data["payload"]["complete"]=False
                    encoded=json.dumps(data["payload"],sort_keys=True,
                        separators=(",",":"),ensure_ascii=False).encode()
                    data["payload_sha256"]=hashlib.sha256(encoded).hexdigest()
                    result.write_text(json.dumps(data))
                    self.assertFalse(
                        cli.verify_agentic_checkpoint(result)["complete"])
                    self.assertFalse(
                        cli.read_agentic_checkpoint_page(result,0,10)
                        ["source_complete"])

    def test_checkpoint_capture_downgrades_uncited_successful_live_findings(self):
        with tempfile.TemporaryDirectory() as work:
            for field,empty in (("fact",""),("evidence",None),
                                ("toolUsed","   ")):
                def unattributed(_session,_method,args):
                    result=page(args["offset"],args["limit"])
                    for row in result["agentic"]["findings"]["rows"]:
                        if row["timestamp"]==1:
                            row[field]=empty
                    return result
                with self.subTest(field=field),patch.object(cli,"rpc",unattributed):
                    target=Path(work)/(field+".json")
                    saved=cli.capture_agentic_checkpoint({},target,2)
                    self.assertFalse(saved["complete"])
                    self.assertFalse(
                        cli.verify_agentic_checkpoint(target)["complete"])

    def test_capture_rejects_page_spoofing_and_readonly_receipt_gaps(self):
        """Wrong offsets, false terminal claims and missing RPC authority
        must never create a complete locally hashed evidence checkpoint."""
        cases = [
            ("first page read_only missing",
             lambda p: p.pop("read_only")),
            ("first page read_only false",
             lambda p: p.update(read_only=False)),
            ("first page lies about offset",
             lambda p: p["agentic"]["findings"].update(offset=1)),
            ("first page lies about page size",
             lambda p: p["agentic"]["findings"].update(limit=100)),
            ("first page omits source rows while falsely claiming end",
             lambda p: p["agentic"]["findings"].update(hasMore=False)),
            ("first page overreports coverage",
             lambda p: p["agentic"]["findings"].update(retainedCount=2)),
            ("first page loses rows without advancing",
             lambda p: p["agentic"]["findings"].update(rows=[])),
            ("first page masquerades bool as integer cursor",
             lambda p: p["agentic"]["findings"].update(offset=False)),
            ("first page contradicts eviction accounting",
             lambda p: p["agentic"]["findings"].update(evictedCount=1)),
            ("first page corrupts evidence timestamp",
             lambda p: p["agentic"]["findings"]["rows"][0].update(
                 timestamp="unknown")),
        ]
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)
            for index, (name, mutate) in enumerate(cases):
                target=root/("bad-first-%d.json" % index)
                def fake(_session,_method,args):
                    response=page(args["offset"], args["limit"])
                    if args["offset"] == 0:
                        mutate(response)
                    return response
                with self.subTest(name=name),patch.object(cli,"rpc",fake):
                    with self.assertRaises(ValueError):
                        cli.capture_agentic_checkpoint({},target,2)
                    self.assertFalse(target.exists())
            for stage in ("later", "terminal"):
                for mismatch in ("read_only","offset","limit","hasMore",
                                 "run","revision","rows","state"):
                    target=root/(stage+"-"+mismatch+".json")
                    target_offset=2 if stage=="later" else 3
                    def fake(_session,_method,args):
                        response=page(args["offset"],args["limit"])
                        if args["offset"] == target_offset:
                            a=response["agentic"]
                            f=a["findings"]
                            if mismatch=="read_only":
                                response["read_only"]=False
                            elif mismatch=="offset":
                                f["offset"]=0
                            elif mismatch=="limit":
                                f["limit"]=1
                            elif mismatch=="hasMore":
                                f["hasMore"]=not f["hasMore"]
                            elif mismatch=="run":
                                a["run"]="replacement-run"
                            elif mismatch=="revision":
                                f["revision"]=8
                            elif mismatch=="rows":
                                # A forged but well-formed fact with unchanged
                                # revision is not cryptographically detectable.
                                # Reject objectively malformed row metadata.
                                f["rows"]=[{"fact":"inserted","evidence":"fake",
                                    "toolUsed":"listing","relevance":3,
                                    "timestamp":-1}]
                            elif mismatch=="state":
                                a["state"]="CANCELLED"
                        return response
                    with self.subTest(stage=stage,mismatch=mismatch),patch.object(
                            cli,"rpc",fake):
                        with self.assertRaises(ValueError):
                            cli.capture_agentic_checkpoint({},target,2)
                        self.assertFalse(target.exists())

    def test_capture_terminal_fence_rechecks_single_page_and_empty_source(self):
        for limit in (2,100):
            calls=[]
            def fake(_session,method,args):
                self.assertEqual(method,"agentic.findings.page")
                calls.append(dict(args))
                return page(args["offset"],args["limit"])
            with tempfile.TemporaryDirectory() as work,patch.object(cli,"rpc",fake):
                info=cli.capture_agentic_checkpoint(
                    {},Path(work)/"checked.json",limit)
                self.assertTrue(info["complete"])
                self.assertEqual(calls[-1]["offset"],3)
                self.assertEqual(calls[-1]["expected_run"],"test-opaque-run")
                self.assertEqual(calls[-1]["expected_findings_revision"],7)
                self.assertEqual(calls[-1]["expected_program_revision"],12)
                self.assertGreaterEqual(len(calls),2)
        with tempfile.TemporaryDirectory() as work:
            def empty(_session,method,args):
                response=page(args["offset"],args["limit"])
                f=response["agentic"]["findings"]
                f["retainedCount"]=0
                f["acceptedCount"]=0
                f["evictedCount"]=0
                f["rows"]=[]
                f["hasMore"]=False
                f["complete"]=True
                response["agentic"]["complete"]=False
                response["agentic"]["runSourceComplete"]=False
                return response
            with patch.object(cli,"rpc",empty):
                target=Path(work)/"empty.json"
                result=cli.capture_agentic_checkpoint({},target,25)
                self.assertFalse(result["complete"])
                self.assertEqual(result["retained_count"],0)
                self.assertFalse(cli.verify_agentic_checkpoint(target)["complete"])

    def test_cache_revision_change_refuses_partial_checkpoint(self):
        def rpc(_session,_method,args):
            return page(args["offset"],args["limit"],
                        revision=7 if args["offset"]==0 else 8)
        with tempfile.TemporaryDirectory() as work,patch.object(cli,"rpc",rpc):
            target=Path(work)/"checkpoint.json"
            with self.assertRaises(ValueError):
                cli.capture_agentic_checkpoint({},target,2)
            self.assertFalse(target.exists())

    def test_terminal_success_not_reconstructed_from_clean_counters(self):
        for limit in (1,100):
            for legacy in (False,True):
                with self.subTest(limit=limit,legacy=legacy),tempfile.TemporaryDirectory() as work:
                    target=Path(work)/"late.json"
                    def late(_s,_m,args):
                        reply=page(args["offset"],args["limit"],terminal_source=False)
                        if legacy:
                            reply["agentic"].pop("runSourceComplete")
                        return reply
                    with patch.object(cli,"rpc",late):
                        status=cli.capture_agentic_checkpoint({},target,limit)
                        self.assertFalse(status["complete"])
                        payload=json.loads(target.read_text())["payload"]
                        self.assertFalse(payload["run_source_complete"])
                        self.assertFalse(payload["complete"])
                        self.assertEqual(payload["state"],"SUCCESS")
                        self.assertEqual(payload["retained_count"],3)
                        self.assertFalse(payload["source_incomplete"])
        # A previously complete local file cannot seed new review using
        # only matching retained rows and an old terminal SUCCESS state.
        with tempfile.TemporaryDirectory() as work:
            target=Path(work)/"valid.json"
            with patch.object(cli,"rpc",lambda _s,_m,args:page(args["offset"],args["limit"])):
                cli.capture_agentic_checkpoint({},target,1)
            for legacy in (False,True):
                def refused(_s,_m,args):
                    reply=page(args["offset"],args["limit"],terminal_source=False)
                    if legacy:
                        reply["agentic"].pop("runSourceComplete")
                    return reply
                with patch.object(cli,"rpc",refused),self.assertRaises(ValueError):
                    cli.check_agentic_resume_preflight({},target)
            def changed_terminal(_s,_m,args):
                return page(args["offset"],args["limit"],
                    terminal_source=args["offset"]!=3)
            with patch.object(cli,"rpc",changed_terminal),self.assertRaises(ValueError):
                cli.check_agentic_resume_preflight({},target)
            with patch.object(cli,"rpc",changed_terminal),self.assertRaises(ValueError):
                cli.capture_agentic_checkpoint({},Path(work)/"changed.json",1)
            self.assertFalse((Path(work)/"changed.json").exists())
            data=json.loads(target.read_text())
            data["payload"]["run_source_complete"]=False
            canonical=json.dumps(data["payload"],sort_keys=True,separators=(",",":"),
                                 ensure_ascii=False).encode()
            data["payload_sha256"]=hashlib.sha256(canonical).hexdigest()
            target.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                cli.verify_agentic_checkpoint(target)

    def test_missing_or_evicted_source_and_running_state_stay_incomplete(self):
        for kw in ({"evicted":1},{"incomplete":True},{"state":"RUNNING"},
                   {"state":"CANCELLED"}):
            with self.subTest(kw=kw),tempfile.TemporaryDirectory() as work:
                with patch.object(cli,"rpc",lambda _,__,args:page(
                        args["offset"],args["limit"],**kw)):
                    target=Path(work)/"read-only.json"
                    info=cli.capture_agentic_checkpoint({},target,2)
                    self.assertFalse(info["complete"])
                    self.assertFalse(json.loads(target.read_text())
                        ["payload"]["complete"])
                    self.assertFalse(cli.verify_agentic_checkpoint(target)["complete"])
                    offline=cli.read_agentic_checkpoint_page(target,0,100)
                    self.assertFalse(offline["source_complete"])
                    self.assertFalse(offline["page_complete"])

    def test_resume_preflight_requires_exact_live_source_and_never_replays(self):
        calls=[]
        with tempfile.TemporaryDirectory() as work:
            target=Path(work)/"saved.json"
            with patch.object(cli,"rpc",lambda _,__,args:page(
                    args["offset"],args["limit"])):
                cli.capture_agentic_checkpoint({},target,2)
            def live(_session,method,args):
                calls.append((method,dict(args)))
                response=page(args["offset"],args["limit"])
                response["read_only"]=True
                return response
            with patch.object(cli,"rpc",live):
                result=cli.check_agentic_resume_preflight({},target)
            self.assertTrue(result["identity_matches"])
            self.assertFalse(result["resumable_ai_session"])
            self.assertFalse(result["tool_execution_authorized"])
            self.assertFalse(result["apply_authorized"])
            self.assertEqual(result["next_action"],"NEW_REVIEW_REQUIRED")
            self.assertEqual(calls,[("agentic.findings.page",
                {"offset":0,"limit":100,"expected_program_revision":12}),
                ("agentic.findings.page",{"offset":3,"limit":100,
                    "expected_program_revision":12,"expected_run":"test-opaque-run",
                    "expected_findings_revision":7})])
            for mutation in (
                lambda p:p["agentic"].update(run="replacement"),
                lambda p:p["agentic"].update(state="CANCELLED"),
                lambda p:p["agentic"].update(programRevision=13),
                lambda p:p["agentic"].update(importSha256="b"*64),
                lambda p:p["agentic"]["findings"].update(revision=8),
                lambda p:p["agentic"]["findings"].update(acceptedCount=4),
                lambda p:p["agentic"]["findings"]["rows"][0].update(
                    fact="forged content with unchanged counters"),
                lambda p:p["agentic"]["findings"].update(rows=[]),
                lambda p:p["agentic"]["findings"].update(hasMore=True,rows=[]),
                lambda p:p.update(read_only=False),
            ):
                response=page(0,1)
                response["read_only"]=True
                mutation(response)
                with self.subTest(response=response),patch.object(cli,"rpc",
                        lambda _s,_m,_a,result=response:result):
                    with self.assertRaises(ValueError):
                        cli.check_agentic_resume_preflight({},target)
            with patch.object(cli,"rpc",side_effect=AssertionError("must not contact")):
                cancelled=Path(work)/"running.json"
                with patch.object(cli,"rpc",lambda _,__,args:page(
                        args["offset"],args["limit"],state="RUNNING")):
                    cli.capture_agentic_checkpoint({},cancelled,3)
                with self.assertRaises(ValueError):
                    cli.check_agentic_resume_preflight({},cancelled)

    def test_resume_preflight_stitches_all_rows_and_rejects_changed_later_page(self):
        with tempfile.TemporaryDirectory() as work:
            target=Path(work)/"saved.json"
            with patch.object(cli,"rpc",lambda _,__,args:page(
                    args["offset"],args["limit"])):
                cli.capture_agentic_checkpoint({},target,2)
            seen=[]
            def paginated(_session,method,args):
                self.assertEqual(method,"agentic.findings.page")
                seen.append(dict(args))
                reply=page(args["offset"],1)
                reply["agentic"]["findings"]["limit"]=args["limit"]
                reply["read_only"]=True
                return reply
            # Force a one-row-per-page live transport even though requested
            # page limit is 100; the server is allowed to return fewer rows.
            with patch.object(cli,"rpc",paginated):
                verified=cli.check_agentic_resume_preflight({},target)
            self.assertTrue(verified["evidence_matches"])
            self.assertEqual(len(seen),4)
            self.assertEqual(seen[1]["expected_run"],"test-opaque-run")
            self.assertEqual(seen[1]["expected_findings_revision"],7)
            def changed_later(_session,method,args):
                reply=page(args["offset"],1)
                reply["read_only"]=True
                if args["offset"]==1:
                    reply["agentic"]["findings"]["rows"][0]["fact"]="altered"
                return reply
            with patch.object(cli,"rpc",changed_later),self.assertRaises(ValueError):
                cli.check_agentic_resume_preflight({},target)

    def test_review_draft_requires_new_objective_and_explicit_new_review(self):
        with tempfile.TemporaryDirectory() as work:
            original=Path(work)/"source.json"
            target=Path(work)/"review.json"
            with patch.object(cli,"rpc",lambda _,__,args:page(
                    args["offset"],args["limit"])):
                cli.capture_agentic_checkpoint({},original,2)
            def current(_session,method,args):
                self.assertEqual(method,"agentic.findings.page")
                response=page(args["offset"],args["limit"])
                response["read_only"]=True
                return response
            with patch.object(cli,"rpc",current):
                result=cli.create_agentic_review_draft({},
                    original,target,"Independently inspect MMIO references")
                self.assertFalse(result["new_review_approved"])
                self.assertFalse(result["tool_execution_authorized"])
                self.assertEqual(target.stat().st_mode & 0o777,0o600)
                draft=json.loads(target.read_text())["payload"]
                self.assertEqual(draft["state"],"AWAITING_NEW_REVIEW")
                self.assertEqual(draft["presented_evidence_count"],3)
                self.assertFalse(draft["policy_inherited"])
                self.assertFalse(draft["old_plan_inherited"])
                self.assertFalse(draft["resumable_ai_session"])
                self.assertFalse(draft["apply_authorized"])
                self.assertEqual(draft["new_objective"],
                                 "Independently inspect MMIO references")
                with self.assertRaises(FileExistsError):
                    cli.create_agentic_review_draft({},
                        original,target,"Independently inspect MMIO references")
                self.assertEqual(json.loads(target.read_text())["payload"],draft)
                for invalid in ("", "short", "X"*513, "bad\x00control"):
                    with self.subTest(invalid=invalid),self.assertRaises(ValueError):
                        cli.create_agentic_review_draft({},
                            original,Path(work)/"refused.json",invalid)
                self.assertFalse((Path(work)/"refused.json").exists())
            # A locally re-hashed fake old fact cannot seed a new review.
            altered=json.loads(original.read_text())
            altered["payload"]["rows"][0]["fact"]="injected old command"
            canonical=json.dumps(altered["payload"],sort_keys=True,
                separators=(",",":"),ensure_ascii=False).encode()
            altered["payload_sha256"]=hashlib.sha256(canonical).hexdigest()
            counterfeit=Path(work)/"counterfeit.json"
            counterfeit.write_text(json.dumps(altered))
            with patch.object(cli,"rpc",current),self.assertRaises(ValueError):
                cli.create_agentic_review_draft({},
                    counterfeit,Path(work)/"counterfeit-review.json",
                    "Independently inspect MMIO references")

    def test_review_draft_uses_java_utf16_unit_bounds(self):
        rocket="\U0001F680"
        fact="F"*511+rocket+"TAIL"
        evidence="E"*511+rocket+"TAIL"
        row={"fact":fact,"evidence":evidence,"toolUsed":"listing",
             "relevance":9,"timestamp":1}

        def unicode_rpc(_session,method,args):
            self.assertEqual(method,"agentic.findings.page")
            offset,limit=args["offset"],args["limit"]
            rows=[row]
            subset=rows[offset:offset+limit]
            complete=offset==0 and offset+limit>=1
            return {"read_only":True,"agentic":{
                "run":"unicode-review-run","programRevision":12,
                "importSha256":"a"*64,"state":"SUCCESS",
                "complete":complete,"runSourceComplete":True,
                "findings":{"revision":7,"offset":offset,"limit":limit,
                    "retainedCount":1,"acceptedCount":1,"evictedCount":0,
                    "sourceIncomplete":False,
                    "hasMore":offset+len(subset)<1,
                    "complete":complete,"rows":subset}}}

        self.assertEqual(cli._utf16_units("Q"*510+rocket),512)
        self.assertEqual(cli._utf16_prefix("F"*511+rocket+"TAIL",512),"F"*511)
        with self.assertRaisesRegex(ValueError,"Malformed UTF-16 Agentic text"):
            cli._utf16_prefix("bad\ud83d",512)

        with tempfile.TemporaryDirectory() as work,patch.object(
                cli,"rpc",unicode_rpc):
            root=Path(work)
            source=root/"unicode-checkpoint.json"
            review=root/"unicode-review.json"
            cli.capture_agentic_checkpoint({},source,1)
            status=cli.create_agentic_review_draft(
                {},source,review,"Q"*510+rocket)
            self.assertEqual(status["state"],"AWAITING_NEW_REVIEW")
            payload=json.loads(review.read_text())["payload"]
            self.assertEqual(cli._utf16_units(payload["new_objective"]),512)
            self.assertEqual(payload["untrusted_source_observations"][0]["fact"],
                "F"*511)
            self.assertEqual(
                payload["untrusted_source_observations"][0]["evidence"],
                "E"*511)
            self.assertLessEqual(cli._utf16_units(
                payload["untrusted_source_observations"][0]["fact"]),512)
            self.assertNotIn(rocket,
                payload["untrusted_source_observations"][0]["fact"])

            rejected=root/"oversized-objective.json"
            with self.assertRaisesRegex(ValueError,"8..512 readable UTF-16 units"):
                cli.create_agentic_review_draft(
                    {},source,rejected,"Q"*511+rocket)
            self.assertFalse(rejected.exists())

    def test_gui_review_import_routes_through_explicit_plan_and_policy(self):
        tab=(ROOT/"src/main/java/ghidrassist/ui/tabs/QueryTab.java").read_text()
        controller=(ROOT/"src/main/java/ghidrassist/core/TabController.java").read_text()
        policy=(ROOT/"src/main/java/ghidrassist/ui/common/TaskToolPolicyPanel.java").read_text()
        bridge=(ROOT/"src/main/java/ghidrassist/agent/react/AgenticReviewDraft.java").read_text()
        binding=(ROOT/"src/main/java/ghidrassist/agent/react/AgenticReviewProgramBinding.java").read_text()
        json_input=(ROOT/"src/main/java/ghidrassist/agent/react/AgenticJsonInput.java").read_text()
        strict=(ROOT/"src/main/java/ghidrassist/core/StrictJson.java").read_text()
        prompts=(ROOT/"src/main/java/ghidrassist/agent/react/ReActPrompts.java").read_text()
        bounds=(ROOT/"src/main/java/ghidrassist/agent/react/AgenticTextBounds.java").read_text()
        self.assertIn("Import Review Draft",tab)
        self.assertIn("handleAgenticReviewDraftImport",tab)
        self.assertIn("stageNewAgenticReviewQuery",controller)
        self.assertIn("resetForImportedReview()",controller)
        self.assertIn("Mode.READ_ONLY, Lifetime.NEXT_TASK",policy)
        self.assertIn("new Settings(Mode.READ_ONLY",policy)
        self.assertIn("AgenticEvidenceRegistry",bridge)
        self.assertIn("AgenticTextBounds.requireWellFormed(value)",bridge)
        self.assertIn("AgenticTextBounds.prefix(text,max)",bridge)
        self.assertEqual(
            bridge.count('StrictJson.parseObject(AgenticJsonInput.decode(raw),"Agentic")'),2)
        self.assertIn(
            'StrictJson.parseObject(AgenticJsonInput.decode(bounded(binding,MAX_BINDING)),"Agentic")',
            binding)
        self.assertIn("CodingErrorAction.REPORT",json_input)
        self.assertIn("MAX_NESTING=64",json_input)
        for token in (
            '"Duplicate "+scope+" JSON key: "+name',
            '"Trailing "+scope+" JSON content"',
            '"Oversized "+scope+" JSON number"',
            "requireWellFormedUtf16",
        ):
            self.assertIn(token,strict)
        self.assertNotIn("JsonParser.parseString(",bridge)
        self.assertNotIn("JsonParser.parseString(",binding)
        self.assertNotIn("text.substring(0,Math.min(text.length(),max))",bridge)
        self.assertEqual(prompts.count("AgenticTextBounds.prefix(initialContext"),2)
        self.assertNotIn("initialContext.substring(",prompts)
        self.assertIn("Malformed UTF-16 Agentic text",bounds)
        self.assertIn("public void handleAgentPlanApproved()",controller)
        self.assertNotIn("executeApprovedAgenticQuery(",bridge)

    def test_no_symlink_parent_for_source_checkpoint_or_review_draft(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)
            real=root/"real"
            real.mkdir()
            linked=root/"redirect"
            linked.symlink_to(real, target_is_directory=True)
            with patch.object(cli,"rpc",lambda _s,_m,args:page(
                    args["offset"],args["limit"])):
                with self.assertRaises(ValueError):
                    cli.capture_agentic_checkpoint(
                        {},linked/"unsafe-checkpoint.json",2)
                self.assertFalse((real/"unsafe-checkpoint.json").exists())
                source=real/"good.json"
                cli.capture_agentic_checkpoint({},source,2)
            with patch.object(cli,"rpc",lambda _s,_m,args:page(
                    args["offset"],args["limit"])):
                with self.assertRaises(ValueError):
                    cli.create_agentic_review_draft({},source,
                        linked/"unsafe-draft.json",
                        "Independently inspect MMIO references")
            self.assertFalse((real/"unsafe-draft.json").exists())

    def test_no_write_on_invalid_or_unbounded_pages(self):
        with tempfile.TemporaryDirectory() as work:
            target=Path(work)/"bad.json"
            with self.assertRaises(ValueError):
                cli.capture_agentic_checkpoint({},target,101)
            with self.assertRaises(ValueError):
                cli.capture_agentic_checkpoint({},target,True)
            self.assertFalse(target.exists())
            def rpc(_session,_method,args):
                p=page(args["offset"],args["limit"])
                p["agentic"]["findings"]["retainedCount"]=1001
                return p
            with patch.object(cli,"rpc",rpc),self.assertRaises(ValueError):
                cli.capture_agentic_checkpoint({},target,2)
            self.assertFalse(target.exists())


if __name__=="__main__":
    unittest.main()


class IterationHistoryCheckpoint(unittest.TestCase):
    """History receipts are independent from findings and review authority."""

    def history(self, params, *, revision=17, state="CANCELLED",
                total=103, kept=100, incomplete=True):
        offset,limit=params["offset"],params["limit"]
        omitted=total-kept
        rows=[{"ordinal":omitted+i+1,"summary":"iteration "+str(omitted+i+1)}
              for i in range(offset,min(offset+limit,kept))]
        return {"read_only":True,"agentic":{"run":"history-run",
            "programRevision":12,"importSha256":"a"*64,"state":state,
            "history":{"revision":revision,"offset":offset,"limit":limit,
                "retainedCount":kept,"totalAccepted":total,"omittedPrior":omitted,
                "sourceIncomplete":incomplete,"historyIncomplete":incomplete,
                "hasMore":offset+len(rows)<kept,"rows":rows}}}

    def test_capture_terminal_fence_and_offline_read(self):
        import subprocess
        calls=[]
        def rpc(_session,method,args):
            self.assertEqual(method,"agentic.history.page")
            calls.append(dict(args))
            return self.history(args)
        with tempfile.TemporaryDirectory() as work,patch.object(cli,"rpc",rpc):
            target=Path(work)/"history.json"
            status=cli.capture_agentic_history_checkpoint(
                {"token":"never-export-secret"},target,32)
            self.assertTrue(status["retained_history_captured"])
            self.assertEqual(status["omitted_prior"],3)
            self.assertEqual(status["retained_count"],100)
            self.assertTrue(status["history_incomplete"])
            self.assertTrue(status["source_incomplete"])
            self.assertFalse(status["findings_complete"])
            self.assertFalse(status["model_state_restored"])
            self.assertFalse(status["authorizes_apply"])
            self.assertEqual([x["offset"] for x in calls],[0,32,64,96,100])
            for args in calls[1:]:
                self.assertEqual(args["expected_run"],"history-run")
                self.assertEqual(args["expected_program_revision"],12)
                self.assertEqual(args["expected_findings_revision"],17)
            self.assertEqual(target.stat().st_mode & 0o777,0o600)
            original=target.read_bytes()
            self.assertNotIn(b"never-export-secret",original)
            with self.assertRaises(FileExistsError):
                cli.capture_agentic_history_checkpoint({},target,100)
            self.assertEqual(target.read_bytes(),original)
            self.assertTrue(cli.verify_agentic_history_checkpoint(target)["verified"])
            first=cli.read_agentic_history_checkpoint_page(target,0,2)
            self.assertEqual([r["ordinal"] for r in first["rows"]],[4,5])
            self.assertTrue(first["has_more"])
            self.assertFalse(cli.read_agentic_history_checkpoint_page(target,99,2)["has_more"])
            self.assertEqual(cli.read_agentic_history_checkpoint_page(target,100,2)["rows"],[])
            result=subprocess.run(["python3",str(AGENT),"--session",
                str(Path(work)/"absent.json"),"agentic-history-read",
                "--input",str(target),"--offset","99","--limit","1"],
                text=True,capture_output=True,check=True)
            self.assertEqual(json.loads(result.stdout)["rows"][0]["ordinal"],103)
            # Even digest-valid history is not a findings/Review checkpoint.
            with self.assertRaises(ValueError):
                cli.load_verified_agentic_payload(target)

    def test_empty_history_and_terminal_identity(self):
        calls=[]
        def rpc(_session,method,args):
            calls.append(dict(args))
            return self.history(args,total=0,kept=0,incomplete=False,state="SUCCESS")
        with tempfile.TemporaryDirectory() as work,patch.object(cli,"rpc",rpc):
            target=Path(work)/"empty.json"
            status=cli.capture_agentic_history_checkpoint({},target,100)
            self.assertEqual(status["retained_count"],0)
            self.assertFalse(status["findings_complete"])
            self.assertEqual(len(calls),2)
            self.assertEqual(calls[-1]["expected_findings_revision"],17)
            self.assertEqual(cli.read_agentic_history_checkpoint_page(target)["rows"],[])

    def test_reject_live_malformed_pages_and_generation_changes(self):
        def changed(args,kind):
            response=self.history(args)
            h=response["agentic"]["history"]
            if kind=="terminal-revision" and args["offset"]==100:
                h["revision"]+=1
            if kind=="terminal-state" and args["offset"]==100:
                response["agentic"]["state"]="SUCCESS"
            if kind=="replay" and args["offset"]>0:
                response=self.history(dict(args,offset=0))
            if kind=="ordinal" and h["rows"]:
                h["rows"][0]["ordinal"]+=1
            if kind=="missing-row" and h["rows"]:
                h["rows"].pop()
            if kind=="wrong-counter":
                h["omittedPrior"]+=1
            if kind=="hidden-loss":
                h["historyIncomplete"]=False
            if kind=="non-read-only":
                response["read_only"]=False
            if kind=="bad-text" and h["rows"]:
                h["rows"][0]["summary"]="\ud800"
            if kind=="utf16-cap" and h["rows"]:
                h["rows"][0]["summary"]="😀"*1025
            return response
        with tempfile.TemporaryDirectory() as work:
            for kind in ("terminal-revision","terminal-state","replay","ordinal",
                         "missing-row","wrong-counter","hidden-loss","non-read-only",
                         "bad-text","utf16-cap"):
                with self.subTest(kind=kind),patch.object(cli,"rpc",
                        lambda _s,_m,args:changed(args,kind)):
                    target=Path(work)/(kind+".json")
                    with self.assertRaises((ValueError,TypeError)):
                        cli.capture_agentic_history_checkpoint({},target,32)
                    self.assertFalse(target.exists())

    def test_rehashed_forgery_and_offline_bounds(self):
        with tempfile.TemporaryDirectory() as work,patch.object(cli,"rpc",
                lambda _s,_m,args:self.history(args)):
            target=Path(work)/"history.json"
            cli.capture_agentic_history_checkpoint({},target,100)
            original=json.loads(target.read_text())
            for key,value in (("schema",True),("omitted_prior",0),
                    ("history_incomplete",False),("retained_count",101),
                    ("authorizes_apply",True),("kind","ghidrassist-agentic-retained-evidence"),
                    ("findings_revision",True),("rows",[{"ordinal":4,"summary":"wrong"}])):
                with self.subTest(key=key):
                    obj=json.loads(json.dumps(original))
                    obj["payload"][key]=value
                    raw=json.dumps(obj["payload"],sort_keys=True,separators=(",",":"),
                                   ensure_ascii=False).encode("utf-8")
                    obj["payload_sha256"]=hashlib.sha256(raw).hexdigest()
                    target.write_text(json.dumps(obj))
                    with self.assertRaises(ValueError):
                        cli.verify_agentic_history_checkpoint(target)
            target.write_text(json.dumps(original))
            for offset,limit in ((-1,1),(101,1),(0,0),(0,101),(True,1)):
                with self.assertRaises(ValueError):
                    cli.read_agentic_history_checkpoint_page(target,offset,limit)
            target.write_text('{"payload":{},"payload":{},"payload_sha256":"a"}')
            with self.assertRaises(ValueError):
                cli.verify_agentic_history_checkpoint(target)
            target.write_bytes(b"x"*(2*1024*1024+1))
            with self.assertRaises(ValueError):
                cli.verify_agentic_history_checkpoint(target)
