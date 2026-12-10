"""Source and CLI contracts; production Java compilation is gated separately by Ghidra 12.1.4 CI."""
import ast
from pathlib import Path
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[2]

class ApiCompletion(unittest.TestCase):
    def test_cli_is_valid_and_exposes_actions(self):
        path=ROOT/"tools/ghidrassist-agent"
        ast.parse(path.read_text())
        content=path.read_text()
        for cmd in ("tab-select","table-select","program-open","cancel","report","export"):
            self.assertIn('"'+cmd+'"',content)

    def test_decompiler_status_binds_active_program_task_and_pages(self):
        source=(ROOT/"src/main/java/ghidrassist/automation/AutomationDecompiler.java").read_text()
        server=(ROOT/"src/main/java/ghidrassist/automation/AutomationServer.java").read_text()
        cli=(ROOT/"tools/ghidrassist-agent").read_text()
        ast.parse(cli)
        self.assertIn("status(Program activeProgram, String expectedTaskId,",source)
        self.assertIn("activeProgram!=source",source)
        self.assertIn("Decompiler task_id mismatch",source)
        self.assertIn("Subsequent pseudocode page requires decompiler task_id",source)
        self.assertIn("MAX_RETAINED_CHARACTERS=262144",source)
        self.assertIn("MAX_PAGE_CHARACTERS=8192",source)
        self.assertIn("retainBoundedOutput(String text)",source)
        self.assertGreaterEqual(
            source.count("HardwareReportPagination.slice("),2,
            "retention and transfer paging must share the UTF-16-safe slicer")
        self.assertNotIn("text.substring(0,MAX_RETAINED_CHARACTERS)",source)
        self.assertNotIn("output.substring(",source)
        for token in (
            'result.addProperty("retained_characters",retained)',
            'result.addProperty("source_characters_known",completed)',
            'result.addProperty("output_truncated",completed && outputTruncated)',
            'result.addProperty("source_complete",completed && !outputTruncated)',
            'result.addProperty("offset_unit","utf16_code_units")',
            'result.addProperty("next_offset",nextOffset)',
            'result.addProperty("has_more",hasMore)',
            'result.addProperty("state","STALE")',
        ):
            self.assertIn(token,source)
        self.assertIn('optionalUuid(\n                        args,"task_id")',server)
        self.assertIn("Subsequent pseudocode page requires decompiler task_id",server)
        self.assertIn("decompiler.status(\n                        program,taskId,offset,limit)",server)
        self.assertIn('parser.add_argument("--task-id"',cli)
        self.assertIn("decompile-status: nonzero offset requires --task-id",cli)
        self.assertIn('**({"task_id":args.task_id} if args.task_id else {})',cli)

        completed=subprocess.run(
            [sys.executable,str(ROOT/"tools/ghidrassist-agent"),
             "decompile-status","--offset","1","--limit","1"],
            capture_output=True,text=True,check=False)
        self.assertEqual(2,completed.returncode)
        self.assertIn(
            "decompile-status: nonzero offset requires --task-id "
            "from decompiler.start/first status page",
            completed.stderr)

    def test_listing_instruction_evidence_is_read_only_and_bounded(self):
        listing=(ROOT/"src/main/java/ghidrassist/automation/AutomationListing.java").read_text()
        server=(ROOT/"src/main/java/ghidrassist/automation/AutomationServer.java").read_text()
        self.assertIn("AutomationListing.snapshot(program,loc)",server)
        self.assertIn('result.add("listing",listing)',server)
        self.assertIn('result.addProperty("address",listing.get("address").getAsString())',server)
        self.assertIn("getInstructionContaining",listing)
        self.assertIn("getReferencesFrom()",listing)
        self.assertIn("MAX_REFERENCES = 16",listing)
        self.assertIn("MAX_BYTES = 32",listing)
        self.assertIn("location.getProgram() != program",listing)

    def test_active_function_rpc_routes_share_program_location_fence(self):
        helper=(ROOT/"src/main/java/ghidrassist/automation/AutomationFunctionLocation.java").read_text()
        server=(ROOT/"src/main/java/ghidrassist/automation/AutomationServer.java").read_text()

        for token in (
            "location.getProgram()!=activeProgram",
            '"Stale "+scope+" location belongs to another program"',
            "getFunctionContaining(location.getAddress())",
            "No active program",
            "No active function",
        ):
            self.assertIn(token,helper)
        self.assertNotIn("startTransaction(",helper)
        self.assertNotIn("setCurrentProgram(",helper)

        # All six CodeBrowser-function RPC surfaces must use the same resolver.
        self.assertGreaterEqual(
            server.count("AutomationFunctionLocation.require("),6)
        for method in (
            '"decompiler.start".equals(method)',
            '"analysis.bundle".equals(method)',
            '"function.snapshot".equals(method)',
            '"function.xrefs.body".equals(method)',
            '"function.mmio.refs".equals(method)',
            '"function.xrefs".equals(method)',
        ):
            self.assertIn(method,server)

        decompiler=server.split('"decompiler.start".equals(method)')[1].split(
            '"decompiler.status".equals(method)')[0]
        bundle=server.split('"analysis.bundle".equals(method)')[1].split(
            '"function.snapshot".equals(method)')[0]
        snapshot=server.split('"function.snapshot".equals(method)')[1].split(
            '"function.xrefs.body".equals(method)')[0]
        for branch in (decompiler,bundle,snapshot):
            self.assertIn("AutomationFunctionLocation.require(",branch)
            self.assertNotIn("getFunctionContaining(",branch)

    def test_rpc_string_selectors_are_json_strings_and_bounded(self):
        pagination=(ROOT/"src/main/java/ghidrassist/automation/AutomationRpcPagination.java").read_text()
        server=(ROOT/"src/main/java/ghidrassist/automation/AutomationServer.java").read_text()

        self.assertIn("static String requiredString(JsonObject args,String field,",pagination)
        self.assertIn("Required JSON string field missing:",pagination)
        self.assertIn("Expected JSON string field:",pagination)
        self.assertIn("Invalid bounded string field:",pagination)
        self.assertIn("requireWellFormedUtf16(String field,String value)",pagination)
        self.assertIn("Malformed UTF-16 string field:",pagination)
        self.assertIn("CodingErrorAction.REPORT",server)
        self.assertIn("strictUtf8(raw)",server)
        self.assertIn("Invalid UTF-8 Automation request",server)
        self.assertNotIn(
            "new String(raw, StandardCharsets.UTF_8)",server,
            "malformed request bytes must not be replacement-decoded")

        # User-controlled string selectors must never use Gson getAsString()
        # directly; that API coerces JSON numbers/booleans into text.
        self.assertNotIn("args.get(",server)
        self.assertIn(
            'AutomationRpcPagination.requiredString(\n            request,"method",64,false)',
            server)
        for token in (
            'args,"address","",128,true',
            'args,"address",128,false',
            'args,"origin","reset",16,false',
            'args,"entry","",128,true',
            'args,"expected_root","",128,true',
            'args,"expected_origin","",16,true',
            'args,"expected_entry","",128,true',
            'args,"token",128,false',
            'args,"name",4096,true',
            'args,"tab",128,false',
            'args,"path",1024,false',
            'args,"table",64,false',
            'args,"format","markdown",32,false',
            'args,"profile",64,false',
        ):
            self.assertIn(token,server)

    def test_transport_startup_port_and_bearer_are_canonical(self):
        policy=(ROOT/"src/main/java/ghidrassist/automation/AutomationTransportPolicy.java").read_text()
        server=(ROOT/"src/main/java/ghidrassist/automation/AutomationServer.java").read_text()
        workflow=(ROOT/".github/workflows/ga121518-listing-page-fence.yml").read_text()

        for token in (
            "TOKEN_HEX_CHARS=64",
            'Pattern.compile("[0-9a-f]{64}")',
            'Pattern.compile("0|[1-9][0-9]{0,4}")',
            "authorization.length()!=AUTHORIZATION_CHARS",
            '!authorization.startsWith("Bearer ")',
            "MessageDigest.isEqual(expected,provided)",
            "Automation port must be canonical decimal 0..65535",
        ):
            self.assertIn(token,policy)
        self.assertIn("AutomationTransportPolicy.validToken(token)",server)
        self.assertIn("AutomationTransportPolicy.parsePort(",server)
        self.assertIn("AutomationTransportPolicy.requireRequestFraming(",server)
        self.assertIn('optionalSingleHeader(exchange,"Content-Length")',server)
        self.assertIn('optionalSingleHeader(exchange,"Transfer-Encoding")',server)
        self.assertGreaterEqual(
            server.count('exchange.getResponseHeaders().set("Connection","close")'),2)
        self.assertIn(
            "if(raw.length>AutomationTransportPolicy.MAX_REQUEST_BYTES)",server)
        self.assertIn('"Duplicate Automation "+name+" header"',server)
        self.assertNotIn("exchange.getRequestBody().available()",server)
        self.assertIn("private final String sessionToken",server)
        self.assertIn("new AutomationServer(plugin,http,rpcExecutor,token)",server)
        self.assertIn("sessionToken,authorization",server)
        handle=server.split("private void handle(HttpExchange exchange)")[1]
        self.assertNotIn("System.getenv()",handle)
        self.assertNotIn("Integer.getInteger(\"ghidrassist.automation.port\"",server)
        self.assertIn("AutomationTransportPolicySelfTest.java",workflow)
        self.assertIn("AUTOMATION TRANSPORT POLICY PASS:",workflow)

    def test_rpc_executor_is_bounded_backpressured_and_closed(self):
        executor=(ROOT/"src/main/java/ghidrassist/automation/AutomationRpcExecutor.java").read_text()
        server=(ROOT/"src/main/java/ghidrassist/automation/AutomationServer.java").read_text()
        workflow=(ROOT/".github/workflows/ga121518-listing-page-fence.yml").read_text()

        for token in (
            "MAX_THREADS=4",
            "QUEUE_CAPACITY=32",
            "new ArrayBlockingQueue<>(QUEUE_CAPACITY)",
            "new ThreadPoolExecutor.CallerRunsPolicy()",
            "executor.allowCoreThreadTimeOut(true)",
            '"GhidrAssist-automation-rpc-"',
        ):
            self.assertIn(token,executor)
        self.assertIn("AutomationRpcExecutor.create()",server)
        self.assertIn("http.setExecutor(rpcExecutor)",server)
        self.assertIn("rpcExecutor.shutdownNow()",server)
        self.assertIn("service.close()",server)
        self.assertNotIn("Executors.newCachedThreadPool",server)
        self.assertIn("AutomationRpcExecutorSelfTest.java",workflow)
        self.assertIn("AUTOMATION RPC EXECUTOR PASS:",workflow)

    def test_rpc_parameter_names_are_closed_before_dispatch(self):
        params=(ROOT/"src/main/java/ghidrassist/automation/AutomationRpcParams.java").read_text()
        server=(ROOT/"src/main/java/ghidrassist/automation/AutomationServer.java").read_text()
        workflow=(ROOT/".github/workflows/ga121518-listing-page-fence.yml").read_text()

        self.assertIn("AutomationRpcParams.validate(method,args.keySet())",server)
        validate_at=server.index("AutomationRpcParams.validate(method,args.keySet())")
        binding_at=server.index('"agentic.review.binding.create".equals(method)')
        self.assertLess(validate_at,binding_at,
            "unknown fields must fail before special non-EDT binding execution")
        for token in (
            'Map.entry("session.status",NONE)',
            'Map.entry("hardware.review.prepare",Set.of("index"))',
            'Map.entry("hardware.review.apply",Set.of("token","name"))',
            'Map.entry("hardware.apply.commit",Set.of("token","name"))',
            'Map.entry("analysis.paths",Set.of(',
            'Map.entry("hardware.mmio.rows",Set.of(',
            'Map.entry("agentic.review.binding.create",Set.of(',
            '"Unknown Automation parameter for "+method',
        ):
            self.assertIn(token,params)
        self.assertNotIn('"+key',params)
        self.assertIn("AutomationRpcParamsSelfTest.java",workflow)
        self.assertIn("AUTOMATION RPC PARAM SCHEMAS PASS:",workflow)

    def test_rpc_request_json_is_unambiguous_and_structurally_bounded(self):
        parser=(ROOT/"src/main/java/ghidrassist/automation/AutomationJsonRequest.java").read_text()
        strict=(ROOT/"src/main/java/ghidrassist/core/StrictJson.java").read_text()
        server=(ROOT/"src/main/java/ghidrassist/automation/AutomationServer.java").read_text()

        for token in (
            "MAX_NESTING=StrictJson.MAX_NESTING",
            "MAX_INTEGER_TOKEN=StrictJson.MAX_INTEGER_TOKEN",
            "MAX_FLOAT_TOKEN=StrictJson.MAX_FLOAT_TOKEN",
            'StrictJson.parse(decoded,"Automation")',
            "Automation JSON request must be an object",
            "Unknown Automation request field:",
            "Automation params must be an object",
        ):
            self.assertIn(token,parser)
        for token in (
            "MAX_NESTING=64",
            "MAX_INTEGER_TOKEN=64",
            "MAX_FLOAT_TOKEN=128",
            '"Duplicate "+scope+" JSON key: "+name',
            'scope+" JSON nesting exceeds "+MAX_NESTING',
            '"Oversized "+scope+" JSON number"',
            '"Trailing "+scope+" JSON content"',
            "reader.setLenient(false)",
            "reader.nextName()",
            "requireWellFormedUtf16",
        ):
            self.assertIn(token,strict)
        self.assertIn("AutomationJsonRequest.parse(strictUtf8(raw))",server)
        self.assertNotIn("JsonParser.parseString(strictUtf8(raw))",server)
        self.assertNotIn("import com.google.gson.JsonParser;",server)

    def test_http_rpc_envelope_is_exact_and_secret_comparison_is_bounded(self):
        server=(ROOT/"src/main/java/ghidrassist/automation/AutomationServer.java").read_text()
        policy=(ROOT/"src/main/java/ghidrassist/automation/AutomationTransportPolicy.java").read_text()
        client=(ROOT/"tools/ghidrassist-agent").read_text()
        launcher=(ROOT/"tools/ghidrassist-agent-start").read_text()
        ast.parse(client)
        ast.parse(launcher)

        for token in (
            'singleHeader(exchange,"Authorization")',
            'singleHeader(exchange,"Content-Type")',
            '"Exact /rpc URI required"',
            '"/rpc".equals(uri.getPath())',
            '"/rpc".equals(uri.getRawPath())',
            "uri.getRawQuery()!=null",
            '"Content-Type application/json required"',
            '"Cache-Control","no-store"',
            '"X-Content-Type-Options","nosniff"',
        ):
            self.assertIn(token,server)
        for token in (
            'Pattern.compile("[0-9a-f]{64}")',
            "MessageDigest.isEqual(expected,provided)",
            "authorization.length()!=AUTHORIZATION_CHARS",
        ):
            self.assertIn(token,policy)
        self.assertNotIn('("Bearer " + token).equals(authorization)',server)
        self.assertNotIn('("Bearer " + token).equals(authorization)',policy)
        self.assertIn('re.fullmatch(r"[0-9a-f]{64}", token)',client)
        self.assertIn("token = secrets.token_hex(32)",launcher)

    def test_listing_range_and_body_xref_contract(self):
        listing=(ROOT/"src/main/java/ghidrassist/automation/AutomationListing.java").read_text()
        body=(ROOT/"src/main/java/ghidrassist/automation/AutomationFunctionXrefs.java").read_text()
        server=(ROOT/"src/main/java/ghidrassist/automation/AutomationServer.java").read_text()
        cli=(ROOT/"tools/ghidrassist-agent").read_text()
        ast.parse(cli)
        self.assertIn("JsonObject range(Program program",listing)
        self.assertIn("MAX_LIMIT=64",listing)
        self.assertIn("MAX_VISITED=4096+MAX_LIMIT",listing)
        self.assertIn("MAX_OFFSET=MAX_VISITED-1",listing)
        self.assertIn("total_is_lower_bound",listing)
        self.assertIn("boolean hasMore=lookahead || (iteratorHasMore && !scanTruncated)",listing)
        self.assertIn("Listing revision mismatch",listing)
        self.assertIn("Subsequent Listing page requires explicit start and revision",listing)
        self.assertIn("Subsequent Listing page requires explicit start address and Program revision",server)
        self.assertIn("new ProgramLocation(program,instruction.getAddress())",listing)
        self.assertIn("getReferenceDestinationIterator(function.getBody(),true)",body)
        self.assertIn("getReferenceSourceIterator(function.getBody(),true)",body)
        self.assertIn("Body XREF revision mismatch",body)
        self.assertIn("Active function changed during body XREF pagination",body)
        self.assertIn("MAX_VISITED=8192",body)
        self.assertIn("MAX_OFFSET=MAX_VISITED-1",body)
        self.assertIn("MAX_LIMIT=100",body)
        self.assertIn("total_is_lower_bound",body)
        self.assertIn("boolean scanTruncated=seen==MAX_VISITED && !exhausted",body)
        self.assertIn("boolean hasMore=lookahead || (!exhausted && !scanTruncated)",body)
        self.assertNotIn(
            "if(seen==MAX_VISITED && seen==budget) exhausted=false",body,
            "exactly MAX_VISITED exhausted references must remain complete")
        self.assertIn(
            "Subsequent body XREF page requires revision, function entry and direction",
            body)
        self.assertIn("Body XREF direction changed during pagination",body)
        self.assertIn('"listing.range".equals(method)',server)
        self.assertIn("AutomationListing.MAX_OFFSET",server)
        self.assertIn("AutomationListing.MAX_LIMIT",server)
        self.assertIn('"function.xrefs.body".equals(method)',server)
        self.assertIn("AutomationFunctionXrefs.MAX_OFFSET",server)
        self.assertIn("AutomationFunctionXrefs.MAX_LIMIT",server)
        self.assertIn('"expected_direction"',server)
        self.assertIn('"listing-range"',cli)
        self.assertIn('"function-xrefs-body"',cli)
        self.assertIn('parser.add_argument("--expected-revision"',cli)
        self.assertIn('parser.add_argument("--expected-direction"',cli)

    def test_entry_xrefs_mmio_pages_and_analysis_bundle_are_bounded_and_revision_fenced(self):
        entry=(ROOT/"src/main/java/ghidrassist/automation/AutomationEntryXrefs.java").read_text()
        mmio=(ROOT/"src/main/java/ghidrassist/automation/AutomationFunctionMmioRefs.java").read_text()
        bundle=(ROOT/"src/main/java/ghidrassist/automation/AutomationAnalysisBundle.java").read_text()
        server=(ROOT/"src/main/java/ghidrassist/automation/AutomationServer.java").read_text()
        cli=(ROOT/"tools/ghidrassist-agent").read_text()
        ast.parse(cli)

        for token in (
            "MAX_VISITED=8192",
            "MAX_OFFSET=MAX_VISITED-1",
            "MAX_LIMIT=200",
            "Subsequent entry XREF page requires revision and function entry",
            "Entry XREF revision mismatch",
            "total_known",
            "total_is_lower_bound",
            "boolean hasMore=lookahead || (iteratorHasMore && !scanTruncated)",
            "scan_truncated",
            "STALE_REVISION: Program or function changed during entry XREF collection",
        ):
            self.assertIn(token,entry)
        for token in (
            "MAX_INSTRUCTIONS=4096",
            "MAX_REFERENCE_VISITS=16384",
            "MAX_OFFSET=16384",
            "MAX_LIMIT=200",
            "Subsequent function MMIO page requires revision and function entry",
            "Function MMIO revision mismatch",
            "0xFFF000-0xFFFFFF",
            "candidates_scanned",
            "total_is_lower_bound",
            "instruction_scan_truncated",
            "reference_scan_truncated",
            "STALE_REVISION: Program or function changed during function MMIO collection",
        ):
            self.assertIn(token,mmio)
        for token in (
            "MAX_MMIO_ROWS=100",
            "AutomationEntryXrefs.query(",
            "AutomationFunctionMmioRefs.query(",
            "incoming_total_known",
            "incoming_total_is_lower_bound",
            "mmio_candidates_total_known",
            "mmio_next_offset",
            "mmio_has_more",
            "reference_scan_truncated",
            'addProperty("complete",complete)',
            "!mmioHasMore &&",
            "mmioTotalKnown",
            "STALE_REVISION: Program or function changed during analysis bundle collection",
        ):
            self.assertIn(token,bundle)
        for mutation in ("startTransaction(", "setBytes(", "createFunction(", "removeFunction("):
            self.assertNotIn(mutation,entry)
            self.assertNotIn(mutation,mmio)
            self.assertNotIn(mutation,bundle)

        self.assertIn("AutomationAnalysisBundle.capture(program,function)",server)
        self.assertIn("AutomationEntryXrefs.query(",server)
        self.assertIn("AutomationEntryXrefs.MAX_OFFSET",server)
        self.assertIn("AutomationEntryXrefs.MAX_LIMIT",server)
        self.assertIn('"function.mmio.refs".equals(method)',server)
        self.assertIn("AutomationFunctionMmioRefs.query(",server)
        self.assertIn("STALE_REVISION: Program changed before Decompiler task start",server)
        bundle_branch=server.split('"analysis.bundle".equals(method)')[1].split(
            '"function.snapshot".equals(method)')[0]
        entry_branch=server.split('"function.xrefs".equals(method)')[1].split(
            '"hardware.review.prepare".equals(method)')[0]
        self.assertNotIn("getReferencesTo(function.getEntryPoint())",bundle_branch)
        self.assertNotIn("getReferencesTo(function.getEntryPoint())",entry_branch)
        self.assertIn('"function.xrefs"',cli)
        self.assertIn('"function-mmio-refs"',cli)
        self.assertIn('args.action+": nonzero offset requires --expected-revision "',cli)
        host=(ROOT/"tools/ga18-wyse-function-xrefs-smoke.py").read_text()
        ast.parse(host)
        self.assertIn('"expected_revision":xrefs.get("revision")',host)
        self.assertIn('"expected_entry":xrefs.get("entry")',host)
        self.assertIn('xrefs.get("total_known") is True',host)

    def test_later_body_xref_page_requires_original_direction(self):
        message=("function-xrefs-body: nonzero offset requires --expected-revision, "
                 "--expected-entry and --expected-direction from the first page")
        cases=[
            ["function-xrefs-body","--offset","1"],
            ["function-xrefs-body","--offset","1",
             "--expected-revision","7","--expected-entry","00000020"],
            ["function-xrefs-body","--offset","1",
             "--expected-entry","00000020","--expected-direction","outgoing"],
            ["function-xrefs-body","--offset","1",
             "--expected-revision","7","--expected-direction","outgoing"],
        ]
        for args in cases:
            with self.subTest(args=args):
                completed=subprocess.run(
                    [sys.executable,str(ROOT/"tools/ghidrassist-agent"),*args],
                    capture_output=True,text=True,check=False)
                self.assertEqual(2,completed.returncode)
                self.assertIn(message,completed.stderr)

    def test_later_entry_xref_page_requires_original_entry_and_revision(self):
        cases=[
            (["xrefs","--offset","1"], "missing both anchors"),
            (["xrefs","--offset","1","--expected-revision","7"],
             "missing function entry"),
            (["xrefs","--offset","1","--expected-entry","00000020"],
             "missing Program revision"),
        ]
        for args,why in cases:
            with self.subTest(why=why):
                completed=subprocess.run(
                    [sys.executable,str(ROOT/"tools/ghidrassist-agent"),*args],
                    capture_output=True,text=True,check=False)
                self.assertEqual(2,completed.returncode)
                self.assertIn(
                    "xrefs: nonzero offset requires --expected-revision "
                    "and --expected-entry from the first page",
                    completed.stderr)

    def test_later_function_mmio_page_requires_original_entry_and_revision(self):
        cases=[
            (["function-mmio-refs","--offset","1"], "missing both anchors"),
            (["function-mmio-refs","--offset","1","--expected-revision","7"],
             "missing function entry"),
            (["function-mmio-refs","--offset","1","--expected-entry","00000020"],
             "missing Program revision"),
        ]
        for args,why in cases:
            with self.subTest(why=why):
                completed=subprocess.run(
                    [sys.executable,str(ROOT/"tools/ghidrassist-agent"),*args],
                    capture_output=True,text=True,check=False)
                self.assertEqual(2,completed.returncode)
                self.assertIn(
                    "function-mmio-refs: nonzero offset requires --expected-revision "
                    "and --expected-entry from the first page",
                    completed.stderr)

    def test_hardware_ui_page_continuations_require_analyze_receipts_before_session(self):
        cases=[
            (["mmio","--offset","1"], "mmio: nonzero offset requires --expected-revision, "
             "--expected-generation and --expected-filter from the first page"),
            (["mmio","--offset","1","--expected-revision","7",
              "--expected-generation","00000000-0000-0000-0000-000000000001"],
             "mmio: nonzero offset requires --expected-revision, "
             "--expected-generation and --expected-filter from the first page"),
            (["review-preview","--offset","1"],
             "review-preview: nonzero offset requires --expected-revision "
             "and --expected-generation from the first page"),
            (["review-preview","--offset","1","--expected-revision","7"],
             "review-preview: nonzero offset requires --expected-revision "
             "and --expected-generation from the first page"),
        ]
        for args,message in cases:
            with self.subTest(args=args):
                completed=subprocess.run(
                    [sys.executable,str(ROOT/"tools/ghidrassist-agent"),*args],
                    capture_output=True,text=True,check=False)
                self.assertEqual(2,completed.returncode)
                self.assertIn(message,completed.stderr)

    def test_hardware_ui_paging_source_contract_uses_common_analyze_generation(self):
        ui=(ROOT/"src/main/java/ghidrassist/ui/tabs/HardwareAnalysisTab.java").read_text()
        server=(ROOT/"src/main/java/ghidrassist/automation/AutomationServer.java").read_text()
        paging=(ROOT/"src/main/java/ghidrassist/automation/AutomationRpcPagination.java").read_text()
        cli=(ROOT/"tools/ghidrassist-agent").read_text()
        ast.parse(cli)
        for token in (
            "latestAnalysisGeneration",
            "Completed Analyze generation missing",
            "Subsequent MMIO page requires revision, generation and filter",
            "STALE_FILTER: MMIO filter changed between pages",
            "Subsequent Review preview page requires revision and generation",
            'addProperty("program_revision",programRevision)',
            'addProperty("generation",generation)',
            'addProperty("returned",',
            'addProperty("next_offset",',
            'addProperty("has_more",',
            'addProperty("analysis_generation",analysisGeneration)',
        ):
            self.assertIn(token,ui)
        self.assertGreaterEqual(
            ui.count("latestAnalysisGeneration=null"),3,
            "Analyze generation must retire on start/stale/write lifecycle")
        for token in (
            "AutomationRpcPagination.optionalRevision(",
            "AutomationRpcPagination.optionalUuid(",
            "AutomationRpcPagination.optionalString(",
            "Subsequent MMIO page requires revision, generation and filter",
            "Subsequent Review preview page requires revision and generation",
        ):
            self.assertIn(token,server)
        for token in ("boundedString(", "optionalString(", "primitive.isString()"):
            self.assertIn(token,paging)
        self.assertIn('"--expected-filter"',cli)
        self.assertIn('"hardware.mmio.rows","hardware.review.preview"',cli)
        for mutation in ("startTransaction(", "HardwareApplyService.apply("):
            mmio=ui.split("public com.google.gson.JsonObject automationMmioRows(")[1].split(
                "public com.google.gson.JsonObject automationTask()")[0]
            review=ui.split("public com.google.gson.JsonObject automationReviewPreview(")[1].split(
                "// One-use, exact-revision approval.")[0]
            self.assertNotIn(mutation,mmio)
            self.assertNotIn(mutation,review)

    def test_later_listing_page_requires_original_address_and_revision(self):
        """Reject moving-UI-cursor pagination before attempting any RPC."""
        cli=ROOT/"tools/ghidrassist-agent"
        cases=[
            (["listing-range","--offset","4","--expected-revision","7"],
             "no explicit anchor, even with unchanged revision"),
            (["listing-range","00000100","--offset","4"],
             "no original revision, even with explicit start"),
            (["listing-range"," ","--offset","4","--expected-revision","7"],
             "blank start cannot anchor pages"),
        ]
        for args,why in cases:
            with self.subTest(why=why):
                completed=subprocess.run(
                    [sys.executable,str(cli),*args],capture_output=True,
                    text=True,check=False)
                self.assertEqual(2,completed.returncode)
                self.assertIn(
                    "nonzero offset requires an explicit first-page start address "
                    "and --expected-revision",completed.stderr)

    def test_rpc_dispatch_and_edts(self):
        server=(ROOT/"src/main/java/ghidrassist/automation/AutomationServer.java").read_text()
        ui=(ROOT/"src/main/java/ghidrassist/ui/GhidrAssistUI.java").read_text()
        hw=(ROOT/"src/main/java/ghidrassist/ui/tabs/HardwareAnalysisTab.java").read_text()
        cli=(ROOT/"tools/ghidrassist-agent").read_text()
        for name in ("ui.tab.select","ui.table.select","project.program.open","hardware.cancel","analysis.report","analysis.export"):
            self.assertIn('"'+name+'"',server)
        self.assertIn("automationSelectTab",ui)
        self.assertIn("automationSelectTableRow",ui)
        self.assertIn("automationMmioTable.setRowSelectionInterval",hw)
        self.assertIn("tabbedPane.isEnabledAt(i)",ui)
        self.assertIn("cancelScan.doClick()",hw)
        self.assertIn("currentScan()",hw)
        self.assertIn("limit>8192",hw)
        self.assertIn("HardwareReportPagination.slice(",hw)
        self.assertIn('addProperty("returned_characters",page.text().length())',hw)
        self.assertIn('addProperty("next_offset",page.nextOffset())',hw)
        self.assertNotIn("content.substring(start,end)",hw)
        report_paging=(ROOT/"src/main/java/ghidrassist/hardware/HardwareReportPagination.java").read_text()
        for token in (
            "Character.isLowSurrogate",
            "Character.isHighSurrogate",
            "Report offset splits UTF-16 surrogate pair",
            "Report page limit cannot contain next Unicode code point",
            "Report contains malformed UTF-16",
        ):
            self.assertIn(token,report_paging)
        for token in (
            "Malformed UTF-16 report text",
            'type(page.get("returned_characters")) != int',
            'type(page.get("next_offset")) != int',
            'page["returned_characters"] != units',
            'page["next_offset"] != next_offset',
        ):
            self.assertIn(token,cli)
        self.assertNotIn('"surrogatepass"',cli)
        self.assertIn("No cancellable Analyze task",hw)
        self.assertIn("ghidrassist.automation.allowProgramSwitch",server)
        self.assertIn("Save or revert existing program edits before switching",server)
        # READY receipt write is deliberate; export RPC must not write files.
        export_branch=server.split('"analysis.report".equals(method)')[1].split('"hardware.profile.select".equals(method)')[0]
        self.assertNotIn("Files.writeString",export_branch)

if __name__=="__main__":unittest.main()
