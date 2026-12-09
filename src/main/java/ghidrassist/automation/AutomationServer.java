package ghidrassist.automation;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import ghidrassist.GhidrAssistPlugin;
import ghidrassist.GhidrAssistProvider;
import ghidra.app.services.GoToService;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;

import javax.swing.SwingUtilities;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Explicitly enabled, process-local Automation API. Disabled in ordinary Ghidra.
 * Every Swing operation executes on the EDT; requests never execute arbitrary code.
 */
public final class AutomationServer implements AutoCloseable {
    private static final Gson JSON = new Gson();
    private final HttpServer server;
    private final GhidrAssistPlugin plugin;
    private final ThreadPoolExecutor rpcExecutor;
    private final String sessionToken;
    private final AutomationDecompiler decompiler=new AutomationDecompiler();

    private AutomationServer(GhidrAssistPlugin plugin, HttpServer server,
            ThreadPoolExecutor rpcExecutor, String sessionToken) {
        this.plugin = plugin;
        this.server = server;
        this.rpcExecutor = rpcExecutor;
        this.sessionToken = sessionToken;
    }

    private static byte[] encodeBoundedResponse(JsonObject object) {
        byte[] encoded=JSON.toJson(object).getBytes(StandardCharsets.UTF_8);
        AutomationTransportPolicy.requireResponseBytes(encoded.length);
        return encoded;
    }

    private static String strictUtf8(byte[] raw) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(raw)).toString();
        } catch(CharacterCodingException invalid) {
            throw new IllegalArgumentException("Invalid UTF-8 Automation request",invalid);
        }
    }

    private static String singleHeader(HttpExchange exchange,String name) {
        var values=exchange.getRequestHeaders().get(name);
        return values!=null && values.size()==1 ? values.get(0) : null;
    }

    private static String optionalSingleHeader(HttpExchange exchange,String name) {
        var values=exchange.getRequestHeaders().get(name);
        if(values==null)return null;
        if(values.size()!=1)
            throw new IllegalArgumentException(
                "Duplicate Automation "+name+" header");
        return values.get(0);
    }

    private static boolean jsonMediaType(String contentType) {
        if(contentType==null)return false;
        String[] parts=contentType.split(";",-1);
        if(parts.length<1 || parts.length>2 ||
                !"application/json".equalsIgnoreCase(parts[0].trim()))
            return false;
        return parts.length==1 ||
            "charset=utf-8".equalsIgnoreCase(parts[1].trim());
    }

    public static AutomationServer start(GhidrAssistPlugin plugin) throws IOException {
        if (!Boolean.getBoolean("ghidrassist.automation.enabled")) return null;
        String token = System.getenv().getOrDefault("GHIDRASSIST_AUTOMATION_TOKEN", "");
        if(!AutomationTransportPolicy.validToken(token))
            throw new IOException(
                "Automation requires a 64-character lowercase hexadecimal session token");
        int port;
        try {
            port=AutomationTransportPolicy.parsePort(
                System.getProperty("ghidrassist.automation.port"));
        } catch(IllegalArgumentException invalid) {
            throw new IOException(invalid.getMessage(),invalid);
        }
        HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 8);
        ThreadPoolExecutor rpcExecutor=AutomationRpcExecutor.create();
        AutomationServer service =
            new AutomationServer(plugin,http,rpcExecutor,token);
        http.createContext("/rpc", service::handle);
        http.setExecutor(rpcExecutor);
        http.start();
        String status = System.getProperty("ghidrassist.automation.ready", "");
        if (!status.isBlank()) {
            try {
                Path target=Path.of(status);
                byte[] receipt=JSON.toJson(new Ready(
                    3,http.getAddress().getPort(),ProcessHandle.current().pid()))
                    .getBytes(StandardCharsets.UTF_8);
                AutomationReadyReceiptPublisher.publish(target,receipt);
            } catch (Exception error) {
                service.close();
                throw new IOException("Could not publish Automation ready receipt", error);
            }
        }
        return service;
    }

    private record Ready(int schema, int port, long pid) {}

    private void handle(HttpExchange exchange) throws IOException {
        byte[] response;
        int code = 200;
        try {
            if(!"POST".equals(exchange.getRequestMethod()))
                throw new IllegalArgumentException("POST required");
            String authorization=singleHeader(exchange,"Authorization");
            if(!AutomationTransportPolicy.bearerMatches(
                    sessionToken,authorization)) {
                code=401;
                throw new IllegalArgumentException("Unauthorized");
            }
            var uri=exchange.getRequestURI();
            if(!"/rpc".equals(uri.getPath()) || !"/rpc".equals(uri.getRawPath()) ||
                    uri.getRawQuery()!=null)
                throw new IllegalArgumentException("Exact /rpc URI required");
            if(!jsonMediaType(singleHeader(exchange,"Content-Type")))
                throw new IllegalArgumentException(
                    "Content-Type application/json required");
            try {
                AutomationTransportPolicy.requireRequestFraming(
                    optionalSingleHeader(exchange,"Content-Length"),
                    optionalSingleHeader(exchange,"Transfer-Encoding"));
            } catch(IllegalArgumentException invalidFraming) {
                // A framing error is rejected before the request body is
                // consumed. Never leave unread/ambiguous bytes on a reusable
                // HTTP/1.1 connection.
                exchange.getResponseHeaders().set("Connection","close");
                throw invalidFraming;
            }
            byte[] raw=exchange.getRequestBody().readNBytes(
                AutomationTransportPolicy.MAX_REQUEST_BYTES+1);
            if(raw.length>AutomationTransportPolicy.MAX_REQUEST_BYTES)
                // The bounded read deliberately leaves any further body bytes
                // unread. Do not reuse this HTTP/1.1 connection.
                exchange.getResponseHeaders().set("Connection","close");
            AutomationTransportPolicy.requireRequestBytes(raw.length);
            JsonObject request=AutomationJsonRequest.parse(strictUtf8(raw));
            JsonObject answer=dispatch(request);
            response=encodeBoundedResponse(answer);
        } catch (Exception error) {
            if (code == 200) code = 400;
            JsonObject problem = new JsonObject();
            problem.addProperty("error", error.getMessage() == null ? "Automation request failed" : error.getMessage());
            response=encodeBoundedResponse(problem);
        }
        exchange.getResponseHeaders().set(
            "Content-Type","application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control","no-store");
        exchange.getResponseHeaders().set("X-Content-Type-Options","nosniff");
        exchange.sendResponseHeaders(code, response.length);
        try (var output = exchange.getResponseBody()) { output.write(response); }
    }

    private JsonObject dispatch(JsonObject request) throws Exception {
        String method=AutomationRpcPagination.requiredString(
            request,"method",64,false);
        JsonObject args=request.has("params") ?
            request.getAsJsonObject("params") : new JsonObject();
        AutomationRpcParams.validate(method,args.keySet());
        if ("agentic.review.binding.create".equals(method)) {
            // The native full-input fingerprint can scan bounded memory,
            // Listing, P-code and references. Running this on Swing EDT
            // would freeze the actual CodeBrowser; use the RPC worker.
            AtomicReference<Program> active=new AtomicReference<>();
            if(SwingUtilities.isEventDispatchThread())
                throw new IllegalStateException(
                    "Binding creation may not run on Swing EDT");
            SwingUtilities.invokeAndWait(()->
                active.set(plugin.getCurrentProgram()));
            JsonObject response=new JsonObject();
            response.addProperty("schema",3);
            response.add("binding",AutomationAgenticBinding.create(
                plugin,active.get(),args));
            return response;
        }
        AtomicReference<JsonObject> answer = new AtomicReference<>();
        AtomicReference<Exception> failure = new AtomicReference<>();
        Runnable operation = () -> {
            try {
                JsonObject result = new JsonObject();
                result.addProperty("schema", 3);
                Program program = plugin.getCurrentProgram();
                result.addProperty("program", program == null ? "" : program.getName());
                boolean writable = program != null && program.getDomainFile() != null &&
                    program.getDomainFile().canSave();
                result.addProperty("program_writable", writable);
                result.addProperty("program_read_only", program == null ||
                    program.getDomainFile() == null || program.getDomainFile().isReadOnly());
                if ("agentic.findings.page".equals(method) ||
                        "agentic.history.page".equals(method)) {
                    // Same exact local Bearer-authenticated read-only policy
                    // for ranked evidence and untrusted chronological model
                    // summaries. Neither endpoint invokes a model or Apply.
                    if(program==null)throw new IllegalStateException(
                        "Agentic evidence requires current Ghidra Program");
                    boolean history="agentic.history.page".equals(method);
                    long revision=program.getModificationNumber();
                    Long requiredRevision=AutomationRpcPagination.optionalRevision(
                        args,"expected_program_revision");
                    if(requiredRevision!=null && requiredRevision.longValue()!=revision)
                        throw new IllegalStateException(
                            "Agentic Program revision changed during pagination");
                    int offset=AutomationRpcPagination.pageInt(args,"offset",0,0,1000);
                    int limit=AutomationRpcPagination.pageInt(args,"limit",25,1,100);
                    String expectedRun=AutomationRpcPagination.optionalUuid(
                        args,"expected_run");
                    Long expectedPageRevision=AutomationRpcPagination.optionalRevision(
                        args,"expected_findings_revision");
                    AutomationRpcPagination.requiredAfterFirst(
                        offset,requiredRevision,expectedPageRevision,expectedRun,
                        history?"Agentic history":"Agentic findings");
                    var registry=ghidrassist.agent.react.AgenticEvidenceRegistry
                        .shared();
                    Object page=history ?
                        registry.historyPage(program,revision,program.getExecutableSHA256(),
                            offset,limit,expectedRun,expectedPageRevision) :
                        registry.page(program,revision,program.getExecutableSHA256(),
                            offset,limit,expectedRun,expectedPageRevision);
                    if(plugin.getCurrentProgram()!=program ||
                            program.getModificationNumber()!=revision)
                        throw new IllegalStateException(
                            "Agentic Program changed while reading evidence page");
                    result.add("agentic",JSON.toJsonTree(page));
                    result.addProperty("read_only",true);
                } else if ("session.status".equals(method)) {
                    result.addProperty("status", "READY");
                    result.addProperty("server_pid",ProcessHandle.current().pid());
                    result.addProperty("write_mode",AutomationWritePolicy.mode().name());
                    result.addProperty("production_writes_enabled",false);
                    result.addProperty("review_copy_enabled",Boolean.getBoolean("ghidrassist.automation.reviewCopy") &&
                        AutomationWritePolicy.mode()==AutomationWritePolicy.Mode.AUTO_SAFE);
                    boolean copyAuthorized=false;
                    try {
                        AutomationWritePolicy.requireReviewCopy(program,plugin.getTool().getProject());
                        copyAuthorized=true;
                    } catch(IllegalStateException denied) {
                        // Session status is observational: do not elevate or leak token.
                    }
                    result.addProperty("review_copy_authorized",copyAuthorized);
                    boolean syntheticAuthorized=false;
                    try {
                        AutomationWritePolicy.requireSyntheticSafe(
                            program,plugin.getTool().getProject());
                        syntheticAuthorized=true;
                    } catch(IllegalStateException denied) {
                        // Capability flags without exact project identity are not authority.
                    }
                    result.addProperty("synthetic_write_pilot_enabled",
                        AutomationWritePolicy.mode()==AutomationWritePolicy.Mode.AUTO_SAFE &&
                        Boolean.getBoolean("ghidrassist.automation.syntheticWrites"));
                    result.addProperty(
                        "synthetic_write_pilot_authorized",syntheticAuthorized);
                } else if ("listing.snapshot".equals(method)) {
                    var viewer=plugin.getTool().getService(ghidra.app.services.CodeViewerService.class);
                    ProgramLocation loc=viewer==null ? null : viewer.getCurrentLocation();
                    JsonObject listing=AutomationListing.snapshot(program,loc);
                    // Preserve the original top-level "address" field for API v3 clients.
                    result.addProperty("address",listing.get("address").getAsString());
                    result.add("listing",listing);
                } else if ("listing.range".equals(method)) {
                    var viewer=plugin.getTool().getService(ghidra.app.services.CodeViewerService.class);
                    ProgramLocation location=viewer==null ? null : viewer.getCurrentLocation();
                    int offset=AutomationRpcPagination.pageInt(
                        args,"offset",0,0,AutomationListing.MAX_OFFSET);
                    int limit=AutomationRpcPagination.pageInt(
                        args,"limit",32,1,AutomationListing.MAX_LIMIT);
                    Long expectedRevision=AutomationRpcPagination.optionalRevision(
                        args,"expected_revision");
                    String start=AutomationRpcPagination.boundedString(
                        args,"address","",128,true);
                    if(offset>0 && (expectedRevision==null || start.isBlank()))
                        throw new IllegalArgumentException(
                            "Subsequent Listing page requires explicit start address and Program revision");
                    result.add("listing_range",AutomationListing.range(
                        program,location,start,offset,limit,expectedRevision));
                } else if ("listing.goto".equals(method)) {
                    if (program == null) throw new IllegalStateException("No active program");
                    String address=AutomationRpcPagination.requiredString(
                        args,"address",128,false);
                    var target = program.getAddressFactory().getAddress(address);
                    if (target == null || !program.getMemory().contains(target)) throw new IllegalArgumentException("Invalid program address");
                    GoToService go = plugin.getTool().getService(GoToService.class);
                    if (go == null || !go.goTo(target, program)) throw new IllegalStateException("Listing navigation unavailable");
                    result.addProperty("requested_address", target.toString());
                } else if ("decompiler.start".equals(method)) {
                    var viewer=plugin.getTool().getService(ghidra.app.services.CodeViewerService.class);
                    ProgramLocation location=viewer==null ? null : viewer.getCurrentLocation();
                    var function=AutomationFunctionLocation.require(
                        program,location,"decompiler");
                    result.add("decompiler",decompiler.start(program,function));
                } else if ("decompiler.status".equals(method)) {
                    int offset=AutomationRpcPagination.pageInt(
                        args,"offset",0,0,Integer.MAX_VALUE);
                    int limit=AutomationRpcPagination.pageInt(
                        args,"limit",4096,0,
                        AutomationDecompiler.MAX_PAGE_CHARACTERS);
                    String taskId=AutomationRpcPagination.optionalUuid(
                        args,"task_id");
                    if(offset>0 && taskId==null)
                        throw new IllegalArgumentException(
                            "Subsequent pseudocode page requires decompiler task_id");
                    result.add("decompiler",decompiler.status(
                        program,taskId,offset,limit));
                } else if ("analysis.paths".equals(method)) {
                    if(program==null) throw new IllegalStateException("No active program");
                    String origin=AutomationRpcPagination.boundedString(
                        args,"origin","reset",16,false);
                    String entry=AutomationRpcPagination.boundedString(
                        args,"entry","",128,true);
                    int depth=AutomationRpcPagination.pageInt(
                        args,"max_depth",8,0,32);
                    int offset=AutomationRpcPagination.pageInt(
                        args,"offset",0,0,50000);
                    int limit=AutomationRpcPagination.pageInt(
                        args,"limit",50,1,100);
                    Long revision=AutomationRpcPagination.optionalRevision(
                        args,"expected_revision");
                    String expectedRoot=AutomationRpcPagination.boundedString(
                        args,"expected_root","",128,true);
                    String expectedOrigin=AutomationRpcPagination.boundedString(
                        args,"expected_origin","",16,true);
                    Integer expectedDepth=args.has("expected_max_depth") ?
                        AutomationRpcPagination.pageInt(
                            args,"expected_max_depth",0,0,32) : null;
                    if(offset>0 && (revision==null || expectedRoot.isBlank() ||
                            expectedOrigin.isBlank() || expectedDepth==null))
                        throw new IllegalArgumentException(
                            "Subsequent paths page requires revision, root, origin and max_depth");
                    result.add("paths",AutomationCallPaths.queryPage(
                        program,origin,entry,depth,offset,limit,
                        revision,expectedRoot,expectedOrigin,expectedDepth));
                } else if ("analysis.bundle".equals(method)) {
                    var viewer=plugin.getTool().getService(ghidra.app.services.CodeViewerService.class);
                    ProgramLocation location=viewer==null ? null : viewer.getCurrentLocation();
                    var function=AutomationFunctionLocation.require(
                        program,location,"analysis bundle");
                    JsonObject bundle=AutomationAnalysisBundle.capture(program,function);
                    long bundleRevision=bundle.get("revision").getAsLong();
                    if(program.getModificationNumber()!=bundleRevision)
                        throw new IllegalStateException(
                            "STALE_REVISION: Program changed before Decompiler task start");
                    bundle.add("decompiler",decompiler.start(program,function));
                    result.add("analysis",bundle);
                } else if ("function.snapshot".equals(method)) {
                    var viewer=plugin.getTool().getService(ghidra.app.services.CodeViewerService.class);
                    ProgramLocation activeLocation=viewer==null ? null : viewer.getCurrentLocation();
                    var function=AutomationFunctionLocation.require(
                        program,activeLocation,"function snapshot");
                    JsonObject info=new JsonObject();
                    info.addProperty("name",function.getName());
                    info.addProperty("entry",function.getEntryPoint().toString());
                    info.addProperty("body_addresses",function.getBody().getNumAddresses());
                    result.add("function",info);
                } else if ("function.xrefs.body".equals(method)) {
                    var viewer=plugin.getTool().getService(ghidra.app.services.CodeViewerService.class);
                    ProgramLocation location=viewer==null ? null : viewer.getCurrentLocation();
                    var function=AutomationFunctionLocation.require(
                        program,location,"function");
                    int offset=AutomationRpcPagination.pageInt(
                        args,"offset",0,0,AutomationFunctionXrefs.MAX_OFFSET);
                    int limit=AutomationRpcPagination.pageInt(
                        args,"limit",50,1,AutomationFunctionXrefs.MAX_LIMIT);
                    String direction=AutomationRpcPagination.boundedString(
                        args,"direction","both",8,false);
                    String entry=AutomationRpcPagination.boundedString(
                        args,"expected_entry","",128,true);
                    Long revision=AutomationRpcPagination.optionalRevision(
                        args,"expected_revision");
                    String expectedDirection=AutomationRpcPagination.optionalString(
                        args,"expected_direction",8,false);
                    if(offset>0 && (revision==null || entry.isBlank() ||
                            expectedDirection==null))
                        throw new IllegalArgumentException(
                            "Subsequent function XREF page requires revision, function entry and direction");
                    result.add("body_xrefs",AutomationFunctionXrefs.body(
                        program,function,direction,offset,limit,revision,entry,
                        expectedDirection));
                } else if ("function.mmio.refs".equals(method)) {
                    var viewer=plugin.getTool().getService(ghidra.app.services.CodeViewerService.class);
                    ProgramLocation location=viewer==null ? null : viewer.getCurrentLocation();
                    var function=AutomationFunctionLocation.require(
                        program,location,"function");
                    int offset=AutomationRpcPagination.pageInt(args,"offset",0,0,
                        AutomationFunctionMmioRefs.MAX_OFFSET);
                    int limit=AutomationRpcPagination.pageInt(args,"limit",100,1,
                        AutomationFunctionMmioRefs.MAX_LIMIT);
                    Long revision=AutomationRpcPagination.optionalRevision(
                        args,"expected_revision");
                    String entry=AutomationRpcPagination.boundedString(
                        args,"expected_entry","",128,true);
                    if(offset>0 && (revision==null || entry.isBlank()))
                        throw new IllegalArgumentException(
                            "Subsequent function MMIO page requires revision and function entry");
                    result.add("mmio_refs",AutomationFunctionMmioRefs.query(
                        program,function,offset,limit,revision,entry));
                } else if ("function.xrefs".equals(method)) {
                    var viewer=plugin.getTool().getService(ghidra.app.services.CodeViewerService.class);
                    ProgramLocation activeLocation=viewer==null ? null : viewer.getCurrentLocation();
                    var function=AutomationFunctionLocation.require(
                        program,activeLocation,"function");
                    int offset=AutomationRpcPagination.pageInt(args,"offset",0,0,
                        AutomationEntryXrefs.MAX_OFFSET);
                    int limit=AutomationRpcPagination.pageInt(args,"limit",100,1,
                        AutomationEntryXrefs.MAX_LIMIT);
                    Long revision=AutomationRpcPagination.optionalRevision(
                        args,"expected_revision");
                    String entry=AutomationRpcPagination.boundedString(
                        args,"expected_entry","",128,true);
                    if(offset>0 && (revision==null || entry.isBlank()))
                        throw new IllegalArgumentException(
                            "Subsequent entry XREF page requires revision and function entry");
                    result.add("xrefs",AutomationEntryXrefs.query(
                        program,function,offset,limit,revision,entry));
                } else if ("hardware.review.prepare".equals(method) ||
                           "hardware.review.apply".equals(method) ||
                           "hardware.review.undo".equals(method)) {
                    GhidrAssistProvider provider=plugin.getAutomationProvider();
                    if(provider==null)throw new IllegalStateException("GhidrAssist UI unavailable");
                    if("hardware.review.prepare".equals(method)) {
                        result.add("approval",provider.getUI().automationReviewPrepare(
                            AutomationRpcPagination.requiredIndex(args,"index",4096)));
                    } else if("hardware.review.apply".equals(method)) {
                        result.add("apply",provider.getUI().automationReviewCommit(
                            AutomationRpcPagination.requiredString(args,"token",128,false),
                            AutomationRpcPagination.requiredString(args,"name",4096,true)));
                    } else {
                        result.add("undo",provider.getUI().automationReviewUndo());
                    }
                } else if ("hardware.apply.prepare".equals(method) ||
                           "hardware.apply.commit".equals(method) ||
                           "hardware.apply.undo".equals(method)) {
                    GhidrAssistProvider provider=plugin.getAutomationProvider();
                    if(provider==null)throw new IllegalStateException("GhidrAssist UI unavailable");
                    if("hardware.apply.prepare".equals(method)) {
                        int index=AutomationRpcPagination.requiredIndex(args,"index",4096);
                        result.add("approval",provider.getUI().automationApplyPrepare(index));
                    } else if("hardware.apply.commit".equals(method)) {
                        result.add("apply",provider.getUI().automationApplyCommit(
                            AutomationRpcPagination.requiredString(args,"token",128,false),
                            AutomationRpcPagination.requiredString(args,"name",4096,true)));
                    } else {
                        result.add("undo",provider.getUI().automationApplyUndo());
                    }
                } else if ("ui.tab.select".equals(method)) {
                    GhidrAssistProvider provider=plugin.getAutomationProvider();
                    if(provider==null) throw new IllegalStateException("GhidrAssist UI unavailable");
                    String tab=AutomationRpcPagination.requiredString(
                        args,"tab",128,false);
                    result.add("ui",provider.getUI().automationSelectTab(tab));
                } else if ("project.program.open".equals(method)) {
                    if(!Boolean.getBoolean("ghidrassist.automation.allowProgramSwitch"))
                        throw new IllegalStateException("Program switching not enabled for this session");
                    String path=AutomationRpcPagination.requiredString(
                        args,"path",1024,false);
                    if(!path.startsWith("/") || path.length()<2 ||
                            path.contains("..") || path.contains("\\") ||
                            path.contains(":") || path.contains("//"))
                        throw new IllegalArgumentException("Invalid project-relative program path");
                    var project=plugin.getTool().getProject();
                    if(project==null) throw new IllegalStateException("No active local Ghidra project");
                    var file=project.getProjectData().getFile(path);
                    if(file==null || !file.canSave() || file.isReadOnly())
                        throw new IllegalStateException("Requested writable project program not available");
                    var manager=plugin.getTool().getService(ghidra.app.services.ProgramManager.class);
                    if(manager==null) throw new IllegalStateException("Ghidra Program Manager unavailable");
                    // Idempotent open of the current program does not switch tools or
                    // discard unsaved changes. Other targets require a clean source.
                    boolean alreadyCurrent=program!=null && program.getDomainFile()!=null &&
                        path.equals(program.getDomainFile().getPathname());
                    if(!alreadyCurrent && program!=null && program.isChanged())
                        throw new IllegalStateException("Save or revert existing program edits before switching");
                    Program opened=alreadyCurrent ? program : manager.openProgram(file);
                    if(opened==null) throw new IllegalStateException("Project program could not be opened");
                    result.addProperty("opened_program",opened.getName());
                    result.addProperty("project_path",path);
                    result.addProperty("active",manager.getCurrentProgram()==opened);
                } else if ("ui.table.select".equals(method)) {
                    GhidrAssistProvider provider=plugin.getAutomationProvider();
                    if(provider==null) throw new IllegalStateException("GhidrAssist UI unavailable");
                    if(!args.has("row"))
                        throw new IllegalArgumentException("Table and row required");
                    String table=AutomationRpcPagination.requiredString(
                        args,"table",64,false);
                    result.add("selection",provider.getUI().automationSelectTableRow(
                        table,AutomationRpcPagination.requiredIndex(args,"row",4096)));
                } else if ("hardware.cancel".equals(method)) {
                    GhidrAssistProvider provider=plugin.getAutomationProvider();
                    if(provider==null) throw new IllegalStateException("GhidrAssist UI unavailable");
                    result.add("cancel",provider.getUI().automationCancel());
                } else if ("hardware.source_pairs.page".equals(method)) {
                    if(program==null)throw new IllegalStateException("No active program");
                    GhidrAssistProvider provider=plugin.getAutomationProvider();
                    if(provider==null)throw new IllegalStateException("GhidrAssist UI unavailable");
                    int offset=AutomationRpcPagination.pageInt(args,"offset",0,0,65536);
                    int limit=AutomationRpcPagination.pageInt(args,"limit",32,1,32);
                    Long expectedRevision=AutomationRpcPagination.optionalRevision(
                        args,"expected_revision");
                    String generation=AutomationRpcPagination.optionalUuid(
                        args,"expected_generation");
                    if(offset>0 && (expectedRevision==null || generation==null))
                        throw new IllegalArgumentException(
                            "Subsequent source page requires Program revision and generation");
                    result.add("source_pairs",provider.getUI().automationJointSourcePage(
                        offset,limit,expectedRevision,generation));
                    // Explicit read-only contract for offline-checkpoint live rebind.
                    // This endpoint only inspects the selected Program; it never Apply/Undo.
                    result.addProperty("read_only",true);
                } else if ("analysis.report.manifest".equals(method)) {
                    if(args.size()!=0)
                        throw new IllegalArgumentException(
                            "Read-only report manifest takes no request arguments");
                    GhidrAssistProvider provider=plugin.getAutomationProvider();
                    if(provider==null)
                        throw new IllegalStateException("GhidrAssist UI unavailable");
                    result.add("manifest",provider.getUI().automationReportManifest());
                } else if ("analysis.report".equals(method) || "analysis.export".equals(method)) {
                    GhidrAssistProvider provider=plugin.getAutomationProvider();
                    if(provider==null) throw new IllegalStateException("GhidrAssist UI unavailable");
                    String format=AutomationRpcPagination.boundedString(
                        args,"format","markdown",32,false);
                    int offset=AutomationRpcPagination.pageInt(args,"offset",0,0,2147483647);
                    int limit=AutomationRpcPagination.pageInt(args,"limit",4096,1,8192);
                    // Export is a paginated transfer to the authenticated client,
                    // never arbitrary server-side writes to files or the project.
                    // A second HTTP page must belong to the identical completed
                    // scan, not just a Program with unchanged imported bytes.
                    String expectedReportRevision=AutomationRpcPagination.optionalReportRevision(
                        args,"expected_revision");
                    String expectedReportGeneration=AutomationRpcPagination.optionalUuid(
                        args,"expected_generation");
                    if(offset>0 && (expectedReportRevision==null ||
                            expectedReportGeneration==null))
                        throw new IllegalArgumentException(
                            "Subsequent report page requires revision and generation");
                    result.add("report",provider.getUI().automationReport(
                        format,offset,limit,expectedReportRevision,expectedReportGeneration));
                } else if ("hardware.profile.select".equals(method)) {
                    GhidrAssistProvider provider = plugin.getAutomationProvider();
                    if (provider == null) throw new IllegalStateException("GhidrAssist UI unavailable");
                    String profile=AutomationRpcPagination.requiredString(
                        args,"profile",64,false);
                    provider.getUI().automationSelectProfile(profile);
                    result.add("ui", provider.getUI().automationSnapshot());
                } else if ("hardware.task".equals(method) || "hardware.mmio.rows".equals(method) || "hardware.review.preview".equals(method)) {
                    GhidrAssistProvider provider = plugin.getAutomationProvider();
                    if (provider == null) throw new IllegalStateException("GhidrAssist UI unavailable");
                    if ("hardware.task".equals(method)) {
                        result.add("task",provider.getUI().automationTask());
                    } else if ("hardware.review.preview".equals(method)) {
                        int offset=AutomationRpcPagination.pageInt(
                            args,"offset",0,0,1000000);
                        int limit=AutomationRpcPagination.pageInt(
                            args,"limit",50,1,100);
                        Long revision=AutomationRpcPagination.optionalRevision(
                            args,"expected_revision");
                        String generation=AutomationRpcPagination.optionalUuid(
                            args,"expected_generation");
                        if(offset>0 && (revision==null || generation==null))
                            throw new IllegalArgumentException(
                                "Subsequent Review preview page requires revision and generation");
                        result.add("review",provider.getUI().automationReviewPreview(
                            offset,limit,revision,generation));
                    } else {
                        String filter=AutomationRpcPagination.boundedString(
                            args,"filter","",256,true)
                            .strip().toLowerCase(java.util.Locale.ROOT);
                        int offset=AutomationRpcPagination.pageInt(
                            args,"offset",0,0,1000000);
                        int limit=AutomationRpcPagination.pageInt(
                            args,"limit",100,1,200);
                        Long revision=AutomationRpcPagination.optionalRevision(
                            args,"expected_revision");
                        String generation=AutomationRpcPagination.optionalUuid(
                            args,"expected_generation");
                        String expectedFilter=AutomationRpcPagination.optionalString(
                            args,"expected_filter",256,true);
                        if(expectedFilter!=null)
                            expectedFilter=expectedFilter.strip()
                                .toLowerCase(java.util.Locale.ROOT);
                        if(offset>0 && (revision==null || generation==null ||
                                expectedFilter==null))
                            throw new IllegalArgumentException(
                                "Subsequent MMIO page requires revision, generation and filter");
                        result.add("table",provider.getUI().automationMmioRows(
                            filter,offset,limit,revision,generation,expectedFilter));
                    }
                } else if ("ui.snapshot".equals(method) || "hardware.analyze".equals(method)) {
                    GhidrAssistProvider provider = plugin.getAutomationProvider();
                    if (provider == null) throw new IllegalStateException("GhidrAssist UI unavailable");
                    if ("hardware.analyze".equals(method)) provider.getUI().automationAnalyze();
                    result.add("ui", provider.getUI().automationSnapshot());
                } else throw new IllegalArgumentException("Unknown method: " + method);
                answer.set(result);
            } catch (Exception error) { failure.set(error); }
        };
        if (SwingUtilities.isEventDispatchThread()) operation.run();
        else SwingUtilities.invokeAndWait(operation);
        if (failure.get() != null) throw failure.get();
        return answer.get();
    }

    @Override public void close() {
        decompiler.close();
        server.stop(0);
        rpcExecutor.shutdownNow();
    }
}
