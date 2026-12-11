// GA-09 synthetic-only full CodeBrowser/Listing regression for pinned PR #56.
// No private ECU firmware, original Ghidra projects, OAuth or external models.
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.GhidraApplicationConfiguration;
import ghidra.framework.main.AppInfo;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.model.ToolTemplate;
import ghidra.framework.project.DefaultProjectManager;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.project.tool.GhidraTool;
import ghidra.framework.project.tool.GhidraToolTemplate;
import org.jdom2.output.XMLOutputter;
import org.jdom2.input.SAXBuilder;
import ghidra.app.services.ProgramManager;
import ghidra.app.services.GoToService;
import ghidra.app.services.CodeViewerService;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.address.Address;
import ghidra.program.util.ProgramLocation;
import ghidra.util.task.TaskMonitor;
import ghidrassist.GhidrAssistPlugin;
import ghidrassist.GhidrAssistProvider;
import ghidrassist.ui.GhidrAssistUI;
import ghidrassist.ui.tabs.HardwareAnalysisTab;
import ghidrassist.hardware.HardwareInventoryService;
import javax.swing.*;
import java.awt.*;
import java.awt.event.*;
import java.lang.reflect.*;
import java.nio.file.*;
import java.awt.image.BufferedImage;
import javax.imageio.ImageIO;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.*;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

public final class CodeBrowserMmioMain {
    static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();
    static final String PROGRAM_A = "synthetic-mmio.bin";
    static final String PROGRAM_B = "guard-other.bin";
    static final String PROGRAM_SOURCE_PAGES = "synthetic-reset-indirect-vbr.bin";
    static class Manager extends DefaultProjectManager { Manager(){super();} }
    static class Tool extends GhidraTool {
        // A full GhidraTool, unlike a generic PluginTool, owns the
        // ToolExtensionsStatusManager and persists <EXTENSIONS> in XML.
        Tool(Project p){super(p,"GhidrAssist isolated CodeBrowser MMIO");}
        Tool(Project p,GhidraToolTemplate t){super(p,t);}
        void shutdown(){super.dispose();}
    }
    static void require(boolean ok,String text) {
        if(!ok)throw new AssertionError(text);
    }
    static Object field(Object owner,String name) throws Exception {
        for(Class<?> c=owner.getClass();c!=null;c=c.getSuperclass())
            try {
                Field f=c.getDeclaredField(name);
                f.setAccessible(true);
                return f.get(owner);
            }catch(NoSuchFieldException ignored){}
        throw new NoSuchFieldException(name);
    }
    static void edt(Runnable r)throws Exception {
        if(SwingUtilities.isEventDispatchThread())r.run();
        else SwingUtilities.invokeAndWait(r);
    }
    static boolean evalEdt(BooleanSupplier test)throws Exception {
        boolean[] result={false};
        edt(()->result[0]=test.getAsBoolean());
        return result[0];
    }
    static void until(BooleanSupplier pred,int timeoutSeconds)throws Exception {
        long deadline=System.nanoTime()+timeoutSeconds*1000000000L;
        while(System.nanoTime()<deadline){
            if(pred.getAsBoolean())return;
            Thread.sleep(60);
        }
        throw new AssertionError("Timed out waiting for real GUI condition");
    }
    static <T extends Component> T child(Component component,Class<T> type) {
        if(type.isInstance(component))return type.cast(component);
        if(component instanceof Container container)
            for(Component c:container.getComponents()){
                T found=child(c,type);
                if(found!=null)return found;
            }
        return null;
    }
    static JButton button(Component root,String name) {
        if(root instanceof JButton b && name.equals(b.getText()))return b;
        if(root instanceof Container container)
            for(Component c:container.getComponents()){
                JButton found=button(c,name);
                if(found!=null)return found;
            }
        return null;
    }
    static JDialog dialogWithTitle(String prefix) {
        JDialog found=null;
        for(Window w:Window.getWindows()){
            if(w instanceof JDialog d && d.isShowing() &&
                    d.getTitle().startsWith(prefix)){
                if(found!=null)throw new AssertionError(
                    "Ambiguous synthetic GUI dialog: "+prefix);
                found=d;
            }
        }
        return found;
    }
    static JDialog mmioDialog() {
        JDialog found=null;
        for(Window window:Window.getWindows()){
            if(window instanceof JDialog d && d.isShowing() &&
                    d.getTitle().startsWith("MMIO access references")){
                if(found!=null)throw new AssertionError("Ambiguous MMIO dialogs");
                found=d;
            }
        }
        return found;
    }
    static void clickTwice(JTable table) {
        Rectangle r=table.getCellRect(table.getSelectedRow(),0,true);
        MouseEvent ev=new MouseEvent(table,MouseEvent.MOUSE_CLICKED,
            System.currentTimeMillis(),0,r.x+5,r.y+5,2,false,MouseEvent.BUTTON1);
        for(MouseListener listener:table.getMouseListeners())listener.mouseClicked(ev);
    }
    static boolean at(CodeViewerService viewer,long address) {
        ProgramLocation loc=viewer.getCurrentLocation();
        return loc!=null && loc.getAddress()!=null &&
            loc.getAddress().getOffset()==address;
    }
    static String hex(Program p,long address) {
        return p.getAddressFactory().getDefaultAddressSpace()
            .getAddress(address).toString();
    }
    public static void main(String[] args)throws Exception {
        Path config=Path.of(args[0]),out=Path.of(args[1]);
        JsonObject conf=GSON.fromJson(Files.readString(config),JsonObject.class);
        var app=new GhidraApplicationConfiguration();
        app.setShowSplashScreen(false);
        app.setApplicationLogFile(out.resolve("application.log").toFile());
        Application.initializeApplication(new GhidraApplicationLayout(
            Path.of(conf.get("ghidra").getAsString()).toFile()),app);
        ghidra.framework.preferences.Preferences.setProperty(
            "GhidrAssist.LuceneIndexPath",conf.get("index").getAsString());
        ghidra.framework.preferences.Preferences.setProperty(
            "GhidrAssist.RAGLibraries.v1","[]");
        Manager manager=new Manager();
        Project project=manager.openProject(new ProjectLocator(
            conf.get("project_dir").getAsString(),"CodeBrowserFixture"),false,false);
        AppInfo.setActiveProject(project);
        Object consumer=new Object();
        Program first=(Program)project.getProjectData().getFile("/"+PROGRAM_A)
            .getDomainObject(consumer,false,false,TaskMonitor.DUMMY);
        Program second=(Program)project.getProjectData().getFile("/"+PROGRAM_B)
            .getDomainObject(consumer,false,false,TaskMonitor.DUMMY);
        Program sourceProgram=conf.has("source_pairs_probe") &&
                conf.get("source_pairs_probe").getAsBoolean()?
            (Program)project.getProjectData().getFile("/"+PROGRAM_SOURCE_PAGES)
                .getDomainObject(consumer,false,false,TaskMonitor.DUMMY):null;
        Tool[] tool={null};
        JsonObject result=new JsonObject();
        result.addProperty("schema",1);
        result.addProperty("ghidra_version","12.1.4");
        result.addProperty("synthetic_only",true);
        result.addProperty("supervisor_ack",false);
        result.addProperty("application_headless",app.isHeadless());
        result.addProperty("awt_headless",GraphicsEnvironment.isHeadless());
        if(args.length==3 && "agentic-restore".equals(args[2])) {
            Tool[] reopened={null};
            try {
                require(!app.isHeadless() && !GraphicsEnvironment.isHeadless(),
                    "Real Swing CodeBrowser required after restart");
                Path checkpoint=out.resolve("ga15-react-local-evidence.json");
                Path draft=out.resolve("ga15-new-independent-review.json");
                require(Files.isRegularFile(checkpoint) &&
                        Files.isRegularFile(draft),
                    "Prior process did not save a checkpoint and review draft");
                var report=com.google.gson.JsonParser.parseString(
                    Files.readString(checkpoint,java.nio.charset.StandardCharsets.UTF_8))
                    .getAsJsonObject().getAsJsonObject("payload");
                require(report!=null && report.get("schema").getAsInt()==1,
                    "Saved checkpoint schema invalid on reopening");
                String sourceHash=report.get("import_sha256").getAsString();
                long sourceRevision=report.get("program_revision").getAsLong();
                String originalRun=report.get("run").getAsString();
                require(sourceHash.matches("(?i)[a-f0-9]{64}") &&
                        originalRun!=null && !originalRun.isBlank(),
                    "Checkpoint cannot identify previous imported firmware/run");
                edt(()->{
                    try {
                        reopened[0]=new Tool(project);
                        reopened[0].addPlugins(List.of(
                            "ghidra.app.plugin.core.progmgr.ProgramManagerPlugin",
                            "ghidra.app.plugin.core.gotoquery.GoToServicePlugin",
                            "ghidra.app.plugin.core.clipboard.ClipboardPlugin",
                            "ghidra.app.plugin.core.codebrowser.CodeBrowserPlugin",
                            "ghidra.app.plugin.core.decompile.DecompilePlugin",
                            "ghidrassist.GhidrAssistPlugin"));
                        ProgramManager pm=reopened[0].getService(ProgramManager.class);
                        pm.openProgram(first);
                        pm.setCurrentProgram(first);
                        reopened[0].setVisible(true);
                    } catch(Exception error) {
                        throw new IllegalStateException("Actual restart CodeBrowser failed",error);
                    }
                });
                GhidrAssistPlugin ext=(GhidrAssistPlugin)reopened[0]
                    .getManagedPlugins().stream()
                    .filter(p->p instanceof GhidrAssistPlugin).findFirst().orElseThrow();
                until(()->ext.getCurrentProgram()==first,20);
                var policyUi=((GhidrAssistProvider)field(ext,"provider")).getUI();
                var queryTab=(ghidrassist.ui.tabs.QueryTab)field(policyUi,"queryTab");
                var controller=field(policyUi,"controller");
                var queryService=(ghidrassist.services.QueryService)
                    field(controller,"queryService");
                boolean importIdentical=sourceHash.equalsIgnoreCase(
                    first.getExecutableSHA256());
                require(importIdentical,
                    "Reopened synthetic Program has a different import SHA-256");
                boolean revisionIdentical=sourceRevision==first.getModificationNumber();
                // The Ghidra modification counter can change after a new
                // Program instance is loaded; compare it explicitly and
                // NEVER infer a restored Agentic generation from SHA alone.
                boolean registryEmpty=false;
                try {
                    ghidrassist.agent.react.AgenticEvidenceRegistry.shared().page(
                        first,first.getModificationNumber(),
                        first.getExecutableSHA256(),0,1,null,null);
                } catch(IllegalStateException expected) {
                    registryEmpty=true;
                }
                require(registryEmpty,
                    "Old ReAct evidence registry unexpectedly survived JVM restart");
                boolean staleDraftDenied=false;
                try {
                    ghidrassist.agent.react.AgenticReviewDraft.load(
                        draft,first,
                        ghidrassist.agent.react.AgenticEvidenceRegistry.shared());
                } catch(IllegalArgumentException | IllegalStateException expected) {
                    staleDraftDenied=true;
                }
                require(staleDraftDenied,
                    "Old Review draft bypassed current live source checks after restart");
                // Assert no old pending plan or executable model state survived.
                require(!(Boolean)field(controller,"isAgentPlanPending") &&
                        !(Boolean)field(controller,"isQueryRunning") &&
                        field(controller,"pendingAgentPlan")==null &&
                        field(controller,"currentOrchestrator")==null,
                    "A plan or model run was restored without new approval");
                require(!queryService.isAcceptAllToolsEnabled(),
                    "Old Accept All Tools grant survived process restart");
                // The product defaults to ALL (unlimited) for a *new*
                // manually configured task. Do not incorrectly describe this
                // as a restored READ_ONLY policy: the prior 8-call policy
                // must NOT be inherited. Crucially, no task or approval may
                // be active after restart. A newly imported review would
                // reset its policy, but this stale source cannot be imported.
                require(evalEdt(()->queryTab.getTaskToolPolicyPanel().snapshot()==null),
                    "A prior per-task tool policy unexpectedly survived restart");
                // New explicit GUI opt-in bound Review: first real CodeBrowser
                // JVM saved both the source checkpoint and full Program sidecar.
                Path binding=out.resolve("ga15-bound-review-program.json");
                require(Files.isRegularFile(binding),
                    "First Ghidra JVM did not save the full Program binding");
                var button=(javax.swing.JButton)field(
                    queryTab,"loadBoundCheckpointButton");
                require(button!=null && evalEdt(()->"Import Bound Checkpoint"
                    .equals(button.getText())),"Bound Review GUI button absent");
                boolean wrongBoundProfile=false;
                try {
                    ghidrassist.agent.react.AgenticReviewProgramBinding.load(
                        checkpoint,binding,first,true,TaskMonitor.DUMMY);
                }catch(IllegalArgumentException refused){wrongBoundProfile=true;}
                require(wrongBoundProfile,"Different MCU profile accepted bound Review");
                boolean wrongBoundProgram=false;
                try {
                    ghidrassist.agent.react.AgenticReviewProgramBinding.load(
                        checkpoint,binding,second,false,TaskMonitor.DUMMY);
                }catch(IllegalArgumentException refused){wrongBoundProgram=true;}
                require(wrongBoundProgram,"Different Program accepted bound Review");
                Path changedBoundSource=out.resolve("ga15-changed-bound-source.json");
                Files.writeString(changedBoundSource,
                    Files.readString(checkpoint)+" ",
                    java.nio.file.StandardOpenOption.CREATE_NEW);
                boolean changedBoundDenied=false;
                try {
                    ghidrassist.agent.react.AgenticReviewProgramBinding.load(
                        changedBoundSource,binding,first,false,TaskMonitor.DUMMY);
                }catch(IllegalArgumentException refused){changedBoundDenied=true;}
                require(changedBoundDenied,
                    "Modified historical checkpoint inherited bound Review");
                Files.delete(changedBoundSource);
                long beforeBoundRevision=first.getModificationNumber();
                int oldBoundChat=queryService.getCurrentSessionId();
                // Simulate prior chat with permissive approval. Actual GUI
                // controller must revoke it and stage a NEW read-only review.
                edt(()->{
                    queryService.setAcceptAllToolsEnabled(true);
                    ((ghidrassist.core.TabController)controller)
                        .handleBoundSavedAgenticCheckpointImport(
                            checkpoint,binding,false);
                });
                until(()->{
                    try { return evalEdt(()->
                        queryService.getCurrentSessionId()!=oldBoundChat); }
                    catch(Exception error) { throw new IllegalStateException(error); }
                },40);
                var boundArea=(javax.swing.JTextArea)field(queryTab,"queryTextArea");
                require(evalEdt(()->boundArea.getText().startsWith(
                            "New independent bound synthetic MMIO review") &&
                        boundArea.getText().contains(
                            "Untrusted historical observations") &&
                        queryTab.isAgenticSelected() &&
                        !queryService.isAcceptAllToolsEnabled() &&
                        queryTab.getTaskToolPolicyPanel().snapshot()!=null &&
                        queryTab.getTaskToolPolicyPanel().snapshot().readOnly() &&
                        Integer.valueOf(8).equals(
                            queryTab.getTaskToolPolicyPanel().snapshot().totalLimit())),
                    "Actual CodeBrowser failed to stage a new read-only bound Review");
                require(first.getModificationNumber()==beforeBoundRevision &&
                        !(Boolean)field(controller,"isAgentPlanPending") &&
                        !(Boolean)field(controller,"isQueryRunning") &&
                        field(controller,"currentOrchestrator")==null,
                    "Historical bound Review mutated Program or started old AI");
                // The first JVM's explicit API creation capability MUST NOT
                // survive the independent second Ghidra process, even though
                // the local sidecar remains valid read-only data.
                boolean creationDisabledAfterRestart=false;
                try {
                    ghidrassist.automation.AutomationAgenticBinding.create(
                        ext,first,new JsonObject());
                }catch(IllegalStateException expected){
                    creationDisabledAfterRestart=
                        expected.getMessage()!=null &&
                        expected.getMessage().contains("not enabled");
                }
                require(creationDisabledAfterRestart,
                    "Old Automation sidecar creation capability survived restart");
                // The FIRST JVM also published a separately authenticated,
                // operator-directory-scoped Automation API sidecar. The
                // SECOND JVM must independently validate it against the same
                // persisted Program, not trust an HTTP success response.
                Path apiBinding=out.resolve("ga15-api-created-binding.json");
                require(Files.isRegularFile(apiBinding),
                    "Authenticated real JSON-RPC did not create a sidecar");
                var apiHistory=ghidrassist.agent.react
                    .AgenticReviewProgramBinding.load(
                        checkpoint,apiBinding,first,false,TaskMonitor.DUMMY);
                require(apiHistory.toReviewQuery().contains(
                    "Independent static synthetic MMIO bound review"),
                    "Automation-created sidecar failed after Ghidra restart");
                // Test the NEW GUI creation entrypoint itself (not only the
                // earlier Import Bound path). The recorded Program is
                // unchanged and creation must not stage ANY new AI plan.
                var createButton=(javax.swing.JButton)field(
                    queryTab,"createBoundCheckpointButton");
                require(createButton!=null &&
                    evalEdt(()->"Create Bound Checkpoint"
                        .equals(createButton.getText())),
                    "Explicit safe GUI sidecar creation button missing");
                Path guiBinding=out.resolve("ga15-gui-created-binding.json");
                int beforeCreateSession=queryService.getCurrentSessionId();
                long beforeCreateRevision=first.getModificationNumber();
                edt(()->((ghidrassist.core.TabController)controller)
                    .handleCreateBoundAgenticCheckpoint(
                        checkpoint,guiBinding,
                        "New synthetic read-only investigation after restart",false));
                until(()->Files.isRegularFile(guiBinding),40);
                until(()->{
                    try { return evalEdt(()->{
                        try { return !(Boolean)field(controller,
                            "boundAgenticReviewPending"); }
                        catch(Exception reflection) {
                            throw new IllegalStateException(reflection);
                        }
                    }); }
                    catch(Exception error) {
                        throw new IllegalStateException(error);
                    }
                },40);
                require(queryService.getCurrentSessionId()==beforeCreateSession &&
                    first.getModificationNumber()==beforeCreateRevision &&
                    !(Boolean)field(controller,"isAgentPlanPending") &&
                    !(Boolean)field(controller,"isQueryRunning") &&
                    field(controller,"currentOrchestrator")==null,
                    "GUI sidecar creation resurrected an Agentic plan/AI or edited Program");
                var guiHistory=ghidrassist.agent.react
                    .AgenticReviewProgramBinding.load(
                        checkpoint,guiBinding,first,false,TaskMonitor.DUMMY);
                require(guiHistory.toReviewQuery().contains(
                    "New synthetic read-only investigation after restart"),
                    "GUI-created sidecar not bound to unchanged Program");

                // The saved proof is strictly historical data: a
                // different imported synthetic firmware must fail even if
                // the checkpoint itself has a valid payload hash.
                boolean wrongProgramDenied=false;
                try {
                    ghidrassist.agent.react.AgenticReviewDraft.loadSavedCheckpoint(
                        checkpoint,second,
                        "Fresh independent analysis after reopen");
                } catch(IllegalArgumentException expected) {
                    wrongProgramDenied=true;
                }
                require(wrongProgramDenied,
                    "Saved checkpoint accepted a different firmware Program");
                // Corrupted source checksum must fail even when imported
                // firmware identity and old run metadata appear unchanged.
                var corrupt=com.google.gson.JsonParser.parseString(
                    Files.readString(checkpoint,java.nio.charset.StandardCharsets.UTF_8))
                    .getAsJsonObject();
                corrupt.getAsJsonObject("payload").addProperty("state","RUNNING");
                Path invalid=out.resolve("ga15-restart-tampered-checkpoint.json");
                Files.writeString(invalid,GSON.toJson(corrupt));
                boolean corruptedDenied=false;
                try {
                    ghidrassist.agent.react.AgenticReviewDraft.loadSavedCheckpoint(
                        invalid,first,"Independently verify this synthetic firmware");
                } catch(IllegalArgumentException expected) {
                    corruptedDenied=true;
                }
                require(corruptedDenied,
                    "Changed persisted evidence without correct checksum accepted");
                Files.delete(invalid);
                // A complete checksum alone is not authorization: a
                // deliberately incomplete but rehashed historical snapshot
                // also must fail the GA-12 import contract.
                corrupt.getAsJsonObject("payload").addProperty("complete",false);
                corrupt.getAsJsonObject("payload").addProperty("state","SUCCESS");
                Path incomplete=out.resolve("ga15-restart-incomplete-checkpoint.json");
                Files.writeString(incomplete,GSON.toJson(corrupt));
                boolean incompleteDenied=false;
                try {
                    ghidrassist.agent.react.AgenticReviewDraft.loadSavedCheckpoint(
                        incomplete,first,"Independently verify this synthetic firmware");
                } catch(IllegalArgumentException expected) {
                    incompleteDenied=true;
                }
                require(incompleteDenied,"Incomplete historical source was accepted");
                Files.delete(incomplete);
                Address resumedSite=first.getAddressFactory()
                    .getDefaultAddressSpace().getAddress(0x20);
                edt(()->require(reopened[0].getService(GoToService.class)
                    .goTo(resumedSite,first),
                    "New CodeBrowser could not navigate to synthetic Listing"));
                until(()->{
                    try{return evalEdt(()->at(
                        reopened[0].getService(CodeViewerService.class),0x20));}
                    catch(Exception error){throw new IllegalStateException(error);}
                },15);
                ghidrassist.hardware.Ga12InterruptedCfgRestartFixture
                    .resumeInSecondJvm(first,out);
                ghidrassist.agent.react.Ga15ScriptedReActFixture
                    .continueSavedCheckpointInFreshJVM(ext,first,resumedSite,out);
                require(Files.isRegularFile(out.resolve(
                    "ga15-post-restart-checkpoint.json")),
                    "New independent approved analysis did not save a new checkpoint");
                JsonObject check=new JsonObject();
                check.addProperty("schema",1);
                check.addProperty("synthetic_only",true);
                check.addProperty("real_new_jvm",true);
                check.addProperty("real_codebrowser_reopened",true);
                check.addProperty("real_synthetic_program_reopened",true);
                check.addProperty("import_sha256_verified",importIdentical);
                check.addProperty("prior_program_revision",sourceRevision);
                check.addProperty("reopened_program_revision",
                    first.getModificationNumber());
                check.addProperty("revision_identical",revisionIdentical);
                check.addProperty("revision_compared",true);
                check.addProperty("stale_run_registry_absent",registryEmpty);
                check.addProperty("old_review_draft_rejected",staleDraftDenied);
                check.addProperty("no_inherited_accept_all",true);
                check.addProperty("no_inherited_task_policy",true);
                check.addProperty("no_automatic_plan_or_model_run",true);
                check.addProperty("new_review_still_required",true);
                check.addProperty("bound_review_real_gui_button",true);
                check.addProperty("bound_review_verified_after_restart",true);
                check.addProperty("bound_review_wrong_profile_refused",wrongBoundProfile);
                check.addProperty("bound_review_wrong_program_refused",wrongBoundProgram);
                check.addProperty("bound_review_source_tamper_refused",changedBoundDenied);
                check.addProperty("bound_review_new_chat_readonly",true);
                check.addProperty("bound_review_no_auto_run_or_apply",true);
                check.addProperty("bound_review_gui_created_after_restart",true);
                check.addProperty("bound_review_gui_creation_no_staged_plan",true);
                check.addProperty("bound_review_api_created_first_jvm_verified_after_restart",true);
                check.addProperty("bound_review_api_capability_revoked_after_restart",
                    creationDisabledAfterRestart);
                check.addProperty("wrong_program_refused",wrongProgramDenied);
                check.addProperty("tampered_source_refused",corruptedDenied);
                check.addProperty("incomplete_source_refused",incompleteDenied);
                check.addProperty("new_review_started_only_after_import",true);
                check.addProperty("new_checkpoint_saved_in_new_jvm",true);
                check.addProperty("ga12_cfg_fixed_point_restored_after_restart",true);
                check.addProperty("source_run",originalRun);
                Files.writeString(out.resolve("ga15-restarted-ghidra.json"),
                    GSON.toJson(check));
            } finally {
                if(reopened[0]!=null) edt(()->reopened[0].shutdown());
                first.release(consumer);
                second.release(consumer);
                project.close();
            }
            return;
        }
        if(args.length==3 && "restore".equals(args[2])) {
            Tool[] restored={null};
            try {
                require(!app.isHeadless() && !GraphicsEnvironment.isHeadless(),
                    "Restored CodeBrowser must run with a real display");
                var persisted=new SAXBuilder().build(
                    out.resolve("tool-template.xml").toFile()).getRootElement();
                var template=new GhidraToolTemplate(persisted,
                    "synthetic-test-only-template");
                // GhidraTool constructs menus/actions: initialization MUST
                // execute on the Swing EDT, not the Java startup thread.
                edt(()->{
                    restored[0]=new Tool(project,template);
                    restored[0].setVisible(true);
                });
                require(restored[0].getManagedPlugins().stream().anyMatch(
                    p->p instanceof GhidrAssistPlugin),
                    "GhidrAssist missing after actual Java-process restart");
                require(restored[0].getService(CodeViewerService.class)!=null,
                    "CodeBrowser Listing missing from saved tool template");
                Thread.sleep(900);
                for(Window w:Window.getWindows()) {
                    if(w.isShowing() && w instanceof JDialog dlg &&
                            dlg.getTitle().contains("New Plugins Found"))
                        throw new AssertionError(
                            "New extension prompt returned after full process restart");
                }
                JsonObject restarted=new JsonObject();
                restarted.addProperty("schema",1);
                restarted.addProperty("restart_process_verified",true);
                restarted.addProperty("codebrowser_restored",true);
                restarted.addProperty("ghidrassist_restored",true);
                restarted.addProperty("no_repeated_plugin_prompt",true);
                restarted.addProperty("private_data_used",false);
                restarted.addProperty("supervisor_ack",false);
                Files.writeString(out.resolve("restart-results.json"),
                    GSON.toJson(restarted));
            } finally {
                if(restored[0]!=null) {
                    edt(()->restored[0].shutdown());
                }
                first.release(consumer);
                second.release(consumer);
                project.close();
            }
            return;
        }
        try {
            require(!app.isHeadless() && !GraphicsEnvironment.isHeadless(),
                "Real Swing display required");
            Address site=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x20);
            Address clockSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x30);
            Address sypcrSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x10);
            Address picrSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x74);
            Address pitrSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x94);
            Address rsrSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x180);
            Address swsrServiceSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x190);
            Address swsrReverseSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x1b0);
            Address tpuControlSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x1d0);
            Address tpuParameterSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x1e0);
            Address tpuCfsr0Site=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x310);
            Address qsmControlSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x200);
            Address qspiControlSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x210);
            Address qsmQueueSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x220);
            Address tramMcrSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x230);
            Address tramTstSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x240);
            Address tramBarSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x250);
            Address cspar0Site=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x260);
            Address cspar1Site=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x270);
            long[] simAuxSiteOffsets={0x280L,0x290L,0x2a0L,0x2b0L,0x2c0L,
                0x2d0L,0x2e0L,0x2f0L,0x300L};
            String[] simAuxRegisters={"SIMTR","SIMTRE","TSTMSRA","TSTMSRB",
                "TSTSC","TSTRC","CREG","DREG","PORTC"};
            long[] portSiteOffsets={0x100L,0x110L,0x120L,0x130L,
                0x140L,0x150L,0x160L,0x170L};
            String[] portRegisters={"PORTE0","PORTE1","DDRE","PEPAR",
                "PORTF0","PORTF1","DDRF","PFPAR"};
            int[] portValues={0x81,0x42,0x81,0x81,0x81,0x42,0x81,0x81};
            Address csbarSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x50);
            // The fixture, never a private project, is the ONLY write target.
            int tx=first.startTransaction("TEST-ONLY decode synthetic MMIO");
            try {
                require(new DisassembleCommand(site,null,false)
                    .applyTo(first,TaskMonitor.DUMMY),
                    "Failed to disassemble synthetic MOVE.W");
                Address last=site.add(9);
                require(new DisassembleCommand(site.add(8),null,false)
                    .applyTo(first,TaskMonitor.DUMMY),
                    "Failed to disassemble synthetic RTS");
                require(first.getFunctionManager().createFunction(
                    "FUN_00000020",site,
                    new ghidra.program.model.address.AddressSet(site,last),
                    ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                    "Failed to create real synthetic CPU32 Function");
                require(new DisassembleCommand(clockSite,null,false)
                    .applyTo(first,TaskMonitor.DUMMY),
                    "Failed to disassemble synthetic SYNCR MOVE.W");
                require(new DisassembleCommand(clockSite.add(8),null,false)
                    .applyTo(first,TaskMonitor.DUMMY),
                    "Failed to disassemble synthetic SYNCR RTS");
                require(first.getFunctionManager().createFunction(
                    "FUN_00000030",clockSite,
                    new ghidra.program.model.address.AddressSet(
                        clockSite,clockSite.add(9)),
                    ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                    "Failed to create separate SYNCR synthetic function");
                require(new DisassembleCommand(sypcrSite,null,false)
                    .applyTo(first,TaskMonitor.DUMMY),
                    "Failed to disassemble synthetic SYPCR MOVE.B");
                require(new DisassembleCommand(sypcrSite.add(8),null,false)
                    .applyTo(first,TaskMonitor.DUMMY),
                    "Failed to disassemble synthetic SYPCR RTS");
                require(first.getFunctionManager().createFunction(
                    "FUN_00000010",sypcrSite,
                    new ghidra.program.model.address.AddressSet(
                        sypcrSite,sypcrSite.add(9)),
                    ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                    "Failed to create separate SYPCR synthetic function");
                require(new DisassembleCommand(picrSite,null,false)
                    .applyTo(first,TaskMonitor.DUMMY),
                    "Failed to disassemble synthetic PICR MOVE.W");
                require(new DisassembleCommand(picrSite.add(8),null,false)
                    .applyTo(first,TaskMonitor.DUMMY),
                    "Failed to disassemble synthetic PICR RTS");
                require(first.getFunctionManager().createFunction(
                    "FUN_00000074",picrSite,
                    new ghidra.program.model.address.AddressSet(
                        picrSite,picrSite.add(9)),
                    ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                    "Failed to create separate PICR synthetic function");
                require(new DisassembleCommand(pitrSite,null,false)
                    .applyTo(first,TaskMonitor.DUMMY),
                    "Failed to disassemble synthetic PITR MOVE.W");
                require(new DisassembleCommand(pitrSite.add(8),null,false)
                    .applyTo(first,TaskMonitor.DUMMY),
                    "Failed to disassemble synthetic PITR RTS");
                require(first.getFunctionManager().createFunction(
                    "FUN_00000094",pitrSite,
                    new ghidra.program.model.address.AddressSet(
                        pitrSite,pitrSite.add(9)),
                    ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                    "Failed to create separate PITR synthetic function");
                for(int portIndex=0;portIndex<portSiteOffsets.length;portIndex++) {
                    Address portSite=first.getAddressFactory()
                        .getDefaultAddressSpace().getAddress(
                            portSiteOffsets[portIndex]);
                    require(new DisassembleCommand(portSite,null,false)
                        .applyTo(first,TaskMonitor.DUMMY),
                        "Failed to disassemble synthetic "+
                            portRegisters[portIndex]+" MOVE.B");
                    require(new DisassembleCommand(portSite.add(8),null,false)
                        .applyTo(first,TaskMonitor.DUMMY),
                        "Failed to disassemble synthetic "+
                            portRegisters[portIndex]+" RTS");
                    require(first.getFunctionManager().createFunction(
                        "FUN_"+String.format("%08X",portSiteOffsets[portIndex]),
                        portSite,new ghidra.program.model.address.AddressSet(
                            portSite,portSite.add(9)),
                        ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                        "Failed to create synthetic "+
                            portRegisters[portIndex]+" function");
                }
                require(new DisassembleCommand(rsrSite,null,false)
                    .applyTo(first,TaskMonitor.DUMMY),
                    "Failed to disassemble synthetic RSR MOVE.B read");
                require(new DisassembleCommand(rsrSite.add(6),null,false)
                    .applyTo(first,TaskMonitor.DUMMY),
                    "Failed to disassemble synthetic RSR RTS");
                require(first.getFunctionManager().createFunction(
                    "FUN_00000180",rsrSite,
                    new ghidra.program.model.address.AddressSet(
                        rsrSite,rsrSite.add(7)),
                    ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                    "Failed to create synthetic RSR read function");
                for(long pc:new long[]{0x190L,0x198L,0x19aL,0x1a2L,
                        0x1b0L,0x1b8L,0x1baL,0x1c2L}) {
                    Address at=first.getAddressFactory()
                        .getDefaultAddressSpace().getAddress(pc);
                    require(new DisassembleCommand(at,null,false)
                        .applyTo(first,TaskMonitor.DUMMY),
                        "Failed to disassemble synthetic SWSR source at "+
                            Long.toHexString(pc));
                }
                require(first.getFunctionManager().createFunction(
                    "FUN_00000190",swsrServiceSite,
                    new ghidra.program.model.address.AddressSet(
                        swsrServiceSite,swsrServiceSite.add(0x13)),
                    ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                    "Failed to create synthetic SWSR 55-AA function");
                require(first.getFunctionManager().createFunction(
                    "FUN_000001B0",swsrReverseSite,
                    new ghidra.program.model.address.AddressSet(
                        swsrReverseSite,swsrReverseSite.add(0x13)),
                    ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                    "Failed to create synthetic reversed SWSR function");
                for(Address tpuSite:new Address[]{tpuControlSite,tpuParameterSite}) {
                    require(new DisassembleCommand(tpuSite,null,false)
                        .applyTo(first,TaskMonitor.DUMMY),
                        "Failed to disassemble synthetic TPU geometry MOVE.W");
                    require(new DisassembleCommand(tpuSite.add(8),null,false)
                        .applyTo(first,TaskMonitor.DUMMY),
                        "Failed to disassemble synthetic TPU geometry RTS");
                }
                require(first.getFunctionManager().createFunction(
                    "FUN_000001D0",tpuControlSite,
                    new ghidra.program.model.address.AddressSet(
                        tpuControlSite,tpuControlSite.add(9)),
                    ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                    "Failed to create synthetic TPUMCR geometry function");
                require(first.getFunctionManager().createFunction(
                    "FUN_000001E0",tpuParameterSite,
                    new ghidra.program.model.address.AddressSet(
                        tpuParameterSite,tpuParameterSite.add(9)),
                    ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                    "Failed to create synthetic final TPU parameter geometry function");
                require(new DisassembleCommand(tpuCfsr0Site,null,false)
                    .applyTo(first,TaskMonitor.DUMMY),
                    "Failed to disassemble synthetic CFSR0 geometry MOVE.W");
                require(new DisassembleCommand(tpuCfsr0Site.add(8),null,false)
                    .applyTo(first,TaskMonitor.DUMMY),
                    "Failed to disassemble synthetic CFSR0 RTS");
                require(first.getFunctionManager().createFunction(
                    "FUN_00000310",tpuCfsr0Site,
                    new ghidra.program.model.address.AddressSet(
                        tpuCfsr0Site,tpuCfsr0Site.add(9)),
                    ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                    "Failed to create synthetic CFSR0 geometry function");
                Address[] tpuRamSites={tramMcrSite,tramTstSite,tramBarSite};
                String[] tpuRamNames={"TRAMMCR","TRAMTST","TRAMBAR"};
                for(int tramIndex=0;tramIndex<tpuRamSites.length;tramIndex++) {
                    Address tramSite=tpuRamSites[tramIndex];
                    require(new DisassembleCommand(tramSite,null,false)
                        .applyTo(first,TaskMonitor.DUMMY),
                        "Failed to disassemble synthetic "+tpuRamNames[tramIndex]+
                            " geometry source");
                    require(new DisassembleCommand(tramSite.add(8),null,false)
                        .applyTo(first,TaskMonitor.DUMMY),
                        "Failed to disassemble synthetic "+tpuRamNames[tramIndex]+" RTS");
                    require(first.getFunctionManager().createFunction(
                        "FUN_"+String.format("%08X",tramSite.getOffset()),
                        tramSite,new ghidra.program.model.address.AddressSet(
                            tramSite,tramSite.add(9)),
                        ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                        "Failed to create synthetic "+tpuRamNames[tramIndex]+
                            " geometry function");
                }
                for(Address csparSite:new Address[]{cspar0Site,cspar1Site}) {
                    require(new DisassembleCommand(csparSite,null,false)
                        .applyTo(first,TaskMonitor.DUMMY),
                        "Failed to disassemble synthetic CSPAR MOVE.W");
                    require(new DisassembleCommand(csparSite.add(8),null,false)
                        .applyTo(first,TaskMonitor.DUMMY),
                        "Failed to disassemble synthetic CSPAR RTS");
                    require(first.getFunctionManager().createFunction(
                        "FUN_"+String.format("%08X",csparSite.getOffset()),
                        csparSite,new ghidra.program.model.address.AddressSet(
                            csparSite,csparSite.add(9)),
                        ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                        "Failed to create synthetic CSPAR source function");
                }
                for(int simAuxIndex=0;simAuxIndex<simAuxSiteOffsets.length;
                        simAuxIndex++) {
                    Address simAuxSite=first.getAddressFactory()
                        .getDefaultAddressSpace().getAddress(
                            simAuxSiteOffsets[simAuxIndex]);
                    require(new DisassembleCommand(simAuxSite,null,false)
                        .applyTo(first,TaskMonitor.DUMMY),
                        "Failed to disassemble synthetic "+
                            simAuxRegisters[simAuxIndex]+" geometry source");
                    require(new DisassembleCommand(simAuxSite.add(8),null,false)
                        .applyTo(first,TaskMonitor.DUMMY),
                        "Failed to disassemble synthetic "+
                            simAuxRegisters[simAuxIndex]+" RTS");
                    require(first.getFunctionManager().createFunction(
                        "FUN_"+String.format("%08X",simAuxSite.getOffset()),
                        simAuxSite,new ghidra.program.model.address.AddressSet(
                            simAuxSite,simAuxSite.add(9)),
                        ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                        "Failed to create synthetic "+
                            simAuxRegisters[simAuxIndex]+" geometry function");
                }
                Address[] qsmSites={qsmControlSite,qspiControlSite,qsmQueueSite};
                String[] qsmNames={"QSMCR","SPCR0","CR15"};
                for(int qsmIndex=0;qsmIndex<qsmSites.length;qsmIndex++) {
                    Address qsmSite=qsmSites[qsmIndex];
                    require(new DisassembleCommand(qsmSite,null,false)
                        .applyTo(first,TaskMonitor.DUMMY),
                        "Failed to disassemble synthetic "+qsmNames[qsmIndex]+
                            " geometry source");
                    require(new DisassembleCommand(qsmSite.add(8),null,false)
                        .applyTo(first,TaskMonitor.DUMMY),
                        "Failed to disassemble synthetic "+qsmNames[qsmIndex]+
                            " RTS");
                    require(first.getFunctionManager().createFunction(
                        "FUN_"+String.format("%08X",qsmSite.getOffset()),
                        qsmSite,new ghidra.program.model.address.AddressSet(
                            qsmSite,qsmSite.add(9)),
                        ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                        "Failed to create synthetic "+qsmNames[qsmIndex]+
                            " geometry function");
                }
                require(new DisassembleCommand(csbarSite,null,false)
                    .applyTo(first,TaskMonitor.DUMMY),
                    "Failed to decode synthetic MC68332 CSBAR0 MOVE.W");
                require(new DisassembleCommand(csbarSite.add(8),null,false)
                    .applyTo(first,TaskMonitor.DUMMY),
                    "Failed to decode synthetic CSBAR0 RTS");
                require(first.getFunctionManager().createFunction(
                    "FUN_00000050",csbarSite,
                    new ghidra.program.model.address.AddressSet(
                        csbarSite,csbarSite.add(9)),
                    ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                    "Failed to create exact CSBAR0 source function");
                // Isolated 68000/CPU32 sources for real register propagation
                // and unknown-memory-alias effects, exercised across two JVMs.
                for(long[] cfg:new long[][]{
                        {0x40L,0x4bL,0x40L,0x46L,0x4aL},
                        {0x60L,0x73L,0x60L,0x66L,0x6aL,0x6eL,0x72L},
                        {0x80L,0x93L,0x80L,0x86L,0x8aL,0x8eL,0x92L}}) {
                    Address entry=first.getAddressFactory()
                        .getDefaultAddressSpace().getAddress(cfg[0]);
                    for(int j=2;j<cfg.length;j++) {
                        Address at=first.getAddressFactory()
                            .getDefaultAddressSpace().getAddress(cfg[j]);
                        if(first.getListing().getInstructionAt(at)==null)
                            require(new DisassembleCommand(at,null,false)
                                .applyTo(first,TaskMonitor.DUMMY),
                                "Synthetic register-flow disassembly failed at "+
                                Long.toHexString(cfg[j]));
                    }
                    require(first.getFunctionManager().createFunction(
                        "FUN_"+String.format("%08X",cfg[0]),entry,
                        new ghidra.program.model.address.AddressSet(
                            entry,first.getAddressFactory()
                                .getDefaultAddressSpace().getAddress(cfg[1])),
                        ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                        "Synthetic register-flow function was not created");
                }
                // Longer real Listing CFG, not invented Java-only Steps.
                Address longEntry=first.getAddressFactory()
                    .getDefaultAddressSpace().getAddress(0xa0L);
                for(long offset=0xa0L;offset<=0xccL;) {
                    Address at=first.getAddressFactory()
                        .getDefaultAddressSpace().getAddress(offset);
                    if(first.getListing().getInstructionAt(at)==null)
                        require(new DisassembleCommand(at,null,false)
                            .applyTo(first,TaskMonitor.DUMMY),
                            "Long CPU32 translated CFG disassembly failed "+
                            Long.toHexString(offset));
                    offset+=offset==0xa0L?6L:offset==0xc8L?4L:2L;
                }
                require(first.getFunctionManager().createFunction(
                    "FUN_000000A0",longEntry,
                    new ghidra.program.model.address.AddressSet(longEntry,
                        first.getAddressFactory().getDefaultAddressSpace()
                            .getAddress(0xcdL)),
                    ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                    "Long CPU32 Listing CFG function creation failed");
                // Divergent CPU32 CFG is decoded from actual source bytes,
                // including both branch edges and their shared STORE site.
                Address branchEntry=first.getAddressFactory()
                    .getDefaultAddressSpace().getAddress(0xd0L);
                for(long pc:new long[]{0xd0L,0xd6L,0xd8L,0xdeL,
                        0xe0L,0xe6L,0xeaL}) {
                    Address at=first.getAddressFactory()
                        .getDefaultAddressSpace().getAddress(pc);
                    if(first.getListing().getInstructionAt(at)==null)
                        require(new DisassembleCommand(at,null,false)
                            .applyTo(first,TaskMonitor.DUMMY),
                            "Real branched CPU32 disassembly failed at "+
                            Long.toHexString(pc));
                }
                require(first.getFunctionManager().createFunction(
                    "FUN_000000D0",branchEntry,
                    new ghidra.program.model.address.AddressSet(
                        branchEntry,first.getAddressFactory()
                            .getDefaultAddressSpace().getAddress(0xebL)),
                    ghidra.program.model.symbol.SourceType.ANALYSIS)!=null,
                    "Real branched CPU32 function was not created");
            }finally{first.endTransaction(tx,true);}

            // GA-12/15/18: production Automation collectors must stay bounded
            // and revision-fenced on a genuine Ghidra Program. This fixture
            // has a real decoded SIMCR reference in FUN_00000020.
            long automationBundleRevision=first.getModificationNumber();
            var automationFunction=first.getFunctionManager().getFunctionAt(site);
            require(automationFunction!=null,
                "Automation bounded-evidence fixture function missing");

            // GA-18: the production resolver must never reinterpret a Listing
            // location owned by another Program using the current Program's
            // address space. This is a genuine two-Program Ghidra regression,
            // independent of GUI event timing after a tab/program switch.
            var resolved=ghidrassist.automation.AutomationFunctionLocation.require(
                first,new ProgramLocation(first,site),"real fixture");
            require(resolved==automationFunction,
                "Active-function resolver changed the valid same-Program function");
            boolean foreignLocationRefused=false;
            try {
                Address secondSite=second.getAddressFactory()
                    .getDefaultAddressSpace().getAddress(0x20L);
                ghidrassist.automation.AutomationFunctionLocation.require(
                    first,new ProgramLocation(second,secondSite),"real fixture");
            } catch(IllegalStateException expected) {
                foreignLocationRefused=expected.getMessage()!=null &&
                    expected.getMessage().contains("belongs to another program");
            }
            require(foreignLocationRefused,
                "Foreign ProgramLocation was reinterpreted in active Program");
            boolean missingLocationRefused=false;
            try {
                ghidrassist.automation.AutomationFunctionLocation.require(
                    first,null,"real fixture");
            } catch(IllegalStateException expected) {
                missingLocationRefused="No active function".equals(expected.getMessage());
            }
            require(missingLocationRefused,
                "Missing CodeBrowser location did not fail closed");

            JsonObject entryPage=ghidrassist.automation.AutomationEntryXrefs.query(
                first,automationFunction,0,1,null,null);
            require(entryPage.get("revision").getAsLong()==automationBundleRevision &&
                    entryPage.get("returned").getAsInt()<=1 &&
                    entryPage.has("total_known") &&
                    entryPage.has("scan_truncated") &&
                    entryPage.has("has_more"),
                "Bounded entry-XREF first-page contract missing");
            boolean unanchoredEntryPageRefused=false;
            try {
                ghidrassist.automation.AutomationEntryXrefs.query(
                    first,automationFunction,1,1,null,"");
            } catch(IllegalArgumentException expected) {
                unanchoredEntryPageRefused=true;
            }
            require(unanchoredEntryPageRefused,
                "Entry-XREF continuation page accepted without revision/entry fence");
            boolean wrongEntryRevisionRefused=false;
            try {
                ghidrassist.automation.AutomationEntryXrefs.query(
                    first,automationFunction,0,1,
                    automationBundleRevision+1,site.toString());
            } catch(IllegalStateException expected) {
                wrongEntryRevisionRefused=true;
            }
            require(wrongEntryRevisionRefused,
                "Entry-XREF query accepted a mismatched Program revision");

            JsonObject functionMmioPage=
                ghidrassist.automation.AutomationFunctionMmioRefs.query(
                    first,automationFunction,0,1,null,null);
            require(functionMmioPage.get("revision").getAsLong()==
                        automationBundleRevision &&
                    functionMmioPage.get("returned").getAsInt()==1 &&
                    functionMmioPage.get("total_known").getAsBoolean() &&
                    functionMmioPage.get("total").getAsInt()==1 &&
                    !functionMmioPage.get("scan_truncated").getAsBoolean() &&
                    !functionMmioPage.get("has_more").getAsBoolean() &&
                    "00fffa00".equalsIgnoreCase(
                        functionMmioPage.getAsJsonArray("rows").get(0)
                            .getAsJsonObject().get("target").getAsString()),
                "Bounded function-MMIO first-page contract missing real SIMCR reference");
            JsonObject functionMmioEnd=
                ghidrassist.automation.AutomationFunctionMmioRefs.query(
                    first,automationFunction,1,1,automationBundleRevision,
                    site.toString());
            require(functionMmioEnd.get("returned").getAsInt()==0 &&
                    functionMmioEnd.get("next_offset").getAsInt()==1 &&
                    functionMmioEnd.get("total_known").getAsBoolean() &&
                    functionMmioEnd.get("total").getAsInt()==1 &&
                    !functionMmioEnd.get("has_more").getAsBoolean(),
                "Anchored function-MMIO continuation did not preserve the source fence");
            boolean unanchoredMmioPageRefused=false;
            try {
                ghidrassist.automation.AutomationFunctionMmioRefs.query(
                    first,automationFunction,1,1,null,"");
            } catch(IllegalArgumentException expected) {
                unanchoredMmioPageRefused=true;
            }
            require(unanchoredMmioPageRefused,
                "Function-MMIO continuation accepted without revision/entry fence");
            boolean wrongMmioRevisionRefused=false;
            try {
                ghidrassist.automation.AutomationFunctionMmioRefs.query(
                    first,automationFunction,0,1,
                    automationBundleRevision+1,site.toString());
            } catch(IllegalStateException expected) {
                wrongMmioRevisionRefused=true;
            }
            require(wrongMmioRevisionRefused,
                "Function-MMIO query accepted a mismatched Program revision");

            JsonObject boundedBundle=
                ghidrassist.automation.AutomationAnalysisBundle.capture(
                    first,automationFunction);
            boolean bundleSimcr=false;
            for(var item:boundedBundle.getAsJsonArray(
                    "mmio_reference_candidates")) {
                JsonObject row=item.getAsJsonObject();
                if("00fffa00".equalsIgnoreCase(
                        row.get("target").getAsString())) {
                    bundleSimcr=true;
                    break;
                }
            }
            require(boundedBundle.get("revision").getAsLong()==
                        automationBundleRevision &&
                    boundedBundle.get("incoming_total_known").getAsBoolean() &&
                    !boundedBundle.get("incoming_scan_truncated").getAsBoolean() &&
                    boundedBundle.get("mmio_candidates_total_known").getAsBoolean() &&
                    boundedBundle.get("mmio_next_offset").getAsInt()==1 &&
                    !boundedBundle.get("mmio_has_more").getAsBoolean() &&
                    !boundedBundle.get("instruction_scan_truncated").getAsBoolean() &&
                    !boundedBundle.get("reference_scan_truncated").getAsBoolean() &&
                    boundedBundle.get("complete").getAsBoolean() &&
                    bundleSimcr &&
                    boundedBundle.get("complete_scope").getAsString().contains(
                        "active function") &&
                    first.getModificationNumber()==automationBundleRevision,
                "Bounded analysis.bundle lost completeness/MMIO/revision contract");
            result.addProperty("ga121518_entry_xref_page_fence_verified",true);
            result.addProperty("ga1518_function_mmio_page_fence_verified",true);
            result.addProperty("ga1518_bounded_analysis_bundle_verified",true);
            result.addProperty("ga1518_analysis_bundle_read_only",true);

            // Decode a separate real synthetic Program for the HTTP source
            // page probe, never modify the existing MMIO fixture or firmware.
            if(sourceProgram!=null) {
                int srcTx=sourceProgram.startTransaction(
                    "TEST ONLY: exact CPU32 RESET / computed JSR / MOVEC source pages");
                try {
                    var space=sourceProgram.getAddressFactory().getDefaultAddressSpace();
                    for(long pc:new long[]{
                        0x100L,0x106L,0x130L,0x132L,0x138L,
                        0x13aL,0x13cL,0x13eL,0x140L,0x142L,
                        0x144L,0x148L,0x14aL,0x180L,0x188L,
                        0x200L,0x206L,0x208L,0x20cL,0x240L,0x242L}) {
                        var address=space.getAddress(pc);
                        require(sourceProgram.getListing().getInstructionAt(address)!=null ||
                            new DisassembleCommand(address,null,false)
                                .applyTo(sourceProgram,TaskMonitor.DUMMY),
                            "Native source-page CPU32 decode failed 0x"+
                                Long.toHexString(pc));
                    }
                    for(long[] block:new long[][]{
                        {0x100L,0x107L},{0x130L,0x14bL},
                        {0x180L,0x189L},{0x200L,0x20dL},
                        {0x240L,0x243L}}) {
                        var entry=space.getAddress(block[0]);
                        require(sourceProgram.getFunctionManager().createFunction(
                            "GA18_"+Long.toHexString(block[0]),entry,
                            new ghidra.program.model.address.AddressSet(
                                entry,space.getAddress(block[1])),
                            ghidra.program.model.symbol.SourceType.USER_DEFINED)!=null,
                            "Native source-page Ghidra Function missing 0x"+
                                Long.toHexString(block[0]));
                    }
                } finally {sourceProgram.endTransaction(srcTx,true);}
            }
            // project.program.open MUST reject switching away from an edited
            // Program. Save only these disposable fixture databases after
            // deterministic Listing bootstrap, never weaken that API guard.
            if(sourceProgram!=null) {
                first.save("GA18 isolated original MMIO fixture baseline",
                    TaskMonitor.DUMMY);
                sourceProgram.save("GA18 isolated JSR/MOVEC source fixture baseline",
                    TaskMonitor.DUMMY);
                require(!first.isChanged() && !sourceProgram.isChanged(),
                    "Synthetic CodeBrowser switch preflight has dirty Program");
            }
            Instruction instruction=first.getListing().getInstructionAt(site);
            require(instruction!=null && instruction.toString()
                .toUpperCase(Locale.ROOT).contains("FFFA00"),
                "Synthetic 68k direct destination was not decoded");
            var scan=new HardwareInventoryService().scan(first,true,TaskMonitor.DUMMY);
            require(scan.detailsMarkdown.contains(
                    "The direct Listing table above does not itself propagate values") &&
                    scan.detailsMarkdown.contains(
                        "Separate bounded CFG/P-code and interprocedural analyses recover some register-pointer, indirect-STORE and CALL provenance") &&
                    scan.detailsMarkdown.contains(
                        "unknown aliases, loops, truncated graphs and unresolved flows remain UNKNOWN") &&
                    scan.detailsMarkdown.contains(
                        "missing recovered evidence is not proof of no write") &&
                    !scan.detailsMarkdown.contains(
                        "No constant propagation across register pointers, indirect writes, loops or interprocedural paths"),
                "Full Evidence capability caveat regressed to pre-GA-02/03 wording");
            result.addProperty("ga020315_report_capability_caveat_verified",true);
            require(scan.sites.stream().anyMatch(s->s.pc.equals(site) &&
                    s.register.equals("SIMCR") && s.literal!=null &&
                    s.literal==0x40ca),
                "Read-only scanner did not recognize synthetic SIMCR word");
            require(scan.sites.stream().anyMatch(s->
                    s.pc.equals(clockSite) &&
                    s.register.equals("SYNCR") && s.literal!=null &&
                    s.literal==0xd084),
                "Read-only scanner did not recognize separate SYNCR full-word literal");
            require(scan.overviewMarkdown.contains("SYNCR clock sites: 1"),
                "SYNCR candidate not included in focused MCU overview");
            String syncrSiteLine=scan.detailsMarkdown.lines()
                .filter(line->line.contains(clockSite.toString()) &&
                    line.contains("SYNCR"))
                .findFirst().orElseThrow(()->
                    new AssertionError("SYNCR source-site line missing from Full Evidence"));
            require(syncrSiteLine.contains("W=1") &&
                    syncrSiteLine.contains("X=1") &&
                    syncrSiteLine.contains("Y=0x10") &&
                    syncrSiteLine.contains("EDIV=1") &&
                    !syncrSiteLine.contains("MM=") &&
                    !syncrSiteLine.contains("IARB="),
                "SYNCR source-site literal was decoded with a non-SYNCR layout: "+
                syncrSiteLine);
            require(scan.detailsMarkdown.contains("| SYNCR | STEXT |") &&
                    scan.detailsMarkdown.contains("source-page-claimed"),
                "SYNCR bitfield source ledger missing in real Ghidra Full Evidence");
            require(scan.sites.stream().anyMatch(s->
                    s.pc.equals(sypcrSite) &&
                    s.register.equals("SYPCR") && s.literal!=null &&
                    s.literal==0xac),
                "Read-only scanner did not retain synthetic SYPCR full-byte literal");
            require(scan.overviewMarkdown.contains(
                    "SYPCR protection/watchdog sites: 1"),
                "SYPCR candidate not included in focused MCU overview");
            String sypcrSiteLine=scan.detailsMarkdown.lines()
                .filter(line->line.contains(sypcrSite.toString()) &&
                    line.contains("SYPCR"))
                .findFirst().orElseThrow(()->
                    new AssertionError("SYPCR source-site line missing from Full Evidence"));
            require(sypcrSiteLine.contains("SWE=1") &&
                    sypcrSiteLine.contains("SWP=0") &&
                    sypcrSiteLine.contains("SWT=0x2") &&
                    sypcrSiteLine.contains("HME=1") &&
                    sypcrSiteLine.contains("BME=1") &&
                    sypcrSiteLine.contains("BMT=0x0") &&
                    sypcrSiteLine.contains("write-once after reset") &&
                    sypcrSiteLine.contains("first accepted write NOT PROVEN") &&
                    sypcrSiteLine.contains("watchdog enablement") &&
                    !sypcrSiteLine.contains("MM=") &&
                    !sypcrSiteLine.contains("IARB="),
                "SYPCR source-site byte literal lost sourced fields/caveats: "+
                sypcrSiteLine);
            String sypcrRag=ghidrassist.hardware.HardwareContextSelector.select(
                scan.markdown,"#hardware SYPCR watchdog",2400);
            require(sypcrRag.contains("SYPCR") &&
                    sypcrRag.contains(sypcrSite.toString()) &&
                    sypcrRag.contains("first accepted write NOT PROVEN") &&
                    !sypcrRag.contains("MM=1"),
                "Focused real-Ghidra SYPCR RAG omitted source/caveat or leaked SIMCR state");
            require(scan.sites.stream().anyMatch(s->
                    s.pc.equals(picrSite) &&
                    s.register.equals("PICR") && s.literal!=null &&
                    s.literal==0x07ff),
                "Read-only scanner did not retain synthetic PICR full-word literal");
            require(scan.sites.stream().anyMatch(s->
                    s.pc.equals(pitrSite) &&
                    s.register.equals("PITR") && s.literal!=null &&
                    s.literal==0x01a5),
                "Read-only scanner did not retain synthetic PITR full-word literal");
            require(scan.overviewMarkdown.contains("PICR periodic-IRQ sites: 1") &&
                    scan.overviewMarkdown.contains("PITR periodic-timer sites: 1") &&
                    scan.overviewMarkdown.contains(
                        "do not establish an active interrupt, vector, ISR"),
                "PICR/PITR candidates or static-only caveat missing from focused overview");
            String picrSiteLine=scan.detailsMarkdown.lines()
                .filter(line->line.contains(picrSite.toString()) &&
                    line.contains("PICR"))
                .findFirst().orElseThrow(()->
                    new AssertionError("PICR source-site line missing from Full Evidence"));
            require(picrSiteLine.contains("PIRQL=0x7") &&
                    picrSiteLine.contains("PIV=0xFF") &&
                    picrSiteLine.contains("no active interrupt, vector, timer, ISR") &&
                    !picrSiteLine.contains("MM=") &&
                    !picrSiteLine.contains("IARB="),
                "PICR source-site literal lost sourced fields/caveat: "+
                picrSiteLine);
            String pitrSiteLine=scan.detailsMarkdown.lines()
                .filter(line->line.contains(pitrSite.toString()) &&
                    line.contains("PITR"))
                .findFirst().orElseThrow(()->
                    new AssertionError("PITR source-site line missing from Full Evidence"));
            require(pitrSiteLine.contains("PTP=1") &&
                    pitrSiteLine.contains("PITM=0xA5") &&
                    pitrSiteLine.contains("actual period established") &&
                    !pitrSiteLine.contains("MM=") &&
                    !pitrSiteLine.contains("IARB="),
                "PITR source-site literal lost sourced fields/caveat: "+
                pitrSiteLine);
            String picrRag=ghidrassist.hardware.HardwareContextSelector.select(
                scan.markdown,"#hardware PICR periodic interrupt",2400);
            require(picrRag.contains("PICR") &&
                    picrRag.contains(picrSite.toString()) &&
                    picrRag.contains("PIRQL=0x7") &&
                    picrRag.contains("no active interrupt") &&
                    !picrRag.contains(pitrSite.toString()),
                "Focused real-Ghidra PICR RAG omitted source/caveat or mixed PITR site");
            String pitrRag=ghidrassist.hardware.HardwareContextSelector.select(
                scan.markdown,"#hardware PITR timer period",2400);
            require(pitrRag.contains("PITR") &&
                    pitrRag.contains(pitrSite.toString()) &&
                    pitrRag.contains("PITM=0xA5") &&
                    pitrRag.contains("actual period established") &&
                    !pitrRag.contains(picrSite.toString()),
                "Focused real-Ghidra PITR RAG omitted source/caveat or mixed PICR site");
            require(scan.overviewMarkdown.contains(
                    "Port E/F data/direction/assignment sites: 8") &&
                    scan.overviewMarkdown.contains(
                        "do not establish physical pin logic"),
                "Port E/F candidates or static-only caveat missing from focused overview");
            String[] portFirstFields={"PE7=1","PE7=0","DDE7=1","PEPA7=1",
                "PF7=1","PF7=0","DDF7=1","PFPA7=1"};
            String[] portLastFields={"PE0=1","PE0=0","DDE0=1","PEPA0=1",
                "PF0=1","PF0=0","DDF0=1","PFPA0=1"};
            String[] portCaveats={"physical pin logic","physical pin logic",
                "active pin direction","bus-control",
                "physical pin logic","physical pin logic",
                "active pin direction","MODCLK"};
            for(int portIndex=0;portIndex<portRegisters.length;portIndex++) {
                Address portSite=first.getAddressFactory()
                    .getDefaultAddressSpace().getAddress(portSiteOffsets[portIndex]);
                String register=portRegisters[portIndex];
                int literal=portValues[portIndex];
                require(scan.sites.stream().anyMatch(s->
                        s.pc.equals(portSite) && s.register.equals(register) &&
                        s.literal!=null && s.literal==literal),
                    "Read-only scanner did not retain synthetic "+register+
                        " full-byte literal");
                String line=scan.detailsMarkdown.lines()
                    .filter(item->item.contains(portSite.toString()) &&
                        item.contains(register))
                    .findFirst().orElseThrow(()->
                        new AssertionError(register+
                            " source-site line missing from Full Evidence"));
                require(line.contains(portFirstFields[portIndex]) &&
                        line.contains(portLastFields[portIndex]) &&
                        line.contains(portCaveats[portIndex]) &&
                        !line.contains("MM=") && !line.contains("IARB="),
                    register+" source-site byte literal lost sourced fields/caveat: "+
                        line);
                String rag=ghidrassist.hardware.HardwareContextSelector.select(
                    scan.markdown,"#hardware "+register+" port",2400);
                require(rag.contains(register) &&
                        rag.contains(portSite.toString()) &&
                        rag.contains(portCaveats[portIndex]),
                    "Focused real-Ghidra "+register+
                        " RAG omitted its static source/caveat");
                for(int other=0;other<portRegisters.length;other++) {
                    if(other==portIndex)continue;
                    Address otherSite=first.getAddressFactory()
                        .getDefaultAddressSpace().getAddress(portSiteOffsets[other]);
                    require(!rag.contains(otherSite.toString()),
                        "Focused "+register+" RAG leaked "+portRegisters[other]+
                            " source site");
                }
            }
            require(scan.sites.stream().anyMatch(s->
                    s.pc.equals(rsrSite) && s.register.equals("RSR") &&
                    !s.write && s.literal==null),
                "Read-only scanner did not retain synthetic RSR byte-read reference");
            require(scan.overviewMarkdown.contains(
                    "Read-only RSR Listing/XREF references: 1") &&
                    scan.overviewMarkdown.contains(
                        "runtime RSR byte and actual reset cause UNKNOWN"),
                "RSR source reference missing from separate read-only overview evidence");
            String rsrLine=scan.detailsMarkdown.lines()
                .filter(line->line.contains(rsrSite.toString()) &&
                    line.contains("RSR"))
                .findFirst().orElseThrow(()->
                    new AssertionError("RSR source-site line missing from Full Evidence"));
            require(rsrLine.contains("READ/REFERENCE SOURCE") &&
                    rsrLine.contains("runtime RSR byte UNKNOWN") &&
                    rsrLine.contains("no reset cause inferred") &&
                    !rsrLine.contains("EXT=") && !rsrLine.contains("POW=") &&
                    !rsrLine.contains("SYS="),
                "RSR source reference fabricated reset-status values: "+rsrLine);
            String rsrRag=ghidrassist.hardware.HardwareContextSelector.select(
                scan.markdown,"#hardware RSR reset status",2200);
            require(rsrRag.contains("RSR") &&
                    rsrRag.contains(rsrSite.toString()) &&
                    rsrRag.contains("runtime RSR byte UNKNOWN") &&
                    rsrRag.contains("no reset cause inferred") &&
                    !rsrRag.contains(sypcrSite.toString()),
                "Focused real-Ghidra RSR RAG omitted source/caveat or mixed SYPCR");
            require(scan.sites.stream().filter(s->
                    s.register.equals("SWSR") && s.write).count()==4,
                "Read-only scanner did not retain all four synthetic SWSR writes");
            require(scan.startupEvidence.rows().stream().noneMatch(row->
                    row.candidateRegister().equals("SWSR")),
                "SWSR service protocol leaked into unified startup configuration evidence");
            require(scan.overviewMarkdown.contains(
                    "SWSR watchdog-service write/reference sites: 4") &&
                    scan.overviewMarkdown.contains(
                        "55-AA source ordering is reported only in Full evidence") &&
                    scan.overviewMarkdown.contains("does NOT prove execution, SWE=1"),
                "SWSR source count/caveat missing from separate overview evidence");
            long swsrCandidates=scan.detailsMarkdown.lines()
                .filter(line->line.contains(
                    "STATIC 55-AA SOURCE-ORDER CANDIDATE")).count();
            require(swsrCandidates==1,
                "Expected exactly one static 55-AA source-order candidate, got "+
                    swsrCandidates);
            Address swsr55=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x190L);
            Address swsrAa=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x19aL);
            Address reverseAa=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x1b0L);
            Address reverse55=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x1baL);
            String swsrAaLine=scan.detailsMarkdown.lines()
                .filter(line->line.contains(swsrAa.toString()) &&
                    line.contains("SWSR"))
                .findFirst().orElseThrow(()->
                    new AssertionError("SWSR AA source-site line missing"));
            require(swsrAaLine.contains("source literal 0xAA") &&
                    swsrAaLine.contains("after PC 0x00000190") &&
                    swsrAaLine.contains("bounded CFG=MAY_55_PRECEDE_AA") &&
                    swsrAaLine.contains("CFG reachability is only MAY/static") &&
                    swsrAaLine.contains("no execution/timing/success is inferred"),
                "SWSR 55-AA candidate lost bounded CFG/caveat: "+swsrAaLine);
            require(scan.detailsMarkdown.contains("bounded CFG MAY 55->AA: 1") &&
                    scan.detailsMarkdown.contains("MAY cycle: 0") &&
                    scan.detailsMarkdown.contains("no modeled 55->AA path: 0"),
                "SWSR bounded CFG summary did not retain the real sequential MAY path");
            for(Address reversed:new Address[]{reverseAa,reverse55}) {
                String line=scan.detailsMarkdown.lines()
                    .filter(item->item.contains(reversed.toString()) &&
                        item.contains("SWSR"))
                    .findFirst().orElseThrow(()->
                        new AssertionError("Reversed SWSR source-site line missing"));
                require(!line.contains("SOURCE-ORDER CANDIDATE"),
                    "Reversed AA-55 source became false watchdog-service candidate: "+
                        line);
            }
            String swsrRag=ghidrassist.hardware.HardwareContextSelector.select(
                scan.markdown,"#hardware SWSR watchdog service",3200);
            require(swsrRag.contains(swsr55.toString()) &&
                    swsrRag.contains(swsrAa.toString()) &&
                    swsrRag.contains(reverseAa.toString()) &&
                    swsrRag.contains(reverse55.toString()) &&
                    swsrRag.contains("source literal 0x55") &&
                    swsrRag.contains("source literal 0xAA") &&
                    swsrRag.contains("STATIC 55-AA SOURCE-ORDER CANDIDATE") &&
                    swsrRag.contains("bounded CFG=MAY_55_PRECEDE_AA") &&
                    swsrRag.lines().filter(line->
                        line.contains("SOURCE-ORDER CANDIDATE")).count()==1 &&
                    !swsrRag.contains("SWE=1") &&
                    !swsrRag.contains(rsrSite.toString()) &&
                    !swsrRag.contains(sypcrSite.toString()),
                "Focused real-Ghidra SWSR RAG lost conservative source isolation");
            require(scan.sites.stream().anyMatch(s->
                    s.pc.equals(tpuControlSite) &&
                    s.register.equals("TPUMCR") && s.write) &&
                    scan.sites.stream().anyMatch(s->
                    s.pc.equals(tpuParameterSite) &&
                    s.register.equals("TPU_CH15_P7") && s.write) &&
                    scan.sites.stream().anyMatch(s->
                    s.pc.equals(tpuCfsr0Site) &&
                    s.register.equals("CFSR0") && s.write),
                "Read-only scanner did not retain TPU control/parameter/CFSR0 geometry references");
            require(scan.detailsMarkdown.contains(
                    "TPU register/parameter geometry source references") &&
                    scan.detailsMarkdown.contains(
                        "canonical profile rows available: 120 of 120") &&
                    scan.detailsMarkdown.contains(
                        "do not authenticate a local PDF"),
                "TPU geometry-only source section/caveat missing");
            String tpumcrLine=scan.detailsMarkdown.lines()
                .filter(line->line.contains(tpuControlSite.toString()) &&
                    line.contains("TPUMCR"))
                .findFirst().orElseThrow(()->
                    new AssertionError("TPUMCR geometry source line missing"));
            require(tpumcrLine.contains("width 16") &&
                    tpumcrLine.contains("access SUPERVISOR") &&
                    tpumcrLine.contains("D-30 (PDF page 244)") &&
                    tpumcrLine.contains("GEOMETRY ONLY") &&
                    tpumcrLine.contains("runtime TPU state UNKNOWN"),
                "TPUMCR source was promoted beyond geometry: "+tpumcrLine);
            String tpuParamLine=scan.detailsMarkdown.lines()
                .filter(line->line.contains(tpuParameterSite.toString()) &&
                    line.contains("TPU_CH15_P7"))
                .findFirst().orElseThrow(()->
                    new AssertionError("Final TPU parameter geometry source line missing"));
            require(tpuParamLine.contains("width 16") &&
                    tpuParamLine.contains("access UNKNOWN") &&
                    tpuParamLine.contains("D-37 (PDF page 251)") &&
                    tpuParamLine.contains("parameter content") &&
                    tpuParamLine.contains("runtime TPU state UNKNOWN"),
                "TPU_CH15_P7 source was promoted beyond table geometry: "+
                    tpuParamLine);
            String tpumcrRag=ghidrassist.hardware.HardwareContextSelector.select(
                scan.markdown,"#hardware TPU TPUMCR geometry",2800);
            require(tpumcrRag.contains(tpuControlSite.toString()) &&
                    tpumcrRag.contains("TPUMCR") &&
                    tpumcrRag.contains("D-30 (PDF page 244)") &&
                    tpumcrRag.contains("runtime TPU state UNKNOWN") &&
                    !tpumcrRag.contains(tpuParameterSite.toString()),
                "Focused real-Ghidra TPUMCR geometry RAG lost source isolation");
            String tpuParamRag=ghidrassist.hardware.HardwareContextSelector.select(
                scan.markdown,"#hardware TPU TPU_CH15_P7 parameter geometry",2800);
            require(tpuParamRag.contains(tpuParameterSite.toString()) &&
                    tpuParamRag.contains("TPU_CH15_P7") &&
                    tpuParamRag.contains("D-37 (PDF page 251)") &&
                    tpuParamRag.contains("access UNKNOWN") &&
                    !tpuParamRag.contains(tpuControlSite.toString()),
                "Focused real-Ghidra TPU parameter RAG lost source isolation");
            String cfsr0Line=scan.detailsMarkdown.lines()
                .filter(line->line.contains(tpuCfsr0Site.toString()) &&
                    line.contains("CFSR0"))
                .findFirst().orElseThrow(()->
                    new AssertionError("CFSR0 geometry source line missing"));
            require(cfsr0Line.contains("width 16") &&
                    cfsr0Line.contains("access SUPERVISOR") &&
                    cfsr0Line.contains("D-30 (PDF page 244)") &&
                    cfsr0Line.contains("GEOMETRY ONLY") &&
                    cfsr0Line.contains("runtime TPU state UNKNOWN"),
                "CFSR0 source was promoted beyond geometry: "+cfsr0Line);
            String cfsr0DirectRag=ghidrassist.hardware.HardwareContextSelector.select(
                scan.markdown,"#hardware CFSR0 geometry",2800);
            require(cfsr0DirectRag.contains(tpuCfsr0Site.toString()) &&
                    cfsr0DirectRag.contains("CFSR0") &&
                    cfsr0DirectRag.contains("D-30 (PDF page 244)") &&
                    cfsr0DirectRag.contains("runtime TPU state UNKNOWN") &&
                    !cfsr0DirectRag.contains(tpuControlSite.toString()) &&
                    !cfsr0DirectRag.contains(tpuParameterSite.toString()),
                "Direct real-Ghidra CFSR0 query did not enter focused TPU-register RAG");
            require(scan.sites.stream().anyMatch(s->
                    s.pc.equals(qsmControlSite) &&
                    s.register.equals("QSMCR") && s.write) &&
                    scan.sites.stream().anyMatch(s->
                    s.pc.equals(qspiControlSite) &&
                    s.register.equals("SPCR0") && s.write) &&
                    scan.sites.stream().anyMatch(s->
                    s.pc.equals(qsmQueueSite) &&
                    s.register.equals("CR15") && s.write),
                "Read-only scanner did not retain representative QSM geometry references");
            require(scan.detailsMarkdown.contains(
                    "QSM register/queue geometry source references") &&
                    scan.detailsMarkdown.contains(
                        "canonical profile rows available: 64 of 64") &&
                    scan.detailsMarkdown.contains(
                        "do not authenticate a local PDF"),
                "QSM geometry-only source section/caveat missing");
            String qsmcrLine=scan.detailsMarkdown.lines()
                .filter(line->line.contains(qsmControlSite.toString()) &&
                    line.contains("QSMCR"))
                .findFirst().orElseThrow(()->
                    new AssertionError("QSMCR geometry source line missing"));
            require(qsmcrLine.contains("width 16") &&
                    qsmcrLine.contains("access SUPERVISOR") &&
                    qsmcrLine.contains("D-18 (PDF page 232)") &&
                    qsmcrLine.contains("GEOMETRY ONLY") &&
                    qsmcrLine.contains("runtime QSM state UNKNOWN"),
                "QSMCR source was promoted beyond geometry: "+qsmcrLine);
            String spcr0Line=scan.detailsMarkdown.lines()
                .filter(line->line.contains(qspiControlSite.toString()) &&
                    line.contains("SPCR0"))
                .findFirst().orElseThrow(()->
                    new AssertionError("SPCR0 geometry source line missing"));
            require(spcr0Line.contains("width 16") &&
                    spcr0Line.contains("CONFIGURABLE_SUPERVISOR_USER") &&
                    spcr0Line.contains("SCI/QSPI behavior") &&
                    spcr0Line.contains("runtime QSM state UNKNOWN"),
                "SPCR0 source was promoted beyond geometry: "+spcr0Line);
            String cr15Line=scan.detailsMarkdown.lines()
                .filter(line->line.contains(qsmQueueSite.toString()) &&
                    line.contains("CR15"))
                .findFirst().orElseThrow(()->
                    new AssertionError("CR15 queue geometry source line missing"));
            require(cr15Line.contains("width 8") &&
                    cr15Line.contains("CONFIGURABLE_SUPERVISOR_USER") &&
                    cr15Line.contains("queue content") &&
                    cr15Line.contains("runtime QSM state UNKNOWN"),
                "CR15 source was promoted beyond queue geometry: "+cr15Line);
            String qsmcrRag=ghidrassist.hardware.HardwareContextSelector.select(
                scan.markdown,"#hardware QSM QSMCR geometry",2800);
            require(qsmcrRag.contains(qsmControlSite.toString()) &&
                    qsmcrRag.contains("QSMCR") &&
                    qsmcrRag.contains("D-18 (PDF page 232)") &&
                    qsmcrRag.contains("runtime QSM state UNKNOWN") &&
                    !qsmcrRag.contains(qspiControlSite.toString()) &&
                    !qsmcrRag.contains(qsmQueueSite.toString()) &&
                    !qsmcrRag.contains(tpuControlSite.toString()),
                "Focused real-Ghidra QSMCR geometry RAG lost source isolation");
            String spcr0Rag=ghidrassist.hardware.HardwareContextSelector.select(
                scan.markdown,"#hardware QSPI SPCR0 geometry",2800);
            require(spcr0Rag.contains(qspiControlSite.toString()) &&
                    spcr0Rag.contains("SPCR0") &&
                    spcr0Rag.contains("CONFIGURABLE_SUPERVISOR_USER") &&
                    spcr0Rag.contains("SCI/QSPI behavior") &&
                    !spcr0Rag.contains(qsmControlSite.toString()) &&
                    !spcr0Rag.contains(qsmQueueSite.toString()),
                "Focused real-Ghidra SPCR0 geometry RAG lost source isolation");
            String qsmQueueRag=ghidrassist.hardware.HardwareContextSelector.select(
                scan.markdown,"#hardware QSM queue CR15 geometry",2800);
            require(qsmQueueRag.contains(qsmQueueSite.toString()) &&
                    qsmQueueRag.contains("CR15") &&
                    qsmQueueRag.contains("width 8") &&
                    qsmQueueRag.contains("queue content") &&
                    !qsmQueueRag.contains(qsmControlSite.toString()) &&
                    !qsmQueueRag.contains(qspiControlSite.toString()),
                "Focused real-Ghidra CR15 queue geometry RAG lost source isolation");
            String qsmQueueDirectRag=ghidrassist.hardware.HardwareContextSelector.select(
                scan.markdown,"#hardware CR15 geometry",2800);
            require(qsmQueueDirectRag.contains(qsmQueueSite.toString()) &&
                    qsmQueueDirectRag.contains("CR15") &&
                    qsmQueueDirectRag.contains("queue content") &&
                    !qsmQueueDirectRag.contains(qsmControlSite.toString()) &&
                    !qsmQueueDirectRag.contains(qspiControlSite.toString()),
                "Direct real-Ghidra CR15 query did not enter focused QSM-register RAG");
            require(scan.sites.stream().anyMatch(s->
                    s.pc.equals(tramMcrSite) && s.register.equals("TRAMMCR") && s.write) &&
                    scan.sites.stream().anyMatch(s->
                    s.pc.equals(tramTstSite) && s.register.equals("TRAMTST") && s.write) &&
                    scan.sites.stream().anyMatch(s->
                    s.pc.equals(tramBarSite) && s.register.equals("TRAMBAR") && s.write),
                "Read-only scanner did not retain all TPURAM control geometry references");
            require(scan.detailsMarkdown.contains(
                    "TPURAM control-register geometry source references") &&
                    scan.detailsMarkdown.contains(
                        "canonical profile rows available: 3 of 3") &&
                    scan.detailsMarkdown.contains(
                        "active TPURAM base/test mode"),
                "TPURAM geometry-only source section/caveat missing");
            long expectedOtherRefs=scan.sites.stream().filter(s->
                    !ghidrassist.hardware.HardwareReportScope
                        .isInitializationRegister(s.register) &&
                    !ghidrassist.hardware.HardwareReportScope
                        .isReadOnlyStatusRegister(s.register) &&
                    !ghidrassist.hardware.HardwareReportScope
                        .isWatchdogServiceRegister(s.register) &&
                    !ghidrassist.hardware.HardwareReportScope
                        .isChipSelectPinAssignmentRegister(s.register) &&
                    !ghidrassist.hardware.HardwareReportScope
                        .isGeometryOnlyPeripheralRegister(s.register)).count();
            require(scan.detailsMarkdown.contains(
                    "TPURAM additional geometry-only reference sites shown: 2") &&
                    scan.detailsMarkdown.contains(
                        "Other MCU register references: "+expectedOtherRefs+
                        " (retained internally"),
                "Geometry/header partition no longer matches canonical site classification");
            String tramTstLine=scan.detailsMarkdown.lines()
                .filter(line->line.contains(tramTstSite.toString()) &&
                    line.contains("TRAMTST"))
                .findFirst().orElseThrow(()->
                    new AssertionError("TRAMTST geometry source line missing"));
            require(tramTstLine.contains("width 16") &&
                    tramTstLine.contains("access SUPERVISOR") &&
                    tramTstLine.contains("D-16 (PDF page 230)") &&
                    tramTstLine.contains("GEOMETRY ONLY") &&
                    tramTstLine.contains("runtime TPURAM state UNKNOWN"),
                "TRAMTST source was promoted beyond geometry: "+tramTstLine);
            String tramTstRag=ghidrassist.hardware.HardwareContextSelector.select(
                scan.markdown,"#hardware TPURAM TRAMTST geometry",2600);
            require(tramTstRag.contains(tramTstSite.toString()) &&
                    tramTstRag.contains("TRAMTST") &&
                    tramTstRag.contains("D-16 (PDF page 230)") &&
                    tramTstRag.contains("runtime TPURAM state UNKNOWN") &&
                    !tramTstRag.contains(tramMcrSite.toString()) &&
                    !tramTstRag.contains(tramBarSite.toString()),
                "Focused real-Ghidra TRAMTST geometry RAG lost source isolation");
            require(scan.sites.stream().anyMatch(s->
                    s.pc.equals(cspar0Site) && s.register.equals("CSPAR0") &&
                    s.write && s.literal!=null && s.literal==0x2f7f) &&
                    scan.sites.stream().anyMatch(s->
                    s.pc.equals(cspar1Site) && s.register.equals("CSPAR1") &&
                    s.write && s.literal!=null && s.literal==0x00aa),
                "Read-only scanner did not retain both CSPAR raw source words");
            require(scan.overviewMarkdown.contains(
                    "Shared CSPAR pin-assignment source sites: 2") &&
                    scan.overviewMarkdown.contains("raw source words only") &&
                    scan.overviewMarkdown.contains(
                        "no active pin function, physical CS assertion"),
                "CSPAR source-only Overview count/caveat missing");
            String cspar0Line=scan.detailsMarkdown.lines()
                .filter(line->line.contains(cspar0Site.toString()) &&
                    line.contains("CSPAR0"))
                .findFirst().orElseThrow(()->
                    new AssertionError("CSPAR0 raw source line missing"));
            String cspar1Line=scan.detailsMarkdown.lines()
                .filter(line->line.contains(cspar1Site.toString()) &&
                    line.contains("CSPAR1"))
                .findFirst().orElseThrow(()->
                    new AssertionError("CSPAR1 raw source line missing"));
            require(cspar0Line.contains("0x2F7F") &&
                    cspar0Line.contains("RAW CSPAR WORD ONLY") &&
                    cspar0Line.contains("physical assertion and wiring UNKNOWN") &&
                    !cspar0Line.contains("CONDITIONAL: possible assertion") &&
                    cspar1Line.contains("0x00AA") &&
                    cspar1Line.contains("RAW CSPAR WORD ONLY") &&
                    !cspar1Line.contains("CONDITIONAL: possible assertion"),
                "CSPAR source rows were promoted beyond raw shared evidence");
            String cspar0Rag=ghidrassist.hardware.HardwareContextSelector.select(
                scan.markdown,"#hardware CSPAR0 chip select pin assignment",2600);
            require(cspar0Rag.contains(cspar0Site.toString()) &&
                    cspar0Rag.contains("CSPAR0") &&
                    cspar0Rag.contains("0x2F7F") &&
                    cspar0Rag.contains("RAW CSPAR WORD ONLY") &&
                    cspar0Rag.contains("physical assertion and wiring UNKNOWN") &&
                    !cspar0Rag.contains(cspar1Site.toString()) &&
                    !cspar0Rag.contains("CONDITIONAL: possible assertion"),
                "Focused real-Ghidra CSPAR0 RAG lost raw-source isolation");
            String cspar1Rag=ghidrassist.hardware.HardwareContextSelector.select(
                scan.markdown,"#hardware CSPAR1 chip select pin assignment",2600);
            require(cspar1Rag.contains(cspar1Site.toString()) &&
                    cspar1Rag.contains("CSPAR1") &&
                    cspar1Rag.contains("0x00AA") &&
                    !cspar1Rag.contains(cspar0Site.toString()),
                "Focused real-Ghidra CSPAR1 RAG mixed shared source sites");
            require(scan.detailsMarkdown.contains(
                    "MC68332 device evidence partition audit: 237 of 237 modeled register rows classified exactly once") &&
                    scan.detailsMarkdown.contains(
                        "Modeled register rows: 237; initialization: 38; read-only status: 1; watchdog service: 1; CSPAR pin-assignment: 2; geometry-only: 195.") &&
                    scan.detailsMarkdown.contains(
                        "SOURCE/PRESENTATION PARTITION ONLY"),
                "Full MC68332 device evidence partition audit missing in real Ghidra");
            require(scan.detailsMarkdown.contains(
                    "SIM evidence partition audit: 50 of 50 modeled SIM rows classified exactly once") &&
                    scan.detailsMarkdown.contains(
                        "Modeled SIM rows: 50; initialization: 37; read-only status: 1; watchdog service: 1; CSPAR pin-assignment: 2; geometry-only: 9.") &&
                    scan.detailsMarkdown.contains(
                        "SOURCE/PRESENTATION PARTITION ONLY"),
                "SIM evidence partition audit missing or inconsistent in real Ghidra Full Evidence");
            require(scan.overviewMarkdown.contains(
                    "Geometry-only peripheral references: SIM auxiliary 9") &&
                    scan.detailsMarkdown.contains(
                        "SIM auxiliary D-2 geometry-only reference sites shown: 9") &&
                    scan.detailsMarkdown.contains(
                        "canonical profile rows available: 9 of 9"),
                "SIM auxiliary geometry count/source section missing");
            java.util.Set<String> simAuxNames=java.util.Set.of(
                "SIMTR","SIMTRE","TSTMSRA","TSTMSRB","TSTSC",
                "TSTRC","CREG","DREG","PORTC");
            for(int aux=0;aux<simAuxRegisters.length;aux++) {
                Address auxSite=first.getAddressFactory().getDefaultAddressSpace()
                    .getAddress(simAuxSiteOffsets[aux]);
                String reg=simAuxRegisters[aux];
                require(scan.sites.stream().anyMatch(s->
                        s.pc.equals(auxSite) && s.register.equals(reg) && s.write),
                    "Read-only scanner did not retain synthetic "+reg+
                        " auxiliary geometry source");
                String line=scan.detailsMarkdown.lines()
                    .filter(item->item.contains(auxSite.toString()) &&
                        item.contains(reg))
                    .findFirst().orElseThrow(()->
                        new AssertionError(reg+
                            " auxiliary geometry source line missing"));
                require(line.contains("GEOMETRY ONLY") &&
                        line.contains("D-4 (PDF page 218)") &&
                        line.contains("runtime SIM state UNKNOWN") &&
                        !line.contains("MM=") && !line.contains("SWE="),
                    reg+" source was promoted beyond geometry: "+line);
            }
            Address simtrSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x280L);
            Address portcSite=first.getAddressFactory().getDefaultAddressSpace()
                .getAddress(0x300L);
            String simtrRag=ghidrassist.hardware.HardwareContextSelector.select(
                scan.markdown,"#hardware SIMTR test register",2600);
            require(simtrRag.contains(simtrSite.toString()) &&
                    simtrRag.contains("SIMTR") &&
                    simtrRag.contains("GEOMETRY ONLY") &&
                    simtrRag.contains("D-4 (PDF page 218)") &&
                    !simtrRag.contains(portcSite.toString()),
                "Focused real-Ghidra SIMTR geometry RAG lost source isolation");
            String portcRag=ghidrassist.hardware.HardwareContextSelector.select(
                scan.markdown,"#hardware PORTC register",2600);
            require(portcRag.contains(portcSite.toString()) &&
                    portcRag.contains("PORTC") &&
                    portcRag.contains("CONFIGURABLE_SUPERVISOR_USER") &&
                    portcRag.contains("GEOMETRY ONLY") &&
                    !portcRag.contains(simtrSite.toString()),
                "Focused real-Ghidra PORTC geometry RAG lost source isolation");
            long expectedOtherWithSimAux=scan.sites.stream().filter(s->
                    !ghidrassist.hardware.HardwareReportScope
                        .isInitializationRegister(s.register) &&
                    !ghidrassist.hardware.HardwareReportScope
                        .isReadOnlyStatusRegister(s.register) &&
                    !ghidrassist.hardware.HardwareReportScope
                        .isWatchdogServiceRegister(s.register) &&
                    !ghidrassist.hardware.HardwareReportScope
                        .isChipSelectPinAssignmentRegister(s.register) &&
                    !ghidrassist.hardware.HardwareReportScope
                        .isGeometryOnlyPeripheralRegister(s.register)).count();
            require(scan.detailsMarkdown.contains(
                    "Other MCU register references: "+expectedOtherWithSimAux+
                    " (retained internally"),
                "SIM auxiliary rows leaked into Other reference count");
            java.util.Set<String> geometryOnlyRegisters=java.util.Set.of(
                "TPUMCR","TPU_CH15_P7","CFSR0","QSMCR","SPCR0","CR15","TRAMMCR","TRAMTST",
                "SIMTR","SIMTRE","TSTMSRA","TSTMSRB","TSTSC","TSTRC","CREG","DREG","PORTC");
            require(scan.startupEvidence.rows().stream().noneMatch(row->
                    geometryOnlyRegisters.contains(row.candidateRegister())),
                "Geometry-only TPU/QSM/TPURAM evidence leaked into unified startup configuration");
            require(scan.startupEvidence.rows().stream().anyMatch(row->
                    row.candidateRegister().equals("TRAMBAR")),
                "TRAMBAR initialization evidence was incorrectly removed with TPURAM geometry");
            java.util.Set<Long> geometryOnlyFunctions=new java.util.LinkedHashSet<>(
                java.util.List.of(tpuControlSite.getOffset(),
                    tpuParameterSite.getOffset(),tpuCfsr0Site.getOffset(),
                    qsmControlSite.getOffset(),
                    qspiControlSite.getOffset(),qsmQueueSite.getOffset(),
                    tramMcrSite.getOffset(),tramTstSite.getOffset()));
            for(long auxPc:simAuxSiteOffsets)geometryOnlyFunctions.add(auxPc);
            require(scan.functionProposals.stream().noneMatch(proposal->
                    geometryOnlyFunctions.contains(proposal.functionAddress)),
                "Geometry-only sources leaked into function-role proposals");
            result.addProperty("synthetic_sim_aux_geometry_sources_sourced",true);
            result.addProperty("synthetic_geometry_only_startup_isolation",true);
            result.addProperty("synthetic_tpuram_geometry_sources_sourced",true);
            result.addProperty("synthetic_cspar_source_rows_sourced",true);
            result.addProperty("synthetic_qsm_geometry_sources_sourced",true);
            result.addProperty("synthetic_direct_peripheral_register_rag",true);
            result.addProperty("synthetic_tpu_geometry_sources_sourced",true);
            result.addProperty("synthetic_swsr_service_source_sourced",true);
            result.addProperty("synthetic_rsr_read_reference_sourced",true);
            result.addProperty("synthetic_port_ef_full_byte_sourced",true);
            result.addProperty("synthetic_picr_pitr_full_word_sourced",true);
            result.addProperty("synthetic_sypcr_full_byte_sourced",true);
            result.addProperty("synthetic_syncr_full_word_sourced",true);
            result.addProperty("synthetic_simcr_site",true);
            String before=instruction.toString();
            edt(()->{try{
                tool[0]=new Tool(project);
                tool[0].addPlugins(List.of(
                    "ghidra.app.plugin.core.progmgr.ProgramManagerPlugin",
                    "ghidra.app.plugin.core.gotoquery.GoToServicePlugin",
                    "ghidra.app.plugin.core.clipboard.ClipboardPlugin",
                    "ghidra.app.plugin.core.codebrowser.CodeBrowserPlugin",
                    "ghidra.app.plugin.core.decompile.DecompilePlugin",
                    "ghidrassist.GhidrAssistPlugin"));
                ProgramManager pm=tool[0].getService(ProgramManager.class);
                pm.openProgram(first);
                pm.openProgram(second,ProgramManager.OPEN_VISIBLE);
                pm.setCurrentProgram(first);
                tool[0].setVisible(true);
                tool[0].getToolFrame().setSize(1300,950);
            }catch(Exception e){throw new RuntimeException(e);}});
            // Reusing a restored CodeBrowser with an already opened program
            // must not create a second tool or reopen the same program.
            var restoreProgramManager=tool[0].getService(ProgramManager.class);
            restoreProgramManager.setCurrentProgram(second);
            var reuseMethod=ghidrassist.automation.AgentProjectOpenPlugin.class
                .getDeclaredMethod("reuseExistingProgramTool",
                    ghidra.framework.model.DomainFile.class,
                    ghidra.framework.plugintool.PluginTool[].class);
            reuseMethod.setAccessible(true);
            boolean reused=(Boolean)reuseMethod.invoke(null,
                project.getProjectData().getFile("/"+PROGRAM_A),
                new ghidra.framework.plugintool.PluginTool[]{tool[0]});
            require(reused && restoreProgramManager.getCurrentProgram()==first,
                "Restored CodeBrowser did not reuse already open target");
            require(restoreProgramManager.getAllOpenPrograms().length==2,
                "Reused CodeBrowser unexpectedly duplicated an open program");
            result.addProperty("agent_opener_restored_program_reused",true);
            // Only the dedicated RPC probe adds the third already
            // disassembled isolated Program. Reuse its live object when
            // project.program.open subsequently selects its DomainFile.
            if(sourceProgram!=null)edt(()->{
                restoreProgramManager.openProgram(
                    sourceProgram,ProgramManager.OPEN_VISIBLE);
                restoreProgramManager.setCurrentProgram(first);
            });
            // Regression: the optional project opener must NEVER launch from
            // an actual CodeBrowser tool, even if launcher properties persist.
            // Preserve any real Automation identity receipt around this local
            // negative opener probe; clearing it would silently weaken later
            // synthetic write/sidecar authorization in the same JVM.
            String priorAutomationProject=System.getProperty(
                "ghidrassist.automation.project");
            String priorAutomationProgram=System.getProperty(
                "ghidrassist.automation.openProgram");
            System.setProperty("ghidrassist.automation.project",
                project.getProjectLocator().getLocation()+"/"+
                project.getProjectLocator().getName()+".gpr");
            System.setProperty("ghidrassist.automation.openProgram",PROGRAM_A);
            try {
                edt(()->{
                    ghidrassist.automation.AgentProjectOpenPlugin opener=
                        new ghidrassist.automation.AgentProjectOpenPlugin(tool[0]);
                    try {
                        require(field(opener,"poller")==null,
                            "Recursive CodeBrowser opener armed inside CodeBrowser");
                    } catch(Exception ex) {throw new RuntimeException(ex);}
                });
                result.addProperty("agent_opener_codebrowser_recursion_blocked",true);
            } finally {
                if(priorAutomationProject==null)
                    System.clearProperty("ghidrassist.automation.project");
                else
                    System.setProperty(
                        "ghidrassist.automation.project",priorAutomationProject);
                if(priorAutomationProgram==null)
                    System.clearProperty("ghidrassist.automation.openProgram");
                else
                    System.setProperty(
                        "ghidrassist.automation.openProgram",priorAutomationProgram);
            }
            require(tool[0].getService(GoToService.class)!=null,
                "Real GoToService absent");
            CodeViewerService viewer=tool[0].getService(CodeViewerService.class);
            require(viewer!=null && viewer.getListingPanel()!=null,
                "Real CodeBrowser Listing service missing");
            GhidrAssistPlugin plugin=(GhidrAssistPlugin)tool[0]
                .getManagedPlugins().stream().filter(
                    p->p instanceof GhidrAssistPlugin).findFirst().orElseThrow();
            GhidrAssistUI ui=((GhidrAssistProvider)field(plugin,"provider")).getUI();
            HardwareAnalysisTab tab=(HardwareAnalysisTab)field(ui,"hardwareAnalysisTab");
            if(conf.has("agentic_react_probe") &&
                    conf.get("agentic_react_probe").getAsBoolean()) {
                require(conf.has("automation_probe") &&
                    conf.get("automation_probe").getAsBoolean(),
                    "ReAct E2E needs the production authenticated JSON-RPC fixture");
                require(plugin.getCurrentProgram()==first,
                    "ReAct E2E did not select the real synthetic Program");
                String scenario=conf.has("agentic_react_scenario") ?
                    conf.get("agentic_react_scenario").getAsString() : "normal";
                if("normal".equals(scenario)) {
                    ghidrassist.hardware.Ga12InterruptedCfgRestartFixture
                        .interruptInFirstJvm(first,out);
                    result.addProperty("ga12_interrupted_cfg_progress_stored",true);
                }
                ghidrassist.agent.react.Ga15ScriptedReActFixture.startScenario(
                    plugin,first,site,out,scenario,
                    () -> {
                        try {
                            edt(()->tool[0].getService(ProgramManager.class)
                                .setCurrentProgram(second));
                        } catch(Exception failure) {
                            throw new IllegalStateException(
                                "Synthetic GUI switch to Program B failed",failure);
                        }
                    },
                    () -> {
                        try {
                            edt(()->tool[0].getService(ProgramManager.class)
                                .setCurrentProgram(first));
                        } catch(Exception failure) {
                            throw new IllegalStateException(
                                "Synthetic GUI switch back to Program A failed",failure);
                        }
                    });
                result.addProperty("ga15_real_react_e2e_started",true);
            }
            // File-transport contract v2: external process drives real Swing.
            // Commands are sequential, bounded and restricted to this fixture.
            if (conf.has("automation_probe") &&
                    conf.get("automation_probe").getAsBoolean()) {
                Files.writeString(out.resolve("automation-ready"),"hardware-ui-v2");
                for (int seq=0;seq<5;seq++) {
                    Path command=out.resolve("automation-"+seq+"-command.json");
                    Path response=out.resolve("automation-"+seq+"-response.json");
                    long deadline=System.nanoTime()+45_000_000_000L;
                    while (!Files.exists(command) && System.nanoTime()<deadline)
                        Thread.sleep(50);
                    require(Files.isRegularFile(command),"Missing external command "+seq);
                    JsonObject request=GSON.fromJson(Files.readString(command),JsonObject.class);
                    require(request.has("action"),"Missing automation action");
                    String action=request.get("action").getAsString();
                    if ("hardware.analyze".equals(action)) {
                        edt(()->{
                            try {
                                ((JTabbedPane)field(ui,"tabbedPane")).setSelectedComponent(tab);
                                ((JComboBox<?>)field(tab,"selection")).setSelectedIndex(1);
                                ((JButton)field(tab,"run")).doClick();
                            } catch(Exception ex){throw new RuntimeException(ex);}
                        });
                        until(()->{
                            try{return evalEdt(()->((JButton)fieldUnchecked(tab,"exploreMmio"))
                                .isEnabled());}
                            catch(Exception e){throw new RuntimeException(e);}
                        },35);
                    } else if ("listing.goto".equals(action)) {
                        require(request.has("address"),"Missing Listing address");
                        long addr=Long.decode(request.get("address").getAsString());
                        require(addr==0x20,"Fixture only permits Listing 0x20");
                        edt(()->{
                            try {
                                Address dest=first.getAddressFactory()
                                    .getDefaultAddressSpace().getAddress(addr);
                                require(tool[0].getService(GoToService.class).goTo(dest,first),
                                    "GoToService rejected address");
                            }catch(Exception ex){throw new RuntimeException(ex);}
                        });
                        until(()->{
                            try{return evalEdt(()->at(viewer,addr));}
                            catch(Exception e){throw new RuntimeException(e);}
                        },15);
                    } else if (!"ui.snapshot".equals(action) &&
                            !"listing.snapshot".equals(action)) {
                        throw new AssertionError("Unsupported automation action: "+action);
                    }
                    JsonObject snapshot=new JsonObject();
                    edt(()->{
                        try {
                            snapshot.addProperty("schema",2);
                            snapshot.addProperty("sequence",Integer.parseInt(
                                request.get("sequence").getAsString()));
                            snapshot.addProperty("action",action);
                            JTabbedPane tabs=(JTabbedPane)field(ui,"tabbedPane");
                            snapshot.addProperty("selected_tab",
                                tabs.getTitleAt(tabs.getSelectedIndex()));
                            snapshot.addProperty("program",tool[0].getService(
                                ProgramManager.class).getCurrentProgram().getName());
                            snapshot.addProperty("edt",SwingUtilities.isEventDispatchThread());
                            snapshot.addProperty("profile",
                                String.valueOf(((JComboBox<?>)field(tab,"selection")).getSelectedItem()));
                            snapshot.addProperty("status",((JLabel)field(tab,"status")).getText());
                            for(String key:new String[]{"run","cancelScan","approve","exploreMmio"}) {
                                JButton button=(JButton)field(tab,key);
                                JsonObject state=new JsonObject();
                                state.addProperty("id",button.getName());
                                state.addProperty("enabled",button.isEnabled());
                                state.addProperty("visible",button.isVisible());
                                snapshot.add(key,state);
                            }
                            snapshot.addProperty("listing_address",
                                viewer.getCurrentLocation()==null ||
                                viewer.getCurrentLocation().getAddress()==null ? "" :
                                viewer.getCurrentLocation().getAddress().toString());
                        }catch(Exception ex){throw new RuntimeException(ex);}
                    });
                    Path pending=out.resolve("automation-"+seq+"-pending.json");
                    Files.writeString(pending,GSON.toJson(snapshot));
                    Files.move(pending,response,StandardCopyOption.ATOMIC_MOVE);
                }
                result.addProperty("external_automation_probe",true);
                result.addProperty("automation_protocol_schema",2);
                Files.writeString(out.resolve("automation-java-result.json"),GSON.toJson(result));
                return; // Do not mutate the Listing baseline required by the legacy test.
            }
            // Actual tab selection through the production GhidrAssist JTabbedPane.
            edt(()->{
                try {
                    ((JTabbedPane)field(ui,"tabbedPane")).setSelectedComponent(tab);
                    ((JComboBox<?>)field(tab,"selection")).setSelectedIndex(1);
                    ((JButton)field(tab,"run")).doClick();
                }catch(Exception ex){throw new RuntimeException(ex);}
            });
            until(()->{
                try{return evalEdt(()->((JButton)fieldUnchecked(tab,"exploreMmio"))
                    .isEnabled());}
                catch(Exception e){throw new RuntimeException(e);}
            },35);
            result.addProperty("hardware_analyze_gui",true);
            // GA-07: the actual rendered Swing text, export/RAG report,
            // and revision-aware evidence cache must describe one snapshot.
            edt(()->{try {
                String overview=((JTextArea)field(tab,"overview")).getText();
                String full=((JTextArea)field(tab,"report")).getText();
                String published=(String)field(tab,"latestMarkdown");
                require(published.equals(
                        ghidrassist.hardware.HardwareReportOverview.combine(
                            overview,full)),
                    "Displayed Overview/Full Evidence differ from export/RAG payload");
                // GA-04/07/18: an ACTUAL Ghidra Listing source (not a
                // Java-only synthetic Step) must yield the selected-MCU
                // 12-select conditional table in the visible CodeBrowser.
                // Isolate exactly one displayed table to prevent matching
                // rows spliced together from unrelated functions.
                String csHeader=
                    "#### Function-local MC68332 CSBOOT/CS0–CS10 source snapshot";
                int csStart=full.indexOf(csHeader);
                int csEnd=csStart<0?-1:full.indexOf(
                    "Ranges are **hypotheses conditional on MC68332 interpretation**.",
                    csStart);
                require(csStart>=0 && csEnd>csStart,
                    "Real CodeBrowser did not show an MC68332 source-scoped CS table");
                String csTable=full.substring(csStart,csEnd);
                require(csTable.contains("SOURCE PC 0x000050") &&
                        csTable.contains("possible SIM mapping MM1") &&
                        csTable.contains("known 16-bit CS words 1") &&
                        csTable.contains(
                            "| CS0 | 0xF80000 | 0xF8FFFF | 64 KiB | "+
                            "0xF803 | UNKNOWN | UNKNOWN | "+
                            "PARTIAL: CSOR/CSPAR unknown |") &&
                        csTable.contains(
                            "Selection uses source coverage/PC only, "+
                            "NOT execution order"),
                    "Real synthetic CSBAR0 was not decoded into the "+
                    "bounded, conditional 12-row source table");
                for(int cs=-1;cs<=10;cs++) {
                    String label=cs<0?"CSBOOT":"CS"+cs;
                    require(csTable.lines().filter(line->
                            line.startsWith("| "+label+" |")).count()==1,
                        "Missing/duplicated real CodeBrowser CS select "+label);
                }
                require(csTable.contains("| CS10 | UNKNOWN | UNKNOWN | UNKNOWN |") &&
                        !csTable.contains("CONDITIONAL: possible assertion") &&
                        published.contains(csTable),
                    "A CSBAR-only source may not invent CSOR, pin, "+
                    "physical assertion, or a different export report");
                result.addProperty("ga04_real_cs_table_source_verified",true);
                // GA-07/12/13/18: actual Swing evidence, all three published
                // report formats, the per-format generation and the paginated
                // Automation API must agree byte-for-byte at one revision.
                JsonObject manifest=tab.automationReportManifest();
                require(manifest.get("schema").getAsInt()==1 &&
                        manifest.get("kind").getAsString().equals(
                            "ghidrassist-hardware-report-set-manifest") &&
                        manifest.get("profile").getAsString().equals(
                            "MC68332_USER_SELECTED") &&
                        manifest.get("scope").getAsString().contains("NO EXECUTION"),
                    "Real CodeBrowser report manifest missing static scope");
                JsonObject formats=manifest.getAsJsonObject("formats");
                String reportRevision=manifest.get("revision").getAsString();
                for(String format:new String[]{"markdown","config_csv","names_csv"}) {
                    String canonical=switch(format) {
                        case "markdown" -> published;
                        case "config_csv" -> (String)field(tab,"latestConfigCsv");
                        default -> (String)field(tab,"latestNameCsv");
                    };
                    JsonObject receipt=formats.getAsJsonObject(format);
                    require(canonical!=null && receipt!=null &&
                            receipt.get("total_characters").getAsInt()==canonical.length() &&
                            receipt.get("sha256_utf8").getAsString().equals(
                                ghidrassist.hardware.HardwareDurableStageStore.hash(
                                    canonical)),
                        "Manifest length/hash mismatch for "+format);
                    String generation=receipt.get("generation").getAsString();
                    require(!generation.isBlank(),
                        "Missing format-specific report generation for "+format);
                    StringBuilder assembled=new StringBuilder();
                    int cursor=0,expectedLength=canonical.length();
                    do {
                        JsonObject page=tab.automationReport(
                            format,cursor,1024,reportRevision,generation);
                        String chunk=page.get("text").getAsString();
                        int next=cursor+chunk.length();
                        require(page.get("offset").getAsInt()==cursor &&
                                page.get("total_characters").getAsInt()==expectedLength &&
                                page.get("revision").getAsString().equals(
                                    reportRevision) &&
                                page.get("generation").getAsString().equals(
                                    generation) &&
                                page.get("scope").getAsString().contains(
                                    "NO EXECUTION") &&
                                next<=expectedLength &&
                                (next==expectedLength)==
                                    !page.get("more").getAsBoolean() &&
                                (next>cursor || next==expectedLength),
                            "Invalid bounded report page for "+format);
                        assembled.append(chunk);
                        cursor=next;
                    } while(cursor<expectedLength);
                    require(assembled.toString().equals(canonical),
                        "Paginated report differs from Swing/export for "+format);
                }
                boolean staleGenerationRefused=false;
                try {
                    tab.automationReport("markdown",1,64,reportRevision,
                        "forged-generation");
                }catch(IllegalStateException expected) {
                    staleGenerationRefused=expected.getMessage()!=null &&
                        expected.getMessage().contains("STALE_GENERATION");
                }
                require(staleGenerationRefused,
                    "Automation API accepted a forged report generation");
                boolean unpinnedPageRefused=false;
                try {
                    tab.automationReport("markdown",1,64,null,null);
                }catch(IllegalArgumentException expected) {
                    unpinnedPageRefused=true;
                }
                require(unpinnedPageRefused,
                    "Automation API accepted an unpinned subsequent page");
                result.addProperty("ga07_report_manifest_pages_consistent",true);
                require(overview.contains("## 1. Initialization") &&
                        overview.contains("## 2. Register write history") &&
                        overview.contains("## 3. Chip Select map") &&
                        overview.contains("Twelve-select Listing/XREF source coverage") &&
                        overview.contains("| CSBOOT |") &&
                        overview.contains("| CS10 |"),
                    "Real MC68332 Overview lacks twelve-select source summary");
                require(full.contains("GA-10/16 bitfield source-page ledger") &&
                        full.contains("| SIMCR | SHEN |") &&
                        full.contains("| SYNCR | STEXT |") &&
                        full.contains("PDF BYTES UNVERIFIED"),
                    "Real CodeBrowser Full Evidence missing sourced field/page claim ledger");
                require(ghidrassist.hardware.HardwareEvidenceCache.hasEvidence(first),
                    "Canonical report was not published for current Ghidra revision");
                String rag=ghidrassist.hardware.HardwareEvidenceCache.enrich(
                    first,"#hardware SIMCR","#hardware SIMCR");
                require(rag.contains("<<<LOCAL_GHIDRA_HARDWARE_EVIDENCE>>>") &&
                        rag.contains("SIMCR") && rag.contains("NOT an ECU hardware readback") &&
                        rag.contains("| SIMCR | MM |") &&
                        rag.contains("| SIMCR | SHEN |") &&
                        rag.contains("PDF BYTES/EDITION UNVERIFIED") &&
                        !rag.contains("| SYNCR | STEXT |"),
                    "Focused real-Ghidra RAG must retain only SIMCR field-page claims");
                String clockRag=ghidrassist.hardware.HardwareEvidenceCache.enrich(
                    first,"#hardware SYNCR","#hardware SYNCR");
                require(clockRag.contains("| SYNCR | STEXT |") &&
                        clockRag.contains("FIELD PAGE CLAIM COVERAGE: 7 of 7") &&
                        !clockRag.contains("| SIMCR | MM |"),
                    "Real Ghidra RAG must keep only SYNCR D-6/D-7 field sources");
                result.addProperty("sourced_bitfield_pdf_rag_consistent",true);
                // GA-04/07: the exact same real CodeBrowser screenshot/tab
                // and revision-bound cache must supply one complete, static
                // CSBAR0-only table to the focused AI/RAG query, not merely
                // a Listing register hit or combined MM0/MM1 map.
                String csRag=ghidrassist.hardware.HardwareEvidenceCache.enrich(
                    first,"#hardware CSBAR0","#hardware CSBAR0");
                require(csRag.contains("CS TABLE SOURCE SNAPSHOT") &&
                        csRag.contains("SOURCE PC 0x000050") &&
                        csRag.contains("possible SIM mapping MM1") &&
                        csRag.contains("CS TABLE ROW COVERAGE: 12 of 12") &&
                        csRag.contains(
                            "| CS0 | 0xF80000 | 0xF8FFFF | 64 KiB | 0xF803 | "+
                            "UNKNOWN | UNKNOWN | PARTIAL: CSOR/CSPAR unknown |") &&
                        csRag.contains("| CS10 | UNKNOWN | UNKNOWN | UNKNOWN |") &&
                        csRag.contains("matched unique instruction/register sites=1") &&
                        !csRag.contains("CONDITIONAL: possible assertion") &&
                        csRag.contains("STATIC SOURCE ONLY:"),
                    "Real synthetic CodeBrowser full CSBAR0 table was not "+
                    "sourced, complete or conservatively delivered to focused RAG");
                for(int cs=-1;cs<=10;cs++) {
                    String label=cs<0?"CSBOOT":"CS"+cs;
                    require(csRag.lines().filter(line->
                            line.startsWith("| "+label+" |")).count()==1,
                        "Focused CodeBrowser RAG lost/duplicated CS row "+label);
                }
                result.addProperty("ga04_focused_cs_rag_table_verified",true);
                var page=tab.automationMmioRows("simcr",0,5);
                require(page.get("total").getAsInt()==1 &&
                        page.getAsJsonArray("rows").size()==1 &&
                        page.getAsJsonArray("rows").get(0).getAsJsonObject()
                            .get("pc").getAsString().equals("0x00000020"),
                    "Automation MMIO row differs from the actual synthetic Listing");
                result.addProperty("overview_full_export_rag_consistent",true);
                result.addProperty("mmio_automation_gui_source_agreement",true);
            }catch(Exception e){throw new RuntimeException(e);}});
            edt(()->{try{
                ((JButton)field(tab,"exploreMmio")).doClick();
            }catch(Exception e){throw new RuntimeException(e);}});
            JDialog dialog=mmioDialog();
            require(dialog!=null,"Real MMIO references dialog never appeared");
            JTable table=child(dialog.getContentPane(),JTable.class);
            require(table!=null && table.getRowCount()>0,
                "No real synthetic SIMCR table row");
            JTextField filter=child(dialog.getContentPane(),JTextField.class);
            require(filter!=null,"No real MMIO filter");
            // GA-09: the prior one-row SIMCR filter could not verify that
            // Go To Listing converts sorted JTable VIEW indices back to
            // the underlying, immutable source evidence MODEL index.
            // Use two or more actual decoded CPU32 MMIO observations,
            // reverse sorting, and choose a nonzero model index.
            JButton sortedGo=button(dialog.getContentPane(),"Go To Listing");
            require(sortedGo!=null,"No sorted MMIO Go To Listing button");
            long[] sortedSourcePc={-1};
            edt(()->{
                require(table.getRowCount()>=2,
                    "Real synthetic MMIO table requires multiple source rows");
                require(table.getRowSorter()!=null,
                    "MMIO source table must support real view sorting");
                table.getRowSorter().setSortKeys(java.util.List.of(
                    new javax.swing.RowSorter.SortKey(0,
                        javax.swing.SortOrder.DESCENDING)));
                int modelIndex=table.convertRowIndexToModel(0);
                require(modelIndex>0 && modelIndex<table.getModel().getRowCount(),
                    "Descending sort did not produce a nontrivial VIEW/MODEL row index");
                String viewPc=String.valueOf(table.getValueAt(0,0));
                require(viewPc.equals(String.valueOf(
                        table.getModel().getValueAt(modelIndex,0))),
                    "Sorted source row differs from underlying model value");
                sortedSourcePc[0]=Long.parseUnsignedLong(
                    viewPc.replaceFirst("(?i)^0x",""),16);
                require(sortedSourcePc[0]!=0x20L,
                    "Sorted selected row must differ from unfiltered first source");
                table.setRowSelectionInterval(0,0);
                try {
                    tool[0].getService(GoToService.class)
                        .goTo(site.add(4),first);
                    sortedGo.doClick();
                }catch(Exception e){throw new RuntimeException(e);}
            });
            until(()->{
                try{return evalEdt(()->at(viewer,sortedSourcePc[0]));}
                catch(Exception e){throw new RuntimeException(e);}
            },15);
            result.addProperty("ga09_sorted_view_model_goto_verified",true);
            edt(()->filter.setText("SIMCR"));
            require(table.getRowCount()==1,"SIMCR filter did not isolate fixture");
            edt(()->{
                require(table.getRowSorter()!=null,
                    "Real MMIO Explorer must support deterministic column sorting");
                table.getRowSorter().toggleSortOrder(0);
                table.setRowSelectionInterval(0,0);
            });
            String column=table.getValueAt(0,0).toString();
            require(column.toLowerCase(Locale.ROOT).contains("20"),
                "MMIO row PC does not reference synthetic instruction");
            JButton go=button(dialog.getContentPane(),"Go To Listing");
            require(go!=null,"Go To Listing action missing");
            edt(()->{
                try {
                    Address different=first.getAddressFactory()
                        .getDefaultAddressSpace().getAddress(0x24);
                    tool[0].getService(GoToService.class).goTo(different,first);
                    go.doClick();
                }catch(Exception e){throw new RuntimeException(e);}
            });
            until(()->{
                try{return evalEdt(()->at(viewer,0x20));}
                catch(Exception e){throw new RuntimeException(e);}
            },15);
            result.addProperty("listing_navigation",true);
            // GA-12/15: create an actual fixture Program-bound findings
            // receipt immediately before switching the live CodeBrowser.
            // The plugin must invalidate it on programActivated; otherwise
            // a later switch back can wrongly expose cross-program evidence.
            var ga15EvidenceRegistry=ghidrassist.agent.react
                .AgenticEvidenceRegistry.shared();
            var ga15EvidenceSnapshot=new ghidrassist.agent.react.FindingsCache(3);
            ga15EvidenceSnapshot.addFinding(
                "fixture program A static observation",
                "synthetic Listing only","listing",6);
            long ga15EvidenceRev=first.getModificationNumber();
            String ga15EvidenceSha=first.getExecutableSHA256();
            ga15EvidenceRegistry.begin(first,ga15EvidenceRev,
                ga15EvidenceSha,ga15EvidenceSnapshot);
            require(ga15EvidenceRegistry.page(first,ga15EvidenceRev,
                    ga15EvidenceSha,0,3,null,null)
                        .findings().retainedCount()==1,
                "Fixture Program A Agentic evidence was not registered");
            edt(()->{
                ProgramManager managerService=tool[0].getService(ProgramManager.class);
                managerService.setCurrentProgram(second);
            });
            until(()->{
                try{return evalEdt(()->tool[0]
                    .getService(ProgramManager.class).getCurrentProgram()==second);}
                catch(Exception e){throw new RuntimeException(e);}
            },10);
            // Real Swing CodeBrowser program-activation callback must clear
            // the old source cache even if its Program remains open.
            until(()->{
                try {
                    return evalEdt(()->plugin.getCurrentProgram()==second);
                } catch(Exception e) {
                    throw new RuntimeException(e);
                }
            },10);
            boolean ga15OldRejected=false;
            try {
                ga15EvidenceRegistry.page(first,ga15EvidenceRev,
                    ga15EvidenceSha,0,1,null,null);
            } catch(IllegalStateException expected) {
                ga15OldRejected=true;
            }
            require(ga15OldRejected,
                "Live Program switch retained previously registered ReAct evidence");
            result.addProperty("agentic_switch_invalidates_old_program",true);
            // Navigation guard must reject both button and double-click.
            edt(()->go.doClick());
            require(!at(viewer,0x20), "Stale Go To Listing changed the second Listing");
            JLabel label=child(dialog.getContentPane(),JLabel.class);
            boolean warned=false;
            for(Component c:((Container)dialog.getContentPane()).getComponents()){
                if(c instanceof Container component)
                    warned |= containsWarning(component);
            }
            require(warned,"No active-program-change warning");
            edt(()->clickTwice(table));
            require(tool[0].getService(ProgramManager.class).getCurrentProgram()==second &&
                !at(viewer,0x20),"Double-click bypassed stale-program guard");
            result.addProperty("stale_go_to_rejected",true);
            result.addProperty("stale_double_click_rejected",true);
            result.addProperty("listing_remained_second_program",true);
            require(first.getListing().getInstructionAt(site).toString().equals(before),
                "Hardware Analyze mutated synthetic Listing");
            result.addProperty("read_only_analyze",true);
            // Isolated *production Swing* Review/Apply workflow. The actual
            // UI must neither mutate on Cancel nor bypass final consent.
            // Both fixture Programs belong to the disposable project.
            edt(()->{
                dialog.dispose();
                tool[0].getService(ProgramManager.class).setCurrentProgram(first);
                tool[0].getService(GoToService.class).goTo(site,first);
            });
            until(()->{
                try{return evalEdt(()->at(viewer,0x20));}
                catch(Exception e){throw new RuntimeException(e);}
            },15);
            // Returning to the original Program must NOT silently revive
            // the old ReAct evidence, even with the unchanged Program SHA.
            boolean ga15Revived=false;
            try {
                ga15EvidenceRegistry.page(first,ga15EvidenceRev,
                    ga15EvidenceSha,0,1,null,null);
                ga15Revived=true;
            } catch(IllegalStateException expected) {
                // Expected: user must start a fresh investigation.
            }
            require(!ga15Revived,
                "Reactivated Program revived stale Agentic run from before a switch");
            result.addProperty("agentic_return_does_not_revive_old_run",true);
            // Now the modal MMIO dialog is gone, so the real CodeBrowser
            // Listing and Decompiler are not hidden by that dialog.
            JsonObject receipt=CodeBrowserAssertionReceipt.capture(
                tool[0],first,site,out,conf.get("run_id").getAsString(),
                conf.get("case_id").getAsString(),
                conf.has("bridge_timeout")?conf.get("bridge_timeout").getAsInt():0);
            if(conf.has("cua_hold_seconds") &&
                    conf.get("cua_hold_seconds").getAsInt()>0) {
                // One fresh, isolated synthetic window for a *future* CUA turn.
                // Release is host-only synchronization, NOT native CUA proof.
                CodeBrowserCuaHold.waitForHost(tool[0],first,site,out,receipt,
                    conf.get("run_id").getAsString(),
                    conf.get("cua_hold_seconds").getAsInt());
                result.addProperty("cua_live_hold_structural_only",true);
                result.addProperty("cua_native_verified",false);
                result.addProperty("native_nonce_ack",false);
            }
            result.addProperty("window_identity_verified",true);
            result.addProperty("codebrowser_listing_verified",true);
            result.addProperty("x11_screenshot_captured",true);
            result.addProperty("x11_screenshot_sha256",
                receipt.get("image_sha256").getAsString());
            result.addProperty("x11_screenshot_width",
                receipt.get("image_width").getAsInt());
            result.addProperty("x11_screenshot_height",
                receipt.get("image_height").getAsInt());
            result.addProperty("same_run_receipt_created",true);
            result.addProperty("visual_readback_verified",false);
            result.addProperty("formal_gui_pass",false);
            result.addProperty("human_visual_readback","NOT_PERFORMED");
            edt(()->((JButton)fieldUnchecked(tab,"run")).doClick());
            until(()->{
                try{return evalEdt(()->((JButton)fieldUnchecked(tab,"approve"))
                    .isEnabled());}
                catch(Exception e){throw new RuntimeException(e);}
            },35);
            var region=ghidrassist.hardware.HardwareApplyPlan
                .mc68332Mm1Candidates(0).stream()
                .filter(item->item.kind==
                    ghidrassist.hardware.HardwareApplyPlan.Kind.MEMORY &&
                    item.name.equals("SIM_REGISTERS_MM1"))
                .findFirst().orElseThrow();
            Address regionStart=first.getAddressFactory()
                .getDefaultAddressSpace().getAddress(region.address);
            require(!first.getMemory().contains(regionStart),
                "Synthetic fixture unexpectedly has SIM MMIO region mapped");
            SwingUtilities.invokeLater(
                ()->((JButton)fieldUnchecked(tab,"approve")).doClick());
            until(()->{
                try{return evalEdt(()->dialogWithTitle(
                    "Review / Apply hardware definitions")!=null);}
                catch(Exception e){throw new RuntimeException(e);}
            },15);
            JDialog review=dialogWithTitle("Review / Apply hardware definitions");
            JTable reviewTable=child(review.getContentPane(),JTable.class);
            require(reviewTable!=null,"Production Review table not shown");
            int simRow=-1,ramRow=-1;
            for(int i=0;i<reviewTable.getRowCount();i++){
                String name=String.valueOf(reviewTable.getValueAt(i,3));
                if("SIM_REGISTERS_MM1".equals(name))simRow=i;
                if("TPURAM_2K_CANDIDATE".equals(name))ramRow=i;
                require(!name.startsWith("CS_WINDOW_"),
                    "No unproven synthetic CSBAR source may yield a UI CS window");
            }
            require(simRow>=0 && ramRow>=0,
                "Missing real Review SIM/TPURAM proposals");
            require(Boolean.TRUE.equals(reviewTable.getValueAt(simRow,0)) &&
                    !Boolean.TRUE.equals(reviewTable.getValueAt(ramRow,0)),
                "Safe SIM region should default selected; speculative TPURAM must not");
            require(!first.getMemory().contains(regionStart),
                "Opening Review unexpectedly modified Ghidra memory");
            JButton cancelReview=button(review.getContentPane(),"Cancel");
            require(cancelReview!=null,"Review Cancel button missing");
            edt(()->cancelReview.doClick());
            require(!first.getMemory().contains(regionStart),
                "Cancel Review must not apply default-selected rows");
            result.addProperty("review_gui_cancel_no_change",true);

            // Reopen Review and select only one verified internal SIM module.
            SwingUtilities.invokeLater(
                ()->((JButton)fieldUnchecked(tab,"approve")).doClick());
            until(()->{
                try{return evalEdt(()->dialogWithTitle(
                    "Review / Apply hardware definitions")!=null);}
                catch(Exception e){throw new RuntimeException(e);}
            },15);
            JDialog approvedReview=dialogWithTitle("Review / Apply hardware definitions");
            JTable approvedTable=child(approvedReview.getContentPane(),JTable.class);
            require(approvedTable!=null,"Approved Review table missing");
            int chosen=-1;
            for(int i=0;i<approvedTable.getRowCount();i++)
                if("SIM_REGISTERS_MM1".equals(
                        String.valueOf(approvedTable.getValueAt(i,3))))chosen=i;
            require(chosen>=0,"Synthetic SIM region not offered for approval");
            final int chosenRow=chosen;
            JButton clearReview=button(approvedReview.getContentPane(),"Clear selection");
            JButton applyReview=button(approvedReview.getContentPane(),"Apply selected...");
            require(clearReview!=null && applyReview!=null,
                "Production Review controls absent");
            edt(()->{
                clearReview.doClick();
                approvedTable.getModel().setValueAt(true,chosenRow,0);
                applyReview.doClick();
            });
            until(()->{
                try{return evalEdt(()->dialogWithTitle(
                    "Final confirmation: modify Ghidra database")!=null);}
                catch(Exception e){throw new RuntimeException(e);}
            },15);
            require(!first.getMemory().contains(regionStart),
                "Ghidra memory changed BEFORE final user consent");
            JDialog confirmation=dialogWithTitle(
                "Final confirmation: modify Ghidra database");
            JOptionPane consent=child(confirmation.getContentPane(),JOptionPane.class);
            require(consent!=null,"Actual final confirmation UI not present");
            edt(()->consent.setValue(JOptionPane.YES_OPTION));
            until(()->{
                try{return evalEdt(()->dialogWithTitle(
                    "Review / Apply result")!=null);}
                catch(Exception e){throw new RuntimeException(e);}
            },20);
            require(first.getMemory().contains(regionStart),
                "Approved production GUI Apply did not commit synthetic SIM region");
            JDialog outcomeDialog=dialogWithTitle("Review / Apply result");
            edt(outcomeDialog::dispose);
            require(first.canUndo(),"Production Ghidra Apply did not provide Undo");
            first.undo();
            require(!first.getMemory().contains(regionStart),
                "Ghidra Undo failed to remove GUI-applied disposable SIM region");
            require(first.canRedo(),
                "Production GUI Apply did not leave a native Ghidra Redo action");
            first.redo();
            require(first.getMemory().contains(regionStart),
                "Ghidra Redo failed to restore GUI-applied disposable SIM region");
            require(first.getListing().getInstructionAt(site)!=null &&
                first.getListing().getInstructionAt(site).toString().equals(before),
                "Synthetic Listing unexpectedly changed across GUI Apply/Undo/Redo");
            result.addProperty("review_gui_consent_and_undo_redo_verified",true);
            result.addProperty("synthetic_apply_undo_redo_verified",true);

            // Reconciled source-gating must never invent an active CS window
            // from contradictory words, an unknown indirect STORE, or a
            // truncated CFG pass. These are hypotheses, not firmware execution.
            var good=new ghidrassist.hardware.HardwareStartupEvidenceMerge.Observation(
                0x100,0x120,0xfffa4c,"CSBAR0",
                ghidrassist.hardware.HardwareStartupEvidenceMerge.Source.CFG_PCODE,
                true,16,0x1000,false);
            var other=new ghidrassist.hardware.HardwareStartupEvidenceMerge.Observation(
                0x100,0x124,0xfffa4c,"CSBAR0",
                ghidrassist.hardware.HardwareStartupEvidenceMerge.Source.CFG_PCODE,
                true,16,0x2000,false);
            var alias=new ghidrassist.hardware.HardwareStartupEvidenceMerge.Observation(
                0x100,0x128,-1,"UNKNOWN_ADDRESS",
                ghidrassist.hardware.HardwareStartupEvidenceMerge.Source.CFG_PCODE,
                true,0,null,true);
            var conflict=ghidrassist.hardware.HardwareCsbarUnifiedReview.inspect(
                true,ghidrassist.hardware.HardwareStartupEvidenceMerge.reconcile(
                    List.of(good,other)));
            var unknown=ghidrassist.hardware.HardwareCsbarUnifiedReview.inspect(
                true,ghidrassist.hardware.HardwareStartupEvidenceMerge.reconcile(
                    List.of(good,alias)));
            var incomplete=ghidrassist.hardware.HardwareCsbarUnifiedReview.inspect(
                true,ghidrassist.hardware.HardwareStartupEvidenceMerge.reconcile(
                    List.of(good)),false);
            require(conflict.candidates().isEmpty() &&
                    unknown.candidates().isEmpty() &&
                    incomplete.candidates().isEmpty(),
                "Conflicting/unknown/truncated CSBAR source escaped unified Review gate");
            var safe=ghidrassist.hardware.HardwareCsbarUnifiedReview.inspect(
                true,ghidrassist.hardware.HardwareStartupEvidenceMerge.reconcile(
                    List.of(good)));
            require(safe.candidates().size()==1,
                "Unambiguous synthetic CSBAR control case missing");
            var csCandidates=ghidrassist.hardware.HardwareApplyPlan
                .chipSelectWindowCandidates(List.of(
                    new ghidrassist.hardware.HardwareApplyPlan.CsbarEvidence(
                        safe.candidates().get(0).register(),
                        safe.candidates().get(0).word(),"SYNTHETIC_ONLY")));
            require(!csCandidates.isEmpty(),
                "Synthetic CSBAR candidate was not decoded");
            var csStatus=ghidrassist.hardware.HardwareApplyService.preflight(
                first,csCandidates.get(0),csCandidates);
            require(csStatus.state==ghidrassist.hardware.HardwareApplyService.State.MANUAL_REVIEW &&
                !csStatus.selectedByDefault,
                "Unverified CS window must require explicit operator review");
            result.addProperty("cs_review_never_auto_selected",true);
            result.addProperty("conflict_alias_cs_windows_blocked",true);

            // Exercise the separate GA-05/08 typed pointer-variable Review
            // through the real CodeBrowser UI. The function and variables are
            // created only in this disposable 256-byte synthetic fixture.
            Address pointerEntry=first.getAddressFactory()
                .getDefaultAddressSpace().getAddress(0xf0);
            int pointerTx=first.startTransaction(
                "TEST ONLY: create typed pointer-variable GUI fixture");
            ghidra.program.model.listing.Function pointerFunction;
            try {
                first.getMemory().setBytes(pointerEntry,
                    new byte[]{(byte)0x4e,(byte)0x75});
                require(new DisassembleCommand(pointerEntry,null,false)
                    .applyTo(first,TaskMonitor.DUMMY),
                    "Failed to decode synthetic pointer-variable RTS");
                pointerFunction=first.getFunctionManager().createFunction(
                    "FUN_000000F0",pointerEntry,
                    new ghidra.program.model.address.AddressSet(
                        pointerEntry,pointerEntry),
                    ghidra.program.model.symbol.SourceType.ANALYSIS);
                require(pointerFunction!=null,
                    "Failed to create synthetic pointer-variable function");
                var pointerType=new ghidra.program.model.data.PointerDataType();
                pointerFunction.addParameter(
                    new ghidra.program.model.listing.ParameterImpl(
                        "param_1",pointerType,8,first,
                        ghidra.program.model.symbol.SourceType.DEFAULT),
                    ghidra.program.model.symbol.SourceType.DEFAULT);
                pointerFunction.addLocalVariable(
                    new ghidra.program.model.listing.LocalVariableImpl(
                        "local_8",pointerType,-8,first,
                        ghidra.program.model.symbol.SourceType.DEFAULT),
                    ghidra.program.model.symbol.SourceType.DEFAULT);
            } finally {first.endTransaction(pointerTx,true);}
            require(pointerFunction.getParameters().length==1 &&
                    pointerFunction.getLocalVariables().length==1,
                "Synthetic typed pointer argument/local fixture is incomplete");
            var originalParameter=pointerFunction.getParameters()[0].getName();
            var originalLocal=pointerFunction.getLocalVariables()[0].getName();
            edt(()->{
                ((JComboBox<?>)fieldUnchecked(tab,"selection")).setSelectedIndex(1);
                require(tool[0].getService(GoToService.class)
                    .goTo(pointerEntry,first),
                    "Could not navigate CodeBrowser to synthetic pointer function");
            });
            until(()->plugin.getCurrentFunction()==pointerFunction,15);
            require(((JButton)fieldUnchecked(tab,"reviewVariables")).isEnabled(),
                "Pointer-variable Review action is unavailable");
            long beforePointerCancel=first.getModificationNumber();
            SwingUtilities.invokeLater(
                ()->((JButton)fieldUnchecked(tab,"reviewVariables")).doClick());
            until(()->dialogWithTitle(
                "MC68332: existing typed Ghidra pointer variables")!=null,15);
            JDialog pointerReview=dialogWithTitle(
                "MC68332: existing typed Ghidra pointer variables");
            JTable pointerTable=child(pointerReview.getContentPane(),JTable.class);
            require(pointerTable!=null && pointerTable.getRowCount()==2,
                "Pointer-variable Review must show the real parameter and local");
            int pointerLocalRow=-1,pointerParameterRow=-1;
            for(int row=0;row<pointerTable.getRowCount();row++){
                require("READY".equals(String.valueOf(pointerTable.getValueAt(row,1))) &&
                        Boolean.FALSE.equals(pointerTable.getValueAt(row,0)),
                    "Pointer candidates must be READY and unchecked by default");
                String kind=String.valueOf(pointerTable.getValueAt(row,3));
                if("LOCAL".equals(kind))pointerLocalRow=row;
                if("PARAMETER".equals(kind))pointerParameterRow=row;
            }
            require(pointerLocalRow>=0 && pointerParameterRow>=0,
                "Review did not distinguish parameter from local variable");
            JOptionPane pointerCancelPane=child(
                pointerReview.getContentPane(),JOptionPane.class);
            require(pointerCancelPane!=null,
                "Pointer-variable Review Cancel control missing");
            edt(()->pointerCancelPane.setValue(JOptionPane.CANCEL_OPTION));
            until(()->dialogWithTitle(
                "MC68332: existing typed Ghidra pointer variables")==null,10);
            require(first.getModificationNumber()==beforePointerCancel &&
                    originalParameter.equals(pointerFunction.getParameters()[0].getName()) &&
                    originalLocal.equals(pointerFunction.getLocalVariables()[0].getName()),
                "Cancel changed the synthetic Function database");
            result.addProperty("pointer_variable_gui_cancel_no_change",true);

            SwingUtilities.invokeLater(
                ()->((JButton)fieldUnchecked(tab,"reviewVariables")).doClick());
            until(()->dialogWithTitle(
                "MC68332: existing typed Ghidra pointer variables")!=null,15);
            JDialog approvedPointerReview=dialogWithTitle(
                "MC68332: existing typed Ghidra pointer variables");
            JTable approvedPointerTable=child(
                approvedPointerReview.getContentPane(),JTable.class);
            require(approvedPointerTable!=null,
                "Pointer-variable approval table missing");
            int modelLocalRow=approvedPointerTable.convertRowIndexToModel(
                pointerLocalRow);
            approvedPointerTable.getModel().setValueAt(true,modelLocalRow,0);
            JOptionPane approvedPointerPane=child(
                approvedPointerReview.getContentPane(),JOptionPane.class);
            require(approvedPointerPane!=null,
                "Pointer-variable Review approval control missing");
            edt(()->approvedPointerPane.setValue(JOptionPane.OK_OPTION));
            until(()->dialogWithTitle("Explicit pointer rename approval")!=null,15);
            JDialog pointerConsent=dialogWithTitle("Explicit pointer rename approval");
            JOptionPane pointerConsentPane=child(
                pointerConsent.getContentPane(),JOptionPane.class);
            require(pointerConsentPane!=null,
                "Explicit pointer rename confirmation missing");
            edt(()->pointerConsentPane.setValue(JOptionPane.YES_OPTION));
            String approvedLocalName=String.valueOf(
                approvedPointerTable.getModel().getValueAt(modelLocalRow,5));
            until(()->approvedLocalName.equals(
                pointerFunction.getLocalVariables()[0].getName()),15);
            require(originalParameter.equals(pointerFunction.getParameters()[0].getName()) &&
                    ghidra.program.model.symbol.SourceType.USER_DEFINED==
                        pointerFunction.getLocalVariables()[0].getSource(),
                "Explicit GUI approval changed an unselected variable or lost user source");
            var receiptKey=ghidrassist.hardware.HardwareScopedVariableReceipt.optionKey(
                pointerEntry.getOffset(),
                ghidrassist.hardware.HardwareScopedVariableReview.Kind.LOCAL,0);
            require(first.getOptions(ghidrassist.hardware
                    .HardwareScopedVariableReceipt.OPTIONS_CATEGORY)
                    .getString(receiptKey,null)!=null,
                "Approved pointer rename did not persist its in-transaction receipt");
            require(first.canUndo(),"Pointer-variable GUI Apply did not create Undo");
            first.undo();
            require(originalLocal.equals(pointerFunction.getLocalVariables()[0].getName()) &&
                    first.getOptions(ghidrassist.hardware
                        .HardwareScopedVariableReceipt.OPTIONS_CATEGORY)
                        .getString(receiptKey,null)==null,
                "Undo did not revert both pointer name and receipt");
            require(first.canRedo(),"Pointer-variable GUI Apply did not create Redo");
            first.redo();
            require(approvedLocalName.equals(
                    pointerFunction.getLocalVariables()[0].getName()) &&
                    first.getOptions(ghidrassist.hardware
                        .HardwareScopedVariableReceipt.OPTIONS_CATEGORY)
                        .getString(receiptKey,null)!=null,
                "Redo did not restore pointer name and receipt");
            result.addProperty("pointer_variable_gui_apply_undo_redo_verified",true);
            // This is serialized tool *configuration*, not user preference persistence
            // across a real application restart.
            ToolTemplate saved=tool[0].saveToolToToolTemplate();
            require(saved instanceof GhidraToolTemplate &&
                    saved.getToolElement()!=null,
                "Ghidra CodeBrowser configuration is not a persistable tool template");
            String xml=new XMLOutputter().outputString(saved.getToolElement());
            require(xml.contains("<EXTENSIONS>") &&
                    xml.contains("GhidrAssist") &&
                    xml.contains("ghidrassist.GhidrAssistPlugin"),
                "Saved tool XML lacks GhidrAssist extension/plugin records");
            result.addProperty("tool_template_saved",true);
            result.addProperty("extension_metadata_serialized",true);
            // Persist a real GhidraToolTemplate on disk in disposable output.
            // The runner launches a NEW Java process to read it back.
            Files.writeString(out.resolve("tool-template.xml"),
                new XMLOutputter().outputString(
                    ((GhidraToolTemplate)saved).saveToXml()));
            // Restore ONLY the synthetic test tool and confirm installed plugin
            // does not return as an unknown extension in the same run.
            edt(()->{try{
                dialog.dispose();
                tool[0].shutdown();
                tool[0]=new Tool(project,(GhidraToolTemplate)saved);
                tool[0].setVisible(true);
            }catch(Exception ex){throw new RuntimeException(ex);}});
            require(tool[0].getManagedPlugins().stream()
                .anyMatch(p->p instanceof GhidrAssistPlugin),
                "Restored tool template lost GhidrAssistPlugin");
            Thread.sleep(650);
            for(Window w:Window.getWindows()){
                if(w.isShowing() && w instanceof JDialog dlg &&
                        dlg.getTitle().contains("New Plugins Found"))
                    throw new AssertionError("Known extension prompts again after tool restore");
            }
            result.addProperty("tool_template_reloaded",true);
            result.addProperty("no_new_extension_prompt_on_restore",true);
            Files.writeString(out.resolve("gui-results.json"),GSON.toJson(result));
        } finally {
            if(tool[0]!=null)edt(()->tool[0].shutdown());
            first.release(consumer);
            second.release(consumer);
            if(sourceProgram!=null)sourceProgram.release(consumer);
            project.close();
        }
    }
    static Object fieldUnchecked(Object obj,String name){
        try{return field(obj,name);}catch(Exception e){throw new RuntimeException(e);}
    }
    static boolean containsWarning(Component comp){
        if(comp instanceof JLabel label && label.getText()!=null &&
                label.getText().contains("Active program changed; rerun Analyze."))
            return true;
        if(comp instanceof Container container)
            for(Component child:container.getComponents())
                if(containsWarning(child))return true;
        return false;
    }
}
