package ghidrassist.ui.tabs;

import ghidrassist.GhidrAssistPlugin;
import ghidrassist.hardware.HardwareInventoryService;
import ghidrassist.hardware.HardwareApplyPlan;
import ghidrassist.hardware.HardwareApplyService;
import ghidrassist.hardware.HardwareChangeProvenance;
import ghidrassist.hardware.HardwareFunctionNamingReview;
import ghidrassist.hardware.HardwareFunctionRenamePolicy;
import ghidrassist.hardware.HardwareFunctionRenameService;
import ghidrassist.core.MarkdownHelper;
import ghidra.app.services.GoToService;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Symbol;

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Color;
import java.awt.event.KeyEvent;
import java.awt.event.InputEvent;
import javax.swing.AbstractAction;
import javax.swing.JComponent;
import javax.swing.KeyStroke;
import javax.swing.UIManager;
import javax.swing.text.DefaultHighlighter;
import javax.swing.text.BadLocationException;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTabbedPane;
import javax.swing.SwingWorker;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.JCheckBox;
import javax.swing.table.DefaultTableModel;
import java.awt.Dimension;
import java.awt.Dialog;
import java.awt.Window;
import java.awt.Toolkit;
import javax.swing.JDialog;
import javax.swing.SwingUtilities;
import javax.swing.JTextField;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.event.DocumentListener;
import javax.swing.event.DocumentEvent;
import java.util.List;
import java.util.ArrayList;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;
import javax.swing.filechooser.FileNameExtensionFilter;

/**
 * Local, deterministic hardware evidence UI. It makes no model/API requests,
 * never writes to Ghidra's Program database and never infers physical wiring.
 */
public final class HardwareAnalysisTab extends JPanel {
    private static final long serialVersionUID=1L;
    private static final Pattern LINK_ADDRESS=Pattern.compile(
        "(?i)(?<![0-9a-f])(?:FUN_)?(?:0x)?([0-9a-f]{6,8})(?![0-9a-f])");
    private final GhidrAssistPlugin plugin;
    private final JComboBox<String> selection=new JComboBox<>(new String[]{
        "CPU32 — survey MC68332 address hypotheses",
        "MC68332 — user-selected device hypothesis"
    });
    private final JButton run=new JButton("Analyze");
    private final JButton cancelScan=new JButton("Cancel Analyze");
    private JDialog automationMmioDialog;
    private JTable automationMmioTable;
    private List<ghidrassist.hardware.HardwareMmioExplorer.Row> automationMmioVisible;

    private final JButton export=new JButton("Export MD");
    private final JButton namePreview=new JButton("Export CSV");
    private final JButton exportConfigCsv=new JButton("Evidence CSV...");
    private final JButton approve=new JButton("Review / Apply...");
    private final JButton exploreMmio=new JButton("MMIO accesses...");
    private final JButton reviewNames=new JButton("Review names...");
    private final JButton reviewVariables=new JButton("Review pointers...");
    private final JButton renameAudit=new JButton("Rename audit CSV...");
    private final JButton previewProfile=new JButton("Preview profile...");
    private final JButton setCompareBaseline=new JButton("Set diff baseline");
    private final JButton exportCompareSnapshot=new JButton("Export diff snapshot...");
    private final JButton loadCompareBaseline=new JButton("Load diff baseline...");
    private final JButton compareSnapshotFiles=new JButton("Compare snapshots...");
    private final JButton compareFirmware=new JButton("Compare firmware...");
    private final JTextArea report=new JTextArea();
    private final JTextArea overview=new JTextArea();
    private final JTabbedPane reportTabs=new JTabbedPane();
    private final JTextField reportSearch=new JTextField(21);
    private final JButton previousHit=new JButton("Previous");
    private final JButton nextHit=new JButton("Next");
    private final JCheckBox matchCase=new JCheckBox("Aa");
    private final JLabel searchCount=new JLabel("0 matches");
    private final List<int[]> reportHits=new ArrayList<>();
    private int hitIndex=-1;
    private final JLabel status=new JLabel("Open a Ghidra program, then analyze candidate MCU registers.");
    private volatile String latestMarkdown;
    private volatile String latestNameCsv;
    private volatile String latestConfigCsv;
    private volatile Program latestProgram;
    private volatile ghidrassist.hardware.HardwareAnalysisRevision latestRevision;
    private volatile ghidrassist.hardware.HardwareResetIndirectVbrCorrelation.SourceInventory
        latestJointInventory;
    private volatile String latestJointGeneration;
    // Per-format, per-completed-Analyze unguessable cursors. This also
    // protects generic CPU32 and legacy-restored reports with no JSR inventory.
    private volatile java.util.Map<String,String> latestReportGenerations=
        java.util.Map.of();
    /** One unguessable cursor shared by MMIO/Review pages from one completed Analyze. */
    private volatile String latestAnalysisGeneration;
    private volatile long latestJointStageEpoch=-1;
    private volatile ghidra.util.task.TaskMonitorAdapter activeMonitor;
    private volatile boolean latestConcrete;
    private volatile List<HardwareFunctionNamingReview.Proposal> latestFunctionProposals=List.of();
    private volatile List<HardwareInventoryService.Site> latestSites=List.of();
    private volatile ghidrassist.hardware.HardwareCsbarUnifiedReview.Review latestCsbarReview;
    private volatile ghidrassist.hardware.HardwareFirmwareComparison.Snapshot
        latestFirmwareSnapshot;
    /** Detached immutable evidence survives switching to a second Program. */
    private volatile ghidrassist.hardware.HardwareFirmwareComparison.Snapshot
        firmwareComparisonBaseline;
    private volatile String firmwareComparisonUnavailable=
        "Run Analyze with the explicit MC68332 profile first.";

    /** Explicit device selection; invokes the existing Swing selection listeners. */
    public void automationSelectProfile(String profile) {
        if (!SwingUtilities.isEventDispatchThread()) throw new IllegalStateException("EDT required");
        int index;
        if ("CPU32_SURVEY".equals(profile)) index=0;
        else if ("MC68332_USER_SELECTED".equals(profile)) index=1;
        else throw new IllegalArgumentException("Unknown or non-explicit hardware profile");
        if (selection.getSelectedIndex()!=index) selection.setSelectedIndex(index);
    }

    /** Invokes the same action as the visible button; never bypasses UI validation. */
    /** Request cancellation through the exact visible button action. */
    /** Select a visible row of the existing MMIO explorer (zero-based), no DB edits. */
    public com.google.gson.JsonObject automationSelectTableRow(String tableId,int rowIndex) {
        if (!SwingUtilities.isEventDispatchThread()) throw new IllegalStateException("EDT required");
        if (!"hardware.mmio".equals(tableId))
            throw new IllegalArgumentException("Unknown table");
        if (!currentScan() || latestMarkdown==null)
            throw new IllegalStateException("Hardware evidence missing or stale; rerun Analyze");
        if (automationMmioDialog==null || !automationMmioDialog.isDisplayable())
            showMmioExplorer();
        if (automationMmioTable==null || automationMmioVisible==null ||
                rowIndex<0 || rowIndex>=automationMmioVisible.size())
            throw new IllegalArgumentException("Invalid visible MMIO row");
        automationMmioTable.setRowSelectionInterval(rowIndex,rowIndex);
        automationMmioTable.scrollRectToVisible(automationMmioTable.getCellRect(rowIndex,0,true));
        var selected=automationMmioVisible.get(rowIndex);
        com.google.gson.JsonObject answer=new com.google.gson.JsonObject();
        answer.addProperty("table","hardware.mmio");
        answer.addProperty("row",rowIndex);
        answer.addProperty("total_visible",automationMmioVisible.size());
        answer.addProperty("pc",selected.pcHex());
        answer.addProperty("revision",latestRevision.toString());
        answer.addProperty("selected",automationMmioTable.getSelectedRow()==rowIndex);
        return answer;
    }

    public com.google.gson.JsonObject automationCancel() {
        if (!SwingUtilities.isEventDispatchThread()) throw new IllegalStateException("EDT required");
        if (activeMonitor==null || !cancelScan.isEnabled())
            throw new IllegalStateException("No cancellable Analyze task");
        cancelScan.doClick();
        com.google.gson.JsonObject result=new com.google.gson.JsonObject();
        result.addProperty("requested",true);
        result.addProperty("state","CANCELLATION_REQUESTED");
        return result;
    }

    /** Return a revision-bound, size-limited page; no file-system side effects. */
    /**
     * GA-12: one Swing-EDT-consistent fingerprint of ALL three published
     * hardware report formats. Clients can compare this before/after a
     * multi-request export; no Ghidra Program lock or Apply is acquired.
     */
    public com.google.gson.JsonObject automationReportManifest() {
        if (!SwingUtilities.isEventDispatchThread())
            throw new IllegalStateException("EDT required");
        if (!currentScan() || latestMarkdown==null ||
                latestConfigCsv==null || latestNameCsv==null)
            throw new IllegalStateException(
                "Complete hardware report set not ready; rerun Analyze");
        final ghidrassist.hardware.HardwareAnalysisRevision captured=latestRevision;
        final Program source=latestProgram;
        final long epoch=latestJointStageEpoch;
        final java.util.Map<String,String> generations=latestReportGenerations;
        final String analysisGeneration=latestAnalysisGeneration;
        if(analysisGeneration==null || analysisGeneration.isBlank())
            throw new IllegalStateException("Completed Analyze generation missing");
        com.google.gson.JsonObject formats=new com.google.gson.JsonObject();
        java.util.Map<String,String> contents=java.util.Map.of(
            "markdown",latestMarkdown,
            "config_csv",latestConfigCsv,
            "names_csv",latestNameCsv);
        for(String format:new String[]{"markdown","config_csv","names_csv"}) {
            String generation=generations.get(format);
            String content=contents.get(format);
            if(generation==null || content==null)
                throw new IllegalStateException("Incomplete report generation");
            com.google.gson.JsonObject item=new com.google.gson.JsonObject();
            item.addProperty("generation",generation);
            item.addProperty("total_characters",content.length());
            item.addProperty("sha256_utf8",
                ghidrassist.hardware.HardwareDurableStageStore.hash(content));
            formats.add(format,item);
        }
        com.google.gson.JsonObject response=new com.google.gson.JsonObject();
        response.addProperty("schema",1);
        response.addProperty("kind","ghidrassist-hardware-report-set-manifest");
        response.addProperty("revision",captured.toString());
        response.addProperty("program_revision",captured.modificationNumber());
        response.addProperty("analysis_generation",analysisGeneration);
        response.addProperty("stage_epoch",epoch);
        response.addProperty("program_path",source.getDomainFile()==null?
            "UNKNOWN":source.getDomainFile().getPathname());
        response.addProperty("import_sha256",captured.sourceSha256()==null?
            "UNKNOWN":captured.sourceSha256());
        response.addProperty("profile",
            latestConcrete?"MC68332_USER_SELECTED":"CPU32_SURVEY");
        response.addProperty("scope",
            "STATIC EVIDENCE ONLY; NO EXECUTION OR PHYSICAL MAPPING");
        response.add("formats",formats);
        if(!currentScan() || latestRevision!=captured ||
                latestProgram!=source || latestJointStageEpoch!=epoch ||
                !latestReportGenerations.equals(generations) ||
                !analysisGeneration.equals(latestAnalysisGeneration))
            throw new IllegalStateException(
                "Program, stage or report data changed while generating manifest");
        return response;
    }

    public com.google.gson.JsonObject automationReport(
            String format,int offset,int limit,String expectedRevision,
            String expectedGeneration) {
        if (!SwingUtilities.isEventDispatchThread())
            throw new IllegalStateException("EDT required");
        if (offset<0 || limit<1 || limit>8192)
            throw new IllegalArgumentException("Invalid report pagination");
        if (!currentScan() || latestMarkdown==null)
            throw new IllegalStateException("Hardware evidence missing or stale; rerun Analyze");
        String content=switch(format) {
            case "markdown" -> latestMarkdown;
            case "config_csv" -> latestConfigCsv;
            case "names_csv" -> latestNameCsv;
            default -> throw new IllegalArgumentException("Unknown report format");
        };
        if (content==null) throw new IllegalStateException("Requested report unavailable");
        String revision=latestRevision.toString();
        String generation=latestReportGenerations.get(format);
        if(generation==null || generation.isBlank())
            throw new IllegalStateException("Report generation not retained");
        if(expectedRevision!=null && !expectedRevision.equals(revision))
            throw new IllegalStateException("STALE_REVISION: report revision changed");
        if(expectedGeneration!=null && !expectedGeneration.equals(generation))
            throw new IllegalStateException("STALE_GENERATION: report rerun or format changed");
        if(offset>0 && (expectedRevision==null || expectedGeneration==null))
            throw new IllegalArgumentException(
                "Subsequent report page requires revision and generation");
        var page=ghidrassist.hardware.HardwareReportPagination.slice(
            content,offset,limit);
        com.google.gson.JsonObject answer=new com.google.gson.JsonObject();
        answer.addProperty("format",format);
        answer.addProperty("revision",revision);
        // The legacy revision string is an opaque per-capture object token.
        // A stable numeric Ghidra modification counter is a separate fact.
        answer.addProperty("program_revision",latestRevision.modificationNumber());
        answer.addProperty("generation",generation);
        answer.addProperty("stage_epoch",latestJointStageEpoch);
        answer.addProperty("import_sha256",
            latestRevision.sourceSha256()==null?"UNKNOWN":latestRevision.sourceSha256());
        answer.addProperty("profile",latestConcrete?"MC68332_USER_SELECTED":"CPU32_SURVEY");
        answer.addProperty("program_path",latestProgram.getDomainFile()==null?
            "UNKNOWN":latestProgram.getDomainFile().getPathname());
        answer.addProperty("total_characters",content.length());
        answer.addProperty("offset",offset);
        answer.addProperty("limit",limit);
        answer.addProperty("text",page.text());
        answer.addProperty("returned_characters",page.text().length());
        answer.addProperty("next_offset",page.nextOffset());
        answer.addProperty("more",page.hasMore());
        answer.addProperty("scope","STATIC EVIDENCE ONLY; NO EXECUTION OR PHYSICAL MAPPING");
        if (!currentScan() || !revision.equals(latestRevision.toString()) ||
                !generation.equals(latestReportGenerations.get(format)))
            throw new IllegalStateException("STALE_REVISION: report changed while reading");
        return answer;
    }

    /** Legacy internal callers may request only the first page without a cursor. */
    public com.google.gson.JsonObject automationReport(String format,int offset,int limit){
        return automationReport(format,offset,limit,null,null);
    }

    /**
     * Read-only, bounded, revision-bound source inventory from the COMPLETED
     * in-memory Analyze result. A restored durable Markdown report intentionally
     * lacks this source inventory; never parse/reconstruct or pretend complete.
     */
    public com.google.gson.JsonObject automationJointSourcePage(
            int offset,int limit,Long expectedRevision,String expectedGeneration) {
        if(!SwingUtilities.isEventDispatchThread())
            throw new IllegalStateException("EDT required");
        if(offset<0 || limit<1 ||
                limit>ghidrassist.hardware.HardwareResetIndirectVbrCorrelation.MAX_DISPLAY)
            throw new IllegalArgumentException("Invalid joint-source page bounds");
        if(!currentScan() || latestMarkdown==null)
            throw new IllegalStateException("STALE_REVISION: rerun Hardware Analyze");
        if(!latestConcrete)
            throw new IllegalStateException("Explicit MC68332 profile required");
        if(latestJointInventory==null || latestJointGeneration==null)
            throw new IllegalStateException(
                "SOURCE_INVENTORY_NOT_RETAINED: clear checkpoint and rerun Analyze");
        if(!latestJointInventory.sourceBound())
            throw new IllegalStateException(
                "SOURCE_INVENTORY_NOT_SOURCE_BOUND: rerun Hardware Analyze");
        if(!ghidrassist.hardware.HardwareFlowStageCache.sourcePageEpochCurrent(
                latestProgram,latestJointStageEpoch))
            throw new IllegalStateException("STALE_SOURCE_GENERATION");
        long revision=latestRevision.modificationNumber();
        if(expectedRevision!=null && expectedRevision.longValue()!=revision)
            throw new IllegalStateException("STALE_REVISION");
        if(expectedGeneration!=null &&
                !latestJointGeneration.equals(expectedGeneration))
            throw new IllegalStateException("STALE_SOURCE_GENERATION");
        if(offset>0 && (expectedRevision==null || expectedGeneration==null ||
                expectedGeneration.isBlank()))
            throw new IllegalArgumentException(
                "Subsequent source page requires revision and generation");
        var page=latestJointInventory.sourceBoundPage(offset,limit);
        com.google.gson.JsonObject answer=new com.google.gson.JsonObject();
        answer.addProperty("schema",1);
        answer.addProperty("revision",revision);
        answer.addProperty("generation",latestJointGeneration);
        answer.addProperty("stage_epoch",latestJointStageEpoch);
        answer.addProperty("import_sha256",
            latestRevision.sourceSha256()==null?"UNKNOWN":latestRevision.sourceSha256());
        answer.addProperty("profile","MC68332_USER_SELECTED");
        answer.addProperty("source_bound",true);
        answer.addProperty("offset",page.pageOffset());
        answer.addProperty("limit",page.pageLimit());
        answer.addProperty("next_offset",page.nextOffset());
        answer.addProperty("has_more",page.hasMore());
        answer.addProperty("total_pairs",page.colocatedPairs());
        answer.addProperty("displayed",page.rows().size());
        answer.addProperty("indirect_sources",page.indirectSources());
        answer.addProperty("movec_sources",page.vbrSources());
        answer.addProperty("omitted_indirect",page.omittedIndirect());
        answer.addProperty("omitted_movec",page.omittedVbr());
        answer.addProperty("reset_root_recognized",page.resetRootRecognized());
        answer.addProperty("reset_graph_incomplete",page.resetGraphIncomplete());
        // Retained source coverage also accounts for JSR-only and
        // MOVEC-only functions omitted by the pair-only display.
        // No unmatched site is evidence of absent hardware behavior.
        var coverage=ghidrassist.hardware.HardwareResetIndirectVbrCorrelation
            .coverage(latestJointInventory);
        answer.addProperty("functions_with_both_sources",coverage.functionsWithBoth());
        answer.addProperty("indirect_only_functions",coverage.indirectOnlyFunctions());
        answer.addProperty("movec_only_functions",coverage.vbrOnlyFunctions());
        answer.addProperty("indirect_only_sites",coverage.indirectOnlySites());
        answer.addProperty("movec_only_sites",coverage.vbrOnlySites());
        answer.addProperty("reset_visited_functions_with_both",
            coverage.resetVisitedFunctionsWithBoth());
        answer.addProperty("coverage_incomplete",coverage.inventoryIncomplete());
        answer.addProperty("observed_inventory_incomplete",
            page.omittedIndirect()>0 || page.omittedVbr()>0 ||
            page.resetGraphIncomplete() || !page.resetRootRecognized());
        answer.add("rows",new com.google.gson.Gson().toJsonTree(page.rows()));
        answer.addProperty("scope",
            "BOUNDED STATIC SOURCE PAIRS ONLY; NOT EXECUTION, MM/VBR/ISR OR APPLY");
        if(!currentScan() || latestJointInventory==null ||
                !latestJointInventory.sourceBound() ||
                !ghidrassist.hardware.HardwareFlowStageCache.sourcePageEpochCurrent(
                    latestProgram,latestJointStageEpoch) ||
                !latestJointGeneration.equals(answer.get("generation").getAsString()))
            throw new IllegalStateException("STALE_REVISION");
        return answer;
    }

    public void automationAnalyze() {
        if (!javax.swing.SwingUtilities.isEventDispatchThread()) throw new IllegalStateException("EDT required");
        if (!run.isEnabled()) throw new IllegalStateException("Analyze disabled");
        run.doClick();
    }

    /**
     * Read-only proposal review. Never calls Apply or opens a modal confirmation.
     * Concrete MCU profile and matching program revision are mandatory.
     */
    public com.google.gson.JsonObject automationReviewPreview(
            int offset,int limit,Long expectedProgramRevision,
            String expectedGeneration) {
        if(!SwingUtilities.isEventDispatchThread())
            throw new IllegalStateException("EDT required");
        if(offset<0 || limit<1 || limit>100)
            throw new IllegalArgumentException("Invalid pagination");
        Program program=plugin.getCurrentProgram();
        if(program==null || !currentScan() || latestMarkdown==null)
            throw new IllegalStateException("Hardware review is stale; rerun Analyze");
        if(!latestConcrete)
            throw new IllegalStateException(
                "Explicit MC68332 profile required for Review");
        final ghidrassist.hardware.HardwareAnalysisRevision captured=latestRevision;
        final String generation=latestAnalysisGeneration;
        if(captured==null || generation==null || generation.isBlank())
            throw new IllegalStateException("Completed Analyze generation missing");
        long programRevision=captured.modificationNumber();
        if(expectedProgramRevision!=null &&
                expectedProgramRevision.longValue()!=programRevision)
            throw new IllegalStateException(
                "STALE_REVISION: Review preview Program revision changed");
        if(expectedGeneration!=null &&
                !generation.equals(expectedGeneration))
            throw new IllegalStateException(
                "STALE_GENERATION: Review preview Analyze rerun");
        if(offset>0 && (expectedProgramRevision==null ||
                expectedGeneration==null))
            throw new IllegalArgumentException(
                "Subsequent Review preview page requires revision and generation");

        List<HardwareApplyPlan.Item> candidates=
            new ArrayList<>(HardwareApplyPlan.mc68332Mm1Candidates(
                0,csbarEvidence()));
        com.google.gson.JsonArray rows=new com.google.gson.JsonArray();
        for(int i=offset;i<candidates.size() && i-offset<limit;i++) {
            HardwareApplyPlan.Item item=candidates.get(i);
            HardwareApplyService.Decision decision=
                HardwareApplyService.preflight(program,item,candidates);
            com.google.gson.JsonObject row=new com.google.gson.JsonObject();
            row.addProperty("index",i);
            row.addProperty("kind",item.kind.name());
            row.addProperty("name",item.name);
            row.addProperty("location",item.location());
            row.addProperty("state",decision.state.name());
            row.addProperty("allowed",decision.allowed());
            row.addProperty("selected_by_default",decision.selectedByDefault);
            row.addProperty("description",decision.description);
            rows.add(row);
        }
        int nextOffset=offset+rows.size();
        com.google.gson.JsonObject answer=new com.google.gson.JsonObject();
        answer.addProperty("scope",
            "MC68332 EXPLICIT PROFILE; PREVIEW ONLY; NO DB EDITS");
        answer.addProperty("revision",captured.toString());
        answer.addProperty("program_revision",programRevision);
        answer.addProperty("generation",generation);
        answer.addProperty("total",candidates.size());
        answer.addProperty("offset",offset);
        answer.addProperty("limit",limit);
        answer.addProperty("returned",rows.size());
        answer.addProperty("next_offset",nextOffset);
        answer.addProperty("has_more",nextOffset<candidates.size());
        answer.add("rows",rows);
        if(!currentScan() || latestRevision!=captured ||
                latestProgram!=program ||
                !generation.equals(latestAnalysisGeneration))
            throw new IllegalStateException(
                "STALE_REVISION: Review preview changed while reading");
        return answer;
    }

    /** Legacy/internal first-page callers get a fresh generation receipt. */
    public com.google.gson.JsonObject automationReviewPreview(
            int offset,int limit) {
        return automationReviewPreview(offset,limit,null,null);
    }

    // One-use, exact-revision approval. Never persist an approval across a scan.
    private String automationApprovalToken;
    private Program automationApprovalProgram;
    private long automationApprovalRevision;
    private HardwareApplyPlan.Item automationApprovalItem;
    private boolean automationApprovalCopy;
    private Program automationUndoProgram;
    private long automationUndoRevision = -1;
    private boolean automationUndoCopy;

    // Explicit Automation Apply/Undo invalidates the scan cursor even when
    // Ghidra's later Undo/Redo happens to restore identical program bytes or
    // a matching modification counter. Only a NEW Analyze may issue tokens.
    private void retirePublishedHardwarePages() {
        latestReportGenerations=java.util.Map.of();
        latestAnalysisGeneration=null;
        latestJointGeneration=null;
        latestJointInventory=null;
        latestJointStageEpoch=-1;
    }

    /** Prepare ONE non-speculative memory row, without a database edit. */
    public com.google.gson.JsonObject automationApplyPrepare(int index) {
        return automationPrepare(index,false);
    }
    public com.google.gson.JsonObject automationReviewPrepare(int index) {
        return automationPrepare(index,true);
    }
    private com.google.gson.JsonObject automationPrepare(int index,boolean copy) {
        if (!SwingUtilities.isEventDispatchThread()) throw new IllegalStateException("EDT required");
        automationApprovalToken=null;
        if (automationUndoProgram!=null)
            throw new IllegalStateException("Prior synthetic Apply must be undone or inspected before another");
        Program program=plugin.getCurrentProgram();
        if(copy) ghidrassist.automation.AutomationWritePolicy.requireReviewCopy(program,plugin.getTool().getProject());
        else ghidrassist.automation.AutomationWritePolicy.requireSyntheticSafe(
            program,plugin.getTool().getProject());
        if (!currentScan() || latestMarkdown==null || !latestConcrete)
            throw new IllegalStateException("Fresh explicit MC68332 analysis required");
        List<HardwareApplyPlan.Item> items=
            HardwareApplyPlan.mc68332Mm1Candidates(0,csbarEvidence());
        if(index<0 || index>=items.size())throw new IllegalArgumentException("Invalid proposal index");
        HardwareApplyPlan.Item item=items.get(index);
        HardwareApplyService.Decision decision=HardwareApplyService.preflight(program,item,items);
        if(item.kind!=HardwareApplyPlan.Kind.MEMORY ||
                decision.state!=HardwareApplyService.State.READY ||
                !decision.selectedByDefault || item.name.startsWith("CS") ||
                item.name.contains("CANDIDATE"))
            throw new IllegalStateException("Only default-safe mapped module memory proposals are permitted");
        automationApprovalCopy=copy;
        automationApprovalProgram=program;
        automationApprovalRevision=program.getModificationNumber();
        automationApprovalItem=item;
        automationApprovalToken=java.util.UUID.randomUUID().toString();
        com.google.gson.JsonObject response=new com.google.gson.JsonObject();
        response.addProperty("token",automationApprovalToken);
        response.addProperty("index",index);
        response.addProperty("name",item.name);
        response.addProperty("location",item.location());
        response.addProperty("kind",item.kind.name());
        response.addProperty("preflight_state",decision.state.name());
        response.addProperty("preflight_description",decision.description);
        response.addProperty("proposal_details",item.details);
        response.addProperty("planned_changes",1);
        response.addProperty("applied",false);
        response.addProperty("scope",copy ? "EXPLICIT WORKING COPY; SINGLE SAFE MEMORY ITEM; ONE USE" :
            "SYNTHETIC FIXTURE; SINGLE SAFE MEMORY ITEM; ONE USE");
        response.addProperty("revision",automationApprovalRevision);
        response.addProperty("project_program_path",program.getDomainFile().getPathname());
        response.addProperty("source_sha256",program.getExecutableSHA256());
        return response;
    }

    /** Commit a prepared single item and make exactly that transaction undoable. */
    public com.google.gson.JsonObject automationApplyCommit(String token,String expectedName) throws Exception {
        return automationCommit(token,expectedName,false);
    }
    public com.google.gson.JsonObject automationReviewCommit(String token,String expectedName) throws Exception {
        return automationCommit(token,expectedName,true);
    }
    private com.google.gson.JsonObject automationCommit(String token,String expectedName,boolean copy) throws Exception {
        if (!SwingUtilities.isEventDispatchThread()) throw new IllegalStateException("EDT required");
        String issued=automationApprovalToken;
        automationApprovalToken=null; // consume even for failed/mismatched attempts
        if(issued==null || automationApprovalCopy!=copy || token==null || !issued.equals(token) ||
                expectedName==null || automationApprovalItem==null ||
                !expectedName.equals(automationApprovalItem.name))
            throw new IllegalStateException("Missing, consumed or mismatched approval token");
        Program program=plugin.getCurrentProgram();
        if(copy) ghidrassist.automation.AutomationWritePolicy.requireReviewCopy(program,plugin.getTool().getProject());
        else ghidrassist.automation.AutomationWritePolicy.requireSyntheticSafe(
            program,plugin.getTool().getProject());
        if(program!=automationApprovalProgram || !currentScan() ||
                program.getModificationNumber()!=automationApprovalRevision)
            throw new IllegalStateException("Program or analysis changed after approval");
        List<HardwareApplyPlan.Item> current=
            HardwareApplyPlan.mc68332Mm1Candidates(0,csbarEvidence());
        HardwareApplyPlan.Item item=automationApprovalItem;
        HardwareApplyService.Decision recheck=HardwareApplyService.preflight(program,item,current);
        if(item.kind!=HardwareApplyPlan.Kind.MEMORY ||
                recheck.state!=HardwareApplyService.State.READY ||
                !recheck.selectedByDefault || item.name.startsWith("CS") ||
                item.name.contains("CANDIDATE"))
            throw new IllegalStateException("Prepared item no longer preflight-safe");
        HardwareApplyService.Outcome outcome=HardwareApplyService.apply(program,List.of(item));
        if(outcome.changed!=1 || outcome.skipped!=0)
            throw new IllegalStateException("Unexpected Apply outcome; inspect Ghidra Undo before retry");
        automationUndoCopy=copy;
        automationUndoProgram=program;
        automationUndoRevision=program.getModificationNumber();
        retirePublishedHardwarePages();
        com.google.gson.JsonObject result=new com.google.gson.JsonObject();
        result.addProperty("changed",outcome.changed);
        result.addProperty("skipped",outcome.skipped);
        result.addProperty("name",item.name);
        result.addProperty("location",item.location());
        result.addProperty("source_sha256",program.getExecutableSHA256());
        result.addProperty("revision_before",automationApprovalRevision);
        result.addProperty("revision_after",automationUndoRevision);
        result.addProperty("preflight_description",recheck.description);
        result.addProperty("scope",copy ? "EXPLICIT WORKING COPY" : "SYNTHETIC FIXTURE");
        result.addProperty("undo_available",program.canUndo());
        return result;
    }

    /** Undo only our last Apply, and never if another edit intervened. */
    public com.google.gson.JsonObject automationApplyUndo() throws Exception {
        return automationUndo(false);
    }
    public com.google.gson.JsonObject automationReviewUndo() throws Exception {
        return automationUndo(true);
    }
    private com.google.gson.JsonObject automationUndo(boolean copy) throws Exception {
        if (!SwingUtilities.isEventDispatchThread()) throw new IllegalStateException("EDT required");
        Program program=plugin.getCurrentProgram();
        if(copy) ghidrassist.automation.AutomationWritePolicy.requireReviewCopy(program,plugin.getTool().getProject());
        else ghidrassist.automation.AutomationWritePolicy.requireSyntheticSafe(
            program,plugin.getTool().getProject());
        if(automationUndoCopy!=copy || program!=automationUndoProgram ||
                program.getModificationNumber()!=automationUndoRevision ||
                !program.canUndo())
            throw new IllegalStateException("Our Apply is not the most recent undoable edit");
        long priorRevision=automationUndoRevision;
        automationUndoProgram=null;automationUndoRevision=-1;automationUndoCopy=false; // one-shot
        program.undo();
        retirePublishedHardwarePages();
        com.google.gson.JsonObject result=new com.google.gson.JsonObject();
        result.addProperty("undone",true);
        result.addProperty("program",program.getName());
        result.addProperty("project_program_path",program.getDomainFile().getPathname());
        result.addProperty("source_sha256",program.getExecutableSHA256());
        result.addProperty("revision_before",priorRevision);
        result.addProperty("revision_after",program.getModificationNumber());
        return result;
    }

    /** A bounded, revision-checked snapshot of the same sites as MMIO Explorer. */
    public com.google.gson.JsonObject automationMmioRows(
            String filter,int offset,int limit,Long expectedProgramRevision,
            String expectedGeneration,String expectedFilter) {
        if(!SwingUtilities.isEventDispatchThread())
            throw new IllegalStateException("EDT required");
        if(offset<0 || limit<1 || limit>200)
            throw new IllegalArgumentException("Invalid pagination");
        if(!currentScan() || latestMarkdown==null)
            throw new IllegalStateException(
                "Hardware evidence is missing or stale; run Analyze");
        final ghidrassist.hardware.HardwareAnalysisRevision captured=latestRevision;
        final Program program=latestProgram;
        final String generation=latestAnalysisGeneration;
        if(captured==null || generation==null || generation.isBlank())
            throw new IllegalStateException("Completed Analyze generation missing");
        long programRevision=captured.modificationNumber();
        String canonicalFilter=filter==null?"":
            filter.strip().toLowerCase(java.util.Locale.ROOT);
        if(canonicalFilter.length()>256)
            throw new IllegalArgumentException(
                "MMIO filter exceeds 256 characters");
        if(expectedProgramRevision!=null &&
                expectedProgramRevision.longValue()!=programRevision)
            throw new IllegalStateException(
                "STALE_REVISION: MMIO page Program revision changed");
        if(expectedGeneration!=null &&
                !generation.equals(expectedGeneration))
            throw new IllegalStateException(
                "STALE_GENERATION: MMIO Analyze rerun");
        if(expectedFilter!=null &&
                !canonicalFilter.equals(expectedFilter))
            throw new IllegalStateException(
                "STALE_FILTER: MMIO filter changed between pages");
        if(offset>0 && (expectedProgramRevision==null ||
                expectedGeneration==null || expectedFilter==null))
            throw new IllegalArgumentException(
                "Subsequent MMIO page requires revision, generation and filter");

        List<ghidrassist.hardware.HardwareMmioExplorer.Observation> raw=
            new ArrayList<>();
        for(HardwareInventoryService.Site site:latestSites)
            raw.add(new ghidrassist.hardware.HardwareMmioExplorer.Observation(
                site.pc.getOffset(),site.registerAddress,site.register,
                site.function,site.asm,site.write,site.literal));
        var rows=ghidrassist.hardware.HardwareMmioExplorer.rows(
            raw,latestConcrete);
        var page=ghidrassist.hardware.HardwareMmioExplorer.page(
            rows,canonicalFilter,offset,limit);
        com.google.gson.JsonArray entries=new com.google.gson.JsonArray();
        for(var row:page.rows()) {
            com.google.gson.JsonObject item=new com.google.gson.JsonObject();
            item.addProperty("pc",row.pcHex());
            item.addProperty("register",row.register());
            item.addProperty("address",row.addressHex());
            item.addProperty("access",row.access());
            item.addProperty("value",row.value());
            item.addProperty("evidence",row.evidence());
            item.addProperty("function",row.function());
            item.addProperty("instruction",row.instruction());
            item.addProperty("scope",row.deviceScope());
            entries.add(item);
        }
        int nextOffset=page.offset()+entries.size();
        com.google.gson.JsonObject result=new com.google.gson.JsonObject();
        result.addProperty("revision",captured.toString());
        result.addProperty("program_revision",programRevision);
        result.addProperty("generation",generation);
        result.addProperty("filter",canonicalFilter);
        result.addProperty("total",page.total());
        result.addProperty("offset",page.offset());
        result.addProperty("limit",page.limit());
        result.addProperty("returned",entries.size());
        result.addProperty("next_offset",nextOffset);
        result.addProperty("has_more",nextOffset<page.total());
        result.add("rows",entries);
        if(!currentScan() || latestRevision!=captured ||
                latestProgram!=program ||
                !generation.equals(latestAnalysisGeneration))
            throw new IllegalStateException(
                "STALE_REVISION: MMIO page changed while reading");
        return result;
    }

    /** Legacy/internal first-page callers get a fresh generation receipt. */
    public com.google.gson.JsonObject automationMmioRows(
            String filter,int offset,int limit) {
        return automationMmioRows(filter,offset,limit,null,null,null);
    }

    public com.google.gson.JsonObject automationTask() {
        if (!SwingUtilities.isEventDispatchThread()) throw new IllegalStateException("EDT required");
        com.google.gson.JsonObject result=new com.google.gson.JsonObject();
        result.addProperty("state",activeMonitor!=null ? "RUNNING" :
            currentScan() && latestMarkdown!=null ? "COMPLETED" : "NOT_READY");
        result.addProperty("status",status.getText());
        result.addProperty("site_count",currentScan() && latestMarkdown!=null ?
            latestSites.size() : 0);
        return result;
    }

    public com.google.gson.JsonObject automationSnapshot() {
        if (!javax.swing.SwingUtilities.isEventDispatchThread()) throw new IllegalStateException("EDT required");
        com.google.gson.JsonObject result = new com.google.gson.JsonObject();
        result.addProperty("status", status.getText());
        result.addProperty("profile", String.valueOf(selection.getSelectedItem()));
        for (JButton button : new JButton[]{run,cancelScan,approve,exploreMmio}) {
            com.google.gson.JsonObject state = new com.google.gson.JsonObject();
            state.addProperty("enabled",button.isEnabled());
            state.addProperty("visible",button.isVisible());
            result.add(button.getName(),state);
        }
        return result;
    }

    public HardwareAnalysisTab(GhidrAssistPlugin plugin){
        super(new BorderLayout(5,5));
        this.plugin=plugin;
        // Stable automation IDs; independent of button captions and layout.
        selection.setName("hardware.profile");
        run.setName("hardware.analyze");
        cancelScan.setName("hardware.cancel");
        approve.setName("hardware.review");
        exploreMmio.setName("hardware.mmio");
        setCompareBaseline.setName("hardware.compare.baseline");
        exportCompareSnapshot.setName("hardware.compare.snapshot.export");
        loadCompareBaseline.setName("hardware.compare.snapshot.load");
        compareSnapshotFiles.setName("hardware.compare.snapshot.files");
        compareFirmware.setName("hardware.compare.current");
        reportSearch.setName("hardware.search");
        status.setName("hardware.status");
        overview.setName("hardware.overview");
        report.setName("hardware.evidence");
        // Two compact rows remain usable in narrow docked Ghidra windows.
        JPanel controls=new JPanel(new BorderLayout(0,2));
        JPanel profileRow=new JPanel(new FlowLayout(FlowLayout.LEFT,5,1));
        profileRow.add(new JLabel("Profile:"));
        profileRow.add(selection);
        profileRow.add(reviewNames);
        profileRow.add(reviewVariables);
        profileRow.add(renameAudit);
        profileRow.add(previewProfile);
        profileRow.add(exportConfigCsv);
        JPanel actionRow=new JPanel(new FlowLayout(FlowLayout.LEFT,5,1));
        actionRow.add(run);
        actionRow.add(cancelScan);
        actionRow.add(approve);
        actionRow.add(exploreMmio);
        actionRow.add(setCompareBaseline);
        actionRow.add(exportCompareSnapshot);
        actionRow.add(loadCompareBaseline);
        actionRow.add(compareSnapshotFiles);
        actionRow.add(compareFirmware);
        actionRow.add(export);
        actionRow.add(namePreview);
        controls.add(profileRow,BorderLayout.NORTH);
        controls.add(actionRow,BorderLayout.CENTER);
        JPanel searchRow=new JPanel(new FlowLayout(FlowLayout.LEFT,5,1));
        searchRow.add(new JLabel("Find:"));
        searchRow.add(reportSearch);
        searchRow.add(previousHit);
        searchRow.add(nextHit);
        matchCase.setToolTipText("Case-sensitive report search");
        searchRow.add(matchCase);
        searchRow.add(searchCount);
        controls.add(searchRow,BorderLayout.SOUTH);
        reportSearch.setToolTipText("Find registers, function names, addresses or values. Ctrl+F to focus.");
        reportSearch.getDocument().addDocumentListener(new DocumentListener(){
            public void insertUpdate(DocumentEvent e){updateReportSearch();}
            public void removeUpdate(DocumentEvent e){updateReportSearch();}
            public void changedUpdate(DocumentEvent e){updateReportSearch();}
        });
        reportSearch.addActionListener(e->stepReportSearch(1));
        matchCase.addActionListener(e->updateReportSearch());
        previousHit.addActionListener(e->stepReportSearch(-1));
        nextHit.addActionListener(e->stepReportSearch(1));
        reportSearch.getInputMap().put(KeyStroke.getKeyStroke(KeyEvent.VK_ENTER,InputEvent.SHIFT_DOWN_MASK),"previousHit");
        reportSearch.getActionMap().put("previousHit",new AbstractAction(){
            @Override public void actionPerformed(java.awt.event.ActionEvent e){stepReportSearch(-1);}
        });
        getInputMap(JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT)
            .put(KeyStroke.getKeyStroke(KeyEvent.VK_F,InputEvent.CTRL_DOWN_MASK),"focusReportFind");
        getActionMap().put("focusReportFind",new AbstractAction(){
            @Override public void actionPerformed(java.awt.event.ActionEvent e){
                reportSearch.requestFocusInWindow();
                reportSearch.selectAll();
            }
        });
        run.setToolTipText("Scan the currently active Ghidra program (read-only)");
        approve.setToolTipText("Review proposed memory regions/registers and apply selected items in an undoable transaction");
        export.setToolTipText("Export Hardware Evidence as Markdown for RAG");
        namePreview.setToolTipText("Export review-only hardware label suggestions as CSV");
        exportConfigCsv.setToolTipText("Source-only CFG MMIO receipts, never naming/Apply commands");
        setCompareBaseline.setToolTipText(
            "Detach this completed MC68332 source-evidence snapshot as the read-only comparison baseline");
        exportCompareSnapshot.setToolTipText(
            "Save the current detached MC68332 source-evidence snapshot with a transport checksum");
        loadCompareBaseline.setToolTipText(
            "Load a bounded, checksummed detached snapshot as comparison baseline; checksum is not authenticity");
        compareSnapshotFiles.setToolTipText(
            "Compare two local .ghfs snapshots read-only without opening or analyzing a Ghidra Program");
        compareFirmware.setToolTipText(
            "Compare the current completed MC68332 source evidence with the detached baseline; never Apply");
        setCompareBaseline.setEnabled(false);
        exportCompareSnapshot.setEnabled(false);
        loadCompareBaseline.setEnabled(true);
        compareFirmware.setEnabled(false);
        approve.setEnabled(false);
        cancelScan.setEnabled(false);
        reviewNames.setEnabled(false);
        reviewNames.setToolTipText("Review function role names and apply explicitly approved, collision-free proposals in one Undo transaction");
        export.setEnabled(false);exportConfigCsv.setEnabled(false);
        namePreview.setEnabled(false);
        exportConfigCsv.setEnabled(false);
        report.setEditable(false);
        overview.setEditable(false);
        overview.setText("Run Analyze to see a three-part, read-only summary.\n"+
            "Full source references and conditional tables appear on the Full evidence tab.");
        refreshAppearance();
        report.setToolTipText("Double-click an address or FUN_... to navigate in Ghidra Listing");
        report.addMouseListener(new MouseAdapter(){
            @Override public void mouseClicked(MouseEvent e){
                if(e.getClickCount()==2) navigateFromReport(e);
            }
        });
        report.setText(
            "Hardware Analysis (READ ONLY)\n\n"+
            "This tab scans existing Ghidra code references to candidate\n"+
            "MC68332 registers in both MM address maps.\n"+
            "The CPU32 language alone does not identify a physical MCU.\n"+
            "Reported chip-select windows are hypothetical and do not\n"+
            "authorize programming or scanning actual hardware.\n\n"+
            "After analysis, relevant evidence can be injected into AI queries.\n"+
            "Use #hardware in a query to request evidence explicitly.\n"+
            "No API credits or network are needed for this analysis.");
        add(controls,BorderLayout.NORTH);
        reportTabs.addTab("Overview",new JScrollPane(overview));
        reportTabs.addTab("Full evidence",new JScrollPane(report));
        reportTabs.setSelectedIndex(0);
        add(reportTabs,BorderLayout.CENTER);
        status.setBorder(BorderFactory.createEmptyBorder(4,8,5,8));
        add(status,BorderLayout.SOUTH);
        run.addActionListener(e->startScan());
        cancelScan.addActionListener(e->{
            ghidra.util.task.TaskMonitorAdapter m=activeMonitor;
            if(m!=null){
                m.cancel();
                cancelScan.setEnabled(false);
                status.setText("Cancellation requested; completed CFG checkpoint may be reused.");
            }
        });
        export.addActionListener(e->exportMarkdown());
        namePreview.addActionListener(e->exportNamingPreview());
        exportConfigCsv.addActionListener(e->exportConfigurationEvidence());
        approve.addActionListener(e->reviewHardwareChanges());
        exploreMmio.addActionListener(e->showMmioExplorer());
        reviewNames.addActionListener(e->reviewFunctionNames());
        reviewVariables.addActionListener(e->reviewTypedPointerVariables());
        renameAudit.addActionListener(e->exportPersistedNameAudit());
        previewProfile.addActionListener(e->previewExternalProfile());
        setCompareBaseline.addActionListener(e->setFirmwareComparisonBaseline());
        exportCompareSnapshot.addActionListener(e->exportFirmwareComparisonSnapshot());
        loadCompareBaseline.addActionListener(e->loadFirmwareComparisonBaseline());
        compareSnapshotFiles.addActionListener(e->compareFirmwareSnapshotFiles());
        compareFirmware.addActionListener(e->compareFirmwareToBaseline());
        selection.addActionListener(e->{
            if(latestRevision!=null && !currentScan())
                discardStale("MCU profile selection changed; previous evidence invalidated.");
        });
    }

    /**
     * Preview only. This input is never converted to a Ghidra Register,
     * HardwareProfiles.Profile or Review/Apply item.
     */
    private void previewExternalProfile(){
        JFileChooser chooser=new JFileChooser();
        chooser.setDialogTitle("Preview external MCU profile manifest — no import");
        chooser.setFileFilter(new FileNameExtensionFilter("Profile manifest (*.tsv)","tsv"));
        if(chooser.showOpenDialog(this)!=JFileChooser.APPROVE_OPTION)return;
        File file=chooser.getSelectedFile();
        try{
            if(!file.isFile() || Files.size(file.toPath())>
                    ghidrassist.hardware.HardwareProfileManifestPreview.MAX_BYTES)
                throw new IllegalArgumentException("Profile must be a local TSV file no larger than 1 MiB");
            String data=Files.readString(file.toPath(),StandardCharsets.UTF_8);
            var result=ghidrassist.hardware.HardwareProfileManifestPreview.parse(data);
            JTextArea preview=new JTextArea(result.report(),22,91);
            preview.setEditable(false);
            preview.setCaretPosition(0);
            int selected=JOptionPane.showOptionDialog(this,
                new JScrollPane(preview),
                "Structural preview ONLY — no MCU profile imported",
                JOptionPane.DEFAULT_OPTION,JOptionPane.INFORMATION_MESSAGE,
                null,new Object[]{"Close preview","Compare with another..."},
                "Close preview");
            if(selected==1){
                JFileChooser otherChooser=new JFileChooser();
                otherChooser.setDialogTitle(
                    "Compare second untrusted MCU profile manifest — no import");
                otherChooser.setFileFilter(new FileNameExtensionFilter(
                    "Profile manifest (*.tsv)","tsv"));
                if(otherChooser.showOpenDialog(this)==JFileChooser.APPROVE_OPTION){
                    File other=otherChooser.getSelectedFile();
                    if(!other.isFile() || Files.size(other.toPath())>
                            ghidrassist.hardware.HardwareProfileManifestPreview.MAX_BYTES)
                        throw new IllegalArgumentException(
                            "Second profile must be a local TSV file no larger than 1 MiB");
                    String otherText=Files.readString(other.toPath(),
                        StandardCharsets.UTF_8);
                    var parsedOther=ghidrassist.hardware.HardwareProfileManifestPreview.parse(otherText);
                    var comparison=ghidrassist.hardware.HardwareProfileManifestComparison
                        .compare(result,parsedOther);
                    JTextArea differences=new JTextArea(comparison.render(),24,94);
                    differences.setEditable(false);
                    differences.setCaretPosition(0);
                    JOptionPane.showMessageDialog(this,new JScrollPane(differences),
                        "Unverified manifest differences — read-only",
                        JOptionPane.INFORMATION_MESSAGE);
                }
            }
            // An explicit local checksum check is optional. Source identity
            // claims are not silently promoted by previewing metadata.
            String claimed=result.source().claimedSha256();
            if(claimed.matches("[a-fA-F0-9]{64}") &&
                    JOptionPane.showConfirmDialog(this,
                        "Optionally verify a LOCAL PDF against the claimed SHA-256?"+
                        "\nThis does NOT verify edition, page labels or MCU identity.",
                        "Verify local document bytes",JOptionPane.YES_NO_OPTION,
                        JOptionPane.QUESTION_MESSAGE)==JOptionPane.YES_OPTION){
                JFileChooser pdfChooser=new JFileChooser();
                pdfChooser.setDialogTitle("Select local PDF for SHA-256 comparison");
                pdfChooser.setFileFilter(
                    new FileNameExtensionFilter("PDF document (*.pdf)","pdf"));
                if(pdfChooser.showOpenDialog(this)==JFileChooser.APPROVE_OPTION){
                    File pdf=pdfChooser.getSelectedFile();
                    try{
                        if(!pdf.isFile() || Files.size(pdf.toPath())>
                                ghidrassist.hardware.HardwareProfilePdfHashCheck.MAX_PDF_BYTES)
                            throw new IllegalArgumentException(
                                "Local PDF missing or exceeds 128 MiB");
                        ghidrassist.hardware.HardwareProfilePdfHashCheck.Result checked;
                        try(var in=Files.newInputStream(pdf.toPath())){
                            checked=ghidrassist.hardware.HardwareProfilePdfHashCheck
                                .verify(in,claimed,
                                  ghidrassist.hardware.HardwareProfilePdfHashCheck.MAX_PDF_BYTES);
                        }
                        JOptionPane.showMessageDialog(this,checked.report(),
                            "Claimed PDF checksum comparison",JOptionPane.INFORMATION_MESSAGE);
                    }catch(Exception error){
                        JOptionPane.showMessageDialog(this,
                            "Could not verify local PDF: "+error.getMessage(),
                            "PDF identity UNKNOWN",JOptionPane.WARNING_MESSAGE);
                    }
                }
            }
            status.setText("Manifest preview completed: no Ghidra changes; manual facts unverified.");
        }catch(Exception ex){
            JOptionPane.showMessageDialog(this,
                "Profile rejected (no changes):\n"+ex.getMessage(),
                "Unsafe or invalid manifest",JOptionPane.WARNING_MESSAGE);
            status.setText("Manifest rejected; current MCU profile unchanged.");
        }
    }

    /** Uses the very same saved settings as Settings > Response Appearance. */
    public void refreshAppearance(){
        String family=MarkdownHelper.getResponseFontFamily();
        int size=MarkdownHelper.getResponseFontSize();
        Font configured=new Font(family==null?Font.MONOSPACED:family,Font.PLAIN,size);
        report.setFont(configured);
        overview.setFont(configured);
    }
    private void updateReportSearch(){
        if(!reportSearch.getText().isEmpty())
            reportTabs.setSelectedIndex(1);
        reportHits.clear();
        hitIndex=-1;
        report.getHighlighter().removeAllHighlights();
        String needle=reportSearch.getText();
        String text=report.getText();
        if(needle!=null && !needle.isEmpty()){
            String haystack=matchCase.isSelected()?text:text.toLowerCase(java.util.Locale.ROOT);
            String query=matchCase.isSelected()?needle:needle.toLowerCase(java.util.Locale.ROOT);
            int at=0;
            while((at=haystack.indexOf(query,at))>=0){
                reportHits.add(new int[]{at,at+needle.length()});
                try{
                    // Avoid rendering thousands of Swing highlight shapes at once.
                    if(reportHits.size()<=2000)
                        report.getHighlighter().addHighlight(at,at+needle.length(),
                            new DefaultHighlighter.DefaultHighlightPainter(new Color(255,228,125)));
                }catch(BadLocationException ignored){}
                at+=Math.max(1,query.length());
            }
        }
        updateSearchCount();
    }
    private void updateSearchCount(){
        int total=reportHits.size();
        searchCount.setText(total==0?"0 matches":
            ((hitIndex<0?0:hitIndex+1)+" / "+total+
            (total>2000?" (first 2000 highlighted)":"")));
        previousHit.setEnabled(total>0);
        nextHit.setEnabled(total>0);
    }
    private void stepReportSearch(int delta){
        if(reportHits.isEmpty())return;
        hitIndex=Math.floorMod(hitIndex+delta,reportHits.size());
        int offset=reportHits.get(hitIndex)[0];
        report.setCaretPosition(offset);
        try{
            java.awt.geom.Rectangle2D r=report.modelToView2D(offset);
            if(r!=null)report.scrollRectToVisible(r.getBounds());
        }catch(BadLocationException ignored){}
        updateSearchCount();
    }
    private void navigateFromReport(MouseEvent event){
        int clicked=report.viewToModel2D(event.getPoint());
        if(clicked<0)return;
        String text=report.getText();
        if(clicked>=text.length())return;
        int from=text.lastIndexOf('\n',clicked)+1;
        int end=text.indexOf('\n',clicked);
        if(end<0)end=text.length();
        Matcher match=LINK_ADDRESS.matcher(text.substring(from,end));
        while(match.find()){
            if(clicked-from<match.start()||clicked-from>match.end())continue;
            Program program=plugin.getCurrentProgram();
            if(program==null || !currentScan()){
                status.setText("Program revision changed; rerun Hardware Analysis before navigating.");
                return;
            }
            try{
                long offset=Long.parseUnsignedLong(match.group(1),16);
                Address address=program.getAddressFactory().getDefaultAddressSpace()
                    .getAddress(offset);
                GoToService service=plugin.getTool().getService(GoToService.class);
                if(service==null || !service.goTo(address,program))
                    status.setText("Could not navigate to "+address+
                        ". Define memory there if the address is not mapped.");
                else status.setText("Listing: "+address);
            }catch(Exception ex){
                status.setText("Address navigation error: "+ex.getMessage());
            }
            return;
        }
    }
    /** Source hash is Ghidra's original import metadata, not edited content. */
    private static ghidrassist.hardware.HardwareAnalysisRevision revision(
            Program program,boolean concrete) {
        return ghidrassist.hardware.HardwareAnalysisRevision.capture(
            program,program.getModificationNumber(),program.getLanguageID().toString(),
            program.getExecutableSHA256(),concrete);
    }

    private boolean currentScan() {
        Program active=plugin.getCurrentProgram();
        if(active==null || latestRevision==null || latestProgram!=active ||
                latestConcrete!=(selection.getSelectedIndex()==1))return false;
        return latestJointStageEpoch>=0 &&
            ghidrassist.hardware.HardwareFlowStageCache.sourcePageEpochCurrent(
                active,latestJointStageEpoch) &&
            latestRevision.matches(active,active.getModificationNumber(),
                active.getLanguageID().toString(),active.getExecutableSHA256(),
                latestConcrete);
    }

    private void discardStale(String reason) {
        Program old=latestProgram;
        if(old!=null){
            ghidrassist.hardware.HardwareEvidenceCache.clear(old);
            ghidrassist.hardware.HardwareFlowStageCache.clear(old);
        }
        latestMarkdown=null;latestConfigCsv=null;
        latestNameCsv=null;
        latestProgram=null;
        latestRevision=null;
        latestJointInventory=null;
        latestJointGeneration=null;
        latestAnalysisGeneration=null;
        latestReportGenerations=java.util.Map.of();
        latestJointStageEpoch=-1;
        latestFunctionProposals=List.of();
        latestSites=List.of();
        latestCsbarReview=null;
        latestFirmwareSnapshot=null;
        firmwareComparisonUnavailable=
            "Current analysis became stale; rerun Analyze before comparing.";
        setCompareBaseline.setEnabled(false);
        exportCompareSnapshot.setEnabled(false);
        compareFirmware.setEnabled(false);
        approve.setEnabled(false);
        reviewNames.setEnabled(false);
        export.setEnabled(false);exportConfigCsv.setEnabled(false);
        namePreview.setEnabled(false);
        report.setText(reason+"\nNo results were published to AI/RAG. Rerun Analyze.");
        status.setText(reason);
    }

    private void setFirmwareComparisonBaseline(){
        if(!currentScan() || latestFirmwareSnapshot==null){
            String reason=firmwareComparisonUnavailable==null?
                "Run a current MC68332 Analyze before setting a baseline.":
                firmwareComparisonUnavailable;
            JOptionPane.showMessageDialog(this,reason,
                "Firmware comparison baseline",JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        firmwareComparisonBaseline=latestFirmwareSnapshot;
        compareFirmware.setEnabled(true);
        status.setText("GA-14 baseline captured: "+
            shortSha(firmwareComparisonBaseline.executableSha256())+
            " at Program revision "+firmwareComparisonBaseline.modificationNumber()+
            ". Open/analyze the second firmware to compare.");
    }

    private void exportFirmwareComparisonSnapshot(){
        if(!currentScan() || latestFirmwareSnapshot==null){
            String reason=firmwareComparisonUnavailable==null?
                "Run a current MC68332 Analyze before exporting a diff snapshot.":
                firmwareComparisonUnavailable;
            JOptionPane.showMessageDialog(this,reason,
                "Firmware snapshot export",JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        final ghidrassist.hardware.HardwareFirmwareComparison.Snapshot snapshot=
            latestFirmwareSnapshot;
        final String encoded;
        try {
            encoded=ghidrassist.hardware.HardwareFirmwareSnapshotCodec.encode(snapshot);
        } catch(IllegalArgumentException unsafe) {
            JOptionPane.showMessageDialog(this,unsafe.getMessage(),
                "Firmware snapshot export refused",JOptionPane.WARNING_MESSAGE);
            return;
        }
        JFileChooser chooser=new JFileChooser();
        chooser.setDialogTitle("Export detached firmware comparison snapshot");
        chooser.setFileFilter(new FileNameExtensionFilter(
            "GhidrAssist firmware snapshot (*.ghfs)","ghfs"));
        chooser.setSelectedFile(new File(
            "GhidrAssist_Firmware_"+shortSha(snapshot.executableSha256())+".ghfs"));
        if(chooser.showSaveDialog(this)!=JFileChooser.APPROVE_OPTION)return;
        File selected=chooser.getSelectedFile();
        String name=selected.getName();
        if(!name.toLowerCase(java.util.Locale.ROOT).endsWith(".ghfs"))
            selected=new File(selected.getParentFile(),name+".ghfs");
        ghidrassist.hardware.HardwareFirmwareSnapshotFileIO.ReplacementPermit
            replacementPermit=null;
        if(Files.exists(selected.toPath(),LinkOption.NOFOLLOW_LINKS)) {
            try {
                // Capture exact target + parent identity BEFORE asking for
                // consent. A path/inode swap after the dialog is therefore
                // refused by FileIO instead of inheriting the old YES answer.
                replacementPermit=
                    ghidrassist.hardware.HardwareFirmwareSnapshotFileIO
                        .prepareReplacement(selected.toPath());
            } catch(Exception unsafe) {
                JOptionPane.showMessageDialog(this,
                    "Cannot authorize snapshot replacement:\n"+unsafe.getMessage(),
                    "Snapshot replacement refused",JOptionPane.WARNING_MESSAGE);
                return;
            }
            if(JOptionPane.showConfirmDialog(this,
                    "Replace this exact existing snapshot?\n"+
                        selected.getAbsolutePath(),
                    "Confirm snapshot export",JOptionPane.YES_NO_OPTION)!=
                    JOptionPane.YES_OPTION)return;
        }
        if(!currentScan() || latestFirmwareSnapshot!=snapshot){
            exportCompareSnapshot.setEnabled(false);
            status.setText("Program/revision changed before snapshot export; nothing saved.");
            return;
        }
        try {
            var receipt=replacementPermit==null?
                ghidrassist.hardware.HardwareFirmwareSnapshotFileIO.save(
                    selected.toPath(),snapshot):
                ghidrassist.hardware.HardwareFirmwareSnapshotFileIO.save(
                    selected.toPath(),snapshot,replacementPermit);
            status.setText("Portable GA-14 snapshot saved: "+
                shortSha(snapshot.executableSha256())+
                "; transport "+shortSha(receipt.transportSha256())+
                ". Checksum protects transport bytes, not source authenticity.");
        } catch(Exception error) {
            JOptionPane.showMessageDialog(this,
                "Cannot save firmware snapshot:\n"+error.getMessage(),
                "Snapshot export error",JOptionPane.ERROR_MESSAGE);
        }
    }

    private File chooseFirmwareSnapshot(String title){
        JFileChooser chooser=new JFileChooser();
        chooser.setDialogTitle(title);
        chooser.setFileFilter(new FileNameExtensionFilter(
            "GhidrAssist firmware snapshot (*.ghfs)","ghfs"));
        return chooser.showOpenDialog(this)==JFileChooser.APPROVE_OPTION?
            chooser.getSelectedFile():null;
    }

    private void loadFirmwareComparisonBaseline(){
        File selected=chooseFirmwareSnapshot(
            "Load detached firmware comparison baseline");
        if(selected==null)return;
        try {
            var baseline=ghidrassist.hardware.HardwareFirmwareSnapshotFileIO
                .load(selected.toPath());
            firmwareComparisonBaseline=baseline;
            compareFirmware.setEnabled(currentScan() &&
                latestFirmwareSnapshot!=null);
            status.setText("Portable GA-14 baseline loaded: "+
                shortSha(baseline.executableSha256())+
                " at recorded Program revision "+baseline.modificationNumber()+
                ". Checksum is integrity only; evidence remains static/read-only.");
        } catch(Exception unsafe) {
            JOptionPane.showMessageDialog(this,
                "Snapshot rejected; previous baseline unchanged.\n"+unsafe.getMessage(),
                "Invalid firmware comparison snapshot",JOptionPane.WARNING_MESSAGE);
        }
    }

    private void compareFirmwareSnapshotFiles(){
        File leftFile=chooseFirmwareSnapshot(
            "Select LEFT detached firmware snapshot");
        if(leftFile==null)return;
        File rightFile=chooseFirmwareSnapshot(
            "Select RIGHT detached firmware snapshot");
        if(rightFile==null)return;

        try {
            var pair=ghidrassist.hardware.HardwareFirmwareSnapshotFileIO.compare(
                leftFile.toPath(),rightFile.toPath());
            showFirmwareComparison(pair.report(),pair.render(),
                "Offline firmware snapshot diff — .ghfs "+
                    shortSha(pair.left().transportSha256())+" → "+
                    shortSha(pair.right().transportSha256()),
                "GA-14 offline snapshot diff "+
                    shortSha(pair.left().transportSha256())+" → "+
                    shortSha(pair.right().transportSha256())+
                    "; no Ghidra Program opened or modified");
        } catch(Exception unsafe) {
            JOptionPane.showMessageDialog(this,
                "Snapshot comparison refused.\n"+unsafe.getMessage(),
                "Invalid offline firmware comparison",
                JOptionPane.WARNING_MESSAGE);
        }
    }

    private void compareFirmwareToBaseline(){
        if(firmwareComparisonBaseline==null){
            JOptionPane.showMessageDialog(this,
                "Set a comparison baseline from a completed MC68332 Analyze first.",
                "Firmware comparison",JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        if(!currentScan() || latestFirmwareSnapshot==null){
            String reason=firmwareComparisonUnavailable==null?
                "Analyze the current Program with the explicit MC68332 profile first.":
                firmwareComparisonUnavailable;
            JOptionPane.showMessageDialog(this,reason,
                "Firmware comparison",JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        final ghidrassist.hardware.HardwareFirmwareComparison.Report comparison;
        try {
            comparison=ghidrassist.hardware.HardwareFirmwareComparison.compare(
                firmwareComparisonBaseline,latestFirmwareSnapshot);
        } catch(IllegalArgumentException unsafe) {
            JOptionPane.showMessageDialog(this,unsafe.getMessage(),
                "Firmware comparison refused",JOptionPane.WARNING_MESSAGE);
            return;
        }
        showFirmwareComparison(comparison,comparison.render(),
            "Firmware source diff — "+
                shortSha(firmwareComparisonBaseline.executableSha256())+" → "+
                shortSha(latestFirmwareSnapshot.executableSha256()),
            "GA-14 read-only source diff");
    }

    private void showFirmwareComparison(
            ghidrassist.hardware.HardwareFirmwareComparison.Report comparison,
            String rendered,String title,String statusPrefix){
        JTextArea text=new JTextArea(rendered);
        text.setEditable(false);
        text.setCaretPosition(0);
        text.setLineWrap(false);
        Window owner=SwingUtilities.getWindowAncestor(this);
        JDialog dialog=new JDialog(owner,title,Dialog.ModalityType.MODELESS);
        dialog.setDefaultCloseOperation(JDialog.DISPOSE_ON_CLOSE);
        JLabel warning=new JLabel(
            "<html><b>Read-only static evidence.</b> Changed candidate words are not "+
            "proof of execution, active MM/VBR/ISR or a physical chip-select map. "+
            "Portable-file checksums, when present, protect transport integrity only.</html>");
        warning.setBorder(BorderFactory.createEmptyBorder(7,8,6,8));
        JButton close=new JButton("Close");
        close.addActionListener(e->dialog.dispose());
        JPanel footer=new JPanel(new FlowLayout(FlowLayout.RIGHT,8,4));
        footer.add(close);
        JPanel panel=new JPanel(new BorderLayout(5,5));
        panel.add(warning,BorderLayout.NORTH);
        panel.add(new JScrollPane(text),BorderLayout.CENTER);
        panel.add(footer,BorderLayout.SOUTH);
        panel.setBorder(BorderFactory.createEmptyBorder(5,5,5,5));
        dialog.setContentPane(panel);
        dialog.setMinimumSize(new Dimension(700,420));
        Dimension screen=Toolkit.getDefaultToolkit().getScreenSize();
        dialog.setSize(Math.min(1250,screen.width-70),
            Math.min(760,screen.height-90));
        dialog.setLocationRelativeTo(this);
        dialog.setResizable(true);
        dialog.setVisible(true);
        status.setText(statusPrefix+": "+
            (comparison.evidenceChanged()?
                comparison.deltas().size()+" displayed candidate delta(s).":
                "no candidate configuration delta."));
    }

    private static String shortSha(String sha){
        return sha==null?"UNKNOWN":sha.substring(0,Math.min(12,sha.length()));
    }

    private void showMmioExplorer(){
        Program program=plugin.getCurrentProgram();
        if(program==null || !currentScan() || latestMarkdown==null){
            status.setText("Program changed; rerun Analyze before opening MMIO accesses.");
            return;
        }
        List<ghidrassist.hardware.HardwareMmioExplorer.Observation> raw=new ArrayList<>();
        for(HardwareInventoryService.Site site:latestSites){
            raw.add(new ghidrassist.hardware.HardwareMmioExplorer.Observation(
                site.pc.getOffset(),site.registerAddress,site.register,site.function,
                site.asm,site.write,site.literal));
        }
        final List<ghidrassist.hardware.HardwareMmioExplorer.Row> rows=
            ghidrassist.hardware.HardwareMmioExplorer.rows(raw,latestConcrete);
        final List<ghidrassist.hardware.HardwareMmioExplorer.Row> visible=new ArrayList<>();
        DefaultTableModel model=new DefaultTableModel(
            new Object[]{"PC","Register","MMIO address","Access","Literal word",
                "Evidence quality","Function","Instruction","Profile scope"},0){
            @Override public boolean isCellEditable(int row,int column){return false;}
        };
        JTable table=new JTable(model);
        // Sort the visible table only. Always convert the selected view
        // index back to the immutable evidence row before Go To Listing.
        table.setAutoCreateRowSorter(true);
        table.setSelectionMode(javax.swing.ListSelectionModel.SINGLE_SELECTION);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        table.setRowHeight(Math.max(25,table.getFont().getSize()+8));
        int[] widths={125,120,125,150,110,350,190,350,270};
        for(int i=0;i<widths.length;i++)
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        JTextField search=new JTextField(30);
        JLabel count=new JLabel();
        Runnable refill=()->{
            visible.clear();
            model.setRowCount(0);
            for(var candidate:ghidrassist.hardware.HardwareMmioExplorer.filter(
                    rows,search.getText())){
                visible.add(candidate);
                model.addRow(new Object[]{candidate.pcHex(),candidate.register(),
                    candidate.addressHex(),candidate.access(),candidate.value(),
                    candidate.evidence(),candidate.function(),candidate.instruction(),
                    candidate.deviceScope()});
            }
            count.setText(visible.size()+" / "+rows.size()+" reference site(s)");
        };
        search.getDocument().addDocumentListener(new DocumentListener(){
            public void insertUpdate(DocumentEvent e){refill.run();}
            public void removeUpdate(DocumentEvent e){refill.run();}
            public void changedUpdate(DocumentEvent e){refill.run();}
        });
        refill.run();

        Window owner=SwingUtilities.getWindowAncestor(this);
        JDialog dialog=new JDialog(owner,"MMIO access references — read-only",
            Dialog.ModalityType.MODELESS);
        dialog.setDefaultCloseOperation(JDialog.DISPOSE_ON_CLOSE);
        JLabel explanation=new JLabel("<html>Ghidra static references, not a runtime trace. "+
            "Only literal complete word writes have a known candidate value; "+
            "CPU32 survey does not establish MC68332 identity. No project edits.</html>");
        JPanel top=new JPanel(new BorderLayout(4,4));
        explanation.setBorder(BorderFactory.createEmptyBorder(7,8,6,8));
        top.add(explanation,BorderLayout.NORTH);
        JPanel filters=new JPanel(new FlowLayout(FlowLayout.LEFT,8,3));
        filters.add(new JLabel("Filter:"));filters.add(search);filters.add(count);
        top.add(filters,BorderLayout.SOUTH);

        JButton go=new JButton("Go To Listing");
        JButton close=new JButton("Close");
        Runnable navigate=()->{
            if(!currentScan()){
                count.setText("Active program changed; rerun Analyze.");
                return;
            }
            int selected=table.getSelectedRow();
            if(selected<0){
                count.setText("Select an instruction before navigation.");
                return;
            }
            int modelRow=table.convertRowIndexToModel(selected);
            if(modelRow<0 || modelRow>=visible.size()){
                count.setText("Selection changed; select the instruction again.");
                return;
            }
            long pc=visible.get(modelRow).pc();
            try{
                Address address=program.getAddressFactory().getDefaultAddressSpace()
                    .getAddress(pc);
                GoToService service=plugin.getTool().getService(GoToService.class);
                if(service==null || !service.goTo(address,program))
                    count.setText("Cannot navigate to "+address);
                else status.setText("Listing: "+address);
            }catch(Exception ex){count.setText("Navigation error: "+ex.getMessage());}
        };
        go.addActionListener(e->navigate.run());
        close.addActionListener(e->dialog.dispose());
        table.addMouseListener(new MouseAdapter(){
            @Override public void mouseClicked(MouseEvent event){
                if(event.getClickCount()==2 && table.getSelectedRow()>=0)
                    navigate.run();
            }
        });
        JPanel footer=new JPanel(new FlowLayout(FlowLayout.RIGHT,8,4));
        footer.add(go);footer.add(close);
        JPanel panel=new JPanel(new BorderLayout(5,5));
        panel.add(top,BorderLayout.NORTH);
        panel.add(new JScrollPane(table),BorderLayout.CENTER);
        panel.add(footer,BorderLayout.SOUTH);
        panel.setBorder(BorderFactory.createEmptyBorder(5,5,5,5));
        dialog.setContentPane(panel);
        dialog.setMinimumSize(new Dimension(640,380));
        Dimension screen=Toolkit.getDefaultToolkit().getScreenSize();
        dialog.setSize(Math.min(1330,screen.width-70),
            Math.min(780,screen.height-90));
        dialog.setLocationRelativeTo(this);
        dialog.setResizable(true);
        automationMmioDialog=dialog;
        automationMmioTable=table;
        automationMmioVisible=visible;
        dialog.addWindowListener(new java.awt.event.WindowAdapter(){
            @Override public void windowClosed(java.awt.event.WindowEvent e){
                if (automationMmioDialog==dialog) {
                    automationMmioDialog=null;
                    automationMmioTable=null;
                    automationMmioVisible=null;
                }
            }
        });
        dialog.setVisible(true);
    }

    private void startScan(){
        final Program program=plugin.getCurrentProgram();
        if(program==null){
            JOptionPane.showMessageDialog(this,"Open a program in CodeBrowser first.",
                "Hardware analysis",JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        final boolean concrete=selection.getSelectedIndex()==1;
        // Incremental reuse is only for a completed scan of this exact
        // in-memory revision. A changed/undone program is always rescanned.
        if(currentScan() && latestMarkdown!=null){
            status.setText("Unchanged Ghidra revision: reusing current read-only results.");
            return;
        }
        final ghidrassist.hardware.HardwareAnalysisRevision started=
            revision(program,concrete);
        final ghidra.util.task.TaskMonitorAdapter monitor=
            new ghidra.util.task.TaskMonitorAdapter(true);
        activeMonitor=monitor;
        cancelScan.setEnabled(true);
        run.setEnabled(false);export.setEnabled(false);exportConfigCsv.setEnabled(false);namePreview.setEnabled(false);
        exploreMmio.setEnabled(false);
        approve.setEnabled(false);
        reviewNames.setEnabled(false);
        latestFunctionProposals=List.of();
        latestSites=List.of();
        latestCsbarReview=null;
        latestFirmwareSnapshot=null;
        firmwareComparisonUnavailable=
            "Analysis is running; wait for a completed exact-revision result.";
        setCompareBaseline.setEnabled(false);
        exportCompareSnapshot.setEnabled(false);
        compareFirmware.setEnabled(false);
        latestMarkdown=null;latestConfigCsv=null;latestNameCsv=null;latestProgram=null;
        latestRevision=null;
        latestJointInventory=null;
        latestJointGeneration=null;
        latestAnalysisGeneration=null;
        latestReportGenerations=java.util.Map.of();
        latestJointStageEpoch=-1;
        ghidrassist.hardware.HardwareEvidenceCache.clear(program);
        report.getHighlighter().removeAllHighlights();
        reportHits.clear();
        updateSearchCount();
        overview.setText("Analyzing hardware...\nRead-only evidence scan in progress.");
        reportTabs.setSelectedIndex(0);
        report.setText("Analyzing hardware...\nScanning references and memory regions.\n"+
            "This is a read-only scan; no project data is modified.");
        report.setCaretPosition(0);
        status.setText("Scanning references and disassembled instructions. Read-only.");
        SwingWorker<HardwareInventoryService.Report,Void> worker=
                new SwingWorker<>() {
            @Override protected HardwareInventoryService.Report doInBackground()throws Exception{
                return new HardwareInventoryService().scan(program,concrete,
                    monitor,started);
            }
            @Override protected void done(){
                activeMonitor=null;
                cancelScan.setEnabled(false);
                run.setEnabled(true);
                try {
                    HardwareInventoryService.Report finished=get();
                    if(plugin.getCurrentProgram()!=program ||
                            selection.getSelectedIndex()!=(concrete?1:0) ||
                            !started.matches(program,program.getModificationNumber(),
                                program.getLanguageID().toString(),
                                program.getExecutableSHA256(),concrete) ||
                            !ghidrassist.hardware.HardwareEvidenceCache.publishIfCurrent(
                                program,finished.markdown,started)){
                        discardStale("Program revision or MCU selection changed during analysis.");
                        return;
                    }
                    latestMarkdown=finished.markdown;
                    latestNameCsv=finished.namePreviewCsv;
                    latestConfigCsv=finished.configurationEvidenceCsv;
                    latestProgram=program;
                    latestRevision=started;
                    latestConcrete=concrete;
                    latestJointInventory=finished.sourceInventory;
                    latestJointGeneration=finished.sourceInventory==null?null:
                        java.util.UUID.randomUUID().toString();
                    latestAnalysisGeneration=
                        java.util.UUID.randomUUID().toString();
                    latestReportGenerations=java.util.Map.of(
                        "markdown",java.util.UUID.randomUUID().toString(),
                        "config_csv",java.util.UUID.randomUUID().toString(),
                        "names_csv",java.util.UUID.randomUUID().toString());
                    // All published Analyze reports (generic, concrete,
                    // and legacy-restored) are scoped to the stage epoch.
                    latestJointStageEpoch=
                        ghidrassist.hardware.HardwareFlowStageCache.sourcePageEpoch(program);
                    latestFunctionProposals=finished.functionProposals;
                    latestSites=finished.sites;
                    latestCsbarReview=finished.csbarReview;
                    try {
                        latestFirmwareSnapshot=
                            ghidrassist.hardware.HardwareFirmwareSnapshotFactory.capture(
                                program.getDomainFile()==null?program.getName():
                                    program.getDomainFile().getPathname(),
                                started,finished);
                        firmwareComparisonUnavailable=null;
                    } catch(IllegalArgumentException unavailable) {
                        latestFirmwareSnapshot=null;
                        firmwareComparisonUnavailable=unavailable.getMessage();
                    }
                    setCompareBaseline.setEnabled(latestFirmwareSnapshot!=null);
                    exportCompareSnapshot.setEnabled(latestFirmwareSnapshot!=null);
                    compareFirmware.setEnabled(latestFirmwareSnapshot!=null &&
                        firmwareComparisonBaseline!=null);
                    exploreMmio.setEnabled(!latestSites.isEmpty());
                    approve.setEnabled(true);
                    reviewNames.setEnabled(concrete && latestFunctionProposals.stream()
                        .anyMatch(p->p.status==ghidrassist.hardware.HardwareNamingReview.Status.REVIEW_REQUIRED));
                    overview.setText(finished.overviewMarkdown);
                    overview.setCaretPosition(0);
                    report.setText(finished.detailsMarkdown);
                    report.setCaretPosition(0);
                    reportTabs.setSelectedIndex(0);
                    updateReportSearch();
                    export.setEnabled(true);
                    namePreview.setEnabled(true);
                    exportConfigCsv.setEnabled(true);
                    status.setText("Read-only: "+finished.uniqueSites+
                        " candidate sites in "+finished.functions+" functions. No database edits.");
                }catch(Exception ex){
                    Throwable root=ex;
                    while(root.getCause()!=null && root.getCause()!=root)
                        root=root.getCause();
                    if(root instanceof ghidra.util.exception.CancelledException ||
                            monitor.isCancelled() ||
                            ex instanceof java.util.concurrent.CancellationException){
                        discardStale("Hardware Analyze canceled. Completed same-revision CFG stage retained.");
                        return;
                    }
                    ghidra.util.Msg.error(HardwareAnalysisTab.this,
                        "Hardware Analysis failed; detailed stack trace follows",ex);
                    overview.setText("Hardware analysis failed. See Full evidence and Ghidra Application Log.");
                    reportTabs.setSelectedIndex(1);
                    report.setText("Hardware analysis failed:\n"+
                        root.getClass().getSimpleName()+": "+root.getMessage()+
                        "\n\nFull stack trace is in Ghidra Application Log."+
                        "\nNo program changes.");
                    status.setText("Analysis failed; inspect Ghidra Application Log.");
                }
            }
        };
        worker.execute();
    }
    /**
     * Shared GA-07/08/13 local text publication boundary. Existing-path
     * replacement authority is captured before the modal confirmation and is
     * bound to the exact file identity. New destinations are create-only.
     * The caller-supplied revision predicate is rechecked after all nested
     * Swing dialogs and again after content rendering, immediately before
     * publication.
     */
    private boolean publishTextExport(java.awt.Component parent,File destination,
            Supplier<String> content,BooleanSupplier stillCurrent,
            String replaceQuestion,String confirmTitle) throws Exception {
        if(destination==null || content==null)
            throw new IllegalArgumentException("Missing local text export input");
        var path=destination.toPath();
        ghidrassist.hardware.HardwareTextExportFileIO.ReplacementPermit permit=null;
        if(Files.exists(path,LinkOption.NOFOLLOW_LINKS)) {
            permit=ghidrassist.hardware.HardwareTextExportFileIO
                .prepareReplacement(path);
            if(JOptionPane.showConfirmDialog(parent,
                    replaceQuestion+"\n"+destination.getAbsolutePath(),
                    confirmTitle,JOptionPane.YES_NO_OPTION)!=JOptionPane.YES_OPTION)
                return false;
        }
        if(stillCurrent!=null && !stillCurrent.getAsBoolean())
            throw new IllegalStateException(
                "STALE_REVISION: evidence changed during export confirmation");
        String text=content.get();
        if(text==null)
            throw new IllegalStateException("Text export content is unavailable");
        if(stillCurrent!=null && !stillCurrent.getAsBoolean())
            throw new IllegalStateException(
                "STALE_REVISION: evidence changed while rendering export");
        if(permit==null)
            ghidrassist.hardware.HardwareTextExportFileIO.save(path,text);
        else
            ghidrassist.hardware.HardwareTextExportFileIO.save(path,text,permit);
        return true;
    }

    private void exportMarkdown(){
        if(latestMarkdown==null || !currentScan()){
            export.setEnabled(false);exportConfigCsv.setEnabled(false);
            status.setText("Program changed; run analysis again before export.");
            return;
        }
        JFileChooser chooser=new JFileChooser();
        chooser.setDialogTitle("Save hardware evidence for manual GhidrAssist RAG import");
        chooser.setFileFilter(new FileNameExtensionFilter("Markdown evidence (*.md)","md"));
        chooser.setSelectedFile(new File("GhidrAssist_Hardware_Evidence.md"));
        if(chooser.showSaveDialog(this)!=JFileChooser.APPROVE_OPTION)return;
        File selected=chooser.getSelectedFile();
        String name=selected.getName();
        if(!name.toLowerCase(java.util.Locale.ROOT).endsWith(".md"))
            selected=new File(selected.getParentFile(),name+".md");
        try{
            boolean saved=publishTextExport(this,selected,()->latestMarkdown,
                this::currentScan,"Replace existing file?","Confirm export");
            if(!saved)return;
            status.setText("Markdown saved; import manually in GhidrAssist > RAG > Add Documents.");
        }catch(Exception ex){
            if(!currentScan()){
                export.setEnabled(false);
                status.setText("Program changed before Markdown export; no stale evidence saved.");
            }else{
                JOptionPane.showMessageDialog(this,"Cannot save evidence:\n"+ex.getMessage(),
                    "Export error",JOptionPane.ERROR_MESSAGE);
            }
        }
    }
    /** Local CSV for evidence only; not compatible with Apply proposal schema. */
    private void exportConfigurationEvidence(){
        if(latestConfigCsv==null || !currentScan()){
            exportConfigCsv.setEnabled(false);
            status.setText("Program changed; rerun Analyze before evidence export.");
            return;
        }
        JFileChooser chooser=new JFileChooser();
        chooser.setDialogTitle("Source-only CFG evidence — NEVER_AUTO_APPLY");
        chooser.setFileFilter(new FileNameExtensionFilter("Static evidence CSV (*.csv)","csv"));
        chooser.setSelectedFile(new File("GhidrAssist_CFG_MMIO_Evidence.csv"));
        if(chooser.showSaveDialog(this)!=JFileChooser.APPROVE_OPTION)return;
        File dest=chooser.getSelectedFile();
        if(!dest.getName().toLowerCase(java.util.Locale.ROOT).endsWith(".csv"))
            dest=new File(dest.getParentFile(),dest.getName()+".csv");
        try{
            boolean saved=publishTextExport(this,dest,()->latestConfigCsv,
                this::currentScan,"Replace existing evidence CSV?","Confirm export");
            if(!saved)return;
            status.setText("Static CFG evidence saved locally. No Ghidra changes.");
        }catch(Exception ex){
            if(!currentScan()){
                exportConfigCsv.setEnabled(false);
                status.setText("Program changed before CSV export; no stale file saved.");
            }else{
                JOptionPane.showMessageDialog(this,
                    "Cannot save evidence CSV:\n"+ex.getMessage(),
                    "Export error",JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private void exportNamingPreview(){
        if(latestNameCsv==null || !currentScan()){
            namePreview.setEnabled(false);
            status.setText("Program changed; rerun analysis before exporting naming review.");
            return;
        }
        JFileChooser chooser=new JFileChooser();
        chooser.setDialogTitle("Export review-only hardware label proposals (never applied)");
        chooser.setFileFilter(new FileNameExtensionFilter("CSV naming review (*.csv)","csv"));
        chooser.setSelectedFile(new File("GhidrAssist_Hardware_Name_Review.csv"));
        if(chooser.showSaveDialog(this)!=JFileChooser.APPROVE_OPTION)return;
        File dest=chooser.getSelectedFile();
        if(!dest.getName().toLowerCase(java.util.Locale.ROOT).endsWith(".csv"))
            dest=new File(dest.getParentFile(),dest.getName()+".csv");
        try{
            boolean saved=publishTextExport(this,dest,()->latestNameCsv,
                this::currentScan,"Replace existing CSV file?",
                "Confirm review-only export");
            if(!saved)return;
            status.setText("Saved CSV naming review only. No Ghidra symbols changed.");
        }catch(Exception ex){
            if(!currentScan()){
                namePreview.setEnabled(false);
                status.setText("Program changed before naming-review export; no stale CSV saved.");
            }else{
                JOptionPane.showMessageDialog(this,"Cannot save CSV:\n"+ex.getMessage(),
                    "Export error",JOptionPane.ERROR_MESSAGE);
            }
        }
    }
    /**
     * GA-13 read-only current-Program receipt audit. No Analyze, profile
     * selection, Review or Apply permission is required to inspect
     * historical approvals that survive in this Program's Options.
     */
    private void exportPersistedNameAudit() {
        final Program program=plugin.getCurrentProgram();
        if(program==null){
            status.setText("Open a Ghidra Program before exporting rename audit.");
            return;
        }
        final ghidrassist.hardware.HardwareRenameReceiptAuditService.BoundSnapshot source;
        try{
            source=ghidrassist.hardware.HardwareRenameReceiptAuditService.capture(program);
        }catch(Exception invalid){
            status.setText("Rename audit unavailable: stored evidence invalid or stale.");
            ghidra.util.Msg.error(this,"GA-13 audit refused",invalid);
            return;
        }
        JFileChooser chooser=new JFileChooser();
        chooser.setDialogTitle("Export function and pointer rename receipt audit (read only)");
        chooser.setSelectedFile(new File("ghidrassist-combined-rename-audit.csv"));
        chooser.setFileFilter(new FileNameExtensionFilter("CSV audit (*.csv)","csv"));
        if(chooser.showSaveDialog(this)!=JFileChooser.APPROVE_OPTION)return;
        File dest=chooser.getSelectedFile();
        if(dest==null)return;
        if(!dest.getName().toLowerCase(java.util.Locale.ROOT).endsWith(".csv"))
            dest=new File(dest.getParentFile(),dest.getName()+".csv");
        try {
            // The permit is captured before overwrite confirmation. The
            // revision-bound audit supplier is rendered only after all modal
            // dialogs and rechecks the exact active Program before and after CSV.
            boolean saved=publishTextExport(this,dest,
                ()->source.csv(plugin::getCurrentProgram),
                ()->plugin.getCurrentProgram()==program,
                "Replace existing audit CSV?","Confirm read-only export");
            if(!saved)return;
            status.setText("Exported "+source.snapshot().functions().rows().size()+
                " function and "+source.snapshot().variables().rows().size()+
                " pointer rename receipt(s), read-only. Actor UNKNOWN.");
        }catch(Exception invalid){
            status.setText("Rename audit export refused: stale, unsafe or invalid evidence.");
            ghidra.util.Msg.error(this,"GA-13 audit export refused",invalid);
        }
    }

    /**
     * GA-05/08 explicitly approved, existing typed pointer variable naming.
     * This is not a decompiler HighVariable or A-register role rename.
     * All rows start UNCHECKED and the entire batch is one Undo transaction.
     */
    private void reviewTypedPointerVariables() {
        Program program=plugin.getCurrentProgram();
        if(program==null || selection.getSelectedIndex()!=1){
            status.setText("Select MC68332 explicitly and a function before pointer review.");
            return;
        }
        ghidra.program.model.listing.Function fn=plugin.getCurrentFunction();
        if(fn==null || fn.getEntryPoint().getOffset()>0xffffffL){
            status.setText("Navigate Listing into a supported MCU24 function.");
            return;
        }
        final ghidrassist.hardware.HardwareAnalysisRevision reviewed=
            ghidrassist.hardware.HardwareAnalysisRevision.capture(
                program,program.getModificationNumber(),
                program.getLanguageID().toString(),program.getExecutableSHA256(),true);
        List<ghidrassist.hardware.HardwareScopedVariableReview.Proposal> proposals;
        try {
            proposals=ghidrassist.hardware.HardwareScopedVariableService.preview(fn);
        } catch(Exception ex) {
            status.setText("Variable preview refused: conflicting or invalid Ghidra storage.");
            return;
        }
        if(proposals.isEmpty()){
            status.setText("Current function has no Ghidra database variables to review.");
            return;
        }
        DefaultTableModel model=new DefaultTableModel(new Object[]{
            "Apply","Decision","Variable","Kind","Storage","Proposed name"},0){
            @Override public Class<?> getColumnClass(int col){
                return col==0?Boolean.class:String.class;
            }
            @Override public boolean isCellEditable(int row,int col){
                return col==0 && proposals.get(row).decision()==
                    ghidrassist.hardware.HardwareScopedVariableReview.Decision.READY;
            }
        };
        for(var p:proposals) {
            var o=p.original();
            model.addRow(new Object[]{Boolean.FALSE,p.decision().name(),
                o.currentName(),o.kind().name(),o.storage(),p.proposedName()});
        }
        JTable table=new JTable(model);
        table.setAutoCreateRowSorter(true);
        JScrollPane scroll=new JScrollPane(table);
        scroll.setPreferredSize(new Dimension(950,Math.min(520,110+30*proposals.size())));
        int choice=JOptionPane.showConfirmDialog(this,scroll,
            "MC68332: existing typed Ghidra pointer variables (all unchecked)",
            JOptionPane.OK_CANCEL_OPTION,JOptionPane.PLAIN_MESSAGE);
        if(choice!=JOptionPane.OK_OPTION)return;
        if(table.isEditing())table.getCellEditor().stopCellEditing();
        List<ghidrassist.hardware.HardwareScopedVariableReview.Proposal> accepted=
            new ArrayList<>();
        for(int i=0;i<proposals.size();i++) {
            if(Boolean.TRUE.equals(model.getValueAt(i,0)))
                accepted.add(proposals.get(i));
        }
        if(accepted.isEmpty()){
            status.setText("No pointer variable names selected. No edits.");
            return;
        }
        if(program!=plugin.getCurrentProgram() ||
                selection.getSelectedIndex()!=1 ||
                JOptionPane.showConfirmDialog(this,
                    "Rename "+accepted.size()+" existing pointer variable(s) "+
                    "in one undoable Ghidra transaction? "+
                    "Names indicate TYPE only; no MMIO meaning is proven.",
                    "Explicit pointer rename approval",JOptionPane.YES_NO_OPTION)
                        !=JOptionPane.YES_OPTION)return;
        try{
            if(program!=plugin.getCurrentProgram() ||
                    selection.getSelectedIndex()!=1)
                throw new IllegalStateException("Program or MCU changed");
            var result=ghidrassist.hardware.HardwareScopedVariableService.apply(
                program,accepted,reviewed);
            ghidrassist.hardware.HardwareEvidenceCache.clear(program);
            discardStale("Applied "+result.renamed()+
                " approved typed pointer variable name(s). Undo available; reanalyze.");
        }catch(Exception e){
            status.setText("Pointer rename rejected; transaction rolled back: "+
                e.getClass().getSimpleName());
            ghidra.util.Msg.error(this,"GA-05/08 pointer Apply refused",e);
        }
    }

    /**
     * Separate, opt-in function naming approval, keeping the Memory Review
     * unaffected. Preflight is rechecked under a single undoable transaction.
     */
    private void reviewFunctionNames() {
        final Program program=plugin.getCurrentProgram();
        if(program==null || !currentScan() || latestMarkdown==null ||
                !latestConcrete) {
            status.setText("Choose MC68332 and analyze the active program before reviewing names.");
            return;
        }
        final ghidrassist.hardware.HardwareAnalysisRevision reviewedRevision=
            latestRevision;
        final List<HardwareFunctionNamingReview.Proposal> proposals=
            List.copyOf(latestFunctionProposals);
        if(proposals.isEmpty()){
            status.setText("No function role naming candidates in current analysis.");
            return;
        }
        final List<HardwareFunctionRenamePolicy.Decision> decisions=new ArrayList<>();
        for(var p:proposals)
            decisions.add(HardwareFunctionRenameService.preflight(program,p));

        DefaultTableModel model=new DefaultTableModel(new Object[]{
            "Apply","Status","Function address","Current name",
            "Proposed name","Write evidence / role"},0){
            @Override public Class<?> getColumnClass(int col) {
                return col==0?Boolean.class:String.class;
            }
            @Override public boolean isCellEditable(int row,int col) {
                return col==0 &&
                    decisions.get(row)==HardwareFunctionRenamePolicy.Decision.READY;
            }
        };
        for(int i=0;i<proposals.size();i++) {
            var p=proposals.get(i);
            boolean ready=decisions.get(i)==HardwareFunctionRenamePolicy.Decision.READY;
            model.addRow(new Object[]{ready,decisions.get(i).name(),
                String.format("0x%08X",p.functionAddress),p.currentName,
                p.proposedName,p.writeSites+" sites; "+p.role+"; "+p.registers});
        }
        JTable table=new JTable(model);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        table.setRowHeight(Math.max(25,table.getFont().getSize()+9));
        int[] sizes={62,175,150,205,410,490};
        for(int i=0;i<sizes.length;i++)
            table.getColumnModel().getColumn(i).setPreferredWidth(sizes[i]);
        JPanel content=new JPanel(new BorderLayout(6,6));
        content.setBorder(BorderFactory.createEmptyBorder(7,7,7,7));
        content.add(new JLabel("<html><b>Candidate function names — MC68332 hypothesis</b>"+
            "<br>Only Ghidra-generated function names and multi-register direct writes "+
            "are eligible. Collisions/stale names are blocked. No change until final confirmation.</html>"),
            BorderLayout.NORTH);
        content.add(new JScrollPane(table),BorderLayout.CENTER);
        JButton selectSafe=new JButton("Select applicable");
        JButton clear=new JButton("Clear selection");
        JButton apply=new JButton("Apply selected...");
        JButton cancel=new JButton("Cancel");
        JLabel total=new JLabel();
        Runnable refresh=()->{
            int selected=0;
            for(int i=0;i<model.getRowCount();i++)
                if(Boolean.TRUE.equals(model.getValueAt(i,0)))selected++;
            total.setText(selected+" function(s) selected");
        };
        model.addTableModelListener(e->refresh.run());
        refresh.run();
        selectSafe.addActionListener(e->{
            for(int i=0;i<proposals.size();i++)
                model.setValueAt(decisions.get(i)==HardwareFunctionRenamePolicy.Decision.READY,i,0);
        });
        clear.addActionListener(e->{
            for(int i=0;i<proposals.size();i++)model.setValueAt(false,i,0);
        });
        JPanel actions=new JPanel(new FlowLayout(FlowLayout.LEFT,7,5));
        actions.add(selectSafe);actions.add(clear);actions.add(total);
        actions.add(apply);actions.add(cancel);
        content.add(actions,BorderLayout.SOUTH);
        Window owner=SwingUtilities.getWindowAncestor(this);
        JDialog dialog=new JDialog(owner,"Review function name candidates",
            Dialog.ModalityType.APPLICATION_MODAL);
        dialog.setDefaultCloseOperation(JDialog.DISPOSE_ON_CLOSE);
        dialog.setContentPane(content);
        Dimension screen=Toolkit.getDefaultToolkit().getScreenSize();
        dialog.setSize(Math.min(1240,Math.max(740,screen.width-100)),
            Math.min(740,Math.max(470,screen.height-130)));
        dialog.setMinimumSize(new Dimension(720,420));
        dialog.setResizable(true);
        dialog.setLocationRelativeTo(this);
        List<HardwareFunctionNamingReview.Proposal> selected=new ArrayList<>();
        cancel.addActionListener(e->dialog.dispose());
        apply.addActionListener(e->{
            if(table.isEditing())table.getCellEditor().stopCellEditing();
            selected.clear();
            for(int i=0;i<proposals.size();i++){
                if(!Boolean.TRUE.equals(model.getValueAt(i,0)))continue;
                if(decisions.get(i)!=HardwareFunctionRenamePolicy.Decision.READY){
                    JOptionPane.showMessageDialog(dialog,
                        "This function is no longer eligible for renaming.",
                        "Preflight blocked",JOptionPane.WARNING_MESSAGE);
                    return;
                }
                selected.add(proposals.get(i));
            }
            if(selected.isEmpty()){
                JOptionPane.showMessageDialog(dialog,"No functions selected.",
                    "Naming review",JOptionPane.INFORMATION_MESSAGE);
                return;
            }
            dialog.dispose();
        });
        dialog.setVisible(true);
        if(selected.isEmpty())return;
        if(!currentScan() || latestRevision!=reviewedRevision){
            status.setText("Program revision changed; no functions renamed.");
            return;
        }
        int confirm=JOptionPane.showConfirmDialog(this,
            "Rename "+selected.size()+" function(s) in ONE undoable transaction?\n"+
            "Names remain explicit MC68332 CANDIDATES, not hardware identification.\n"+
            "Stale function names or symbol collisions abort the entire transaction.\n"+
            "No bytes or external devices are modified.",
            "Final confirmation — change Ghidra function names",
            JOptionPane.YES_NO_OPTION,JOptionPane.WARNING_MESSAGE);
        if(confirm!=JOptionPane.YES_OPTION)return;
        if(!currentScan() || latestRevision!=reviewedRevision){
            status.setText("Program revision changed during confirmation; rerun Analyze.");
            return;
        }
        try{
            var outcome=HardwareFunctionRenameService.apply(
                program,selected,reviewedRevision);
            JOptionPane.showMessageDialog(this,
                "Renamed "+outcome.renamed()+" function(s). Ghidra Undo is available.\n"+
                "Rerun Hardware Analysis to regenerate evidence.",
                "Function names updated",JOptionPane.INFORMATION_MESSAGE);
            status.setText(outcome.renamed()+" function names applied (undoable). Reanalyze.");
            ghidrassist.hardware.HardwareEvidenceCache.clear(program);
            latestProgram=null;latestMarkdown=null;latestConfigCsv=null;latestNameCsv=null;
            latestRevision=null;
            latestFunctionProposals=List.of();
            reviewNames.setEnabled(false);approve.setEnabled(false);
            export.setEnabled(false);exportConfigCsv.setEnabled(false);namePreview.setEnabled(false);
        }catch(Exception ex){
            ghidra.util.Msg.error(this,"Reviewed function rename failed and rolled back",ex);
            JOptionPane.showMessageDialog(this,
                "No function names committed; entire transaction rolled back.\n"+
                ex.getClass().getSimpleName()+": "+ex.getMessage(),
                "Rename error",JOptionPane.ERROR_MESSAGE);
        }
    }

    /**
     * Mutating action deliberately separate from the read-only analyzer.
     * Zero rows are preselected; only explicit checkmarks are applied. Ghidra
     * records changes in one undoable transaction.
     */
    /**
     * Resizable review dialog. The user already selected a concrete MCU
     * hypothesis; preflight automatically checks only genuinely safe,
     * actionable rows. Conflicts, existing work, external peripherals,
     * relocated RAM and unverified VBR are unchecked.
     */
    private List<HardwareApplyPlan.CsbarEvidence> csbarEvidence(){
        // Do not regenerate a less-conservative Listing-only proposal set.
        // Only the current completed, revision-bound reconciled CFG+Listing
        // evidence may reach Review/Apply.
        var reviewed=latestCsbarReview;
        if(!currentScan() || !latestConcrete || reviewed==null)return List.of();
        List<HardwareApplyPlan.CsbarEvidence> candidates=new ArrayList<>();
        for(var proposed:reviewed.candidates())
            candidates.add(new HardwareApplyPlan.CsbarEvidence(
                proposed.register(),proposed.word(),proposed.origin()));
        return List.copyOf(candidates);
    }

    /**
     * Snapshot of Ghidra primary symbol source type, not an actor audit trail.
     * No read from original firmware bytes and no SymbolTable modifications.
     */
    private static HardwareChangeProvenance.ReviewRow provenanceRow(Program program,
            HardwareApplyPlan.Item item,HardwareApplyService.Decision decision,
            boolean selected) {
        String existing=null;
        String sourceType=null;
        if(item.kind==HardwareApplyPlan.Kind.REGISTER ||
                item.kind==HardwareApplyPlan.Kind.ANNOTATION){
            try {
                Address location=program.getAddressFactory()
                    .getDefaultAddressSpace().getAddress(item.address);
                Symbol primary=program.getSymbolTable().getPrimarySymbol(location);
                if(primary!=null){
                    existing=primary.getName();
                    if(primary.getSource()!=null)
                        sourceType=primary.getSource().name();
                }
            }catch(RuntimeException addressNotResolvable){
                // The inability to inspect a symbol is UNKNOWN, never no symbol.
                sourceType="UNKNOWN";
            }
        }
        return new HardwareChangeProvenance.ReviewRow(item.kind.name(),
            item.location(),item.name,existing,sourceType,decision.state.name(),
            selected,decision.description+"; "+item.details);
    }

    private void reviewHardwareChanges(){
        Program program=plugin.getCurrentProgram();
        if(program==null || !currentScan() || latestMarkdown==null){
            status.setText("Run Hardware Analysis on the current program revision first.");
            return;
        }
        if(!latestConcrete){
            JOptionPane.showMessageDialog(this,
                "Select the MC68332 profile and rerun Analyze before"+
                " approving MCU-specific memory and registers.",
                "Concrete CPU profile required",JOptionPane.WARNING_MESSAGE);
            return;
        }
        final List<HardwareApplyPlan.Item> candidates=
            new ArrayList<>(HardwareApplyPlan.mc68332Mm1Candidates(0,csbarEvidence()));
        final List<HardwareApplyService.Decision> decisions=new ArrayList<>();
        for(HardwareApplyPlan.Item item:candidates)
            decisions.add(HardwareApplyService.preflight(program,item,candidates));
        final DefaultTableModel model=new DefaultTableModel(
            new Object[]{"Apply","Status","Type","Definition",
                         "Address range","Evidence / preflight result",
                         "Existing symbol","Ghidra SourceType","Proposal origin"},0){
            @Override public Class<?> getColumnClass(int index){
                return index==0?Boolean.class:String.class;
            }
            @Override public boolean isCellEditable(int row,int col){
                return col==0 && decisions.get(row).allowed();
            }
        };
        for(int i=0;i<candidates.size();i++){
            HardwareApplyPlan.Item item=candidates.get(i);
            HardwareApplyService.Decision d=decisions.get(i);
            model.addRow(new Object[]{
                d.selectedByDefault,d.state.name(),item.kind.name(),
                item.name,item.location(),d.description+" — "+item.details,
                provenanceRow(program,item,d,d.selectedByDefault).displayExistingName(),
                provenanceRow(program,item,d,d.selectedByDefault).sourceDescription(),
                "GhidrAssist review proposal"
            });
        }

        JTable table=new JTable(model);
        table.setRowHeight(Math.max(25,table.getFont().getSize()+9));
        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        int[] widths={65,135,100,260,180,640,185,310,230};
        for(int i=0;i<widths.length;i++)
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        JScrollPane scroll=new JScrollPane(table);
        JLabel introduction=new JLabel("<html><b>MC68332 / MM=1 — review before editing Ghidra</b>"+
            "<br>Applicable internal module/register definitions are preselected. "+
            "Already defined or conflicting items are not. "+
            "Unverified VBR and external chip selects require manual selection. "+
            "Reserved module bytes remain undefined.<br>Ghidra SourceType is NOT proof of a human, script or AI author. "+
            "Export the review snapshot before Apply if an audit is needed."+
            "<br>CSBAR source gate: "+
            (latestCsbarReview==null?"UNKNOWN — rerun Analyze":
                latestCsbarReview.summary())+"</html>");
        introduction.setBorder(BorderFactory.createEmptyBorder(8,10,8,10));

        JTextField vbrField=new JTextField("000000",9);
        JLabel vbrNotice=new JLabel("VBR is optional; runtime base must be verified.");
        final int vbrIndex=candidates.size()-1;
        Runnable updateVbr=()->{
            String digits=vbrField.getText().trim().replaceFirst("(?i)^0x","");
            try{
                long value=Long.parseUnsignedLong(digits,16);
                List<HardwareApplyPlan.Item> updated=
                    HardwareApplyPlan.mc68332Mm1Candidates(value,csbarEvidence());
                HardwareApplyPlan.Item item=updated.get(vbrIndex);
                candidates.set(vbrIndex,item);
                HardwareApplyService.Decision d=
                    HardwareApplyService.preflight(program,item,candidates);
                decisions.set(vbrIndex,d);
                model.setValueAt(d.state.name(),vbrIndex,1);
                model.setValueAt(item.location(),vbrIndex,4);
                model.setValueAt(d.description+" — "+item.details,vbrIndex,5);
                var prov=provenanceRow(program,item,d,
                    Boolean.TRUE.equals(model.getValueAt(vbrIndex,0)));
                model.setValueAt(prov.displayExistingName(),vbrIndex,6);
                model.setValueAt(prov.sourceDescription(),vbrIndex,7);
                if(!d.allowed())model.setValueAt(false,vbrIndex,0);
                vbrNotice.setText("VBR: "+d.description);
            }catch(Exception ex){
                model.setValueAt(false,vbrIndex,0);
                vbrNotice.setText("Invalid VBR base — hexadecimal and 4-byte aligned");
            }
        };
        vbrField.getDocument().addDocumentListener(new DocumentListener(){
            public void insertUpdate(DocumentEvent e){updateVbr.run();}
            public void removeUpdate(DocumentEvent e){updateVbr.run();}
            public void changedUpdate(DocumentEvent e){updateVbr.run();}
        });

        JPanel vbrPanel=new JPanel(new FlowLayout(FlowLayout.LEFT,8,3));
        vbrPanel.add(new JLabel("Optional VBR base (hex):"));
        vbrPanel.add(vbrField);
        vbrPanel.add(vbrNotice);

        JButton selectSafe=new JButton("Select applicable");
        JButton exportProvenance=new JButton("Export review CSV...");
        JButton deselect=new JButton("Clear selection");
        JButton apply=new JButton("Apply selected...");
        JButton cancel=new JButton("Cancel");
        JLabel countLabel=new JLabel();
        Runnable updateCount=()->{
            int selected=0,blocked=0,existing=0;
            for(int i=0;i<model.getRowCount();i++){
                if(Boolean.TRUE.equals(model.getValueAt(i,0)))selected++;
                if(decisions.get(i).state==HardwareApplyService.State.BLOCKED)blocked++;
                if(decisions.get(i).state==HardwareApplyService.State.ALREADY_PRESENT)existing++;
            }
            countLabel.setText(selected+" selected, "+existing+
                " existing, "+blocked+" blocked");
        };
        // Keep dependent register checkboxes consistent with the selected module block.
        // A mapped register remains independent when its parent region already exists.
        final boolean[] syncing=new boolean[1];
        model.addTableModelListener(e->{
            if(!syncing[0] && e.getColumn()==0){
                syncing[0]=true;
                try{
                    for(int k=0;k<candidates.size();k++){
                        HardwareApplyPlan.Item child=candidates.get(k);
                        if(child.kind!=HardwareApplyPlan.Kind.REGISTER)continue;
                        if(!Boolean.TRUE.equals(model.getValueAt(k,0)))continue;
                        boolean mapped=program.getMemory().contains(
                            program.getAddressFactory().getDefaultAddressSpace().getAddress(child.address));
                        if(mapped)continue;
                        boolean parentSelected=false;
                        for(int j=0;j<candidates.size();j++){
                            HardwareApplyPlan.Item parent=candidates.get(j);
                            if(parent.kind==HardwareApplyPlan.Kind.MEMORY &&
                                parent.address<=child.address && parent.last()>=child.last() &&
                                Boolean.TRUE.equals(model.getValueAt(j,0))){
                                parentSelected=true;
                                break;
                            }
                        }
                        if(!parentSelected)model.setValueAt(false,k,0);
                    }
                }finally{syncing[0]=false;}
            }
            updateCount.run();
        });
        updateCount.run();
        selectSafe.addActionListener(e->{
            for(int i=0;i<candidates.size();i++){
                HardwareApplyService.State state=decisions.get(i).state;
                model.setValueAt(state==HardwareApplyService.State.READY||
                    state==HardwareApplyService.State.UPGRADE,i,0);
            }
        });
        deselect.addActionListener(e->{
            for(int i=0;i<candidates.size();i++)model.setValueAt(false,i,0);
        });

        JPanel row=new JPanel(new FlowLayout(FlowLayout.LEFT,7,5));
        row.add(selectSafe);row.add(deselect);row.add(exportProvenance);row.add(countLabel);
        row.add(apply);row.add(cancel);
        JPanel footer=new JPanel(new BorderLayout());
        footer.add(vbrPanel,BorderLayout.NORTH);
        footer.add(row,BorderLayout.SOUTH);
        JPanel content=new JPanel(new BorderLayout(5,5));
        content.add(introduction,BorderLayout.NORTH);
        content.add(scroll,BorderLayout.CENTER);
        content.add(footer,BorderLayout.SOUTH);
        content.setBorder(BorderFactory.createEmptyBorder(5,5,5,5));

        Window owner=SwingUtilities.getWindowAncestor(this);
        JDialog dialog=new JDialog(owner,
            "Review / Apply hardware definitions",Dialog.ModalityType.APPLICATION_MODAL);
        dialog.setDefaultCloseOperation(JDialog.DISPOSE_ON_CLOSE);
        dialog.setContentPane(content);
        Dimension screen=Toolkit.getDefaultToolkit().getScreenSize();
        java.util.prefs.Preferences windowPreferences =
            java.util.prefs.Preferences.userNodeForPackage(HardwareAnalysisTab.class);
        int preferredWidth = windowPreferences.getInt("hardware.review.width", 1480);
        int preferredHeight = windowPreferences.getInt("hardware.review.height", 900);
        dialog.setSize(Math.min(screen.width-60,Math.max(900,preferredWidth)),
            Math.min(screen.height-90,Math.max(600,preferredHeight)));
        dialog.addWindowListener(new java.awt.event.WindowAdapter(){
            @Override public void windowClosed(java.awt.event.WindowEvent e){
                windowPreferences.putInt("hardware.review.width",dialog.getWidth());
                windowPreferences.putInt("hardware.review.height",dialog.getHeight());
            }
        });
        dialog.setMinimumSize(new Dimension(690,420));
        dialog.setResizable(true);
        dialog.setLocationRelativeTo(this);

        final List<HardwareApplyPlan.Item> accepted=new ArrayList<>();
        cancel.addActionListener(e->dialog.dispose());
        exportProvenance.addActionListener(e->{
            // The dialog may have been open while Ghidra symbols, memory
            // or profile changed: identity alone does not guard the receipt.
            if(!currentScan()){
                JOptionPane.showMessageDialog(dialog,
                    "The active program changed; rerun Analyze before exporting.",
                    "Stale review",JOptionPane.WARNING_MESSAGE);
                return;
            }
            if(table.isEditing() && !table.getCellEditor().stopCellEditing())return;
            List<HardwareChangeProvenance.ReviewRow> snapshot=new ArrayList<>();
            for(int i=0;i<candidates.size();i++)
                snapshot.add(provenanceRow(program,candidates.get(i),decisions.get(i),
                    Boolean.TRUE.equals(model.getValueAt(i,0))));
            String csv=HardwareChangeProvenance.csv(
                HardwareChangeProvenance.snapshot(snapshot));
            if(!currentScan()){
                status.setText("Review changed during provenance collection; nothing exported.");
                return;
            }
            JFileChooser chooser=new JFileChooser();
            chooser.setDialogTitle("Export local review provenance CSV");
            chooser.setSelectedFile(new File("ghidrassist-hardware-review-provenance.csv"));
            if(chooser.showSaveDialog(dialog)!=JFileChooser.APPROVE_OPTION)return;
            File destination=chooser.getSelectedFile();
            try{
                boolean saved=publishTextExport(dialog,destination,()->csv,
                    this::currentScan,"Overwrite existing file: "+
                        destination.getName()+"?","Confirm CSV overwrite");
                if(!saved)return;
                JOptionPane.showMessageDialog(dialog,
                    snapshot.size()+" proposal rows exported locally.\n"+
                    "SourceType does not identify the human/script/AI author.",
                    "Review provenance exported",JOptionPane.INFORMATION_MESSAGE);
            }catch(Exception problem){
                if(!currentScan())
                    status.setText("Stale Review revision: provenance CSV not written.");
                else
                    JOptionPane.showMessageDialog(dialog,
                        "Could not export review CSV: "+problem.getMessage(),
                        "Export error",JOptionPane.ERROR_MESSAGE);
            }
        });
        apply.addActionListener(e->{
            if(table.isEditing())table.getCellEditor().stopCellEditing();
            accepted.clear();
            for(int i=0;i<candidates.size();i++){
                if(!Boolean.TRUE.equals(model.getValueAt(i,0)))continue;
                HardwareApplyService.Decision d=decisions.get(i);
                if(!d.allowed()){
                    JOptionPane.showMessageDialog(dialog,
                        "Blocked item: "+candidates.get(i).name+
                        "\n"+d.description,
                        "Cannot select conflict",JOptionPane.WARNING_MESSAGE);
                    return;
                }
                if(i==vbrIndex){
                    try {
                        String digits=vbrField.getText().trim().replaceFirst("(?i)^0x","");
                        candidates.set(i,HardwareApplyPlan.mc68332Mm1Candidates(
                            Long.parseUnsignedLong(digits,16)).get(i));
                    }catch(Exception exception){
                        JOptionPane.showMessageDialog(dialog,
                            "VBR base is invalid; correct or deselect its row.",
                            "Invalid VBR",JOptionPane.WARNING_MESSAGE);
                        return;
                    }
                }
                accepted.add(candidates.get(i));
            }
            if(accepted.isEmpty()){
                JOptionPane.showMessageDialog(dialog,
                    "Nothing is selected; the Ghidra project will remain unchanged.",
                    "No definitions to apply",JOptionPane.INFORMATION_MESSAGE);
                return;
            }
            dialog.dispose();
        });
        dialog.setVisible(true);
        if(accepted.isEmpty())return;
        if(!currentScan()){
            status.setText("Program revision changed; no definitions applied.");
            return;
        }
        int confirm=JOptionPane.showConfirmDialog(this,
            "Apply "+accepted.size()+" approved definition(s) in ONE undoable"+
            " Ghidra transaction?\n"+
            "This modifies only the current Ghidra project, not firmware on disk.\n"+
            "The selected MC68332 profile is a USER ASSUMPTION.\n"+
            "Existing code, typed data and user-defined symbols will not be erased.",
            "Final confirmation: modify Ghidra database",
            JOptionPane.YES_NO_OPTION,JOptionPane.WARNING_MESSAGE);
        if(confirm!=JOptionPane.YES_OPTION)return;
        // A Ghidra edit/Undo/Redo can occur while the modal confirmation
        // is visible: revalidate identity, profile and modification counter
        // *after* consent, immediately before beginning the transaction.
        if(!currentScan()){
            status.setText("Program/profile revision changed during confirmation; Apply blocked.");
            return;
        }
        try{
            HardwareApplyService.Outcome outcome=
                HardwareApplyService.apply(program,accepted);
            StringBuilder details=new StringBuilder();
            long named=outcome.messages.stream()
                .filter(line->line.startsWith("DEFINED REGISTER ")).count();
            long mapped=outcome.messages.stream()
                .filter(line->line.startsWith("NEW CS REGION ") ||
                    line.startsWith("NEW MODULE REGION ") ||
                    line.startsWith("UPGRADED MODULE REGION ")).count();
            details.append("Operation origin: explicitly approved via GhidrAssist Review / Apply.\n")
                .append("Ghidra USER_DEFINED SourceType does not identify a human or AI author.\n")
                .append("Use the optional review CSV for a local pre-Apply snapshot.\n\n");
            details.append("Changed: ").append(outcome.changed)
                .append("; skipped: ").append(outcome.skipped)
                .append("; register names: ").append(named)
                .append("; memory regions/fragments: ").append(mapped)
                .append("\n\n");
            for(String line:outcome.messages)details.append(line).append("\n");
            JTextArea result=new JTextArea(details.toString(),18,95);
            result.setEditable(false);
            JOptionPane.showMessageDialog(this,new JScrollPane(result),
                "Review / Apply result — Ghidra Undo is available",
                JOptionPane.INFORMATION_MESSAGE);
            status.setText(outcome.changed+" changed, "+outcome.skipped+
                " skipped. Rerun Analyze to refresh evidence.");
            ghidrassist.hardware.HardwareEvidenceCache.clear(program);
            latestMarkdown=null;latestConfigCsv=null;latestNameCsv=null;
            latestRevision=null;
            approve.setEnabled(false);export.setEnabled(false);exportConfigCsv.setEnabled(false);
            namePreview.setEnabled(false);
            reviewNames.setEnabled(false);
            exploreMmio.setEnabled(false);
            latestFunctionProposals=List.of();
        }catch(Exception ex){
            ghidra.util.Msg.error(this,
                "Hardware Apply failed; transaction rolled back",ex);
            JOptionPane.showMessageDialog(this,
                "Transaction rolled back — no changes committed.\n"+
                ex.getClass().getSimpleName()+": "+ex.getMessage(),
                "Apply error",JOptionPane.ERROR_MESSAGE);
        }
    }

}
