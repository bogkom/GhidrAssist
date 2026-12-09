package ghidrassist.ui;

import javax.swing.*;

import ghidra.program.util.ProgramLocation;

import java.awt.*;
import ghidrassist.GhidrAssistPlugin;
import ghidrassist.ui.tabs.*;
import ghidrassist.core.TabController;
import ghidrassist.ui.common.UIConstants;

public class GhidrAssistUI extends JPanel {
    private static final long serialVersionUID = 1L;

	private final GhidrAssistPlugin plugin;
    private final TabController controller;
    private final JTabbedPane tabbedPane;
    private final ExplainTab explainTab;
    private final QueryTab queryTab;
    private final ActionsTab actionsTab;
    private final RAGManagementTab ragManagementTab;
    private final SettingsTab settingsTab;
    private final HardwareAnalysisTab hardwareAnalysisTab;
    private final SemanticGraphTab semanticGraphTab;
    private SymGraphTab symGraphTab;

    public GhidrAssistUI(GhidrAssistPlugin plugin) {
        super(new BorderLayout());
        this.plugin = plugin;
        this.controller = new TabController(plugin);

        // Initialize components
        this.tabbedPane = new JTabbedPane();

        // Create tabs
        this.explainTab = new ExplainTab(controller);
        this.queryTab = new QueryTab(controller);
        this.actionsTab = new ActionsTab(controller);
        this.ragManagementTab = new RAGManagementTab(controller);
        this.settingsTab = new SettingsTab(controller);
        this.hardwareAnalysisTab = new HardwareAnalysisTab(plugin);
        this.semanticGraphTab = new SemanticGraphTab(controller);
        this.symGraphTab = new SymGraphTab(controller);

        // Set tab references in controller
        controller.setExplainTab(explainTab);
        controller.setQueryTab(queryTab);
        controller.setActionsTab(actionsTab);
        controller.setRAGManagementTab(ragManagementTab);
        controller.setSettingsTab(settingsTab);
        controller.setSemanticGraphTab(semanticGraphTab);
        controller.setSymGraphTab(symGraphTab);

        initializeUI();
    }

    private void initializeUI() {
        setBorder(UIConstants.PANEL_BORDER);

        // Add tabs
        tabbedPane.addTab("Explain", explainTab);
        tabbedPane.addTab("Query", queryTab);
        tabbedPane.addTab("Actions", actionsTab);
        tabbedPane.addTab("Semantic Graph", semanticGraphTab);
        tabbedPane.addTab("SymGraph", symGraphTab);
        tabbedPane.addTab("RAG", ragManagementTab);
        tabbedPane.addTab("Hardware Analysis", hardwareAnalysisTab);
        tabbedPane.addTab("Settings", settingsTab);

        add(tabbedPane, BorderLayout.CENTER);

        // Initialize tabs that need startup data
        SwingUtilities.invokeLater(() -> {
            // Load initial context
            controller.handleContextLoad();

            // Load RAG file list
            controller.refreshRAGDocuments();
        });

        tabbedPane.addChangeListener(e -> {
            if (tabbedPane.getSelectedComponent() == settingsTab) {
                // Load current context when Settings tab is selected
                controller.handleContextLoad();
            } else if (tabbedPane.getSelectedComponent() == hardwareAnalysisTab) {
                hardwareAnalysisTab.refreshAppearance();
            } else if (tabbedPane.getSelectedComponent() == symGraphTab) {
                // Update binary info when SymGraph tab is selected
                controller.updateSymGraphBinaryInfo();
            }
        });
    }

    public void updateLocation(ProgramLocation loc) {
        if (loc != null && loc.getAddress() != null) {
            explainTab.updateOffset(loc.getAddress().toString());
            controller.updateAnalysis(loc);
            controller.updateSemanticGraphLocation(loc);
            controller.handleLocationUpdate(loc);  // Update line explanation display
        }
    }

    public void refreshRAGDocuments() {
        controller.refreshRAGDocuments();
    }

    /** Minimal stable interface exercised on real Swing EDT; no reflection. */
    public com.google.gson.JsonObject automationSnapshot() {
        if (!SwingUtilities.isEventDispatchThread()) throw new IllegalStateException("EDT required");
        com.google.gson.JsonObject answer = new com.google.gson.JsonObject();
        answer.addProperty("selected_tab", tabbedPane.getTitleAt(tabbedPane.getSelectedIndex()));
        answer.add("hardware", hardwareAnalysisTab.automationSnapshot());
        return answer;
    }

    /** Select only an existing, visible top-level tab by its stable title. */
    public com.google.gson.JsonObject automationSelectTab(String title) {
        if (!SwingUtilities.isEventDispatchThread()) throw new IllegalStateException("EDT required");
        if (title==null || title.isBlank()) throw new IllegalArgumentException("Tab required");
        for (int i=0;i<tabbedPane.getTabCount();i++) {
            if (title.equals(tabbedPane.getTitleAt(i)) && tabbedPane.isEnabledAt(i)) {
                tabbedPane.setSelectedIndex(i);
                return automationSnapshot();
            }
        }
        throw new IllegalArgumentException("Unknown or disabled tab");
    }

    public com.google.gson.JsonObject automationSelectTableRow(String tableId,int index) {
        return hardwareAnalysisTab.automationSelectTableRow(tableId,index);
    }

    public com.google.gson.JsonObject automationCancel() {
        return hardwareAnalysisTab.automationCancel();
    }

    public com.google.gson.JsonObject automationJointSourcePage(
            int offset,int limit,Long expectedRevision,String expectedGeneration) {
        return hardwareAnalysisTab.automationJointSourcePage(
            offset,limit,expectedRevision,expectedGeneration);
    }

    public com.google.gson.JsonObject automationReportManifest() {
        return hardwareAnalysisTab.automationReportManifest();
    }

    public com.google.gson.JsonObject automationReport(
            String format,int offset,int limit,String expectedRevision,
            String expectedGeneration) {
        return hardwareAnalysisTab.automationReport(
            format,offset,limit,expectedRevision,expectedGeneration);
    }

    public com.google.gson.JsonObject automationReport(String format,int offset,int limit) {
        return automationReport(format,offset,limit,null,null);
    }

    public void automationSelectProfile(String profile) {
        hardwareAnalysisTab.automationSelectProfile(profile);
    }

    public com.google.gson.JsonObject automationReviewPrepare(int index) {
        return hardwareAnalysisTab.automationReviewPrepare(index);
    }
    public com.google.gson.JsonObject automationReviewCommit(String token,String name) throws Exception {
        return hardwareAnalysisTab.automationReviewCommit(token,name);
    }
    public com.google.gson.JsonObject automationReviewUndo() throws Exception {
        return hardwareAnalysisTab.automationReviewUndo();
    }

    public com.google.gson.JsonObject automationApplyPrepare(int index) {
        return hardwareAnalysisTab.automationApplyPrepare(index);
    }
    public com.google.gson.JsonObject automationApplyCommit(String token,String name) throws Exception {
        return hardwareAnalysisTab.automationApplyCommit(token,name);
    }
    public com.google.gson.JsonObject automationApplyUndo() throws Exception {
        return hardwareAnalysisTab.automationApplyUndo();
    }

    public com.google.gson.JsonObject automationReviewPreview(
            int offset,int limit,Long expectedProgramRevision,
            String expectedGeneration) {
        return hardwareAnalysisTab.automationReviewPreview(
            offset,limit,expectedProgramRevision,expectedGeneration);
    }

    public com.google.gson.JsonObject automationReviewPreview(
            int offset,int limit) {
        return automationReviewPreview(offset,limit,null,null);
    }

    public com.google.gson.JsonObject automationMmioRows(
            String filter,int offset,int limit,Long expectedProgramRevision,
            String expectedGeneration,String expectedFilter) {
        return hardwareAnalysisTab.automationMmioRows(
            filter,offset,limit,expectedProgramRevision,
            expectedGeneration,expectedFilter);
    }

    public com.google.gson.JsonObject automationMmioRows(
            String filter,int offset,int limit) {
        return automationMmioRows(filter,offset,limit,null,null,null);
    }

    public com.google.gson.JsonObject automationTask() {
        return hardwareAnalysisTab.automationTask();
    }

    public void automationAnalyze() {
        if (!SwingUtilities.isEventDispatchThread()) throw new IllegalStateException("EDT required");
        tabbedPane.setSelectedComponent(hardwareAnalysisTab);
        hardwareAnalysisTab.automationAnalyze();
    }

    public JComponent getComponent() {
        return this;
    }

    public GhidrAssistPlugin getPlugin() {
        return plugin;
    }
}
