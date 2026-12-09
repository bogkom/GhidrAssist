package ghidrassist.automation;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

/**
 * Bounded static evidence for the read-only analysis.bundle RPC.
 *
 * <p>This collector deliberately excludes Decompiler execution. The server
 * starts that separate asynchronous task only after this source snapshot
 * passes its post-collection revision fence.</p>
 */
public final class AutomationAnalysisBundle {
    public static final int MAX_INSTRUCTIONS=
        AutomationFunctionMmioRefs.MAX_INSTRUCTIONS;
    public static final int MAX_REFERENCE_VISITS=
        AutomationFunctionMmioRefs.MAX_REFERENCE_VISITS;
    public static final int MAX_MMIO_ROWS=100;

    private AutomationAnalysisBundle() {}

    public static JsonObject capture(Program program,Function function) {
        if(program==null || function==null)
            throw new IllegalStateException("No function at Listing location");

        long revision=program.getModificationNumber();
        var entryAddress=function.getEntryPoint();
        JsonObject entryXrefs=AutomationEntryXrefs.query(
            program,function,0,100,null,null);

        JsonObject bundle=new JsonObject();
        bundle.addProperty("entry",entryAddress.toString());
        bundle.addProperty("name",function.getName());
        bundle.addProperty("body_addresses",function.getBody().getNumAddresses());
        bundle.addProperty("revision",revision);

        JsonArray incoming=entryXrefs.getAsJsonArray("rows").deepCopy();
        bundle.add("incoming_entry_xrefs",incoming);
        int incomingVisited=entryXrefs.get("visited").getAsInt();
        boolean incomingTotalKnown=entryXrefs.get("total_known").getAsBoolean();
        boolean incomingHasMore=entryXrefs.get("has_more").getAsBoolean();
        bundle.addProperty("incoming_total",
            incomingTotalKnown ? entryXrefs.get("total").getAsInt() : incomingVisited);
        bundle.addProperty("incoming_total_known",incomingTotalKnown);
        bundle.addProperty("incoming_total_is_lower_bound",!incomingTotalKnown);
        bundle.addProperty("incoming_display_truncated",incomingHasMore);
        bundle.addProperty("incoming_scan_truncated",
            entryXrefs.get("scan_truncated").getAsBoolean());
        bundle.addProperty("incoming_references_visited",incomingVisited);

        JsonObject mmioPage=AutomationFunctionMmioRefs.query(
            program,function,0,MAX_MMIO_ROWS,null,null);
        JsonArray mmio=mmioPage.getAsJsonArray("rows").deepCopy();
        int candidates=mmioPage.get("candidates_scanned").getAsInt();
        boolean mmioTotalKnown=mmioPage.get("total_known").getAsBoolean();
        boolean mmioHasMore=mmioPage.get("has_more").getAsBoolean();
        bundle.add("mmio_reference_candidates",mmio);
        bundle.addProperty("mmio_candidates_total_scanned",candidates);
        bundle.addProperty("mmio_candidates_total_known",mmioTotalKnown);
        bundle.addProperty("mmio_candidates_total_is_lower_bound",
            !mmioTotalKnown);
        bundle.addProperty("mmio_display_truncated",
            mmioHasMore || !mmioTotalKnown);
        bundle.addProperty("mmio_next_offset",
            mmioPage.get("next_offset").getAsInt());
        bundle.addProperty("mmio_page_limit",MAX_MMIO_ROWS);
        bundle.addProperty("mmio_has_more",mmioHasMore);
        bundle.addProperty("instructions_scanned",
            mmioPage.get("instructions_scanned").getAsInt());
        bundle.addProperty("instruction_scan_truncated",
            mmioPage.get("instruction_scan_truncated").getAsBoolean());
        bundle.addProperty("references_visited",
            mmioPage.get("references_visited").getAsInt());
        bundle.addProperty("reference_scan_truncated",
            mmioPage.get("reference_scan_truncated").getAsBoolean());
        boolean complete=!incomingHasMore &&
            !entryXrefs.get("scan_truncated").getAsBoolean() &&
            !mmioHasMore &&
            mmioTotalKnown;
        bundle.addProperty("complete",complete);
        bundle.addProperty("complete_scope",
            "active function entry XREFs and decoded body instruction references only");
        bundle.addProperty("evidence",
            "Static Ghidra references only; no runtime access, complete executable coverage, active MM/VBR/ISR or physical mapping confirmed");

        if(program.getModificationNumber()!=revision ||
                program.getFunctionManager().getFunctionAt(entryAddress)==null)
            throw new IllegalStateException(
                "STALE_REVISION: Program or function changed during analysis bundle collection");
        return bundle;
    }
}
