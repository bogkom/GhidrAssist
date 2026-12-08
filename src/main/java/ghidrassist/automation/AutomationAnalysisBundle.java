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
    public static final int MAX_INSTRUCTIONS=4096;
    public static final int MAX_REFERENCE_VISITS=16384;
    public static final int MAX_MMIO_ROWS=100;
    private static final long MMIO_MIN=0xFFF000L;
    private static final long MMIO_MAX=0xFFFFFFL;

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

        JsonArray mmio=new JsonArray();
        int instructionsScanned=0;
        int referencesVisited=0;
        int candidates=0;
        boolean referenceBudgetExceeded=false;
        var instructions=program.getListing()
            .getInstructions(function.getBody(),true);
        scan:
        while(instructions.hasNext() && instructionsScanned<MAX_INSTRUCTIONS) {
            var instruction=instructions.next();
            instructionsScanned++;
            for(var ref:instruction.getReferencesFrom()) {
                if(referencesVisited>=MAX_REFERENCE_VISITS) {
                    referenceBudgetExceeded=true;
                    break scan;
                }
                referencesVisited++;
                var target=ref.getToAddress();
                if(target==null) continue;
                long address=target.getOffset();
                if(Long.compareUnsigned(address,MMIO_MIN)<0 ||
                        Long.compareUnsigned(address,MMIO_MAX)>0) continue;
                candidates++;
                if(mmio.size()>=MAX_MMIO_ROWS) continue;
                JsonObject row=new JsonObject();
                row.addProperty("site",instruction.getAddress().toString());
                row.addProperty("target",target.toString());
                row.addProperty("kind",ref.getReferenceType().toString());
                row.addProperty("write_candidate",
                    ref.getReferenceType().isWrite());
                mmio.add(row);
            }
        }

        boolean instructionScanTruncated=instructions.hasNext();
        boolean mmioTotalKnown=!instructionScanTruncated &&
            !referenceBudgetExceeded;
        bundle.add("mmio_reference_candidates",mmio);
        bundle.addProperty("mmio_candidates_total_scanned",candidates);
        bundle.addProperty("mmio_candidates_total_known",mmioTotalKnown);
        bundle.addProperty("mmio_candidates_total_is_lower_bound",
            !mmioTotalKnown);
        bundle.addProperty("mmio_display_truncated",
            candidates>mmio.size() || !mmioTotalKnown);
        bundle.addProperty("instructions_scanned",instructionsScanned);
        bundle.addProperty("instruction_scan_truncated",
            instructionScanTruncated);
        bundle.addProperty("references_visited",referencesVisited);
        bundle.addProperty("reference_scan_truncated",
            referenceBudgetExceeded);
        boolean complete=!incomingHasMore &&
            !entryXrefs.get("scan_truncated").getAsBoolean() &&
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
