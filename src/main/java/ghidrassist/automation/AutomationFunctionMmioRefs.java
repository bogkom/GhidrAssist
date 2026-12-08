package ghidrassist.automation;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

/**
 * Bounded, revision-fenced pagination of static references from decoded
 * instructions in one Ghidra Function body to the MC68332 candidate MMIO
 * aperture.
 *
 * <p>The address range is only a static candidate filter. A returned row does
 * not prove instruction execution, active module mapping, device identity or a
 * physical bus transaction.</p>
 */
public final class AutomationFunctionMmioRefs {
    public static final int MAX_INSTRUCTIONS=4096;
    public static final int MAX_REFERENCE_VISITS=16384;
    public static final int MAX_OFFSET=16384;
    public static final int MAX_LIMIT=200;
    private static final long MMIO_MIN=0xFFF000L;
    private static final long MMIO_MAX=0xFFFFFFL;

    private AutomationFunctionMmioRefs() {}

    public static JsonObject query(Program program,Function function,
            int offset,int limit,Long expectedRevision,String expectedEntry) {
        if(program==null || function==null)
            throw new IllegalStateException("No active function");
        if(offset<0 || offset>MAX_OFFSET || limit<1 || limit>MAX_LIMIT)
            throw new IllegalArgumentException("Invalid function MMIO pagination");
        if(offset>0 && (expectedRevision==null ||
                expectedEntry==null || expectedEntry.isBlank()))
            throw new IllegalArgumentException(
                "Subsequent function MMIO page requires revision and function entry");

        long revision=program.getModificationNumber();
        if(expectedRevision!=null && revision!=expectedRevision.longValue())
            throw new IllegalStateException("Function MMIO revision mismatch");
        String entry=function.getEntryPoint().toString();
        if(expectedEntry!=null && !expectedEntry.isBlank() &&
                !entry.equalsIgnoreCase(expectedEntry))
            throw new IllegalStateException(
                "Active function changed during function MMIO pagination");

        JsonArray rows=new JsonArray();
        int instructionsScanned=0;
        int referencesVisited=0;
        int candidatesScanned=0;
        boolean instructionScanTruncated=false;
        boolean referenceScanTruncated=false;

        var instructions=program.getListing()
            .getInstructions(function.getBody(),true);
        scan:
        while(instructions.hasNext()) {
            if(instructionsScanned>=MAX_INSTRUCTIONS) {
                instructionScanTruncated=true;
                break;
            }
            var instruction=instructions.next();
            instructionsScanned++;
            for(var ref:instruction.getReferencesFrom()) {
                if(referencesVisited>=MAX_REFERENCE_VISITS) {
                    referenceScanTruncated=true;
                    break scan;
                }
                referencesVisited++;
                var target=ref.getToAddress();
                if(target==null) continue;
                long address=target.getOffset();
                if(Long.compareUnsigned(address,MMIO_MIN)<0 ||
                        Long.compareUnsigned(address,MMIO_MAX)>0)
                    continue;

                if(candidatesScanned>=offset && rows.size()<limit) {
                    JsonObject row=new JsonObject();
                    row.addProperty("site",instruction.getAddress().toString());
                    row.addProperty("target",target.toString());
                    row.addProperty("kind",ref.getReferenceType().toString());
                    row.addProperty("write_candidate",
                        ref.getReferenceType().isWrite());
                    rows.add(row);
                }
                candidatesScanned++;
            }
        }

        boolean totalKnown=!instructionScanTruncated &&
            !referenceScanTruncated && !instructions.hasNext();
        int nextOffset=offset+rows.size();
        // has_more means another row is actually retrievable within the
        // bounded scan. Unknown source beyond a hard scan cap is reported via
        // scan_truncated instead of creating a non-advancing pagination loop.
        boolean hasMore=nextOffset<candidatesScanned;

        JsonObject result=new JsonObject();
        result.addProperty("entry",entry);
        result.addProperty("revision",revision);
        result.addProperty("offset",offset);
        result.addProperty("limit",limit);
        result.addProperty("returned",rows.size());
        result.addProperty("next_offset",nextOffset);
        result.addProperty("has_more",hasMore);
        result.addProperty("offset_unit","matching static MMIO-candidate references");
        result.addProperty("candidates_scanned",candidatesScanned);
        result.addProperty("total_known",totalKnown);
        if(totalKnown) result.addProperty("total",candidatesScanned);
        result.addProperty("total_is_lower_bound",!totalKnown);
        result.addProperty("instructions_scanned",instructionsScanned);
        result.addProperty("references_visited",referencesVisited);
        result.addProperty("instruction_scan_truncated",
            instructionScanTruncated);
        result.addProperty("reference_scan_truncated",
            referenceScanTruncated);
        result.addProperty("scan_truncated",
            instructionScanTruncated || referenceScanTruncated);
        result.add("rows",rows);
        result.addProperty("evidence",
            "Static Ghidra instruction references in 0xFFF000-0xFFFFFF only; no runtime access, active MM/VBR/ISR or physical mapping confirmed");

        if(program.getModificationNumber()!=revision ||
                program.getFunctionManager().getFunctionAt(
                    function.getEntryPoint())==null)
            throw new IllegalStateException(
                "STALE_REVISION: Program or function changed during function MMIO collection");
        return result;
    }
}
