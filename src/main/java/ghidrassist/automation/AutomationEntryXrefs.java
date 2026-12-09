package ghidrassist.automation;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

/**
 * Bounded, revision-fenced entry-XREF pagination.
 *
 * <p>Only static Ghidra references to the exact function entry are returned.
 * Later pages must remain bound to the first page's Program revision and
 * function entry. The collector deliberately stops after the page look-ahead
 * or a global visit budget instead of counting an unbounded reference set.</p>
 */
public final class AutomationEntryXrefs {
    public static final int MAX_VISITED=8192;
    public static final int MAX_OFFSET=MAX_VISITED-1;
    public static final int MAX_LIMIT=200;

    private AutomationEntryXrefs() {}

    public static JsonObject query(Program program,Function function,
            int offset,int limit,Long expectedRevision,String expectedEntry) {
        if(program==null || function==null)
            throw new IllegalStateException("No active function");
        if(offset<0 || offset>MAX_OFFSET || limit<1 || limit>MAX_LIMIT)
            throw new IllegalArgumentException("Invalid entry XREF pagination");
        if(offset>0 && (expectedRevision==null ||
                expectedEntry==null || expectedEntry.isBlank()))
            throw new IllegalArgumentException(
                "Subsequent entry XREF page requires revision and function entry");

        long revision=program.getModificationNumber();
        if(expectedRevision!=null && revision!=expectedRevision.longValue())
            throw new IllegalStateException("Entry XREF revision mismatch");
        String entry=function.getEntryPoint().toString();
        if(expectedEntry!=null && !expectedEntry.isBlank() &&
                !entry.equalsIgnoreCase(expectedEntry))
            throw new IllegalStateException(
                "Active function changed during entry XREF pagination");

        JsonArray rows=new JsonArray();
        int budget=Math.min(MAX_VISITED,offset+limit+1);
        int visited=0;
        var iterator=program.getReferenceManager()
            .getReferencesTo(function.getEntryPoint());
        while(iterator.hasNext() && visited<budget) {
            var ref=iterator.next();
            if(visited>=offset && rows.size()<limit) {
                JsonObject row=new JsonObject();
                row.addProperty("from",ref.getFromAddress().toString());
                row.addProperty("to",ref.getToAddress().toString());
                row.addProperty("type",ref.getReferenceType().toString());
                rows.add(row);
            }
            visited++;
        }

        boolean iteratorHasMore=iterator.hasNext();
        boolean lookahead=visited>offset+rows.size();
        boolean scanTruncated=iteratorHasMore && visited==MAX_VISITED;
        // A hard-budget truncation reports unknown evidence beyond the scan,
        // but must not advertise a continuation offset that cannot advance.
        boolean hasMore=lookahead || (iteratorHasMore && !scanTruncated);
        boolean totalKnown=!iteratorHasMore;

        JsonObject result=new JsonObject();
        result.addProperty("entry",entry);
        result.addProperty("revision",revision);
        result.addProperty("offset",offset);
        result.addProperty("limit",limit);
        result.addProperty("returned",rows.size());
        result.addProperty("next_offset",offset+rows.size());
        result.addProperty("has_more",hasMore);
        result.addProperty("visited",visited);
        result.addProperty("total_known",totalKnown);
        result.addProperty("total_is_lower_bound",!totalKnown);
        if(totalKnown) result.addProperty("total",visited);
        result.addProperty("scan_truncated",scanTruncated);
        result.add("rows",rows);
        result.addProperty("evidence",
            "Static Ghidra references to the exact function entry; no dynamic CALL or execution proof");

        if(program.getModificationNumber()!=revision ||
                program.getFunctionManager().getFunctionAt(
                    function.getEntryPoint())==null)
            throw new IllegalStateException(
                "STALE_REVISION: Program or function changed during entry XREF collection");
        return result;
    }
}
