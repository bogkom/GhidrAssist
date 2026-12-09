package ghidrassist.automation;

import com.google.gson.JsonObject;
import ghidrassist.hardware.HardwareReportPagination;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Bounded read-only decompilation, never performed on the Swing EDT. */
public final class AutomationDecompiler implements AutoCloseable {
    public static final int MAX_RETAINED_CHARACTERS=262144;
    public static final int MAX_PAGE_CHARACTERS=8192;

    private final ExecutorService worker=Executors.newSingleThreadExecutor(r->{
        Thread t=new Thread(r,"GhidrAssist-automation-decompiler");
        t.setDaemon(true);
        return t;
    });
    private volatile String taskId="";
    private volatile String state="IDLE";
    private volatile String output="";
    private volatile String error="";
    private volatile int sourceCharacters;
    private volatile boolean outputTruncated;
    private volatile Program source;
    private volatile long revision;
    private volatile String functionEntry="";
    private volatile boolean closed;

    /**
     * Retain a bounded UTF-16 prefix without ever publishing half of a
     * supplementary code point. This validates every retained code unit.
     */
    private static String retainBoundedOutput(String text) {
        if(text==null) throw new IllegalArgumentException("Empty Decompiler result");
        if(text.isEmpty()) return "";
        int limit=Math.min(text.length(),MAX_RETAINED_CHARACTERS);
        return HardwareReportPagination.slice(text,0,limit).text();
    }

    public synchronized JsonObject start(Program program, Function function) {
        if(closed) throw new IllegalStateException("Decompiler closed");
        if(program==null || function==null || function.getProgram()!=program)
            throw new IllegalStateException("No active program function");
        if("RUNNING".equals(state)) throw new IllegalStateException("Decompiler already running");
        source=program;
        revision=program.getModificationNumber();
        functionEntry=function.getEntryPoint().toString();
        output=""; error=""; sourceCharacters=0; outputTruncated=false;
        state="RUNNING";
        taskId=UUID.randomUUID().toString();
        final String id=taskId;
        final long expected=revision;
        worker.execute(()->{
            String text="";
            String failure="";
            int originalCharacters=0;
            boolean truncated=false;
            DecompInterface decompiler=new DecompInterface();
            try {
                if(!decompiler.openProgram(program))
                    throw new IllegalStateException("Cannot open program in Decompiler");
                DecompileResults result=decompiler.decompileFunction(function,30,TaskMonitor.DUMMY);
                if(!result.decompileCompleted() || result.getDecompiledFunction()==null)
                    throw new IllegalStateException("Decompilation did not complete");
                text=result.getDecompiledFunction().getC();
                if(text==null) throw new IllegalStateException("Empty Decompiler result");
                // Store a bounded response. No unbounded LLM context expansion.
                // Keep UTF-16 coordinates for compatibility, but never split
                // a surrogate pair before JSON/UTF-8 transport.
                originalCharacters=text.length();
                truncated=originalCharacters>MAX_RETAINED_CHARACTERS;
                text=retainBoundedOutput(text);
            }catch(Exception ex){
                failure=ex.getClass().getSimpleName()+": "+ex.getMessage();
            } finally { decompiler.dispose(); }
            synchronized(this){
                if(!taskId.equals(id) || closed)return;
                if(program.getModificationNumber()!=expected){
                    error="Program revision changed during decompilation";
                    state="STALE";
                }else if(!failure.isEmpty()){
                    error=failure;
                    sourceCharacters=0;
                    outputTruncated=false;
                    state="FAILED";
                }else{
                    output=text;
                    sourceCharacters=originalCharacters;
                    outputTruncated=truncated;
                    state="COMPLETED";
                }
            }
        });
        return status(program,id,0,0);
    }

    public synchronized JsonObject status(Program activeProgram, String expectedTaskId,
                                          int offset, int limit) {
        if(offset<0 || limit<0 || limit>MAX_PAGE_CHARACTERS)
            throw new IllegalArgumentException("Invalid pseudocode page");
        if(offset>0 && (expectedTaskId==null || expectedTaskId.isBlank()))
            throw new IllegalArgumentException(
                "Subsequent pseudocode page requires decompiler task_id");
        if(expectedTaskId!=null && !expectedTaskId.isBlank() &&
                !taskId.equals(expectedTaskId))
            throw new IllegalArgumentException("Decompiler task_id mismatch");
        JsonObject result=new JsonObject();
        result.addProperty("task_id",taskId);
        result.addProperty("state",state);
        result.addProperty("entry",functionEntry);
        result.addProperty("source_revision",revision);
        // Switching the active program must never expose old pseudocode,
        // even when the two programs share the same modification number.
        if(source!=null && activeProgram!=source) {
            result.addProperty("state","STALE");
            result.addProperty("error","Active program differs from decompiler task source");
            return result;
        }
        if(source!=null && source.getModificationNumber()!=revision) {
            result.addProperty("state","STALE");
            result.addProperty("error","Program revision changed");
            return result;
        }
        int retained=output.length();
        String page="";
        int nextOffset=offset;
        boolean hasMore=offset<retained;
        // limit=0 is the existing status-only poll. Positive page sizes use
        // the same UTF-16-safe transport boundary as report/export.
        if(limit>0 && offset<retained) {
            var slice=HardwareReportPagination.slice(output,offset,limit);
            page=slice.text();
            nextOffset=slice.nextOffset();
            hasMore=slice.hasMore();
        }
        boolean completed="COMPLETED".equals(state);
        result.addProperty("total_characters",retained);
        result.addProperty("retained_characters",retained);
        result.addProperty("source_characters_known",completed);
        if(completed)result.addProperty("source_characters",sourceCharacters);
        result.addProperty("output_truncated",completed && outputTruncated);
        result.addProperty("source_complete",completed && !outputTruncated);
        result.addProperty("offset",offset);
        result.addProperty("limit",limit);
        result.addProperty("offset_unit","utf16_code_units");
        result.addProperty("returned",page.length());
        result.addProperty("next_offset",nextOffset);
        result.addProperty("has_more",hasMore);
        result.addProperty("text",page);
        if(!error.isEmpty())result.addProperty("error",error);
        return result;
    }
    @Override public synchronized void close(){
        closed=true;
        worker.shutdownNow();
    }
}
