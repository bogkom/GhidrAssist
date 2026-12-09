// @category GhidrAssist.Tests
// Native Ghidra 12.1.4 regression: a decompiler task must not cross Program identities.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Function;
import com.google.gson.JsonObject;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

public class GA18VerifyDecompilerTaskBinding extends GhidraScript {
    private int assertions;
    private void check(boolean ok, String description) {
        assertions++;
        if (!ok) throw new IllegalStateException("GA18 DECOMPILER BINDING FAIL: " + description);
    }

    @Override protected void run() throws Exception {
        if (currentProgram == null || !"synthetic-callgraph.bin".equals(currentProgram.getName()))
            throw new IllegalStateException("Synthetic callgraph fixture only");
        check("68000:BE:32:CPU32".equals(currentProgram.getLanguageID().toString()),
              "CPU32 program identity");
        Function function = currentProgram.getFunctionManager().getFunctionAt(
            currentProgram.getAddressFactory().getAddress("00000100"));
        check(function != null, "bootstrapped synthetic function at 0x100");
        String jar = System.getProperty("ga18.test.jar", "");
        if (jar.isBlank()) throw new IllegalStateException("Missing ga18.test.jar");
        try (URLClassLoader loader = new URLClassLoader(
                new URL[]{Path.of(jar).toUri().toURL()}, getClass().getClassLoader())) {
            Class<?> type = Class.forName("ghidrassist.automation.AutomationDecompiler", true, loader);
            Object instance = type.getConstructor().newInstance();
            Method start = type.getMethod("start", Program.class, Function.class);
            Method status = type.getMethod("status", Program.class, String.class, int.class, int.class);
            try {
                JsonObject receipt = (JsonObject)start.invoke(instance, currentProgram, function);
                String id = receipt.get("task_id").getAsString();
                check(!id.isBlank(), "new task ID returned");
                JsonObject live = (JsonObject)status.invoke(instance, currentProgram, id, 0, 0);
                check(id.equals(live.get("task_id").getAsString()), "current task recognized");
                // Null simulates a changed/no active Program. No second window opens.
                JsonObject switched = (JsonObject)status.invoke(instance, (Program)null, id, 0, 8192);
                check("STALE".equals(switched.get("state").getAsString()),
                      "program switch invalidates task result");
                check(!switched.has("text"), "no old pseudocode transferred");
                boolean rejected = false;
                try {
                    status.invoke(instance, currentProgram, "old-task-id", 0, 8192);
                } catch (InvocationTargetException error) {
                    rejected = error.getCause() instanceof IllegalArgumentException
                        && error.getCause().getMessage().contains("task_id mismatch");
                }
                check(rejected, "wrong task ID rejected");
                // An API task can outlive its read-only status check. The
                // headless analyzer closes currentProgram when post-scripts
                // exit; do not let the test's async decompiler retain it.
                // This is a bounded fixture lifecycle gate, not real ISR.
                long deadline=System.nanoTime()+
                    java.util.concurrent.TimeUnit.SECONDS.toNanos(36);
                JsonObject settled;
                do {
                    settled=(JsonObject)status.invoke(instance,
                        currentProgram,id,0,0);
                    if(!"RUNNING".equals(
                            settled.get("state").getAsString()))break;
                    if(System.nanoTime()>=deadline)
                        throw new IllegalStateException(
                            "Synthetic Decompiler task did not settle before Program close");
                    Thread.sleep(50);
                }while(true);
                check("COMPLETED".equals(settled.get("state").getAsString()) ||
                        "FAILED".equals(settled.get("state").getAsString()),
                    "synthetic Decompiler task finished before Program close");


                // Deterministically exercise production paging with a
                // supplementary Unicode code point. Reflection mutates only
                // this disposable AutomationDecompiler object's retained
                // response; it does not touch the Ghidra Program.
                Field outputField=type.getDeclaredField("output");
                Field stateField=type.getDeclaredField("state");
                Field sourceCharactersField=type.getDeclaredField("sourceCharacters");
                Field outputTruncatedField=type.getDeclaredField("outputTruncated");
                for(Field field:new Field[]{outputField,stateField,
                        sourceCharactersField,outputTruncatedField})
                    field.setAccessible(true);
                String unicode="A\uD83D\uDE00B";
                outputField.set(instance,unicode);
                stateField.set(instance,"COMPLETED");
                sourceCharactersField.setInt(instance,unicode.length());
                outputTruncatedField.setBoolean(instance,false);

                JsonObject first=(JsonObject)status.invoke(
                    instance,currentProgram,id,0,2);
                check("A".equals(first.get("text").getAsString()) &&
                        first.get("next_offset").getAsInt()==1 &&
                        first.get("has_more").getAsBoolean(),
                    "UTF-16 page backs up before surrogate pair");
                check("utf16_code_units".equals(
                        first.get("offset_unit").getAsString()),
                    "Decompiler page declares UTF-16 offset unit");

                JsonObject pair=(JsonObject)status.invoke(
                    instance,currentProgram,id,1,2);
                check("\uD83D\uDE00".equals(pair.get("text").getAsString()) &&
                        pair.get("returned").getAsInt()==2 &&
                        pair.get("next_offset").getAsInt()==3,
                    "supplementary code point transferred intact");

                boolean splitCursorRejected=false;
                try {
                    status.invoke(instance,currentProgram,id,2,2);
                } catch(InvocationTargetException error) {
                    splitCursorRejected=error.getCause() instanceof
                        IllegalArgumentException &&
                        error.getCause().getMessage().contains("surrogate pair");
                }
                check(splitCursorRejected,"cursor inside surrogate pair rejected");

                boolean tinyPageRejected=false;
                try {
                    status.invoke(instance,currentProgram,id,1,1);
                } catch(InvocationTargetException error) {
                    tinyPageRejected=error.getCause() instanceof
                        IllegalArgumentException &&
                        error.getCause().getMessage().contains(
                            "cannot contain next Unicode code point");
                }
                check(tinyPageRejected,"one-unit supplementary page rejected");

                outputField.set(instance,"A\uD83DX");
                boolean malformedRejected=false;
                try {
                    status.invoke(instance,currentProgram,id,0,4);
                } catch(InvocationTargetException error) {
                    malformedRejected=error.getCause() instanceof
                        IllegalArgumentException &&
                        error.getCause().getMessage().contains(
                            "malformed UTF-16");
                }
                check(malformedRejected,"malformed retained UTF-16 rejected");

                Method retain=type.getDeclaredMethod(
                    "retainBoundedOutput",String.class);
                retain.setAccessible(true);
                int max=type.getField("MAX_RETAINED_CHARACTERS").getInt(null);
                String boundary="A".repeat(max-1)+"\uD83D\uDE00";
                String retained=(String)retain.invoke(null,boundary);
                check(retained.length()==max-1,
                    "retention cap backs up before split surrogate pair");
                check(retained.charAt(retained.length()-1)=='A',
                    "retention prefix contains no isolated high surrogate");
            } finally {
                type.getMethod("close").invoke(instance);
            }
        }
        println("GA18 DECOMPILER TASK BINDING PASS: assertions=" + assertions
            + " (real Ghidra synthetic CPU32; no firmware or project writes)");
    }
}
