package ghidrassist.hardware;

import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/** Deterministic combined receipt inventory; no Ghidra runtime needed. */
public final class HardwareRenameReceiptAuditSelfTest {
    private static int checks;
    private static final String SHA="a".repeat(64);
    private static void ok(boolean b,String why){
        checks++;if(!b)throw new AssertionError(why);
    }
    private static void refuses(Runnable task,String why){
        boolean refused=false;
        try{task.run();}catch(IllegalArgumentException | IllegalStateException expected){refused=true;}
        ok(refused,why);
    }
    private static HardwareFunctionRenameAudit.Snapshot functions(long rev,String sha,String name){
        var e=new HardwareFunctionRenameReceipt.Entry(0x100,5,SHA,"FUN_00000100",
            "SIM_INIT","CONFIGURE","SIMCR|SYPCR|CSPAR0",3);
        return HardwareFunctionRenameAudit.inspect(List.of(
            new HardwareFunctionRenameAudit.Observation(
                HardwareFunctionRenameReceipt.optionKey(e.entry()),
                HardwareFunctionRenameReceipt.encode(e),name,"USER_DEFINED")),rev,sha);
    }
    private static HardwareScopedVariableReceipt.Snapshot variables(long rev,String sha,
            String name,String type){
        var e=new HardwareScopedVariableReceipt.Entry(0x100,
            HardwareScopedVariableReview.Kind.PARAMETER,0,"Stack[0x4]:4",
            "param_1","ptr_arg_0",6,SHA,"/byte *#length=4",0);
        return HardwareScopedVariableReceipt.inspect(List.of(
            new HardwareScopedVariableReceipt.Observation(e.optionKey(),
                HardwareScopedVariableReceipt.encode(e),name,e.storage(),
                true,true,false,type,0)),rev,sha);
    }
    // A strict count for quoted one-line CSV. Embedded doubled quotes are
    // consumed without confusing data commas with delimiters.
    private static int columns(String line){
        int n=1;boolean quoted=false;
        for(int i=0;i<line.length();i++){
            char c=line.charAt(i);
            if(c=='"'){
                if(quoted && i+1<line.length() && line.charAt(i+1)=='"')i++;
                else quoted=!quoted;
            }else if(c==',' && !quoted)n++;
        }
        ok(!quoted,"balanced CSV quoting");
        return n;
    }
    public static void main(String[] args){
        ok(HardwareRenameReceiptAudit.Snapshot.class.getConstructors().length==0,
            "Combined rename audit Snapshot has no public constructor");
        try {
            var combine=HardwareRenameReceiptAudit.class.getDeclaredMethod(
                "combine",HardwareFunctionRenameAudit.Snapshot.class,
                HardwareScopedVariableReceipt.Snapshot.class);
            ok(!Modifier.isPublic(combine.getModifiers()),
                "Combined audit factory remains package-local");
        } catch(NoSuchMethodException missing) {
            throw new AssertionError(missing);
        }
        ok(HardwareFunctionRenameAudit.Row.class.getConstructors().length==0 &&
                HardwareFunctionRenameAudit.Snapshot.class.getConstructors().length==0,
            "Function derived audit types have no public constructors");
        ok(HardwareScopedVariableReceipt.Row.class.getConstructors().length==0 &&
                HardwareScopedVariableReceipt.Snapshot.class.getConstructors().length==0,
            "Pointer derived audit types have no public constructors");
        var f=functions(10,SHA,"SIM_INIT");
        var v=variables(10,SHA,"ptr_arg_0","/byte *#length=4");
        // Public Row constructors must enforce the same input budgets
        // as Observation, including when a caller bypasses inspect().
        var fr=f.rows().get(0);
        var vr=v.rows().get(0);
        refuses(()->new HardwareFunctionRenameAudit.Row(fr.receipt(),
            "x".repeat(513),fr.sourceType(),fr.state()),"direct function name bound");
        refuses(()->new HardwareFunctionRenameAudit.Row(fr.receipt(),
            fr.currentName(),"x".repeat(65),fr.state()),"direct source type bound");
        refuses(()->new HardwareScopedVariableReceipt.Row(vr.receipt(),
            "x".repeat(513),vr.currentStorage(),true,true,false,
            vr.liveTypeIdentity(),vr.liveFirstUseOffset(),vr.state()),"direct variable name bound");
        refuses(()->new HardwareScopedVariableReceipt.Row(vr.receipt(),
            vr.currentName(),"x".repeat(513),true,true,false,
            vr.liveTypeIdentity(),vr.liveFirstUseOffset(),vr.state()),"direct variable storage bound");
        String huge="x".repeat(8192);
        refuses(()->new HardwareFunctionRenameAudit.Observation("FN_00000100",
            huge,null,null),"oversized function observation");
        refuses(()->new HardwareScopedVariableReceipt.Observation("PV_00000100_P_0000",
            huge,null,null,false,false),"oversized variable observation");
        refuses(()->HardwareFunctionRenameReceipt.decode(huge),"oversized function decode");
        refuses(()->HardwareScopedVariableReceipt.decode(huge),"oversized variable decode");
        // Character prechecks must not substitute for the UTF-8 byte limit.
        refuses(()->HardwareFunctionRenameReceipt.decode("\u03a9".repeat(
            HardwareFunctionRenameReceipt.MAX_RECEIPT_BYTES)),"function byte budget");
        refuses(()->HardwareScopedVariableReceipt.decode("\u03a9".repeat(
            HardwareScopedVariableReceipt.MAX_BYTES)),"variable byte budget");
        ok(new HardwareFunctionRenameAudit.Row(fr.receipt(),"x".repeat(512),
            "x".repeat(64),fr.state()).currentName().length()==512,
            "exact function row budget allowed");
        ok(new HardwareScopedVariableReceipt.Row(vr.receipt(),"x".repeat(512),
            "x".repeat(512),true,true,false,vr.liveTypeIdentity(),
            vr.liveFirstUseOffset(),vr.state()).currentStorage().length()==512,
            "exact variable row budget allowed");
        var both=HardwareRenameReceiptAudit.combine(f,v);
        var bothAgain=HardwareRenameReceiptAudit.combine(
            functions(10,SHA,"SIM_INIT"),
            variables(10,SHA,"ptr_arg_0","/byte *#length=4"));
        ok(both.equals(bothAgain) && both.hashCode()==bothAgain.hashCode(),
            "Sealed combined audit preserves record-style value equality");
        String csv=both.csv();
        ok(both.receiptCount()==2 && both.programRevision()==10 && SHA.equals(both.importSha256()),
            "one shared revision and both categories");
        ok(csv.lines().count()==4 && csv.contains("\"FUNCTION\",\"0x00000100\",\"FN_00000100\"") &&
            csv.contains("\"POINTER_VARIABLE\",\"0x00000100\",\"PV_00000100_P_0000\""),
            "distinct function and variable receipt identities even at same entry");
        ok(csv.contains("Function receipts: 1; pointer receipts: 1") &&
            csv.contains("actor UNKNOWN") && csv.contains("NOT append-only history or Apply input"),
            "honest scope, no authenticated actor or replay");
        ok(csv.lines().filter(line->line.contains("\"CURRENT_APPROVED_NAME\"")).count()==2 &&
            csv.contains("/byte *#length=4") && csv.contains("SIMCR|SYPCR|CSPAR0"),
            "retain original classification and source details");
        for(String line:csv.lines().toList())ok(columns(line)==26,"fixed 26-column schema");
        ok(csv.equals(both.csv()),"deterministic combined export");
        refuses(()->HardwareRenameReceiptAudit.combine(f,variables(11,SHA,
            "ptr_arg_0","/byte *#length=4")),"different revisions refused");
        refuses(()->HardwareRenameReceiptAudit.combine(f,variables(10,"b".repeat(64),
            "ptr_arg_0","/byte *#length=4")),"different import hashes refused");
        refuses(()->HardwareRenameReceiptAudit.combine(null,v),"missing inventory refused");
        var divergent=HardwareRenameReceiptAudit.combine(
            functions(10,SHA,"=1+2,\"renamed\"\nother"),
            variables(10,SHA,"ptr_arg_0","/changed#"+"x".repeat(600)));
        String changed=divergent.csv();
        ok(changed.contains("NAME_CHANGED_AFTER_APPROVAL") &&
            changed.contains("TYPE_IDENTITY_CHANGED") &&
            changed.contains("\"'=1+2,\"\"renamed\"\" other\"") &&
            changed.contains("SOURCE_TRUNCATED") &&
            changed.contains("2 receipt rows contain truncated cells or normalized source text"),
            "formula quoting, loss counting once per row, changed names/type");
        for(String line:changed.lines().toList())ok(columns(line)==26,"loss marker schema");
        var empty=HardwareRenameReceiptAudit.combine(
            HardwareFunctionRenameAudit.inspect(List.of(),10,SHA),
            HardwareScopedVariableReceipt.inspect(List.of(),10,SHA));
        ok(empty.receiptCount()==0 && empty.csv().lines().count()==2 &&
            empty.csv().contains("native Undo can remove receipts"),
            "zero current receipts not invented historical absence");
        Object owner=new Object();
        var fence=HardwareAnalysisRevision.capture(owner,10,"68000:BE:32:CPU32",SHA,false);
        var other=HardwareAnalysisRevision.capture(new Object(),10,"68000:BE:32:CPU32",SHA,false);
        var newer=HardwareAnalysisRevision.capture(owner,11,"68000:BE:32:CPU32",SHA,false);
        ok(both.csvRevisionBound(fence,()->fence).equals(csv),"read-only without explicit MCU selection");
        refuses(()->both.csvRevisionBound(fence,()->other),"same-hash distinct owner refused");
        refuses(()->both.csvRevisionBound(fence,()->newer),"stale revision refused");
        refuses(()->both.csvRevisionBound(fence,()->null),"closed Program refused");
        refuses(()->both.csvRevisionBound(newer,()->newer),"wrong snapshot fence refused");
        var reads=new AtomicInteger();
        refuses(()->both.csvRevisionBound(fence,()->reads.getAndIncrement()==0?fence:newer),
            "revision race during render refused");
        ok(reads.get()==2,"before and after publication fence");
        System.out.println("HardwareRenameReceiptAuditSelfTest PASS checks="+checks);
    }
}
