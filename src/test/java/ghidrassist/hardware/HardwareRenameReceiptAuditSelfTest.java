package ghidrassist.hardware;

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
        var f=functions(10,SHA,"SIM_INIT");
        var v=variables(10,SHA,"ptr_arg_0","/byte *#length=4");
        var both=new HardwareRenameReceiptAudit.Snapshot(f,v);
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
        refuses(()->new HardwareRenameReceiptAudit.Snapshot(f,variables(11,SHA,
            "ptr_arg_0","/byte *#length=4")),"different revisions refused");
        refuses(()->new HardwareRenameReceiptAudit.Snapshot(f,variables(10,"b".repeat(64),
            "ptr_arg_0","/byte *#length=4")),"different import hashes refused");
        refuses(()->new HardwareRenameReceiptAudit.Snapshot(null,v),"missing inventory refused");
        var divergent=new HardwareRenameReceiptAudit.Snapshot(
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
        var empty=new HardwareRenameReceiptAudit.Snapshot(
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
