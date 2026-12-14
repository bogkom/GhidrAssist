package ghidrassist.hardware;

import java.lang.reflect.Modifier;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/** GA-08/13 deterministic serialized receipt integrity and guarded audit. */
public final class HardwareScopedVariableReceiptSelfTest {
    private HardwareScopedVariableReceiptSelfTest(){}
    private static int checks;
    private static void ok(boolean condition,String label){
        checks++;if(!condition)throw new AssertionError(label);
    }
    private static void rejects(Runnable action,String label){
        boolean refused=false;
        try{action.run();}catch(IllegalArgumentException expected){refused=true;}
        ok(refused,label);
    }
    private static void stale(Runnable action,String label){
        boolean refused=false;
        try{action.run();}catch(IllegalStateException expected){refused=true;}
        ok(refused,label);
    }
    public static void main(String[] args) {
        ok(HardwareScopedVariableReceipt.Row.class.getConstructors().length==0 &&
                HardwareScopedVariableReceipt.Snapshot.class.getConstructors().length==0,
            "Derived pointer audit Row/Snapshot have no public constructors");
        ok(HardwareScopedVariableReceipt.Observation.class.getConstructors().length>=2 &&
                java.util.Arrays.stream(
                    HardwareScopedVariableReceipt.Observation.class.getConstructors())
                    .allMatch(ctor->Modifier.isPublic(ctor.getModifiers())),
            "Raw pointer audit Observation remains public input");
        var kind=HardwareScopedVariableReview.Kind.PARAMETER;
        var original=new HardwareScopedVariableReceipt.Entry(0x5a0L,kind,0,
            "stack:00000008:4","param_1","ga_arg_ptr_candidate_0",3,
            "a".repeat(64),"/pointer#length=4",0);
        String serialized=HardwareScopedVariableReceipt.encode(original);
        ok(serialized.startsWith(HardwareScopedVariableReceipt.VERSION+"\t"),
            "New typed pointer approval must serialize a v2 receipt");
        ok(HardwareScopedVariableReceipt.decode(serialized).equals(original) &&
                original.optionKey().equals("PV_000005A0_P_0000") &&
                original.origin().contains("actor UNKNOWN"),
            "Canonical persist/reopen round trip binds Function, kind, ordinal and storage");
        var local=new HardwareScopedVariableReceipt.Entry(0x640L,
            HardwareScopedVariableReview.Kind.LOCAL,0,
            "stack:fffffff8:4","local_8","ga_local_ptr_candidate_0",3,
            "a".repeat(64),"/pointer#length=4",-8);
        var rows=List.of(
            new HardwareScopedVariableReceipt.Observation(
                original.optionKey(),serialized,original.afterName(),
                original.storage(),true,true,false,
                original.dataTypeIdentity(),original.firstUseOffset()),
            new HardwareScopedVariableReceipt.Observation(
                local.optionKey(),HardwareScopedVariableReceipt.encode(local),
                local.afterName(),local.storage(),true,true,false,
                local.dataTypeIdentity(),local.firstUseOffset()));
        var audit=HardwareScopedVariableReceipt.inspect(rows,5,"a".repeat(64));
        var auditAgain=HardwareScopedVariableReceipt.inspect(rows,5,"a".repeat(64));
        ok(audit.equals(auditAgain) && audit.hashCode()==auditAgain.hashCode(),
            "Sealed pointer audit receipts preserve record-style value equality");
        ok(audit.count(HardwareScopedVariableReceipt.State.CURRENT_APPROVED_NAME)==2 &&
                audit.csv().lines().count()==3 &&
                audit.csv().contains("actor UNKNOWN"),
            "Read-only Program Options audit correlates two current approved variables");
        ok(audit.rows().stream().allMatch(r->
                r.receipt().hasTypedIdentity() &&
                r.liveTypeIdentity().equals(r.receipt().dataTypeIdentity()) &&
                r.liveFirstUseOffset()==r.receipt().firstUseOffset()) &&
                audit.csv().contains("reviewed_type_identity,reviewed_first_use,"+
                    "current_type_identity,current_first_use"),
            "Reopened v2 receipt and CSV preserve exact live typed scope");
        var legacy=new HardwareScopedVariableReceipt.Entry(
            original.function(),original.kind(),original.ordinal(),
            original.storage(),original.beforeName(),original.afterName(),
            original.reviewedModification(),original.importSha256());
        String oldBytes=HardwareScopedVariableReceipt.encode(legacy);
        ok(oldBytes.startsWith(HardwareScopedVariableReceipt.LEGACY_VERSION+"\t") &&
                HardwareScopedVariableReceipt.decode(oldBytes).equals(legacy),
            "Historical v1 bytes remain canonically readable without fake type data");
        var oldAudit=HardwareScopedVariableReceipt.inspect(List.of(
            new HardwareScopedVariableReceipt.Observation(
                legacy.optionKey(),oldBytes,legacy.afterName(),
                legacy.storage(),true,true,false,
                original.dataTypeIdentity(),original.firstUseOffset())),
            5,original.importSha256());
        ok(oldAudit.count(HardwareScopedVariableReceipt.State.LEGACY_TYPE_UNVERIFIED)==1 &&
                oldAudit.count(HardwareScopedVariableReceipt.State.CURRENT_APPROVED_NAME)==0,
            "v1 cannot retroactively prove the original pointer datatype/first use");
        var typeChanged=HardwareScopedVariableReceipt.inspect(List.of(
            new HardwareScopedVariableReceipt.Observation(
                original.optionKey(),serialized,original.afterName(),
                original.storage(),true,true,false,"/new_pointer#length=4",0)),
            5,original.importSha256());
        ok(typeChanged.count(HardwareScopedVariableReceipt.State.TYPE_IDENTITY_CHANGED)==1,
            "Changed pointee datatype invalidates a reopened v2 approval");
        var scopeChanged=HardwareScopedVariableReceipt.inspect(List.of(
            new HardwareScopedVariableReceipt.Observation(
                original.optionKey(),serialized,original.afterName(),
                original.storage(),true,true,false,
                original.dataTypeIdentity(),4)),5,original.importSha256());
        ok(scopeChanged.count(HardwareScopedVariableReceipt.State.TYPE_IDENTITY_CHANGED)==1,
            "Changed first-use scope invalidates a reopened v2 approval");
        var noLiveType=HardwareScopedVariableReceipt.inspect(List.of(
            new HardwareScopedVariableReceipt.Observation(
                original.optionKey(),serialized,original.afterName(),
                original.storage(),true,true)),5,original.importSha256());
        ok(noLiveType.count(HardwareScopedVariableReceipt.State.TYPE_IDENTITY_UNVERIFIED)==1,
            "Old source-only observation never certifies new v2 receipt");
        rejects(()->new HardwareScopedVariableReceipt.Entry(
            original.function(),original.kind(),original.ordinal(),
            original.storage(),original.beforeName(),original.afterName(),
            original.reviewedModification(),original.importSha256(),
            original.dataTypeIdentity(),Integer.MIN_VALUE),
            "Incomplete typed receipt is not silently downgraded to v1");
        rejects(()->new HardwareScopedVariableReceipt.Entry(
            original.function(),original.kind(),original.ordinal(),
            original.storage(),original.beforeName(),original.afterName(),
            original.reviewedModification(),original.importSha256(),
            "/pointer\tforged#length=4",0),
            "Control-character-bearing datatype identities cannot enter receipts");
        var revisionOwner=new Object();
        var snapshot=HardwareAnalysisRevision.capture(revisionOwner,5,
            "68000:BE:32:CPU32","a".repeat(64),true);
        ok(audit.csvRevisionBound(snapshot,()->snapshot).equals(audit.csv()),
            "Current Program revision produces identical deterministic CSV");
        var invalid=HardwareAnalysisRevision.capture(revisionOwner,6,
            "68000:BE:32:CPU32","a".repeat(64),true);
        stale(()->audit.csvRevisionBound(snapshot,()->invalid),
            "Native Undo or changed analysis revision invalidates audit export");
        var foreign=HardwareAnalysisRevision.capture(new Object(),5,
            "68000:BE:32:CPU32","a".repeat(64),true);
        stale(()->audit.csvRevisionBound(snapshot,()->foreign),
            "Different Program owner cannot reuse approved variable audit");
        AtomicInteger reads=new AtomicInteger();
        stale(()->audit.csvRevisionBound(snapshot,
            ()->reads.getAndIncrement()==0?snapshot:invalid),
            "Revision race between CSV pre and post check rejects all rows");
        ok(reads.get()==2,"Both revision fences executed");
        var badStorage=HardwareScopedVariableReceipt.inspect(List.of(
            new HardwareScopedVariableReceipt.Observation(
                original.optionKey(),serialized,original.afterName(),
                "stack:0000000c:4",true,true)),5,"a".repeat(64));
        ok(badStorage.count(HardwareScopedVariableReceipt.State.STORAGE_CHANGED)==1,
            "Same ordinal and approved name with changed variable storage fails closed");
        var badType=HardwareScopedVariableReceipt.inspect(List.of(
            new HardwareScopedVariableReceipt.Observation(
                original.optionKey(),serialized,original.afterName(),
                original.storage(),false,true)),5,"a".repeat(64));
        ok(badType.count(HardwareScopedVariableReceipt.State.TYPE_OR_SOURCE_CHANGED)==1,
            "Non-pointer local cannot borrow a pointer approval receipt");
        var badName=HardwareScopedVariableReceipt.inspect(List.of(
            new HardwareScopedVariableReceipt.Observation(
                original.optionKey(),serialized,"human_override",
                original.storage(),true,true)),5,"a".repeat(64));
        ok(badName.count(HardwareScopedVariableReceipt.State.NAME_CHANGED_AFTER_APPROVAL)==1,
            "Manual rename is not still an approved current name");
        var badSha=HardwareScopedVariableReceipt.inspect(rows,5,"b".repeat(64));
        ok(badSha.count(HardwareScopedVariableReceipt.State.SOURCE_CHANGED)==2,
            "Different source import checksum invalidates both function claims");
        var unknownSha=HardwareScopedVariableReceipt.inspect(rows,5,"UNKNOWN");
        ok(unknownSha.count(HardwareScopedVariableReceipt.State.SOURCE_UNVERIFIED)==2,
            "Unknown source provenance is not considered verified");
        for(String untrusted:List.of("unknown","unverified","x".repeat(64))) {
            var badDigest=new HardwareScopedVariableReceipt.Entry(
                original.function(),original.kind(),original.ordinal(),
                original.storage(),original.beforeName(),original.afterName(),
                original.reviewedModification(),untrusted);
            var sameUnknown=HardwareScopedVariableReceipt.inspect(List.of(
                new HardwareScopedVariableReceipt.Observation(
                    original.optionKey(),
                    HardwareScopedVariableReceipt.encode(badDigest),
                    original.afterName(),original.storage(),true,true)),
                5,untrusted);
            ok(sameUnknown.count(
                    HardwareScopedVariableReceipt.State.SOURCE_UNVERIFIED)==1,
                "matching malformed source text cannot certify a variable approval");
        }
        ok(HardwareScopedVariableReceipt.inspect(rows,5,
                "invalid-current-source").count(
                HardwareScopedVariableReceipt.State.SOURCE_UNVERIFIED)==2,
            "valid stored SHA and invalid current source cannot match verified");
        var uppercase=new HardwareScopedVariableReceipt.Entry(
            original.function(),original.kind(),original.ordinal(),
            original.storage(),original.beforeName(),original.afterName(),
            original.reviewedModification(),"A".repeat(64),
            original.dataTypeIdentity(),original.firstUseOffset());
        ok(HardwareScopedVariableReceipt.inspect(List.of(
                new HardwareScopedVariableReceipt.Observation(
                    original.optionKey(),
                    HardwareScopedVariableReceipt.encode(uppercase),
                    original.afterName(),original.storage(),true,true,false,
                    original.dataTypeIdentity(),original.firstUseOffset())),
                5,"a".repeat(64)).count(
                HardwareScopedVariableReceipt.State.CURRENT_APPROVED_NAME)==1,
            "valid upper/lower hexadecimal SHA forms compare as equivalent");
        var absent=HardwareScopedVariableReceipt.inspect(List.of(
            new HardwareScopedVariableReceipt.Observation(
                original.optionKey(),serialized,null,null,false,false)),5,
            "a".repeat(64));
        ok(absent.count(HardwareScopedVariableReceipt.State.VARIABLE_MISSING)==1,
            "Removed parameter is not current approved evidence");
        var duplicateName=new HardwareScopedVariableReceipt.Entry(0x640L,
            kind,0,original.storage(),original.beforeName(),
            original.afterName(),3,"a".repeat(64));
        ok(!original.optionKey().equals(duplicateName.optionKey()),
            "Independent Functions with matching candidate names retain distinct receipt keys");
        rejects(()->HardwareScopedVariableReceipt.decode(
            serialized.substring(0,serialized.length()-1)+"0"),
            "Checksum alteration refuses corrupt transaction receipt");
        rejects(()->HardwareScopedVariableReceipt.decode("GA13-UNKNOWN"),
            "Unexpected schema never silently upgraded");
        rejects(()->HardwareScopedVariableReceipt.inspect(
            List.of(rows.get(0),rows.get(0)),5,"a".repeat(64)),
            "Duplicate persisted Option receipt keys rejected");
        rejects(()->HardwareScopedVariableReceipt.inspect(List.of(
            new HardwareScopedVariableReceipt.Observation(
                local.optionKey(),serialized,original.afterName(),
                original.storage(),true,true)),5,"a".repeat(64)),
            "Receipt cannot be replayed at another function/kind/ordinal key");
        rejects(()->HardwareScopedVariableReceipt.optionKey(0x1000000L,kind,0),
            "Unbounded Function entry refused");
        rejects(()->HardwareScopedVariableReceipt.decode("x".repeat(
            HardwareScopedVariableReceipt.MAX_BYTES+1)),
            "Oversized stored receipt denied");
        rejects(()->audit.csvRevisionBound(
            HardwareAnalysisRevision.capture(revisionOwner,7,
                "68000:BE:32:CPU32","a".repeat(64),true),()->snapshot),
            "Wrong capture revision never legitimizes snapshot");
        boolean immutable=false;
        try{audit.rows().clear();}catch(UnsupportedOperationException expected){
            immutable=true;
        }
        ok(immutable,"Audit rows immutable");
        // Public snapshot state is an observed fact, not a caller's claim.
        // This also protects CSV/Review consumers constructing records
        // directly rather than invoking the live Ghidra audit adapter.
        var parameterRow=audit.rows().get(0);
        ok(parameterRow.pointerType() && parameterRow.userDefined() &&
            !parameterRow.autoParameter() &&
            parameterRow.state()==
                HardwareScopedVariableReceipt.State.CURRENT_APPROVED_NAME,
            "audited row retains all typed Ghidra approval preconditions");
        rejects(()->new HardwareScopedVariableReceipt.Snapshot(List.of(
            new HardwareScopedVariableReceipt.Row(
                original,original.afterName(),original.storage(),
                false,true,false,
                HardwareScopedVariableReceipt.State.CURRENT_APPROVED_NAME)),
            5,"a".repeat(64)),
            "non-pointer local/parameter cannot forge approved source state");
        rejects(()->new HardwareScopedVariableReceipt.Snapshot(List.of(
            new HardwareScopedVariableReceipt.Row(
                original,original.afterName(),original.storage(),
                true,false,false,
                HardwareScopedVariableReceipt.State.CURRENT_APPROVED_NAME)),
            5,"a".repeat(64)),
            "missing USER_DEFINED SourceType cannot forge approved state");
        rejects(()->new HardwareScopedVariableReceipt.Snapshot(List.of(
            new HardwareScopedVariableReceipt.Row(
                original,original.afterName(),original.storage(),
                true,true,true,
                HardwareScopedVariableReceipt.State.CURRENT_APPROVED_NAME)),
            5,"a".repeat(64)),
            "ABI auto/forced parameter cannot inherit a manual name approval");
        rejects(()->new HardwareScopedVariableReceipt.Snapshot(List.of(
            new HardwareScopedVariableReceipt.Row(
                original,"manual_changed_name",original.storage(),
                true,true,false,
                HardwareScopedVariableReceipt.State.CURRENT_APPROVED_NAME)),
            5,"a".repeat(64)),
            "renamed Ghidra symbol cannot preserve CURRENT approval label");
        rejects(()->new HardwareScopedVariableReceipt.Snapshot(List.of(
            parameterRow),5,"b".repeat(64)),
            "another source firmware cannot inherit CURRENT approval");
        rejects(()->new HardwareScopedVariableReceipt.Snapshot(List.of(
            parameterRow),5,"UNKNOWN"),
            "unverified legacy source digest cannot create a verified approval");
        rejects(()->new HardwareScopedVariableReceipt.Snapshot(List.of(
            parameterRow,parameterRow),5,"a".repeat(64)),
            "duplicated Options row cannot be presented as two approved variables");
        rejects(()->new HardwareScopedVariableReceipt.Snapshot(List.of(
            audit.rows().get(1),parameterRow),5,"a".repeat(64)),
            "public variable audit must have deterministic function entry ordering");
        rejects(()->new HardwareScopedVariableReceipt.Snapshot(
            java.util.Arrays.asList(parameterRow,null),5,"a".repeat(64)),
            "null source observation may not silently vanish");
        var changedAuto=HardwareScopedVariableReceipt.inspect(List.of(
            new HardwareScopedVariableReceipt.Observation(
                original.optionKey(),serialized,original.afterName(),
                original.storage(),true,true,true)),5,"a".repeat(64));
        ok(changedAuto.count(
                HardwareScopedVariableReceipt.State.TYPE_OR_SOURCE_CHANGED)==1,
            "post-approval ABI auto/forced parameter becomes unverified");
        var survey=HardwareAnalysisRevision.capture(revisionOwner,5,
            "68000:BE:32:CPU32","a".repeat(64),false);
        rejects(()->audit.csvRevisionBound(survey,()->survey),
            "generic CPU32 revision cannot certify an MC68332 pointer approval report");
        // UTF-8 replaces unmatched surrogates with '?': neither persisted
        // nor live identities may be silently conflated in saved audit CSV.
        for(String malformed:List.of(String.valueOf((char)0xd800),
                String.valueOf((char)0xdc00))) {
            rejects(()->new HardwareScopedVariableReceipt.Entry(
                original.function(),original.kind(),original.ordinal(),
                original.storage()+malformed,original.beforeName(),original.afterName(),
                original.reviewedModification(),original.importSha256(),
                original.dataTypeIdentity(),original.firstUseOffset()),
                "malformed stored storage refused");
            rejects(()->new HardwareScopedVariableReceipt.Entry(
                original.function(),original.kind(),original.ordinal(),
                original.storage(),original.beforeName()+malformed,original.afterName(),
                original.reviewedModification(),original.importSha256(),
                original.dataTypeIdentity(),original.firstUseOffset()),
                "malformed before name refused");
            rejects(()->new HardwareScopedVariableReceipt.Entry(
                original.function(),original.kind(),original.ordinal(),
                original.storage(),original.beforeName(),original.afterName()+malformed,
                original.reviewedModification(),original.importSha256(),
                original.dataTypeIdentity(),original.firstUseOffset()),
                "malformed approved name refused");
            rejects(()->new HardwareScopedVariableReceipt.Entry(
                original.function(),original.kind(),original.ordinal(),
                original.storage(),original.beforeName(),original.afterName(),
                original.reviewedModification(),original.importSha256()+malformed,
                original.dataTypeIdentity(),original.firstUseOffset()),
                "malformed source import metadata refused");
            rejects(()->new HardwareScopedVariableReceipt.Entry(
                original.function(),original.kind(),original.ordinal(),
                original.storage(),original.beforeName(),original.afterName(),
                original.reviewedModification(),original.importSha256(),
                original.dataTypeIdentity()+malformed,original.firstUseOffset()),
                "malformed typed identity refused");
            rejects(()->new HardwareScopedVariableReceipt.Observation(
                original.optionKey(),serialized,original.afterName()+malformed,
                original.storage(),true,true,false,
                original.dataTypeIdentity(),original.firstUseOffset()),
                "malformed live name refused");
            rejects(()->new HardwareScopedVariableReceipt.Observation(
                original.optionKey(),serialized,original.afterName(),
                original.storage()+malformed,true,true,false,
                original.dataTypeIdentity(),original.firstUseOffset()),
                "malformed live storage refused");
            rejects(()->new HardwareScopedVariableReceipt.Observation(
                original.optionKey(),serialized,original.afterName(),
                original.storage(),true,true,false,
                original.dataTypeIdentity()+malformed,original.firstUseOffset()),
                "malformed live type refused");
            rejects(()->new HardwareScopedVariableReceipt.Observation(
                original.optionKey(),serialized+malformed,original.afterName(),
                original.storage(),true,true), "malformed serialized audit refused");
            rejects(()->new HardwareScopedVariableReceipt.Row(
                original,original.afterName()+malformed,original.storage(),
                true,true,false,
                HardwareScopedVariableReceipt.State.CURRENT_APPROVED_NAME),
                "forged public audit row refused");
            rejects(()->new HardwareScopedVariableReceipt.Snapshot(
                audit.rows(),5,"a".repeat(64)+malformed),
                "forged public source snapshot refused");
            rejects(()->HardwareScopedVariableReceipt.inspect(rows,5,
                "a".repeat(64)+malformed),
                "malformed live source metadata refused");
        }
        String emoji=new String(Character.toChars(0x1f680));
        var unicodeReceipt=new HardwareScopedVariableReceipt.Entry(
            original.function(),original.kind(),original.ordinal(),
            original.storage()+emoji,original.beforeName()+emoji,
            original.afterName()+emoji,original.reviewedModification(),
            original.importSha256(),original.dataTypeIdentity()+emoji,
            original.firstUseOffset());
        ok(HardwareScopedVariableReceipt.decode(
                HardwareScopedVariableReceipt.encode(unicodeReceipt))
                .equals(unicodeReceipt),
            "valid supplementary Unicode persists losslessly");
        var unicodeObservation=new HardwareScopedVariableReceipt.Observation(
            unicodeReceipt.optionKey(),
            HardwareScopedVariableReceipt.encode(unicodeReceipt),
            unicodeReceipt.afterName(),unicodeReceipt.storage(),true,true,false,
            unicodeReceipt.dataTypeIdentity(),unicodeReceipt.firstUseOffset());
        ok(HardwareScopedVariableReceipt.inspect(List.of(unicodeObservation),5,
                original.importSha256()).count(
                HardwareScopedVariableReceipt.State.CURRENT_APPROVED_NAME)==1,
            "valid supplementary Unicode retains live type and storage identity");
        // GA-13: the 512-char CSV cell limit may shorten a *valid*
        // persisted typed identity without affecting the true review state.
        // An explicit 18-column summary row must count affected rows, not
        // fields, and a clean audit must retain the old exact row shape.
        String longType="/typedef/"+ "T".repeat(600);
        var longTypedReceipt=new HardwareScopedVariableReceipt.Entry(
            0x800L,HardwareScopedVariableReview.Kind.LOCAL,1,
            "stack:fffffff8:4","local_8","ga_local_ptr_candidate_1",
            8L,"a".repeat(64),longType,4);
        var longTypedObservation=new HardwareScopedVariableReceipt.Observation(
            longTypedReceipt.optionKey(),
            HardwareScopedVariableReceipt.encode(longTypedReceipt),
            longTypedReceipt.afterName(),longTypedReceipt.storage(),
            true,true,false,longType,4);
        var longTypedAudit=HardwareScopedVariableReceipt.inspect(
            List.of(longTypedObservation),9L,"a".repeat(64));
        String longTypedCsv=longTypedAudit.csv();
        ok(longTypedAudit.count(
                HardwareScopedVariableReceipt.State.CURRENT_APPROVED_NAME)==1 &&
            longTypedCsv.contains("[SOURCE_TRUNCATED]") &&
            longTypedCsv.contains("INCOMPLETE_AUDIT_SOURCE") &&
            longTypedCsv.contains("EXPORT_INCOMPLETE") &&
            longTypedCsv.contains("1 rows lost source text") &&
            longTypedCsv.lines().count()==3,
            "typed identity clipping must disclose noncomplete CSV without changing live approval state");
        String[] csvLines=longTypedCsv.split("\\n");
        ok(csvLines[2].split(",",-1).length==18 &&
            csvLines[2].contains("LOCAL_READ_ONLY_CSV"),
            "source-loss summary row preserves every header column and read-only origin");
        var changedTypeObservation=new HardwareScopedVariableReceipt.Observation(
            original.optionKey(),serialized,original.afterName(),
            original.storage(),true,true,false,"/other/"+ "U".repeat(650),
            original.firstUseOffset());
        var combinedLongAudit=HardwareScopedVariableReceipt.inspect(
            List.of(changedTypeObservation,longTypedObservation),
            9L,"a".repeat(64));
        String combinedLongCsv=combinedLongAudit.csv();
        ok(combinedLongAudit.count(
                HardwareScopedVariableReceipt.State.TYPE_IDENTITY_CHANGED)==1 &&
            combinedLongCsv.contains("2 rows lost source text") &&
            combinedLongCsv.lines().count()==4,
            "two independently shortened rows count twice even when one has two long type fields");
        var staleLong=HardwareAnalysisRevision.capture(revisionOwner,10,
            "68000:BE:32:CPU32","a".repeat(64),true);
        var capturedLong=HardwareAnalysisRevision.capture(revisionOwner,9,
            "68000:BE:32:CPU32","a".repeat(64),true);
        stale(()->longTypedAudit.csvRevisionBound(capturedLong,()->staleLong),
            "long-identity CSV still refuses a revision change before publication");
        ok(longTypedAudit.csvRevisionBound(capturedLong,()->capturedLong)
                .equals(longTypedCsv),
            "valid source fence reproduces exact same incomplete CSV receipt");
        ok(audit.csv().lines().count()==3 &&
            !audit.csv().contains("INCOMPLETE_AUDIT_SOURCE"),
            "short typed source rows must not invent a false source-loss record");
        // Short stored/live storage or name source may be normalized
        // in CSV; a current live match is not a lossless export receipt.
        for(int control:new int[]{0,10,13,0x2028,0x2029}) {
            String separator=String.valueOf((char)control);
            var withSeparator=new HardwareScopedVariableReceipt.Entry(
                original.function(),original.kind(),original.ordinal(),
                original.storage()+separator+"tail",
                original.beforeName(),original.afterName(),
                original.reviewedModification(),original.importSha256(),
                original.dataTypeIdentity(),original.firstUseOffset());
            var observation=new HardwareScopedVariableReceipt.Observation(
                withSeparator.optionKey(),
                HardwareScopedVariableReceipt.encode(withSeparator),
                withSeparator.afterName(),withSeparator.storage(),true,true,false,
                withSeparator.dataTypeIdentity(),withSeparator.firstUseOffset());
            var normalized=HardwareScopedVariableReceipt.inspect(
                List.of(observation,rows.get(1)),5,original.importSha256());
            String export=normalized.csv();
            ok(normalized.count(HardwareScopedVariableReceipt.State.CURRENT_APPROVED_NAME)==2 &&
                export.contains(withSeparator.storage().replace(separator," ")) &&
                export.contains("1 rows lost source text") &&
                export.contains("INCOMPLETE_AUDIT_SOURCE") &&
                export.lines().count()==4 &&
                !export.contains(" [SOURCE_TRUNCATED]"),
                "Normalized stored and live storage count as one incomplete audit row");
        }
        System.out.println("GA08/13 POINTER TRANSACTION RECEIPT PASS checks="+checks);
    }
}
