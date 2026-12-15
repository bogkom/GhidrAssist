package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * GA-13: one current-revision inventory of surviving function and typed
 * pointer rename receipts. Not an append-only history or authenticated actor
 * journal. Each underlying snapshot independently validates its row states.
 */
public final class HardwareRenameReceiptAudit {
    private HardwareRenameReceiptAudit(){}
    private static final String HEADER=
        "kind,function_entry,receipt_key,variable_kind,ordinal,before_name,"+
        "approved_name,current_name,reviewed_revision,program_revision,"+
        "reviewed_sha256,current_sha256,audit_state,ghidra_source_type,"+
        "pointer_type,auto_parameter,reviewed_storage,current_storage,"+
        "reviewed_type_identity,current_type_identity,reviewed_first_use,"+
        "current_first_use,role,register_evidence,write_sites,operation_origin";
    private static final int COLUMNS=26;
    private static final int MAX_CSV_CHARS=64_000_000;

    public static final class Snapshot {
        private final HardwareFunctionRenameAudit.Snapshot functions;
        private final HardwareScopedVariableReceipt.Snapshot variables;

        private Snapshot(HardwareFunctionRenameAudit.Snapshot functions,
                HardwareScopedVariableReceipt.Snapshot variables) {
            if(functions==null || variables==null ||
                    functions.programRevision()!=variables.revision() ||
                    !Objects.equals(functions.programSourceSha256(),
                        variables.sourceSha256()))
                throw new IllegalArgumentException(
                    "Mixed or missing rename audit revisions");
            this.functions=functions;
            this.variables=variables;
        }

        public HardwareFunctionRenameAudit.Snapshot functions(){ return functions; }
        public HardwareScopedVariableReceipt.Snapshot variables(){ return variables; }

        public long programRevision(){return functions.programRevision();}
        public String importSha256(){return functions.programSourceSha256();}
        public int receiptCount(){return functions.rows().size()+variables.rows().size();}

        private List<String> marker(String kind,String state,String notice){
            String[] cells=new String[COLUMNS];
            Arrays.fill(cells,"");
            cells[0]=kind;
            cells[9]=Long.toString(programRevision());
            cells[11]=importSha256();
            cells[12]=state;
            cells[25]=notice;
            return Arrays.asList(cells);
        }

        public String csv(){
            var out=new StringBuilder(HEADER).append('\n');
            // Include the revision and the two counts even if native Undo
            // has removed every receipt. An empty inventory is not evidence
            // that no changes have ever been approved.
            boolean metadataLoss=append(out,marker("SNAPSHOT","SURVIVING_RECEIPTS_ONLY",
                "Function receipts: "+functions.rows().size()+
                "; pointer receipts: "+variables.rows().size()+
                "; actor UNKNOWN; native Undo can remove receipts; "+
                "read-only snapshot, NOT append-only history or Apply input"));
            int loss=0;
            for(var row:functions.rows()){
                var e=row.receipt();
                var cells=List.of("FUNCTION",address(e.entry()),
                    HardwareFunctionRenameReceipt.optionKey(e.entry()),"","",
                    e.beforeName(),e.afterName(),value(row.currentName()),
                    Long.toString(e.reviewedModification()),Long.toString(programRevision()),
                    e.sourceSha256(),importSha256(),row.state().name(),row.sourceType(),
                    "","","","","","","","",e.role(),e.registers(),
                    Integer.toString(e.writeSites()),e.operationOrigin());
                if(append(out,cells))loss++;
            }
            for(var row:variables.rows()){
                var e=row.receipt();
                var cells=List.of("POINTER_VARIABLE",address(e.function()),e.optionKey(),
                    e.kind().name(),Integer.toString(e.ordinal()),e.beforeName(),
                    e.afterName(),value(row.currentName()),
                    Long.toString(e.reviewedModification()),Long.toString(programRevision()),
                    e.importSha256(),importSha256(),row.state().name(),
                    row.currentName()==null?"UNKNOWN":row.userDefined()?
                        "USER_DEFINED":"NOT_USER_DEFINED (exact SourceType UNKNOWN)",
                    row.currentName()==null?"UNKNOWN":Boolean.toString(row.pointerType()),
                    row.currentName()==null?"UNKNOWN":Boolean.toString(row.autoParameter()),
                    e.storage(),value(row.currentStorage()),e.dataTypeIdentity(),
                    value(row.liveTypeIdentity()),
                    e.hasTypedIdentity()?Integer.toString(e.firstUseOffset()):"UNKNOWN",
                    row.liveFirstUseOffset()==Integer.MIN_VALUE?"UNKNOWN":
                        Integer.toString(row.liveFirstUseOffset()),"","","",e.origin());
                if(append(out,cells))loss++;
            }
            if(loss>0 || metadataLoss)
                append(out,marker("INCOMPLETE_AUDIT_SOURCE","EXPORT_INCOMPLETE",
                    loss+" receipt rows contain truncated cells or normalized source text; "+
                    (metadataLoss?"snapshot metadata lost source text; ":"")+
                    "original typed Options receipts are unchanged"));
            return out.toString();
        }

        /**
         * This read-only audit is intentionally independent of current MCU
         * selection. The caller captures one owner/revision/language/import
         * fence and rechecks the active Program before and after rendering.
         */
        public String csvRevisionBound(HardwareAnalysisRevision captured,
                Supplier<HardwareAnalysisRevision> current){
            if(captured==null || current==null ||
                    captured.modificationNumber()!=programRevision() ||
                    !Objects.equals(captured.sourceSha256(),importSha256()))
                throw new IllegalArgumentException("Wrong combined audit revision fence");
            if(!captured.same(current.get()))
                throw new IllegalStateException("STALE_REVISION combined rename audit");
            String rendered=csv();
            if(!captured.same(current.get()))
                throw new IllegalStateException("STALE_REVISION during combined rename audit");
            return rendered;
        }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Snapshot snapshot))return false;
            return functions.equals(snapshot.functions) &&
                variables.equals(snapshot.variables);
        }

        @Override public int hashCode() {
            return Objects.hash(functions,variables);
        }

        @Override public String toString() {
            return "Snapshot[functions="+functions+", variables="+variables+"]";
        }
    }

    static Snapshot combine(HardwareFunctionRenameAudit.Snapshot functions,
            HardwareScopedVariableReceipt.Snapshot variables) {
        return new Snapshot(functions,variables);
    }

    private static String value(String text){return text==null?"UNKNOWN":text;}
    private static String address(long entry){
        return String.format(Locale.ROOT,"0x%08X",entry);
    }
    private static boolean append(StringBuilder out,List<String> cells){
        if(cells.size()!=COLUMNS)
            throw new IllegalStateException("Invalid combined audit column count");
        boolean loss=cells.stream().anyMatch(HardwareChangeProvenance::losesSource);
        var row=new ArrayList<String>(COLUMNS);
        for(String cell:cells)row.add(HardwareChangeProvenance.cell(cell));
        String line=String.join(",",row);
        if((long)out.length()+line.length()+1>MAX_CSV_CHARS)
            throw new IllegalStateException("Unbounded combined receipt audit CSV");
        out.append(line).append('\n');
        return loss;
    }
}
