package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;

/**
 * GA-13: read-only, revision-snapshot audit of existing transactional
 * function-rename receipts and their current Ghidra symbol state.
 *
 * This does NOT create an append-only Undo log, authenticate a human/AI
 * actor or invent history erased by Ghidra Undo. Missing/malformed data
 * fails closed rather than being reported as approved.
 */
public final class HardwareFunctionRenameAudit {
    private HardwareFunctionRenameAudit() {}

    public static final int MAX_ROWS=4096;

    public enum State {
        CURRENT_APPROVED_NAME, NAME_CHANGED_AFTER_APPROVAL,
        FUNCTION_MISSING, SOURCE_CHANGED, SOURCE_UNVERIFIED, SOURCE_TYPE_CHANGED
    }

    /** One stored Options value and the corresponding live Function lookup. */
    public record Observation(String optionKey,String serialized,
            String currentName,String sourceType) {
        public Observation {
            if(optionKey==null || serialized==null ||
                    optionKey.length()>64 ||
                    serialized.length()>HardwareFunctionRenameReceipt.MAX_RECEIPT_BYTES ||
                    (currentName!=null && currentName.length()>512) ||
                    (sourceType!=null && sourceType.length()>64))
                throw new IllegalArgumentException("Malformed rename audit observation");
        }
    }

    public record Row(HardwareFunctionRenameReceipt.Entry receipt,
                      String currentName,String sourceType,State state) {
        public Row {
            if(receipt==null || sourceType==null || state==null ||
                    (currentName!=null && currentName.length()>512) ||
                    sourceType.length()>64)
                throw new IllegalArgumentException("Incomplete rename audit row");
        }
        public String origin() { return receipt.operationOrigin(); }
    }

    /** Recompute a saved operation state from the exact current symbol
     * and import-source observations. A caller-supplied State is never
     * evidence of approval by itself. */
    private static State classify(HardwareFunctionRenameReceipt.Entry receipt,
            String name,String type,String programSourceSha256) {
        if(name==null)return State.FUNCTION_MISSING;
        if(!HardwareAnalysisRevision.isVerifiableExecutableSha256(
                    receipt.sourceSha256()) ||
                !HardwareAnalysisRevision.isVerifiableExecutableSha256(
                    programSourceSha256))
            return State.SOURCE_UNVERIFIED;
        if(!receipt.sourceSha256().equalsIgnoreCase(programSourceSha256))
            return State.SOURCE_CHANGED;
        if(!name.equals(receipt.afterName()))
            return State.NAME_CHANGED_AFTER_APPROVAL;
        if(!"USER_DEFINED".equals(type))
            return State.SOURCE_TYPE_CHANGED;
        return State.CURRENT_APPROVED_NAME;
    }

    public record Snapshot(List<Row> rows,long programRevision,
                           String programSourceSha256) {
        public Snapshot {
            if(rows==null || rows.size()>MAX_ROWS || programRevision<0 ||
                    programSourceSha256==null || programSourceSha256.length()>128)
                throw new IllegalArgumentException("Invalid audit snapshot");
            long prior=-1;
            for(Row row:rows) {
                if(row==null || row.receipt().entry()<=prior ||
                        row.state()!=classify(row.receipt(),row.currentName(),
                            row.sourceType(),programSourceSha256))
                    throw new IllegalArgumentException(
                        "Forged, unordered or contradictory rename audit state");
                prior=row.receipt().entry();
            }
            rows=List.copyOf(rows);
        }
        /** CSV is an evidence export, never instructions for Apply. */
        public String csv() {
            StringBuilder b=new StringBuilder(
                "function_entry,before_name,approved_name,current_name,"+
                "reviewed_modification,program_modification,import_sha256,"+
                "current_import_sha256,role,register_evidence,write_sites,"+
                "ghidra_source_type,audit_state,operation_origin\n");
            int sourceLossRows=0;
            for(Row r:rows) {
                var e=r.receipt();
                List<String> cells=List.of(
                        HardwareFunctionRenameReceipt.optionKey(e.entry()),
                        e.beforeName(),e.afterName(),
                        r.currentName()==null?"(function missing)":r.currentName(),
                        Long.toString(e.reviewedModification()),
                        Long.toString(programRevision),e.sourceSha256(),
                        programSourceSha256,e.role(),e.registers(),
                        Integer.toString(e.writeSites()),r.sourceType(),
                        r.state().name(),r.origin());
                if(cells.stream().anyMatch(HardwareChangeProvenance::losesSource))
                    sourceLossRows++;
                for(int col=0;col<cells.size();col++) {
                    if(b.length()>64_000_000)
                        throw new IllegalStateException("Unbounded audit CSV");
                    if(col>0)b.append(',');
                    b.append(HardwareChangeProvenance.cell(cells.get(col)));
                }
                b.append('\n');
            }
            if(sourceLossRows>0) {
                // A receipt that lost bytes to a Unicode repair or cell
                // limit cannot be presented as a complete approval history.
                // Preserve all 14 columns and never turn this CSV into
                // input for Apply or an authenticated actor journal.
                List<String> incomplete=List.of(
                    "INCOMPLETE_AUDIT_SOURCE",
                    "", "", "", "", "", "", "", "", "",
                    Integer.toString(sourceLossRows)+" rows lost source text",
                    "UNKNOWN","EXPORT_INCOMPLETE","LOCAL_READ_ONLY_CSV");
                for(int col=0;col<incomplete.size();col++) {
                    if(col>0)b.append(',');
                    b.append(HardwareChangeProvenance.cell(incomplete.get(col)));
                }
                b.append('\n');
            }
            return b.toString();
        }
        /**
         * A saved read-only Options audit must never be exported as CURRENT
         * after an intervening Ghidra edit/Undo/Redo or Program switch.
         * A process-local modification token cannot be persisted across JVMs.
         *
         * Fail closed before and after CSV assembly: one stale row must not
         * leak as a partially built export. The caller supplies a fresh
         * Program-bound revision snapshot each time.
         */
        public String csvRevisionBound(HardwareAnalysisRevision captured,
                Supplier<HardwareAnalysisRevision> current) {
            if(captured==null || current==null ||
                    !captured.mc68332Selected() ||
                    captured.modificationNumber()!=programRevision ||
                    !java.util.Objects.equals(captured.sourceSha256(),
                        programSourceSha256))
                throw new IllegalArgumentException(
                    "Rename audit export has no matching revision fence");
            if(!captured.same(current.get()))
                throw new IllegalStateException(
                    "STALE_REVISION: rename audit CSV no longer current");
            String payload=csv();
            if(!captured.same(current.get()))
                throw new IllegalStateException(
                    "STALE_REVISION: rename audit changed during CSV export");
            return payload;
        }

        public long count(State state) {
            return rows.stream().filter(r->r.state()==state).count();
        }
    }

    /**
     * Decode and correlate only saved Options belonging to GA-13.
     * No guessed default actor, no silently ignored malformed option,
     * no replacement for the current live Function source classification.
     */
    public static Snapshot inspect(List<Observation> observations,
            long programRevision,String programSourceSha256) {
        if(observations==null || observations.size()>MAX_ROWS ||
                programRevision<0 || programSourceSha256==null || programSourceSha256.length()>128)
            throw new IllegalArgumentException("Unbounded rename audit inventory");
        List<Row> rows=new ArrayList<>(observations.size());
        Set<String> keys=new HashSet<>();
        for(Observation observation:observations) {
            if(observation==null || !keys.add(observation.optionKey()))
                throw new IllegalArgumentException("Null/duplicate rename audit key");
            var receipt=HardwareFunctionRenameReceipt.decode(observation.serialized());
            if(!HardwareFunctionRenameReceipt.optionKey(receipt.entry())
                    .equals(observation.optionKey()))
                throw new IllegalArgumentException("Receipt key/entry mismatch");
            String name=observation.currentName();
            String type=observation.sourceType()==null?"UNKNOWN":observation.sourceType();
            State state=classify(receipt,name,type,programSourceSha256);
            rows.add(new Row(receipt,name,type,state));
        }
        rows.sort(Comparator.comparingLong(row->row.receipt().entry()));
        return new Snapshot(rows,programRevision,programSourceSha256);
    }
}
