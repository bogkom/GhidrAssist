package ghidrassist.hardware;

import ghidra.program.model.listing.Program;
import java.util.Objects;
import java.util.function.Supplier;

/** Read-only Ghidra adapter: both Options inventories use one exact owner. */
public final class HardwareRenameReceiptAuditService {
    private HardwareRenameReceiptAuditService(){}
    private static HardwareAnalysisRevision revision(Program program){
        if(program==null)return null;
        String sha=program.getExecutableSHA256();
        return HardwareAnalysisRevision.capture(program,program.getModificationNumber(),
            program.getLanguageID().toString(),sha==null?"UNKNOWN":sha,false);
    }

    public static final class BoundSnapshot {
        private final HardwareAnalysisRevision fence;
        private final HardwareRenameReceiptAudit.Snapshot snapshot;
        private BoundSnapshot(HardwareAnalysisRevision fence,
                HardwareRenameReceiptAudit.Snapshot snapshot){
            this.fence=fence;
            this.snapshot=snapshot;
        }
        public HardwareRenameReceiptAudit.Snapshot snapshot(){return snapshot;}
        public String csv(Supplier<Program> activeProgram){
            Objects.requireNonNull(activeProgram,"Missing active Program supplier");
            return snapshot.csvRevisionBound(fence,()->revision(activeProgram.get()));
        }
    }

    public static BoundSnapshot capture(Program program){
        if(program==null)throw new IllegalArgumentException("Missing Program for rename audit");
        var before=revision(program);
        var functions=HardwareFunctionRenameService.audit(program);
        if(!before.same(revision(program)))
            throw new IllegalStateException("STALE_REVISION during function receipt scan");
        var variables=HardwareScopedVariableService.audit(program);
        var combined=new HardwareRenameReceiptAudit.Snapshot(functions,variables);
        if(!before.same(revision(program)) ||
                before.modificationNumber()!=combined.programRevision() ||
                !Objects.equals(before.sourceSha256(),combined.importSha256()))
            throw new IllegalStateException("STALE_REVISION during combined receipt scan");
        return new BoundSnapshot(before,combined);
    }
}
