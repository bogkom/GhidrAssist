package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.List;

/**
 * Adapter from one completed, current Hardware Analyze result to the detached
 * pure-Java GA-14 comparison model.
 *
 * <p>The supplied revision must be the exact process-local revision already
 * bound into the completed HardwareInventoryService.Report. This prevents a
 * stale report from being relabeled with another Program/revision before it is
 * detached. The caller must still check that revision against the active
 * Ghidra Program immediately before publication. The returned snapshot keeps
 * no Program object and grants no Apply authority.</p>
 */
public final class HardwareFirmwareSnapshotFactory {
    private HardwareFirmwareSnapshotFactory() {}

    public static HardwareFirmwareComparison.Snapshot capture(
            String programPath,HardwareAnalysisRevision revision,
            HardwareInventoryService.Report report) {
        if(revision==null || report==null)
            throw new IllegalArgumentException("Missing analysis snapshot");
        if(!report.sourceRevisionSame(revision))
            throw new IllegalArgumentException(
                "Inventory report does not match requested analysis revision");
        if(!revision.mc68332Selected())
            throw new IllegalArgumentException(
                "Firmware comparison requires explicit MC68332 analysis");
        if(!HardwareAnalysisRevision.isVerifiableExecutableSha256(
                revision.sourceSha256()))
            throw new IllegalArgumentException(
                "Firmware comparison requires executable SHA-256 metadata");

        List<HardwareFirmwareComparison.RegisterObservation> registers=
            new ArrayList<>();
        for(HardwareStartupEvidenceMerge.Row row:report.startupEvidence.rows()) {
            if(!row.possibleWrite())continue;
            boolean completeLiteral=row.status()==
                    HardwareStartupEvidenceMerge.Status.FULL_BYTE_LITERAL_CANDIDATE ||
                row.status()==
                    HardwareStartupEvidenceMerge.Status.FULL_WORD_LITERAL_CANDIDATE;
            boolean canonicalWidth=
                HardwareFirmwareComparison.sourceWidthMatchesCanonicalRegister(
                    row.candidateRegister(),row.widthBits());
            Integer literal=completeLiteral?row.literalWord():null;
            registers.add(new HardwareFirmwareComparison.RegisterObservation(
                row.function(),row.pc(),row.candidateRegister(),
                row.registerAddress(),literal,true,
                row.conditionalOrUncertain() || !completeLiteral ||
                    !canonicalWidth));
        }

        boolean registerComplete=report.cfgSourceComplete &&
            report.cfgSitesOmitted==0 &&
            report.startupEvidence.unboundAliasStores()==0;
        List<HardwareFirmwareComparison.VbrObservation> vbr=new ArrayList<>();
        long omittedVbr=0;
        boolean vbrComplete=false;
        if(report.sourceInventory!=null) {
            for(HardwareResetIndirectVbrCorrelation.Vbr source:
                    report.sourceInventory.vbr())
                vbr.add(new HardwareFirmwareComparison.VbrObservation(
                    source.function(),source.pc(),source.tableBase(),
                    source.uncertain()));
            omittedVbr=report.sourceInventory.omittedVbr();
            vbrComplete=report.sourceInventory.sourceBound() && omittedVbr==0;
        }

        List<HardwareFirmwareComparison.ChipSelectContext> chipSelect=
            new ArrayList<>();
        for(HardwareChipSelectSourceEvidence.Source source:
                report.chipSelectSourceInventory.sources())
            chipSelect.add(new HardwareFirmwareComparison.ChipSelectContext(
                source.function(),source.pc(),source.simBase(),source.words(),
                source.candidateContexts(),source.uncertain()));

        return HardwareFirmwareComparison.snapshot(
            programPath,revision.sourceSha256(),revision.language(),"MC68332",
            revision.modificationNumber(),registers,registerComplete,
            report.cfgSitesOmitted,vbr,vbrComplete,omittedVbr,
            chipSelect,report.chipSelectSourceInventory.complete(),
            report.chipSelectSourceInventory.omitted());
    }
}
