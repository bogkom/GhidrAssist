package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.List;

public final class HardwareFirmwareComparisonSelfTest {
    private HardwareFirmwareComparisonSelfTest() {}
    private static final String A="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String B="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private static final String LANG="68000:BE:32:CPU32";

    private static void ok(boolean value,String reason) {
        if(!value)throw new AssertionError(reason);
    }
    private static void rejected(Runnable action,String reason) {
        boolean bad=false;
        try { action.run(); }
        catch(IllegalArgumentException expected) { bad=true; }
        ok(bad,reason);
    }
    private static HardwareFirmwareComparison.RegisterObservation reg(
            long pc,String name,long address,Integer word,boolean uncertain) {
        return new HardwareFirmwareComparison.RegisterObservation(
            0,pc,name,address,word,true,uncertain);
    }
    private static HardwareFirmwareComparison.VbrObservation vbr(
            long pc,Long base,boolean uncertain) {
        return new HardwareFirmwareComparison.VbrObservation(
            0,pc,base,uncertain);
    }
    private static HardwareFirmwareComparison.Snapshot snap(String path,String sha,
            List<HardwareFirmwareComparison.RegisterObservation> registers,
            boolean registerComplete,long omittedRegisters,
            List<HardwareFirmwareComparison.VbrObservation> vbr,
            boolean vbrComplete,long omittedVbr) {
        return new HardwareFirmwareComparison.Snapshot(path,sha,LANG,"MC68332",7,
            registers,registerComplete,omittedRegisters,
            vbr,vbrComplete,omittedVbr);
    }

    public static void main(String[] args) {
        var base=snap("/left",A,
            List.of(
                reg(0x100,"SIMCR",0xfffa00,0x40ca,false),
                reg(0x102,"CSBAR8",0xfffa6c,0xff80,false),
                reg(0x104,"CSOR8",0xfffa6e,0x7c30,false)),
            true,0,
            List.of(vbr(0x120,0x2000L,false)),true,0);
        var same=snap("/right",B,
            List.of(
                reg(0x200,"SIMCR",0xfffa00,0x40ca,false),
                reg(0x202,"CSBAR8",0xfffa6c,0xff80,false),
                reg(0x204,"CSOR8",0xfffa6e,0x7c30,false)),
            true,0,
            List.of(vbr(0x220,0x2000L,false)),true,0);
        var identical=HardwareFirmwareComparison.compare(base,same);
        ok(!identical.evidenceChanged() && identical.deltas().isEmpty() &&
            !identical.sameOriginalExecutableSha(),
            "relocated source PCs with identical candidate values are not config deltas");

        var changed=snap("/right",B,
            List.of(
                reg(0x200,"SIMCR",0xfffa00,0x4848,false),
                reg(0x202,"CSBAR8",0xfffa6c,0xff00,false),
                reg(0x204,"CSOR8",0xfffa6e,0x7c30,false),
                reg(0x206,"SYPCR",0xfffa21,0x00ac,false)),
            true,0,
            List.of(vbr(0x220,0x3000L,false)),true,0);
        var diff=HardwareFirmwareComparison.compare(base,changed);
        ok(diff.exactCandidateChanges()==3 && diff.rightOnly()==1 &&
            diff.ambiguousChanges()==0 && diff.incompleteSourceChanges()==0,
            "exact SIMCR, CSBAR and VBR candidate changes plus one added source");
        ok(diff.deltas().stream().anyMatch(d->
                d.kind()==HardwareFirmwareComparison.Kind.CHIP_SELECT_WORD &&
                d.identity().startsWith("CSBAR8@") &&
                d.state()==HardwareFirmwareComparison.State.EXACT_CANDIDATE_CHANGE),
            "chip-select register source change is classified separately");
        ok(diff.deltas().stream().anyMatch(d->
                d.kind()==HardwareFirmwareComparison.Kind.VBR_BASE &&
                d.state()==HardwareFirmwareComparison.State.EXACT_CANDIDATE_CHANGE),
            "exact bounded VBR candidate base change");
        ok(diff.render().contains("STATIC SOURCE EVIDENCE ONLY") &&
            diff.render().contains("No active SIMCR/MM") &&
            diff.render().contains("physical chip-select map") &&
            diff.render().contains("import metadata"),
            "render keeps static/runtime and SHA provenance boundaries");

        var conflict=snap("/conflict",B,
            List.of(
                reg(0x200,"SIMCR",0xfffa00,0x40ca,false),
                reg(0x202,"SIMCR",0xfffa00,0x4848,false)),
            true,0,List.of(),true,0);
        var conflictDiff=HardwareFirmwareComparison.compare(
            snap("/one",A,List.of(reg(0x100,"SIMCR",0xfffa00,0x40ca,false)),
                true,0,List.of(),true,0),
            conflict);
        ok(conflictDiff.ambiguousChanges()==1 &&
            conflictDiff.exactCandidateChanges()==0,
            "multiple source literals never become exact configuration");

        var uncertain=snap("/uncertain",B,
            List.of(reg(0x200,"SIMCR",0xfffa00,0x4848,true)),
            true,0,List.of(vbr(0x220,0x3000L,true)),true,0);
        var uncertainDiff=HardwareFirmwareComparison.compare(base,uncertain);
        ok(uncertainDiff.ambiguousChanges()>=1 &&
            uncertainDiff.deltas().stream().anyMatch(d->
                d.kind()==HardwareFirmwareComparison.Kind.VBR_BASE &&
                d.state()==HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE),
            "uncertain writes/VBR remain ambiguous");

        var incomplete=snap("/incomplete",B,
            List.of(reg(0x200,"SIMCR",0xfffa00,0x4848,false)),
            false,3,List.of(vbr(0x220,0x3000L,false)),false,2);
        var incompleteDiff=HardwareFirmwareComparison.compare(base,incomplete);
        ok(incompleteDiff.incompleteSourceChanges()>=2 &&
            incompleteDiff.exactCandidateChanges()==0 &&
            incompleteDiff.deltas().stream().allMatch(d->
                d.state()==HardwareFirmwareComparison.State.UNKNOWN_DUE_TO_INCOMPLETE_SOURCE),
            "omitted inventory blocks exact and negative configuration claims");

        var noRight=snap("/empty",B,List.of(),true,0,List.of(),true,0);
        var removal=HardwareFirmwareComparison.compare(base,noRight);
        ok(removal.leftOnly()==4 && removal.exactCandidateChanges()==0,
            "complete source absence is source-only, never an executed removal");

        var sameSha=HardwareFirmwareComparison.compare(base,
            snap("/copy",A,base.registers(),true,0,base.vbr(),true,0));
        ok(sameSha.sameOriginalExecutableSha() &&
            sameSha.render().contains("not a digest of edited Ghidra project state"),
            "same import SHA is not misrepresented as current project equality");

        List<HardwareFirmwareComparison.RegisterObservation> manyLeft=new ArrayList<>();
        List<HardwareFirmwareComparison.RegisterObservation> manyRight=new ArrayList<>();
        for(int i=0;i<300;i++) {
            long pc=0x1000L+i*2L;
            long addr=0xff0000L+i;
            manyLeft.add(reg(pc,"REG",addr,i&0xffff,false));
            manyRight.add(reg(pc+0x1000,"REG",addr,(i+1)&0xffff,false));
        }
        var bounded=HardwareFirmwareComparison.compare(
            snap("/many-a",A,manyLeft,true,0,List.of(),true,0),
            snap("/many-b",B,manyRight,true,0,List.of(),true,0));
        ok(bounded.exactCandidateChanges()==300 &&
            bounded.deltas().size()==HardwareFirmwareComparison.MAX_DELTA_ROWS &&
            bounded.omittedDeltas()==44 &&
            bounded.render().contains("BOUNDED DISPLAY"),
            "large diff remains bounded with explicit omitted count");

        rejected(()->new HardwareFirmwareComparison.Snapshot(
            "/x","not-a-sha",LANG,"MC68332",0,List.of(),true,0,
            List.of(),true,0),
            "invalid source SHA rejected");
        rejected(()->new HardwareFirmwareComparison.Snapshot(
            "/x",A,LANG,"CPU32",0,List.of(),true,0,List.of(),true,0),
            "generic CPU32 cannot enter model-specific compare");
        rejected(()->new HardwareFirmwareComparison.Snapshot(
            "/x",A,LANG,"MC68332",0,List.of(),true,1,List.of(),true,0),
            "complete inventory cannot report omitted rows");
        rejected(()->new HardwareFirmwareComparison.Snapshot(
            "/x",A,LANG,"MC68332",0,
            List.of(reg(0x100,"SIMCR",0xfffa00,0x40ca,false),
                    reg(0x100,"SIMCR",0xfffa00,0x40ca,false)),
            true,0,List.of(),true,0),
            "duplicate source identity rejected");
        rejected(()->HardwareFirmwareComparison.compare(base,
            new HardwareFirmwareComparison.Snapshot(
                "/other",B,"x86:LE:64:default","MC68332",0,
                List.of(),true,0,List.of(),true,0)),
            "different Ghidra languages not compared");

        System.out.println("GA-14 firmware configuration comparison: PASS");
    }
}
