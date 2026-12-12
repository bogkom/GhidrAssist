package ghidrassist.hardware;

import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.List;

public final class HardwareFirmwareComparisonSelfTest {
    private HardwareFirmwareComparisonSelfTest() {}
    private static final String A="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String B="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private static final String LANG=HardwareFirmwareComparison.MC68332_LANGUAGE;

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
        return HardwareFirmwareComparison.snapshot(path,sha,LANG,"MC68332",7,
            registers,registerComplete,omittedRegisters,
            vbr,vbrComplete,omittedVbr,List.of(),true,0);
    }

    private static HardwareFirmwareComparison.ChipSelectContext cs(
            long function,long pc,int candidates,boolean uncertain,
            Integer bar,Integer or,Integer par) {
        return csAt(function,pc,0xfff000L,candidates,uncertain,bar,or,par);
    }
    private static HardwareFirmwareComparison.ChipSelectContext csAt(
            long function,long pc,long simBase,int candidates,boolean uncertain,
            Integer bar,Integer or,Integer par) {
        java.util.Map<String,Integer> words=new java.util.LinkedHashMap<>();
        if(bar!=null)words.put("CSBAR0",bar);
        if(or!=null)words.put("CSOR0",or);
        if(par!=null)words.put("CSPAR0",par);
        return new HardwareFirmwareComparison.ChipSelectContext(
            function,pc,simBase,words,candidates,uncertain);
    }

    private static HardwareFirmwareComparison.Snapshot snapCs(String path,
            String sha,List<HardwareFirmwareComparison.ChipSelectContext> contexts,
            boolean complete,long omitted) {
        return HardwareFirmwareComparison.snapshot(path,sha,LANG,"MC68332",7,
            List.of(),true,0,List.of(),true,0,contexts,complete,omitted);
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
        ok(HardwareFirmwareComparison.Report.class.getConstructors().length==0 &&
                java.util.Arrays.stream(
                    HardwareFirmwareComparison.Report.class
                        .getDeclaredConstructors())
                    .allMatch(ctor->Modifier.isPrivate(ctor.getModifiers())),
            "comparison Report receipt must be constructible only by the comparator");
        ok(HardwareFirmwareComparison.Snapshot.class.getConstructors().length==0 &&
                java.util.Arrays.stream(
                    HardwareFirmwareComparison.Snapshot.class
                        .getDeclaredConstructors())
                    .allMatch(ctor->Modifier.isPrivate(ctor.getModifiers())),
            "firmware Snapshot receipt must be publicly readable but privately constructed");
        rejected(()->new HardwareFirmwareComparison.Delta(
                HardwareFirmwareComparison.Kind.PERIPHERAL_REGISTER,
                "SIMCR@MC68332_MM_ALIAS","left","right",
                HardwareFirmwareComparison.State.EXACT_CANDIDATE_CHANGE,0,1),
            "exact delta requires retained sources on both sides");
        rejected(()->new HardwareFirmwareComparison.Delta(
                HardwareFirmwareComparison.Kind.PERIPHERAL_REGISTER,
                "SIMCR@MC68332_MM_ALIAS","left","right",
                HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE,1,0),
            "ambiguous delta requires retained sources on both sides");
        rejected(()->new HardwareFirmwareComparison.Delta(
                HardwareFirmwareComparison.Kind.PERIPHERAL_REGISTER,
                "SIMCR@MC68332_MM_ALIAS","left","right",
                HardwareFirmwareComparison.State.SOURCE_ONLY_LEFT,1,1),
            "left-only delta cannot retain right-side sources");
        rejected(()->new HardwareFirmwareComparison.Delta(
                HardwareFirmwareComparison.Kind.PERIPHERAL_REGISTER,
                "SIMCR@MC68332_MM_ALIAS","left","right",
                HardwareFirmwareComparison.State.SOURCE_ONLY_RIGHT,1,1),
            "right-only delta cannot retain left-side sources");
        rejected(()->new HardwareFirmwareComparison.Delta(
                HardwareFirmwareComparison.Kind.PERIPHERAL_REGISTER,
                "SIMCR@MC68332_MM_ALIAS","left","right",
                HardwareFirmwareComparison.State.SOURCE_ONLY_LEFT,0,0),
            "source-only delta must retain its claimed source side");
        ok(new HardwareFirmwareComparison.Delta(
                HardwareFirmwareComparison.Kind.VBR_BASE,
                "MOVEC_VBR_CANDIDATE_BASE","left","right",
                HardwareFirmwareComparison.State.UNKNOWN_DUE_TO_INCOMPLETE_SOURCE,
                0,0).leftSources()==0,
            "incomplete-source delta may legitimately retain no bounded rows");
        rejected(()->new HardwareFirmwareComparison.Delta(
                HardwareFirmwareComparison.Kind.SOURCE_INVENTORY_STATUS,
                "REGISTER_SOURCE_INVENTORY","left","right",
                HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE,1,1),
            "source-inventory status delta must remain UNKNOWN");
        rejected(()->new HardwareFirmwareComparison.Delta(
                HardwareFirmwareComparison.Kind.SOURCE_INVENTORY_STATUS,
                "NOT_THE_REGISTER_INVENTORY","left","right",
                HardwareFirmwareComparison.State.UNKNOWN_DUE_TO_INCOMPLETE_SOURCE,0,0),
            "source-inventory status delta requires canonical identity");
        rejected(()->new HardwareFirmwareComparison.Delta(
                HardwareFirmwareComparison.Kind.UNMODELED_REGISTER_SOURCE,
                "LEGACY_REG@0xFF0000","left","right",
                HardwareFirmwareComparison.State.EXACT_CANDIDATE_CHANGE,1,1),
            "unmodeled register sources cannot claim exact candidate changes");
        var sameObservedRegisterButIncomplete=HardwareFirmwareComparison.compare(
            snap("/complete-reg",A,
                List.of(reg(0x100,"SIMCR",0xfffa00,0x40ca,false)),
                true,0,List.of(),true,0),
            snap("/incomplete-reg",B,
                List.of(reg(0x200,"SIMCR",0xfffa00,0x40ca,false)),
                false,1,List.of(),true,0));
        ok(sameObservedRegisterButIncomplete.exactCandidateChanges()==0 &&
            sameObservedRegisterButIncomplete.incompleteSourceChanges()==1 &&
            sameObservedRegisterButIncomplete.deltas().size()==1 &&
            sameObservedRegisterButIncomplete.deltas().get(0).state()==
                HardwareFirmwareComparison.State.UNKNOWN_DUE_TO_INCOMPLETE_SOURCE,
            "identical observed register literal cannot hide incomplete inventory");

        var emptyIncompleteRegisters=HardwareFirmwareComparison.compare(
            snap("/empty-incomplete-reg",A,List.of(),false,1,List.of(),true,0),
            snap("/empty-complete-reg",B,List.of(),true,0,List.of(),true,0));
        ok(emptyIncompleteRegisters.evidenceChanged() &&
            emptyIncompleteRegisters.incompleteSourceChanges()==1 &&
            emptyIncompleteRegisters.deltas().size()==1 &&
            emptyIncompleteRegisters.deltas().get(0).kind()==
                HardwareFirmwareComparison.Kind.SOURCE_INVENTORY_STATUS &&
            emptyIncompleteRegisters.deltas().get(0).identity()
                .equals("REGISTER_SOURCE_INVENTORY") &&
            emptyIncompleteRegisters.render().contains("complete=false") &&
            !emptyIncompleteRegisters.render().contains(
                "no candidate configuration delta"),
            "empty incomplete register scan must remain visible as UNKNOWN source status");

        var sameObservedVbrButIncomplete=HardwareFirmwareComparison.compare(
            snap("/complete-vbr",A,List.of(),true,0,
                List.of(vbr(0x120,0x2000L,false)),true,0),
            snap("/incomplete-vbr",B,List.of(),true,0,
                List.of(vbr(0x220,0x2000L,false)),false,1));
        ok(sameObservedVbrButIncomplete.incompleteSourceChanges()==1 &&
            sameObservedVbrButIncomplete.deltas().size()==1 &&
            sameObservedVbrButIncomplete.deltas().get(0).kind()==
                HardwareFirmwareComparison.Kind.VBR_BASE &&
            sameObservedVbrButIncomplete.deltas().get(0).state()==
                HardwareFirmwareComparison.State.UNKNOWN_DUE_TO_INCOMPLETE_SOURCE,
            "identical observed VBR base cannot hide incomplete VBR inventory");

        var emptyIncompleteVbr=HardwareFirmwareComparison.compare(
            snap("/empty-vbr-a",A,List.of(),true,0,List.of(),false,1),
            snap("/empty-vbr-b",B,List.of(),true,0,List.of(),true,0));
        ok(emptyIncompleteVbr.incompleteSourceChanges()==1 &&
            emptyIncompleteVbr.deltas().size()==1 &&
            emptyIncompleteVbr.deltas().get(0).kind()==
                HardwareFirmwareComparison.Kind.VBR_BASE &&
            emptyIncompleteVbr.deltas().get(0).leftSources()==0 &&
            emptyIncompleteVbr.deltas().get(0).rightSources()==0,
            "empty incomplete VBR scan must remain visible as UNKNOWN evidence");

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

        var aliasLeft=snap("/alias-left",A,
            List.of(reg(0x160,"SYPCR",0x7ffa21,0xac,false)),
            true,0,List.of(),true,0);
        var aliasRight=snap("/alias-right",B,
            List.of(reg(0x260,"SYPCR",0xfffa21,0xac,false)),
            true,0,List.of(),true,0);
        var aliasDiff=HardwareFirmwareComparison.compare(aliasLeft,aliasRight);
        ok(aliasDiff.exactCandidateChanges()==0 &&
            aliasDiff.ambiguousChanges()==1 &&
            aliasDiff.leftOnly()==0 && aliasDiff.rightOnly()==0 &&
            aliasDiff.deltas().size()==1 &&
            aliasDiff.deltas().get(0).kind()==
                HardwareFirmwareComparison.Kind.PERIPHERAL_REGISTER &&
            aliasDiff.deltas().get(0).state()==
                HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE &&
            aliasDiff.deltas().get(0).identity()
                .equals("SYPCR@MC68332_MM_ALIAS") &&
            aliasDiff.deltas().get(0).leftEvidence().contains("0x7FFA21") &&
            aliasDiff.deltas().get(0).rightEvidence().contains("0xFFFA21"),
            "MM0/MM1 source-address change for one modeled register is one ambiguous alias delta");

        var sameAliasChanged=HardwareFirmwareComparison.compare(
            snap("/same-alias-a",A,
                List.of(reg(0x160,"SYPCR",0xfffa21,0xac,false)),
                true,0,List.of(),true,0),
            snap("/same-alias-b",B,
                List.of(reg(0x260,"SYPCR",0xfffa21,0xad,false)),
                true,0,List.of(),true,0));
        ok(sameAliasChanged.exactCandidateChanges()==1 &&
            sameAliasChanged.ambiguousChanges()==0 &&
            sameAliasChanged.deltas().size()==1 &&
            sameAliasChanged.deltas().get(0).identity()
                .equals("SYPCR@MC68332_MM_ALIAS"),
            "same canonical alias with exact differing byte literals remains exact source change");

        var referenceVsUnknownWrite=HardwareFirmwareComparison.compare(
            snap("/reference-reg",A,
                List.of(new HardwareFirmwareComparison.RegisterObservation(
                    0,0x160,"SIMCR",0xfffa00,null,false,false)),
                true,0,List.of(),true,0),
            snap("/unknown-write-reg",B,
                List.of(new HardwareFirmwareComparison.RegisterObservation(
                    0,0x260,"SIMCR",0xfffa00,null,true,false)),
                true,0,List.of(),true,0));
        ok(referenceVsUnknownWrite.ambiguousChanges()==1 &&
            referenceVsUnknownWrite.deltas().size()==1 &&
            referenceVsUnknownWrite.deltas().get(0).state()==
                HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE &&
            referenceVsUnknownWrite.deltas().get(0).leftEvidence()
                .contains("writes=0") &&
            referenceVsUnknownWrite.deltas().get(0).rightEvidence()
                .contains("writes=1"),
            "reference-only versus unknown write remains visible source-quality evidence");

        var uncertainRegisterComposition=HardwareFirmwareComparison.compare(
            snap("/uncertain-reg-a",A,
                List.of(
                    new HardwareFirmwareComparison.RegisterObservation(
                        0,0x160,"SIMCR",0xfffa00,0x40ca,true,true),
                    new HardwareFirmwareComparison.RegisterObservation(
                        0,0x168,"SIMCR",0xfffa00,0x40ca,true,false)),
                true,0,List.of(),true,0),
            snap("/uncertain-reg-b",B,
                List.of(
                    new HardwareFirmwareComparison.RegisterObservation(
                        0,0x260,"SIMCR",0xfffa00,0x40ca,true,true),
                    new HardwareFirmwareComparison.RegisterObservation(
                        0,0x268,"SIMCR",0xfffa00,0x40ca,true,true)),
                true,0,List.of(),true,0));
        ok(uncertainRegisterComposition.ambiguousChanges()==1 &&
            uncertainRegisterComposition.deltas().size()==1 &&
            uncertainRegisterComposition.deltas().get(0).leftEvidence()
                .contains("uncertain=1") &&
            uncertainRegisterComposition.deltas().get(0).rightEvidence()
                .contains("uncertain=2"),
            "changed uncertain-register source composition cannot collapse to equality");

        var uncertainVbrComposition=HardwareFirmwareComparison.compare(
            snap("/uncertain-vbr-a",A,List.of(),true,0,
                List.of(
                    vbr(0x120,0x2000L,true),
                    vbr(0x128,0x2000L,false)),true,0),
            snap("/uncertain-vbr-b",B,List.of(),true,0,
                List.of(
                    vbr(0x220,0x2000L,true),
                    vbr(0x228,0x2000L,true)),true,0));
        ok(uncertainVbrComposition.ambiguousChanges()==1 &&
            uncertainVbrComposition.deltas().size()==1 &&
            uncertainVbrComposition.deltas().get(0).leftEvidence()
                .contains("uncertain=1") &&
            uncertainVbrComposition.deltas().get(0).rightEvidence()
                .contains("uncertain=2"),
            "changed uncertain-VBR source composition cannot collapse to equality");

        var unknownBaseComposition=HardwareFirmwareComparison.compare(
            snap("/unknown-base-a",A,List.of(),true,0,
                List.of(
                    vbr(0x120,0x2000L,true),
                    vbr(0x128,null,true)),true,0),
            snap("/unknown-base-b",B,List.of(),true,0,
                List.of(
                    vbr(0x220,0x2000L,true),
                    vbr(0x228,0x2000L,true)),true,0));
        ok(unknownBaseComposition.ambiguousChanges()==1 &&
            unknownBaseComposition.deltas().size()==1 &&
            unknownBaseComposition.deltas().get(0).leftEvidence()
                .contains("unknown_base=1") &&
            unknownBaseComposition.deltas().get(0).rightEvidence()
                .contains("unknown_base=0"),
            "unknown-base source composition remains visible even with same base set");

        var uncertaintyMovedBetweenRegisterLiterals=
            HardwareFirmwareComparison.compare(
                snap("/uncertain-literal-a",A,
                    List.of(
                        new HardwareFirmwareComparison.RegisterObservation(
                            0,0x160,"SIMCR",0xfffa00,0x40ca,true,true),
                        new HardwareFirmwareComparison.RegisterObservation(
                            0,0x168,"SIMCR",0xfffa00,0x4848,true,false)),
                    true,0,List.of(),true,0),
                snap("/uncertain-literal-b",B,
                    List.of(
                        new HardwareFirmwareComparison.RegisterObservation(
                            0,0x260,"SIMCR",0xfffa00,0x40ca,true,false),
                        new HardwareFirmwareComparison.RegisterObservation(
                            0,0x268,"SIMCR",0xfffa00,0x4848,true,true)),
                    true,0,List.of(),true,0));
        ok(uncertaintyMovedBetweenRegisterLiterals.ambiguousChanges()==1 &&
            uncertaintyMovedBetweenRegisterLiterals.deltas().size()==1 &&
            uncertaintyMovedBetweenRegisterLiterals.deltas().get(0)
                .leftEvidence().contains("0x40CA:1/u1") &&
            uncertaintyMovedBetweenRegisterLiterals.deltas().get(0)
                .leftEvidence().contains("0x4848:1/u0") &&
            uncertaintyMovedBetweenRegisterLiterals.deltas().get(0)
                .rightEvidence().contains("0x40CA:1/u0") &&
            uncertaintyMovedBetweenRegisterLiterals.deltas().get(0)
                .rightEvidence().contains("0x4848:1/u1"),
            "uncertainty moving between retained register literals must remain visible");

        var registerMultiplicityRedistributed=
            HardwareFirmwareComparison.compare(
                snap("/literal-count-a",A,
                    List.of(
                        reg(0x160,"SIMCR",0xfffa00,0x40ca,false),
                        reg(0x168,"SIMCR",0xfffa00,0x40ca,false),
                        reg(0x170,"SIMCR",0xfffa00,0x4848,false)),
                    true,0,List.of(),true,0),
                snap("/literal-count-b",B,
                    List.of(
                        reg(0x260,"SIMCR",0xfffa00,0x40ca,false),
                        reg(0x268,"SIMCR",0xfffa00,0x4848,false),
                        reg(0x270,"SIMCR",0xfffa00,0x4848,false)),
                    true,0,List.of(),true,0));
        ok(registerMultiplicityRedistributed.ambiguousChanges()==1 &&
            registerMultiplicityRedistributed.deltas().size()==1 &&
            registerMultiplicityRedistributed.deltas().get(0)
                .leftEvidence().contains("0x40CA:2/u0") &&
            registerMultiplicityRedistributed.deltas().get(0)
                .rightEvidence().contains("0x4848:2/u0"),
            "same register value set with redistributed per-literal multiplicity cannot collapse to equality");

        var uncertaintyMovedBetweenVbrBases=HardwareFirmwareComparison.compare(
            snap("/vbr-quality-a",A,List.of(),true,0,
                List.of(
                    vbr(0x120,0x2000L,true),
                    vbr(0x128,0x3000L,false)),true,0),
            snap("/vbr-quality-b",B,List.of(),true,0,
                List.of(
                    vbr(0x220,0x2000L,false),
                    vbr(0x228,0x3000L,true)),true,0));
        ok(uncertaintyMovedBetweenVbrBases.ambiguousChanges()==1 &&
            uncertaintyMovedBetweenVbrBases.deltas().size()==1 &&
            uncertaintyMovedBetweenVbrBases.deltas().get(0)
                .leftEvidence().contains("0x002000:1/u1") &&
            uncertaintyMovedBetweenVbrBases.deltas().get(0)
                .leftEvidence().contains("0x003000:1/u0") &&
            uncertaintyMovedBetweenVbrBases.deltas().get(0)
                .rightEvidence().contains("0x002000:1/u0") &&
            uncertaintyMovedBetweenVbrBases.deltas().get(0)
                .rightEvidence().contains("0x003000:1/u1"),
            "uncertainty moving between retained VBR bases must remain visible");

        var vbrMultiplicityRedistributed=HardwareFirmwareComparison.compare(
            snap("/vbr-count-a",A,List.of(),true,0,
                List.of(
                    vbr(0x120,0x2000L,false),
                    vbr(0x128,0x2000L,false),
                    vbr(0x130,0x3000L,false)),true,0),
            snap("/vbr-count-b",B,List.of(),true,0,
                List.of(
                    vbr(0x220,0x2000L,false),
                    vbr(0x228,0x3000L,false),
                    vbr(0x230,0x3000L,false)),true,0));
        ok(vbrMultiplicityRedistributed.ambiguousChanges()==1 &&
            vbrMultiplicityRedistributed.deltas().size()==1 &&
            vbrMultiplicityRedistributed.deltas().get(0)
                .leftEvidence().contains("0x002000:2/u0") &&
            vbrMultiplicityRedistributed.deltas().get(0)
                .rightEvidence().contains("0x003000:2/u0"),
            "same VBR base set with redistributed per-base multiplicity cannot collapse to equality");

        var sameValueDifferentMultiplicity=HardwareFirmwareComparison.compare(
            snap("/same-value-count-a",A,
                List.of(reg(0x160,"SYPCR",0xfffa21,0xac,false)),
                true,0,List.of(),true,0),
            snap("/same-value-count-b",B,
                List.of(
                    reg(0x260,"SYPCR",0xfffa21,0xac,false),
                    reg(0x268,"SYPCR",0xfffa21,0xac,false)),
                true,0,List.of(),true,0));
        ok(sameValueDifferentMultiplicity.exactCandidateChanges()==0 &&
            sameValueDifferentMultiplicity.ambiguousChanges()==1 &&
            sameValueDifferentMultiplicity.deltas().size()==1 &&
            sameValueDifferentMultiplicity.deltas().get(0).state()==
                HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE &&
            sameValueDifferentMultiplicity.deltas().get(0).leftSources()==1 &&
            sameValueDifferentMultiplicity.deltas().get(0).rightSources()==2,
            "same register value/address with changed source multiplicity remains visible evidence");

        var sameVbrDifferentMultiplicity=HardwareFirmwareComparison.compare(
            snap("/same-vbr-count-a",A,List.of(),true,0,
                List.of(vbr(0x120,0x2000L,false)),true,0),
            snap("/same-vbr-count-b",B,List.of(),true,0,
                List.of(
                    vbr(0x220,0x2000L,false),
                    vbr(0x228,0x2000L,false)),true,0));
        ok(sameVbrDifferentMultiplicity.exactCandidateChanges()==0 &&
            sameVbrDifferentMultiplicity.ambiguousChanges()==1 &&
            sameVbrDifferentMultiplicity.deltas().size()==1 &&
            sameVbrDifferentMultiplicity.deltas().get(0).kind()==
                HardwareFirmwareComparison.Kind.VBR_BASE &&
            sameVbrDifferentMultiplicity.deltas().get(0).state()==
                HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE &&
            sameVbrDifferentMultiplicity.deltas().get(0).leftSources()==1 &&
            sameVbrDifferentMultiplicity.deltas().get(0).rightSources()==2,
            "same VBR base with changed MOVEC source multiplicity remains visible evidence");

        var repeatedSameAlias=HardwareFirmwareComparison.compare(
            snap("/repeat-reg-a",A,
                List.of(
                    reg(0x160,"SYPCR",0xfffa21,0xac,false),
                    reg(0x168,"SYPCR",0xfffa21,0xac,false)),
                true,0,List.of(),true,0),
            snap("/repeat-reg-b",B,
                List.of(reg(0x260,"SYPCR",0xfffa21,0xad,false)),
                true,0,List.of(),true,0));
        ok(repeatedSameAlias.exactCandidateChanges()==0 &&
            repeatedSameAlias.ambiguousChanges()==1 &&
            repeatedSameAlias.deltas().size()==1 &&
            repeatedSameAlias.deltas().get(0).state()==
                HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE &&
            repeatedSameAlias.deltas().get(0).leftSources()==2 &&
            repeatedSameAlias.deltas().get(0).rightSources()==1,
            "multiple same-value register source sites cannot satisfy one-source exactness");

        var repeatedVbr=HardwareFirmwareComparison.compare(
            snap("/repeat-vbr-a",A,List.of(),true,0,
                List.of(
                    vbr(0x120,0x2000L,false),
                    vbr(0x128,0x2000L,false)),true,0),
            snap("/repeat-vbr-b",B,List.of(),true,0,
                List.of(vbr(0x220,0x3000L,false)),true,0));
        ok(repeatedVbr.exactCandidateChanges()==0 &&
            repeatedVbr.ambiguousChanges()==1 &&
            repeatedVbr.deltas().size()==1 &&
            repeatedVbr.deltas().get(0).kind()==
                HardwareFirmwareComparison.Kind.VBR_BASE &&
            repeatedVbr.deltas().get(0).state()==
                HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE &&
            repeatedVbr.deltas().get(0).leftSources()==2 &&
            repeatedVbr.deltas().get(0).rightSources()==1,
            "multiple same-base MOVEC sources cannot satisfy one-source VBR exactness");

        var multiAlias=snap("/multi-alias",A,
            List.of(
                reg(0x160,"SYPCR",0x7ffa21,0xac,false),
                reg(0x168,"SYPCR",0xfffa21,0xac,false)),
            true,0,List.of(),true,0);
        var multiAliasDiff=HardwareFirmwareComparison.compare(
            multiAlias,aliasRight);
        ok(multiAliasDiff.exactCandidateChanges()==0 &&
            multiAliasDiff.ambiguousChanges()==1 &&
            multiAliasDiff.deltas().get(0).leftEvidence().contains("0x7FFA21") &&
            multiAliasDiff.deltas().get(0).leftEvidence().contains("0xFFFA21"),
            "both MM aliases in one complete source inventory remain ambiguous");

        var byteLeft=snap("/byte-left",A,
            List.of(reg(0x180,"SYPCR",0xfffa21,0xac,false)),
            true,0,List.of(),true,0);
        var byteRight=snap("/byte-right",B,
            List.of(reg(0x280,"SYPCR",0xfffa21,0xad,false)),
            true,0,List.of(),true,0);
        var byteDiff=HardwareFirmwareComparison.compare(byteLeft,byteRight);
        ok(byteDiff.exactCandidateChanges()==1 &&
            byteDiff.ambiguousChanges()==0 &&
            byteDiff.deltas().size()==1 &&
            byteDiff.deltas().get(0).identity().startsWith("SYPCR@") &&
            byteDiff.deltas().get(0).state()==
                HardwareFirmwareComparison.State.EXACT_CANDIDATE_CHANGE &&
            byteDiff.deltas().get(0).leftEvidence().contains("0x00AC") &&
            byteDiff.deltas().get(0).rightEvidence().contains("0x00AD"),
            "exact full-byte SYPCR source change must survive detached comparison");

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

        var csLeft=snapCs("/cs-left",A,
            List.of(cs(0x100,0x120,1,false,0x387c,0x7c30,0x2f7f)),
            true,0);
        var csAliasSameWords=snapCs("/cs-alias-same",B,
            List.of(csAt(0x300,0x320,0x7ff000L,1,false,
                0x387c,0x7c30,0x2f7f)),
            true,0);
        var csAliasSameDiff=HardwareFirmwareComparison.compare(
            csLeft,csAliasSameWords);
        ok(csAliasSameDiff.exactCandidateChanges()==0 &&
            csAliasSameDiff.ambiguousChanges()==1 &&
            csAliasSameDiff.deltas().size()==1 &&
            csAliasSameDiff.deltas().get(0).kind()==
                HardwareFirmwareComparison.Kind.CHIP_SELECT_WINDOW &&
            csAliasSameDiff.deltas().get(0).identity()
                .equals("FUNCTION_LOCAL_CS_CONTEXTS") &&
            csAliasSameDiff.deltas().get(0).state()==
                HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE &&
            csAliasSameDiff.deltas().get(0).leftEvidence().contains("MM1") &&
            csAliasSameDiff.deltas().get(0).rightEvidence().contains("MM0"),
            "identical CS words at different SIM bases remain one ambiguous source-context change");

        var csAliasChangedWords=snapCs("/cs-alias-words",B,
            List.of(csAt(0x300,0x320,0x7ff000L,1,false,
                0x387d,0x7c30,0x2f7f)),
            true,0);
        var csAliasChangedDiff=HardwareFirmwareComparison.compare(
            csLeft,csAliasChangedWords);
        ok(csAliasChangedDiff.exactCandidateChanges()==0 &&
            csAliasChangedDiff.ambiguousChanges()>0 &&
            csAliasChangedDiff.deltas().stream().noneMatch(d->
                d.kind()==HardwareFirmwareComparison.Kind.CHIP_SELECT_WINDOW &&
                d.state()==HardwareFirmwareComparison.State.EXACT_CANDIDATE_CHANGE) &&
            csAliasChangedDiff.deltas().stream().allMatch(d->
                d.leftEvidence().contains("MM1") &&
                d.rightEvidence().contains("MM0")),
            "different SIM bases prevent exact decoded CS-window claims even when words differ");

        var csRight=snapCs("/cs-right",B,
            List.of(cs(0x300,0x320,1,false,0x387d,0x7c30,0x2f7f)),
            true,0);
        var csExact=HardwareFirmwareComparison.compare(csLeft,csRight);
        ok(csExact.deltas().stream().anyMatch(d->
                d.kind()==HardwareFirmwareComparison.Kind.CHIP_SELECT_WINDOW &&
                "CS0".equals(d.identity()) &&
                d.state()==HardwareFirmwareComparison.State.EXACT_CANDIDATE_CHANGE &&
                d.leftEvidence().contains("range=") &&
                d.rightEvidence().contains("range=")),
            "single exact function-local contexts expose conditional CS0 window delta");

        var csMulti=snapCs("/cs-multi",B,
            List.of(
                cs(0x300,0x320,1,false,0x387d,0x7c30,0x2f7f),
                cs(0x400,0x420,1,false,0x387e,0x7c30,0x2f7f)),
            true,0);
        var csAmbiguous=HardwareFirmwareComparison.compare(csLeft,csMulti);
        ok(csAmbiguous.deltas().stream().anyMatch(d->
                d.kind()==HardwareFirmwareComparison.Kind.CHIP_SELECT_WINDOW &&
                "FUNCTION_LOCAL_CS_CONTEXTS".equals(d.identity()) &&
                d.state()==HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE) &&
            csAmbiguous.deltas().stream().noneMatch(d->
                d.kind()==HardwareFirmwareComparison.Kind.CHIP_SELECT_WINDOW &&
                d.state()==HardwareFirmwareComparison.State.EXACT_CANDIDATE_CHANGE),
            "multiple function contexts are never combined into an exact CS map");

        var csBranchAlternative=snapCs("/cs-branch",B,
            List.of(cs(0x300,0x320,2,false,0x387d,0x7c30,0x2f7f)),
            true,0);
        var csBranchDiff=HardwareFirmwareComparison.compare(csLeft,csBranchAlternative);
        ok(csBranchDiff.deltas().stream().anyMatch(d->
                d.kind()==HardwareFirmwareComparison.Kind.CHIP_SELECT_WINDOW &&
                d.state()==HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE),
            "multiple branch/source candidates within one function remain ambiguous");

        var csIncomplete=snapCs("/cs-incomplete",B,
            List.of(cs(0x300,0x320,1,false,0x387d,0x7c30,0x2f7f)),
            false,1);
        var csUnknown=HardwareFirmwareComparison.compare(csLeft,csIncomplete);
        ok(csUnknown.deltas().stream().anyMatch(d->
                d.kind()==HardwareFirmwareComparison.Kind.CHIP_SELECT_WINDOW &&
                d.state()==HardwareFirmwareComparison.State.UNKNOWN_DUE_TO_INCOMPLETE_SOURCE),
            "omitted chip-select contexts prevent exact delta claims");

        var csPartial=snapCs("/cs-partial",B,
            List.of(cs(0x300,0x320,1,false,0x387d,null,0x2f7f)),
            true,0);
        var csPartialDiff=HardwareFirmwareComparison.compare(csLeft,csPartial);
        ok(csPartialDiff.deltas().stream().anyMatch(d->
                d.kind()==HardwareFirmwareComparison.Kind.CHIP_SELECT_WINDOW &&
                "CS0".equals(d.identity()) &&
                d.state()==HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE),
            "missing CSOR/CSPAR evidence cannot become exact window change");

        var sameSha=HardwareFirmwareComparison.compare(base,
            snap("/copy",A,base.registers(),true,0,base.vbr(),true,0));
        ok(sameSha.sameOriginalExecutableSha() &&
            sameSha.render().contains("not a digest of edited Ghidra project state"),
            "same import SHA is not misrepresented as current project equality");

        var sameShaRegister=HardwareFirmwareComparison.compare(
            snap("/same-reg-left",A,
                List.of(reg(0x100,"SIMCR",0xfffa00,0x40ca,false)),
                true,0,List.of(),true,0),
            snap("/same-reg-right",A,
                List.of(reg(0x200,"SIMCR",0xfffa00,0x4848,false)),
                true,0,List.of(),true,0));
        ok(sameShaRegister.sameOriginalExecutableSha() &&
                sameShaRegister.exactCandidateChanges()==0 &&
                sameShaRegister.ambiguousChanges()==1 &&
                sameShaRegister.deltas().size()==1 &&
                sameShaRegister.deltas().get(0).state()==
                    HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE &&
                sameShaRegister.render().contains(
                    "ambiguous analysis divergence, never an exact firmware candidate change") &&
                sameShaRegister.render().contains(
                    "source-only and incomplete-source states keep their more specific classifications"),
            "same executable SHA must downgrade exact register delta to analysis ambiguity");

        var sameShaVbr=HardwareFirmwareComparison.compare(
            snap("/same-vbr-left",A,List.of(),true,0,
                List.of(vbr(0x120,0x2000L,false)),true,0),
            snap("/same-vbr-right",A,List.of(),true,0,
                List.of(vbr(0x220,0x3000L,false)),true,0));
        ok(sameShaVbr.exactCandidateChanges()==0 &&
                sameShaVbr.ambiguousChanges()==1 &&
                sameShaVbr.deltas().stream().allMatch(d->
                    d.kind()==HardwareFirmwareComparison.Kind.VBR_BASE &&
                    d.state()==HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE),
            "same executable SHA must downgrade exact VBR delta to analysis ambiguity");

        var sameShaCs=HardwareFirmwareComparison.compare(
            snapCs("/same-cs-left",A,
                List.of(cs(0x300,0x320,1,false,0x387d,0x7c30,0x2f7f)),
                true,0),
            snapCs("/same-cs-right",A,
                List.of(cs(0x400,0x420,1,false,0x397d,0x7c30,0x2f7f)),
                true,0));
        ok(sameShaCs.exactCandidateChanges()==0 &&
                sameShaCs.ambiguousChanges()>0 &&
                sameShaCs.deltas().stream().noneMatch(d->
                    d.state()==HardwareFirmwareComparison.State.EXACT_CANDIDATE_CHANGE) &&
                sameShaCs.deltas().stream().anyMatch(d->
                    d.kind()==HardwareFirmwareComparison.Kind.CHIP_SELECT_WINDOW &&
                    d.state()==HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE),
            "same executable SHA must downgrade exact chip-select delta to analysis ambiguity");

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
        ok(bounded.exactCandidateChanges()==0 &&
            bounded.ambiguousChanges()==300 &&
            bounded.deltas().size()==HardwareFirmwareComparison.MAX_DELTA_ROWS &&
            bounded.omittedDeltas()==44 &&
            bounded.deltas().stream().allMatch(d->
                d.state()==HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE &&
                d.leftEvidence().contains("UNMODELED_REGISTER") &&
                d.rightEvidence().contains("UNMODELED_REGISTER")) &&
            bounded.render().contains("BOUNDED DISPLAY"),
            "large unmodeled diff remains ambiguous and bounded with explicit omitted count");

        rejected(()->new HardwareFirmwareComparison.RegisterObservation(
            0x100,0x120,"SIMCR",0xfffa00,0x40ca,false,false),
            "reference-only detached register row cannot carry a literal");
        ok(new HardwareFirmwareComparison.RegisterObservation(
                0x100,0x120,"SIMCR",0xfffa00,null,false,false)
                .literalWord()==null,
            "reference-only detached register row without literal remains valid");
        ok(new HardwareFirmwareComparison.RegisterObservation(
                0x100,0x120,"SIMCR",0xfffa00,null,true,true)
                .uncertain(),
            "unknown detached write remains representable without fabricating a literal");
        rejected(()->new HardwareFirmwareComparison.VbrObservation(
            0x300,0x320,null,false),
            "unknown VBR base must remain explicitly uncertain");
        ok(new HardwareFirmwareComparison.VbrObservation(
                0x300,0x320,null,true).uncertain(),
            "uncertain VBR source without a base remains valid");

        rejected(()->new HardwareFirmwareComparison.RegisterObservation(
            0x101,0x120,"SYPCR",0xfffa21,0xac,true,false),
            "odd CPU32 register-source function entry rejected");
        rejected(()->new HardwareFirmwareComparison.RegisterObservation(
            0x100,0x121,"SYPCR",0xfffa21,0xac,true,false),
            "odd CPU32 register-source instruction PC rejected");
        ok(new HardwareFirmwareComparison.RegisterObservation(
                0x100,0x120,"SYPCR",0xfffa21,0xac,true,false)
                .address()==0xfffa21L,
            "odd byte-register MMIO address remains valid; only source identity is aligned");
        rejected(()->new HardwareFirmwareComparison.VbrObservation(
            0x301,0x320,0x2000L,false),
            "odd CPU32 VBR-source function entry rejected");
        rejected(()->new HardwareFirmwareComparison.VbrObservation(
            0x300,0x321,0x2000L,false),
            "odd CPU32 MOVEC source PC rejected");
        rejected(()->new HardwareChipSelectSourceEvidence.Source(
            0x401,0x420,0xfff000L,
            java.util.Map.of("CSBAR0",0x387c),1,false),
            "live chip-select source rejects odd CPU32 function entry before detach");
        rejected(()->new HardwareChipSelectSourceEvidence.Source(
            0x400,0x421,0xfff000L,
            java.util.Map.of("CSBAR0",0x387c),1,false),
            "live chip-select source rejects odd CPU32 instruction PC");
        ok(new HardwareChipSelectSourceEvidence.Source(
                0x400,0x420,0xfff000L,
                java.util.Map.of("CSBAR0",0x387c),1,false).function()==0x400,
            "aligned live chip-select source remains valid");
        rejected(()->new HardwareFirmwareComparison.ChipSelectContext(
            0x401,0x420,0xfff000L,
            java.util.Map.of("CSBAR0",0x387c),1,false),
            "odd CPU32 chip-select source function entry rejected");
        rejected(()->new HardwareFirmwareComparison.ChipSelectContext(
            0x400,0x421,0xfff000L,
            java.util.Map.of("CSBAR0",0x387c),1,false),
            "odd CPU32 chip-select source PC rejected");

        rejected(()->HardwareFirmwareComparison.snapshot(
            "/x","not-a-sha",LANG,"MC68332",0,List.of(),true,0,
            List.of(),true,0),
            "invalid source SHA rejected");
        rejected(()->snap("/bad-byte-width",A,
            List.of(reg(0x100,"SYPCR",0xfffa21,0x1ac,false)),
            true,0,List.of(),true,0),
            "known 8-bit MC68332 register cannot carry a wider detached literal");
        rejected(()->snap("/bad-known-address",A,
            List.of(reg(0x100,"SYPCR",0xfffa23,0xac,false)),
            true,0,List.of(),true,0),
            "known MC68332 register must use its canonical MM0/MM1 address");
        var lowerKnown=snap("/lower-known",A,
            List.of(reg(0x100,"sypcr",0xfffa21,0xac,false)),
            true,0,List.of(),true,0);
        ok(lowerKnown.registers().size()==1 &&
                lowerKnown.registers().get(0).register().equals("SYPCR"),
            "known case variants canonicalize to the profile register name");
        var canonicalKnown=snap("/canonical-known",B,
            List.of(reg(0x200,"SYPCR",0xfffa21,0xac,false)),
            true,0,List.of(),true,0);
        ok(!HardwareFirmwareComparison.compare(lowerKnown,canonicalKnown)
                .evidenceChanged(),
            "known case variants cannot fabricate source-only register deltas");
        rejected(()->snap("/duplicate-case",A,
            List.of(
                reg(0x100,"SYPCR",0xfffa21,0xac,false),
                reg(0x100,"sypcr",0xfffa21,0xac,false)),
            true,0,List.of(),true,0),
            "case variants of one known register collapse before duplicate detection");

        var legacyUnknown=snap("/legacy-label",A,
            List.of(reg(0x100,"LEGACY_REG",0xff0000,0xffff,false)),
            true,0,List.of(),true,0);
        ok(legacyUnknown.registers().size()==1 &&
                legacyUnknown.registers().get(0).register().equals("LEGACY_REG"),
            "unknown legacy register labels stay conservative and unchanged");
        var legacyChanged=snap("/legacy-changed",B,
            List.of(reg(0x200,"LEGACY_REG",0xff0000,0x1234,false)),
            true,0,List.of(),true,0);
        var legacyDiff=HardwareFirmwareComparison.compare(
            legacyUnknown,legacyChanged);
        ok(legacyDiff.exactCandidateChanges()==0 &&
                legacyDiff.ambiguousChanges()==1 &&
                legacyDiff.deltas().size()==1 &&
                legacyDiff.deltas().get(0).state()==
                    HardwareFirmwareComparison.State.AMBIGUOUS_SOURCE_CHANGE &&
                legacyDiff.deltas().get(0).kind()==
                    HardwareFirmwareComparison.Kind.UNMODELED_REGISTER_SOURCE &&
                legacyDiff.deltas().get(0).leftEvidence()
                    .contains("UNMODELED_REGISTER") &&
                legacyDiff.deltas().get(0).rightEvidence()
                    .contains("UNMODELED_REGISTER"),
            "unmodeled legacy register literal changes must remain ambiguous");
        var knownLeft=snap("/known-left",A,
            List.of(reg(0x100,"SYPCR",0xfffa21,0xac,false)),
            true,0,List.of(),true,0);
        var knownRight=snap("/known-right",B,
            List.of(reg(0x200,"SYPCR",0xfffa21,0xad,false)),
            true,0,List.of(),true,0);
        var knownDiff=HardwareFirmwareComparison.compare(knownLeft,knownRight);
        ok(knownDiff.exactCandidateChanges()==1 &&
                knownDiff.ambiguousChanges()==0 &&
                knownDiff.deltas().size()==1 &&
                knownDiff.deltas().get(0).kind()==
                    HardwareFirmwareComparison.Kind.PERIPHERAL_REGISTER,
            "known canonical MC68332 byte register remains an exact peripheral-register candidate");
        ok(HardwareFirmwareComparison.sourceWidthMatchesCanonicalRegister(
                "SYPCR",8) &&
                !HardwareFirmwareComparison.sourceWidthMatchesCanonicalRegister(
                    "SYPCR",16) &&
                HardwareFirmwareComparison.sourceWidthMatchesCanonicalRegister(
                    "SIMCR",16) &&
                !HardwareFirmwareComparison.sourceWidthMatchesCanonicalRegister(
                    "SIMCR",8) &&
                !HardwareFirmwareComparison.sourceWidthMatchesCanonicalRegister(
                    "SYPCR",32) &&
                !HardwareFirmwareComparison.sourceWidthMatchesCanonicalRegister(
                    "SIMCR",32) &&
                HardwareFirmwareComparison.sourceWidthMatchesCanonicalRegister(
                    "LEGACY_REG",16),
            "GA-14 canonical width fence distinguishes modeled 8/16-bit registers and rejects other widths while legacy labels remain conservative");

        rejected(()->HardwareFirmwareComparison.snapshot(
            "/x",A,LANG,"CPU32",0,List.of(),true,0,List.of(),true,0),
            "generic CPU32 cannot enter model-specific compare");
        rejected(()->HardwareFirmwareComparison.snapshot(
            "/x",A,LANG,"MC68332",0,List.of(),true,1,List.of(),true,0),
            "complete inventory cannot report omitted rows");
        rejected(()->HardwareFirmwareComparison.snapshot(
            "/x",A,LANG,"MC68332",0,
            List.of(reg(0x100,"SIMCR",0xfffa00,0x40ca,false),
                    reg(0x100,"SIMCR",0xfffa00,0x40ca,false)),
            true,0,List.of(),true,0),
            "duplicate source identity rejected");
        rejected(()->HardwareFirmwareComparison.snapshot(
            "/alias-duplicate",A,LANG,"MC68332",0,
            List.of(reg(0x100,"SYPCR",0x7ffa21,0xac,false),
                    reg(0x100,"SYPCR",0xfffa21,0xac,false)),
            true,0,List.of(),true,0),
            "same modeled register at one source PC cannot duplicate through MM0/MM1 aliases");
        rejected(()->HardwareFirmwareComparison.snapshot(
            "/other",B,"x86:LE:64:default","MC68332",0,
            List.of(),true,0,List.of(),true,0),
            "MC68332 snapshot cannot claim a non-CPU32 Ghidra language");
        rejected(()->HardwareFirmwareComparison.snapshot(
            "/other",B,"68000:BE:32:68020","MC68332",0,
            List.of(),true,0,List.of(),true,0),
            "MC68332 snapshot requires the exact canonical CPU32 language ID");

        System.out.println("GA-14 firmware configuration comparison: PASS");
    }
}
