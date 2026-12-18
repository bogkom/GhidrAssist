package ghidrassist.hardware;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static ghidrassist.hardware.HardwareDataflow.Kind.*;

/**
 * GA-02/03: deterministic 2-hop source-only CALL A/D propagation and
 * fail-closed negative controls, independent of Ghidra and AI models.
 */
public final class HardwareTwoHopRegisterFlowSelfTest {
    private HardwareTwoHopRegisterFlowSelfTest(){}
    private static int checks;
    private static void ok(boolean yes,String reason){
        checks++;
        if(!yes)throw new AssertionError(reason);
    }
    private static void reject(Runnable operation,String reason){
        boolean denied=false;
        try{operation.run();}
        catch(IllegalArgumentException expected){denied=true;}
        ok(denied,reason);
    }
    private static HardwareDataflow.Step step(long pc,
            HardwareDataflow.Kind k,String reg,String source,long value,
            String mnemonic,Long... succ){
        return new HardwareDataflow.Step(pc,k,reg,source,value,0,null,0,
            List.of(succ),mnemonic);
    }
    private static HardwareDataflow.Step ret(long pc){
        return step(pc,OTHER,null,null,0,"RTS");
    }
    private static HardwareDataflow.Step jsr(long pc,long next){
        return step(pc,CALL_BARRIER,null,null,0,"JSR",next);
    }
    private static HardwareCallsiteRegisterFlow.Call outer(long entry,
            long bridge,long mmio,long word){
        var caller=List.of(
            step(entry,SET_POINTER,"A0",null,mmio,"MOVEA.L",entry+6),
            step(entry+6,SET_POINTER,"D0",null,word,"MOVE.L",entry+12),
            jsr(entry+12,entry+18),ret(entry+18));
        var input=HardwareDataflow.analyze(entry,caller,
            Set.of(0xfffa00L,0xfffa68L),500);
        ok(!input.truncated,"complete synthetic outer CFG");
        ok(input.knownPointersAtEntry.get(entry+12).size()==2,
            "two known A/D arguments at exact outer CALL");
        ok(!input.knownPointersAtEntry.containsKey(entry+18),
            "no stale A/D after unsummarized CALL");
        return new HardwareCallsiteRegisterFlow.Call(
            entry,entry+12,bridge,
            input.knownPointersAtEntry.get(entry+12),false);
    }
    private static HardwareTwoHopRegisterFlow.Bridge bridge(long entry){
        return new HardwareTwoHopRegisterFlow.Bridge(entry,List.of(
            step(entry,COPY_POINTER,"A1","A0",0,"MOVEA.L",entry+2),
            jsr(entry+2,entry+8),ret(entry+8)),
            entry+2,0x700L,true);
    }
    private static HardwareCallsiteRegisterFlow.Callee leaf(long pc,
            String target){
        return new HardwareCallsiteRegisterFlow.Callee(pc,List.of(
            new HardwareDataflow.Step(pc,STORE_INDIRECT,target,"D0",
                0,0,null,16,List.of(pc+2),"MOVE.W"),
            ret(pc+2)),true);
    }
    private static HardwareTwoHopRegisterFlow.Summary scan(
            List<HardwareCallsiteRegisterFlow.Call> calls,
            List<HardwareTwoHopRegisterFlow.Bridge> mids,
            List<HardwareCallsiteRegisterFlow.Callee> leaves,int limit){
        return HardwareTwoHopRegisterFlow.analyze(calls,mids,leaves,
            Set.of(0xfffa00L,0xfffa68L),limit);
    }
    public static void main(String[] args){
        long simcr=0xfffa00L,cs=0xfffa68L;
        var left=outer(0x600,0x640,simcr,0x40ca);
        var right=outer(0x680,0x640,cs,0x4848);
        var bridge=bridge(0x640);
        var leaf=leaf(0x700,"A1");
        var pair=scan(List.of(right,left),List.of(bridge),List.of(leaf),48);
        ok(pair.sampled()==2 && pair.eligibleOuter()==2 &&
            pair.possibleStores()==2 && pair.rows().size()==2,
            "two original callers produce two separate two-hop sources");
        var a=pair.rows().get(0);
        var b=pair.rows().get(1);
        ok(a.outerCaller()==0x600L && a.outerCallPc()==0x60cL &&
            a.bridgeEntry()==0x640L && a.innerCallPc()==0x642L &&
            a.leafEntry()==0x700L && a.storePc()==0x700L &&
            a.effectiveAddress()==simcr && a.writtenWord()==0x40ca &&
            a.knownEntryRegisters()==2 && a.knownInnerRegisters()==3,
            "first caller context A0/D0 copied through bridge to leaf");
        ok(b.outerCaller()==0x680L && b.outerCallPc()==0x68cL &&
            b.effectiveAddress()==cs && b.writtenWord()==0x4848,
            "second caller context cannot pollute the first");
        ok(pair.markdown().contains("SOURCE-ONLY MAY-CANDIDATES") &&
            pair.markdown().contains("NOT EXECUTION") &&
            pair.markdown().contains("A7 is NEVER propagated") &&
            pair.markdown().contains("Neither") &&
            pair.markdown().contains("Review/Apply"),
            "two-hop evidence is not runtime or reviewed Apply");
        var cold=HardwareDataflow.analyze(0x700,leaf.steps(),
            Set.of(simcr,cs),500);
        ok(cold.snapshots.size()==1 &&
            cold.snapshots.get(0).effectiveAddress==null &&
            cold.snapshots.get(0).writtenWord==null,
            "ordinary GA-12 function evidence stays input-free/unknown");
        // A pair of individually closed summaries is not proof that their
        // combined CALL chain is acyclic. Reject same-function outer/bridge
        // and outer/leaf identities before any context-seeded leaf solve.
        var selfOuter=new HardwareCallsiteRegisterFlow.Call(
            0x640,0x64c,0x640L,
            Map.of("A0",simcr,"D0",0x40caL),false);
        var selfOuterResult=scan(List.of(selfOuter),List.of(bridge),
            List.of(leaf),48);
        ok(selfOuterResult.rejectedBridge()==1 &&
            selfOuterResult.possibleStores()==0 &&
            selfOuterResult.rows().isEmpty(),
            "self-recursive outer to bridge CALL cannot emit MMIO");
        var backToOuter=new HardwareTwoHopRegisterFlow.Bridge(
            0x640,bridge.steps(),0x642,0x600L,true);
        var mutualCycleResult=scan(List.of(left),List.of(backToOuter),
            List.of(leaf(0x600,"A1")),48);
        ok(mutualCycleResult.rejectedBridge()==1 &&
            mutualCycleResult.possibleStores()==0 &&
            mutualCycleResult.rows().isEmpty(),
            "outer to bridge to outer recursion cannot emit two-hop MMIO");
        ok(pair.possibleStores()==2 && pair.rows().size()==2,
            "nonrecursive caller to bridge to leaf remains accepted");

        // At a conditional bridge join incompatible A0 values MUST become
        // unknown; branch feasibility is never guessed.
        var fork=new HardwareTwoHopRegisterFlow.Bridge(0x640,List.of(
            step(0x640,OTHER,null,null,0,"BNE",0x642L,0x644L),
            step(0x642,SET_POINTER,"A0",null,simcr,"MOVEA.L",0x646L),
            step(0x644,SET_POINTER,"A0",null,cs,"MOVEA.L",0x646L),
            jsr(0x646,0x64c),ret(0x64c)),0x646,0x700L,true);
        var branch=scan(List.of(left),List.of(fork),
            List.of(leaf(0x700,"A0")),48);
        ok(branch.rows().isEmpty() && branch.possibleStores()==0 &&
            branch.unknownAliases()==1,
            "conflicting branch path A0 cannot become known MMIO address");
        // A7 changes when JSR pushes its return PC. Unconditionally strip
        // it at BOTH CALL boundaries, even when other D registers survive.
        var stack=new HardwareCallsiteRegisterFlow.Call(0x800,0x80c,0x640L,
            Map.of("A7",simcr,"D0",0x40caL),false);
        var stackBridge=new HardwareTwoHopRegisterFlow.Bridge(0x640,
            List.of(step(0x640,COPY_POINTER,"A1","A7",0,"MOVEA.L",0x642L),
                jsr(0x642,0x648),ret(0x648)),0x642,0x700L,true);
        var stackReport=scan(List.of(stack),List.of(stackBridge),
            List.of(leaf),48);
        ok(stackReport.rows().isEmpty() &&
            stackReport.unknownAliases()==1,
            "caller A7 must not be used as callee memory address");
        var innerStack=scan(List.of(left),List.of(bridge),
            List.of(leaf(0x700,"A7")),48);
        ok(innerStack.rows().isEmpty() &&
            innerStack.unknownAliases()==1,
            "intermediate A7 must not cross nested CALL either");
        var oneHopA7=HardwareCallsiteRegisterFlow.analyze(
            List.of(new HardwareCallsiteRegisterFlow.Call(0x900,0x90c,
                0x700L,Map.of("A7",simcr,"D0",0x40caL),false)),
            List.of(leaf(0x700,"A7")),Set.of(simcr),48);
        ok(oneHopA7.candidates().isEmpty() &&
            oneHopA7.unresolvedAliases()==1,
            "existing one-hop path also must reject pre-JSR A7 aliases");
        // Incomplete, out-of-body, recursive, nested and memory-altering
        // intermediate functions MUST NOT forward unverified arguments.
        var incomplete=new HardwareTwoHopRegisterFlow.Bridge(0x640,
            bridge.steps(),0x642,0x700L,false);
        ok(scan(List.of(left),List.of(incomplete),List.of(leaf),48)
            .rejectedBridge()==1,"incomplete intermediate Listing rejected");
        var nested=new HardwareTwoHopRegisterFlow.Bridge(0x640,List.of(
            jsr(0x640,0x646),jsr(0x646,0x64c),ret(0x64c)),
            0x640,0x700L,true);
        ok(scan(List.of(left),List.of(nested),List.of(leaf),48)
            .rejectedBridge()==1,"second nested CALL rejected");
        var withStore=new HardwareTwoHopRegisterFlow.Bridge(0x640,List.of(
            step(0x640,STORE_INDIRECT,"A0","D0",0,"MOVE.W",0x642L),
            jsr(0x642,0x648),ret(0x648)),0x642,0x700L,true);
        ok(scan(List.of(left),List.of(withStore),List.of(leaf),48)
            .rejectedBridge()==1,"bridge memory side effect rejected");
        var cycle=new HardwareTwoHopRegisterFlow.Bridge(0x640,List.of(
            step(0x640,OTHER,null,null,0,"BRA",0x640L),
            jsr(0x642,0x648),ret(0x648)),0x642,0x700L,true);
        ok(scan(List.of(left),List.of(cycle),List.of(leaf),48)
            .rejectedBridge()==1,"CFG cycle/inaccessible CALL cannot prove transfer");
        var indirect=new HardwareTwoHopRegisterFlow.Bridge(
            0x640,bridge.steps(),0x642,null,true);
        ok(scan(List.of(left),List.of(indirect),List.of(leaf),48)
            .unresolvedInner()==1,"unresolved nested CALL target rejected");
        ok(scan(List.of(left),List.of(bridge),List.of(),48)
            .rejectedLeaf()==1,"missing exact final function rejected");
        ok(scan(List.of(new HardwareCallsiteRegisterFlow.Call(
                0x900,0x90c,null,Map.of("A0",simcr),false)),
            List.of(bridge),List.of(leaf),48).rejectedOuter()==1,
            "outer indirect CALL cannot become two-hop source");
        ok(scan(List.of(new HardwareCallsiteRegisterFlow.Call(
                0x900,0x90c,0x640L,Map.of("A0",simcr),true)),
            List.of(bridge),List.of(leaf),48).rejectedOuter()==1,
            "incomplete outer CFG invalidates two-hop evidence");
        var cap=scan(List.of(left,right),List.of(bridge),List.of(leaf),1);
        ok(cap.possibleStores()==2 && cap.rows().size()==1 &&
            cap.displayTruncated() &&
            cap.markdown().contains("INCOMPLETE DISPLAY"),
            "bounded output cannot silently lose other source candidates");
        var swapped=scan(List.of(left,right),List.of(bridge),List.of(leaf),48);
        ok(swapped.rows().equals(pair.rows()),
            "candidate ordering deterministic regardless input iteration");
        reject(()->scan(List.of(left,left),List.of(bridge),List.of(leaf),48),
            "duplicate outer CALL PC prohibited");
        reject(()->HardwareTwoHopRegisterFlow.analyze(
            List.of(left),List.of(bridge,bridge),List.of(leaf),
            Set.of(simcr),48),"duplicate intermediate prohibited");
        reject(()->scan(List.of(left),List.of(bridge),List.of(leaf),49),
            "display cap hard validated");
        var invalid=new HardwareCallsiteRegisterFlow.Call(0x900,0x90c,
            0x640L,Map.of("A0",0xffffffL,"D0",0x40caL),false);
        var upper=scan(List.of(invalid),List.of(bridge),List.of(leaf),48);
        ok(upper.rows().isEmpty() && upper.possibleStores()==0,
            "unmapped high 24-bit alias not promoted as MC68332 MMIO");
        // Two-hop must not evade the shared one-hop MMIO input budget
        // during its contextual bridge fixed point or nested leaf solve.
        reject(()->HardwareTwoHopRegisterFlow.analyze(
            List.of(left),List.of(bridge),List.of(leaf),
            java.util.Arrays.asList(simcr,(Long)null),48),
            "null tracked target must reject nested CALL analysis");
        reject(()->HardwareTwoHopRegisterFlow.analyze(
            List.of(left),List.of(bridge),List.of(leaf),
            Set.of(0x1000000L),48),
            "25-bit target cannot be accepted as a CPU32 MCU address");
        var atTargetLimit=new java.util.ArrayList<Long>();
        atTargetLimit.add(simcr);atTargetLimit.add(cs);
        for(long address=0;address<
                HardwareCallsiteRegisterFlow.MAX_TRACKED_ADDRESSES-2;
                address++)atTargetLimit.add(address);
        var boundedTargets=HardwareTwoHopRegisterFlow.analyze(
            List.of(left),List.of(bridge),List.of(leaf),
            atTargetLimit,48);
        ok(boundedTargets.possibleStores()==1 &&
            boundedTargets.rows().get(0).effectiveAddress()==simcr,
            "exact shared 4096-target boundary preserves two-hop source");
        atTargetLimit.add(0x1000L);
        reject(()->HardwareTwoHopRegisterFlow.analyze(
            List.of(left),List.of(bridge),List.of(leaf),
            atTargetLimit,48),
            "4097 targets cannot silently truncate two-hop alias scope");
        ok(pair.rows().size()==2 && pair.possibleStores()==2,
            "rejected two-hop inputs never mutate previously shown evidence");
        // The one-hop unknown-width alias barrier must survive an outer
        // CALL -> exact bridge -> direct leaf, without upgrading an
        // unmodeled memory mutation to an accurate word or no-MM proof.
        var nearMm=outer(0xa00,0x640,0xfff9feL,0x40caL);
        var unknownWidthLeaf=new HardwareCallsiteRegisterFlow.Callee(
            0x700,List.of(new HardwareDataflow.Step(
                0x700,STORE_INDIRECT,"A1","D0",0,0,null,0,
                List.of(0x702L),"MOVE.UNKNOWN"),ret(0x702)),true);
        var unknownTwoHop=scan(List.of(nearMm),List.of(bridge),
            List.of(unknownWidthLeaf),48);
        ok(unknownTwoHop.possibleStores()==0 &&
            unknownTwoHop.rows().isEmpty() &&
            unknownTwoHop.unknownAliases()==1 &&
            unknownTwoHop.markdown().contains("unknown STORE alias: 1"),
            "two-hop contextual unknown-width STORE is explicitly unresolved");
        var spanningLeaf=new HardwareCallsiteRegisterFlow.Callee(
            0x700,List.of(new HardwareDataflow.Step(
                0x700,STORE_INDIRECT,"A1","D0",0,0,null,32,
                List.of(0x702L),"MOVE.L"),ret(0x702)),true);
        var spanningTwoHop=scan(List.of(nearMm),List.of(bridge),
            List.of(spanningLeaf),48);
        ok(spanningTwoHop.possibleStores()==1 &&
            spanningTwoHop.unknownAliases()==0 &&
            spanningTwoHop.rows().size()==1 &&
            spanningTwoHop.rows().get(0).effectiveAddress()==0xfff9feL &&
            spanningTwoHop.rows().get(0).bits()==32 &&
            spanningTwoHop.rows().get(0).writtenWord()==null,
            "known 32-bit two-hop write may overlap adjacent SIMCR MM byte");
        // GA-02/03: indexed MMIO address must be computed from the
        // distinct A/D constants at the OUTER caller, passed through the
        // exact bridge JSR, and rejoined at the final leaf STORE site.
        // D1.W=-1 sign extends before the displacement +1, so A1 is
        // the candidate write address; no caller state can leak.
        var indexedLeaf=new HardwareCallsiteRegisterFlow.Callee(
            0x700,List.of(new HardwareDataflow.Step(
                0x700,"A1","D0","D1",16,1,1,null,16,
                List.of(0x704L),"MOVE.W"),ret(0x704)),true);
        var indexedSimcr=new HardwareCallsiteRegisterFlow.Call(
            0xb00,0xb0e,0x640L,
            Map.of("A0",simcr,"D0",0x40caL,"D1",0xffffffL),false);
        var indexedCs=new HardwareCallsiteRegisterFlow.Call(
            0xb40,0xb4e,0x640L,
            Map.of("A0",cs,"D0",0x4848L,"D1",0xffffffL),false);
        var indexedSummary=scan(List.of(indexedCs,indexedSimcr),
            List.of(bridge),List.of(indexedLeaf),48);
        ok(indexedSummary.possibleStores()==2 &&
            indexedSummary.unknownAliases()==0 &&
            indexedSummary.rows().size()==2 &&
            indexedSummary.rows().get(0).effectiveAddress()==simcr &&
            indexedSummary.rows().get(0).writtenWord()==0x40ca &&
            indexedSummary.rows().get(0).knownInnerRegisters()==4 &&
            indexedSummary.rows().get(1).effectiveAddress()==cs &&
            indexedSummary.rows().get(1).writtenWord()==0x4848,
            "indexed .W signed index across 2 CALL boundaries uses own context");
        var missingIndex=new HardwareCallsiteRegisterFlow.Call(
            0xb80,0xb8c,0x640L,
            Map.of("A0",simcr,"D0",0x40caL),false);
        var unresolvedIndexed=scan(List.of(missingIndex),
            List.of(bridge),List.of(indexedLeaf),48);
        ok(unresolvedIndexed.possibleStores()==0 &&
            unresolvedIndexed.unknownAliases()==1 &&
            unresolvedIndexed.rows().isEmpty(),
            "unknown CALL-propagated index stays an unresolved MMIO alias");
        var mismatchedBranches=new HardwareTwoHopRegisterFlow.Bridge(
            0x640,List.of(
                step(0x640,OTHER,null,null,0,"BNE",0x642L,0x644L),
                step(0x642,SET_POINTER,"D1",null,0,"MOVE.L",0x646L),
                step(0x644,SET_POINTER,"D1",null,2,"MOVE.L",0x646L),
                step(0x646,COPY_POINTER,"A1","A0",0,"MOVEA.L",0x648L),
                jsr(0x648,0x64eL),ret(0x64eL)),
            0x648L,0x700L,true);
        var branchIndex=scan(List.of(indexedSimcr),
            List.of(mismatchedBranches),List.of(indexedLeaf),48);
        ok(branchIndex.rows().isEmpty() &&
            branchIndex.unknownAliases()==1,
            "conflicting branch D1 values must not resolve indexed alias");
        // A known offset that misses SIMCR remains a negative for that
        // *modeled* CALL, never proof of no other hardware write.
        var unrelatedIndex=new HardwareCallsiteRegisterFlow.Call(
            0xbc0,0xbce,0x640L,
            Map.of("A0",0x1000L,"D0",0x40caL,"D1",0xffffffL),false);
        var elsewhere=scan(List.of(unrelatedIndex),
            List.of(bridge),List.of(indexedLeaf),48);
        ok(elsewhere.possibleStores()==0 && elsewhere.unknownAliases()==0,
            "known indexed non-MMIO address does not fabricate MMIO candidate");
        // A real CPU32 .W index sign-extends BEFORE scale and bus masking.
        // A0=0, D1=0x0000FD00 has word value -768; -768*2 on the
        // 24-bit CPU32 bus yields 0xFFFA00, NOT the positive .L-index
        // value 0x0001FA00. The second caller has word index -716.
        var wrapSteps=List.of(
            step(0xc00,SET_POINTER,"A0",null,0,"MOVEA.L",0xc06L),
            step(0xc06,SET_POINTER,"D0",null,0x40ca,"MOVE.L",0xc0cL),
            step(0xc0c,SET_POINTER,"D1",null,0x0000fd00L,
                "MOVE.L",0xc12L),
            jsr(0xc12,0xc18L),ret(0xc18L));
        var wrapCaller=HardwareDataflow.analyze(0xc00,wrapSteps,
            Set.of(simcr,cs),500);
        ok(!wrapCaller.truncated &&
            wrapCaller.knownPointersAtEntry.get(0xc12L).size()==3 &&
            wrapCaller.knownPointersAtEntry.get(0xc12L).get("D1")==
                0x0000fd00L,
            "cold caller establishes full D1 with unsigned upper word 0");
        var wrapFirst=new HardwareCallsiteRegisterFlow.Call(
            0xc00,0xc12,0x640L,
            wrapCaller.knownPointersAtEntry.get(0xc12L),false);
        var wrapSecond=new HardwareCallsiteRegisterFlow.Call(
            0xc40,0xc52,0x640L,
            Map.of("A0",0L,"D0",0x4848L,"D1",0x0000fd34L),false);
        var wrapUnknown=new HardwareCallsiteRegisterFlow.Call(
            0xc80,0xc8c,0x640L,
            Map.of("A0",0L,"D0",0x40caL),false);
        var wrapLeaf=new HardwareCallsiteRegisterFlow.Callee(
            0x700,List.of(new HardwareDataflow.Step(0x700,
                "A1","D0","D1",16,2,0,null,16,
                List.of(0x704L),"MOVE.W"),ret(0x704)),true);
        var wrappedTwoHop=scan(List.of(wrapUnknown,wrapSecond,wrapFirst),
            List.of(bridge),List.of(wrapLeaf),48);
        ok(wrappedTwoHop.sampled()==3 &&
            wrappedTwoHop.possibleStores()==2 &&
            wrappedTwoHop.unknownAliases()==1 &&
            wrappedTwoHop.rows().size()==2,
            "signed scaled .W indexes across two calls hit MCU24 MMIO");
        ok(wrappedTwoHop.rows().get(0).effectiveAddress()==simcr &&
            wrappedTwoHop.rows().get(0).writtenWord()==0x40ca &&
            wrappedTwoHop.rows().get(0).knownInnerRegisters()==4 &&
            wrappedTwoHop.rows().get(1).effectiveAddress()==cs &&
            wrappedTwoHop.rows().get(1).writtenWord()==0x4848,
            "MC68332 24-bit wrap preserves distinct SIMCR/CS candidate sources");
        var wrapLongLeaf=new HardwareCallsiteRegisterFlow.Callee(
            0x700,List.of(new HardwareDataflow.Step(0x700,
                "A1","D0","D1",32,2,0,null,16,
                List.of(0x704L),"MOVE.W"),ret(0x704)),true);
        var unsignedLongControl=scan(List.of(wrapFirst),
            List.of(bridge),List.of(wrapLongLeaf),48);
        ok(unsignedLongControl.possibleStores()==0 &&
            unsignedLongControl.unknownAliases()==0 &&
            unsignedLongControl.rows().isEmpty(),
            "same D1 as .L must not inherit signed .W MMIO alias");
        ok(wrappedTwoHop.markdown().contains("NOT EXECUTION") &&
            wrappedTwoHop.markdown().contains("Review/Apply") &&
            wrappedTwoHop.markdown().contains("unknown STORE alias: 1"),
            "24-bit wrap stays source-only MAY with explicit missing index");
        // Two-hop delegates to the one-hop closed leaf: a 32-bit STORE
        // starting two bytes before CSBAR must not disappear from evidence.
        var crossingOuter=outer(0xe00,0x640,0xfffa66L,0x1234L);
        var wideLeaf=new HardwareCallsiteRegisterFlow.Callee(
            0x700,List.of(new HardwareDataflow.Step(
                0x700,STORE_INDIRECT,"A1","D0",0,0,null,32,
                List.of(0x702L),"MOVE.L"),ret(0x702)),true);
        var crossingTwoHop=HardwareTwoHopRegisterFlow.analyze(
            List.of(crossingOuter),List.of(bridge),List.of(wideLeaf),
            Set.of(cs),48);
        ok(crossingTwoHop.possibleStores()==1 &&
            crossingTwoHop.unknownAliases()==0 &&
            crossingTwoHop.rows().size()==1 &&
            crossingTwoHop.rows().get(0).effectiveAddress()==0xfffa66L &&
            crossingTwoHop.rows().get(0).writtenWord()==null,
            "two-hop long STORE spanning tracked CSBAR is a MAY source only");
        var crossingNegative=HardwareTwoHopRegisterFlow.analyze(
            List.of(crossingOuter),List.of(bridge),List.of(wideLeaf),
            Set.of(simcr),48);
        ok(crossingNegative.possibleStores()==0 &&
            crossingNegative.rows().isEmpty(),
            "two-hop known-width STORE cannot hit unrelated SIMCR address");
        var wrapOuter=outer(0xe40,0x640,0xfffffeL,0x1234L);
        var wrapTwoHop=HardwareTwoHopRegisterFlow.analyze(
            List.of(wrapOuter),List.of(bridge),List.of(wideLeaf),
            Set.of(0L),48);
        ok(wrapTwoHop.possibleStores()==1 &&
            wrapTwoHop.rows().size()==1 &&
            wrapTwoHop.rows().get(0).effectiveAddress()==0xfffffeL,
            "two-hop source can cross the MCU24 bus wrap without alias loss");

        // A graph can be a closed DAG with one CALL/RTS and STILL be
        // impossible under CPU32 instruction semantics. Before this guard
        // the source solver accepted single-edge Bcc and forked BRA/NOP
        // as if they were genuine register-propagation paths.
        var singleBcc=new HardwareTwoHopRegisterFlow.Bridge(0x640,
            List.of(step(0x640,OTHER,null,null,0,"BNE",0x642L),
                jsr(0x642,0x648),ret(0x648)),0x642,0x700L,true);
        var noFalseBranch=scan(List.of(left),List.of(singleBcc),
            List.of(leaf),48);
        ok(noFalseBranch.rejectedBridge()==1 &&
            noFalseBranch.possibleStores()==0 && noFalseBranch.rows().isEmpty(),
            "Bcc missing its alternate successor cannot prove nested MMIO context");
        var forkedBra=new HardwareTwoHopRegisterFlow.Bridge(0x640,
            List.of(step(0x640,OTHER,null,null,0,"BRA",0x642L,0x644L),
                jsr(0x642,0x648),
                step(0x644,OTHER,null,null,0,"NOP",0x642L),
                ret(0x648)),0x642,0x700L,true);
        ok(scan(List.of(left),List.of(forkedBra),
            List.of(leaf),48).rejectedBridge()==1,
            "Unconditional BRA cannot fork into two source contexts");
        var forkedNop=new HardwareTwoHopRegisterFlow.Bridge(0x640,
            List.of(step(0x640,OTHER,null,null,0,"NOP",0x642L,0x644L),
                jsr(0x642,0x648),
                step(0x644,OTHER,null,null,0,"NOP",0x642L),
                ret(0x648)),0x642,0x700L,true);
        ok(scan(List.of(left),List.of(forkedNop),
            List.of(leaf),48).rejectedBridge()==1,
            "NOP cannot fork the bridge into two unproved paths");
        var forkedRegister=new HardwareTwoHopRegisterFlow.Bridge(0x640,
            List.of(step(0x640,SET_POINTER,"A1",null,simcr,
                    "MOVEA.L",0x642L,0x644L),
                jsr(0x642,0x648),
                step(0x644,OTHER,null,null,0,"NOP",0x642L),
                ret(0x648)),0x642,0x700L,true);
        ok(scan(List.of(left),List.of(forkedRegister),
            List.of(leaf),48).rejectedBridge()==1,
            "Register assignment cannot invent a conditional CFG fork");
        var duplicateBcc=new HardwareTwoHopRegisterFlow.Bridge(0x640,
            List.of(step(0x640,OTHER,null,null,0,"BNE",0x642L,0x642L),
                jsr(0x642,0x648),ret(0x648)),
            0x642,0x700L,true);
        ok(scan(List.of(left),List.of(duplicateBcc),
            List.of(leaf),48).rejectedBridge()==1,
            "Two duplicate Bcc targets do not constitute two possible paths");
        var branchMisreadAsRegister=new HardwareTwoHopRegisterFlow.Bridge(
            0x640,List.of(step(0x640,CLOBBER_POINTER,"D1",null,
                    0,"BNE",0x642L),
                jsr(0x642,0x648),ret(0x648)),0x642,0x700L,true);
        ok(scan(List.of(left),List.of(branchMisreadAsRegister),
            List.of(leaf),48).rejectedBridge()==1,
            "A Bcc cannot be reclassified as a linear D-register clobber");
        var returnMisreadAsRegister=new HardwareTwoHopRegisterFlow.Bridge(
            0x640,List.of(step(0x640,CLOBBER_POINTER,"D1",null,
                    0,"RTS",0x642L),
                jsr(0x642,0x648),ret(0x648)),0x642,0x700L,true);
        ok(scan(List.of(left),List.of(returnMisreadAsRegister),
            List.of(leaf),48).rejectedBridge()==1,
            "An RTS instruction cannot fabricate fallthrough by clobber kind");
        var fakeCall=new HardwareTwoHopRegisterFlow.Bridge(0x640,
            List.of(step(0x640,COPY_POINTER,"A1","A0",0,
                    "MOVEA.L",0x642L),
                step(0x642,CALL_BARRIER,null,null,0,
                    "NOP",0x648L),ret(0x648)),
            0x642,0x700L,true);
        ok(scan(List.of(left),List.of(fakeCall),
            List.of(leaf),48).rejectedBridge()==1,
            "Only a real JSR/BSR can be the intermediate CALL barrier");
        var corruptBranch=new HardwareTwoHopRegisterFlow.Bridge(0x640,
            List.of(step(0x640,OTHER,null,null,0,"BNE",0x642L,0x644L)
                    .withSideEffects(Set.of("D0")),
                step(0x642,OTHER,null,null,0,"NOP",0x646L),
                step(0x644,OTHER,null,null,0,"NOP",0x646L),
                jsr(0x646,0x64c),ret(0x64c)),
            0x646,0x700L,true);
        ok(scan(List.of(left),List.of(corruptBranch),
            List.of(leaf),48).rejectedBridge()==1,
            "Unexpected P-code A/D register mutation invalidates bare branch");
        reject(()->new HardwareTwoHopRegisterFlow.Bridge(
            0x1000000L,bridge.steps(),0x1000002L,0x700L,true),
            "25-bit bridge entry and CALL PC are rejected at construction");
        reject(()->new HardwareTwoHopRegisterFlow.Bridge(0x640,
            List.of(step(0x640,OTHER,null,null,0,"NOP",0x1000000L)),
            0x640,null,true),
            "25-bit successor is rejected at the bridge source boundary");
        reject(()->new HardwareCallsiteRegisterFlow.Call(
            0x600,0x60c,0x1000000L,
            Map.of("A0",simcr,"D0",0x40caL),false),
            "25-bit exact callee target is rejected at the source boundary");
        reject(()->new HardwareTwoHopRegisterFlow.Bridge(
            0x640,bridge.steps(),0x642,0x640L,true),
            "Self-recursive intermediate target is rejected at construction");
        reject(()->new HardwareTwoHopRegisterFlow.Bridge(
            0x641,bridge.steps(),0x643,0x700L,true),
            "Odd bridge entry and nested CALL PC are rejected at construction");
        reject(()->new HardwareCallsiteRegisterFlow.Call(
            0x600,0x60c,0x641L,
            Map.of("A0",simcr,"D0",0x40caL),false),
            "odd exact callee target is rejected at the source boundary");
        reject(()->new HardwareTwoHopRegisterFlow.Candidate(
            0x600,0x60c,0x600,0x602,0x700,0x700,simcr,0x40ca,16,
            2,3,false,false),
            "published two-hop row rejects recursive outer/bridge identity");
        reject(()->new HardwareTwoHopRegisterFlow.Candidate(
            0x600,0x60c,0x640,0x642,0x600,0x600,simcr,0x40ca,16,
            2,3,false,false),
            "published two-hop row rejects recursive outer/leaf identity");
        reject(()->new HardwareTwoHopRegisterFlow.Candidate(
            0x600,0x60c,0x640,0x642,0x640,0x640,simcr,0x40ca,16,
            2,3,false,false),
            "published two-hop row rejects recursive bridge/leaf identity");
        reject(()->new HardwareTwoHopRegisterFlow.Candidate(
            0x600,0x60c,0x640,0x642,0x700,0x701,simcr,0x40ca,16,
            2,3,false,false),
            "odd two-hop STORE PC cannot be published as a typed candidate");
        ok(new HardwareTwoHopRegisterFlow.Candidate(
            0x600,0x5fe,0x640,0x642,0x700,0x700,simcr,0x40ca,16,
            2,3,false,false).outerCallPc()==0x5fe,
            "outer CALL may be in a lower caller body range");
        reject(()->new HardwareTwoHopRegisterFlow.Candidate(
            0x600,0x60c,0x640,0x63e,0x700,0x700,simcr,0x40ca,16,
            2,3,false,false),
            "nested CALL before bridge entry is rejected");
        reject(()->new HardwareTwoHopRegisterFlow.Candidate(
            0x600,0x60c,0x640,0x642,0x700,0x6fe,simcr,0x40ca,16,
            2,3,false,false),
            "STORE before leaf entry is rejected");
        reject(()->new HardwareTwoHopRegisterFlow.Candidate(
            0x600,0x60c,0x640,0x642,0x700,0x700,0x1000000L,0x40ca,16,
            2,3,false,false),
            "out-of-range two-hop MMIO address cannot be published");
        var fullRegisterCandidate=new HardwareTwoHopRegisterFlow.Candidate(
            0x600,0x60c,0x640,0x642,0x700,0x700,simcr,0x40ca,16,
            HardwareCallsiteRegisterFlow.MAX_REGISTER_CELLS,
            HardwareCallsiteRegisterFlow.MAX_REGISTER_CELLS,false,false);
        ok(fullRegisterCandidate.knownEntryRegisters()==
                HardwareCallsiteRegisterFlow.MAX_REGISTER_CELLS,
            "legitimate maximum A/D register count remains representable");
        reject(()->new HardwareTwoHopRegisterFlow.Summary(
            1,1,0,0,0,0,0,0,0,1,false,List.of()),
            "two-hop summary rejects a forged omitted-row flag");
        // GA-02/03 public source-report integrity: exactly one terminal
        // disposition per eligible outer CALL, and no leaf evidence once
        // all contexts have been rejected. These public records can be
        // instantiated independently of the production graph solver.
        for(int outcome=0;outcome<5;outcome++) {
            int[] one=new int[5];
            one[outcome]=1;
            var legitimateRejection=new HardwareTwoHopRegisterFlow.Summary(
                1,1,0,one[0],one[1],one[2],one[3],one[4],
                0,0,false,List.of());
            ok(legitimateRejection.rows().isEmpty() &&
                legitimateRejection.possibleStores()==0,
                "One eligible rejected source context is a valid bounded report");
            int[] doubled=one.clone();
            doubled[outcome]=2;
            reject(()->new HardwareTwoHopRegisterFlow.Summary(
                1,1,0,doubled[0],doubled[1],doubled[2],doubled[3],
                doubled[4],0,0,false,List.of()),
                "One CALL cannot receive two identical rejection outcomes");
            reject(()->new HardwareTwoHopRegisterFlow.Summary(
                1,1,0,one[0],one[1],one[2],one[3],one[4],
                0,1,true,List.of()),
                "No tracked STORE count may survive an entirely rejected leaf");
            reject(()->new HardwareTwoHopRegisterFlow.Summary(
                1,1,0,one[0],one[1],one[2],one[3],one[4],
                1,0,false,List.of()),
                "No unknown STORE aliases may survive an entirely rejected leaf");
        }
        for(int outcomeIndex=0;outcomeIndex<5;outcomeIndex++)
            for(int alternateIndex=outcomeIndex+1;alternateIndex<5;alternateIndex++) {
            int[] contradictory=new int[5];
            contradictory[outcomeIndex]=contradictory[alternateIndex]=1;
            reject(()->new HardwareTwoHopRegisterFlow.Summary(
                1,1,0,contradictory[0],contradictory[1],
                contradictory[2],contradictory[3],contradictory[4],
                0,0,false,List.of()),
                "Distinct terminal outcomes cannot both reject the same CALL");
        }
        int oneLeafBudget=HardwareCallsiteRegisterFlow.MAX_CALLEE_STEPS;
        var atLeafLimit=new HardwareTwoHopRegisterFlow.Summary(
            1,1,0,0,0,0,0,0,oneLeafBudget/2,
            oneLeafBudget-oneLeafBudget/2,true,List.of());
        ok(atLeafLimit.possibleStores()+atLeafLimit.unknownAliases()==
                oneLeafBudget && atLeafLimit.displayTruncated(),
            "Known and unknown leaf STORE observations share one exact step budget");
        reject(()->new HardwareTwoHopRegisterFlow.Summary(
            1,1,0,0,0,0,0,0,oneLeafBudget,1,true,List.of()),
            "One unknown-per-step leaf cannot additionally claim a known STORE");
        reject(()->new HardwareTwoHopRegisterFlow.Summary(
            1,1,0,0,0,0,0,0,1,oneLeafBudget,true,List.of()),
            "One known-per-step leaf cannot additionally claim an alias");
        reject(()->new HardwareTwoHopRegisterFlow.Summary(
            1,1,0,0,0,0,0,0,0,oneLeafBudget+1,
            true,List.of()),
            "One CALL cannot claim more STORE sites than leaf source steps");
        reject(()->new HardwareTwoHopRegisterFlow.Summary(
            1,1,0,0,0,0,0,0,oneLeafBudget+1,0,
            false,List.of()),
            "One CALL cannot claim more aliases than leaf source steps");
        var oneSuccessfulOfTwo=new HardwareTwoHopRegisterFlow.Summary(
            2,2,0,1,0,0,0,0,oneLeafBudget/2,
            oneLeafBudget-oneLeafBudget/2,true,List.of());
        ok(oneSuccessfulOfTwo.rejectedBridge()==1 &&
            oneSuccessfulOfTwo.possibleStores()+
                oneSuccessfulOfTwo.unknownAliases()==oneLeafBudget,
            "Combined leaf budget tracks only the surviving context");
        reject(()->new HardwareTwoHopRegisterFlow.Summary(
            2,2,0,1,0,0,0,0,oneLeafBudget,1,true,List.of()),
            "A rejected caller cannot donate additional alias/store capacity");
        reject(()->new HardwareTwoHopRegisterFlow.Summary(
            2,2,0,1,0,0,0,0,0,oneLeafBudget+1,
            true,List.of()),
            "A rejected outer CALL cannot inflate the other leaf STORE budget");
        reject(()->new HardwareTwoHopRegisterFlow.Summary(
            2,2,0,1,0,0,0,0,oneLeafBudget+1,0,
            false,List.of()),
            "A rejected outer CALL cannot inflate the other leaf alias budget");
        ok(pair.possibleStores()==2 && pair.rows().size()==2 &&
            pair.rejectedBridge()==0,
            "Actual two-hop source evidence remains valid after report guards");
        var authenticRows=new HardwareTwoHopRegisterFlow.Summary(
            2,2,0,0,0,0,0,0,0,2,false,List.of(a,b));
        ok(authenticRows.rows().equals(pair.rows()),
            "Two distinct caller contexts may report the same leaf STORE PC");
        var secondStore=new HardwareTwoHopRegisterFlow.Candidate(
            a.outerCaller(),a.outerCallPc(),a.bridgeEntry(),a.innerCallPc(),
            a.leafEntry(),a.storePc()+2,a.effectiveAddress(),
            a.writtenWord(),a.bits(),a.knownEntryRegisters(),
            a.knownInnerRegisters(),false,false);
        var sharedCall=new HardwareTwoHopRegisterFlow.Summary(
            1,1,0,0,0,0,0,0,0,2,false,List.of(a,secondStore));
        ok(sharedCall.rows().size()==2 &&
            sharedCall.rows().get(1).storePc()==0x702L,
            "Two distinct STORE PCs in the same consistent CALL chain remain valid");
        var dualStoreLeaf=new HardwareCallsiteRegisterFlow.Callee(
            0x700,List.of(
                new HardwareDataflow.Step(0x700,STORE_INDIRECT,"A1","D0",
                    0,0,null,16,List.of(0x702L),"MOVE.W"),
                new HardwareDataflow.Step(0x702,STORE_INDIRECT,"A1","D0",
                    0,0,null,16,List.of(0x704L),"MOVE.W"),
                ret(0x704)),true);
        var realDual=scan(List.of(left),List.of(bridge),
            List.of(dualStoreLeaf),48);
        ok(realDual.possibleStores()==2 && realDual.rows().size()==2 &&
            realDual.rows().get(0).storePc()==0x700L &&
            realDual.rows().get(1).storePc()==0x702L,
            "Seeded solver preserves two different stores from the same leaf");
        reject(()->new HardwareTwoHopRegisterFlow.Candidate(
            a.outerCaller(),a.outerCallPc(),a.bridgeEntry(),a.innerCallPc(),
            a.leafEntry(),a.storePc(),null,a.writtenWord(),a.bits(),
            a.knownEntryRegisters(),a.knownInnerRegisters(),false,false),
            "An unresolved address is counted as alias, never published as STORE");
        var forgedLeaf=new HardwareTwoHopRegisterFlow.Candidate(
            a.outerCaller(),a.outerCallPc(),a.bridgeEntry(),a.innerCallPc(),
            0x720L,0x720L,a.effectiveAddress(),a.writtenWord(),a.bits(),
            a.knownEntryRegisters(),a.knownInnerRegisters(),false,false);
        reject(()->new HardwareTwoHopRegisterFlow.Summary(
            1,1,0,0,0,0,0,0,0,2,false,List.of(a,forgedLeaf)),
            "One CALL cannot publish two different final leaf identities");
        var forgedBridgeRow=new HardwareTwoHopRegisterFlow.Candidate(
            a.outerCaller(),a.outerCallPc(),0x660L,0x662L,
            a.leafEntry(),a.storePc()+2,a.effectiveAddress(),
            a.writtenWord(),a.bits(),a.knownEntryRegisters(),
            a.knownInnerRegisters(),false,false);
        reject(()->new HardwareTwoHopRegisterFlow.Summary(
            1,1,0,0,0,0,0,0,0,2,false,List.of(a,forgedBridgeRow)),
            "One CALL cannot borrow a different intermediate function");
        var forgedInnerPc=new HardwareTwoHopRegisterFlow.Candidate(
            a.outerCaller(),a.outerCallPc(),a.bridgeEntry(),0x644L,
            a.leafEntry(),a.storePc()+2,a.effectiveAddress(),
            a.writtenWord(),a.bits(),a.knownEntryRegisters(),
            a.knownInnerRegisters(),false,false);
        reject(()->new HardwareTwoHopRegisterFlow.Summary(
            1,1,0,0,0,0,0,0,0,2,false,List.of(a,forgedInnerPc)),
            "One bridge cannot report different nested direct CALL instructions");
        var forgedContextReceipt=new HardwareTwoHopRegisterFlow.Candidate(
            a.outerCaller(),a.outerCallPc(),a.bridgeEntry(),a.innerCallPc(),
            a.leafEntry(),a.storePc()+2,a.effectiveAddress(),
            a.writtenWord(),a.bits(),a.knownEntryRegisters(),
            a.knownInnerRegisters()+1,false,false);
        reject(()->new HardwareTwoHopRegisterFlow.Summary(
            1,1,0,0,0,0,0,0,0,2,false,List.of(a,forgedContextReceipt)),
            "Distinct register receipts cannot be mixed in one outer CALL");
        reject(()->new HardwareTwoHopRegisterFlow.Summary(
            2,2,0,0,0,0,0,0,0,2,false,List.of(a,a)),
            "A repeated CALL/STORE row must not double-count source evidence");
        var conflictingRow=new HardwareTwoHopRegisterFlow.Candidate(
            a.outerCaller(),a.outerCallPc(),a.bridgeEntry(),a.innerCallPc(),
            a.leafEntry(),a.storePc(),cs,0x4848,16,
            a.knownEntryRegisters(),a.knownInnerRegisters(),false,false);
        reject(()->new HardwareTwoHopRegisterFlow.Summary(
            2,2,0,0,0,0,0,0,0,2,false,List.of(a,conflictingRow)),
            "A second claimed value for the same CALL/STORE cannot be published");
        reject(()->new HardwareTwoHopRegisterFlow.Summary(
            2,2,0,1,0,0,0,0,0,2,false,List.of(a,b)),
            "Rows from two different caller contexts require two completed contexts");
        reject(()->new HardwareTwoHopRegisterFlow.Candidate(
            a.outerCaller(),a.outerCallPc(),a.bridgeEntry(),a.innerCallPc(),
            a.leafEntry(),a.storePc(),simcr,0x40ca,16,0,3,false,false),
            "No outer A/D source context cannot yield a valid MMIO row");
        reject(()->new HardwareTwoHopRegisterFlow.Candidate(
            a.outerCaller(),a.outerCallPc(),a.bridgeEntry(),a.innerCallPc(),
            a.leafEntry(),a.storePc(),simcr,0x40ca,16,2,0,false,false),
            "No nested CALL A/D source context cannot yield a valid MMIO row");
        var mixedLeaf=new HardwareCallsiteRegisterFlow.Callee(
            0x700,List.of(
                new HardwareDataflow.Step(0x700,STORE_INDIRECT,"A1","D0",
                    0,0,null,16,List.of(0x702L),"MOVE.W"),
                new HardwareDataflow.Step(0x702,STORE_INDIRECT,"A2","D0",
                    0,0,null,16,List.of(0x704L),"MOVE.W"),
                ret(0x704)),true);
        var mixedEvidence=scan(List.of(left),List.of(bridge),
            List.of(mixedLeaf),48);
        ok(mixedEvidence.possibleStores()==1 &&
            mixedEvidence.unknownAliases()==1 &&
            mixedEvidence.rows().size()==1 &&
            mixedEvidence.rows().get(0).effectiveAddress()==simcr,
            "Real seeded leaf counts a known STORE and unknown alias once each");

        // Positive control: a legitimate two-edge conditional branch
        // remains accepted, and agreeing A0 on both paths still reaches
        // the nested JSR with the exact source MMIO candidate.
        var agreeingBranch=new HardwareTwoHopRegisterFlow.Bridge(0x640,
            List.of(step(0x640,OTHER,null,null,0,"BNE",0x642L,0x644L),
                step(0x642,SET_POINTER,"A1",null,simcr,
                    "MOVEA.L",0x646L),
                step(0x644,SET_POINTER,"A1",null,simcr,
                    "MOVEA.L",0x646L),
                jsr(0x646,0x64c),ret(0x64c)),
            0x646,0x700L,true);
        var preserved=scan(List.of(left),List.of(agreeingBranch),
            List.of(leaf),48);
        ok(preserved.possibleStores()==1 &&
            preserved.rows().size()==1 &&
            preserved.rows().get(0).effectiveAddress()==simcr &&
            preserved.rows().get(0).writtenWord()==0x40ca,
            "Valid convergent branch retains concrete two-hop SIMCR source");
        // Hidden register writes still invalidate the seeded value, even
        // when the CFG shape itself is valid.
        var clobbered=new HardwareTwoHopRegisterFlow.Bridge(0x640,
            List.of(step(0x640,COPY_POINTER,"A1","A0",0,
                    "MOVEA.L",0x642L).withSideEffects(Set.of("A1")),
                jsr(0x642,0x648),ret(0x648)),
            0x642,0x700L,true);
        var uncertainClobber=scan(List.of(left),List.of(clobbered),
            List.of(leaf),48);
        ok(uncertainClobber.rows().isEmpty() &&
            uncertainClobber.unknownAliases()==1,
            "Implicit P-code A1 write keeps nested MMIO source unresolved");
        ok(pair.possibleStores()==2 && pair.rows().size()==2 &&
            pair.rows().get(0).effectiveAddress()==simcr,
            "Unsafe bridge fixtures never alter previously valid caller contexts");


        // Reject a second CALL masquerading as harmless register clobber.
        // Otherwise a false complete bridge could retain A0/D0 arguments
        // across an unsummarized CPU32 JSR/BSR and invent an MMIO source.
        for(String hiddenCall:List.of("JSR","BSR.W")){
            var disguised=new HardwareTwoHopRegisterFlow.Bridge(0x640,
                List.of(step(0x640,CLOBBER_POINTER,"D7",null,0,
                        hiddenCall,0x642L),
                    jsr(0x642,0x648),ret(0x648)),
                0x642,0x700L,true);
            var hidden=scan(List.of(left),List.of(disguised),
                List.of(leaf),48);
            ok(hidden.rejectedBridge()==1 && hidden.possibleStores()==0 &&
                hidden.rows().isEmpty(),
                "No extra hidden CPU32 CALL can be a register clobber: "+hiddenCall);
        }
        for(String hiddenControl:List.of("RTE","TRAP","STOP")){
            var disguised=new HardwareTwoHopRegisterFlow.Bridge(0x640,
                List.of(step(0x640,CLOBBER_POINTER,"D7",null,0,
                        hiddenControl,0x642L),
                    jsr(0x642,0x648),ret(0x648)),
                0x642,0x700L,true);
            ok(scan(List.of(left),List.of(disguised),
                List.of(leaf),48).rejectedBridge()==1,
                "Terminal/trap opcode cannot be disguised as an A/D clobber: "+
                    hiddenControl);
        }
        var sideEffectNop=new HardwareTwoHopRegisterFlow.Bridge(0x640,
            List.of(step(0x640,COPY_POINTER,"A1","A0",0,
                    "MOVEA.L",0x642L),
                step(0x642,OTHER,null,null,0,"NOP",0x644L)
                    .withSideEffects(Set.of("D7")),
                jsr(0x644,0x64a),ret(0x64a)),
            0x644,0x700L,true);
        var rejectedNop=scan(List.of(left),List.of(sideEffectNop),
            List.of(leaf),48);
        ok(rejectedNop.rejectedBridge()==1 && rejectedNop.rows().isEmpty(),
            "NOP with unexpected P-code register effects fails closed");
        var fakeNopRegister=new HardwareTwoHopRegisterFlow.Bridge(0x640,
            List.of(step(0x640,OTHER,"D7",null,0,"NOP",0x642L),
                jsr(0x642,0x648),ret(0x648)),
            0x642,0x700L,true);
        ok(scan(List.of(left),List.of(fakeNopRegister),
            List.of(leaf),48).rejectedBridge()==1,
            "NOP cannot carry a hidden explicit register write");
        // Clean NOP between a source-preserving MOVEA and the audited
        // JSR is still allowed; the regression must not block real flow.
        var cleanNop=new HardwareTwoHopRegisterFlow.Bridge(0x640,
            List.of(step(0x640,COPY_POINTER,"A1","A0",0,
                    "MOVEA.L",0x642L),
                step(0x642,OTHER,null,null,0,"NOP",0x644L),
                jsr(0x644,0x64a),ret(0x64a)),
            0x644,0x700L,true);
        var safeAfterNop=scan(List.of(left),List.of(cleanNop),
            List.of(leaf),48);
        ok(safeAfterNop.possibleStores()==1 &&
            safeAfterNop.rows().size()==1 &&
            safeAfterNop.rows().get(0).effectiveAddress()==simcr &&
            safeAfterNop.rows().get(0).writtenWord()==0x40ca &&
            safeAfterNop.rejectedBridge()==0,
            "A genuine side-effect-free NOP preserves the known two-hop SIMCR source");
        // The actual Listing adapter leaves control-flow register/value
        // metadata empty. A crafted tuple with otherwise plausible CFG
        // successors must not launder a fake CPU32 branch, RTS or CALL.
        for(String forgedControl:new String[]{"BNE","BRA","NOP","RTS","JSR"}) {
            HardwareDataflow.Step polluted=step(
                forgedControl.equals("RTS")?0x648L:
                forgedControl.equals("JSR")?0x642L:0x640L,
                forgedControl.equals("JSR")?CALL_BARRIER:OTHER,
                "D0",null,0,forgedControl,
                forgedControl.equals("RTS")?new Long[]{}:
                forgedControl.equals("BNE")?
                    new Long[]{0x642L,0x644L}:
                new Long[]{forgedControl.equals("JSR")?0x648L:0x642L});
            var badControl=new HardwareTwoHopRegisterFlow.Bridge(0x640,
                forgedControl.equals("RTS")?List.of(
                    step(0x640,COPY_POINTER,"A1","A0",0,
                        "MOVEA.L",0x642L),
                    jsr(0x642,0x648),polluted):
                forgedControl.equals("JSR")?List.of(
                    step(0x640,COPY_POINTER,"A1","A0",0,
                        "MOVEA.L",0x642L),
                    polluted,ret(0x648)):
                forgedControl.equals("BNE")?List.of(
                    polluted,step(0x642,OTHER,null,null,0,
                        "NOP",0x646L),
                    step(0x644,OTHER,null,null,0,"NOP",0x646L),
                    jsr(0x646,0x64c),ret(0x64c)):
                List.of(polluted,jsr(0x642,0x648),ret(0x648)),
                forgedControl.equals("BNE")?0x646L:0x642L,
                0x700L,true);
            var untrusted=scan(List.of(left),List.of(badControl),
                List.of(leaf),48);
            ok(untrusted.rejectedBridge()==1 &&
                untrusted.possibleStores()==0 && untrusted.rows().isEmpty(),
                "Control opcode with forged explicit register is rejected: "+
                    forgedControl);
        }
        var nonzeroNop=new HardwareTwoHopRegisterFlow.Bridge(0x640,
            List.of(step(0x640,OTHER,null,null,0x40caL,
                    "NOP",0x642L),
                jsr(0x642,0x648),ret(0x648)),0x642,0x700L,true);
        ok(scan(List.of(left),List.of(nonzeroNop),
            List.of(leaf),48).rejectedBridge()==1,
            "Pure NOP may not smuggle a synthetic constant into the bridge");
        var nonzeroBranch=new HardwareTwoHopRegisterFlow.Bridge(0x640,
            List.of(step(0x640,OTHER,null,"A0",0,
                    "BNE",0x642L,0x644L),
                step(0x642,OTHER,null,null,0,"NOP",0x646L),
                step(0x644,OTHER,null,null,0,"NOP",0x646L),
                jsr(0x646,0x64c),ret(0x64c)),
            0x646,0x700L,true);
        ok(scan(List.of(left),List.of(nonzeroBranch),
            List.of(leaf),48).rejectedBridge()==1,
            "Branch may not smuggle an unrelated decoded source register");

        // A CPU32 branch/exception opcode cannot be laundered through a
        // synthetic CLOBBER_POINTER with one invented linear successor.
        // Without the guard, the copied A1 survives and an impossible
        // source CALL path would manufacture a SIMCR candidate.
        for(String hiddenControl:new String[]{
                "JMP","DBNE","DBRA","DBEQ.W","ILLEGAL","BKPT","TRAPV"}) {
            var forgedFlow=new HardwareTwoHopRegisterFlow.Bridge(0x640,
                List.of(step(0x640,COPY_POINTER,"A1","A0",0,
                        "MOVEA.L",0x642L),
                    step(0x642,CLOBBER_POINTER,"D7",null,0,
                        hiddenControl,0x644L),
                    jsr(0x644,0x64aL),ret(0x64aL)),
                0x644,0x700L,true);
            var denied=scan(List.of(left),List.of(forgedFlow),
                List.of(leaf),48);
            ok(denied.rejectedBridge()==1 &&
                denied.possibleStores()==0 &&
                denied.rows().isEmpty(),
                "Hidden CPU32 control flow must refuse exact two-hop source: "+
                    hiddenControl);
        }
        // Genuine linear register clobber is still allowed: CLR.L D7 has
        // one successor and does not overwrite the source A1/D0 pair.
        var validClobber=new HardwareTwoHopRegisterFlow.Bridge(0x640,
            List.of(step(0x640,COPY_POINTER,"A1","A0",0,
                    "MOVEA.L",0x642L),
                step(0x642,CLOBBER_POINTER,"D7",null,0,
                    "CLR.L",0x644L),
                jsr(0x644,0x64aL),ret(0x64aL)),
            0x644,0x700L,true);
        var validClobberSource=scan(List.of(left),List.of(validClobber),
            List.of(leaf),48);
        ok(validClobberSource.rejectedBridge()==0 &&
            validClobberSource.possibleStores()==1 &&
            validClobberSource.rows().size()==1 &&
            validClobberSource.rows().get(0).effectiveAddress()==simcr &&
            validClobberSource.rows().get(0).writtenWord()==0x40ca,
            "Ordinary CLR.L D7 preserves independent SIMCR source context");

        // MOVEA.W writes the entire 32-bit An with a sign-extended
        // 16-bit immediate. Genuine signed and 32-bit sign-extended
        // representations are a valid two-hop source; a raw unsigned
        // 16-bit negative spelling is NOT an address register value.
        // A legitimate ADDA.L adjustment makes every tested value reach
        // the exact same synthetic SIMCR target, so a rejection never
        // passes merely because the resulting address is not tracked.
        for(long canonicalWord:new long[]{
                -0x8000L,0xffff8000L,-0x600L,0xfffffa00L,
                -1L,0xffffffffL,0x7fffL,0L}) {
            long wordAdjustment=(simcr-
                (canonicalWord&HardwareDataflow.MASK24))&
                HardwareDataflow.MASK24;
            var wordBridge=new HardwareTwoHopRegisterFlow.Bridge(0x640,
                List.of(step(0x640,SET_POINTER,"A1",null,canonicalWord,
                        "MOVEA.W",0x642L),
                    new HardwareDataflow.Step(0x642,ADJUST_POINTER,
                        "A1",wordAdjustment,0,null,32,List.of(0x644L),
                        "ADDA.L"),
                    jsr(0x644,0x64aL),ret(0x64aL)),
                0x644,0x700L,true);
            var wordEvidence=scan(List.of(left),List.of(wordBridge),
                List.of(leaf),48);
            ok(wordEvidence.rejectedBridge()==0 &&
                wordEvidence.possibleStores()==1 &&
                wordEvidence.rows().size()==1 &&
                wordEvidence.rows().get(0).effectiveAddress()==simcr &&
                wordEvidence.rows().get(0).writtenWord()==0x40ca,
                "Canonical CPU32 MOVEA.W "+canonicalWord+
                    " preserves a precise static SIMCR MAY candidate");
        }
        for(long invalidWord:new long[]{
                -0x8001L,0x8000L,0xfa00L,0xffffL,
                0x10000L,0x00fffa00L,0xffff7fffL,0x100000000L}) {
            long wordAdjustment=(simcr-
                (invalidWord&HardwareDataflow.MASK24))&
                HardwareDataflow.MASK24;
            var invalidWordBridge=new HardwareTwoHopRegisterFlow.Bridge(
                0x640,List.of(
                    step(0x640,SET_POINTER,"A1",null,invalidWord,
                        "MOVEA.W",0x642L),
                    new HardwareDataflow.Step(0x642,ADJUST_POINTER,
                        "A1",wordAdjustment,0,null,32,List.of(0x644L),
                        "ADDA.L"),
                    jsr(0x644,0x64aL),ret(0x64aL)),
                0x644,0x700L,true);
            var invalidWordEvidence=scan(List.of(left),
                List.of(invalidWordBridge),List.of(leaf),48);
            ok(invalidWordEvidence.rejectedBridge()==1 &&
                invalidWordEvidence.possibleStores()==0 &&
                invalidWordEvidence.rows().isEmpty(),
                "Noncanonical CPU32 MOVEA.W "+invalidWord+
                    " cannot fabricate a SIMCR MAY candidate");
        }
        // MOVEA.W can never encode a destination Dn; this is not MOVE.W.
        var forgedWordDestination=new HardwareTwoHopRegisterFlow.Bridge(
            0x640,List.of(
                step(0x640,SET_POINTER,"D1",null,0xfffffa00L,
                    "MOVEA.W",0x642L),
                jsr(0x642,0x648L),ret(0x648L)),
            0x642,0x700L,true);
        ok(scan(List.of(left),List.of(forgedWordDestination),
            List.of(leaf(0x700,"D1")),48).rejectedBridge()==1,
            "CPU32 MOVEA.W may write only address registers");

        // GA-02/03: CPU32 register/opcode/width consistency is a source
        // acceptance boundary even for synthetic caller-supplied bridge
        // steps. MOVEQ cannot write An, LEA/MOVEA cannot write Dn, and
        // MOVE.L to An must not masquerade as a MOVEA instruction.
        for(var fake:new HardwareDataflow.Step[]{
            step(0x640,SET_POINTER,"A1",null,simcr,"MOVEQ",0x642L),
            step(0x640,SET_POINTER,"D1",null,simcr,"LEA",0x642L),
            step(0x640,SET_POINTER,"D1",null,simcr,"MOVEA.L",0x642L),
            step(0x640,SET_POINTER,"A1",null,simcr,"MOVE.L",0x642L),
            step(0x640,COPY_POINTER,"D1","A0",0,"MOVEA.L",0x642L),
            step(0x640,COPY_POINTER,"A1","D0",0,"MOVE.L",0x642L)
        }) {
            var forged=new HardwareTwoHopRegisterFlow.Bridge(0x640,
                List.of(fake,jsr(0x642,0x648),ret(0x648)),
                0x642,0x700L,true);
            var refused=scan(List.of(left),List.of(forged),
                List.of(leaf),48);
            ok(refused.rejectedBridge()==1 &&
                refused.possibleStores()==0 && refused.rows().isEmpty(),
                "Wrong CPU32 opcode/destination class rejected: "+
                    fake.mnemonic+" "+fake.register);
        }
        // The immediate for MOVEQ is a signed 8-bit constant. Decoded
        // -1 must be 0xFFFFFF, not the unsigned 0x0000FF value.
        var fakeUnsignedMoveq=new HardwareTwoHopRegisterFlow.Bridge(
            0x640,List.of(
                step(0x640,COPY_POINTER,"A1","A0",0,
                    "MOVEA.L",0x642L),
                step(0x642,SET_POINTER,"D1",null,0xff,
                    "MOVEQ",0x644L),
                jsr(0x644,0x64a),ret(0x64a)),
            0x644,0x700L,true);
        ok(scan(List.of(left),List.of(fakeUnsignedMoveq),
            List.of(indexedLeaf),48).rejectedBridge()==1,
            "Unsigned MOVEQ #-1 cannot be accepted as a signed D-register constant");
        var realNegativeMoveq=new HardwareTwoHopRegisterFlow.Bridge(
            0x640,List.of(
                step(0x640,COPY_POINTER,"A1","A0",0,
                    "MOVEA.L",0x642L),
                step(0x642,SET_POINTER,"D1",null,0xffffff,
                    "MOVEQ",0x644L),
                jsr(0x644,0x64a),ret(0x64a)),
            0x644,0x700L,true);
        var signedMoveq=scan(List.of(left),List.of(realNegativeMoveq),
            List.of(indexedLeaf),48);
        ok(signedMoveq.rejectedBridge()==0 &&
            signedMoveq.possibleStores()==1 &&
            signedMoveq.rows().size()==1 &&
            signedMoveq.rows().get(0).effectiveAddress()==simcr &&
            signedMoveq.rows().get(0).writtenWord()==0x40ca,
            "Correct signed MOVEQ D1=-1 preserves indexed two-hop SIMCR source");

        // MOVEQ is an *8-bit* signed immediate, not an arbitrary 32-bit
        // value whose low 24 bits happen to alias a valid Dn value.
        // Each forged tuple would manufacture SIMCR using the indexed leaf
        // if the bridge silently truncated it before source validation.
        for(long forgedValue:new long[]{
                0x01000001L,0x01ffffffL,0x100000000L,0x100000001L}) {
            int signed=(byte)forgedValue;
            var caller=new HardwareCallsiteRegisterFlow.Call(
                0xe80L,0xe8cL,0x640L,
                Map.of("A0",simcr-signed-1L,"D0",0x40caL),false);
            var forgedBridge=new HardwareTwoHopRegisterFlow.Bridge(
                0x640,List.of(
                    step(0x640,COPY_POINTER,"A1","A0",0,
                        "MOVEA.L",0x642L),
                    step(0x642,SET_POINTER,"D1",null,forgedValue,
                        "MOVEQ",0x644L),
                    jsr(0x644,0x64a),ret(0x64a)),
                0x644,0x700L,true);
            var refused=scan(List.of(caller),List.of(forgedBridge),
                List.of(indexedLeaf),48);
            ok(refused.rejectedBridge()==1 &&
                refused.possibleStores()==0 && refused.rows().isEmpty(),
                "Noncanonical MOVEQ high bits must not forge a SIMCR source: "+
                    forgedValue);
        }
        // 24-bit bus truncation is NOT a license to accept a >32-bit
        // decoded immediate for LEA, MOVEA.L or MOVE.L.
        for(String opcode:new String[]{"LEA","MOVEA.L"}) {
            var forged=new HardwareTwoHopRegisterFlow.Bridge(
                0x640,List.of(
                    step(0x640,SET_POINTER,"A1",null,0x100fffa00L,
                        opcode,0x642L),
                    jsr(0x642,0x648),ret(0x648)),
                0x642,0x700L,true);
            var denied=scan(List.of(left),List.of(forged),
                List.of(leaf),48);
            ok(denied.rejectedBridge()==1 &&
                denied.possibleStores()==0 && denied.rows().isEmpty(),
                "Impossible >32-bit "+opcode+" cannot alias SIMCR");
        }
        var hugeData=new HardwareTwoHopRegisterFlow.Bridge(
            0x640,List.of(
                step(0x640,COPY_POINTER,"A1","A0",0,
                    "MOVEA.L",0x642L),
                step(0x642,SET_POINTER,"D0",null,0x1000040caL,
                    "MOVE.L",0x644L),
                jsr(0x644,0x64a),ret(0x64a)),
            0x644,0x700L,true);
        ok(scan(List.of(left),List.of(hugeData),
            List.of(leaf),48).rejectedBridge()==1,
            "Impossible >32-bit MOVE.L cannot forge the written word");
        var negativeOverflowAddress=new HardwareTwoHopRegisterFlow.Bridge(
            0x640,List.of(
                step(0x640,SET_POINTER,"A1",null,-0x100000000L,
                    "LEA",0x642L),
                jsr(0x642,0x648),ret(0x648)),
            0x642,0x700L,true);
        var refusedNegative=scan(List.of(left),List.of(negativeOverflowAddress),
            List.of(leaf),48);
        ok(refusedNegative.rejectedBridge()==1 &&
            refusedNegative.possibleStores()==0 &&
            refusedNegative.rows().isEmpty(),
            "Unrepresentable negative 64-bit LEA cannot wrap onto SIMCR");
        // Both canonical 24-bit bus and 32-bit register sign-extensions
        // remain allowed, including the signed Java Long representation.
        for(long validImmediate:new long[]{
                0x7fL,0xffff80L,0xffffff80L,-128L}) {
            long signed=(byte)validImmediate;
            var caller=new HardwareCallsiteRegisterFlow.Call(
                0xec0L,0xeccL,0x640L,
                Map.of("A0",simcr-signed-1,"D0",0x40caL),false);
            var valid=new HardwareTwoHopRegisterFlow.Bridge(
                0x640,List.of(
                    step(0x640,COPY_POINTER,"A1","A0",0,
                        "MOVEA.L",0x642L),
                    step(0x642,SET_POINTER,"D1",null,validImmediate,
                        "MOVEQ",0x644L),
                    jsr(0x644,0x64a),ret(0x64a)),
                0x644,0x700L,true);
            var accepted=scan(List.of(caller),List.of(valid),
                List.of(indexedLeaf),48);
            ok(accepted.rejectedBridge()==0 &&
                accepted.possibleStores()==1 &&
                accepted.rows().size()==1 &&
                accepted.rows().get(0).effectiveAddress()==simcr &&
                accepted.rows().get(0).writtenWord()==0x40ca,
                "Canonical signed MOVEQ preserves SIMCR MAY source: "+
                    validImmediate);
        }
        // A legitimate 32-bit decoded CPU32 address may still be
        // represented as a 24-bit bus alias; this is only source evidence.
        var valid32BitAddress=new HardwareTwoHopRegisterFlow.Bridge(
            0x640,List.of(
                step(0x640,SET_POINTER,"A1",null,0xfffffa00L,
                    "MOVEA.L",0x642L),
                jsr(0x642,0x648),ret(0x648)),
            0x642,0x700L,true);
        var validAlias=scan(List.of(left),List.of(valid32BitAddress),
            List.of(leaf),48);
        ok(validAlias.rejectedBridge()==0 &&
            validAlias.possibleStores()==1 &&
            validAlias.rows().size()==1 &&
            validAlias.rows().get(0).effectiveAddress()==simcr,
            "Real 32-bit MOVEA.L bus alias remains a static MAY source");

        // Dn .W arithmetic must preserve its upper bits without carrying
        // across the word boundary; the .L index in the leaf makes the
        // distinction observable in the final tracked MMIO address.
        var partialD1Caller=new HardwareCallsiteRegisterFlow.Call(
            0xd00L,0xd0cL,0x640L,
            Map.of("A0",simcr,"D0",0x40caL,"D1",0xffffL),false);
        var indexedLongLeaf=new HardwareCallsiteRegisterFlow.Callee(
            0x700,List.of(new HardwareDataflow.Step(
                0x700,"A1","D0","D1",32,1,0,null,16,
                List.of(0x704L),"MOVE.W"),ret(0x704)),true);
        var validPartial=new HardwareTwoHopRegisterFlow.Bridge(
            0x640,List.of(
                step(0x640,COPY_POINTER,"A1","A0",0,
                    "MOVEA.L",0x642L),
                new HardwareDataflow.Step(0x642,ADJUST_POINTER,
                    "D1",1,0,null,16,List.of(0x644L),"ADDQ.W"),
                jsr(0x644,0x64a),ret(0x64a)),
            0x644,0x700L,true);
        var partialResult=scan(List.of(partialD1Caller),
            List.of(validPartial),List.of(indexedLongLeaf),48);
        ok(partialResult.rejectedBridge()==0 &&
            partialResult.possibleStores()==1 &&
            partialResult.rows().size()==1 &&
            partialResult.rows().get(0).effectiveAddress()==simcr &&
            partialResult.rows().get(0).writtenWord()==0x40ca,
            "Legal ADDQ.W D1 preserves full-width indexed MMIO source without carry");
        for(int invalidBits:new int[]{8,32}) {
            var forged=new HardwareTwoHopRegisterFlow.Bridge(
                0x640,List.of(
                    step(0x640,COPY_POINTER,"A1","A0",0,
                        "MOVEA.L",0x642L),
                    new HardwareDataflow.Step(0x642,ADJUST_POINTER,
                        "D1",1,0,null,invalidBits,List.of(0x644L),
                        "ADDQ.W"),
                    jsr(0x644,0x64a),ret(0x64a)),
                0x644,0x700L,true);
            var refused=scan(List.of(partialD1Caller),List.of(forged),
                List.of(indexedLongLeaf),48);
            ok(refused.rejectedBridge()==1 && refused.rows().isEmpty(),
                "Forged ADDQ.W Dn width cannot resolve index: "+invalidBits);
        }
        for(String invalidMnemonic:List.of("ADDA.W","ADD.W","SUBA.L")) {
            var forged=new HardwareTwoHopRegisterFlow.Bridge(
                0x640,List.of(
                    step(0x640,COPY_POINTER,"A1","A0",0,
                        "MOVEA.L",0x642L),
                    new HardwareDataflow.Step(0x642,ADJUST_POINTER,
                        "D1",1,0,null,16,List.of(0x644L),
                        invalidMnemonic),
                    jsr(0x644,0x64a),ret(0x64a)),
                0x644,0x700L,true);
            ok(scan(List.of(partialD1Caller),List.of(forged),
                List.of(indexedLongLeaf),48).rejectedBridge()==1,
                "Illegal/unsupported Dn arithmetic opcode rejected: "+
                    invalidMnemonic);
        }
        var addressQuickCaller=new HardwareCallsiteRegisterFlow.Call(
            0xd40L,0xd4cL,0x640L,
            Map.of("A0",simcr-2,"D0",0x40caL),false);
        var validAddressQuick=new HardwareTwoHopRegisterFlow.Bridge(
            0x640,List.of(
                step(0x640,COPY_POINTER,"A1","A0",0,
                    "MOVEA.L",0x642L),
                new HardwareDataflow.Step(0x642,ADJUST_POINTER,
                    "A1",2,0,null,32,List.of(0x644L),"ADDQ.W"),
                jsr(0x644,0x64a),ret(0x64a)),
            0x644,0x700L,true);
        var addressResult=scan(List.of(addressQuickCaller),
            List.of(validAddressQuick),List.of(leaf),48);
        ok(addressResult.rejectedBridge()==0 &&
            addressResult.possibleStores()==1 &&
            addressResult.rows().get(0).effectiveAddress()==simcr,
            "ADDQ.W An uses a full 32-bit address register increment");
        for(String invalidAn:new String[]{"ADDQ.B","ADDA.B"}) {
            var forged=new HardwareTwoHopRegisterFlow.Bridge(
                0x640,List.of(
                    step(0x640,COPY_POINTER,"A1","A0",0,
                        "MOVEA.L",0x642L),
                    new HardwareDataflow.Step(0x642,ADJUST_POINTER,
                        "A1",2,0,null,32,List.of(0x644L),
                        invalidAn),
                    jsr(0x644,0x64a),ret(0x64a)),
                0x644,0x700L,true);
            ok(scan(List.of(addressQuickCaller),List.of(forged),
                List.of(leaf),48).rejectedBridge()==1,
                "CPU32 address registers have no byte arithmetic: "+invalidAn);
        }
        // ADDA/SUBA immediate operands must be actually encodable as
        // signed .W/.L CPU32 sources. A caller-supplied 64-bit or raw
        // unsigned .W operand must never create a SIMCR MAY source merely
        // because its low 24 bits alias the tracked register.
        String[] invalidAddressOpcodes={
            "ADDA.W","ADDA.W","SUBA.W","SUBA.W",
            "ADDA.L","SUBA.L","ADDA.L","SUBA.L"
        };
        long[] invalidAddressDeltas={
            0x8000L,0x10000L,-0x8000L,-0x10000L,
            0x100000000L,-0x100000000L,-0x80000001L,0x80000001L
        };
        for(int i=0;i<invalidAddressDeltas.length;i++) {
            String opcode=invalidAddressOpcodes[i];
            long delta=invalidAddressDeltas[i];
            var caller=new HardwareCallsiteRegisterFlow.Call(
                0xf00L,0xf0cL,0x640L,
                Map.of("A0",(simcr-delta)&HardwareDataflow.MASK24,
                    "D0",0x40caL),false);
            var forged=new HardwareTwoHopRegisterFlow.Bridge(
                0x640,List.of(
                    step(0x640,COPY_POINTER,"A1","A0",0,
                        "MOVEA.L",0x642L),
                    new HardwareDataflow.Step(0x642,ADJUST_POINTER,
                        "A1",delta,0,null,32,List.of(0x644L),opcode),
                    jsr(0x644,0x64a),ret(0x64a)),
                0x644,0x700L,true);
            var denied=scan(List.of(caller),List.of(forged),
                List.of(leaf),48);
            ok(denied.rejectedBridge()==1 &&
                denied.possibleStores()==0 && denied.rows().isEmpty(),
                "Noncanonical CPU32 "+opcode+" delta "+delta+
                    " cannot fabricate static SIMCR evidence");
        }
        // Keep both legitimate signed and 32-bit sign-extended
        // representations, including SUBA's negated solver delta.
        String[] validAddressOpcodes={
            "ADDA.W","ADDA.W","SUBA.W","SUBA.W",
            "ADDA.L","SUBA.L","ADDA.L","SUBA.L"
        };
        long[] validAddressDeltas={
            -1L,0xffffffffL,1L,-0xffffffffL,
            0xffffffffL,-0xffffffffL,-0x80000000L,0x80000000L
        };
        for(int i=0;i<validAddressDeltas.length;i++) {
            String opcode=validAddressOpcodes[i];
            long delta=validAddressDeltas[i];
            var caller=new HardwareCallsiteRegisterFlow.Call(
                0xf40L,0xf4cL,0x640L,
                Map.of("A0",(simcr-delta)&HardwareDataflow.MASK24,
                    "D0",0x40caL),false);
            var legal=new HardwareTwoHopRegisterFlow.Bridge(
                0x640,List.of(
                    step(0x640,COPY_POINTER,"A1","A0",0,
                        "MOVEA.L",0x642L),
                    new HardwareDataflow.Step(0x642,ADJUST_POINTER,
                        "A1",delta,0,null,32,List.of(0x644L),opcode),
                    jsr(0x644,0x64a),ret(0x64a)),
                0x644,0x700L,true);
            var accepted=scan(List.of(caller),List.of(legal),
                List.of(leaf),48);
            ok(accepted.rejectedBridge()==0 &&
                accepted.possibleStores()==1 &&
                accepted.rows().size()==1 &&
                accepted.rows().get(0).effectiveAddress()==simcr &&
                accepted.rows().get(0).writtenWord()==0x40ca,
                "Encodable CPU32 "+opcode+" delta "+delta+
                    " still yields the correct static MAY source");
        }
        // Quick immediates encode only 1..8 (zero encoding is eight).
        // The source solver adds signed deltas: SUBQ must be negative.
        // Each forged delta would reach SIMCR if accidentally accepted.
        for(boolean add:new boolean[]{true,false}) {
            String opcode=add?"ADDQ.W":"SUBQ.W";
            long[] illegalQuickDeltas=add?new long[]{0,9,-1}:
                new long[]{0,1,-9};
            for(long delta:illegalQuickDeltas) {
                var caller=new HardwareCallsiteRegisterFlow.Call(
                    0xe00L,0xe0cL,0x640L,
                    Map.of("A0",simcr-delta,"D0",0x40caL),false);
                var forged=new HardwareTwoHopRegisterFlow.Bridge(
                    0x640,List.of(
                        step(0x640,COPY_POINTER,"A1","A0",0,
                            "MOVEA.L",0x642L),
                        new HardwareDataflow.Step(0x642,ADJUST_POINTER,
                            "A1",delta,0,null,32,List.of(0x644L),
                            opcode),
                        jsr(0x644,0x64a),ret(0x64a)),
                    0x644,0x700L,true);
                var denied=scan(List.of(caller),List.of(forged),
                    List.of(leaf),48);
                ok(denied.rejectedBridge()==1 &&
                    denied.possibleStores()==0 && denied.rows().isEmpty(),
                    "Unencodable "+opcode+" delta "+delta+
                        " cannot manufacture a SIMCR candidate");
            }
        }
        // Legal 1 and 8 remain valid at BOTH boundaries, including the
        // sign of SUBQ. These are source MAY candidates, never execution.
        for(int delta:new int[]{1,8,-1,-8}) {
            String opcode=delta>0?"ADDQ.W":"SUBQ.W";
            var caller=new HardwareCallsiteRegisterFlow.Call(
                0xe40L,0xe4cL,0x640L,
                Map.of("A0",simcr-delta,"D0",0x40caL),false);
            var valid=new HardwareTwoHopRegisterFlow.Bridge(
                0x640,List.of(
                    step(0x640,COPY_POINTER,"A1","A0",0,
                        "MOVEA.L",0x642L),
                    new HardwareDataflow.Step(0x642,ADJUST_POINTER,
                        "A1",delta,0,null,32,List.of(0x644L),opcode),
                    jsr(0x644,0x64a),ret(0x64a)),
                0x644,0x700L,true);
            var accepted=scan(List.of(caller),List.of(valid),
                List.of(leaf),48);
            ok(accepted.rejectedBridge()==0 &&
                accepted.possibleStores()==1 &&
                accepted.rows().size()==1 &&
                accepted.rows().get(0).effectiveAddress()==simcr &&
                accepted.rows().get(0).writtenWord()==0x40ca,
                "Encodable "+opcode+" delta "+delta+
                    " preserves the exact source MAY candidate");
        }
        ok(pair.possibleStores()==2 && pair.rows().size()==2 &&
            pair.rows().get(0).effectiveAddress()==simcr,
            "Rejected synthetic opcode/width fixtures never alter accepted contexts");

        System.out.println("HardwareTwoHopRegisterFlowSelfTest PASS: assertions="+checks);
    }
}
