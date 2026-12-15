package ghidrassist.hardware;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Modifier;
import java.util.List;

public final class HardwareDecodedEffectSitesSelfTest {
    private static void check(boolean ok,String what) {
        if(!ok)throw new AssertionError(what);
    }
    private static void reject(Runnable action) {
        try {action.run();throw new AssertionError("Expected rejection");}
        catch(IllegalArgumentException | IllegalStateException expected) {}
    }
    private static HardwareDecodedEffectSites.Result forgedResult(
            List<HardwareResetEffectSites.Site> sites,boolean incomplete,
            int omitted,int inspected,boolean sourceIncomplete) {
        try {
            var ctor=HardwareDecodedEffectSites.Result.class.getDeclaredConstructor(
                List.class,boolean.class,int.class,int.class,boolean.class);
            ctor.setAccessible(true);
            return ctor.newInstance(sites,incomplete,omitted,inspected,
                sourceIncomplete);
        } catch(InvocationTargetException wrapped) {
            if(wrapped.getCause() instanceof IllegalArgumentException bad)
                throw bad;
            throw new AssertionError(wrapped.getCause());
        } catch(ReflectiveOperationException failure) {
            throw new AssertionError(failure);
        }
    }
    private static HardwareCallEffects.FunctionNode n(long entry,boolean store,boolean vbr,Long... calls) {
        return new HardwareCallEffects.FunctionNode(entry,store,vbr,false,List.of(calls));
    }
    public static void main(String[] args) {
        check(HardwareDecodedEffectSites.Result.class.getConstructors().length==0,
            "Derived decoded-site Result has no public constructor");
        check(HardwareDecodedEffectSites.Decoded.class.getConstructors().length==1 &&
                Modifier.isPublic(
                    HardwareDecodedEffectSites.Decoded.class.getConstructors()[0]
                        .getModifiers()),
            "Raw decoded instruction observation remains public input");
        var decoded=List.of(
            new HardwareDecodedEffectSites.Decoded(0x160,0x166,false,true),
            new HardwareDecodedEffectSites.Decoded(0x100,0x100,false,false),
            new HardwareDecodedEffectSites.Decoded(0x130,0x134,true,false),
            new HardwareDecodedEffectSites.Decoded(0x130,0x138,true,true));
        var result=HardwareDecodedEffectSites.collect(decoded,false);
        var resultAgain=HardwareDecodedEffectSites.collect(decoded,false);
        check(result.equals(resultAgain) && result.hashCode()==resultAgain.hashCode(),
            "Sealed decoded inventories preserve record-style value equality");
        check(result.sites().size()==4 && result.inspected()==4 &&
                !result.incomplete() && result.omitted()==0,"typed extraction");
        check(result.sites().get(0).instructionPc()==0x134 &&
                result.sites().get(2).instructionPc()==0x138 &&
                result.sites().get(3).instructionPc()==0x166,"stable sorted coordinates");
        var graph=List.of(n(0x100,false,false,0x130L,0x160L),
                n(0x130,true,true),n(0x160,false,true));
        var witness=HardwareResetHandlerWitness.inspect(0x100,false,graph,List.of());
        var report=result.correlate(witness,graph);
        check(report.rows().size()==4 &&
                report.rows().stream().allMatch(r->
                    r.status()==HardwareResetEffectSites.Status.STATIC_CALL_CHAIN),
                "independent decoder to RESET witness join");
        check(report.markdown().contains("STATIC ONLY"),"static caveat");
        reject(()->HardwareDecodedEffectSites.collect(
                List.of(decoded.get(0),decoded.get(0)),false));
        reject(()->HardwareDecodedEffectSites.collect(java.util.Arrays.asList((HardwareDecodedEffectSites.Decoded)null),false));
        reject(()->HardwareDecodedEffectSites.collect(List.of(
                new HardwareDecodedEffectSites.Decoded(0x100,0x160,true,false),
                new HardwareDecodedEffectSites.Decoded(0x130,0x160,false,true)),false));
        var unknownSource=HardwareDecodedEffectSites.collect(decoded,true);
        check(unknownSource.incomplete() && unknownSource.sites().equals(result.sites()),
                "unknown decoder evidence must preserve observed sites without granting correlation");
        var rejectedCoordinates=HardwareDecodedEffectSites.collect(decoded,true,2,7);
        check(rejectedCoordinates.inspected()==7 &&
                rejectedCoordinates.sourceIncomplete() &&
                rejectedCoordinates.omitted()==2 &&
                rejectedCoordinates.sites().equals(result.sites().subList(0,2)),
                "rejected instructions count as inspected but not retained or omitted sites");
        reject(()->rejectedCoordinates.correlateRetained(witness,graph));
        reject(()->HardwareDecodedEffectSites.collect(decoded,false,2,7));
        reject(()->HardwareDecodedEffectSites.collect(decoded,true,2,3));
        reject(()->HardwareDecodedEffectSites.collect(decoded,true,2,
            HardwareDecodedEffectSites.MAX_INSPECTED_INSTRUCTIONS+1));
        var allRejected=HardwareDecodedEffectSites.collect(List.of(),true,2,3);
        check(allRejected.inspected()==3 && allRejected.sites().isEmpty() &&
                allRejected.sourceIncomplete() && allRejected.omitted()==0,
                "all rejected coordinates remain UNKNOWN without fabricated sites");
        var atBudget=HardwareDecodedEffectSites.collect(decoded,true,2,
            HardwareDecodedEffectSites.MAX_INSPECTED_INSTRUCTIONS);
        check(atBudget.inspected()==HardwareDecodedEffectSites.MAX_INSPECTED_INSTRUCTIONS,
                "exact inspection limit retained");
        reject(()->new HardwareDecodedEffectSites.Decoded(0x100,0x101,true,false));
        reject(()->HardwareDecodedEffectSites.collect(decoded,true).correlate(witness,graph));
        var reversed=new java.util.ArrayList<>(decoded);
        java.util.Collections.reverse(reversed);
        check(HardwareDecodedEffectSites.collect(reversed,false).sites().equals(result.sites()),
                "source ordering must not change site identity");
        var overLimit=new java.util.ArrayList<HardwareDecodedEffectSites.Decoded>();
        for(int i=0;i<HardwareResetEffectSites.MAX_SITES+1;i++)
            overLimit.add(new HardwareDecodedEffectSites.Decoded(0x100,0x100+2L*i,true,false));
        var truncated=HardwareDecodedEffectSites.collect(overLimit,false);
        check(truncated.incomplete() && truncated.omitted()==1 &&
                truncated.sites().size()==HardwareResetEffectSites.MAX_SITES,
                "bounded extraction must preserve omission evidence");
        reject(()->truncated.correlate(witness,graph));
        var reversedOverLimit=new java.util.ArrayList<>(overLimit);
        java.util.Collections.reverse(reversedOverLimit);
        var reverseTruncated=HardwareDecodedEffectSites.collect(reversedOverLimit,false);
        check(reverseTruncated.sites().equals(truncated.sites()) &&
                reverseTruncated.omitted()==truncated.omitted(),
                "bounded selection must not depend on Listing traversal order");
        var highPcFirst=new java.util.ArrayList<HardwareDecodedEffectSites.Decoded>();
        highPcFirst.add(new HardwareDecodedEffectSites.Decoded(0x100,
                0x100+2L*HardwareResetEffectSites.MAX_SITES,true,false));
        highPcFirst.addAll(overLimit.subList(0,HardwareResetEffectSites.MAX_SITES));
        check(HardwareDecodedEffectSites.collect(highPcFirst,false).sites().equals(truncated.sites()),
                "late lower PCs must survive canonical bounded selection");

        // Complete Listing scan with a smaller reporting cap: retained
        // positive locations remain useful without granting a global negative.
        var small=HardwareDecodedEffectSites.collect(decoded,false,2);
        check(small.incomplete() && !small.sourceIncomplete() &&
                small.omitted()==2 && small.inspected()==4 &&
                small.sites().equals(result.sites().subList(0,2)),
                "display-only cap is distinguished from source decode gaps");
        reject(()->small.correlate(witness,graph));
        var retained=small.correlateRetained(witness,graph);
        check(retained.incomplete() && retained.omittedSites()==2 &&
                retained.rows().size()==2 &&
                retained.rows().stream().allMatch(row->
                    row.status()==HardwareResetEffectSites.Status.STATIC_CALL_CHAIN) &&
                retained.markdown().contains("RETAINED SITES ONLY") &&
                retained.markdown().contains("remain UNKNOWN"),
                "retained positive source chains survive counted omissions");
        check(result.correlateRetained(witness,graph).equals(report),
                "complete uncapped report identical to strict correlation");
        reject(()->unknownSource.correlateRetained(witness,graph));
        reject(()->HardwareDecodedEffectSites.collect(decoded,true,2)
                .correlateRetained(witness,graph));
        reject(()->forgedResult(small.sites(),true,2,4,true)
                .correlateRetained(witness,graph));
        reject(()->forgedResult(small.sites(),false,2,4,false));
        reject(()->forgedResult(small.sites(),true,2,1,false));
        reject(()->HardwareDecodedEffectSites.collect(decoded,false,0));
        reject(()->HardwareDecodedEffectSites.collect(decoded,false,
            HardwareResetEffectSites.MAX_SITES+1));
        reject(()->HardwareDecodedEffectSites.collect(
            java.util.Collections.nCopies(HardwareDecodedEffectSites.MAX_INSPECTED_INSTRUCTIONS+1,
                decoded.get(0)),false));
        var largeGraph=List.of(n(0x100,true,false));
        var largeWitness=HardwareResetHandlerWitness.inspect(0x100,false,largeGraph,List.of());
        var largeReport=truncated.correlateRetained(largeWitness,largeGraph);
        check(largeReport.incomplete() && largeReport.omittedSites()==1 &&
            largeReport.rows().size()==HardwareResetEffectSites.MAX_SITES &&
            largeReport.rows().stream().allMatch(row->
                row.status()==HardwareResetEffectSites.Status.STATIC_CALL_CHAIN),
            "5000 retained sites survive an over-cap complete source scan");
        check(reverseTruncated.correlateRetained(largeWitness,largeGraph).equals(largeReport),
            "retained site report stable under source permutation");
        // A retained effect outside the recognized root subset remains
        // UNKNOWN in an incomplete report, not a global negative claim.
        var disconnected=HardwareDecodedEffectSites.collect(List.of(
            new HardwareDecodedEffectSites.Decoded(0x100,0x100,false,false),
            new HardwareDecodedEffectSites.Decoded(0x130,0x134,true,false),
            new HardwareDecodedEffectSites.Decoded(0x160,0x166,false,true)),false,1);
        var disconnectedGraph=List.of(n(0x100,false,false),n(0x130,true,false),
            n(0x160,false,true));
        var disconnectedWitness=HardwareResetHandlerWitness.inspect(
            0x100,false,disconnectedGraph,List.of());
        var retainedDisconnected=disconnected.correlateRetained(
            disconnectedWitness,disconnectedGraph);
        check(retainedDisconnected.rows().get(0).status()==HardwareResetEffectSites.Status.UNKNOWN_FRONTIER &&
            retainedDisconnected.omittedSites()==1,
            "cap prevents negative conclusion outside retained root sources");
        reject(()->forgedResult(List.of(
            new HardwareResetEffectSites.Site(0x100,0x160,HardwareResetEffectSites.Kind.MEMORY_STORE),
            new HardwareResetEffectSites.Site(0x130,0x160,HardwareResetEffectSites.Kind.MOVEC_VBR)),
            false,0,2,false));
        try {result.sites().clear();throw new AssertionError("mutable sites");}
        catch(UnsupportedOperationException expected) {}
        System.out.println("DECODED_EFFECT_SITES_SOURCE_PASS");
    }
}
