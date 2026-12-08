package ghidrassist.hardware;

import java.util.List;

public final class HardwareResetEffectSitesSelfTest {
    private static void check(boolean ok,String what) {
        if(!ok)throw new AssertionError(what);
    }
    private static void bad(Runnable r) {
        try {r.run();throw new AssertionError("Expected rejection");}
        catch(IllegalArgumentException expected) {}
    }
    private static HardwareCallEffects.FunctionNode n(long entry,boolean store,
            boolean vbr,Long... calls) {
        return new HardwareCallEffects.FunctionNode(entry,store,vbr,false,List.of(calls));
    }
    public static void main(String[] args) {
        var graph=List.of(n(0x100,false,false,0x130L,0x160L),
                n(0x130,true,false),n(0x160,false,true),
                n(0x200,true,false));
        var witness=HardwareResetHandlerWitness.inspect(0x100,false,graph,List.of());
        var sites=List.of(new HardwareResetEffectSites.Site(0x160,0x166,
                HardwareResetEffectSites.Kind.MOVEC_VBR),
                new HardwareResetEffectSites.Site(0x130,0x134,
                HardwareResetEffectSites.Kind.MEMORY_STORE),
                new HardwareResetEffectSites.Site(0x200,0x204,
                HardwareResetEffectSites.Kind.MEMORY_STORE),
                new HardwareResetEffectSites.Site(0x300,0x304,
                HardwareResetEffectSites.Kind.MOVEC_VBR));
        var report=HardwareResetEffectSites.correlate(witness,graph,sites);
        check(report.rows().get(0).status()==HardwareResetEffectSites.Status.STATIC_CALL_CHAIN &&
                report.rows().get(0).chain().equals(List.of(0x100L,0x130L)),
                "STORE site chain");
        check(report.rows().get(1).status()==HardwareResetEffectSites.Status.STATIC_CALL_CHAIN &&
                report.rows().get(1).chain().equals(List.of(0x100L,0x160L)),
                "MOVEC site chain");
        check(report.rows().get(2).status()==HardwareResetEffectSites.Status.NOT_OBSERVED_WITHIN_BOUND &&
                report.rows().get(3).status()==HardwareResetEffectSites.Status.UNKNOWN_FUNCTION_INVENTORY,
                "negative site evidence");
        check(report.markdown().contains("0x00000134") &&
                report.markdown().contains("STATIC ONLY"),"site coordinates and caveat");
        var reversed=HardwareResetEffectSites.correlate(witness,graph,
                List.of(sites.get(3),sites.get(2),sites.get(1),sites.get(0)));
        check(report.equals(reversed),"deterministic site order");
        var incomplete=HardwareResetHandlerWitness.inspect(0x100,true,graph,List.of());
        check(HardwareResetEffectSites.correlate(incomplete,graph,sites).rows().get(2)
                .status()==HardwareResetEffectSites.Status.UNKNOWN_FRONTIER,
                "incomplete traversal cannot prove negative");
        bad(()->HardwareResetEffectSites.correlate(witness,graph,
                List.of(sites.get(0),sites.get(0))));
        bad(()->HardwareResetEffectSites.correlate(witness,graph,
                List.of(new HardwareResetEffectSites.Site(0x130,0x134,
                        HardwareResetEffectSites.Kind.MOVEC_VBR))));
        bad(()->new HardwareResetEffectSites.Site(0x130,0x12e,
                HardwareResetEffectSites.Kind.MEMORY_STORE));
        bad(()->new HardwareResetEffectSites.Site(0x130,0x135,
                HardwareResetEffectSites.Kind.MEMORY_STORE));
        try {report.rows().add(report.rows().get(0));throw new AssertionError("Mutable report");}
        catch(UnsupportedOperationException expected) {}
        // Public witness records are not certificates: a hand-built
        // direct CALL chain may have the correct root and endpoint but
        // cross a missing edge or a disconnected function.
        var forgedStore=new HardwareResetHandlerWitness.Report(
            witness.resetEntry(),witness.incomplete(),witness.missingRoot(),
            witness.inspected(),witness.rows(),witness.frontiers(),
            witness.unresolvedCallSources(),
            List.of(List.of(0x100L,0x200L)),witness.vbrWriteSources());
        bad(()->HardwareResetEffectSites.correlate(forgedStore,graph,sites));
        var forgedVbr=new HardwareResetHandlerWitness.Report(
            witness.resetEntry(),witness.incomplete(),witness.missingRoot(),
            witness.inspected(),witness.rows(),witness.frontiers(),
            witness.unresolvedCallSources(),witness.memoryStoreSources(),
            List.of(List.of(0x100L,0x130L)));
        bad(()->HardwareResetEffectSites.correlate(forgedVbr,graph,sites));
        var forgedInspected=new HardwareResetHandlerWitness.Report(
            witness.resetEntry(),witness.incomplete(),witness.missingRoot(),
            witness.inspected()+1,witness.rows(),witness.frontiers(),
            witness.unresolvedCallSources(),witness.memoryStoreSources(),
            witness.vbrWriteSources());
        bad(()->HardwareResetEffectSites.correlate(
            forgedInspected,graph,sites));
        var forgedUnknown=new HardwareResetHandlerWitness.Report(
            witness.resetEntry(),true,witness.missingRoot(),
            witness.inspected(),witness.rows(),witness.frontiers(),
            List.of(List.of(0x100L,0x130L)),
            witness.memoryStoreSources(),witness.vbrWriteSources());
        bad(()->HardwareResetEffectSites.correlate(
            forgedUnknown,graph,sites));
        var changedGraph=List.of(n(0x100,false,false,0x160L),
            n(0x130,true,false),n(0x160,false,true),
            n(0x200,true,false));
        bad(()->HardwareResetEffectSites.correlate(
            witness,changedGraph,sites));
        // Identical source graph in another order must remain valid.
        var shuffled=HardwareResetEffectSites.correlate(witness,
            List.of(graph.get(3),graph.get(2),graph.get(1),graph.get(0)),sites);
        check(shuffled.equals(report),
            "reconstructed source witness independent of inventory order");
        var conservative=HardwareResetEffectSites.correlate(incomplete,
            graph,sites);
        check(conservative.rows().get(2).status()==
            HardwareResetEffectSites.Status.UNKNOWN_FRONTIER,
            "source-only externally reported incomplete graph stays UNKNOWN");
        // Public site reports must retain a single canonical inspected tree.
        var first=report.rows().get(0);
        var second=report.rows().get(1);
        bad(()->new HardwareResetEffectSites.Row(first.site(),first.status(),
            List.of(0x100L,0x101L,0x130L)));
        bad(()->new HardwareResetEffectSites.Row(first.site(),first.status(),
            List.of(0x100L,0x130L,0x100L,0x130L)));
        bad(()->new HardwareResetEffectSites.Row(first.site(),first.status(),
            java.util.Arrays.asList(0x100L,null,0x130L)));
        bad(()->new HardwareResetEffectSites.Report(0x101,false,List.of(),0));
        bad(()->new HardwareResetEffectSites.Report(0x100,false,List.of(first,first),0));
        bad(()->new HardwareResetEffectSites.Report(0x100,false,List.of(second,first),0));
        var alias=new HardwareResetEffectSites.Row(
            new HardwareResetEffectSites.Site(0x160,0x166,HardwareResetEffectSites.Kind.MEMORY_STORE),
            HardwareResetEffectSites.Status.STATIC_CALL_CHAIN,List.of(0x100L,0x140L,0x160L));
        bad(()->new HardwareResetEffectSites.Report(0x100,false,List.of(alias,second),0));
        var unknown=new HardwareResetEffectSites.Row(first.site(),
            HardwareResetEffectSites.Status.UNKNOWN_FRONTIER,List.of());
        bad(()->new HardwareResetEffectSites.Report(0x100,false,List.of(unknown),0));
        var sameFunction=new HardwareResetEffectSites.Row(
            new HardwareResetEffectSites.Site(0x130,0x138,HardwareResetEffectSites.Kind.MEMORY_STORE),
            HardwareResetEffectSites.Status.UNKNOWN_FRONTIER,List.of());
        bad(()->new HardwareResetEffectSites.Report(0x100,true,List.of(first,sameFunction),0));
        var conflict=new HardwareResetEffectSites.Row(
            new HardwareResetEffectSites.Site(0x120,0x134,HardwareResetEffectSites.Kind.MEMORY_STORE),
            HardwareResetEffectSites.Status.STATIC_CALL_CHAIN,List.of(0x100L,0x120L));
        bad(()->new HardwareResetEffectSites.Report(0x100,false,List.of(conflict,first),0));
        bad(()->new HardwareResetEffectSites.Report(0x100,true,List.of(first),
            2*HardwareDecodedEffectSites.MAX_INSPECTED_INSTRUCTIONS));
        // Real graph replay must compare the exact frontier omission count,
        // not just the retained first 100 edges.
        var edges=new Long[HardwareResetHandlerWitness.MAX_NODES+2];
        for(int i=0;i<edges.length;i++)edges[i]=0x1000L+2L*i;
        var frontierGraph=List.of(n(0x100,true,false,edges));
        var capped=HardwareResetHandlerWitness.inspect(0x100,false,frontierGraph,List.of());
        check(capped.omittedFrontierEdges()==2,"frontier fixture omission count");
        var rootSite=new HardwareResetEffectSites.Site(0x100,0x100,
            HardwareResetEffectSites.Kind.MEMORY_STORE);
        check(HardwareResetEffectSites.correlate(capped,frontierGraph,List.of(rootSite))
            .rows().get(0).status()==HardwareResetEffectSites.Status.STATIC_CALL_CHAIN,
            "positive root source survives authentic capped frontier");
        for(int falseCount:List.of(0,1,3)){
            var altered=new HardwareResetHandlerWitness.Report(capped.resetEntry(),
                capped.incomplete(),capped.missingRoot(),capped.inspected(),capped.rows(),
                capped.frontiers(),capped.unresolvedCallSources(),capped.memoryStoreSources(),
                capped.vbrWriteSources(),falseCount);
            bad(()->HardwareResetEffectSites.correlate(altered,frontierGraph,List.of(rootSite)));
        }
        System.out.println("RESET_EFFECT_SITES_SOURCE_PASS");
    }
}
