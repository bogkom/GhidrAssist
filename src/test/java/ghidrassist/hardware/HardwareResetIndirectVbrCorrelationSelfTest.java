package ghidrassist.hardware;

import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;

/** GA-01/02/03/11 source-only RESET/JSR/MOVEC co-location safety. */
public final class HardwareResetIndirectVbrCorrelationSelfTest {
    private static int checks;
    private static void check(boolean condition,String reason) {
        checks++;
        if(!condition)throw new AssertionError(reason);
    }
    private static void reject(Runnable action,String reason) {
        boolean refused=false;
        try{action.run();}catch(IllegalArgumentException expected){refused=true;}
        check(refused,reason);
    }
    private static HardwareCallEffects.FunctionNode callNode(
            long entry,long... calls) {
        return new HardwareCallEffects.FunctionNode(entry,false,false,false,
            java.util.Arrays.stream(calls).boxed().toList());
    }
    private static HardwareInterproceduralMmEffects.FunctionNode mmNode(
            long entry,long... calls) {
        return new HardwareInterproceduralMmEffects.FunctionNode(
            entry,false,false,false,
            java.util.Arrays.stream(calls).boxed().toList());
    }
    private static HardwareResetIndirectVbrCorrelation.Result republish(
            HardwareResetIndirectVbrCorrelation.Result r,
            List<HardwareResetIndirectVbrCorrelation.Pair> rows) {
        return new HardwareResetIndirectVbrCorrelation.Result(
            r.indirectSources(),r.vbrSources(),r.colocatedPairs(),
            r.omittedIndirect(),r.omittedVbr(),r.displayTruncated(),
            r.resetRootRecognized(),r.resetGraphIncomplete(),rows,
            r.pageOffset(),r.pageLimit(),r.nextOffset(),r.hasMore());
    }
    private static List<HardwareResetIndirectVbrCorrelation.Pair> replacing(
            HardwareResetIndirectVbrCorrelation.Result r,int index,
            HardwareResetIndirectVbrCorrelation.Pair replacement) {
        var rows=new ArrayList<>(r.rows());
        rows.set(index,replacement);
        return rows;
    }
    private static HardwareResetIndirectVbrCorrelation.Result join(
            List<HardwareResetIndirectVbrCorrelation.Indirect> jsr,
            List<HardwareResetIndirectVbrCorrelation.Vbr> vbr,
            boolean resetKnown,boolean resetIncomplete,
            int omittedJsr,int omittedVbr,int cap) {
        return HardwareResetIndirectVbrCorrelation.inspect(
            jsr,vbr,Set.of(0x100L,0x130L),resetKnown,
            resetIncomplete,omittedJsr,omittedVbr,cap);
    }
    public static void main(String[] args) {
        var j1=new HardwareResetIndirectVbrCorrelation.Indirect(
            0x130L,0x138L,0x500L,true,false);
        var j2=new HardwareResetIndirectVbrCorrelation.Indirect(
            0x130L,0x144L,0x520L,false,true);
        var j3=new HardwareResetIndirectVbrCorrelation.Indirect(
            0x300L,0x30cL,0x600L,true,true);
        var v1=new HardwareResetIndirectVbrCorrelation.Vbr(
            0x130L,0x152L,0x800L,false);
        var v2=new HardwareResetIndirectVbrCorrelation.Vbr(
            0x130L,0x160L,null,true);
        var v3=new HardwareResetIndirectVbrCorrelation.Vbr(
            0x300L,0x320L,0xc00L,false);
        var v4=new HardwareResetIndirectVbrCorrelation.Vbr(
            0x380L,0x386L,0xe00L,false);
        var r=join(List.of(j3,j2,j1),List.of(v4,v3,v2,v1),
            true,false,0,0,12);
        check(r.indirectSources()==3 && r.vbrSources()==4 &&
            r.colocatedPairs()==5 && r.rows().size()==5 &&
            !r.displayTruncated(),
            "Only five same-function pairs, no foreign MOVEC/JSR borrowing");
        check(r.rows().get(0).function()==0x130L &&
            r.rows().get(0).indirectPc()==0x138L &&
            r.rows().get(0).vbrPc()==0x152L &&
            r.rows().get(0).mayMm() &&
            !r.rows().get(0).uncertain() &&
            r.rows().get(0).resetRelation()==
                HardwareResetIndirectVbrCorrelation.ResetRelation
                    .IN_OBSERVED_RESET_CALL_SUBSET,
            "Source-proven MAY MM and VBR co-location in RESET subset");
        check(!r.rows().get(2).mayMm() &&
            r.rows().get(2).uncertain() &&
            r.rows().get(2).indirectPc()==0x144L,
            "Unknown indirect target subtree cannot become known MM WRITE");
        check(r.rows().get(4).function()==0x300L &&
            r.rows().get(4).resetRelation()==
                HardwareResetIndirectVbrCorrelation.ResetRelation
                    .OUTSIDE_OBSERVED_RESET_CALL_SUBSET &&
            r.rows().get(4).mayMm() && r.rows().get(4).uncertain(),
            "Outside observed RESET subset is not proof of nonexecution");
        String markdown=r.markdown();
        check(markdown.contains("STATIC SAME-FUNCTION SOURCE CO-LOCATION ONLY") &&
            markdown.contains("IN_OBSERVED_RESET_CALL_SUBSET") &&
            markdown.contains("OUTSIDE_OBSERVED_RESET_CALL_SUBSET") &&
            markdown.contains("UNKNOWN") &&
            markdown.contains("0x00000138") &&
            markdown.contains("0x00000152") &&
            markdown.contains("selected VBR") &&
            markdown.contains("ISR") &&
            !markdown.contains("hardware MM activated"),
            "Rendered sources explicitly distinguish MAY evidence from hardware runtime");
        var unknown=join(List.of(j1),List.of(v1),false,true,0,0,12);
        check(unknown.rows().size()==1 &&
            unknown.rows().get(0).resetRelation()==
                HardwareResetIndirectVbrCorrelation.ResetRelation
                    .RESET_ROOT_UNKNOWN &&
            unknown.rows().get(0).resetGraphIncomplete() &&
            unknown.markdown().contains("RESET root recognized: false"),
            "Unknown RESET root cannot inherit set membership");
        var incomplete=join(List.of(j1),List.of(v1),true,true,0,0,12);
        check(incomplete.rows().get(0).resetGraphIncomplete() &&
            incomplete.rows().get(0).resetRelation()==
                HardwareResetIndirectVbrCorrelation.ResetRelation
                    .IN_OBSERVED_RESET_CALL_SUBSET,
            "Partial RESET graph retains observed membership, not runtime certainty");
        var omitted=join(List.of(j1,j2),List.of(v1,v2),true,false,7,8,2);
        check(omitted.colocatedPairs()==4 &&
            omitted.displayTruncated() && omitted.omittedIndirect()==7 &&
            omitted.omittedVbr()==8 && omitted.rows().size()==2 &&
            omitted.markdown().contains("INCOMPLETE SOURCE INVENTORY/DISPLAY"),
            "Source and pair output caps preserve omitted/unknown evidence counts");
        check(join(List.of(j1),List.of(v3),true,false,0,0,10).rows().isEmpty(),
            "No source co-location must not create an indirect CALL edge");
        check(join(List.of(j1),List.of(v3),true,false,0,0,10)
            .markdown().contains("NOT proof of absent indirect MMIO or VBR"),
            "No match never becomes a negative hardware conclusion");
        check(r.equals(join(List.of(j1,j2,j3),List.of(v1,v2,v3,v4),
            true,false,0,0,12)), "Deterministic pair order independent of input ordering");
        reject(()->join(List.of(j1,j1),List.of(v1),true,false,0,0,10),
            "Same indirect instruction PC cannot be double counted");
        reject(()->join(List.of(j1),List.of(v1,v1),true,false,0,0,10),
            "Same MOVEC instruction PC cannot be double counted");
        var impossibleVbr=new HardwareResetIndirectVbrCorrelation.Vbr(
            0x130L,j1.pc(),0x800L,false);
        reject(()->join(List.of(j1),List.of(impossibleVbr),
                true,false,0,0,10),
            "Decoded JSR and MOVEC at the same PC cannot be co-located evidence");
        reject(()->new HardwareResetIndirectVbrCorrelation.SourceInventory(
                List.of(j1),List.of(impossibleVbr),Set.of(0x130L),
                true,false,0,0),
            "Same-PC cross-kind contradiction must fail at snapshot capture");
        check(r.rows().stream().allMatch(row->row.indirectPc()!=row.vbrPc()),
            "Legitimate static co-located sources remain distinct instruction sites");
        reject(()->new HardwareResetIndirectVbrCorrelation.Indirect(
            0x130L,0x12eL,0x500L,true,false),
            "Indirect source PC before declared function entry rejected");
        reject(()->new HardwareResetIndirectVbrCorrelation.Indirect(
            0x130L,0x139L,0x500L,true,false),
            "Odd indirect JSR PC is not an executable CPU32 instruction");
        reject(()->new HardwareResetIndirectVbrCorrelation.Indirect(
            0x130L,0x138L,0x501L,true,false),
            "Odd indirect JSR target cannot be promoted as an exact CPU32 entry");
        reject(()->new HardwareResetIndirectVbrCorrelation.Vbr(
            0x130L,0x131L,0x800L,false),
            "Unaligned MOVEC source PC rejected");
        reject(()->new HardwareResetIndirectVbrCorrelation.Vbr(
            0x130L,0x136L,0x1000000L,false),
            "Out-of-range MC68332 VBR source rejected");
        reject(()->HardwareResetIndirectVbrCorrelation.inspect(
            List.of(j1),List.of(v1),Set.of(-1L),true,false,0,0,10),
            "Invalid RESET source entry rejected");
        reject(()->join(List.of(j1),List.of(v1),true,false,0,0,33),
            "Display cap greater than maximum rejected");
        reject(()->join(List.of(j1),List.of(v1),true,false,-1,0,10),
            "Negative omitted witness count rejected");
        // Caller-constructed Result and Pair records must obey the same
        // source-only MCU24 and pagination constraints as the live adapter:
        // no invented current pair, RESET membership or duplicate PC facts.
        check(republish(r,r.rows()).equals(r),
            "Canonical public source page round-trips without altering provenance");
        reject(()->new HardwareResetIndirectVbrCorrelation.Pair(
            0x130L,0x138L,0x1000000L,0x152L,0x800L,
            HardwareResetIndirectVbrCorrelation.ResetRelation
                .IN_OBSERVED_RESET_CALL_SUBSET,false,true,false),
            "Forged MCU24 target outside 24-bit envelope must be rejected");
        reject(()->new HardwareResetIndirectVbrCorrelation.Pair(
            0x130L,0x139L,0x500L,0x152L,0x800L,
            HardwareResetIndirectVbrCorrelation.ResetRelation
                .IN_OBSERVED_RESET_CALL_SUBSET,false,true,false),
            "Forged odd JSR PC cannot be printed as a decoded source");
        reject(()->new HardwareResetIndirectVbrCorrelation.Pair(
            0x130L,0x138L,0x500L,0x138L,0x800L,
            HardwareResetIndirectVbrCorrelation.ResetRelation
                .IN_OBSERVED_RESET_CALL_SUBSET,false,true,false),
            "One PC cannot encode both JSR and MOVEC in a single pair");
        reject(()->new HardwareResetIndirectVbrCorrelation.Pair(
            0x130L,0x138L,0x500L,0x152L,0x1000000L,
            HardwareResetIndirectVbrCorrelation.ResetRelation
                .IN_OBSERVED_RESET_CALL_SUBSET,false,true,false),
            "Forged over-MCU24 candidate MOVEC/VBR base rejected");
        reject(()->new HardwareResetIndirectVbrCorrelation.Pair(
            0x130L,0x138L,0x500L,0x152L,0x800L,
            null,false,true,false),
            "Missing RESET relation is not a source witness");
        reject(()->new HardwareResetIndirectVbrCorrelation.Pair(
            0x130L,0x138L,0x500L,0x152L,0x800L,
            HardwareResetIndirectVbrCorrelation.ResetRelation
                .RESET_ROOT_UNKNOWN,false,true,false),
            "Unknown RESET root requires incomplete flag");
        reject(()->republish(r,null),
            "Null page rows rejected as explicit invalid input, not NullPointerException");
        var nullRow=new ArrayList<>(r.rows());
        nullRow.set(0,null);
        reject(()->republish(r,nullRow),
            "Null source row in an otherwise populated page fails closed");
        reject(()->republish(r,r.rows().subList(0,2)),
            "Public page cannot omit rows and claim the old cursor/count");
        reject(()->new HardwareResetIndirectVbrCorrelation.Result(
            1,1,2,0,0,false,true,false,List.of(),0,2,0,true),
            "Pair count cannot exceed bounded source cross-product");
        reject(()->new HardwareResetIndirectVbrCorrelation.Result(
            65,1,0,0,0,false,true,false,List.of(),0,2,0,false),
            "Indirect source inventory count bounded in public Result");
        reject(()->new HardwareResetIndirectVbrCorrelation.Result(
            r.indirectSources(),r.vbrSources(),r.colocatedPairs(),
            0,0,true,true,false,r.rows(),
            r.pageOffset(),r.pageLimit(),r.nextOffset(),r.hasMore()),
            "Contradictory displayTruncated claim cannot fake full evidence");
        reject(()->new HardwareResetIndirectVbrCorrelation.Result(
            r.indirectSources(),r.vbrSources(),r.colocatedPairs(),
            0,0,r.displayTruncated(),true,false,r.rows(),
            r.pageOffset(),r.pageLimit(),r.nextOffset()+1,r.hasMore()),
            "Cursor cannot advance without a published row");
        var reversedRows=new ArrayList<>(r.rows());
        Collections.reverse(reversedRows);
        reject(()->republish(r,reversedRows),
            "Public source result cannot fabricate noncanonical row order");
        var row0=r.rows().get(0);
        var row1=r.rows().get(1);
        var row2=r.rows().get(2);
        reject(()->republish(r,replacing(r,1,
            new HardwareResetIndirectVbrCorrelation.Pair(
                row1.function(),row1.indirectPc(),0x510L,row1.vbrPc(),
                row1.candidateVbrBase(),row1.resetRelation(),
                row1.resetGraphIncomplete(),row1.mayMm(),row1.uncertain()))),
            "Same decoded JSR PC cannot cite two different CALL targets");
        reject(()->republish(r,replacing(r,1,
            new HardwareResetIndirectVbrCorrelation.Pair(
                row1.function(),row1.indirectPc(),row1.indirectTarget(),
                row1.vbrPc(),row1.candidateVbrBase(),row1.resetRelation(),
                row1.resetGraphIncomplete(),false,row1.uncertain()))),
            "Same JSR source PC cannot both claim and deny an MM MAY effect");
        reject(()->republish(r,replacing(r,2,
            new HardwareResetIndirectVbrCorrelation.Pair(
                row2.function(),row2.indirectPc(),row2.indirectTarget(),
                row2.vbrPc(),0xc00L,row2.resetRelation(),
                row2.resetGraphIncomplete(),row2.mayMm(),row2.uncertain()))),
            "Same MOVEC PC cannot cite different candidate VBR bases");
        reject(()->republish(r,replacing(r,2,
            new HardwareResetIndirectVbrCorrelation.Pair(
                row2.function(),row2.indirectPc(),row2.indirectTarget(),
                row2.vbrPc(),row2.candidateVbrBase(),
                HardwareResetIndirectVbrCorrelation.ResetRelation
                    .OUTSIDE_OBSERVED_RESET_CALL_SUBSET,
                row2.resetGraphIncomplete(),row2.mayMm(),row2.uncertain()))),
            "One function cannot be inside and outside the same RESET snapshot");
        reject(()->new HardwareResetIndirectVbrCorrelation.Result(
            r.indirectSources(),r.vbrSources(),r.colocatedPairs(),
            0,0,r.displayTruncated(),false,false,r.rows(),
            r.pageOffset(),r.pageLimit(),r.nextOffset(),r.hasMore()),
            "Public page cannot claim a missing RESET root with known relation rows");
        reject(()->new HardwareResetIndirectVbrCorrelation.Result(
            r.indirectSources(),r.vbrSources(),r.colocatedPairs(),
            0,0,r.displayTruncated(),true,true,r.rows(),
            r.pageOffset(),r.pageLimit(),r.nextOffset(),r.hasMore()),
            "Public RESET incompleteness must match each displayed pair");
        var crossing=new HardwareResetIndirectVbrCorrelation.Pair(
            0x130L,0x152L,0x500L,0x160L,0x800L,
            HardwareResetIndirectVbrCorrelation.ResetRelation
                .IN_OBSERVED_RESET_CALL_SUBSET,false,true,false);
        reject(()->new HardwareResetIndirectVbrCorrelation.Result(
            2,2,2,0,0,false,true,false,List.of(row0,crossing),
            0,2,2,false),
            "One page cannot reuse an instruction PC as JSR in one row and MOVEC in another");
        boolean immutable=false;
        try{r.rows().clear();}catch(UnsupportedOperationException expected){
            immutable=true;
        }
        check(immutable,"Returned candidate rows immutable");
        // SourceInventory and direct paging must enforce the same MCU24
        // aperture: a 32-bit host address cannot be a selected-MC68332
        // RESET graph member, even when no pairs are displayed.
        reject(()->HardwareResetIndirectVbrCorrelation.page(
            List.of(),List.of(),Set.of(0x01000000L),true,false,
            0,0,0,1),
            "Out-of-aperture RESET root rejected by page without rows");
        reject(()->new HardwareResetIndirectVbrCorrelation.SourceInventory(
            List.of(),List.of(),Set.of(0x01000000L),true,false,0,0),
            "Out-of-aperture RESET root rejected by retained inventory");
        reject(()->HardwareResetIndirectVbrCorrelation.page(
            List.of(),List.of(),Set.of(0xFFFFFFFEL),true,false,
            0,0,0,1),
            "Even aligned 32-bit host RESET roots cannot enter MCU24 evidence");
        check(HardwareResetIndirectVbrCorrelation.page(
            List.of(),List.of(),Set.of(0x00FFFFFEL),true,false,
            0,0,0,1).rows().isEmpty(),
            "Last aligned MCU24 RESET source remains admissible");
        // The pair-only table hides legitimate unmatched source sites.
        // Coverage must preserve these observed locations without inferring
        // absence of MMIO/VBR effects or inventing RESET execution.
        // Production retained inventory must bind RESET, indirect JSR and
        // MOVEC identities to one exact function-entry universe. Indirect
        // targets remain separate witnesses, never direct CALL edges.
        var callGraph=List.of(
            callNode(0x100L,0x130L),
            callNode(0x130L),callNode(0x300L),callNode(0x380L),
            callNode(0x500L),callNode(0x520L),callNode(0x600L));
        var mmGraph=List.of(
            mmNode(0x100L,0x130L),
            mmNode(0x130L),mmNode(0x300L),mmNode(0x380L),
            mmNode(0x500L),mmNode(0x520L),mmNode(0x600L));
        var bound=HardwareResetIndirectVbrSourceBinding.bind(
            List.of(j1,j2,j3),List.of(v1,v2,v3,v4),0x100L,
            Set.of(0x100L,0x130L),true,false,0,0,callGraph,mmGraph);
        check(bound.sourceBound() &&
            bound.sourceBoundPage(0,12).equals(
                HardwareResetIndirectVbrCorrelation.page(
                    List.of(j1,j2,j3),List.of(v1,v2,v3,v4),
                    Set.of(0x100L,0x130L),true,false,0,0,0,12)) &&
            callGraph.get(1).directCallees().isEmpty(),
            "bound retained inventory preserves indirect target without direct edge");
        var legacyBoundShape=new HardwareResetIndirectVbrCorrelation.SourceInventory(
            List.of(j1),List.of(v1),Set.of(0x130L),true,false,0,0);
        check(!legacyBoundShape.sourceBound(),
            "legacy structural inventory is explicitly not source-bound");
        boolean unboundPageRefused=false;
        try{legacyBoundShape.sourceBoundPage(0,1);}
        catch(IllegalStateException expected){unboundPageRefused=true;}
        check(unboundPageRefused,
            "production pagination refuses manually assembled inventory");
        reject(()->HardwareResetIndirectVbrSourceBinding.bind(
            List.of(j1,j2,j3),List.of(v1,v2,v3,v4),0x100L,
            Set.of(0x100L,0x130L),true,false,0,0,callGraph,
            mmGraph.stream().filter(n->n.entry()!=0x600L).toList()),
            "CALL/MM graph entry universes must be identical");
        var mismatchedAdjacency=List.of(
            mmNode(0x100L,0x300L),
            mmNode(0x130L),mmNode(0x300L),mmNode(0x380L),
            mmNode(0x500L),mmNode(0x520L),mmNode(0x600L));
        reject(()->HardwareResetIndirectVbrSourceBinding.bind(
            List.of(j1,j2,j3),List.of(v1,v2,v3,v4),0x100L,
            Set.of(0x100L,0x130L),true,false,0,0,callGraph,mismatchedAdjacency),
            "same function universe with different direct adjacency is refused");
        var foreignTarget=new HardwareResetIndirectVbrCorrelation.Indirect(
            0x130L,0x138L,0x700L,true,false);
        reject(()->HardwareResetIndirectVbrSourceBinding.bind(
            List.of(foreignTarget),List.of(v1),0x100L,
            Set.of(0x100L,0x130L),true,false,0,0,callGraph,mmGraph),
            "foreign indirect target cannot enter retained source snapshot");
        var foreignMovec=new HardwareResetIndirectVbrCorrelation.Vbr(
            0x700L,0x708L,0x800L,false);
        reject(()->HardwareResetIndirectVbrSourceBinding.bind(
            List.of(j1),List.of(foreignMovec),0x100L,
            Set.of(0x100L,0x130L),true,false,0,0,callGraph,mmGraph),
            "foreign MOVEC owner cannot enter retained source snapshot");
        reject(()->HardwareResetIndirectVbrSourceBinding.bind(
            List.of(j1),List.of(v1),0x100L,
            Set.of(0x100L,0x300L),true,false,0,0,callGraph,mmGraph),
            "forged RESET membership cannot enter retained source snapshot");
        var publicInventoryConstructors=
            HardwareResetIndirectVbrCorrelation.SourceInventory.class
                .getConstructors();
        check(publicInventoryConstructors.length==1 &&
                publicInventoryConstructors[0].getParameterCount()==7,
            "public callers only retain legacy unbound SourceInventory construction");
        check(java.util.Arrays.stream(
                HardwareResetIndirectVbrCorrelation.SourceInventory.class
                    .getMethods())
                .noneMatch(method->method.getName().equals("binding") &&
                    Modifier.isPublic(method.getModifiers())),
            "opaque source binding receipt is not exposed by public inventory API");
        check(HardwareResetIndirectVbrCorrelation.SourceBinding.class
                .getConstructors().length==0,
            "source binding has no public constructor");

        var legacyBoundShapeCopy=
            new HardwareResetIndirectVbrCorrelation.SourceInventory(
                List.of(j1),List.of(v1),Set.of(0x130L),true,false,0,0);
        check(legacyBoundShape.equals(legacyBoundShapeCopy) &&
                legacyBoundShape.hashCode()==legacyBoundShapeCopy.hashCode(),
            "sealed inventory preserves record-style value equality for legacy reads");

        var coverageInventory=new HardwareResetIndirectVbrCorrelation.SourceInventory(
            List.of(j1,j2,j3),List.of(v1,v2,v3,v4),
            Set.of(0x100L,0x130L),true,false,0,0);
        var coverage=HardwareResetIndirectVbrCorrelation.coverage(coverageInventory);
        check(coverage.functionsWithBoth()==2 &&
            coverage.indirectOnlyFunctions()==0 &&
            coverage.vbrOnlyFunctions()==1 &&
            coverage.indirectOnlySites()==0 &&
            coverage.vbrOnlySites()==1 &&
            coverage.resetVisitedFunctionsWithBoth()==1 &&
            !coverage.inventoryIncomplete(),
            "Function-level coverage retains unmatched MOVEC and observed RESET membership");
        var onlyJsr=new HardwareResetIndirectVbrCorrelation.Indirect(
            0x700L,0x708L,0x800L,false,true);
        var onlyMovec=new HardwareResetIndirectVbrCorrelation.Vbr(
            0x900L,0x908L,null,true);
        var mixedInventory=new HardwareResetIndirectVbrCorrelation.SourceInventory(
            List.of(j1,onlyJsr),List.of(v1,onlyMovec),
            Set.of(0x130L),true,true,3,4);
        var mixed=HardwareResetIndirectVbrCorrelation.coverage(mixedInventory);
        check(mixed.functionsWithBoth()==1 &&
            mixed.indirectOnlyFunctions()==1 && mixed.vbrOnlyFunctions()==1 &&
            mixed.indirectOnlySites()==1 && mixed.vbrOnlySites()==1 &&
            mixed.resetVisitedFunctionsWithBoth()==1 &&
            mixed.inventoryIncomplete(),
            "Unmatched JSR/MOVEC sites and omitted/partial RESET evidence stay visible");
        var unknownInventory=new HardwareResetIndirectVbrCorrelation.SourceInventory(
            List.of(j1),List.of(v1),Set.of(),false,false,0,0);
        var unknownCoverage=HardwareResetIndirectVbrCorrelation.coverage(unknownInventory);
        check(unknownCoverage.functionsWithBoth()==1 &&
            unknownCoverage.resetVisitedFunctionsWithBoth()==0 &&
            unknownCoverage.inventoryIncomplete(),
            "Unknown RESET root cannot claim observed membership or complete coverage");
        check(HardwareResetIndirectVbrCorrelation.coverage(
            new HardwareResetIndirectVbrCorrelation.SourceInventory(
                List.of(),List.of(),Set.of(),true,false,0,0))
            .equals(new HardwareResetIndirectVbrCorrelation.SourceCoverage(
                0,0,0,0,0,0,false)),
            "Empty retained inventory has zero source coverage, not invented pairs");
        reject(()->HardwareResetIndirectVbrCorrelation.coverage(null),
            "Missing retained source inventory is not silently treated as empty");
        System.out.println("HardwareResetIndirectVbrCorrelationSelfTest PASS: assertions="+checks);
    }
}
