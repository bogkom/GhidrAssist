package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/** GA-11 static-only VBR relocation candidates, no Ghidra installation. */
public final class HardwareVbrRelocationEvidenceSelfTest {
    private HardwareVbrRelocationEvidenceSelfTest() {}
    private static int assertions;
    private static void ok(boolean cond,String message){
        assertions++;
        if(!cond)throw new AssertionError(message);
    }
    private static void reject(Runnable action,String message){
        boolean caught=false;
        try{action.run();}
        catch(IllegalArgumentException expected){caught=true;}
        ok(caught,message);
    }
    public static void main(String[] args){
        var sites=List.of(
            new HardwareVbrRelocationEvidence.Site(0x130,0x136,0x800L,false,false),
            new HardwareVbrRelocationEvidence.Site(0x220,0x228,0xC00L,true,true),
            new HardwareVbrRelocationEvidence.Site(0x300,0x306,null,false,true),
            new HardwareVbrRelocationEvidence.Site(0x350,0x356,0x801L,false,false),
            new HardwareVbrRelocationEvidence.Site(0x3A0,0x3A6,0xFFFFFCL,true,false));
        var plan=HardwareVbrRelocationEvidence.plan(
            sites,true,true,Set.of(0x100L,0x130L),3,32);
        ok(plan.observedSourceSites()==5 && plan.unknownSourceValues()==1 &&
            plan.invalidSourceValues()==2,
            "unknown, odd/misaligned and 24-bit limit must not be scanned");
        ok(plan.eligibleTableBases()==2 &&
            plan.tableBases().equals(List.of(0x800L,0xC00L)),
            "only two unique valid in-range source bases");
        ok(plan.rows().get(0).resetRelation()==
            HardwareVbrRelocationEvidence.Relation.IN_OBSERVED_RESET_CALL_SUBSET,
            "observed RESET CALL subset is a static relation, not execution");
        ok(plan.rows().get(1).resetRelation()==
            HardwareVbrRelocationEvidence.Relation.OUTSIDE_OBSERVED_RESET_CALL_SUBSET &&
            plan.rows().get(1).incompleteCfg() &&
            plan.rows().get(1).priorUnknownCall(),
            "outside subset with uncertain CFG and unknown prior CALL persists");
        ok(plan.rows().get(2).tableState()==
            HardwareVbrRelocationEvidence.TableState.UNKNOWN_SOURCE_REGISTER,
            "no guessed table for unknown MOVEC source");
        ok(plan.rows().get(3).tableState()==
            HardwareVbrRelocationEvidence.TableState.UNALIGNED_SOURCE,
            "4-byte vector word alignment gate");
        ok(plan.rows().get(4).tableState()==
            HardwareVbrRelocationEvidence.TableState.CROSSES_24BIT_LIMIT,
            "vector table crossing 24-bit CPU32 memory cannot be promoted");
        var md=plan.markdown();
        ok(md.contains("runtime VBR UNKNOWN") &&
            md.contains("STATIC SOURCE CANDIDATES ONLY") &&
            !md.contains("active ISR verified") &&
            md.contains("RESET callgraph incomplete"),
            "must never claim selected VBR or executed ISR");
        var trunc=HardwareVbrRelocationEvidence.plan(
            sites,true,false,Set.of(),1,1);
        ok(trunc.tableScanTruncated() && trunc.siteDisplayTruncated() &&
            trunc.tableBases().equals(List.of(0x800L)) &&
            trunc.rows().size()==1 &&
            trunc.markdown().contains("INCOMPLETE"),
            "table/row caps must be advertised");
        var unknownRoot=HardwareVbrRelocationEvidence.plan(
            sites,false,false,Set.of(0x130L),3,32);
        ok(unknownRoot.rows().stream().allMatch(r->
            r.resetRelation()==
              HardwareVbrRelocationEvidence.Relation.RESET_ROOT_UNKNOWN),
            "unknown RESET root never implies runtime VBR reachability");
        // Numerical table-base ordering used to exclude a RESET-linked
        // MOVEC source under the fixed three-table scan budget.
        var rankedSites=List.of(
            new HardwareVbrRelocationEvidence.Site(0x300,0x306,0x400L,false,false),
            new HardwareVbrRelocationEvidence.Site(0x180,0x184,0x600L,true,false),
            new HardwareVbrRelocationEvidence.Site(0x100,0x106,0x800L,false,false),
            new HardwareVbrRelocationEvidence.Site(0x380,0x386,0xA00L,true,true),
            new HardwareVbrRelocationEvidence.Site(0x160,0x166,0xE00L,false,false),
            new HardwareVbrRelocationEvidence.Site(0x3C0,0x3C6,0xE00L,true,true));
        var prioritized=HardwareVbrRelocationEvidence.plan(
            rankedSites,true,false,Set.of(0x100L,0x160L,0x180L),3,12);
        ok(prioritized.eligibleTableBases()==5 &&
                prioritized.tableScanTruncated() &&
                prioritized.tableBases().equals(List.of(0x800L,0xE00L,0x600L)),
            "RESET-linked complete MOVEC sources scanned before lower unrelated bases");
        ok(prioritized.markdown().contains("SOURCE-ONLY budget heuristic") &&
                prioritized.markdown().contains("NOT active-VBR probability"),
            "Static priority never asserts runtime table selection");
        var prioritizationWithoutReset=HardwareVbrRelocationEvidence.plan(
            rankedSites,false,true,Set.of(0x100L,0x160L,0x180L),2,12);
        ok(prioritizationWithoutReset.tableBases().equals(
                List.of(0x400L,0x800L)) &&
                prioritizationWithoutReset.rows().stream().allMatch(row->
                    row.resetRelation()==
                        HardwareVbrRelocationEvidence.Relation.RESET_ROOT_UNKNOWN),
            "Unknown RESET root may not privilege claimed reachable sites");
        var limitedProvenance=HardwareVbrRelocationEvidence.plan(
            rankedSites,true,true,Set.of(0x100L,0x160L,0x180L),1,1);
        ok(limitedProvenance.tableBases().equals(List.of(0x800L)) &&
                limitedProvenance.siteDisplayTruncated() &&
                limitedProvenance.tableScanTruncated() &&
                limitedProvenance.eligibleTableBases()==5,
            "Row and table caps keep total omitted source evidence explicit");
        var duplicates=new ArrayList<>(sites);
        duplicates.add(sites.get(0));
        reject(()->HardwareVbrRelocationEvidence.plan(
            duplicates,true,false,Set.of(),3,32),
            "duplicate MOVEC PC is invalid");
        reject(()->new HardwareVbrRelocationEvidence.Site(
            0x130,-1,0x800L,false,false),"bad source PC");
        // An observed full CPU32 high register word remains visible in
        // source evidence but is never a candidate MCU24 VBR table base.
        var highSource=new HardwareVbrRelocationEvidence.Site(
            0x130,0x136,0x01000800L,false,false);
        var highPlan=HardwareVbrRelocationEvidence.plan(
            List.of(highSource),true,false,Set.of(0x130L),3,12);
        ok(highPlan.observedSourceSites()==1 &&
            highPlan.invalidSourceValues()==1 &&
            highPlan.eligibleTableBases()==0 &&
            highPlan.tableBases().isEmpty() &&
            highPlan.rows().get(0).sourceValue()==0x01000800L &&
            highPlan.rows().get(0).tableState()==
                HardwareVbrRelocationEvidence.TableState.OUTSIDE_SELECTED_MCU24_RANGE &&
            highPlan.markdown().contains("0x01000800") &&
            highPlan.markdown().contains("OUTSIDE_SELECTED_MCU24_RANGE"),
            "high 32-bit MOVEC source stays as evidence but cannot alias MCU24 base");
        reject(()->new HardwareVbrRelocationEvidence.Site(
            0x130,0x136,0x100000000L,false,false),
            "source value above full CPU32 width must still fail closed");
        reject(()->new HardwareVbrRelocationEvidence.Site(
            0x130,0x136,-1L,false,false),
            "negative untrusted source value is not a valid CPU32 word");
        var combined=new java.util.ArrayList<>(sites);
        combined.add(new HardwareVbrRelocationEvidence.Site(
            0x420,0x426,0x01000800L,true,false));
        var combinedPlan=HardwareVbrRelocationEvidence.plan(combined,
            true,false,Set.of(0x130L),3,32);
        ok(combinedPlan.observedSourceSites()==sites.size()+1 &&
            combinedPlan.invalidSourceValues()==plan.invalidSourceValues()+1 &&
            combinedPlan.eligibleTableBases()==plan.eligibleTableBases() &&
            combinedPlan.tableBases().equals(plan.tableBases()),
            "out-of-MCU24 candidate never poisons unrelated valid MOVEC bases");
        reject(()->new HardwareVbrRelocationEvidence.Site(
            0x140,0x13e,0x800L,false,false),
            "MOVEC PC cannot precede its declared owning function entry");
        reject(()->new HardwareVbrRelocationEvidence.Site(
            0x131,0x136,0x800L,false,false),
            "Odd CPU32 function entry cannot own a MOVEC site");
        reject(()->new HardwareVbrRelocationEvidence.Site(
            0x130,0x137,0x800L,false,false),
            "Odd CPU32 MOVEC instruction site is not a decoded instruction");
        reject(()->new HardwareVbrRelocationEvidence.Site(
            0x1000000L,0x1000000L,0x800L,false,false),
            "MOVEC function and instruction must fit selected MC68332 range");
        reject(()->HardwareVbrRelocationEvidence.plan(
            sites,true,false,Set.of(),0,32),"zero table budget");
        reject(()->HardwareVbrRelocationEvidence.plan(
            sites,true,false,Set.of(),3,33),"unbounded display");
        var tooMany=new ArrayList<HardwareVbrRelocationEvidence.Site>();
        for(int i=0;i<257;i++)
            tooMany.add(new HardwareVbrRelocationEvidence.Site(
                0x100L,0x200L+i*2L,0x800L,false,false));
        reject(()->HardwareVbrRelocationEvidence.plan(
            tooMany,true,false,Set.of(),3,32),"source input cap");
        // A source-inventory set is untrusted evidence. Without these
        // gates an invalid RESET identity could be silently carried into
        // the eligible MOVEC-to-VBR ranking and source relation labels.
        var badNull=new java.util.HashSet<Long>();
        badNull.add(null);
        reject(()->HardwareVbrRelocationEvidence.plan(
            sites,true,false,badNull,3,32),
            "null RESET entry must be rejected before VBR ranking");
        reject(()->HardwareVbrRelocationEvidence.plan(
            sites,true,false,Set.of(-2L),3,32),
            "negative RESET source entry cannot prove call relation");
        reject(()->HardwareVbrRelocationEvidence.plan(
            sites,true,false,Set.of(0x131L),3,32),
            "odd RESET function entry cannot grant candidate priority");
        reject(()->HardwareVbrRelocationEvidence.plan(
            sites,true,false,Set.of(0x1000000L),3,32),
            "wide CPU32 source may not alias MC68332 24-bit RESET relation");
        reject(()->HardwareVbrRelocationEvidence.plan(
            sites,false,true,Set.of(0x1000000L),3,32),
            "invalid source set remains invalid even when RESET root unknown");
        var oversizedReset=new java.util.HashSet<Long>();
        for(int i=0;i<=HardwareVbrRelocationEvidence.MAX_RESET_SOURCE_ENTRIES;i++)
            oversizedReset.add(2L*i);
        reject(()->HardwareVbrRelocationEvidence.plan(
            sites,true,false,oversizedReset,3,32),
            "RESET inventory size gate runs before source-table ranking");
        ok(HardwareVbrRelocationEvidence.plan(
            sites,true,true,Set.of(0x130L,0x132L),3,32)
                .tableBases().equals(List.of(0x800L,0xC00L)),
            "well-formed selected-MC68332 RESET entries preserve candidate order");
        boolean immutable=false;
        try{plan.tableBases().clear();}
        catch(UnsupportedOperationException expected){immutable=true;}
        ok(immutable,"source table bases immutable");
        // GA-11 public evidence integrity: planner-produced receipts are
        // valid, but arbitrary public Row/Plan records cannot invent an
        // eligible VBR, a completed source survey or privileged scan order.
        var row=plan.rows().get(0);
        reject(()->new HardwareVbrRelocationEvidence.Row(
            row.functionEntry(),row.instruction(),0x801L,row.resetRelation(),
            HardwareVbrRelocationEvidence.TableState.TABLE_BYTES_CANDIDATE,
            false,false,false),
            "Public MOVEC row cannot call an unaligned 32-bit word a table base");
        reject(()->new HardwareVbrRelocationEvidence.Row(
            row.functionEntry(),row.instruction(),null,row.resetRelation(),
            HardwareVbrRelocationEvidence.TableState.TABLE_BYTES_CANDIDATE,
            false,false,false),
            "Missing MOVEC source register cannot claim a concrete table");
        reject(()->new HardwareVbrRelocationEvidence.Row(
            row.functionEntry(),row.instruction(),0x01000800L,row.resetRelation(),
            HardwareVbrRelocationEvidence.TableState.TABLE_BYTES_CANDIDATE,
            false,false,false),
            "High CPU32 value cannot be truncated to a selected MCU24 VBR");
        reject(()->new HardwareVbrRelocationEvidence.Row(
            row.functionEntry(),row.instruction(),row.sourceValue(),null,
            row.tableState(),false,false,false),
            "Unknown relation must be explicit, not a null source status");
        reject(()->new HardwareVbrRelocationEvidence.Row(
            row.instruction()+2L,row.instruction(),row.sourceValue(),
            row.resetRelation(),row.tableState(),false,false,false),
            "A MOVEC instruction cannot precede its claimed function owner");
        reject(()->new HardwareVbrRelocationEvidence.Plan(
            5,0,2,2,false,false,plan.tableBases(),plan.rows()),
            "Complete source plan cannot erase a displayed UNKNOWN register");
        reject(()->new HardwareVbrRelocationEvidence.Plan(
            5,1,1,2,false,false,plan.tableBases(),plan.rows()),
            "Complete source plan cannot erase an invalid/unscannable register");
        reject(()->new HardwareVbrRelocationEvidence.Plan(
            5,1,2,1,false,false,plan.tableBases(),plan.rows()),
            "Full source count cannot understate distinct eligible table bases");
        reject(()->new HardwareVbrRelocationEvidence.Plan(
            5,1,2,2,true,false,plan.tableBases(),plan.rows()),
            "A nontruncated table list cannot declare an omitted eligible base");
        reject(()->new HardwareVbrRelocationEvidence.Plan(
            5,1,2,2,false,true,plan.tableBases(),plan.rows()),
            "All five source sites displayed cannot be labelled clipped");
        reject(()->new HardwareVbrRelocationEvidence.Plan(
            5,1,2,2,false,false,List.of(0xC00L,0x800L),plan.rows()),
            "Full source priority cannot be reordered by arbitrary report authors");
        reject(()->new HardwareVbrRelocationEvidence.Plan(
            5,1,2,2,false,false,List.of(0x800L,0x800L),plan.rows()),
            "Duplicate source table base cannot masquerade as two candidates");
        reject(()->new HardwareVbrRelocationEvidence.Plan(
            5,1,2,2,false,false,List.of(0x800L,0x801L),plan.rows()),
            "Misaligned source base cannot be a Ghidra table memory read");
        var reorderedRows=new ArrayList<>(plan.rows());
        java.util.Collections.swap(reorderedRows,0,1);
        reject(()->new HardwareVbrRelocationEvidence.Plan(
            5,1,2,2,false,false,plan.tableBases(),reorderedRows),
            "Rows must preserve ascending MOVEC instruction identity");
        var duplicateRows=new ArrayList<>(plan.rows());
        duplicateRows.set(1,duplicateRows.get(0));
        reject(()->new HardwareVbrRelocationEvidence.Plan(
            5,1,2,2,false,false,plan.tableBases(),duplicateRows),
            "Two published rows cannot reuse one MOVEC instruction PC");
        reject(()->new HardwareVbrRelocationEvidence.Plan(
            0,0,0,0,false,false,List.of(0x800L),List.of()),
            "An empty MOVEC inventory cannot invent an eligible scan base");
        reject(()->new HardwareVbrRelocationEvidence.Plan(
            5,1,2,2,false,false,plan.tableBases(),List.of()),
            "A zero-row text view must disclose that five source sites were hidden");
        // Positive: a display-capped prefix cannot certify unseen sites,
        // but the complete inventory counters and selected unseen base
        // remain valid if their bounds agree with known visible evidence.
        var prefix=HardwareVbrRelocationEvidence.plan(
            List.of(new HardwareVbrRelocationEvidence.Site(
                    0x100L,0x106L,null,false,false),
                new HardwareVbrRelocationEvidence.Site(
                    0x140L,0x146L,0x800L,false,false)),
            true,false,Set.of(0x140L),1,1);
        ok(prefix.observedSourceSites()==2 && prefix.rows().size()==1 &&
            prefix.siteDisplayTruncated() &&
            prefix.tableBases().equals(List.of(0x800L)) &&
            prefix.unknownSourceValues()==1 && prefix.eligibleTableBases()==1,
            "Clipped source preview still allows explicitly counted unseen valid base");
        // Positive: two equal source table bases are aggregated once, with
        // the best source-only RESET/local context rank winning.
        var tied=HardwareVbrRelocationEvidence.plan(
            List.of(new HardwareVbrRelocationEvidence.Site(
                    0x100L,0x106L,0x800L,true,false),
                new HardwareVbrRelocationEvidence.Site(
                    0x140L,0x146L,0xC00L,false,false),
                new HardwareVbrRelocationEvidence.Site(
                    0x180L,0x186L,0x800L,false,false)),
            true,false,Set.of(0x180L),2,3);
        ok(tied.eligibleTableBases()==2 &&
            tied.tableBases().equals(List.of(0x800L,0xC00L)) &&
            !tied.siteDisplayTruncated(),
            "Duplicate candidate bases retain best observed source-only rank");
        System.out.println("HardwareVbrRelocationEvidenceSelfTest PASS: assertions="+assertions);
    }
}
