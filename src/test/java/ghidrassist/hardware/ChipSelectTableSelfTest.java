package ghidrassist.hardware;

import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.Map;

public final class ChipSelectTableSelfTest {
    private static void check(boolean ok, String reason) {
        if (!ok) throw new AssertionError(reason);
    }
    public static void main(String[] args) {
        check(ChipSelectTable.SelectedSnapshot.class.getConstructors().length==0 &&
                Arrays.stream(
                    ChipSelectTable.SelectedSnapshot.class.getDeclaredConstructors())
                    .allMatch(ctor->Modifier.isPrivate(ctor.getModifiers())),
            "Derived selected snapshot cannot be publicly constructed");
        check(ChipSelectTable.Snapshot.class.getConstructors().length==1 &&
                Modifier.isPublic(
                    ChipSelectTable.Snapshot.class.getConstructors()[0]
                        .getModifiers()),
            "Raw CFG Snapshot remains public untrusted input");
        String empty = ChipSelectTable.markdown(Map.of(), true);
        for (int i = -1; i <= 10; i++) {
            String label = i < 0 ? "CSBOOT" : "CS" + i;
            check(empty.contains("| " + label + " | UNKNOWN | UNKNOWN | UNKNOWN |"),
                "missing independent select: " + label);
        }
        check(empty.lines().filter(x -> x.matches("\\| CS(?:BOOT|[0-9]+) \\|.*")).count() == 12,
            "exactly 12 independent selects");
        String known = ChipSelectTable.markdown(
            Map.of("CSBARBT", 0x0006, "CSORBT", 0x6830,
                   "CSBAR0", 0xf803, "CSOR0", 0x3870, "CSPAR0", 0x2f7f), true);
        check(known.contains("| CSBOOT | 0x000000 | 0x07FFFF | 512 KiB |"),
            "CSBOOT based on decoded CSBAR");
        check(known.contains("| CS0 | 0xF80000 | 0xF8FFFF | 64 KiB |"),
            "CS0 based on decoded CSBAR");
        check(known.contains("CS1 | UNKNOWN"), "unseen CS remains unknown");
        check(known.contains("CONDITIONAL"), "not a proven map");
        String generic = ChipSelectTable.markdown(Map.of("CSBAR0", 0xf803), false);
        check(!generic.contains("| CS0 |"), "generic CPU32 cannot inherit MC68332");
        // A missing literal is explicit UNKNOWN, not a reason to drop
        // any of the twelve independent MC68332 rows.
        String partial=ChipSelectTable.markdown(
            Map.of("CSBAR0",0xf803),true);
        check(partial.contains("| CS0 | 0xF80000 | 0xF8FFFF | 64 KiB |")
                && partial.contains("PARTIAL: CSOR/CSPAR unknown"),
            "CSBAR-only evidence retains a conditional, partial CS row");
        check(partial.lines().filter(x -> x.matches(
            "\\| CS(?:BOOT|[0-9]+) \\|.*")).count()==12,
            "partial evidence still produces precisely twelve rows");
        String disabled=ChipSelectTable.markdown(
            Map.of("CSBAR0",0xf803,"CSOR0",0x3870,"CSPAR0",0),true);
        check(disabled.contains("NOT ELIGIBLE under observed values"),
            "pin-mode evidence must not claim a possible bus assertion");
        String unknownWord=ChipSelectTable.markdown(
            Map.of("CSOR0",0x3870,"CSPAR0",0x2f7f),true);
        check(unknownWord.contains("| CS0 | UNKNOWN | UNKNOWN | UNKNOWN |")
                && unknownWord.contains("UNKNOWN: missing CSBAR"),
            "CSOR and CSPAR alone never synthesize an address window");
        for(Map<String,Integer> invalidWords:java.util.List.of(
                Map.of("CSBAR0",-1),
                Map.of("CSOR0",0x10000),
                Map.of("CSPAR0",-2))) {
            boolean rejected=false;
            try {ChipSelectTable.markdown(invalidWords,true);}
            catch(IllegalArgumentException expected){rejected=true;}
            check(rejected,"out-of-range register word must fail closed");
        }
        boolean noSourceRejected=false;
        try {ChipSelectTable.markdown(null,true);}
        catch(IllegalArgumentException expected){noSourceRejected=true;}
        check(noSourceRejected,"missing source word map rejected");
        // Two conflicting function-local BAR writes invalidate the
        // exact range even if CSOR and CSPAR have consistent literals.
        var conflict=HardwareStaticWordConsensus.inspect(java.util.List.of(
            new HardwareStaticWordConsensus.Observation(
                "CSBAR0",true,0xf803),
            new HardwareStaticWordConsensus.Observation(
                "CSBAR0",true,0xe803),
            new HardwareStaticWordConsensus.Observation(
                "CSOR0",true,0x3870),
            new HardwareStaticWordConsensus.Observation(
                "CSPAR0",true,0x2f7f)));
        String disputed=ChipSelectTable.markdown(
            conflict.singleLiteralCandidates(),true);
        check(conflict.conflictedRegisters()==1 &&
                disputed.contains("| CS0 | UNKNOWN | UNKNOWN | UNKNOWN |") &&
                disputed.contains("UNKNOWN: missing CSBAR") &&
                !disputed.contains("| CS0 | 0xF80000"),
            "conflicting CSBAR literals must not create a false map");
        var noLiteral=HardwareStaticWordConsensus.inspect(java.util.List.of(
            new HardwareStaticWordConsensus.Observation(
                "CSBAR0",true,null),
            new HardwareStaticWordConsensus.Observation(
                "CSPAR0",true,0x2f7f)));
        check(ChipSelectTable.markdown(
                noLiteral.singleLiteralCandidates(),true)
                .contains("| CS0 | UNKNOWN | UNKNOWN | UNKNOWN |"),
            "unknown source write preserves UNKNOWN select window");
        // GA-04: one bounded CFG state is the only permitted source of
        // a decoded twelve-select table. MM0 and MM1, different CALL
        // contexts or distinct instructions cannot be merged.
        var mm1=Map.<Long,Integer>of(
            0xfffa48L,0x0006,0xfffa4aL,0x6830,
            0xfffa4cL,0xf803,0xfffa4eL,0x3870,0xfffa44L,0x2f7f);
        var scoped=ChipSelectTable.sourceWordsAtSnapshot(mm1,0xfff000L);
        check(scoped.size()==5 && scoped.get("CSBARBT")==0x0006 &&
                scoped.get("CSBAR0")==0xf803 &&
                scoped.get("CSPAR0")==0x2f7f,
            "MC68332 MM1 one-source words decoded without cross-PC merging");
        String scopedTable=ChipSelectTable.markdown(scoped,true);
        check(scopedTable.lines().filter(x->x.matches(
                "\\| CS(?:BOOT|[0-9]+) \\|.*")).count()==12 &&
                scopedTable.contains("| CS0 | 0xF80000 | 0xF8FFFF | 64 KiB |") &&
                scopedTable.contains("| CS10 | UNKNOWN | UNKNOWN | UNKNOWN |"),
            "one source snapshot renders twelve independent rows with UNKNOWNs");
        var otherMm=Map.<Long,Integer>of(0x7ffa4cL,0xe803);
        check(ChipSelectTable.sourceWordsAtSnapshot(
                otherMm,0xfff000L).isEmpty() &&
                ChipSelectTable.sourceWordsAtSnapshot(
                    otherMm,0x7ff000L).get("CSBAR0")==0xe803,
            "no implicit aliasing between MC68332 MM0 and MM1 mappings");
        var one=new ChipSelectTable.Snapshot(0x100L,0xfff000L,mm1);
        var two=new ChipSelectTable.Snapshot(0x200L,0x7ff000L,otherMm);
        var chosen=ChipSelectTable.chooseSource(java.util.List.of(two,one));
        var chosenAgain=ChipSelectTable.chooseSource(java.util.List.of(two,one));
        check(chosen.equals(chosenAgain) &&
                chosen.hashCode()==chosenAgain.hashCode(),
            "Sealed selected snapshot preserves record-style value equality");
        check(chosen.pc()==0x100L && chosen.simBase()==0xfff000L &&
                chosen.words().size()==5 && chosen.candidateContexts()==2,
            "a richer SINGLE CFG snapshot is selected, not combined");
        var equalA=new ChipSelectTable.Snapshot(
            0x200L,0xfff000L,Map.of(0xfffa4cL,0xf803));
        var equalB=new ChipSelectTable.Snapshot(
            0x100L,0x7ff000L,Map.of(0x7ffa4cL,0xe803));
        check(ChipSelectTable.chooseSource(java.util.List.of(equalA,equalB))
                .pc()==0x100L &&
                ChipSelectTable.chooseSource(java.util.List.of(equalB,equalA))
                    .pc()==0x100L,
            "ties use deterministic source PC independent of Listing order");
        boolean chosenImmutable=false;
        try {chosen.words().put("CSBAR10",0x1000);}
        catch(UnsupportedOperationException expected){chosenImmutable=true;}
        check(chosenImmutable && chosen.words().size()==5,
            "snapshot chooser returns immutable source words");
        for(Runnable invalid:java.util.List.<Runnable>of(
            ()->ChipSelectTable.sourceWordsAtSnapshot(null,0xfff000L),
            ()->ChipSelectTable.sourceWordsAtSnapshot(mm1,0L),
            ()->ChipSelectTable.sourceWordsAtSnapshot(
                Map.of(0xfffa4cL,0x10000),0xfff000L),
            ()->new ChipSelectTable.Snapshot(0x101L,0xfff000L,mm1),
            ()->new ChipSelectTable.Snapshot(0x1000000L,0xfff000L,mm1),
            ()->ChipSelectTable.chooseSource(java.util.List.of(one,one)),
            ()->ChipSelectTable.chooseSource(java.util.List.of()),
            ()->ChipSelectTable.chooseSource(
                java.util.Collections.nCopies(
                    ChipSelectTable.MAX_CONTEXT_SNAPSHOTS+1,one)))) {
            boolean denied=false;
            try {invalid.run();}
            catch(IllegalArgumentException expected){denied=true;}
            check(denied,"unsafe/duplicate/oversized source snapshot rejected");
        }
        var huge=new java.util.HashMap<Long,Integer>();
        for(long i=0;i<=ChipSelectTable.MAX_SNAPSHOT_WORDS;i++)
            huge.put(i,1);
        boolean deniedHuge=false;
        try {ChipSelectTable.sourceWordsAtSnapshot(huge,0xfff000L);}
        catch(IllegalArgumentException expected){deniedHuge=true;}
        check(deniedHuge,"unbounded raw CFG words never become sampled CS state");
        System.out.println("ChipSelectTableSelfTest OK");
    }
}
