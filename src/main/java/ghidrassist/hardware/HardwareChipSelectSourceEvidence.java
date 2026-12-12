package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * Bounded, detached MC68332 chip-select source contexts retained from real
 * function-local CFG snapshots. These are source candidates only: they are
 * never an active bus map, execution order or Review/Apply authority.
 */
public final class HardwareChipSelectSourceEvidence {
    private HardwareChipSelectSourceEvidence() {}

    public static final int MAX_SOURCES=1024;
    private static final long MAX24=0x00ff_ffffL;

    public record Source(long function,long pc,long simBase,
            Map<String,Integer> words,int candidateContexts,
            boolean uncertain) {
        public Source {
            if(function<0 || function>MAX24 || pc<function || pc>MAX24 ||
                    (function&1)!=0 || (pc&1)!=0 ||
                    (simBase!=0x7ff000L && simBase!=0xfff000L) ||
                    words==null || words.size()>32 ||
                    candidateContexts<1 ||
                    candidateContexts>ChipSelectTable.MAX_CONTEXT_SNAPSHOTS)
                throw new IllegalArgumentException(
                    "Invalid function-local chip-select source");
            for(var e:words.entrySet()) {
                if(e.getKey()==null ||
                        !e.getKey().matches("CS(?:PAR[01]|BAR(?:BT|10|[0-9])|OR(?:BT|10|[0-9]))") ||
                        e.getValue()==null || e.getValue()<0 ||
                        e.getValue()>0xffff)
                    throw new IllegalArgumentException(
                        "Invalid chip-select source word");
            }
            words=Map.copyOf(words);
        }

        public boolean singleContextExactCandidate() {
            return candidateContexts==1 && !uncertain;
        }
    }

    public record Inventory(List<Source> sources,boolean complete,long omitted) {
        public Inventory {
            if(sources==null || sources.size()>MAX_SOURCES || omitted<0 ||
                    complete && omitted!=0)
                throw new IllegalArgumentException(
                    "Invalid chip-select source inventory");
            ArrayList<Source> canonical=new ArrayList<>(sources.size());
            for(Source source:sources) {
                if(source==null)
                    throw new IllegalArgumentException("Null chip-select source");
                canonical.add(source);
            }
            canonical.sort(Comparator.comparingLong(Source::function)
                .thenComparingLong(Source::pc)
                .thenComparingLong(Source::simBase));
            for(int i=1;i<canonical.size();i++) {
                Source a=canonical.get(i-1),b=canonical.get(i);
                if(a.function()==b.function() && a.pc()==b.pc() &&
                        a.simBase()==b.simBase())
                    throw new IllegalArgumentException(
                        "Duplicate chip-select source identity");
            }
            sources=List.copyOf(canonical);
        }
    }

    public static Source from(long function,
            ChipSelectTable.SelectedSnapshot selected,boolean uncertain) {
        if(selected==null)
            throw new IllegalArgumentException("Missing selected CS snapshot");
        return new Source(function,selected.pc(),selected.simBase(),
            selected.words(),selected.candidateContexts(),uncertain);
    }
}
