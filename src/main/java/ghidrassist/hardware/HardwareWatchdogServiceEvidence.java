package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;

/**
 * Static SWSR write-source evidence only.
 *
 * A 0x55 -> 0xAA pair means only that two adjacent SWSR writes in source
 * address order belong to the same recognized Ghidra function. It does NOT
 * prove execution, control-flow feasibility, timing before timeout, SWE=1,
 * successful watchdog service, or hardware state.
 */
public final class HardwareWatchdogServiceEvidence {
    private HardwareWatchdogServiceEvidence() {}

    private static final long MAX_CPU32_ADDRESS=0xffffffffL;
    private static boolean address(long value) {
        return value>=0 && value<=MAX_CPU32_ADDRESS;
    }

    public record Write(String function,long pc,long registerAddress,Integer literal) {
        public Write {
            if(function==null || function.isBlank() || function.length()>256 ||
                    !address(pc) || !address(registerAddress) ||
                    literal!=null && (literal<0 || literal>0xff))
                throw new IllegalArgumentException("Invalid SWSR source write");
        }
        public boolean recognizedFunction() {
            return !"<unrecognized>".equals(function);
        }
    }

    public record Pair(Write first,Write second) {
        public Pair {
            if(first==null || second==null ||
                    !first.recognizedFunction() ||
                    !first.function().equals(second.function()) ||
                    first.registerAddress()!=second.registerAddress() ||
                    first.pc()>=second.pc() ||
                    !Integer.valueOf(0x55).equals(first.literal()) ||
                    !Integer.valueOf(0xaa).equals(second.literal()))
                throw new IllegalArgumentException(
                    "Invalid SWSR 55-AA source-order pair");
        }
    }

    public record Report(List<Write> writes,List<Pair> candidates,
                         int known55,int knownAa,int otherOrUnknown,
                         boolean mc68332Semantics) {
        public Report {
            if(writes==null || candidates==null ||
                    writes.size()>200000 || candidates.size()>100000 ||
                    known55<0 || knownAa<0 || otherOrUnknown<0 ||
                    known55+knownAa+otherOrUnknown!=writes.size() ||
                    writes.stream().anyMatch(Objects::isNull) ||
                    candidates.stream().anyMatch(Objects::isNull))
                throw new IllegalArgumentException(
                    "Invalid SWSR source-evidence report");
            int actual55=0,actualAa=0,actualOther=0;
            List<Pair> expected=new ArrayList<>();
            Write previous=null;
            for(Write write:writes) {
                if(previous!=null) {
                    int order=Comparator.comparing(Write::function)
                        .thenComparingLong(Write::pc)
                        .compare(previous,write);
                    if(order>=0)
                        throw new IllegalArgumentException(
                            "Unordered/duplicate SWSR source inventory");
                    if(mc68332Semantics &&
                            previous.recognizedFunction() &&
                            previous.function().equals(write.function()) &&
                            previous.registerAddress()==write.registerAddress() &&
                            Integer.valueOf(0x55).equals(previous.literal()) &&
                            Integer.valueOf(0xaa).equals(write.literal()))
                        expected.add(new Pair(previous,write));
                }
                if(Integer.valueOf(0x55).equals(write.literal()))actual55++;
                else if(Integer.valueOf(0xaa).equals(write.literal()))actualAa++;
                else actualOther++;
                previous=write;
            }
            if(actual55!=known55 || actualAa!=knownAa ||
                    actualOther!=otherOrUnknown || !expected.equals(candidates))
                throw new IllegalArgumentException(
                    "Contradictory SWSR source-evidence receipt");
            writes=List.copyOf(writes);
            candidates=List.copyOf(candidates);
        }

        public Pair endingAt(long pc) {
            for(Pair pair:candidates)
                if(pair.second().pc()==pc)return pair;
            return null;
        }
    }

    public static Report analyze(List<Write> input,boolean mc68332Semantics) {
        if(input==null || input.size()>200000)
            throw new IllegalArgumentException("Invalid SWSR source inventory");
        List<Write> writes=new ArrayList<>(input);
        if(writes.stream().anyMatch(Objects::isNull))
            throw new IllegalArgumentException("Null SWSR source write");
        writes.sort(Comparator.comparing(Write::function)
            .thenComparingLong(Write::pc));

        for(int i=1;i<writes.size();i++) {
            Write a=writes.get(i-1),b=writes.get(i);
            if(a.function().equals(b.function()) && a.pc()==b.pc())
                throw new IllegalArgumentException(
                    "Duplicate SWSR source PC in one function");
        }

        int known55=0,knownAa=0,other=0;
        List<Pair> pairs=new ArrayList<>();
        Write previous=null;
        for(Write write:writes) {
            if(Integer.valueOf(0x55).equals(write.literal()))known55++;
            else if(Integer.valueOf(0xaa).equals(write.literal()))knownAa++;
            else other++;

            if(mc68332Semantics && previous!=null &&
                    previous.recognizedFunction() &&
                    previous.function().equals(write.function()) &&
                    previous.registerAddress()==write.registerAddress() &&
                    Integer.valueOf(0x55).equals(previous.literal()) &&
                    Integer.valueOf(0xaa).equals(write.literal()))
                pairs.add(new Pair(previous,write));
            previous=write;
        }
        return new Report(writes,pairs,known55,knownAa,other,mc68332Semantics);
    }
}
