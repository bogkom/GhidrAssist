package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * Bounded static source pairing for MC68332 SWSR writes.
 *
 * A pair is only two adjacent SWSR source writes in one function, ordered by
 * instruction address, with exact direct byte literals $55 then $AA. This is
 * NOT CFG reachability, instruction execution, timing-before-timeout, SWE=1
 * or successful watchdog service.
 */
public final class HardwareWatchdogServiceSource {
    private HardwareWatchdogServiceSource() {}
    public static final int MAX_WRITES=256;
    private static final long MCU24_MAX=0xffffffL;

    public record Write(long function,long pc,Integer literal,
            boolean exactDirectByte) {
        public Write {
            if(function<0 || function>MCU24_MAX || pc<function || pc>MCU24_MAX ||
                    (function&1)!=0 || (pc&1)!=0 ||
                    literal!=null && (literal<0 || literal>0xff))
                throw new IllegalArgumentException("Invalid SWSR source write");
        }
    }
    public record Pair(long function,long firstPc,long secondPc) {
        public Pair {
            if(function<0 || function>MCU24_MAX ||
                    firstPc<function || secondPc<=firstPc ||
                    secondPc>MCU24_MAX || (function&1)!=0 ||
                    (firstPc&1)!=0 || (secondPc&1)!=0)
                throw new IllegalArgumentException("Invalid SWSR source pair");
        }
    }
    public record Result(int retainedWrites,int omittedWrites,
            int exact55Writes,int exactAaWrites,int otherOrUnknownWrites,
            List<Pair> pairs) {
        public Result {
            if(retainedWrites<0 || retainedWrites>MAX_WRITES ||
                    omittedWrites<0 || exact55Writes<0 || exactAaWrites<0 ||
                    otherOrUnknownWrites<0 ||
                    exact55Writes+exactAaWrites+otherOrUnknownWrites!=retainedWrites ||
                    pairs==null || pairs.size()>Math.max(0,retainedWrites-1) ||
                    pairs.size()>Math.min(exact55Writes,exactAaWrites))
                throw new IllegalArgumentException("Invalid SWSR source result");
            Pair previous=null;
            for(Pair pair:pairs) {
                if(pair==null || previous!=null &&
                        compare(previous,pair)>=0)
                    throw new IllegalArgumentException(
                        "Duplicate/out-of-order SWSR source pair");
                previous=pair;
            }
            pairs=List.copyOf(pairs);
        }
        public boolean incomplete() { return omittedWrites>0; }
        public String markdown() {
            StringBuilder out=new StringBuilder(
                "## SWSR software-watchdog service source candidates\n\n")
                .append("- **STATIC ADDRESS-ORDER SOURCE CANDIDATES ONLY**. ")
                .append("The publisher-documented byte order is $55 then $AA, ")
                .append("but source address order is NOT CFG reachability, execution ")
                .append("order, timing before timeout or successful watchdog service. ")
                .append("No SWE=1, watchdog activity or reset is inferred.\n")
                .append("- Retained SWSR writes: ").append(retainedWrites)
                .append("; omitted by source cap: ").append(omittedWrites)
                .append("; exact $55 writes: ").append(exact55Writes)
                .append("; exact $AA writes: ").append(exactAaWrites)
                .append("; other/unknown/non-direct writes: ")
                .append(otherOrUnknownWrites)
                .append("; adjacent same-function $55->$AA source pairs: ")
                .append(pairs.size()).append(".\n");
            if(omittedWrites>0)
                out.append("- **INCOMPLETE SOURCE INVENTORY**: omitted SWSR writes ")
                   .append("can invalidate or add source-order pairs; absence is UNKNOWN.\n");
            if(pairs.isEmpty())
                out.append("- No adjacent $55->$AA pair in retained source order; ")
                   .append("NOT proof that firmware never services a watchdog.\n");
            else {
                out.append("\n| Function | $55 source PC | $AA source PC | Status |\n")
                   .append("|---|---|---|---|\n");
                for(Pair pair:pairs)
                    out.append("| ").append(hex(pair.function()))
                       .append(" | ").append(hex(pair.firstPc()))
                       .append(" | ").append(hex(pair.secondPc()))
                       .append(" | STATIC_SOURCE_ORDER_ONLY |\n");
            }
            return out.append("\n").toString();
        }
    }

    public static Result inspect(List<Write> input,int omittedWrites) {
        if(input==null || input.size()>MAX_WRITES || omittedWrites<0)
            throw new IllegalArgumentException("Unbounded SWSR source input");
        List<Write> writes=new ArrayList<>(input);
        writes.sort(Comparator.comparingLong(Write::function)
            .thenComparingLong(Write::pc));
        Write previous=null;
        List<Pair> pairs=new ArrayList<>();
        int first=0,second=0,other=0;
        for(Write write:writes) {
            if(write==null)
                throw new IllegalArgumentException("Null SWSR source write");
            if(previous!=null && previous.function()==write.function() &&
                    previous.pc()==write.pc())
                throw new IllegalArgumentException("Duplicate SWSR source PC");
            boolean isFirst=write.exactDirectByte() &&
                write.literal()!=null &&
                write.literal()==HardwareSimWatchdogServiceWitness.FIRST_SERVICE_BYTE;
            boolean isSecond=write.exactDirectByte() &&
                write.literal()!=null &&
                write.literal()==HardwareSimWatchdogServiceWitness.SECOND_SERVICE_BYTE;
            if(isFirst)first++;
            else if(isSecond)second++;
            else other++;
            if(previous!=null && previous.function()==write.function() &&
                    previous.exactDirectByte() && write.exactDirectByte() &&
                    previous.literal()!=null && write.literal()!=null &&
                    previous.literal()==HardwareSimWatchdogServiceWitness.FIRST_SERVICE_BYTE &&
                    write.literal()==HardwareSimWatchdogServiceWitness.SECOND_SERVICE_BYTE)
                pairs.add(new Pair(write.function(),previous.pc(),write.pc()));
            previous=write;
        }
        return new Result(writes.size(),omittedWrites,first,second,other,pairs);
    }

    private static int compare(Pair a,Pair b) {
        int f=Long.compare(a.function(),b.function());
        if(f!=0)return f;
        int p=Long.compare(a.firstPc(),b.firstPc());
        return p!=0?p:Long.compare(a.secondPc(),b.secondPc());
    }
    private static String hex(long value) {
        return String.format(Locale.ROOT,"0x%08X",value);
    }
}
