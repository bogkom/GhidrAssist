package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * Pure, read-only presentation of existing Ghidra reference observations.
 * A reference is not proof of runtime access; register labels are hypotheses
 * until an MCU is independently identified. Does not update Ghidra or RAG.
 */
public final class HardwareMmioExplorer {
    private HardwareMmioExplorer() {}

    public record Observation(long pc, long address, String register,
            String function, String instruction, boolean candidateWrite,
            Integer directWordLiteral) {}

    public static final class Row {
        private final long pc;
        private final long address;
        private final String register;
        private final String function;
        private final String instruction;
        private final String access;
        private final String value;
        private final String evidence;
        private final String deviceScope;

        private Row(long pc,long address,String register,String function,
                String instruction,String access,String value,String evidence,
                String deviceScope) {
            if(pc<0 || address<0 || register==null || function==null ||
                    instruction==null || access==null || value==null ||
                    evidence==null || deviceScope==null)
                throw new IllegalArgumentException("Invalid derived MMIO row");
            this.pc=pc;
            this.address=address;
            this.register=register;
            this.function=function;
            this.instruction=instruction;
            this.access=access;
            this.value=value;
            this.evidence=evidence;
            this.deviceScope=deviceScope;
        }

        public long pc() { return pc; }
        public long address() { return address; }
        public String register() { return register; }
        public String function() { return function; }
        public String instruction() { return instruction; }
        public String access() { return access; }
        public String value() { return value; }
        public String evidence() { return evidence; }
        public String deviceScope() { return deviceScope; }

        public String pcHex() { return hex(pc); }
        public String addressHex() { return hex(address); }
        public boolean matches(String query) {
            if (query == null || query.isBlank()) return true;
            String needle=query.strip().toLowerCase(Locale.ROOT);
            return (pcHex()+" "+addressHex()+" "+register+" "+function+" "+
                instruction+" "+access+" "+value+" "+evidence+" "+
                deviceScope).toLowerCase(Locale.ROOT).contains(needle);
        }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Row row))return false;
            return pc==row.pc && address==row.address &&
                java.util.Objects.equals(register,row.register) &&
                java.util.Objects.equals(function,row.function) &&
                java.util.Objects.equals(instruction,row.instruction) &&
                java.util.Objects.equals(access,row.access) &&
                java.util.Objects.equals(value,row.value) &&
                java.util.Objects.equals(evidence,row.evidence) &&
                java.util.Objects.equals(deviceScope,row.deviceScope);
        }

        @Override public int hashCode() {
            return java.util.Objects.hash(pc,address,register,function,
                instruction,access,value,evidence,deviceScope);
        }

        @Override public String toString() {
            return "Row[pc="+pc+", address="+address+", register="+register+
                ", function="+function+", instruction="+instruction+
                ", access="+access+", value="+value+", evidence="+evidence+
                ", deviceScope="+deviceScope+"]";
        }
    }

    /** The same deterministic filter backs the Swing table and Automation API. */
    public static List<Row> filter(List<Row> rows, String query) {
        if (rows == null)
            throw new IllegalArgumentException("Invalid MMIO row inventory");
        for (Row row : rows)
            if (row == null)
                throw new IllegalArgumentException("Null MMIO evidence row");
        if (query == null || query.isBlank()) return List.copyOf(rows);
        List<Row> matching = new ArrayList<>();
        for (Row row : rows)
            if (row.matches(query)) matching.add(row);
        return List.copyOf(matching);
    }

    /** A bounded immutable page; total counts matching sites before paging. */
    public static final class Page {
        private final int total;
        private final int offset;
        private final int limit;
        private final List<Row> rows;

        private Page(int total,int offset,int limit,List<Row> rows) {
            if (total < 0 || offset < 0 || limit < 1 || limit > 200 ||
                    rows == null ||
                    rows.size() > limit || rows.size() > total)
                throw new IllegalArgumentException("Invalid MMIO page");
            for (Row row : rows)
                if (row == null)
                    throw new IllegalArgumentException("Null MMIO page row");
            this.total=total;
            this.offset=offset;
            this.limit=limit;
            this.rows=List.copyOf(rows);
        }

        public int total() { return total; }
        public int offset() { return offset; }
        public int limit() { return limit; }
        public List<Row> rows() { return rows; }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Page page))return false;
            return total==page.total && offset==page.offset &&
                limit==page.limit && rows.equals(page.rows);
        }

        @Override public int hashCode() {
            return java.util.Objects.hash(total,offset,limit,rows);
        }

        @Override public String toString() {
            return "Page[total="+total+", offset="+offset+", limit="+limit+
                ", rows="+rows+"]";
        }
    }

    public static Page page(List<Row> rows, String query, int offset, int limit) {
        if (offset < 0 || limit < 1 || limit > 200)
            throw new IllegalArgumentException("Invalid MMIO pagination");
        List<Row> matches = filter(rows, query);
        if (offset >= matches.size())
            return new Page(matches.size(), offset, limit, List.of());
        return new Page(matches.size(), offset, limit,
            matches.subList(offset, offset + Math.min(limit, matches.size() - offset)));
    }

    public static String hex(long address) {
        return String.format(Locale.ROOT,"0x%08X",address);
    }

    /** Rows include all referenced register addresses, not only Analyze headings. */
    public static List<Row> rows(List<Observation> observations, boolean mc68332Selected) {
        if (observations == null || observations.isEmpty()) return List.of();
        List<Row> result=new ArrayList<>();
        String scope=mc68332Selected ?
            "MC68332 USER-SELECTED HYPOTHESIS" : "CPU32 ADDRESS SURVEY ONLY";
        for (Observation o : observations) {
            if (o==null || o.pc()<0 || o.address()<0) continue;
            String value="UNKNOWN";
            String evidence;
            if (o.candidateWrite() && o.directWordLiteral()!=null &&
                    o.directWordLiteral()>=0 && o.directWordLiteral()<=0xffff) {
                value=String.format(Locale.ROOT,"0x%04X",o.directWordLiteral());
                evidence="DIRECT WORD LITERAL CANDIDATE; NOT RUNTIME STATE";
            } else if (o.candidateWrite() && o.directWordLiteral()!=null) {
                // An inconsistent upstream source must not be quietly
                // truncated with &0xffff into a plausible-looking word.
                evidence="OUT-OF-RANGE WORD CANDIDATE; VALUE UNKNOWN";
            } else if (o.candidateWrite()) {
                evidence="WRITE-TARGET CANDIDATE; VALUE UNKNOWN";
            } else {
                evidence="REFERENCE ONLY; ACCESS DIRECTION UNKNOWN";
            }
            result.add(new Row(o.pc(),o.address(),safe(o.register()),safe(o.function()),
                safe(o.instruction()),o.candidateWrite()?"WRITE CANDIDATE":
                "REFERENCE / UNKNOWN",value,evidence,scope));
        }
        result.sort(Comparator.comparingLong(Row::pc)
            .thenComparingLong(Row::address));
        return List.copyOf(result);
    }

    private static String safe(String value) {
        return value==null ? "UNKNOWN" : value;
    }
}
