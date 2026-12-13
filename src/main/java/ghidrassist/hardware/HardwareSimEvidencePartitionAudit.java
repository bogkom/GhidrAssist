package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Fail-closed partition audit for the concrete MC68332 SIM register catalog.
 *
 * Every modeled SIM row must belong to exactly one evidence class. This is a
 * presentation/source-safety invariant only; it does not prove execution,
 * register values, active MM, pin state, watchdog service or hardware state.
 */
public final class HardwareSimEvidencePartitionAudit {
    private HardwareSimEvidencePartitionAudit() {}

    public enum Category {
        INITIALIZATION,
        READ_ONLY_STATUS,
        WATCHDOG_SERVICE,
        CHIP_SELECT_PIN_ASSIGNMENT,
        GEOMETRY_ONLY
    }

    public static final class Row {
        private final String register;
        private final Category category;

        private Row(String register,Category category) {
            if(register==null || register.isBlank() || category==null)
                throw new IllegalArgumentException("Invalid SIM partition row");
            this.register=register;
            this.category=category;
        }

        public String register(){ return register; }
        public Category category(){ return category; }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Row row))return false;
            return register.equals(row.register) && category==row.category;
        }
        @Override public int hashCode() {
            return java.util.Objects.hash(register,category);
        }
        @Override public String toString() {
            return "Row[register="+register+", category="+category+"]";
        }
    }

    public static final class Report {
        private final String device;
        private final List<Row> rows;
        private final Map<Category,Integer> counts;

        private Report(String device,List<Row> rows,
                Map<Category,Integer> counts) {
            if(device==null || rows==null || counts==null)
                throw new IllegalArgumentException("Missing SIM partition audit");
            for(Row row:rows)
                if(row==null)
                    throw new IllegalArgumentException("Null SIM partition row");
            for(var entry:counts.entrySet())
                if(entry.getKey()==null || entry.getValue()==null ||
                        entry.getValue()<0)
                    throw new IllegalArgumentException("Invalid SIM partition count");
            this.device=device;
            this.rows=List.copyOf(rows);
            this.counts=Map.copyOf(counts);
            if(!"MC68332".equals(device) && !this.rows.isEmpty())
                throw new IllegalArgumentException(
                    "Generic/foreign CPU cannot publish MC68332 SIM partition");
            int sum=this.counts.values().stream().mapToInt(Integer::intValue).sum();
            if(sum!=this.rows.size())
                throw new IllegalArgumentException(
                    "Contradictory SIM partition counts");
        }

        public String device(){ return device; }
        public List<Row> rows(){ return rows; }
        public Map<Category,Integer> counts(){ return counts; }
        public int count(Category category) {
            return counts.getOrDefault(category,0);
        }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Report report))return false;
            return device.equals(report.device) &&
                rows.equals(report.rows) && counts.equals(report.counts);
        }
        @Override public int hashCode() {
            return java.util.Objects.hash(device,rows,counts);
        }
        @Override public String toString() {
            return "Report[device="+device+", rows="+rows+
                ", counts="+counts+"]";
        }
    }

    public static Report inspect(HardwareProfiles.Profile profile) {
        if(profile==null)throw new IllegalArgumentException("Missing profile");
        if(!profile.concreteDevice || !"MC68332".equals(profile.id))
            return new Report(profile.id,List.of(),Map.of());

        List<Row> rows=new ArrayList<>();
        EnumMap<Category,Integer> counts=new EnumMap<>(Category.class);
        for(HardwareProfiles.Register register:profile.registers) {
            if(!"SIM".equals(register.module))continue;
            List<Category> matches=new ArrayList<>(2);
            if(HardwareReportScope.isInitializationRegister(register.name))
                matches.add(Category.INITIALIZATION);
            if(HardwareReportScope.isReadOnlyStatusRegister(register.name))
                matches.add(Category.READ_ONLY_STATUS);
            if(HardwareReportScope.isWatchdogServiceRegister(register.name))
                matches.add(Category.WATCHDOG_SERVICE);
            if(HardwareReportScope.isChipSelectPinAssignmentRegister(register.name))
                matches.add(Category.CHIP_SELECT_PIN_ASSIGNMENT);
            if(HardwareSimAuxGeometryEvidence.isSimAuxRegisterName(register.name))
                matches.add(Category.GEOMETRY_ONLY);
            if(matches.size()!=1)
                throw new IllegalArgumentException(
                    "SIM evidence partition requires exactly one category: "+
                    register.name+" matches="+matches);
            Category category=matches.get(0);
            rows.add(new Row(register.name,category));
            counts.merge(category,1,Integer::sum);
        }
        if(rows.isEmpty())
            throw new IllegalArgumentException("Concrete MC68332 SIM catalog is empty");
        return new Report(profile.id,rows,counts);
    }
}
