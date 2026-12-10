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

    public record Row(String register,Category category) {
        public Row {
            if(register==null || register.isBlank() || category==null)
                throw new IllegalArgumentException("Invalid SIM partition row");
        }
    }

    public record Report(String device,List<Row> rows,
            Map<Category,Integer> counts) {
        public Report {
            if(device==null || rows==null || counts==null)
                throw new IllegalArgumentException("Missing SIM partition audit");
            rows=List.copyOf(rows);
            counts=Map.copyOf(counts);
            if(!"MC68332".equals(device) && !rows.isEmpty())
                throw new IllegalArgumentException(
                    "Generic/foreign CPU cannot publish MC68332 SIM partition");
            int sum=counts.values().stream().mapToInt(Integer::intValue).sum();
            if(sum!=rows.size())
                throw new IllegalArgumentException(
                    "Contradictory SIM partition counts");
        }
        public int count(Category category) {
            return counts.getOrDefault(category,0);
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
