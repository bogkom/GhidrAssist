package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Fail-closed evidence-class partition for the complete concrete MC68332
 * register profile. This is source/presentation integrity only.
 */
public final class HardwareDeviceEvidencePartitionAudit {
    private HardwareDeviceEvidencePartitionAudit() {}

    public enum Category {
        INITIALIZATION,
        READ_ONLY_STATUS,
        WATCHDOG_SERVICE,
        CHIP_SELECT_PIN_ASSIGNMENT,
        GEOMETRY_ONLY
    }

    public record Row(String module,String register,Category category) {
        public Row {
            if(module==null || module.isBlank() || register==null ||
                    register.isBlank() || category==null)
                throw new IllegalArgumentException("Invalid device partition row");
        }
    }

    public record Report(String device,List<Row> rows,
            Map<Category,Integer> counts) {
        public Report {
            if(device==null || rows==null || counts==null)
                throw new IllegalArgumentException("Missing device partition audit");
            rows=List.copyOf(rows);
            counts=Map.copyOf(counts);
            if(!"MC68332".equals(device) && !rows.isEmpty())
                throw new IllegalArgumentException(
                    "Generic/foreign CPU cannot publish MC68332 device partition");
            int sum=counts.values().stream().mapToInt(Integer::intValue).sum();
            if(sum!=rows.size())
                throw new IllegalArgumentException(
                    "Contradictory device partition counts");
        }
        public int count(Category category) {
            return counts.getOrDefault(category,0);
        }
    }

    public static Report inspect(HardwareProfiles.Profile profile) {
        if(profile==null)throw new IllegalArgumentException("Missing profile");
        if(!profile.concreteDevice || !"MC68332".equals(profile.id))
            return new Report(profile.id,List.of(),Map.of());

        // Re-run the canonical geometry/profile guards before classifying.
        var sim=HardwareSimEvidencePartitionAudit.inspect(profile);
        var tpuram=HardwareTpuRamGeometryEvidence.inspect(profile);
        var qsm=HardwareQsmGeometryEvidence.inspect(profile);
        var tpu=HardwareTpuGeometryEvidence.inspect(profile);
        if(sim.rows().size()!=50 ||
                tpuram.rows().size()!=HardwareTpuRamGeometryEvidence.EXPECTED_ROWS ||
                qsm.rows().size()!=HardwareQsmGeometryEvidence.EXPECTED_ROWS ||
                tpu.rows().size()!=HardwareTpuGeometryEvidence.EXPECTED_ROWS)
            throw new IllegalArgumentException(
                "Incomplete canonical module evidence before device partition");

        List<Row> rows=new ArrayList<>();
        EnumMap<Category,Integer> counts=new EnumMap<>(Category.class);
        for(HardwareProfiles.Register register:profile.registers) {
            List<Category> matches=new ArrayList<>(2);
            if(HardwareReportScope.isInitializationRegister(register.name))
                matches.add(Category.INITIALIZATION);
            if(HardwareReportScope.isReadOnlyStatusRegister(register.name))
                matches.add(Category.READ_ONLY_STATUS);
            if(HardwareReportScope.isWatchdogServiceRegister(register.name))
                matches.add(Category.WATCHDOG_SERVICE);
            if(HardwareReportScope.isChipSelectPinAssignmentRegister(register.name))
                matches.add(Category.CHIP_SELECT_PIN_ASSIGNMENT);
            if(HardwareReportScope.isGeometryOnlyPeripheralRegister(register.name))
                matches.add(Category.GEOMETRY_ONLY);
            if(matches.size()!=1)
                throw new IllegalArgumentException(
                    "Device evidence partition requires exactly one category: "+
                    register.module+"/"+register.name+" matches="+matches);
            Category category=matches.get(0);
            rows.add(new Row(register.module,register.name,category));
            counts.merge(category,1,Integer::sum);
        }
        if(rows.size()!=profile.registers.size())
            throw new IllegalArgumentException(
                "Device partition lost profile register rows");
        return new Report(profile.id,rows,counts);
    }
}
