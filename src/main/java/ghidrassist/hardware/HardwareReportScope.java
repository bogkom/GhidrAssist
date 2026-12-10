package ghidrassist.hardware;

/**
 * Presentation-only filter: read-only Analyze shows key MCU initialization
 * sites. Hardware scanning, CFG state, naming and Review / Apply still use
 * the complete processor register catalog.
 */
public final class HardwareReportScope {
    private HardwareReportScope() {}
    public static boolean isInitializationRegister(String name) {
        if (name == null) return false;
        return name.equals("SIMCR") || name.equals("SYNCR") || name.equals("SYPCR") ||
            name.equals("PICR") || name.equals("PITR") ||
            name.equals("PORTE0") || name.equals("PORTE1") ||
            name.equals("DDRE") || name.equals("PEPAR") ||
            name.equals("PORTF0") || name.equals("PORTF1") ||
            name.equals("DDRF") || name.equals("PFPAR") ||
            name.equals("TRAMBAR")
            || name.matches("CSBAR(?:BT|10|[0-9])")
            || name.matches("CSOR(?:BT|10|[0-9])");
    }
    /** Read-only status evidence is displayed separately from initialization. */
    public static boolean isReadOnlyStatusRegister(String name) {
        return "RSR".equals(name);
    }
    /** Watchdog-service writes are source-order evidence, not configuration state. */
    public static boolean isWatchdogServiceRegister(String name) {
        return "SWSR".equals(name);
    }

    /**
     * Shared chip-select pin-assignment source words. These are not decoded as
     * independent per-select pin state and never establish physical assertion.
     */
    public static boolean isChipSelectPinAssignmentRegister(String name) {
        return "CSPAR0".equals(name) || "CSPAR1".equals(name);
    }

    /**
     * Source-backed peripheral rows whose current contract is geometry/reference
     * only. TRAMBAR is deliberately excluded because it remains a focused
     * initialization register.
     */
    public static boolean isGeometryOnlyPeripheralRegister(String name) {
        if(name==null || isInitializationRegister(name))return false;
        return HardwareSimAuxGeometryEvidence.isSimAuxRegisterName(name) ||
            HardwareTpuRamGeometryEvidence.isTpuRamRegisterName(name) ||
            HardwareTpuGeometryEvidence.isTpuRegisterName(name) ||
            HardwareQsmGeometryEvidence.isQsmRegisterName(name);
    }
}
