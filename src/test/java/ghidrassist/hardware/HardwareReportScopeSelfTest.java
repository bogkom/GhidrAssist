package ghidrassist.hardware;

import java.util.List;

/** Guard against reintroducing a full-register Analyze dump. */
public final class HardwareReportScopeSelfTest {
    private static void check(String s,boolean expected) {
        if(HardwareReportScope.isInitializationRegister(s)!=expected)
            throw new AssertionError("Unexpected Analyze visibility for " + s);
    }
    private static void checkStatus(String s,boolean expected) {
        if(HardwareReportScope.isReadOnlyStatusRegister(s)!=expected)
            throw new AssertionError("Unexpected read-only status visibility for " + s);
    }
    private static void checkService(String s,boolean expected) {
        if(HardwareReportScope.isWatchdogServiceRegister(s)!=expected)
            throw new AssertionError("Unexpected watchdog-service visibility for " + s);
    }
    private static void checkCspar(String s,boolean expected) {
        if(HardwareReportScope.isChipSelectPinAssignmentRegister(s)!=expected)
            throw new AssertionError("Unexpected CSPAR source classification for " + s);
    }
    private static void checkGeometry(String s,boolean expected) {
        if(HardwareReportScope.isGeometryOnlyPeripheralRegister(s)!=expected)
            throw new AssertionError("Unexpected geometry-only classification for " + s);
    }
    public static void main(String[] args) {
        for(String s:List.of("SIMCR","SYNCR","SYPCR","PICR","PITR",
                "PORTE0","PORTE1","DDRE","PEPAR",
                "PORTF0","PORTF1","DDRF","PFPAR",
                "TRAMBAR","CSBARBT","CSORBT",
                "CSBAR0","CSOR0","CSBAR7","CSOR7","CSBAR10","CSOR10"))
            check(s,true);
        for(String s:List.of("RSR","SWSR","QSMCR","TPUMCR",
                "CSPAR0","CSPAR1","PORTC","CSBAR11","CSOR11"))
            check(s,false);
        check(null,false);
        checkStatus("RSR",true);
        for(String s:List.of("SIMCR","SYPCR","PICR","PORTE0","SWSR","PORTC"))
            checkStatus(s,false);
        checkStatus(null,false);
        checkService("SWSR",true);
        for(String s:List.of("SIMCR","SYPCR","RSR","PICR","PORTE0","PORTC"))
            checkService(s,false);
        for(String s:List.of("SIMTR","SIMTRE","TSTMSRA","TSTMSRB",
                "TSTSC","TSTRC","CREG","DREG","PORTC"))
            if(!HardwareReportScope.isGeometryOnlyPeripheralRegister(s))
                throw new AssertionError("SIM auxiliary row must be geometry-only: "+s);
        for(String s:List.of("SIMCR","SYNCR","RSR","SWSR","CSPAR0"))
            if(HardwareSimAuxGeometryEvidence.isSimAuxRegisterName(s))
                throw new AssertionError("Non-aux SIM row leaked into auxiliary geometry: "+s);
        checkService(null,false);
        checkCspar("CSPAR0",true);
        checkCspar("CSPAR1",true);
        for(String s:List.of("SIMCR","CSBAR0","CSOR0","SWSR","RSR","PORTC"))
            checkCspar(s,false);
        checkCspar(null,false);
        for(String s:List.of("TRAMMCR","TRAMTST","TPUMCR","TCR","TPU_CH0_P0",
                "TPU_CH15_P7","QSMCR","SCCR0","PORTQS","RR0","TR15","CR15"))
            checkGeometry(s,true);
        for(String s:List.of("TRAMBAR","SIMCR","SYPCR","RSR","SWSR",
                "PORTE0","CSPAR0","PORTC"))
            checkGeometry(s,false);
        checkGeometry(null,false);
        var review=HardwareApplyPlan.mc68332Mm1Candidates(0).stream()
            .filter(x->x.kind==HardwareApplyPlan.Kind.REGISTER).toList();
        if(review.size()<100 || review.stream().noneMatch(
                x->!HardwareReportScope.isInitializationRegister(x.name)))
            throw new AssertionError("Review / Apply must retain all source-backed registers");
        System.out.println("HardwareReportScopeSelfTest: PASS, register definitions="+review.size());
    }
}
