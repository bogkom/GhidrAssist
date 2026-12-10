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
    private static void checkWatchdog(String s,boolean expected) {
        if(HardwareReportScope.isWatchdogServiceRegister(s)!=expected)
            throw new AssertionError("Unexpected watchdog-service visibility for " + s);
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
        checkWatchdog("SWSR",true);
        for(String s:List.of("SIMCR","SYPCR","RSR","PICR","PORTE0","PORTC"))
            checkWatchdog(s,false);
        checkWatchdog(null,false);
        var review=HardwareApplyPlan.mc68332Mm1Candidates(0).stream()
            .filter(x->x.kind==HardwareApplyPlan.Kind.REGISTER).toList();
        if(review.size()<100 || review.stream().noneMatch(
                x->!HardwareReportScope.isInitializationRegister(x.name)))
            throw new AssertionError("Review / Apply must retain all source-backed registers");
        System.out.println("HardwareReportScopeSelfTest: PASS, register definitions="+review.size());
    }
}
