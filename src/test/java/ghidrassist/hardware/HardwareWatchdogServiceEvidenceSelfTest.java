package ghidrassist.hardware;

import java.util.List;

public final class HardwareWatchdogServiceEvidenceSelfTest {
    private static int checks;
    private static void ok(boolean value,String message) {
        checks++;
        if(!value)throw new AssertionError(message);
    }
    private static void rejects(Runnable action,String message) {
        boolean denied=false;
        try{action.run();}catch(IllegalArgumentException expected){denied=true;}
        ok(denied,message);
    }
    public static void main(String[] args) {
        var good=HardwareWatchdogServiceEvidence.analyze(List.of(
            new HardwareWatchdogServiceEvidence.Write(
                "watchdog @ 00000190",0x190L,0xfffa27L,0x55),
            new HardwareWatchdogServiceEvidence.Write(
                "watchdog @ 00000190",0x19aL,0xfffa27L,0xaa)),true);
        ok(good.writes().size()==2 && good.candidates().size()==1 &&
            good.known55()==1 && good.knownAa()==1 &&
            good.otherOrUnknown()==0 &&
            good.endingAt(0x19aL)!=null,
            "adjacent same-function 55-AA source writes form one candidate");

        var intervening=HardwareWatchdogServiceEvidence.analyze(List.of(
            new HardwareWatchdogServiceEvidence.Write("f @ 00000100",0x100,0xfffa27L,0x55),
            new HardwareWatchdogServiceEvidence.Write("f @ 00000100",0x108,0xfffa27L,0x00),
            new HardwareWatchdogServiceEvidence.Write("f @ 00000100",0x110,0xfffa27L,0xaa)),true);
        ok(intervening.candidates().isEmpty() &&
            intervening.otherOrUnknown()==1,
            "another SWSR write between 55 and AA breaks source-order candidate");

        var reverse=HardwareWatchdogServiceEvidence.analyze(List.of(
            new HardwareWatchdogServiceEvidence.Write("f @ 00000100",0x118,0xfffa27L,0x55),
            new HardwareWatchdogServiceEvidence.Write("f @ 00000100",0x110,0xfffa27L,0xaa)),true);
        ok(reverse.candidates().isEmpty(),
            "reverse address order cannot become 55-AA candidate");

        var cross=HardwareWatchdogServiceEvidence.analyze(List.of(
            new HardwareWatchdogServiceEvidence.Write("a @ 00000100",0x100,0xfffa27L,0x55),
            new HardwareWatchdogServiceEvidence.Write("b @ 00000200",0x200,0xfffa27L,0xaa)),true);
        ok(cross.candidates().isEmpty(),
            "writes from separate functions cannot be joined");

        var crossWindow=HardwareWatchdogServiceEvidence.analyze(List.of(
            new HardwareWatchdogServiceEvidence.Write(
                "f @ 00000100",0x100,0x7ffa27L,0x55),
            new HardwareWatchdogServiceEvidence.Write(
                "f @ 00000100",0x108,0xfffa27L,0xaa)),true);
        ok(crossWindow.candidates().isEmpty(),
            "MM0 and MM1 SWSR address hypotheses cannot form one service pair");

        var unknownOwner=HardwareWatchdogServiceEvidence.analyze(List.of(
            new HardwareWatchdogServiceEvidence.Write("<unrecognized>",0x100,0xfffa27L,0x55),
            new HardwareWatchdogServiceEvidence.Write("<unrecognized>",0x108,0xfffa27L,0xaa)),true);
        ok(unknownOwner.candidates().isEmpty(),
            "unrecognized function ownership cannot fabricate a pair");

        var unknown=HardwareWatchdogServiceEvidence.analyze(List.of(
            new HardwareWatchdogServiceEvidence.Write("f @ 00000100",0x100,0xfffa27L,null)),true);
        ok(unknown.candidates().isEmpty() && unknown.otherOrUnknown()==1,
            "unknown SWSR source remains unknown");

        rejects(()->HardwareWatchdogServiceEvidence.analyze(null,true),
            "missing inventory rejected");
        rejects(()->new HardwareWatchdogServiceEvidence.Write("",0,0xfffa27L,0x55),
            "missing function identity rejected");
        rejects(()->new HardwareWatchdogServiceEvidence.Write("f",0,0xfffa27L,0x100),
            "wide SWSR literal rejected");
        rejects(()->new HardwareWatchdogServiceEvidence.Write(
            "f",0,0x1_0000_0000L,0x55),
            "wide CPU32 SWSR address rejected");
        rejects(()->HardwareWatchdogServiceEvidence.analyze(List.of(
            new HardwareWatchdogServiceEvidence.Write("f",0x100,0xfffa27L,0x55),
            new HardwareWatchdogServiceEvidence.Write("f",0x100,0xfffa27L,0xaa)),true),
            "duplicate same-function source PC rejected");

        var generic=HardwareWatchdogServiceEvidence.analyze(List.of(
            new HardwareWatchdogServiceEvidence.Write("f",0x100,0xfffa27L,0x55),
            new HardwareWatchdogServiceEvidence.Write("f",0x108,0xfffa27L,0xaa)),false);
        ok(generic.writes().size()==2 && generic.known55()==1 &&
            generic.knownAa()==1 && generic.candidates().isEmpty() &&
            !generic.mc68332Semantics(),
            "generic CPU32 retains source bytes but must not apply MC68332 55-AA semantics");

        var w55=new HardwareWatchdogServiceEvidence.Write("f",0x100,0xfffa27L,0x55);
        var waa=new HardwareWatchdogServiceEvidence.Write("f",0x108,0xfffa27L,0xaa);
        var pair=new HardwareWatchdogServiceEvidence.Pair(w55,waa);
        rejects(()->new HardwareWatchdogServiceEvidence.Report(
            List.of(w55,waa),List.of(),1,1,0,true),
            "public receipt cannot omit a canonical 55-AA candidate");
        rejects(()->new HardwareWatchdogServiceEvidence.Report(
            List.of(w55,waa),List.of(pair),2,0,0,true),
            "public receipt cannot forge literal counters");
        rejects(()->new HardwareWatchdogServiceEvidence.Report(
            List.of(waa,w55),List.of(),1,1,0,true),
            "public receipt requires canonical function/PC order");
        var foreign55=new HardwareWatchdogServiceEvidence.Write("f",0x90,0xfffa27L,0x55);
        var foreignPair=new HardwareWatchdogServiceEvidence.Pair(foreign55,waa);
        rejects(()->new HardwareWatchdogServiceEvidence.Report(
            List.of(w55,waa),List.of(foreignPair),1,1,0,true),
            "candidate chain must be reconstructed from retained writes");

        System.out.println("HardwareWatchdogServiceEvidenceSelfTest PASS checks="+checks);
    }
}
