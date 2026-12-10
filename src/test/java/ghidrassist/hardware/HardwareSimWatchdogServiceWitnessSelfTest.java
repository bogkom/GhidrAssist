package ghidrassist.hardware;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/** Dependency-free publisher-source regression for SWSR semantics. */
public final class HardwareSimWatchdogServiceWitnessSelfTest {
    private static int checks;
    private static void ok(boolean value,String message) {
        checks++;
        if(!value)throw new AssertionError(message);
    }
    private static String service() {
        return "MC68332 USER'S MANUAL SYSTEM INTEGRATION MODULE 4-6\n"+
            "Perform a software watchdog service sequence as follows:\n"+
            "1. Write $55 to SWSR.\n2. Write $AA to SWSR.\n"+
            "Both writes must occur before time-out in the order listed, "+
            "but any number of instructions can be executed between the two writes.";
    }
    private static String register() {
        return "MC68332 USER'S MANUAL REGISTER SUMMARY D-11\n"+
            "D.2.15 SWSR - Software Service Register $YFFA27\n"+
            "When the software watchdog is enabled, a service sequence must be "+
            "written to this register within a specific interval. "+
            "When read, SWSR always returns $00. Register shown with read value.\n"+
            "D.2.16 TSTMSRA";
    }
    public static void main(String[] args) throws Exception {
        var profile=HardwareProfiles.mc68332();
        var good=HardwareSimWatchdogServiceWitness.inspect(profile,
            Map.of(46,service(),225,register()));
        ok(good.matched() &&
            good.state()==HardwareSimWatchdogServiceWitness.State.MATCHED_SOURCE_CANDIDATE,
            "canonical SWSR source pair");
        ok(good.markdown().contains("$55 then $AA") &&
            good.markdown().contains("does NOT prove") &&
            good.markdown().contains("reads return $00"),
            "source report keeps sequence and runtime caveats");
        ok(HardwareSimWatchdogServiceWitness.inspect(
            HardwareProfiles.cpu32Family(),Map.of()).state()==
            HardwareSimWatchdogServiceWitness.State.PROFILE_REGISTER_MISSING,
            "generic CPU32 cannot inherit SWSR semantics");
        ok(HardwareSimWatchdogServiceWitness.inspect(profile,
            Map.of(46,service().replace("Write $55","Write $AA"),
                   225,register())).state()==
            HardwareSimWatchdogServiceWitness.State.SERVICE_SEQUENCE_MISSING_OR_REORDERED,
            "reordered/duplicated service literal rejected");
        ok(HardwareSimWatchdogServiceWitness.inspect(profile,
            Map.of(46,service(),225,register().replace(
                "When read, SWSR always returns $00.",""))).state()==
            HardwareSimWatchdogServiceWitness.State.READ_ZERO_MEANING_MISSING,
            "read-zero meaning must be present");
        ok(HardwareSimWatchdogServiceWitness.inspect(profile,
            Map.of(46,service().replace("4-6","4-7"),225,register())).state()==
            HardwareSimWatchdogServiceWitness.State.PAGE_IDENTITY_MISMATCH,
            "wrong printed service folio rejected");
        ok(HardwareSimWatchdogServiceWitness.inspect(profile,
            Map.of(46,service())).state()==
            HardwareSimWatchdogServiceWitness.State.PAGE_TEXT_MISSING,
            "missing D-11 source rejected");
        boolean bounded=false;
        try {
            HardwareSimWatchdogServiceWitness.inspect(profile,
                Map.of(46,"A".repeat(
                    HardwareSimWatchdogServiceWitness.MAX_PAGE_CHARS+1),
                    225,register()));
        } catch(IllegalArgumentException expected) { bounded=true; }
        ok(bounded,"oversized page fails closed");

        if(args.length!=0 && args.length!=2)
            throw new IllegalArgumentException(
                "Expected physical PDF pages 46 and 225");
        if(args.length==2) {
            var publisher=HardwareSimWatchdogServiceWitness.inspect(profile,
                Map.of(46,Files.readString(Path.of(args[0])),
                    225,Files.readString(Path.of(args[1]))));
            System.out.println("PINNED_SWSR_SERVICE_STATE="+publisher.state());
            ok(publisher.matched(),
                "SHA-pinned publisher PDF must match SWSR service source: "+
                    publisher.state());
            System.out.println("PINNED_SWSR_SERVICE_SOURCE PASS serviceSHA256="+
                publisher.serviceExcerptSha256()+" registerSHA256="+
                publisher.registerExcerptSha256());
        }
        System.out.println("HardwareSimWatchdogServiceWitnessSelfTest PASS checks="+checks);
    }
}
