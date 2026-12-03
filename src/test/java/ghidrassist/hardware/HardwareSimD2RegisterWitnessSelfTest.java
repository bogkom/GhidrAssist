package ghidrassist.hardware;

import java.util.Map;
import java.util.TreeMap;

/** Pure Java21 GA-06/10/16 test of exact SIM D-2 vendor-table claims. */
public final class HardwareSimD2RegisterWitnessSelfTest {
    private HardwareSimD2RegisterWitnessSelfTest(){}
    private static int checks;
    private static void check(boolean value,String why){
        checks++;if(!value)throw new AssertionError(why);
    }
    private static void refuses(Runnable r,String why){
        boolean rejected=false;
        try{r.run();}catch(IllegalArgumentException expected){rejected=true;}
        check(rejected,why);
    }
    private static String d4(){
        return """
            D-4 Table D-2 SIM Address Map
            S $YFFA00 SIM CONFIGURATION (SIMCR)
            S $YFFA02 FACTORY TEST (SIMTR)
            S $YFFA04 CLOCK SYNTHESIZER CONTROL (SYNCR)
            S $YFFA06 NOT USED RESET STATUS REGISTER (RSR)
            S $YFFA08 MODULE TEST E (SIMTRE)
            S/U $YFFA10 NOT USED PORT E DATA (PORTE0)
            S/U $YFFA12 NOT USED PORT E DATA (PORTE1)
            S/U $YFFA14 NOT USED PORT E DATA DIRECTION (DDRE)
            S $YFFA16 NOT USED PORT E PIN ASSIGNMENT (PEPAR)
            S/U $YFFA18 NOT USED PORT F DATA (PORTF0)
            S/U $YFFA1A NOT USED PORT F DATA (PORTF1)
            S/U $YFFA1C NOT USED PORT F DATA DIRECTION (DDRF)
            S $YFFA1E NOT USED PORT F PIN ASSIGNMENT (PFPAR)
            S $YFFA20 NOT USED SYSTEM PROTECTION CONTROL
                            (SYPCR)
            S $YFFA22 PERIODIC INTERRUPT CONTROL (PICR)
            S $YFFA24 PERIODIC INTERRUPT TIMING (PITR)
            S $YFFA26 NOT USED SOFTWARE SERVICE (SWSR)
            S $YFFA30 TEST MODULE MASTER SHIFT A (TSTMSRA)
            S $YFFA32 TEST MODULE MASTER SHIFT B (TSTMSRB)
            S $YFFA34 TEST MODULE SHIFT COUNT (TSTSC)
            S $YFFA36 TEST MODULE REPETITION COUNTER (TSTRC)
            S $YFFA38 TEST MODULE CONTROL (CREG)
            S/U $YFFA3A TEST MODULE DISTRIBUTED REGISTER (DREG)
            S/U $YFFA40 NOT USED PORT C DATA (PORTC)
            S $YFFA44 CHIP-SELECT PIN ASSIGNMENT (CSPAR0)
            S $YFFA46 CHIP-SELECT PIN ASSIGNMENT (CSPAR1)
            S $YFFA48 CHIP-SELECT BASE BOOT (CSBARBT)
            S $YFFA4A CHIP-SELECT OPTION BOOT (CSORBT)
            S $YFFA4C CHIP-SELECT BASE 0 (CSBAR0)
            S $YFFA4E CHIP-SELECT OPTION 0 (CSOR0)
            S $YFFA50 CHIP-SELECT BASE 1 (CSBAR1)
            S $YFFA52 CHIP-SELECT OPTION 1 (CSOR1)
            S $YFFA54 CHIP-SELECT BASE 2 (CSBAR2)
            S $YFFA56 CHIP-SELECT OPTION 2 (CSOR2)
            S $YFFA58 CHIP-SELECT BASE 3 (CSBAR3)
            S $YFFA5A CHIP-SELECT OPTION 3 (CSOR3)
             $YFFA5C CHIP-SELECT BASE 4 (CSBAR4)
            """;
    }
    private static String d5(){
        return """
            D-5 Table D-2 SIM Address Map
            S $YFFA5E CHIP-SELECT OPTION 4 (CSOR4)
            S $YFFA60 CHIP-SELECT BASE 5 (CSBAR5)
            S $YFFA62 CHIP-SELECT OPTION 5 (CSOR5)
            S $YFFA64 CHIP-SELECT BASE 6 (CSBAR6)
            S $YFFA66 CHIP-SELECT OPTION 6 (CSOR6)
            S $YFFA68 CHIP-SELECT BASE 7 (CSBAR7)
            S $YFFA6A CHIP-SELECT OPTION 7 (CSOR7)
            S $YFFA6C CHIP-SELECT BASE 8 (CSBAR8)
            S $YFFA6E CHIP-SELECT OPTION 8 (CSOR8)
            S $YFFA70 CHIP-SELECT BASE 9 (CSBAR9)
            S $YFFA72 CHIP-SELECT OPTION 9 (CSOR9)
            S $YFFA74 CHIP-SELECT BASE 10 (CSBAR10)
            S $YFFA76 CHIP-SELECT OPTION 10 (CSOR10)
            """;
    }
    private static HardwareSimD2RegisterWitness.Row row(
            HardwareSimD2RegisterWitness.Result result,String name){
        return result.rows().stream().filter(r->r.reviewed().name().equals(name))
            .findFirst().orElseThrow();
    }
    public static void main(String[] args)throws Exception {
        var profile=HardwareProfiles.mc68332();
        var text=Map.of(218,d4(),219,d5());
        var matched=HardwareSimD2RegisterWitness.inspect(profile,text);
        if(!matched.completeSample()) {
            System.out.println("SYNTHETIC SIM D-2 ROWS: matched="+
                matched.matched()+" incomplete="+matched.incomplete());
            for(var failed:matched.rows())
                if(failed.state()!=HardwareSimD2RegisterWitness.State.MATCHED_TABLE_AND_PROFILE)
                    System.out.println("ROW "+failed.reviewed().name()+
                        " state="+failed.state()+" sourcePage="+failed.profileSourcePage());
        }
        check(matched.completeSample() && matched.rows().size()==49 &&
                matched.matched()==49 && matched.incomplete()==0,
            "MC68332 49 access-labelled source-table rows match exact profile addresses/width/access");
        check(row(matched,"SYPCR").reviewed().tableAddress().equals("$YFFA20") &&
                row(matched,"SYPCR").reviewed().offset()==0xa21 &&
                row(matched,"SWSR").reviewed().tableAddress().equals("$YFFA26") &&
                row(matched,"SWSR").reviewed().offset()==0xa27,
            "8-bit low-byte physical addresses differ from aligned 16-bit table rows");
        check(row(matched,"CSBAR8").reviewed().physicalPage()==219 &&
                row(matched,"CSBAR0").reviewed().physicalPage()==218 &&
                row(matched,"CSOR8").reviewed().offset()==0xa6e,
            "Chip-select table D-4/D-5 page boundary and offset preserved");
        check(row(matched,"PORTE0").reviewed().access()==
                    HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER &&
                row(matched,"CSPAR0").reviewed().access()==
                    HardwareProfiles.Access.SUPERVISOR,
            "Supervisor vs S/U access table classes are not conflated");
        String markdown=matched.markdown();
        check(markdown.contains("SOURCE ROW ONLY") &&
                markdown.contains("not local text") &&
                markdown.contains("0x0A21") &&
                markdown.contains("$YFFA20") &&
                markdown.contains("Review/Apply"),
            "Report separates table row, physical byte and non-runtime source status");
        var missingD4=HardwareSimD2RegisterWitness.inspect(profile,
            Map.of(219,d5()));
        check(missingD4.matched()==13 && missingD4.incomplete()==36 &&
                row(missingD4,"SYPCR").state()==
                    HardwareSimD2RegisterWitness.State.TABLE_PAGE_MISSING,
            "Missing D-4 physical folio cannot be repaired using D-5");
        var swapped=HardwareSimD2RegisterWitness.inspect(profile,
            Map.of(218,d5(),219,d4()));
        check(swapped.matched()==0 && swapped.incomplete()==49,
            "Swapped source pages never validate opposite physical folio");
        var misleading=HardwareSimD2RegisterWitness.inspect(profile,
            Map.of(218,d4().replace("(SYPCR)","(NOT_SYPCR)"),
                219,d5()));
        check(row(misleading,"SYPCR").state()==
                HardwareSimD2RegisterWitness.State.TABLE_ROW_MISSING,
            "Missing register name next to address cannot pass by substring");
        check(profile.register("RSR").sourcePage.equals("D-4 (PDF page 218)") &&
            profile.register("RSR").source.contains("D-7 (physical PDF 221)") &&
            profile.register("RSR").writePolicy==HardwareProfiles.WritePolicy.READ_ONLY,
            "RSR uses exact table folio, separate description and existing read-only policy");
        check(matched.rows().stream().noneMatch(r->r.reviewed().name().equals("CSBAR4")),
            "Blank CSBAR4 access cell cannot inherit a neighbouring access class");
        check(row(matched,"PORTC").reviewed().offset()==0xa41 &&
            row(matched,"DREG").reviewed().widthBits()==16 &&
            row(matched,"SYNCR").reviewed().access()==HardwareProfiles.Access.SUPERVISOR,
            "Extended SIM rows preserve byte/word geometry and access");
        var wrongAccess=HardwareSimD2RegisterWitness.inspect(profile,
            Map.of(218,d4().replace("S/U $YFFA12","S $YFFA12"),219,d5()));
        check(row(wrongAccess,"PORTE1").state()==
                HardwareSimD2RegisterWitness.State.TABLE_ROW_MISSING,
            "Register identity alone does not establish access class");
        var wrongWidth=HardwareSimD2RegisterWitness.inspect(profile,
            Map.of(218,d4().replace("$YFFA40 NOT USED","$YFFA40"),219,d5()));
        check(row(wrongWidth,"PORTC").state()==
                HardwareSimD2RegisterWitness.State.TABLE_ROW_MISSING,
            "Low byte must have independently visible unused upper byte");
        var wrapped=HardwareSimD2RegisterWitness.inspect(profile,
            Map.of(218,d4().replace("(SYPCR)","          (SYPCR)"),
                219,d5()));
        check(wrapped.completeSample(),
            "Wrapped SYPCR description belongs to same Table D-2 address row");
        // Manufacturer layout may separate address and name by >160
        // characters. Never borrow a name from the next register row.
        var wideCell=HardwareSimD2RegisterWitness.inspect(profile,
            Map.of(218,d4().replace("SYSTEM PROTECTION CONTROL\n",
                "SYSTEM PROTECTION CONTROL "+" ".repeat(170)+"\n"),
                219,d5()));
        check(wideCell.completeSample(),
            "Publisher-style wide table cell is bounded to this source row");
        var borrowedName=HardwareSimD2RegisterWitness.inspect(profile,
            Map.of(218,d4().replace("(SYPCR)","")
                .replace("$YFFA26", "$YFFA26 (SYPCR)"),219,d5()));
        check(row(borrowedName,"SYPCR").state()==
                HardwareSimD2RegisterWitness.State.TABLE_ROW_MISSING,
            "Next register address cannot supply a missing SYPCR name");
        check(HardwareSimD2RegisterWitness.inspect(
                HardwareProfiles.cpu32Family(),text).rows().isEmpty(),
            "Generic CPU32 does not inherit MC68332 SIM register evidence");
        refuses(()->HardwareSimD2RegisterWitness.inspect(profile,
            Map.of(0,"fake")),"Physical page 0 rejected");
        refuses(()->HardwareSimD2RegisterWitness.inspect(profile,
            Map.of(220,"wrong page")),"Wrong physical folio rejected");
        refuses(()->HardwareSimD2RegisterWitness.inspect(profile,
            Map.of(218,"X".repeat(HardwareSimD2RegisterWitness.MAX_PAGE_CHARS+1))),
            "Unbounded PDF page text rejected");
        boolean immutable=false;
        try{matched.rows().clear();}catch(UnsupportedOperationException expected){
            immutable=true;
        }
        check(immutable,"Audit result source rows are immutable");
        if(args.length!=0 && args.length!=2)
            throw new IllegalArgumentException("Expected official PDF pages 218, 219");
        if(args.length==2){
            var publisher=HardwareSimD2RegisterWitness.inspect(profile,Map.of(
                218,java.nio.file.Files.readString(java.nio.file.Path.of(args[0])),
                219,java.nio.file.Files.readString(java.nio.file.Path.of(args[1]))));
            // The workflow first authenticates publisher bytes via a
            // SHA-256 pin. This pure Java method trusts neither local nor
            // arbitrary RAG PDF copies.
            if(!publisher.completeSample()) {
                // Diagnostic is bounded to selected TABLE ROWS from the
                // immutable public NXP PDF, never arbitrary private files.
                System.out.println("SIM D-2 PUBLISHER ROWS: matched="+
                    publisher.matched()+" incomplete="+publisher.incomplete());
                for(var failed:publisher.rows()) {
                    if(failed.state()==HardwareSimD2RegisterWitness.State.MATCHED_TABLE_AND_PROFILE)
                        continue;
                    var ref=failed.reviewed();
                    String publisherText=java.nio.file.Files.readString(java.nio.file.Path.of(
                        ref.physicalPage()==218?args[0]:args[1]));
                    int at=publisherText.indexOf(ref.tableAddress());
                    int name=publisherText.indexOf(ref.name());
                    String context=at<0?"ADDRESS_NOT_FOUND":
                        publisherText.substring(at,Math.min(publisherText.length(),at+125))
                            .replaceAll("\\s+"," ");
                    System.out.println("ROW "+ref.name()+" "+ref.tableAddress()+
                        " state="+failed.state()+" address_index="+at+
                        " name_index="+name+" context="+context);
                }
            }
            check(publisher.completeSample(),
                "NXP MC68332UM exact D-4/D-5 Table D-2 address/width/access witness");
            System.out.println("PINNED NXP MC68332UM SIM TABLE D-2 49 ACCESS-LABELLED ROWS PASS");
        }
        System.out.println("HardwareSimD2RegisterWitnessSelfTest PASS checks="+checks);
    }
}
