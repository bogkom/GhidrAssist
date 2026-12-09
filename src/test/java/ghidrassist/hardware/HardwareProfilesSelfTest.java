package ghidrassist.hardware;

/**
 * Dependency-free sanity checks for profile metadata and CSBAR arithmetic.
 *
 * To run independently of Ghidra:
 * javac -d /tmp/hwcheck src/main/java/ghidrassist/hardware/HardwareProfiles.java \
 *     src/test/java/ghidrassist/hardware/HardwareProfilesSelfTest.java
 * java -cp /tmp/hwcheck ghidrassist.hardware.HardwareProfilesSelfTest
 */
public final class HardwareProfilesSelfTest {
    private HardwareProfilesSelfTest() {}

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    public static void main(String[] args) {
        HardwareProfiles.Profile cpu = HardwareProfiles.select("CPU32");
        check(!cpu.concreteDevice && cpu.registers.isEmpty(),
            "CPU32 ISA must not be mistaken for MC68332 register map");
        HardwareProfiles.Profile m = HardwareProfiles.select("MC68332");
        check(m.concreteDevice, "MC68332 selection required");
        check(m.absoluteAddress(m.register("SIMCR"), 0) == 0x7ffa00L, "SIMCR MM0");
        check(m.absoluteAddress(m.register("SIMCR"), 1) == 0xfffa00L, "SIMCR MM1");
        check(m.absoluteAddress(m.register("CSBAR0"), 1) == 0xfffa4cL, "CSBAR0");
        check(m.absoluteAddress(m.register("CSBAR10"), 1) == 0xfffa74L, "CSBAR10");
        // Official MC68332UM (Motorola 1995), Table D-2 continues from
        // printed D-4 / physical PDF 218 to D-5 / PDF 219 exactly
        // between CSBAR4 and CSOR4. No hardware CS enable is inferred.
        for(int cs=0;cs<=10;cs++){
            var bar=m.register("CSBAR"+cs);
            var option=m.register("CSOR"+cs);
            String barPage=cs<=4?"D-4 (PDF page 218)":"D-5 (PDF page 219)";
            String orPage=cs<=3?"D-4 (PDF page 218)":"D-5 (PDF page 219)";
            check(bar.widthBits==16 && option.widthBits==16 &&
                bar.offset==0x0a4c+4*cs && option.offset==0x0a4e+4*cs,
                "CSBAR/CSOR byte intervals follow D-2 Table: "+cs);
            check(bar.sourcePage.equals(barPage) &&
                option.sourcePage.equals(orPage) &&
                bar.source.contains("MC68332UM Motorola 1995") &&
                option.source.contains("MC68332UM Motorola 1995"),
                "Exact printed and PDF source folios for CS index "+cs);
            check(bar.writePolicy==HardwareProfiles.WritePolicy.UNKNOWN &&
                option.writePolicy==HardwareProfiles.WritePolicy.UNKNOWN &&
                bar.resetValue==null && option.resetValue==null,
                "Source folio does not certify active CS or register reset: "+cs);
        }
        check(m.absoluteAddress(m.register("TRAMMCR"),1) == 0xfffb00L, "TRAMMCR");
        check(m.absoluteAddress(m.register("TRAMBAR"),1) == 0xfffb04L, "TRAMBAR");
        check(m.absoluteAddress(m.register("QSMCR"),1) == 0xfffc00L, "QSMCR");
        check(m.absoluteAddress(m.register("TPUMCR"),1) == 0xfffe00L, "TPUMCR");
        check(cpu.modules.isEmpty(), "CPU32 must not inherit MC68332 modules");
        check(m.modules.size() == 4, "four source-backed D-1 apertures");
        long[] expectedBases = {0xfffa00L, 0xfffb00L, 0xfffc00L, 0xfffe00L};
        int[] expectedSizes = {128, 64, 512, 512};
        for (int i = 0; i < m.modules.size(); i++) {
            var region = m.modules.get(i);
            check(region.offset+HardwareProfiles.INTERNAL_BASE_MM1 == expectedBases[i] &&
                region.sizeBytes == expectedSizes[i], "D-1 module " + region.id);
            check(region.sourcePage.contains("PDF page 215"),
                "source-page evidence required");
        }
        var simcr = m.register("SIMCR");
        check(simcr.access == HardwareProfiles.Access.SUPERVISOR &&
            simcr.resetValue == null, "do not fabricate SIMCR reset value");
        check(simcr.fields.stream().anyMatch(x->x.name.equals("MM") &&
            x.mask == HardwareProfiles.MM_MASK && x.writeOnceAfterReset &&
            x.resetValue == null), "MM mask and write-once semantics");
        check(simcr.fields.stream().anyMatch(x->x.name.equals("IARB") &&
            x.mask == 0x000f && x.resetValue == 0x000f),
            "IARB reset nibble from D-6");
        check(m.absoluteAddress(m.register("RSR"),1) == 0xfffa07L &&
            m.register("RSR").widthBits==8 &&
            m.register("RSR").writePolicy==HardwareProfiles.WritePolicy.READ_ONLY,
            "RSR occupies the odd byte and is read-only");
        check(m.absoluteAddress(m.register("PICR"),1) == 0xfffa22L &&
            m.absoluteAddress(m.register("PITR"),1)==0xfffa24L,
            "D-4 PICR and PITR");
        check(m.registers.size() >= 225, "Appendix D QSM/TPU catalog coverage");
        java.util.Set<Long> occupiedBytes = new java.util.HashSet<>();
        java.util.Set<String> names = new java.util.HashSet<>();
        for(var register : m.registers) {
            check(names.add(register.name), "duplicate register name " + register.name);
            long start=m.absoluteAddress(register,1);
            check(register.widthBits==8 || register.widthBits==16 ||
                register.widthBits==32,"unsupported register width");
            for(int byteOffset=0;byteOffset<register.widthBits/8;byteOffset++)
                check(occupiedBytes.add(start+byteOffset),
                    "overlapping register bytes at " + Long.toHexString(start+byteOffset));
        }
        check(m.register("SYPCR").offset==0x0a21 &&
                m.register("SYPCR").widthBits==8 &&
                m.register("SYPCR").fields.size()==6 &&
                m.register("SYPCR").writePolicy==
                    HardwareProfiles.WritePolicy.WRITE_ONCE_AFTER_RESET &&
                m.register("SYPCR").resetValue==null,
            "SYPCR byte-oriented six sourced fields, whole-register write-once policy, reset conditional");
        check(m.register("PICR").fields.size()==2 &&
                m.register("PITR").fields.size()==2 &&
                m.register("PICR").resetValue==null &&
                m.register("PITR").resetValue==null,
            "PICR/PITR 16-bit two-field source claims no runtime reset");
        check(m.register("SYPCR").fields.stream().allMatch(x->
                x.sourcePage.equals("D-10 (PDF page 224)")) &&
              m.register("PICR").fields.stream().allMatch(x->
                x.sourcePage.equals("D-11 (PDF page 225)")) &&
              m.register("PITR").fields.stream().allMatch(x->
                x.sourcePage.equals("D-11 (PDF page 225)")),
            "new field descriptions anchored to exact printed/physical PDF folios");
        check(m.register("PEPAR").offset==0x0a17, "byte-oriented PEPAR");
        check(m.register("PFPAR").offset==0x0a1f, "byte-oriented PFPAR");
        for(String regName:java.util.List.of(
                "PORTE0","PORTE1","DDRE","PEPAR",
                "PORTF0","PORTF1","DDRF","PFPAR")){
            var port=m.register(regName);
            check(port!=null && port.widthBits==8 && port.fields.size()==8 &&
                    port.fields.stream().mapToInt(f->f.mask).reduce(0,(a,b)->a|b)==0xff &&
                    port.resetValue==null,
                regName+" complete D-8/D-9 bit coverage without reset-state promotion");
        }
        check(m.register("PEPAR").fields.get(0).name.equals("PEPA7") &&
              m.register("PEPAR").fields.get(7).name.equals("PEPA0") &&
              m.register("PFPAR").fields.get(0).name.equals("PFPA7") &&
              m.register("PFPAR").fields.get(7).name.equals("PFPA0"),
            "Port assignment field order follows bits 7..0");
        check(m.register("QILR").offset==0x0c04 &&
            m.register("QIVR").offset==0x0c05,"QSM IRQ byte registers");
        check(m.register("TPU_CH15_P7").offset==0x0ffe,
            "last implemented TPU parameter word");
        for (var r : m.registers) {
            check(r.sourcePage != null && !r.sourcePage.isBlank(),
                "register missing source-page uncertainty metadata");
            check(r.resetValue == null, "unknown register reset is not zero");
        }
        HardwareProfiles.CsbarWindow a = HardwareProfiles.decodeCsbar(0xfff8);
        check(a.base == 0xfff800L && a.size == 2048 && a.endInclusive == 0xffffffL,
            "2 KiB CSBAR window");
        HardwareProfiles.CsbarWindow b = HardwareProfiles.decodeCsbar(0x2003);
        check(b.base == 0x200000L && b.size == 65536 && b.endInclusive == 0x20ffffL,
            "64 KiB CSBAR window");
        HardwareProfiles.CsbarWindow c = HardwareProfiles.decodeCsbar(0x0007);
        check(c.base == 0 && c.size == 1048576, "1 MiB CSBAR window");
        boolean rejected = false;
        try {
            HardwareProfiles.select("MC68336");
        } catch (IllegalArgumentException expected) {
            rejected = true;
        }
        check(rejected, "Unknown device must not be silently treated as MC68332");
        System.out.println("HardwareProfilesSelfTest OK");
    }
}
