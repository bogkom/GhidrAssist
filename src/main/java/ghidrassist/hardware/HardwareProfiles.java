package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Explicit, source-backed CPU profiles. Ghidra's language ID is NOT a CPU
 * identification: only the caller may select a specific device profile.
 *
 * Addresses describe on-chip register locations, not externally decoded memory.
 * CSBAR/CSOR windows are runtime state and must never be inferred from the
 * register addresses alone.
 */
public final class HardwareProfiles {
    private HardwareProfiles() {}

    public static final String MC68332_MANUAL =
        "https://www.nxp.com/docs/en/user-guide/MC68332UM.pdf";
    public static final int MM_MASK = 0x0040;
    public static final long INTERNAL_BASE_MM0 = 0x7ff000L;
    public static final long INTERNAL_BASE_MM1 = 0xfff000L;

    public static final class BitField {
        public final String name;
        public final int mask;
        public final String meaning;
        /** Null means no reset value established from a source. */
        public final Integer resetValue;
        public final String sourcePage;
        public final boolean writeOnceAfterReset;

        private BitField(String name, int mask, String meaning) {
            this(name, mask, meaning, null, "UNVERIFIED", false);
        }

        private BitField(String name, int mask, String meaning, Integer resetValue,
                String sourcePage, boolean writeOnceAfterReset) {
            if (name == null || name.isBlank() || mask == 0 ||
                    (resetValue != null && (resetValue & ~mask) != 0))
                throw new IllegalArgumentException("Invalid bitfield");
            this.name = name;
            this.mask = mask;
            this.meaning = meaning;
            this.resetValue = resetValue;
            this.sourcePage = sourcePage;
            this.writeOnceAfterReset = writeOnceAfterReset;
        }
    }

    /** Module aperture is not a claim that every byte is an implemented register. */
    public static final class ModuleRegion {
        public final String id, blockName, sourcePage;
        public final int offset, sizeBytes;
        private ModuleRegion(String id, String blockName, int offset, int sizeBytes,
                String sourcePage) {
            if (offset < 0 || sizeBytes < 1 || offset + sizeBytes > 0x1000)
                throw new IllegalArgumentException("Invalid module aperture");
            this.id = id; this.blockName = blockName;
            this.offset = offset; this.sizeBytes = sizeBytes; this.sourcePage = sourcePage;
        }
    }

    public enum Access { SUPERVISOR, CONFIGURABLE_SUPERVISOR_USER, UNKNOWN }
    public enum WritePolicy {
        READ_WRITE, READ_ONLY, WRITE_ONCE_AFTER_RESET, UNKNOWN
    }

    public static final class Register {
        public final String module;
        public final String name;
        /** Offset from the selected 4 KiB internal register window. */
        public final int offset;
        public final int widthBits;
        public final List<BitField> fields;
        public final String source;
        public final String sourcePage;
        public final Access access;
        public final WritePolicy writePolicy;
        /** Null = unknown/conditional reset, not zero. */
        public final Integer resetValue;

        private Register(String module, String name, int offset, int widthBits,
                List<BitField> fields, String source) {
            this(module, name, offset, widthBits, fields, source, "UNVERIFIED",
                Access.UNKNOWN, WritePolicy.UNKNOWN, null);
        }
        private Register(String module, String name, int offset, int widthBits,
                List<BitField> fields, String source, String sourcePage,
                Access access, WritePolicy writePolicy, Integer resetValue) {
            if (widthBits != 8 && widthBits != 16 && widthBits != 32)
                throw new IllegalArgumentException("Unsupported register width");
            if (offset < 0 || offset + widthBits / 8 > 0x1000 ||
                    (widthBits > 8 && offset % (widthBits / 8) != 0))
                throw new IllegalArgumentException("Invalid register offset");
            int used = 0;
            for (BitField field : fields) {
                if ((field.mask & used) != 0 ||
                        (widthBits < 32 && (field.mask >>> widthBits) != 0))
                    throw new IllegalArgumentException("Overlapping/out of range bitfield");
                used |= field.mask;
            }
            if (resetValue != null &&
                    ((resetValue & ~((1L << widthBits) - 1)) != 0))
                throw new IllegalArgumentException("Reset value exceeds register width");
            this.module = module;
            this.name = name;
            this.offset = offset;
            this.widthBits = widthBits;
            this.fields = Collections.unmodifiableList(new ArrayList<>(fields));
            this.source = source;
            this.sourcePage = sourcePage;
            this.access = access;
            this.writePolicy = writePolicy;
            this.resetValue = resetValue;
        }
    }

    public static final class Profile {
        public final String id;
        public final String family;
        public final boolean concreteDevice;
        public final List<Register> registers;
        public final List<ModuleRegion> modules;
        private final Map<String, Register> byName;

        private Profile(String id, String family, boolean concreteDevice,
                List<Register> registers, List<ModuleRegion> modules) {
            this.id = id;
            this.family = family;
            this.concreteDevice = concreteDevice;
            this.registers = Collections.unmodifiableList(new ArrayList<>(registers));
            this.modules = List.copyOf(modules);
            for (int i=0; i<modules.size(); i++) {
                ModuleRegion a = modules.get(i);
                for (int j=0; j<i; j++) {
                    ModuleRegion b=modules.get(j);
                    if (a.id.equals(b.id) || a.offset < b.offset+b.sizeBytes &&
                            b.offset < a.offset+a.sizeBytes)
                        throw new IllegalArgumentException("Duplicate/overlapping modules");
                }
            }
            Map<String, Register> lookup = new LinkedHashMap<>();
            for (Register register : registers) {
                boolean inModule = false;
                for (ModuleRegion mod : modules)
                    if (register.module.equals(mod.id) && register.offset >= mod.offset &&
                            register.offset + register.widthBits/8 <= mod.offset+mod.sizeBytes)
                        inModule = true;
                if (!inModule) throw new IllegalArgumentException(
                    "Register outside module: " + register.name);
                if (lookup.put(register.name, register) != null) {
                    throw new IllegalArgumentException("Duplicate register: " + register.name);
                }
            }
            byName = Collections.unmodifiableMap(lookup);
        }

        public Register register(String name) {
            return byName.get(name.toUpperCase(Locale.ROOT));
        }

        public long absoluteAddress(Register register, int mm) {
            if (!concreteDevice || register == null) {
                throw new IllegalStateException("A concrete verified device profile is required");
            }
            if (mm != 0 && mm != 1) {
                throw new IllegalArgumentException("MM must be 0 or 1");
            }
            return (mm == 0 ? INTERNAL_BASE_MM0 : INTERNAL_BASE_MM1) + register.offset;
        }
    }

    /** Generic CPU32 ISA family does not imply MC68332 peripherals. */
    public static Profile cpu32Family() {
        return new Profile("CPU32", "CPU32", false, List.of(), List.of());
    }

    /** Device profile: must be explicitly selected or independently verified. */
    public static Profile mc68332() {
        List<Register> r = new ArrayList<>();
        String source = MC68332_MANUAL + " ; Appendix D, Table D-2";
        // MC68332UM (Motorola 1995), printed D-5 (physical PDF page 219):
        // the register diagram identifies EXOFF, FRZSW, FRZBM, SLVEN
        // and SHEN[1:0]. We interpret only masked bits from a complete
        // source-side literal, never reset state or executed hardware writes.
        List<BitField> simcrFields = List.of(
            new BitField("EXOFF",0x8000,"External clock output disable",
                null,"D-5 (PDF page 219)",false),
            new BitField("FRZSW",0x4000,"Freeze software watchdog and PIT counters",
                null,"D-5 (PDF page 219)",false),
            new BitField("FRZBM",0x2000,"Freeze bus monitor",
                null,"D-5 (PDF page 219)",false),
            new BitField("SLVEN",0x0800,"External IMB slave mode enable (factory test)",
                null,"D-5 (PDF page 219)",false),
            new BitField("SHEN",0x0300,"Show-cycle enable mode",
                null,"D-5 (PDF page 219)",false),
            new BitField("MM", MM_MASK,
                "0: internal modules at 0x7ff000-0x7fffff; 1: 0xfff000-0xffffff",
                null, "D-5/D-6 (PDF pages 219-220)", true),
            new BitField("SUPV", 0x0080,
                "Controls access to S/U-class SIM registers", null,
                "D-6 (PDF page 220)", false),
            new BitField("IARB", 0x000f, "SIM interrupt arbitration ID",
                0x000f, "D-6 (PDF page 220)", false));
        r.add(new Register("SIM", "SIMCR", 0x0a00, 16, simcrFields, source,
            "D-4/D-5/D-6 (PDF pages 218-220)", Access.SUPERVISOR,
            WritePolicy.READ_WRITE, null));
        // MC68332UM © Motorola 1995, Appendix D.2.3, printed D-6/D-7
        // (physical PDF pages 220/221). Only fields describing controllable
        // clock/sleep configuration are interpreted from a complete literal
        // write. SLIMP/SLOCK are hardware STATUS, not proof of their runtime
        // values from a source-side constant, and remain uninterpreted.
        // Reserved bits 6/5 also remain untyped. No reset state is inferred.
        List<BitField> syncrFields=List.of(
            new BitField("W",0x8000,"Frequency control: VCO base or x4",
                null,"D-6 (PDF page 220)",false),
            new BitField("X",0x4000,"VCO prescale selection",
                null,"D-6 (PDF page 220)",false),
            new BitField("Y",0x3f00,"Six-bit synthesizer feedback counter modulus",
                null,"D-6 (PDF page 220)",false),
            new BitField("EDIV",0x0080,"ECLK system-clock divider selection",
                null,"D-6 (PDF page 220)",false),
            new BitField("RSTEN",0x0004,"Loss of reference reset enable",
                null,"D-7 (PDF page 221)",false),
            new BitField("STSIM",0x0002,
                "SIM clock source control during low-power stop",
                null,"D-7 (PDF page 221)",false),
            new BitField("STEXT",0x0001,
                "External CLKOUT selection during low-power stop",
                null,"D-7 (PDF page 221)",false));
        r.add(new Register("SIM","SYNCR",0x0a04,16,syncrFields,
            source+" ; MC68332UM (Motorola 1995)",
            "D-4/D-6/D-7 (PDF pages 218-221)",
            Access.SUPERVISOR,WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","SIMTR",0x0a02,16,List.of(),source,
            "D-4 (PDF page 218)",Access.SUPERVISOR,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","SIMTRE",0x0a08,16,List.of(),source,
            "D-4 (PDF page 218)",Access.SUPERVISOR,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","TSTMSRA",0x0a30,16,List.of(),source,
            "D-4 (PDF page 218)",Access.SUPERVISOR,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","TSTMSRB",0x0a32,16,List.of(),source,
            "D-4 (PDF page 218)",Access.SUPERVISOR,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","TSTSC",0x0a34,16,List.of(),source,
            "D-4 (PDF page 218)",Access.SUPERVISOR,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","TSTRC",0x0a36,16,List.of(),source,
            "D-4 (PDF page 218)",Access.SUPERVISOR,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","CREG",0x0a38,16,List.of(),source,
            "D-4 (PDF page 218)",Access.SUPERVISOR,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","DREG",0x0a3a,16,List.of(),source,
            "D-4 (PDF page 218)",Access.CONFIGURABLE_SUPERVISOR_USER,
            WritePolicy.UNKNOWN,null));
        // Additional SIM register locations from MC68332UM Table D-2.
        // MC68332UM Motorola 1995, printed D-10 / physical PDF 224.
        // SYPCR is an EIGHT-BIT register; upper 15:8 of the pictured
        // longword are NOT USED. The manual says the register can be
        // written ONCE after power-on/reset; these are static source
        // candidates, not proof that the watchdog or monitor is enabled.
        List<BitField> sypcrFields=List.of(
            new BitField("SWE",0x80,"Software watchdog enable",
                null,"D-10 (PDF page 224)",true),
            new BitField("SWP",0x40,"Software watchdog prescale",
                null,"D-10 (PDF page 224)",true),
            new BitField("SWT",0x30,"Software watchdog timing bits 5:4",
                null,"D-10 (PDF page 224)",true),
            new BitField("HME",0x08,"Halt monitor enable",
                null,"D-10 (PDF page 224)",true),
            new BitField("BME",0x04,"External bus monitor enable",
                null,"D-10 (PDF page 224)",true),
            new BitField("BMT",0x03,"Bus monitor timing bits 1:0",
                null,"D-10 (PDF page 224)",true));
        // D-4/Table D-2 is the independently checked address citation.
        // D-10 is the separate diagram/description citation for fields.
        r.add(new Register("SIM","SYPCR",0x0a21,8,sypcrFields,
            source+" ; MC68332UM Motorola 1995 D.2.12 (PDF 224)",
            "D-4 (PDF page 218)",Access.SUPERVISOR,
            WritePolicy.WRITE_ONCE_AFTER_RESET,null));
        r.add(new Register("SIM","SWSR",0x0a27,8,List.of(),source,
            "D-4 (PDF page 218)",Access.SUPERVISOR,WritePolicy.UNKNOWN,null));
        // MC68332UM Motorola 1995 D.2.6--D.2.11, printed D-8/D-9,
        // physical PDF 222/223. These are source-side complete-byte field
        // interpretations only. They do not prove current pin levels,
        // active directions, bus-control assignment, IRQ assertion or MODCLK.
        List<BitField> peDataFields=new ArrayList<>();
        List<BitField> peDirectionFields=new ArrayList<>();
        List<BitField> peAssignmentFields=new ArrayList<>();
        String[] peControls={"SIZ1","SIZ0","AS","DS","RMC","AVEC","DSACK1","DSACK0"};
        List<BitField> pfDataFields=new ArrayList<>();
        List<BitField> pfDirectionFields=new ArrayList<>();
        List<BitField> pfAssignmentFields=new ArrayList<>();
        String[] pfControls={"IRQ7","IRQ6","IRQ5","IRQ4","IRQ3","IRQ2","IRQ1","MODCLK"};
        for(int bit=7;bit>=0;bit--){
            int mask=1<<bit;
            peDataFields.add(new BitField("PE"+bit,mask,
                "Port E data-latch bit "+bit,null,"D-8 (PDF page 222)",false));
            peDirectionFields.add(new BitField("DDE"+bit,mask,
                "Port E direction bit "+bit+": 1=output, 0=input",
                null,"D-8 (PDF page 222)",false));
            peAssignmentFields.add(new BitField("PEPA"+bit,mask,
                "Port E assignment bit "+bit+": 1="+peControls[7-bit]+
                    ", 0=PE"+bit+" I/O",
                null,"D-8 (PDF page 222)",false));
            pfDataFields.add(new BitField("PF"+bit,mask,
                "Port F data-latch bit "+bit,null,"D-9 (PDF page 223)",false));
            pfDirectionFields.add(new BitField("DDF"+bit,mask,
                "Port F direction bit "+bit+": 1=output, 0=input",
                null,"D-9 (PDF page 223)",false));
            pfAssignmentFields.add(new BitField("PFPA"+bit,mask,
                "Port F assignment bit "+bit+": 1="+pfControls[7-bit]+
                    ", 0=PF"+bit+" I/O",
                null,"D-9 (PDF page 223)",false));
        }
        String portSource=source+" ; MC68332UM Motorola 1995 D.2.6-D.2.11";
        r.add(new Register("SIM","PORTE0",0x0a11,8,peDataFields,portSource,
            "D-4 (PDF page 218)",Access.CONFIGURABLE_SUPERVISOR_USER,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","PORTE1",0x0a13,8,peDataFields,portSource,
            "D-4 (PDF page 218)",Access.CONFIGURABLE_SUPERVISOR_USER,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","DDRE",0x0a15,8,peDirectionFields,portSource,
            "D-4 (PDF page 218)",Access.CONFIGURABLE_SUPERVISOR_USER,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","PEPAR",0x0a17,8,peAssignmentFields,portSource,
            "D-4 (PDF page 218)",Access.SUPERVISOR,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","PORTF0",0x0a19,8,pfDataFields,portSource,
            "D-4 (PDF page 218)",Access.CONFIGURABLE_SUPERVISOR_USER,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","PORTF1",0x0a1b,8,pfDataFields,portSource,
            "D-4 (PDF page 218)",Access.CONFIGURABLE_SUPERVISOR_USER,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","DDRF",0x0a1d,8,pfDirectionFields,portSource,
            "D-4 (PDF page 218)",Access.CONFIGURABLE_SUPERVISOR_USER,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","PFPAR",0x0a1f,8,pfAssignmentFields,portSource,
            "D-4 (PDF page 218)",Access.SUPERVISOR,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","PORTC",0x0a41,8,List.of(),source,
            "D-4 (PDF page 218)",Access.CONFIGURABLE_SUPERVISOR_USER,
            WritePolicy.UNKNOWN,null));
        // The upper byte of $YFFA06 is reserved; RSR is a single byte at +7.
        // MC68332UM Motorola 1995 D.2.4, printed D-7 / physical PDF 221.
        // These are reset-cause STATUS bits. A static observed byte is not
        // evidence of the MCU's current or prior reset cause, and writes have
        // no effect. Bit 3 is fixed/reserved in the diagram and stays untyped.
        List<BitField> rsrFields=List.of(
            new BitField("EXT",0x80,"External reset cause status",
                null,"D-7 (PDF page 221)",false),
            new BitField("POW",0x40,"Power-up reset cause status",
                null,"D-7 (PDF page 221)",false),
            new BitField("SW",0x20,"Software-watchdog reset cause status",
                null,"D-7 (PDF page 221)",false),
            new BitField("HLT",0x10,"Halt-monitor reset cause status",
                null,"D-7 (PDF page 221)",false),
            new BitField("LOC",0x04,"Loss-of-clock reset cause status",
                null,"D-7 (PDF page 221)",false),
            new BitField("SYS",0x02,"RESET-instruction reset cause status",
                null,"D-7 (PDF page 221)",false),
            new BitField("TST",0x01,"Test-submodule reset cause status",
                null,"D-7 (PDF page 221)",false));
        r.add(new Register("SIM", "RSR", 0x0a07, 8, rsrFields,
            source+" ; RSR description D-7 (physical PDF 221); "+
                "MC68332UM Motorola 1995 D.2.4",
            "D-4 (PDF page 218)", Access.SUPERVISOR,
            WritePolicy.READ_ONLY, null));
        // Motorola 1995 MC68332UM, D.2.13/D.2.14, printed D-11,
        // physical PDF 225. PICR[15:11] unimplemented, PITR[15:9]
        // not used. Complete 16-bit literal only; PICR PIV does NOT
        // prove interrupt enablement and PITR does NOT prove active timer.
        List<BitField> picrFields=List.of(
            new BitField("PIRQL",0x0700,"Periodic interrupt request level",
                null,"D-11 (PDF page 225)",false),
            new BitField("PIV",0x00ff,"Periodic interrupt vector number",
                null,"D-11 (PDF page 225)",false));
        List<BitField> pitrFields=List.of(
            new BitField("PTP",0x0100,"Periodic interrupt timer prescaler",
                null,"D-11 (PDF page 225)",false),
            new BitField("PITM",0x00ff,"Periodic interrupt timer modulus",
                null,"D-11 (PDF page 225)",false));
        r.add(new Register("SIM", "PICR", 0x0a22, 16, picrFields,
            source+" ; MC68332UM Motorola 1995 D.2.13 (PDF 225)",
            "D-4 (PDF page 218)", Access.SUPERVISOR,
            WritePolicy.READ_WRITE, null));
        r.add(new Register("SIM", "PITR", 0x0a24, 16, pitrFields,
            source+" ; MC68332UM Motorola 1995 D.2.14 (PDF 225)",
            "D-4 (PDF page 218)", Access.SUPERVISOR,
            WritePolicy.READ_WRITE, null));
        r.add(new Register("SIM","CSPAR0",0x0a44,16,List.of(),source,
            "D-4 (PDF page 218)",Access.SUPERVISOR,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","CSPAR1",0x0a46,16,List.of(),source,
            "D-4 (PDF page 218)",Access.SUPERVISOR,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","CSBARBT",0x0a48,16,List.of(),source,
            "D-4 (PDF page 218)",Access.SUPERVISOR,
            WritePolicy.UNKNOWN,null));
        r.add(new Register("SIM","CSORBT",0x0a4a,16,List.of(),source,
            "D-4 (PDF page 218)",Access.SUPERVISOR,
            WritePolicy.UNKNOWN,null));
        // Exact printed/physical folios of the official NXP-hosted
        // MC68332UM (Motorola 1995) Table D-2 continuation:
        // D-4 / PDF 218 ends at CSBAR4 ($YFFA5C);
        // D-5 / PDF 219 begins at CSOR4 ($YFFA5E).
        // These are source-page CLAIMS, not an authenticated local PDF copy
        // or evidence of hardware chip-select activation/WRITE acceptance.
        final String simD4="D-4 (PDF page 218)";
        final String simD5="D-5 (PDF page 219)";
        final String csSource=source+" ; MC68332UM Motorola 1995";
        for (int cs = 0; cs <= 10; cs++) {
            int offset = 0x0a4c + cs * 4;
            r.add(new Register("SIM", "CSBAR" + cs, offset, 16,
                List.of(),csSource,cs<=4?simD4:simD5,
                Access.SUPERVISOR,WritePolicy.UNKNOWN,null));
            r.add(new Register("SIM", "CSOR" + cs, offset + 2, 16,
                List.of(),csSource,cs<=3?simD4:simD5,
                Access.SUPERVISOR,WritePolicy.UNKNOWN,null));
        }
        // Distinct internal modules; these register-address entries are
        // MC68332-only hypotheses and are NOT CPU32 family-wide guarantees.
        // MC68332UM Motorola 1995: D-16/Table D-3 and D-18/Table D-4.
        // Source-class metadata only: no inferred reset, write policy,
        // queue contents, selected MM or actual access privilege.
        String tpSource=MC68332_MANUAL+" ; Appendix D, Table D-3";
        String qsmSource=MC68332_MANUAL+" ; Appendix D, Table D-4";
        String tpPage="D-16 (PDF page 230)";
        String qsmPage="D-18 (PDF page 232)";
        Access sup=Access.SUPERVISOR;
        Access configurable=Access.CONFIGURABLE_SUPERVISOR_USER;
        String[] tpNames={"TRAMMCR","TRAMTST","TRAMBAR"};
        for(int i=0;i<tpNames.length;i++)
            r.add(new Register("TPURAM",tpNames[i],0x0b00+2*i,
                16,List.of(),tpSource,tpPage,sup,WritePolicy.UNKNOWN,null));
        r.add(new Register("QSM","QSMCR",0x0c00,16,List.of(),
            qsmSource,qsmPage,sup,WritePolicy.UNKNOWN,null));
        r.add(new Register("QSM","QTEST",0x0c02,16,List.of(),
            qsmSource,qsmPage,sup,WritePolicy.UNKNOWN,null));
        r.add(new Register("QSM","QILR",0x0c04,8,List.of(),
            qsmSource,qsmPage,sup,WritePolicy.UNKNOWN,null));
        r.add(new Register("QSM","QIVR",0x0c05,8,List.of(),
            qsmSource,qsmPage,sup,WritePolicy.UNKNOWN,null));
        String[] sci={"SCCR0","SCCR1","SCSR","SCDR"};
        for(int i=0;i<sci.length;i++)
            r.add(new Register("QSM",sci[i],0x0c08+2*i,16,List.of(),
                qsmSource,qsmPage,configurable,WritePolicy.UNKNOWN,null));
        String[] spi={"PORTQS","PQSPAR","DDRQS","SPCR0","SPCR1","SPCR2","SPCR3","SPSR"};
        int[] offsets={0x15,0x16,0x17,0x18,0x1a,0x1c,0x1e,0x1f};
        int[] widths={8,8,8,16,16,16,8,8};
        for(int i=0;i<spi.length;i++)
            r.add(new Register("QSM",spi[i],0x0c00+offsets[i],widths[i],List.of(),
                qsmSource,qsmPage,configurable,WritePolicy.UNKNOWN,null));
        // D-18: RR and TR each contain 16 words, CR contains 16 bytes.
        for(int i=0;i<16;i++){
            r.add(new Register("QSM","RR"+i,0x0d00+2*i,16,List.of(),
                qsmSource,qsmPage,configurable,WritePolicy.UNKNOWN,null));
            r.add(new Register("QSM","TR"+i,0x0d20+2*i,16,List.of(),
                qsmSource,qsmPage,configurable,WritePolicy.UNKNOWN,null));
            r.add(new Register("QSM","CR"+i,0x0d40+i,8,List.of(),
                qsmSource,qsmPage,configurable,WritePolicy.UNKNOWN,null));
        }
        // MC68332UM Motorola 1995, Table D-5 / D-30 (PDF 244).
        String tpuSource=MC68332_MANUAL+" ; Appendix D, Table D-5";
        String tpuPage="D-30 (PDF page 244)";
        r.add(new Register("TPU","TPUMCR",0x0e00,16,List.of(),
            tpuSource,tpuPage,sup,WritePolicy.UNKNOWN,null));
        r.add(new Register("TPU","DSSR",0x0e06,16,List.of(),
            tpuSource,tpuPage,sup,WritePolicy.UNKNOWN,null));
        r.add(new Register("TPU","TICR",0x0e08,16,List.of(),
            tpuSource,tpuPage,sup,WritePolicy.UNKNOWN,null));
        String[] tpuNames={"TCR","DSCR","CIER","CFSR0","CFSR1","CFSR2",
            "CFSR3","HSQR0","HSQR1","HSRR0","HSRR1","CPR0","CPR1","CISR",
            "LR","SGLR","DCNR"};
        int[] tpuOffsets={0x02,0x04,0x0a,0x0c,0x0e,0x10,
            0x12,0x14,0x16,0x18,0x1a,0x1c,0x1e,0x20,
            0x22,0x24,0x26};
        for(int i=0;i<tpuNames.length;i++)
            r.add(new Register("TPU",tpuNames[i],0x0e00+tpuOffsets[i],16,
                List.of(),tpuSource,tpuPage,
                tpuOffsets[i]>=0x14 && tpuOffsets[i]<=0x1a?configurable:sup,
                WritePolicy.UNKNOWN,null));
        // Table D-6 / D-37 (PDF 251) lists the 100 normally used words.
        // Section 7.2.6 (PDF 157) describes 128 physical RAM words.
        // Do not infer nonexistent RAM from the 28 unassigned table cells.
        // Table D-6 has no per-word privilege column.
        String parameterSource=MC68332_MANUAL+" ; Appendix D, Table D-6";
        for(int ch=0;ch<16;ch++)
            for(int param=0;param<(ch<14?6:8);param++)
                r.add(new Register("TPU","TPU_CH"+ch+"_P"+param,
                    0x0f00+ch*16+param*2,16,List.of(),parameterSource,
                    "D-37 (PDF page 251)",Access.UNKNOWN,WritePolicy.UNKNOWN,null));
        List<ModuleRegion> modules = List.of(
            module("SIM", "SIM_REGISTERS_MM1", 0x0a00, 128),
            module("TPURAM", "TPURAM_CONTROL_MM1", 0x0b00, 64),
            module("QSM", "QSM_MM1", 0x0c00, 512),
            module("TPU", "TPU_MM1", 0x0e00, 512));
        return new Profile("MC68332", "CPU32", true, r, modules);
    }

    private static ModuleRegion module(String id, String name, int offset, int size) {
        return new ModuleRegion(id, name, offset, size,
            MC68332_MANUAL + " ; Appendix D, Table D-1, printed D-1 (PDF page 215)");
    }

    private static Register reg(String module, String name, int offset,
            int widthBits, String source) {
        return new Register(module, name, offset, widthBits, List.of(), source,
            module.equals("SIM") ? "D-4/D-5 (PDF pages 218-219)" :
            "Appendix D (page to be verified)", module.equals("SIM") ?
            Access.SUPERVISOR : Access.UNKNOWN, WritePolicy.UNKNOWN, null);
    }

    public static Profile select(String id) {
        if ("CPU32".equalsIgnoreCase(id)) return cpu32Family();
        if ("MC68332".equalsIgnoreCase(id)) return mc68332();
        throw new IllegalArgumentException("Unknown profile: " + id +
            "; do not silently substitute another chip");
    }

    /**
     * Decode a CSBAR *potential* 24-bit address window. It may be inactive:
     * actual assertion requires the corresponding CSPAR and CSOR settings,
     * address/function-code matching and the current execution phase.
     */
    public static final class CsbarWindow {
        public final long base;
        public final long size;
        public final long endInclusive;

        private CsbarWindow(long base, long size) {
            this.base = base;
            this.size = size;
            this.endInclusive = base + size - 1;
        }
    }

    public static CsbarWindow decodeCsbar(int value) {
        long[] sizes = { 2048, 8192, 16384, 65536, 131072, 262144, 524288, 1048576 };
        long size = sizes[value & 7];
        long address = ((long) (value & 0xfff8)) << 8;
        long alignedBase = address & ~(size - 1);
        return new CsbarWindow(alignedBase, size);
    }
}
