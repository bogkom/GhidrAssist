package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Pure, model-scoped interpretation of *complete* observed register words.
 * No Ghidra writes, no execution trace, no hardware state inference.
 * Only source-paginated bitfields from the explicitly selected profile
 * may be decoded. Unspecified bits are never assigned invented meanings.
 */
public final class HardwareBitfieldDecoder {
    private HardwareBitfieldDecoder() {}

    // A numeric citation is a claim only; the manual bytes and edition
    // remain unverified. Use the SAME strict validation as profile preview.
    static boolean hasConcretePdfPageClaim(String page) {
        return ManualPdfPageClaim.hasSingleConsistentClaim(page);
    }

    public enum Status {
        DECODED, DEVICE_NOT_SELECTED, REGISTER_UNKNOWN, VALUE_UNKNOWN,
        WIDTH_MISMATCH, VALUE_OUT_OF_RANGE, NO_SOURCED_FIELDS
    }

    public static final class FieldEvidence {
        private final String name;
        private final int mask;
        private final int value;
        private final String sourcePage;
        private final boolean writeOnceAfterReset;

        private FieldEvidence(String name,int mask,int value,String sourcePage,
                boolean writeOnceAfterReset) {
            if(name==null || !name.matches("[A-Za-z][A-Za-z0-9_]{0,63}") ||
                    mask==0 || value<0 ||
                    (Integer.toUnsignedLong(value) &
                        ~Integer.toUnsignedLong(
                            mask >>> Integer.numberOfTrailingZeros(mask)))!=0 ||
                    !hasConcretePdfPageClaim(sourcePage))
                throw new IllegalArgumentException(
                    "Invalid or unsourced bitfield evidence");
            this.name=name;
            this.mask=mask;
            this.value=value;
            this.sourcePage=sourcePage;
            this.writeOnceAfterReset=writeOnceAfterReset;
        }

        public String name(){ return name; }
        public int mask(){ return mask; }
        public int value(){ return value; }
        public String sourcePage(){ return sourcePage; }
        public boolean writeOnceAfterReset(){ return writeOnceAfterReset; }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof FieldEvidence field))return false;
            return mask==field.mask && value==field.value &&
                writeOnceAfterReset==field.writeOnceAfterReset &&
                name.equals(field.name) && sourcePage.equals(field.sourcePage);
        }

        @Override public int hashCode() {
            return java.util.Objects.hash(name,mask,value,sourcePage,
                writeOnceAfterReset);
        }

        @Override public String toString() {
            return "FieldEvidence[name="+name+", mask="+mask+
                ", value="+value+", sourcePage="+sourcePage+
                ", writeOnceAfterReset="+writeOnceAfterReset+"]";
        }
    }

    public static final class Result {
        private final Status status;
        private final String profile;
        private final String register;
        private final Integer observedWord;
        private final int widthBits;
        private final List<FieldEvidence> fields;
        private final long unspecifiedMask;

        private Result(Status status,String profile,String register,
                Integer observedWord,int widthBits,List<FieldEvidence> fields,
                long unspecifiedMask) {
            if(status==null || profile==null || register==null || fields==null ||
                    fields.stream().anyMatch(java.util.Objects::isNull))
                throw new IllegalArgumentException("Incomplete bitfield result");
            if(status==Status.DECODED) {
                if((widthBits!=8 && widthBits!=16 && widthBits!=32) ||
                        profile.isBlank() || register.isBlank() ||
                        observedWord==null || fields.isEmpty())
                    throw new IllegalArgumentException(
                        "Decoded fields require a complete register word");
                long whole=(1L<<widthBits)-1;
                long observed=Integer.toUnsignedLong(observedWord);
                if((observed & ~whole)!=0)
                    throw new IllegalArgumentException(
                        "Decoded word is outside the claimed register width");
                long documented=0;
                java.util.Set<String> names=new java.util.HashSet<>();
                for(FieldEvidence field:fields) {
                    long mask=Integer.toUnsignedLong(field.mask());
                    if((mask & ~whole)!=0 || (mask & documented)!=0 ||
                            !names.add(field.name().toUpperCase(Locale.ROOT)) ||
                            field.value()!=
                                ((observedWord & field.mask()) >>>
                                    Integer.numberOfTrailingZeros(field.mask())))
                        throw new IllegalArgumentException(
                            "Contradictory bitfield mask/value/source inventory");
                    documented|=mask;
                }
                if(unspecifiedMask!=(whole & ~documented))
                    throw new IllegalArgumentException(
                        "Undocumented bits were silently claimed or dropped");
            }else if(!fields.isEmpty() || unspecifiedMask!=0) {
                throw new IllegalArgumentException(
                    "Undecoded result cannot publish interpreted fields");
            }
            this.status=status;
            this.profile=profile;
            this.register=register;
            this.observedWord=observedWord;
            this.widthBits=widthBits;
            this.fields=List.copyOf(fields);
            this.unspecifiedMask=unspecifiedMask;
        }

        public Status status(){ return status; }
        public String profile(){ return profile; }
        public String register(){ return register; }
        public Integer observedWord(){ return observedWord; }
        public int widthBits(){ return widthBits; }
        public List<FieldEvidence> fields(){ return fields; }
        public long unspecifiedMask(){ return unspecifiedMask; }

        /** Safe, bounded, single-line Markdown detail for a *static* code site. */
        public String summary() {
            if (status != Status.DECODED) {
                return "bitfield decode " + status + " (no hardware state inferred)";
            }
            StringBuilder b = new StringBuilder("source-page-claimed " + profile + " fields [");
            for (int i = 0; i < fields.size(); i++) {
                FieldEvidence f = fields.get(i);
                if (i > 0) b.append("; ");
                int shiftedMask = f.mask() >>> Integer.numberOfTrailingZeros(f.mask());
                b.append(f.name()).append("=")
                    .append(shiftedMask == 1
                        ? Integer.toString(f.value())
                        : "0x" + Integer.toHexString(f.value()).toUpperCase(Locale.ROOT))
                    .append(" (mask ")
                    .append(hex(Integer.toUnsignedLong(f.mask()), widthBits))
                    .append("; ").append(f.sourcePage());
                if (f.writeOnceAfterReset()) b.append("; write-once after reset");
                b.append(")");
            }
            b.append("]; other bits UNINTERPRETED (mask ")
                .append(hex(unspecifiedMask, widthBits))
                .append("); static constant only, PDF edition/page claim UNVERIFIED, "+
                    "not proven hardware state or write order");
            if(register.equals("SYPCR"))
                b.append("; SYPCR write-once register; watchdog enablement "+
                    "and first accepted write NOT PROVEN");
            if(register.equals("PICR") || register.equals("PITR"))
                b.append("; no active interrupt, vector, timer, ISR "+
                    "or actual period established");
            if(register.equals("RSR"))
                b.append("; reset-cause STATUS only; a static byte does not "+
                    "establish the MCU's current or previous reset cause; "+
                    "writes have no effect");
            if(register.equals("PORTE0") || register.equals("PORTE1") ||
                    register.equals("PORTF0") || register.equals("PORTF1"))
                b.append("; static data-latch candidate only; physical pin "+
                    "logic depends on pin direction and is NOT established");
            if(register.equals("DDRE") || register.equals("DDRF"))
                b.append("; static direction-bit candidate only; active pin "+
                    "direction and external electrical state are NOT established");
            if(register.equals("PEPAR") || register.equals("PFPAR"))
                b.append("; static pin-assignment candidate only; no active "+
                    "bus-control, IRQ or MODCLK signal is established");
            return b.toString();
        }
        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Result result))return false;
            return widthBits==result.widthBits &&
                unspecifiedMask==result.unspecifiedMask &&
                status==result.status &&
                profile.equals(result.profile) &&
                register.equals(result.register) &&
                java.util.Objects.equals(observedWord,result.observedWord) &&
                fields.equals(result.fields);
        }

        @Override public int hashCode() {
            return java.util.Objects.hash(status,profile,register,observedWord,
                widthBits,fields,unspecifiedMask);
        }

        @Override public String toString() {
            return "Result[status="+status+", profile="+profile+
                ", register="+register+", observedWord="+observedWord+
                ", widthBits="+widthBits+", fields="+fields+
                ", unspecifiedMask="+unspecifiedMask+"]";
        }
    }

    /**
     * @param widthBits actual width of a complete literal register write;
     *                  caller must reject partial/merged/unknown writes.
     * A generic CPU32 ISA profile must never inherit MC68332 bit meanings.
     */
    public static Result decode(HardwareProfiles.Profile profile, String registerName,
            Integer observedWord, int widthBits) {
        String name = registerName == null ? "" :
            registerName.toUpperCase(Locale.ROOT);
        String id = profile == null ? "UNKNOWN" : profile.id;
        if (profile == null || !profile.concreteDevice)
            return result(Status.DEVICE_NOT_SELECTED,id,name,observedWord,widthBits);
        HardwareProfiles.Register reg = profile.register(name);
        if (reg == null)
            return result(Status.REGISTER_UNKNOWN,id,name,observedWord,widthBits);
        if (widthBits != reg.widthBits)
            return result(Status.WIDTH_MISMATCH,id,name,observedWord,widthBits);
        if (observedWord == null)
            return result(Status.VALUE_UNKNOWN,id,name,null,widthBits);
        long fullMask = (1L << widthBits) - 1;
        long unsigned = Integer.toUnsignedLong(observedWord);
        if ((unsigned & ~fullMask) != 0)
            return result(Status.VALUE_OUT_OF_RANGE,id,name,observedWord,widthBits);
        List<FieldEvidence> evidence = new ArrayList<>();
        long documented = 0;
        for (HardwareProfiles.BitField f : reg.fields) {
            // Require a numeric page-claim label, not independent PDF proof.
            if (!hasConcretePdfPageClaim(f.sourcePage))
                continue;
            int shift = Integer.numberOfTrailingZeros(f.mask);
            int value = (observedWord & f.mask) >>> shift;
            evidence.add(new FieldEvidence(f.name,f.mask,value,
                f.sourcePage,f.writeOnceAfterReset));
            documented |= Integer.toUnsignedLong(f.mask);
        }
        if (evidence.isEmpty())
            return result(Status.NO_SOURCED_FIELDS,id,name,observedWord,widthBits);
        return new Result(Status.DECODED,id,name,observedWord,widthBits,
            evidence, fullMask & ~documented);
    }

    private static Result result(Status status,String profile,String name,
            Integer value,int widthBits) {
        return new Result(status,profile,name,value,widthBits,List.of(),0);
    }

    private static String hex(long value,int bits) {
        return String.format(Locale.ROOT,"0x%0" + (bits / 4) + "X",value);
    }
}
