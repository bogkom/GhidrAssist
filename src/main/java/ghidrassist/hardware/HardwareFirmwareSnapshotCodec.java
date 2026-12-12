package ghidrassist.hardware;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Versioned, deterministic transport for detached GA-14 firmware evidence.
 *
 * <p>The trailing SHA-256 detects accidental or unacknowledged byte changes.
 * It is not a signature and does not authenticate the producer, firmware,
 * Ghidra project, or hardware state. Decoding re-applies every Snapshot
 * invariant and requires one canonical representation before comparison.</p>
 */
public final class HardwareFirmwareSnapshotCodec {
    private HardwareFirmwareSnapshotCodec() {}

    public static final int VERSION=2;
    public static final int LEGACY_VERSION=1;
    public static final int MAX_FILE_BYTES=32*1024*1024;
    public static final String PORTABLE_PROGRAM_ID="portable-detached-evidence";
    private static final int MAX_LINE_CHARS=4096;
    private static final String CHECKSUM="CHECKSUM\t";

    public static String encode(HardwareFirmwareComparison.Snapshot snapshot) {
        return encodeVersion(snapshot,VERSION);
    }

    private static String encodeVersion(HardwareFirmwareComparison.Snapshot snapshot,
            int version) {
        if(snapshot==null)throw new IllegalArgumentException("Missing firmware snapshot");
        if(version!=LEGACY_VERSION && version!=VERSION)
            throw new IllegalArgumentException("Unsupported firmware snapshot version");
        String programId=version==LEGACY_VERSION?
            snapshot.programPath():PORTABLE_PROGRAM_ID;
        StringBuilder out=new StringBuilder();
        out.append(magic(version)).append('\n');
        out.append("META")
            .append('\t').append(text(programId))
            .append('\t').append(snapshot.executableSha256())
            .append('\t').append(text(snapshot.language()))
            .append('\t').append(snapshot.profile())
            .append('\t').append(snapshot.modificationNumber())
            .append('\t').append(bit(snapshot.registerInventoryComplete()))
            .append('\t').append(snapshot.omittedRegisterObservations())
            .append('\t').append(bit(snapshot.vbrInventoryComplete()))
            .append('\t').append(snapshot.omittedVbrObservations())
            .append('\t').append(bit(snapshot.chipSelectInventoryComplete()))
            .append('\t').append(snapshot.omittedChipSelectContexts())
            .append('\t').append(snapshot.registers().size())
            .append('\t').append(snapshot.vbr().size())
            .append('\t').append(snapshot.chipSelectContexts().size())
            .append('\n');
        for(var observation:snapshot.registers()) {
            out.append("REG")
                .append('\t').append(hex(observation.function()))
                .append('\t').append(hex(observation.pc()))
                .append('\t').append(text(observation.register()))
                .append('\t').append(hex(observation.address()))
                .append('\t').append(observation.literalWord()==null?"-":
                    Integer.toUnsignedString(observation.literalWord(),16))
                .append('\t').append(bit(observation.write()))
                .append('\t').append(bit(observation.uncertain()))
                .append('\n');
        }
        for(var observation:snapshot.vbr()) {
            out.append("VBR")
                .append('\t').append(hex(observation.function()))
                .append('\t').append(hex(observation.pc()))
                .append('\t').append(observation.tableBase()==null?"-":
                    hex(observation.tableBase()))
                .append('\t').append(bit(observation.uncertain()))
                .append('\n');
        }
        for(var context:snapshot.chipSelectContexts()) {
            out.append("CS")
                .append('\t').append(hex(context.function()))
                .append('\t').append(hex(context.pc()))
                .append('\t').append(hex(context.simBase()))
                .append('\t').append(context.candidateContexts())
                .append('\t').append(bit(context.uncertain()))
                .append('\t').append(words(context.words()))
                .append('\n');
        }
        String payload=out.toString();
        String encoded=payload+CHECKSUM+sha256(payload)+"\n";
        if(encoded.length()>MAX_FILE_BYTES)
            throw new IllegalArgumentException(
                "Firmware snapshot exceeds 32 MiB transport bound");
        for(String line:encoded.split("\\n",-1))
            if(line.length()>MAX_LINE_CHARS)
                throw new IllegalArgumentException(
                    "Firmware snapshot line exceeds transport bound");
        return encoded;
    }

    static void requirePrivacyPreservingFileVersion(String encoded) {
        requireTransport(encoded);
        int newline=encoded.indexOf('\n');
        if(newline<=0 || !magic(VERSION).equals(encoded.substring(0,newline)))
            throw new IllegalArgumentException(
                "Offline .ghfs FileIO requires privacy-preserving v2; "+
                "legacy v1 must be decoded only by trusted migration code and re-exported");
    }

    static HardwareFirmwareComparison.Snapshot decode(String encoded) {
        requireTransport(encoded);
        int checksumStart=encoded.lastIndexOf('\n',encoded.length()-2)+1;
        if(checksumStart<=0)
            throw new IllegalArgumentException("Firmware snapshot checksum line missing");
        String checksumLine=encoded.substring(checksumStart,encoded.length()-1);
        if(!checksumLine.matches("CHECKSUM\\t[0-9a-f]{64}"))
            throw new IllegalArgumentException("Invalid firmware snapshot checksum record");
        String payload=encoded.substring(0,checksumStart);
        String expected=checksumLine.substring(CHECKSUM.length());
        if(!constantTimeHexEquals(expected,sha256(payload)))
            throw new IllegalArgumentException("Firmware snapshot checksum mismatch");

        String[] lines=payload.split("\\n",-1);
        if(lines.length<3 || !lines[lines.length-1].isEmpty())
            throw new IllegalArgumentException("Unsupported firmware snapshot format/version");
        int version;
        if(magic(VERSION).equals(lines[0]))version=VERSION;
        else if(magic(LEGACY_VERSION).equals(lines[0]))version=LEGACY_VERSION;
        else throw new IllegalArgumentException(
            "Unsupported firmware snapshot format/version");
        String[] meta=fields(lines[1],15,"META");
        if(!"META".equals(meta[0]))
            throw new IllegalArgumentException("Firmware snapshot metadata missing");
        String programPath=untext(meta[1]);
        if(version==VERSION && !PORTABLE_PROGRAM_ID.equals(programPath))
            throw new IllegalArgumentException(
                "Portable v2 snapshot contains non-redacted Program identity");
        String executableSha=meta[2];
        String language=untext(meta[3]);
        String profile=meta[4];
        long modification=parseDecimalLong(meta[5],"modification number");
        boolean registerComplete=parseBit(meta[6],"register completeness");
        long omittedRegisters=parseDecimalLong(meta[7],"omitted register count");
        boolean vbrComplete=parseBit(meta[8],"VBR completeness");
        long omittedVbr=parseDecimalLong(meta[9],"omitted VBR count");
        boolean csComplete=parseBit(meta[10],"chip-select completeness");
        long omittedCs=parseDecimalLong(meta[11],"omitted chip-select count");
        int registerCount=parseCount(meta[12],
            HardwareFirmwareComparison.MAX_REGISTER_OBSERVATIONS,"register count");
        int vbrCount=parseCount(meta[13],
            HardwareFirmwareComparison.MAX_VBR_OBSERVATIONS,"VBR count");
        int csCount=parseCount(meta[14],
            HardwareChipSelectSourceEvidence.MAX_SOURCES,"chip-select count");

        int cursor=2;
        ArrayList<HardwareFirmwareComparison.RegisterObservation> registers=
            new ArrayList<>(registerCount);
        for(int i=0;i<registerCount;i++) {
            if(cursor>=lines.length-1)
                throw new IllegalArgumentException("Firmware snapshot register rows truncated");
            String[] f=fields(lines[cursor++],8,"REG");
            registers.add(new HardwareFirmwareComparison.RegisterObservation(
                parseHexLong(f[1],"register function"),
                parseHexLong(f[2],"register PC"),
                untext(f[3]),
                parseHexLong(f[4],"register address"),
                "-".equals(f[5])?null:parseHexInt(f[5],"register literal"),
                parseBit(f[6],"register write"),
                parseBit(f[7],"register uncertainty")));
        }

        ArrayList<HardwareFirmwareComparison.VbrObservation> vbr=
            new ArrayList<>(vbrCount);
        for(int i=0;i<vbrCount;i++) {
            if(cursor>=lines.length-1)
                throw new IllegalArgumentException("Firmware snapshot VBR rows truncated");
            String[] f=fields(lines[cursor++],5,"VBR");
            vbr.add(new HardwareFirmwareComparison.VbrObservation(
                parseHexLong(f[1],"VBR function"),
                parseHexLong(f[2],"VBR PC"),
                "-".equals(f[3])?null:parseHexLong(f[3],"VBR base"),
                parseBit(f[4],"VBR uncertainty")));
        }

        ArrayList<HardwareFirmwareComparison.ChipSelectContext> chipSelect=
            new ArrayList<>(csCount);
        for(int i=0;i<csCount;i++) {
            if(cursor>=lines.length-1)
                throw new IllegalArgumentException("Firmware snapshot chip-select rows truncated");
            String[] f=fields(lines[cursor++],7,"CS");
            chipSelect.add(new HardwareFirmwareComparison.ChipSelectContext(
                parseHexLong(f[1],"chip-select function"),
                parseHexLong(f[2],"chip-select PC"),
                parseHexLong(f[3],"SIM base"),
                parseWords(f[6]),
                parseCount(f[4],ChipSelectTable.MAX_CONTEXT_SNAPSHOTS,
                    "candidate context count"),
                parseBit(f[5],"chip-select uncertainty")));
        }
        if(cursor!=lines.length-1)
            throw new IllegalArgumentException("Unexpected firmware snapshot records");

        HardwareFirmwareComparison.Snapshot snapshot=
            HardwareFirmwareComparison.snapshot(
                programPath,executableSha,language,profile,modification,
                registers,registerComplete,omittedRegisters,
                vbr,vbrComplete,omittedVbr,
                chipSelect,csComplete,omittedCs);
        if(!encodeVersion(snapshot,version).equals(encoded))
            throw new IllegalArgumentException(
                "Firmware snapshot is valid-looking but non-canonical");
        return snapshot;
    }

    private static String magic(int version) {
        return "GHIDRASSIST-HARDWARE-FIRMWARE-SNAPSHOT\t"+version;
    }

    private static void requireTransport(String encoded) {
        if(encoded==null || encoded.isEmpty() || encoded.length()>MAX_FILE_BYTES)
            throw new IllegalArgumentException("Firmware snapshot missing or exceeds 32 MiB");
        if(encoded.charAt(encoded.length()-1)!='\n')
            throw new IllegalArgumentException("Firmware snapshot must end with newline");
        int line=0;
        for(int i=0;i<encoded.length();i++) {
            char c=encoded.charAt(i);
            if(c=='\r' || c=='\0' || c>0x7f)
                throw new IllegalArgumentException("Firmware snapshot contains non-canonical bytes");
            if(c=='\n')line=0;
            else if(++line>MAX_LINE_CHARS)
                throw new IllegalArgumentException("Firmware snapshot line exceeds transport bound");
        }
    }

    private static String[] fields(String line,int count,String kind) {
        String[] f=line.split("\\t",-1);
        if(f.length!=count || !kind.equals(f[0]))
            throw new IllegalArgumentException("Invalid "+kind+" firmware snapshot row");
        return f;
    }

    private static String words(Map<String,Integer> input) {
        if(input.isEmpty())return "-";
        StringBuilder b=new StringBuilder();
        for(var e:new TreeMap<>(input).entrySet()) {
            if(b.length()>0)b.append(',');
            b.append(e.getKey()).append('=')
                .append(Integer.toUnsignedString(e.getValue(),16));
        }
        return b.toString();
    }

    private static Map<String,Integer> parseWords(String token) {
        TreeMap<String,Integer> result=new TreeMap<>();
        if("-".equals(token))return result;
        if(token.isEmpty())throw new IllegalArgumentException("Empty chip-select word set");
        for(String pair:token.split(",",-1)) {
            int separator=pair.indexOf('=');
            if(separator<=0 || separator!=pair.lastIndexOf('='))
                throw new IllegalArgumentException("Invalid chip-select word entry");
            String name=pair.substring(0,separator);
            Integer old=result.put(name,
                parseHexInt(pair.substring(separator+1),"chip-select word"));
            if(old!=null)throw new IllegalArgumentException("Duplicate chip-select word");
        }
        return result;
    }

    private static String text(String value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(
            value.getBytes(StandardCharsets.UTF_8));
    }

    private static String untext(String token) {
        try {
            byte[] bytes=Base64.getUrlDecoder().decode(token);
            String value=new String(bytes,StandardCharsets.UTF_8);
            if(!text(value).equals(token))
                throw new IllegalArgumentException("Non-canonical text encoding");
            return value;
        } catch(IllegalArgumentException bad) {
            throw new IllegalArgumentException("Invalid firmware snapshot text field",bad);
        }
    }

    private static String bit(boolean value) {
        return value?"1":"0";
    }

    private static boolean parseBit(String token,String what) {
        if("1".equals(token))return true;
        if("0".equals(token))return false;
        throw new IllegalArgumentException("Invalid "+what);
    }

    private static int parseCount(String token,int max,String what) {
        long value=parseDecimalLong(token,what);
        if(value<0 || value>max)throw new IllegalArgumentException("Invalid "+what);
        return (int)value;
    }

    private static long parseDecimalLong(String token,String what) {
        try {
            if(token.isEmpty())throw new NumberFormatException();
            long value=Long.parseLong(token);
            if(value<0)throw new NumberFormatException();
            return value;
        } catch(NumberFormatException bad) {
            throw new IllegalArgumentException("Invalid "+what,bad);
        }
    }

    private static long parseHexLong(String token,String what) {
        try {
            if(token.isEmpty() || !token.matches("[0-9a-f]+"))
                throw new NumberFormatException();
            return Long.parseUnsignedLong(token,16);
        } catch(NumberFormatException bad) {
            throw new IllegalArgumentException("Invalid "+what,bad);
        }
    }

    private static int parseHexInt(String token,String what) {
        long value=parseHexLong(token,what);
        if(value>0xffffL)throw new IllegalArgumentException("Invalid "+what);
        return (int)value;
    }

    private static String hex(long value) {
        return Long.toUnsignedString(value,16);
    }

    private static String sha256(String payload) {
        try {
            byte[] digest=MessageDigest.getInstance("SHA-256").digest(
                payload.getBytes(StandardCharsets.UTF_8));
            StringBuilder out=new StringBuilder(64);
            for(byte b:digest)out.append(String.format("%02x",b&0xff));
            return out.toString();
        } catch(Exception impossible) {
            throw new IllegalStateException("SHA-256 unavailable",impossible);
        }
    }

    private static boolean constantTimeHexEquals(String left,String right) {
        if(left.length()!=right.length())return false;
        int difference=0;
        for(int i=0;i<left.length();i++)difference|=left.charAt(i)^right.charAt(i);
        return difference==0;
    }
}
