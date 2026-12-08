package ghidrassist.hardware;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class HardwareFirmwareSnapshotCodecSelfTest {
    private HardwareFirmwareSnapshotCodecSelfTest() {}
    private static final String A=
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String LANG="68000:BE:32:CPU32";

    private static void ok(boolean value,String reason) {
        if(!value)throw new AssertionError(reason);
    }

    private static void rejected(Runnable action,String reason) {
        boolean bad=false;
        try { action.run(); }
        catch(IllegalArgumentException expected) { bad=true; }
        ok(bad,reason);
    }

    private static HardwareFirmwareComparison.RegisterObservation reg(
            long function,long pc,String name,long address,Integer word,
            boolean uncertain) {
        return new HardwareFirmwareComparison.RegisterObservation(
            function,pc,name,address,word,true,uncertain);
    }

    private static HardwareFirmwareComparison.ChipSelectContext cs(
            long function,long pc,Map<String,Integer> words) {
        return new HardwareFirmwareComparison.ChipSelectContext(
            function,pc,0xfff000L,words,1,false);
    }

    private static HardwareFirmwareComparison.Snapshot snapshot(
            List<HardwareFirmwareComparison.RegisterObservation> registers,
            List<HardwareFirmwareComparison.VbrObservation> vbr,
            List<HardwareFirmwareComparison.ChipSelectContext> chipSelect) {
        return new HardwareFirmwareComparison.Snapshot(
            "/Project/Firmware A",A,LANG,"MC68332",42,
            registers,true,0,vbr,true,0,chipSelect,true,0);
    }

    private static String signPayload(String payload) {
        if(!payload.endsWith("\n"))throw new AssertionError("payload must end in newline");
        try {
            byte[] digest=MessageDigest.getInstance("SHA-256").digest(
                payload.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex=new StringBuilder(64);
            for(byte b:digest)hex.append(String.format("%02x",b&0xff));
            return payload+"CHECKSUM\t"+hex+"\n";
        } catch(Exception impossible) {
            throw new AssertionError(impossible);
        }
    }

    private static String resign(String encoded) {
        int start=encoded.lastIndexOf('\n',encoded.length()-2)+1;
        return signPayload(encoded.substring(0,start));
    }

    public static void main(String[] args) {
        Map<String,Integer> words=new LinkedHashMap<>();
        words.put("CSOR0",0x7c30);
        words.put("CSBAR0",0x387c);
        words.put("CSPAR0",0x2f7f);
        var source=snapshot(
            List.of(
                reg(0x100,0x120,"SIMCR",0xfffa00,0x40ca,false),
                reg(0x200,0x220,"CSBAR0",0xfffa48,0x387c,false)),
            List.of(new HardwareFirmwareComparison.VbrObservation(
                0x300,0x320,0x2000L,false)),
            List.of(cs(0x400,0x420,words)));

        String encoded=HardwareFirmwareSnapshotCodec.encode(source);
        var decoded=HardwareFirmwareSnapshotCodec.decode(encoded);
        ok(source.equals(decoded),
            "portable snapshot round-trip preserves detached structured evidence");
        ok(encoded.equals(HardwareFirmwareSnapshotCodec.encode(decoded)),
            "round-trip encoding is byte deterministic");
        ok(!HardwareFirmwareComparison.compare(source,decoded).evidenceChanged(),
            "round-tripped evidence compares equal without opening a Program");
        ok(encoded.startsWith(
                "GHIDRASSIST-HARDWARE-FIRMWARE-SNAPSHOT\t1\nMETA\t") &&
            encoded.endsWith("\n") &&
            encoded.contains("\nCHECKSUM\t"),
            "version and integrity record are explicit");

        List<HardwareFirmwareComparison.RegisterObservation> reversed=
            new ArrayList<>(source.registers());
        java.util.Collections.reverse(reversed);
        Map<String,Integer> reorderedWords=new LinkedHashMap<>();
        reorderedWords.put("CSPAR0",0x2f7f);
        reorderedWords.put("CSBAR0",0x387c);
        reorderedWords.put("CSOR0",0x7c30);
        var reordered=snapshot(reversed,source.vbr(),
            List.of(cs(0x400,0x420,reorderedWords)));
        ok(encoded.equals(HardwareFirmwareSnapshotCodec.encode(reordered)),
            "canonical transport ignores caller collection insertion order");

        String tampered=encoded.replace("\t40ca\t","\t4848\t");
        rejected(()->HardwareFirmwareSnapshotCodec.decode(tampered),
            "changed evidence with stale checksum is rejected");

        String wrongVersion=resign(encoded.replace(
            "GHIDRASSIST-HARDWARE-FIRMWARE-SNAPSHOT\t1\n",
            "GHIDRASSIST-HARDWARE-FIRMWARE-SNAPSHOT\t2\n"));
        rejected(()->HardwareFirmwareSnapshotCodec.decode(wrongVersion),
            "unknown version is rejected even with a recomputed checksum");

        String unknownRecord=resign(encoded.replaceFirst("\nREG\t","\nBAD\t"));
        rejected(()->HardwareFirmwareSnapshotCodec.decode(unknownRecord),
            "unknown row type is rejected even with a recomputed checksum");

        String[] lines=encoded.split("\n",-1);
        int firstReg=-1,secondReg=-1;
        for(int i=0;i<lines.length;i++) {
            if(lines[i].startsWith("REG\t")) {
                if(firstReg<0)firstReg=i;
                else { secondReg=i; break; }
            }
        }
        String swap=lines[firstReg];
        lines[firstReg]=lines[secondReg];
        lines[secondReg]=swap;
        StringBuilder nonCanonicalPayload=new StringBuilder();
        for(int i=0;i<lines.length-2;i++)
            nonCanonicalPayload.append(lines[i]).append('\n');
        String nonCanonical=signPayload(nonCanonicalPayload.toString());
        rejected(()->HardwareFirmwareSnapshotCodec.decode(nonCanonical),
            "valid-looking but non-canonical row ordering is rejected");

        rejected(()->HardwareFirmwareSnapshotCodec.decode(
                encoded.replace("\n","\r\n")),
            "CRLF transport is rejected rather than silently normalized");

        String longLine="X".repeat(5000)+"\n";
        String longEncoded=signPayload(
            "GHIDRASSIST-HARDWARE-FIRMWARE-SNAPSHOT\t1\n"+longLine);
        rejected(()->HardwareFirmwareSnapshotCodec.decode(longEncoded),
            "oversized transport line is rejected before parsing");

        System.out.println("GA-14 portable firmware snapshot codec: PASS");
    }
}
