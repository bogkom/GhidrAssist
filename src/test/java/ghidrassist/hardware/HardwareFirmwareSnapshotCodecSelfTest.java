package ghidrassist.hardware;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class HardwareFirmwareSnapshotCodecSelfTest {
    private HardwareFirmwareSnapshotCodecSelfTest() {}
    private static final String A=
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String LANG=HardwareFirmwareComparison.MC68332_LANGUAGE;
    private static final String LOCAL_PATH="/Project/Firmware A";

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
        return HardwareFirmwareComparison.snapshot(
            LOCAL_PATH,A,LANG,"MC68332",42,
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

    private static String payload(String encoded) {
        int start=encoded.lastIndexOf('\n',encoded.length()-2)+1;
        return encoded.substring(0,start);
    }

    private static String resign(String encoded) {
        return signPayload(payload(encoded));
    }

    private static String text(String value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(
            value.getBytes(StandardCharsets.UTF_8));
    }

    public static void main(String[] args) {
        try {
            var decode=HardwareFirmwareSnapshotCodec.class
                .getDeclaredMethod("decode",String.class);
            ok(!java.lang.reflect.Modifier.isPublic(decode.getModifiers()),
                "portable decode must remain package-private behind FileIO");
            boolean publicLookupFailed=false;
            try {
                HardwareFirmwareSnapshotCodec.class
                    .getMethod("decode",String.class);
            } catch(NoSuchMethodException expected) {
                publicLookupFailed=true;
            }
            ok(publicLookupFailed,
                "portable decode must not be externally discoverable as public API");
        } catch(NoSuchMethodException impossible) {
            throw new AssertionError("decode method missing",impossible);
        }
        Map<String,Integer> words=new LinkedHashMap<>();
        words.put("CSOR0",0x7c30);
        words.put("CSBAR0",0x387c);
        words.put("CSPAR0",0x2f7f);
        var source=snapshot(
            List.of(
                reg(0x100,0x120,"SIMCR",0xfffa00,0x40ca,false),
                reg(0x180,0x1a0,"SYPCR",0xfffa21,0x00ac,false),
                reg(0x200,0x220,"CSBAR0",0xfffa4c,0x387c,false)),
            List.of(new HardwareFirmwareComparison.VbrObservation(
                0x300,0x320,0x2000L,false)),
            List.of(cs(0x400,0x420,words)));

        String encoded=HardwareFirmwareSnapshotCodec.encode(source);
        var decoded=HardwareFirmwareSnapshotCodec.decode(encoded);
        ok(HardwareFirmwareSnapshotCodec.PORTABLE_PROGRAM_ID.equals(
                decoded.programPath()),
            "portable v2 must replace the local Program path with a neutral identity");
        ok(!encoded.contains(text(LOCAL_PATH)) &&
                !encoded.contains(LOCAL_PATH),
            "portable v2 must not serialize the local Program path, even encoded");
        ok(encoded.equals(HardwareFirmwareSnapshotCodec.encode(decoded)),
            "round-trip encoding is byte deterministic");
        var decodedAgain=HardwareFirmwareSnapshotCodec.decode(encoded);
        ok(decoded.equals(decodedAgain) &&
                decoded.hashCode()==decodedAgain.hashCode(),
            "canonical decode of identical bytes must yield equal Snapshot receipts");
        ok(!source.equals(decoded),
            "receipt equality must retain Program identity; live path and redacted v2 differ");
        var reportA=HardwareFirmwareComparison.compare(decoded,decodedAgain);
        var reportB=HardwareFirmwareComparison.compare(
            HardwareFirmwareSnapshotCodec.decode(encoded),
            HardwareFirmwareSnapshotCodec.decode(encoded));
        ok(reportA.equals(reportB) && reportA.hashCode()==reportB.hashCode(),
            "comparison Reports reconstructed from identical canonical snapshots must be equal");
        ok(decoded.registers().stream().anyMatch(reg->
                reg.register().equals("SYPCR") &&
                Integer.valueOf(0x00ac).equals(reg.literalWord())),
            "portable snapshot preserves exact full-byte register literal");
        ok(!HardwareFirmwareComparison.compare(source,decoded).evidenceChanged(),
            "path redaction does not change detached hardware evidence");
        ok(encoded.startsWith(
                "GHIDRASSIST-HARDWARE-FIRMWARE-SNAPSHOT\t2\nMETA\t") &&
            encoded.endsWith("\n") &&
            encoded.contains("\nCHECKSUM\t"),
            "v2 and integrity record are explicit");

        String legacyPayload=payload(encoded)
            .replace(
                "GHIDRASSIST-HARDWARE-FIRMWARE-SNAPSHOT\t2\n",
                "GHIDRASSIST-HARDWARE-FIRMWARE-SNAPSHOT\t1\n")
            .replace(
                "META\t"+text(HardwareFirmwareSnapshotCodec.PORTABLE_PROGRAM_ID)+"\t",
                "META\t"+text(LOCAL_PATH)+"\t");
        String legacy=signPayload(legacyPayload);
        var legacyDecoded=HardwareFirmwareSnapshotCodec.decode(legacy);
        ok(LOCAL_PATH.equals(legacyDecoded.programPath()) &&
                !HardwareFirmwareComparison.compare(
                    source,legacyDecoded).evidenceChanged(),
            "canonical v1 snapshot remains readable without changing evidence");
        ok(HardwareFirmwareSnapshotCodec.encode(legacyDecoded).startsWith(
                "GHIDRASSIST-HARDWARE-FIRMWARE-SNAPSHOT\t2\n"),
            "re-exporting legacy evidence upgrades it to privacy-preserving v2");

        String leakingV2=signPayload(payload(encoded).replace(
            "META\t"+text(HardwareFirmwareSnapshotCodec.PORTABLE_PROGRAM_ID)+"\t",
            "META\t"+text(LOCAL_PATH)+"\t"));
        rejected(()->HardwareFirmwareSnapshotCodec.decode(leakingV2),
            "v2 with a re-signed local Program path is rejected");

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

        String regRow="REG\t100\t120\t"+text("SIMCR")+
            "\tfffa00\t40ca\t1\t0";
        String vbrRow="VBR\t300\t320\t2000\t0";
        String csRow="CS\t400\t420\tfff000\t1\t0\t"+
            "CSBAR0=387c,CSOR0=7c30,CSPAR0=2f7f";
        ok(encoded.contains(regRow) && encoded.contains(vbrRow) &&
                encoded.contains(csRow),
            "portable fixture must contain canonical even CPU32 source identities");
        rejected(()->HardwareFirmwareSnapshotCodec.decode(signPayload(
                payload(encoded).replace(regRow,
                    regRow.replace("\t40ca\t1\t0","\t40ca\t0\t0")))),
            "re-signed REG row cannot carry a literal while claiming no write");
        rejected(()->HardwareFirmwareSnapshotCodec.decode(signPayload(
                payload(encoded).replace(vbrRow,
                    "VBR\t300\t320\t-\t0"))),
            "re-signed VBR row cannot claim a known-clean source with unknown base");

        rejected(()->HardwareFirmwareSnapshotCodec.decode(signPayload(
                payload(encoded).replace(regRow,
                    regRow.replace("REG\t100\t120\t","REG\t101\t120\t")))),
            "re-signed REG row cannot invent odd CPU32 function entry");
        rejected(()->HardwareFirmwareSnapshotCodec.decode(signPayload(
                payload(encoded).replace(regRow,
                    regRow.replace("REG\t100\t120\t","REG\t100\t121\t")))),
            "re-signed REG row cannot invent odd CPU32 instruction PC");
        rejected(()->HardwareFirmwareSnapshotCodec.decode(signPayload(
                payload(encoded).replace(vbrRow,
                    "VBR\t301\t320\t2000\t0"))),
            "re-signed VBR row cannot invent odd CPU32 function entry");
        rejected(()->HardwareFirmwareSnapshotCodec.decode(signPayload(
                payload(encoded).replace(vbrRow,
                    "VBR\t300\t321\t2000\t0"))),
            "re-signed VBR row cannot invent odd MOVEC instruction PC");
        rejected(()->HardwareFirmwareSnapshotCodec.decode(signPayload(
                payload(encoded).replace(csRow,
                    csRow.replace("CS\t400\t420\t","CS\t401\t420\t")))),
            "re-signed CS row cannot invent odd CPU32 function entry");
        rejected(()->HardwareFirmwareSnapshotCodec.decode(signPayload(
                payload(encoded).replace(csRow,
                    csRow.replace("CS\t400\t420\t","CS\t400\t421\t")))),
            "re-signed CS row cannot invent odd CPU32 source PC");

        String sypcrToken="\t"+text("SYPCR")+"\tfffa21\tac\t";
        ok(encoded.contains(sypcrToken),
            "fixture must contain canonical SYPCR portable row");
        String resignedWideByte=signPayload(payload(encoded).replace(
            sypcrToken,"\t"+text("SYPCR")+"\tfffa21\t1ac\t"));
        rejected(()->HardwareFirmwareSnapshotCodec.decode(resignedWideByte),
            "re-signed portable snapshot cannot widen known 8-bit SYPCR literal");
        String resignedWrongAddress=signPayload(payload(encoded).replace(
            sypcrToken,"\t"+text("SYPCR")+"\tfffa23\tac\t"));
        rejected(()->HardwareFirmwareSnapshotCodec.decode(resignedWrongAddress),
            "re-signed portable snapshot cannot move known SYPCR off canonical MM aliases");
        String resignedMixedCase=signPayload(payload(encoded).replace(
            sypcrToken,"\t"+text("sYpCr")+"\tfffa21\tac\t"));
        rejected(()->HardwareFirmwareSnapshotCodec.decode(resignedMixedCase),
            "re-signed portable snapshot cannot encode a known register under non-canonical case");

        var legacyUnknownLeft=snapshot(
            List.of(reg(0x500,0x520,"LEGACY_REG",0xff0000,0x1111,false)),
            List.of(),List.of());
        var legacyUnknownRight=snapshot(
            List.of(reg(0x600,0x620,"LEGACY_REG",0xff0000,0x2222,false)),
            List.of(),List.of());
        var portableLegacyLeft=HardwareFirmwareSnapshotCodec.decode(
            HardwareFirmwareSnapshotCodec.encode(legacyUnknownLeft));
        var portableLegacyRight=HardwareFirmwareSnapshotCodec.decode(
            HardwareFirmwareSnapshotCodec.encode(legacyUnknownRight));
        var portableLegacyDiff=HardwareFirmwareComparison.compare(
            portableLegacyLeft,portableLegacyRight);
        ok(portableLegacyDiff.exactCandidateChanges()==0 &&
                portableLegacyDiff.ambiguousChanges()==1 &&
                portableLegacyDiff.deltas().size()==1 &&
                portableLegacyDiff.deltas().get(0).kind()==
                    HardwareFirmwareComparison.Kind.UNMODELED_REGISTER_SOURCE &&
                portableLegacyDiff.deltas().get(0).leftEvidence()
                    .contains("UNMODELED_REGISTER") &&
                portableLegacyDiff.deltas().get(0).rightEvidence()
                    .contains("UNMODELED_REGISTER"),
            "portable unmodeled register literals remain ambiguous unmodeled sources after canonical round-trip");

        String languageToken="\t"+text(LANG)+"\tMC68332\t";
        ok(encoded.contains(languageToken),
            "fixture must contain canonical CPU32 language/profile metadata");
        String resignedWrongLanguage=signPayload(payload(encoded).replace(
            languageToken,"\t"+text("x86:LE:64:default")+"\tMC68332\t"));
        rejected(()->HardwareFirmwareSnapshotCodec.decode(resignedWrongLanguage),
            "re-signed MC68332 snapshot cannot replace CPU32 with another language");

        String tampered=encoded.replace("\t40ca\t","\t4848\t");
        rejected(()->HardwareFirmwareSnapshotCodec.decode(tampered),
            "changed evidence with stale checksum is rejected");

        String wrongVersion=resign(encoded.replace(
            "GHIDRASSIST-HARDWARE-FIRMWARE-SNAPSHOT\t2\n",
            "GHIDRASSIST-HARDWARE-FIRMWARE-SNAPSHOT\t3\n"));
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
            "GHIDRASSIST-HARDWARE-FIRMWARE-SNAPSHOT\t2\n"+longLine);
        rejected(()->HardwareFirmwareSnapshotCodec.decode(longEncoded),
            "oversized transport line is rejected before parsing");

        System.out.println("GA-14 portable firmware snapshot codec: PASS");
    }
}
