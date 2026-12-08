package ghidrassist.hardware;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

public final class HardwareFirmwareSnapshotFileIOSelfTest {
    private HardwareFirmwareSnapshotFileIOSelfTest() {}

    private static final String SHA_A=
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String SHA_B=
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private static final String LANGUAGE="68000:BE:32:CPU32";

    @FunctionalInterface
    private interface Checked {
        void run() throws Exception;
    }

    private static void ok(boolean value,String reason) {
        if(!value)throw new AssertionError(reason);
    }

    private static void rejected(Checked action,String reason) {
        boolean refused=false;
        try { action.run(); }
        catch(IllegalArgumentException expected) { refused=true; }
        catch(Exception unexpected) {
            throw new AssertionError(reason+" (unexpected exception)",unexpected);
        }
        ok(refused,reason);
    }

    private static HardwareFirmwareComparison.Snapshot snapshot(
            String path,String sha,String language,int simcr) {
        return new HardwareFirmwareComparison.Snapshot(
            path,sha,language,"MC68332",7,
            List.of(new HardwareFirmwareComparison.RegisterObservation(
                0x100,0x120,"SIMCR",0xfffa00L,simcr,true,false)),
            true,0,
            List.of(),true,0,
            List.of(),true,0);
    }

    public static void main(String[] args) throws Exception {
        Path root=Files.createTempDirectory("ga14-offline-snapshot-");
        try {
            Path leftFile=root.resolve("left.ghfs");
            Path rightFile=root.resolve("right.ghfs");
            Path otherLanguage=root.resolve("other-language.ghfs");
            Path malformed=root.resolve("malformed.ghfs");
            Path nonAscii=root.resolve("non-ascii.ghfs");
            Path oversized=root.resolve("oversized.ghfs");

            var leftSource=snapshot(
                "/private/workstation/project/Firmware A",SHA_A,LANGUAGE,0x40ca);
            var rightSource=snapshot(
                "C:\\Users\\owner\\Ghidra\\Firmware B",SHA_B,LANGUAGE,0x4848);
            Files.writeString(leftFile,
                HardwareFirmwareSnapshotCodec.encode(leftSource),
                StandardCharsets.US_ASCII);
            Files.writeString(rightFile,
                HardwareFirmwareSnapshotCodec.encode(rightSource),
                StandardCharsets.US_ASCII);

            byte[] leftBefore=Files.readAllBytes(leftFile);
            byte[] rightBefore=Files.readAllBytes(rightFile);
            var pair=HardwareFirmwareSnapshotFileIO.compare(leftFile,rightFile);

            ok(pair.report().evidenceChanged(),
                "offline file comparison must surface changed evidence");
            ok(pair.report().exactCandidateChanges()==1 &&
                    pair.report().ambiguousChanges()==0,
                "complete non-uncertain SIMCR literals must be one exact candidate change");
            ok(!pair.report().sameOriginalExecutableSha(),
                "distinct import SHA metadata must remain distinct offline");
            ok(HardwareFirmwareSnapshotCodec.PORTABLE_PROGRAM_ID.equals(
                    pair.left().programPath()) &&
                    HardwareFirmwareSnapshotCodec.PORTABLE_PROGRAM_ID.equals(
                    pair.right().programPath()),
                "offline file comparison must use privacy-preserving v2 identities");
            ok(Arrays.equals(leftBefore,Files.readAllBytes(leftFile)) &&
                    Arrays.equals(rightBefore,Files.readAllBytes(rightFile)),
                "offline comparison must not modify either input snapshot");

            var same=HardwareFirmwareSnapshotFileIO.compare(leftFile,leftFile);
            ok(!same.report().evidenceChanged(),
                "comparing one canonical file with itself must be evidence-equal");

            Files.writeString(otherLanguage,
                HardwareFirmwareSnapshotCodec.encode(snapshot(
                    "/ignored",SHA_B,"68000:BE:32:MC68020",0x4848)),
                StandardCharsets.US_ASCII);
            rejected(()->HardwareFirmwareSnapshotFileIO.compare(
                    leftFile,otherLanguage),
                "offline comparison must retain same-language refusal");

            Files.writeString(malformed,"not-a-ghfs\n",StandardCharsets.US_ASCII);
            rejected(()->HardwareFirmwareSnapshotFileIO.load(malformed),
                "malformed local file must be rejected");

            Files.write(nonAscii,new byte[]{(byte)0xff,'\n'});
            rejected(()->HardwareFirmwareSnapshotFileIO.load(nonAscii),
                "non-ASCII transport bytes must be rejected before parsing");

            try(var channel=Files.newByteChannel(oversized,
                    StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)) {
                channel.position(HardwareFirmwareSnapshotCodec.MAX_FILE_BYTES);
                channel.write(ByteBuffer.wrap(new byte[]{1}));
            }
            rejected(()->HardwareFirmwareSnapshotFileIO.load(oversized),
                "file larger than the portable transport bound must be rejected");

            rejected(()->HardwareFirmwareSnapshotFileIO.load(
                    root.resolve("missing.ghfs")),
                "missing local snapshot must be rejected");

            System.out.println("GA-14 offline two-snapshot file comparison: PASS");
        } finally {
            try(var paths=Files.walk(root)) {
                paths.sorted(Comparator.reverseOrder()).forEach(path->{
                    try { Files.deleteIfExists(path); }
                    catch(Exception ignored) {}
                });
            }
        }
    }
}
