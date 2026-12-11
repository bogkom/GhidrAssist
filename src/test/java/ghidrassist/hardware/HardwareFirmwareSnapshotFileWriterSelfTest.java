package ghidrassist.hardware;

import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;

public final class HardwareFirmwareSnapshotFileWriterSelfTest {
    private static final String SHA=
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    @FunctionalInterface
    private interface Checked { void run() throws Exception; }

    private static void ok(boolean value,String reason) {
        if(!value)throw new AssertionError(reason);
    }
    private static void rejected(Checked action,String reason) {
        boolean denied=false;
        try { action.run(); }
        catch(IllegalArgumentException|java.io.IOException expected) {
            denied=true;
        }
        catch(Exception unexpected) {
            throw new AssertionError(reason+" (unexpected exception)",unexpected);
        }
        ok(denied,reason);
    }

    private static HardwareFirmwareComparison.Snapshot snapshot(int value) {
        return new HardwareFirmwareComparison.Snapshot(
            "/not-exported",SHA,HardwareFirmwareComparison.MC68332_LANGUAGE,
            "MC68332",7,
            List.of(new HardwareFirmwareComparison.RegisterObservation(
                0x100,0x120,"SIMCR",0xfffa00L,value,true,false)),
            true,0,List.of(),true,0,List.of(),true,0);
    }

    public static void main(String[] args) throws Exception {
        Path root=Files.createTempDirectory("ga14-atomic-export-");
        try {
            Path target=root.resolve("snapshot.ghfs");
            String first=HardwareFirmwareSnapshotCodec.encode(snapshot(0x40ca));
            HardwareFirmwareSnapshotFileWriter.write(target,first,false);
            ok(Files.isRegularFile(target) &&
                    Files.readString(target,StandardCharsets.US_ASCII).equals(first),
                "new snapshot must appear complete at the final path");
            ok(HardwareFirmwareSnapshotCodec.decode(
                    Files.readString(target,StandardCharsets.US_ASCII))
                    .registers().get(0).literalWord()==0x40ca,
                "published snapshot must remain canonical and decodable");
            ok(Files.list(root).noneMatch(p->
                    p.getFileName().toString().startsWith(
                        ".ghidrassist-snapshot-")),
                "successful create must remove private temp link");

            byte[] before=Files.readAllBytes(target);
            boolean exists=false;
            try {
                HardwareFirmwareSnapshotFileWriter.write(
                    target,HardwareFirmwareSnapshotCodec.encode(
                        snapshot(0x4848)),false);
            } catch(FileAlreadyExistsException expected) { exists=true; }
            ok(exists && java.util.Arrays.equals(before,Files.readAllBytes(target)),
                "no-overwrite publication must preserve an existing snapshot");

            String replacement=HardwareFirmwareSnapshotCodec.encode(
                snapshot(0x4848));
            HardwareFirmwareSnapshotFileWriter.write(target,replacement,true);
            ok(Files.readString(target,StandardCharsets.US_ASCII)
                    .equals(replacement) &&
                    HardwareFirmwareSnapshotCodec.decode(replacement)
                        .registers().get(0).literalWord()==0x4848,
                "confirmed replacement must atomically publish complete new bytes");

            byte[] replaced=Files.readAllBytes(target);
            rejected(()->HardwareFirmwareSnapshotFileWriter.write(
                    target,"not-a-canonical-snapshot\n",true),
                "invalid payload must fail before touching existing target");
            ok(java.util.Arrays.equals(replaced,Files.readAllBytes(target)),
                "canonical preflight failure must preserve previous snapshot");

            Path directoryTarget=root.resolve("directory.ghfs");
            Files.createDirectory(directoryTarget);
            rejected(()->HardwareFirmwareSnapshotFileWriter.write(
                    directoryTarget,first,true),
                "replacement target must be a regular file");
            ok(Files.isDirectory(directoryTarget),
                "refused directory target must remain intact");

            rejected(()->HardwareFirmwareSnapshotFileWriter.write(
                    root.resolve("missing-parent").resolve("x.ghfs"),
                    first,false),
                "missing export parent must fail closed");

            System.out.println("GA-12/14 atomic firmware snapshot export: PASS");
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
