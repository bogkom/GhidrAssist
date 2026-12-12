package ghidrassist.hardware;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Bounded local-file bridge for portable GA-14 snapshots.
 *
 * <p>This class has no Ghidra Program dependency and never writes input files.
 * It only reads canonical .ghfs bytes, delegates all evidence validation to
 * {@link HardwareFirmwareSnapshotCodec}, and invokes the existing read-only
 * comparator.</p>
 */
public final class HardwareFirmwareSnapshotFileIO {
    private HardwareFirmwareSnapshotFileIO() {}

    /**
     * Exact transport identity plus the decoded detached evidence. The
     * transport SHA-256 identifies the local .ghfs bytes that were read; it is
     * not a signature and does not authenticate firmware or hardware state.
     */
    public record Loaded(
            HardwareFirmwareComparison.Snapshot snapshot,
            String transportSha256,int byteCount) {
        public Loaded {
            Objects.requireNonNull(snapshot,"snapshot");
            if(transportSha256==null ||
                    !transportSha256.matches("[0-9a-f]{64}") ||
                    byteCount<=0 ||
                    byteCount>HardwareFirmwareSnapshotCodec.MAX_FILE_BYTES)
                throw new IllegalArgumentException(
                    "Invalid portable snapshot transport identity");
        }
    }

    public record Pair(
            Loaded left,
            Loaded right,
            HardwareFirmwareComparison.Report report) {
        public Pair {
            Objects.requireNonNull(left,"left");
            Objects.requireNonNull(right,"right");
            Objects.requireNonNull(report,"report");
            if(report.left()!=left.snapshot() ||
                    report.right()!=right.snapshot())
                throw new IllegalArgumentException(
                    "Snapshot comparison result is not bound to loaded inputs");
        }

        /**
         * Deterministic receipt followed by the unchanged bounded GA-14 report.
         * Local filesystem paths are deliberately absent from the receipt.
         */
        public String render() {
            return "# GA-14 portable snapshot transport receipt\n\n"+
                "- Left .ghfs SHA-256: "+left.transportSha256()+
                    "; bytes: "+left.byteCount()+".\n"+
                "- Right .ghfs SHA-256: "+right.transportSha256()+
                    "; bytes: "+right.byteCount()+".\n"+
                "- Transport SHA-256 identifies exact snapshot bytes only; "+
                    "it is not a signature and does not authenticate firmware, "+
                    "Ghidra project, operator or hardware state.\n\n"+
                report.render();
        }
    }

    public static Loaded loadDetailed(Path file) throws IOException {
        if(file==null)
            throw new IllegalArgumentException(
                "Snapshot must be an existing local regular file");

        BasicFileAttributes before;
        try {
            before=Files.readAttributes(
                file,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        } catch(NoSuchFileException missing) {
            throw new IllegalArgumentException(
                "Snapshot must be an existing local regular file",missing);
        }
        if(!before.isRegularFile())
            throw new IllegalArgumentException(
                "Snapshot must be a non-symlink local regular file");
        long statedSize=before.size();
        if(statedSize<=0)
            throw new IllegalArgumentException("Snapshot file is empty");
        if(statedSize>HardwareFirmwareSnapshotCodec.MAX_FILE_BYTES)
            throw new IllegalArgumentException(
                "Snapshot exceeds 32 MiB transport bound");

        byte[] bytes;
        long openSize;
        try(FileChannel channel=FileChannel.open(
                    file,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS);
                InputStream input=Channels.newInputStream(channel)) {
            openSize=channel.size();
            if(openSize!=statedSize)
                throw new IllegalArgumentException(
                    "Snapshot changed before stable read");
            bytes=input.readNBytes(
                HardwareFirmwareSnapshotCodec.MAX_FILE_BYTES+1);
            if(bytes.length>HardwareFirmwareSnapshotCodec.MAX_FILE_BYTES ||
                    input.read()!=-1)
                throw new IllegalArgumentException(
                    "Snapshot exceeds 32 MiB transport bound");
            if(bytes.length!=openSize || channel.size()!=openSize)
                throw new IllegalArgumentException(
                    "Snapshot changed during read");
        }

        BasicFileAttributes after=Files.readAttributes(
            file,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        if(!after.isRegularFile() ||
                !sameFileIdentity(before,after) ||
                after.size()!=bytes.length)
            throw new IllegalArgumentException(
                "Snapshot path changed during read");

        final String encoded;
        try {
            encoded=StandardCharsets.US_ASCII.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes)).toString();
        } catch(CharacterCodingException invalidAscii) {
            throw new IllegalArgumentException(
                "Snapshot must contain canonical ASCII transport bytes",
                invalidAscii);
        }
        HardwareFirmwareComparison.Snapshot snapshot=
            HardwareFirmwareSnapshotCodec.decode(encoded);
        return new Loaded(snapshot,sha256(bytes),bytes.length);
    }

    public static HardwareFirmwareComparison.Snapshot load(Path file)
            throws IOException {
        return loadDetailed(file).snapshot();
    }

    public static Pair compare(Path leftFile,Path rightFile)
            throws IOException {
        Loaded left=loadDetailed(leftFile);
        Loaded right=loadDetailed(rightFile);
        HardwareFirmwareComparison.Report report=
            HardwareFirmwareComparison.compare(
                left.snapshot(),right.snapshot());
        return new Pair(left,right,report);
    }

    private static boolean sameFileIdentity(
            BasicFileAttributes before,BasicFileAttributes after) {
        Object left=before.fileKey(),right=after.fileKey();
        if(left!=null || right!=null)
            return Objects.equals(left,right);
        return before.size()==after.size() &&
            before.lastModifiedTime().equals(after.lastModifiedTime()) &&
            before.creationTime().equals(after.creationTime());
    }

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch(NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 unavailable",impossible);
        }
    }
}
