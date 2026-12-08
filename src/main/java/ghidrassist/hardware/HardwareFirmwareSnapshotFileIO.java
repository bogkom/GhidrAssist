package ghidrassist.hardware;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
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

    public record Pair(
            HardwareFirmwareComparison.Snapshot left,
            HardwareFirmwareComparison.Snapshot right,
            HardwareFirmwareComparison.Report report) {
        public Pair {
            Objects.requireNonNull(left,"left");
            Objects.requireNonNull(right,"right");
            Objects.requireNonNull(report,"report");
            if(report.left()!=left || report.right()!=right)
                throw new IllegalArgumentException(
                    "Snapshot comparison result is not bound to loaded inputs");
        }
    }

    public static HardwareFirmwareComparison.Snapshot load(Path file)
            throws IOException {
        if(file==null || !Files.isRegularFile(file))
            throw new IllegalArgumentException(
                "Snapshot must be an existing local regular file");

        long statedSize=Files.size(file);
        if(statedSize<=0)
            throw new IllegalArgumentException("Snapshot file is empty");
        if(statedSize>HardwareFirmwareSnapshotCodec.MAX_FILE_BYTES)
            throw new IllegalArgumentException(
                "Snapshot exceeds 32 MiB transport bound");

        byte[] bytes;
        try(InputStream input=Files.newInputStream(file)) {
            bytes=input.readNBytes(
                HardwareFirmwareSnapshotCodec.MAX_FILE_BYTES+1);
            if(bytes.length>HardwareFirmwareSnapshotCodec.MAX_FILE_BYTES ||
                    input.read()!=-1)
                throw new IllegalArgumentException(
                    "Snapshot exceeds 32 MiB transport bound");
        }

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
        return HardwareFirmwareSnapshotCodec.decode(encoded);
    }

    public static Pair compare(Path leftFile,Path rightFile)
            throws IOException {
        HardwareFirmwareComparison.Snapshot left=load(leftFile);
        HardwareFirmwareComparison.Snapshot right=load(rightFile);
        HardwareFirmwareComparison.Report report=
            HardwareFirmwareComparison.compare(left,right);
        return new Pair(left,right,report);
    }
}
