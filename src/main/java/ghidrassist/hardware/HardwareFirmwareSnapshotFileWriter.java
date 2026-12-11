package ghidrassist.hardware;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;

/**
 * Crash-safe local publication for detached GA-14 snapshot transport.
 *
 * The canonical payload is fully validated, written and fsynced in the target
 * directory before the final pathname is exposed. Creating a new file uses an
 * exclusive hard link; replacing a user-confirmed existing file requires an
 * atomic same-filesystem move. No non-atomic fallback is used.
 */
public final class HardwareFirmwareSnapshotFileWriter {
    private HardwareFirmwareSnapshotFileWriter() {}

    public static void write(Path destination,String encoded,
            boolean replaceExisting) throws IOException {
        if(destination==null || encoded==null)
            throw new IllegalArgumentException("Missing snapshot export target");
        // Re-apply canonical transport validation at the file boundary.
        HardwareFirmwareSnapshotCodec.decode(encoded);
        byte[] bytes=encoded.getBytes(StandardCharsets.US_ASCII);
        if(bytes.length<=0 ||
                bytes.length>HardwareFirmwareSnapshotCodec.MAX_FILE_BYTES)
            throw new IllegalArgumentException(
                "Snapshot export exceeds transport bound");

        Path absolute=destination.toAbsolutePath();
        Path parent=absolute.getParent();
        if(parent==null ||
                !Files.isDirectory(parent,LinkOption.NOFOLLOW_LINKS) ||
                Files.isSymbolicLink(parent))
            throw new IllegalArgumentException(
                "Snapshot export parent must be a real directory");
        if(Files.exists(absolute,LinkOption.NOFOLLOW_LINKS)) {
            if(!replaceExisting)
                throw new FileAlreadyExistsException(absolute.toString());
            if(!Files.isRegularFile(absolute,LinkOption.NOFOLLOW_LINKS))
                throw new IllegalArgumentException(
                    "Snapshot export target must be a regular file");
        }

        Path temporary=Files.createTempFile(
            parent,".ghidrassist-snapshot-",".tmp");
        boolean published=false;
        try {
            try(FileChannel channel=FileChannel.open(temporary,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING)) {
                ByteBuffer buffer=ByteBuffer.wrap(bytes);
                while(buffer.hasRemaining())channel.write(buffer);
                channel.force(true);
            }

            // The final pathname does not exist until the complete fsynced
            // payload can be published. Hard-link create is atomic and refuses
            // a racing target without overwriting it.
            if(!replaceExisting) {
                Files.createLink(absolute,temporary);
                published=true;
            } else {
                try {
                    Files.move(temporary,absolute,
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
                    published=true;
                    temporary=null;
                } catch(AtomicMoveNotSupportedException unsupported) {
                    throw new IOException(
                        "Atomic snapshot replacement is not supported",
                        unsupported);
                }
            }
        } finally {
            if(temporary!=null)Files.deleteIfExists(temporary);
            if(!published && !replaceExisting)
                Files.deleteIfExists(absolute);
        }
    }
}
