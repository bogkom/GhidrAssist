package ghidrassist.automation;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/**
 * Publishes one bounded Automation readiness receipt only after all bytes are
 * written and flushed. The final path is created with hard-link
 * create-no-overwrite semantics, so a polling launcher never observes a
 * partially written receipt.
 */
final class AutomationReadyReceiptPublisher {
    static final int MAX_BYTES=4096;

    private AutomationReadyReceiptPublisher() {}

    static void publish(Path target, byte[] content) throws IOException {
        if(target==null || content==null || content.length==0 ||
                content.length>MAX_BYTES)
            throw new IOException("Invalid Automation readiness receipt");
        Path absolute=target.toAbsolutePath().normalize();
        Path parent=absolute.getParent();
        if(parent==null || Files.isSymbolicLink(parent) ||
                !Files.isDirectory(parent,LinkOption.NOFOLLOW_LINKS))
            throw new IOException("Automation readiness directory unavailable/unsafe");
        if(Files.exists(absolute,LinkOption.NOFOLLOW_LINKS))
            throw new FileAlreadyExistsException(absolute.toString());

        Path temporary=Files.createTempFile(
            parent,".ghidrassist-ready-",".tmp");
        try {
            try(FileChannel channel=FileChannel.open(
                    temporary,StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING)) {
                ByteBuffer bytes=ByteBuffer.wrap(content);
                while(bytes.hasRemaining())channel.write(bytes);
                channel.force(true);
            }
            // The complete temporary file becomes visible under the requested
            // name in one create-no-overwrite metadata operation.
            Files.createLink(absolute,temporary);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }
}
