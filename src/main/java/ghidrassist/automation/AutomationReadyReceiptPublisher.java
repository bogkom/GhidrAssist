package ghidrassist.automation;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * Publishes one bounded Automation readiness receipt only after all bytes are
 * written and flushed. The final path is created with hard-link
 * create-no-overwrite semantics, so a polling launcher never observes a
 * partially written receipt.
 */
final class AutomationReadyReceiptPublisher {
    static final int MAX_BYTES=4096;

    private AutomationReadyReceiptPublisher() {}

    private record TempIdentity(Object fileKey,FileTime creationTime,
            FileTime lastModifiedTime,long size) {}

    static void publish(Path target, byte[] content) throws IOException {
        publish(target,content,null);
    }

    /**
     * Package-private deterministic race hook. Production uses the public
     * package overload above; tests may replace the temp pathname after the
     * final hard link is visible to prove cleanup never deletes a foreign file.
     */
    static void publish(Path target, byte[] content, Consumer<Path> afterPublish)
            throws IOException {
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
        TempIdentity owned=null;
        boolean published=false;
        try {
            try(FileChannel channel=FileChannel.open(
                    temporary,StandardOpenOption.WRITE,
                    StandardOpenOption.TRUNCATE_EXISTING,
                    LinkOption.NOFOLLOW_LINKS)) {
                ByteBuffer bytes=ByteBuffer.wrap(content);
                while(bytes.hasRemaining())channel.write(bytes);
                channel.force(true);
            }
            owned=tempIdentity(temporary);
            if(owned.size()!=content.length)
                throw new IOException("Automation readiness temp size changed");

            // The complete temporary file becomes visible under the requested
            // name in one create-no-overwrite metadata operation.
            Files.createLink(absolute,temporary);
            published=true;
            if(afterPublish!=null)afterPublish.accept(temporary);
        } finally {
            cleanupOwnedTemporary(temporary,absolute,owned,published);
        }
    }

    private static TempIdentity tempIdentity(Path path)throws IOException {
        BasicFileAttributes attrs=Files.readAttributes(path,
            BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        if(!attrs.isRegularFile() || attrs.isSymbolicLink() ||
                attrs.creationTime()==null || attrs.lastModifiedTime()==null ||
                attrs.size()<0)
            throw new IOException("Automation readiness temp identity unsafe");
        return new TempIdentity(attrs.fileKey(),attrs.creationTime(),
            attrs.lastModifiedTime(),attrs.size());
    }

    private static boolean sameRecordedIdentity(Path path,TempIdentity expected)
            throws IOException {
        if(expected==null ||
                !Files.exists(path,LinkOption.NOFOLLOW_LINKS))return false;
        TempIdentity current=tempIdentity(path);
        // fileKey/inode values may be reused after the last original link is
        // removed. Never let key equality alone authorize deletion of a new
        // pathname occupant: require the captured metadata tuple as well.
        if(expected.fileKey()!=null && current.fileKey()!=null &&
                !Objects.equals(expected.fileKey(),current.fileKey()))
            return false;
        return Objects.equals(expected.creationTime(),current.creationTime()) &&
            Objects.equals(expected.lastModifiedTime(),current.lastModifiedTime()) &&
            expected.size()==current.size();
    }

    private static void cleanupOwnedTemporary(Path temporary,Path publishedPath,
            TempIdentity owned,boolean published)throws IOException {
        if(temporary==null ||
                !Files.exists(temporary,LinkOption.NOFOLLOW_LINKS))return;

        // After successful publication the final hard link is the strongest
        // portable ownership witness: delete only if temp still names that
        // same file. A hostile replacement of the random temp pathname is
        // therefore left untouched.
        if(published && Files.exists(publishedPath,LinkOption.NOFOLLOW_LINKS)) {
            try {
                if(sameRecordedIdentity(temporary,owned) &&
                        Files.isSameFile(temporary,publishedPath))
                    Files.delete(temporary);
            } catch(java.nio.file.NoSuchFileException raced) {
                // A concurrent pathname change means there is no owned temp
                // left to remove. Never chase a replacement.
            }
            return;
        }

        // If publication failed before the hard link existed, delete only the
        // exact temp identity captured after the fsynced write. On filesystems
        // without a stable fileKey, the bounded metadata tuple is the fallback
        // and a mismatch fails safe by leaving the pathname untouched.
        if(sameRecordedIdentity(temporary,owned))
            Files.delete(temporary);
    }
}
