package ghidrassist.hardware;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.charset.StandardCharsets;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Local publication boundary for review/evidence text exports.
 *
 * The destination pathname selected in Swing is not itself overwrite
 * authority. Existing files require a permit captured for that exact file
 * identity before the confirmation dialog; new files are create-no-overwrite.
 * This is local filesystem safety, not content authenticity or actor identity.
 */
public final class HardwareTextExportFileIO {
    private HardwareTextExportFileIO() {}

    public static final int MAX_UTF8_BYTES=256_000_000;

    private record FileIdentity(Object key,FileTime creationTime,
            FileTime lastModifiedTime,long size) {}

    public static final class ReplacementPermit {
        private final Path destination;
        private final Object parentKey;
        private final FileTime parentCreationTime;
        private final FileIdentity destinationIdentity;
        private final AtomicBoolean claimed=new AtomicBoolean();

        private ReplacementPermit(Path destination,Object parentKey,
                FileTime parentCreationTime,FileIdentity destinationIdentity) {
            this.destination=destination;
            this.parentKey=parentKey;
            this.parentCreationTime=parentCreationTime;
            this.destinationIdentity=destinationIdentity;
        }

        private void claim() {
            if(!claimed.compareAndSet(false,true))
                throw new IllegalArgumentException(
                    "Text export replacement permit has already been consumed");
        }
    }

    private static FileIdentity stableRegular(Path path,String message)
            throws IOException {
        BasicFileAttributes attrs=Files.readAttributes(path,
            BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        if(!attrs.isRegularFile() || attrs.isSymbolicLink() ||
                attrs.fileKey()==null || attrs.creationTime()==null ||
                attrs.lastModifiedTime()==null || attrs.size()<0)
            throw new IllegalArgumentException(message);
        return new FileIdentity(attrs.fileKey(),attrs.creationTime(),
            attrs.lastModifiedTime(),attrs.size());
    }

    private static BasicFileAttributes stableParent(Path parent)
            throws IOException {
        BasicFileAttributes attrs=Files.readAttributes(parent,
            BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        if(!attrs.isDirectory() || attrs.isSymbolicLink() ||
                attrs.fileKey()==null || attrs.creationTime()==null)
            throw new IllegalArgumentException(
                "Text export parent must be a stable non-symlink directory");
        return attrs;
    }

    private static void requireSameParent(Path parent,Object key,
            FileTime creationTime) throws IOException {
        BasicFileAttributes current=stableParent(parent);
        if(!Objects.equals(key,current.fileKey()) ||
                !Objects.equals(creationTime,current.creationTime()))
            throw new IllegalArgumentException(
                "Text export parent changed during publication");
    }

    private static FileIdentity captureDestination(Path destination)
            throws IOException {
        if(!Files.exists(destination,LinkOption.NOFOLLOW_LINKS))return null;
        return stableRegular(destination,
            "Text export destination must be a stable regular non-symlink file");
    }

    private static void requireSameDestination(Path destination,
            FileIdentity expected) throws IOException {
        FileIdentity current=captureDestination(destination);
        if(expected==null) {
            if(current!=null)
                throw new IllegalArgumentException(
                    "Text export destination appeared during publication");
            return;
        }
        if(current==null || !expected.equals(current))
            throw new IllegalArgumentException(
                "Text export destination changed during publication");
    }

    public static ReplacementPermit prepareReplacement(Path file)
            throws IOException {
        if(file==null)
            throw new IllegalArgumentException("Missing text export path");
        Path destination=file.toAbsolutePath().normalize();
        Path parent=destination.getParent();
        if(parent==null || destination.getFileName()==null)
            throw new IllegalArgumentException("Text export path has no parent");
        BasicFileAttributes parentAttributes=stableParent(parent);
        FileIdentity identity=captureDestination(destination);
        if(identity==null)
            throw new IllegalArgumentException(
                "Text export replacement target does not exist");
        return new ReplacementPermit(destination,parentAttributes.fileKey(),
            parentAttributes.creationTime(),identity);
    }

    /** Create a new text export. Existing or concurrently appearing files win. */
    public static void save(Path file,String text) throws IOException {
        saveInternal(file,text,null,null);
    }

    /** Replace only the exact file identity authorized before confirmation. */
    public static void save(Path file,String text,ReplacementPermit permit)
            throws IOException {
        if(permit==null)
            throw new IllegalArgumentException(
                "Missing text export replacement permit");
        Path destination=normalize(file);
        if(!destination.equals(permit.destination))
            throw new IllegalArgumentException(
                "Text export replacement permit belongs to another destination");
        permit.claim();
        saveInternal(destination,text,permit,null);
    }

    /** Package-private deterministic race hook for pure-Java regressions. */
    static void saveForTest(Path file,String text,ReplacementPermit permit,
            Runnable beforePublish) throws IOException {
        Path destination=normalize(file);
        if(permit!=null) {
            if(!destination.equals(permit.destination))
                throw new IllegalArgumentException(
                    "Text export replacement permit belongs to another destination");
            permit.claim();
        }
        saveInternal(destination,text,permit,beforePublish);
    }

    private static Path normalize(Path file) {
        if(file==null)throw new IllegalArgumentException("Missing text export path");
        Path destination=file.toAbsolutePath().normalize();
        if(destination.getParent()==null || destination.getFileName()==null)
            throw new IllegalArgumentException("Text export path has no parent");
        return destination;
    }

    private static void saveInternal(Path file,String text,
            ReplacementPermit permit,Runnable beforePublish) throws IOException {
        if(text==null)throw new IllegalArgumentException("Missing text export content");
        Path destination=normalize(file);
        Path parent=destination.getParent();

        final Object parentKey;
        final FileTime parentCreation;
        final FileIdentity expected;
        if(permit==null) {
            BasicFileAttributes parentAttributes=stableParent(parent);
            parentKey=parentAttributes.fileKey();
            parentCreation=parentAttributes.creationTime();
            expected=null;
            requireSameDestination(destination,null);
        } else {
            parentKey=permit.parentKey;
            parentCreation=permit.parentCreationTime;
            expected=permit.destinationIdentity;
            requireSameParent(parent,parentKey,parentCreation);
            requireSameDestination(destination,expected);
        }

        byte[] bytes=text.getBytes(StandardCharsets.UTF_8);
        if(bytes.length>MAX_UTF8_BYTES)
            throw new IllegalArgumentException("Text export exceeds UTF-8 byte budget");

        Path temp=Files.createTempFile(parent,
            "."+destination.getFileName()+".ghidrassist-", ".tmp");
        FileIdentity tempIdentity=null;
        try {
            try {
                Files.setPosixFilePermissions(temp,
                    EnumSet.of(PosixFilePermission.OWNER_READ,
                        PosixFilePermission.OWNER_WRITE));
            } catch(UnsupportedOperationException ignored) {}

            try(FileChannel channel=FileChannel.open(temp,Set.of(
                    StandardOpenOption.WRITE,StandardOpenOption.TRUNCATE_EXISTING,
                    LinkOption.NOFOLLOW_LINKS))) {
                ByteBuffer buffer=ByteBuffer.wrap(bytes);
                while(buffer.hasRemaining())channel.write(buffer);
                channel.force(true);
            }
            tempIdentity=stableRegular(temp,
                "Text export temporary file identity is not stable");
            if(tempIdentity.size()!=bytes.length)
                throw new IllegalStateException(
                    "Text export temporary file size changed");

            if(beforePublish!=null)beforePublish.run();
            requireSameParent(parent,parentKey,parentCreation);
            requireSameDestination(destination,expected);

            if(expected==null) {
                try {
                    Files.createLink(destination,temp);
                } catch(FileAlreadyExistsException appeared) {
                    throw new IllegalArgumentException(
                        "Text export destination appeared during publication",
                        appeared);
                } catch(UnsupportedOperationException unsupported) {
                    throw new IllegalArgumentException(
                        "Text export creation requires same-filesystem hard-link support",
                        unsupported);
                }
            } else {
                try {
                    Files.move(temp,destination,StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
                    temp=null;
                    tempIdentity=null;
                } catch(AtomicMoveNotSupportedException unsupported) {
                    throw new IllegalArgumentException(
                        "Text export replacement requires atomic same-filesystem move",
                        unsupported);
                }
            }
        } finally {
            if(temp!=null && tempIdentity!=null)
                deleteIfSameIdentity(temp,tempIdentity);
            else if(temp!=null)
                Files.deleteIfExists(temp);
        }
    }

    private static boolean deleteIfSameIdentity(Path path,FileIdentity expected)
            throws IOException {
        if(path==null || expected==null ||
                !Files.exists(path,LinkOption.NOFOLLOW_LINKS))return true;
        FileIdentity current;
        try {
            current=stableRegular(path,
                "Text export temporary file changed before cleanup");
        } catch(RuntimeException|IOException changed) {
            return false;
        }
        if(!expected.equals(current))return false;
        Files.delete(path);
        return true;
    }
}
