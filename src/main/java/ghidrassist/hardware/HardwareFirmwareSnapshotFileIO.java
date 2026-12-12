package ghidrassist.hardware;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

/**
 * Bounded local-file bridge for portable GA-14 snapshots.
 *
 * <p>This class has no Ghidra Program dependency and never mutates an input
 * snapshot. It reads canonical .ghfs bytes, can publish a separately encoded
 * snapshot through a bounded atomic/no-follow output path, delegates all
 * evidence validation to {@link HardwareFirmwareSnapshotCodec}, and invokes
 * the existing read-only comparator.</p>
 */
public final class HardwareFirmwareSnapshotFileIO {
    private HardwareFirmwareSnapshotFileIO() {}

    /**
     * Exact transport identity plus the decoded detached evidence. The
     * transport SHA-256 identifies the local .ghfs bytes that were read; it is
     * not a signature and does not authenticate firmware or hardware state.
     */
    public static final class Loaded {
        private final HardwareFirmwareComparison.Snapshot snapshot;
        private final String transportSha256;
        private final int byteCount;

        private Loaded(HardwareFirmwareComparison.Snapshot snapshot,
                String transportSha256,int byteCount) {
            this.snapshot=Objects.requireNonNull(snapshot,"snapshot");
            if(transportSha256==null ||
                    !transportSha256.matches("[0-9a-f]{64}") ||
                    byteCount<=0 ||
                    byteCount>HardwareFirmwareSnapshotCodec.MAX_FILE_BYTES)
                throw new IllegalArgumentException(
                    "Invalid portable snapshot transport identity");
            this.transportSha256=transportSha256;
            this.byteCount=byteCount;
        }

        public HardwareFirmwareComparison.Snapshot snapshot() {
            return snapshot;
        }
        public String transportSha256() {
            return transportSha256;
        }
        public int byteCount() {
            return byteCount;
        }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Loaded loaded))return false;
            return byteCount==loaded.byteCount &&
                snapshot.equals(loaded.snapshot) &&
                transportSha256.equals(loaded.transportSha256);
        }

        @Override public int hashCode() {
            return Objects.hash(snapshot,transportSha256,byteCount);
        }
    }

    public static final class Pair {
        private final Loaded left;
        private final Loaded right;
        private final HardwareFirmwareComparison.Report report;

        private Pair(Loaded left,Loaded right,
                HardwareFirmwareComparison.Report report) {
            this.left=Objects.requireNonNull(left,"left");
            this.right=Objects.requireNonNull(right,"right");
            this.report=Objects.requireNonNull(report,"report");
            if(report.left()!=left.snapshot() ||
                    report.right()!=right.snapshot())
                throw new IllegalArgumentException(
                    "Snapshot comparison result is not bound to loaded inputs");
        }

        public Loaded left() {
            return left;
        }
        public Loaded right() {
            return right;
        }
        public HardwareFirmwareComparison.Report report() {
            return report;
        }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Pair pair))return false;
            return left.equals(pair.left) &&
                right.equals(pair.right) &&
                report.equals(pair.report);
        }

        @Override public int hashCode() {
            return Objects.hash(left,right,report);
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

    /**
     * Atomically publish one canonical portable snapshot.
     *
     * <p>New destinations use an exclusive same-directory hard link from a
     * fully written/fsynced temporary inode, so concurrent creation cannot be
     * overwritten. Explicit replacement refuses symlink/non-regular
     * destinations and requires an atomic same-filesystem move. This method
     * never follows a final-component symlink.</p>
     */
    public static Loaded save(Path file,
            HardwareFirmwareComparison.Snapshot snapshot,
            boolean replaceExisting) throws IOException {
        if(file==null || snapshot==null)
            throw new IllegalArgumentException("Missing snapshot export input");
        Path destination=file.toAbsolutePath().normalize();
        Path parent=destination.getParent();
        if(parent==null || destination.getFileName()==null)
            throw new IllegalArgumentException("Snapshot export path has no parent");
        BasicFileAttributes parentAttributes=Files.readAttributes(
            parent,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        Object parentKey=parentAttributes.fileKey();
        FileTime parentCreationTime=parentAttributes.creationTime();
        if(!parentAttributes.isDirectory() || parentAttributes.isSymbolicLink() ||
                parentKey==null || parentCreationTime==null)
            throw new IllegalArgumentException(
                "Snapshot export parent must be a stable non-symlink directory");

        validateExportDestination(destination,replaceExisting);

        String encoded=HardwareFirmwareSnapshotCodec.encode(snapshot);
        byte[] bytes=encoded.getBytes(StandardCharsets.US_ASCII);
        if(bytes.length<=0 ||
                bytes.length>HardwareFirmwareSnapshotCodec.MAX_FILE_BYTES)
            throw new IllegalArgumentException(
                "Encoded snapshot exceeds portable transport bound");

        Path temporary=null;
        Object temporaryKey=null;
        FileTime temporaryCreationTime=null;
        long temporarySize=-1;
        boolean published=false;
        try {
            for(int attempt=0;attempt<32 && temporary==null;attempt++) {
                Path candidate=parent.resolve(
                    "."+destination.getFileName()+".ghidrassist-"+
                    UUID.randomUUID()+".tmp");
                try(FileChannel channel=FileChannel.open(candidate,Set.of(
                        StandardOpenOption.CREATE_NEW,
                        StandardOpenOption.WRITE,
                        LinkOption.NOFOLLOW_LINKS))) {
                    temporary=candidate;
                    ByteBuffer buffer=ByteBuffer.wrap(bytes);
                    while(buffer.hasRemaining())channel.write(buffer);
                    channel.force(true);
                } catch(java.nio.file.FileAlreadyExistsException collision) {
                    temporary=null;
                }
            }
            if(temporary==null)
                throw new IOException(
                    "Could not allocate same-directory snapshot temp file");

            BasicFileAttributes tempAttributes=Files.readAttributes(
                temporary,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
            temporaryKey=tempAttributes.fileKey();
            temporaryCreationTime=tempAttributes.creationTime();
            temporarySize=tempAttributes.size();
            if(!tempAttributes.isRegularFile() || tempAttributes.isSymbolicLink() ||
                    temporaryKey==null || temporaryCreationTime==null ||
                    temporarySize!=bytes.length)
                throw new IllegalArgumentException(
                    "Snapshot temp file identity is not stable");
            requireStableExportParent(parent,parentKey,parentCreationTime);

            // Re-check immediately before publication. A race that creates a
            // final symlink after this check is still safe: createLink refuses
            // an existing path, while atomic move replaces the directory entry
            // itself rather than following the symlink target.
            requireStableExportParent(parent,parentKey,parentCreationTime);
            validateExportDestination(destination,replaceExisting);
            if(replaceExisting) {
                try {
                    Files.move(temporary,destination,
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
                } catch(AtomicMoveNotSupportedException unsupported) {
                    throw new IllegalArgumentException(
                        "Snapshot replacement requires atomic same-filesystem move",
                        unsupported);
                }
                temporary=null;
            } else {
                try {
                    Files.createLink(destination,temporary);
                } catch(UnsupportedOperationException unsupported) {
                    throw new IllegalArgumentException(
                        "Snapshot creation requires same-filesystem hard-link support",
                        unsupported);
                }
                published=true;
            }

            published=true;
            try {
                requireStableExportParent(parent,parentKey,parentCreationTime);
                Loaded loaded=loadDetailed(destination);
                requireStableExportParent(parent,parentKey,parentCreationTime);
                String expectedSha=sha256(bytes);
                if(loaded.byteCount()!=bytes.length ||
                        !expectedSha.equals(loaded.transportSha256()))
                    throw new IllegalStateException(
                        "Published snapshot receipt does not match encoded bytes");
                return loaded;
            } catch(IOException|RuntimeException failure) {
                deleteIfSameFileIdentity(destination,temporaryKey,
                    temporaryCreationTime,temporarySize);
                published=false;
                throw failure;
            }
        } finally {
            if(temporary!=null)
                deleteIfSameFileIdentity(temporary,temporaryKey,
                    temporaryCreationTime,temporarySize);
        }
    }

    private static void requireStableExportParent(Path parent,
            Object expectedKey,FileTime expectedCreationTime) throws IOException {
        BasicFileAttributes current=Files.readAttributes(
            parent,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        if(!current.isDirectory() || current.isSymbolicLink() ||
                current.fileKey()==null || current.creationTime()==null ||
                !expectedKey.equals(current.fileKey()) ||
                !expectedCreationTime.equals(current.creationTime()))
            throw new IllegalArgumentException(
                "Snapshot export parent changed during publication");
    }

    private static void deleteIfSameFileIdentity(Path path,Object expectedKey,
            FileTime expectedCreationTime,long expectedSize) throws IOException {
        if(path==null || expectedKey==null || expectedCreationTime==null ||
                expectedSize<0 || !Files.exists(path,LinkOption.NOFOLLOW_LINKS))
            return;
        BasicFileAttributes current=Files.readAttributes(
            path,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        if(current.isRegularFile() && !current.isSymbolicLink() &&
                current.fileKey()!=null && current.creationTime()!=null &&
                expectedKey.equals(current.fileKey()) &&
                expectedCreationTime.equals(current.creationTime()) &&
                expectedSize==current.size())
            Files.delete(path);
    }

    private static void validateExportDestination(Path destination,
            boolean replaceExisting) throws IOException {
        if(!Files.exists(destination,LinkOption.NOFOLLOW_LINKS))
            return;
        BasicFileAttributes attributes=Files.readAttributes(
            destination,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        if(attributes.isSymbolicLink() || !attributes.isRegularFile())
            throw new IllegalArgumentException(
                "Snapshot export destination must be a regular non-symlink file");
        if(!replaceExisting)
            throw new IllegalArgumentException(
                "Snapshot export destination already exists");
    }

    public static Loaded loadDetailed(Path file) throws IOException {
        if(file==null)
            throw new IllegalArgumentException("Missing snapshot path");
        if(!Files.exists(file,LinkOption.NOFOLLOW_LINKS))
            throw new IllegalArgumentException(
                "Snapshot must be an existing local file");

        BasicFileAttributes before=Files.readAttributes(
            file,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        if(!before.isRegularFile() || before.isSymbolicLink())
            throw new IllegalArgumentException(
                "Snapshot must be an existing non-symlink regular file");
        Object beforeKey=before.fileKey();
        FileTime beforeCreationTime=before.creationTime();
        if(beforeKey==null || beforeCreationTime==null)
            throw new IllegalArgumentException(
                "Snapshot filesystem cannot provide stable file identity");

        long statedSize=before.size();
        if(statedSize<=0)
            throw new IllegalArgumentException("Snapshot file is empty");
        if(statedSize>HardwareFirmwareSnapshotCodec.MAX_FILE_BYTES)
            throw new IllegalArgumentException(
                "Snapshot exceeds 32 MiB transport bound");

        byte[] bytes;
        Set<java.nio.file.OpenOption> options=Set.of(
            StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS);
        try(SeekableByteChannel channel=Files.newByteChannel(file,options);
                InputStream input=Channels.newInputStream(channel)) {
            if(channel.size()!=statedSize)
                throw new IllegalArgumentException(
                    "Snapshot changed before bounded read");
            bytes=input.readNBytes(
                HardwareFirmwareSnapshotCodec.MAX_FILE_BYTES+1);
            if(bytes.length>HardwareFirmwareSnapshotCodec.MAX_FILE_BYTES ||
                    input.read()!=-1)
                throw new IllegalArgumentException(
                    "Snapshot exceeds 32 MiB transport bound");
        }

        BasicFileAttributes after=Files.readAttributes(
            file,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        requireStableReadIdentity(after,beforeKey,beforeCreationTime,
            statedSize,before.lastModifiedTime());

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
        HardwareFirmwareSnapshotCodec.requirePrivacyPreservingFileVersion(
            encoded);
        HardwareFirmwareComparison.Snapshot snapshot=
            HardwareFirmwareSnapshotCodec.decode(encoded);
        return new Loaded(snapshot,sha256(bytes),bytes.length);
    }

    private static void requireStableReadIdentity(
            BasicFileAttributes current,Object expectedKey,
            FileTime expectedCreationTime,long expectedSize,
            FileTime expectedLastModifiedTime) {
        if(current==null || expectedKey==null || expectedCreationTime==null ||
                expectedLastModifiedTime==null || expectedSize<0 ||
                !current.isRegularFile() || current.isSymbolicLink() ||
                current.fileKey()==null || current.creationTime()==null ||
                !expectedKey.equals(current.fileKey()) ||
                !expectedCreationTime.equals(current.creationTime()) ||
                expectedSize!=current.size() ||
                !expectedLastModifiedTime.equals(current.lastModifiedTime()))
            throw new IllegalArgumentException(
                "Snapshot changed or was replaced during read");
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

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch(NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 unavailable",impossible);
        }
    }
}
