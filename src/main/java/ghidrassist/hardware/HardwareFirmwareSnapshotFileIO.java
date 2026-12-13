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
import java.util.concurrent.atomic.AtomicBoolean;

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
    private record FileIdentity(Object key,FileTime creationTime,
            FileTime lastModifiedTime,long size) {}

    private record ReplacementBackup(Path path,FileIdentity identity) {}

    /**
     * Opaque replacement consent receipt. It binds the pathname selected by
     * the UI to the exact parent directory and regular-file identity observed
     * before the user is asked to confirm replacement.
     */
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
                    "Snapshot replacement permit has already been consumed");
        }
    }

    public static ReplacementPermit prepareReplacement(Path file)
            throws IOException {
        if(file==null)
            throw new IllegalArgumentException("Missing snapshot replacement path");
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
        FileIdentity destinationIdentity=
            captureExportDestination(destination,true);
        if(destinationIdentity==null)
            throw new IllegalArgumentException(
                "Snapshot replacement target does not exist");
        return new ReplacementPermit(destination,parentKey,
            parentCreationTime,destinationIdentity);
    }

    /**
     * Publish a new portable snapshot without replacement authority.
     *
     * <p>If the destination already exists this method fails closed. Existing
     * snapshots may be replaced only with a {@link ReplacementPermit} captured
     * for that exact pathname, parent directory and file identity.</p>
     */
    public static Loaded save(Path file,
            HardwareFirmwareComparison.Snapshot snapshot) throws IOException {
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
        FileIdentity originalDestination=
            captureExportDestination(destination,false);
        return saveAuthorized(destination,snapshot,false,
            parentKey,parentCreationTime,originalDestination);
    }

    /**
     * Compatibility entry point for callers that previously selected overwrite
     * authority with a boolean.
     *
     * <p>The {@code true} path is intentionally no longer an authorization
     * mechanism. Callers must capture a {@link ReplacementPermit} before user
     * confirmation and pass that receipt to the permit overload. The
     * {@code false} path delegates to create-no-overwrite publication.</p>
     *
     * @deprecated use {@link #save(Path, HardwareFirmwareComparison.Snapshot)}
     *             for new files or {@link #save(Path,
     *             HardwareFirmwareComparison.Snapshot, ReplacementPermit)}
     *             for an authorized replacement
     */
    @Deprecated
    public static Loaded save(Path file,
            HardwareFirmwareComparison.Snapshot snapshot,
            boolean replaceExisting) throws IOException {
        if(replaceExisting)
            throw new IllegalArgumentException(
                "Snapshot replacement requires an exact ReplacementPermit");
        return save(file,snapshot);
    }

    public static Loaded save(Path file,
            HardwareFirmwareComparison.Snapshot snapshot,
            ReplacementPermit permit) throws IOException {
        if(file==null || snapshot==null || permit==null)
            throw new IllegalArgumentException(
                "Missing snapshot replacement authorization");
        Path destination=file.toAbsolutePath().normalize();
        if(!destination.equals(permit.destination))
            throw new IllegalArgumentException(
                "Snapshot replacement permit belongs to another destination");
        permit.claim();
        return saveAuthorized(destination,snapshot,true,
            permit.parentKey,permit.parentCreationTime,
            permit.destinationIdentity);
    }

    private static Loaded saveAuthorized(Path destination,
            HardwareFirmwareComparison.Snapshot snapshot,
            boolean replaceExisting,Object parentKey,
            FileTime parentCreationTime,FileIdentity originalDestination)
            throws IOException {
        Path parent=destination.getParent();
        if(parent==null || destination.getFileName()==null)
            throw new IllegalArgumentException("Snapshot export path has no parent");
        requireStableExportParent(parent,parentKey,parentCreationTime);
        requireSameExportDestination(destination,originalDestination);

        String encoded=HardwareFirmwareSnapshotCodec.encode(snapshot);
        byte[] bytes=encoded.getBytes(StandardCharsets.US_ASCII);
        if(bytes.length<=0 ||
                bytes.length>HardwareFirmwareSnapshotCodec.MAX_FILE_BYTES)
            throw new IllegalArgumentException(
                "Encoded snapshot exceeds portable transport bound");

        Path temporary=null;
        FileIdentity temporaryIdentity=null;
        ReplacementBackup backup=null;
        boolean replacementPublished=false;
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
            temporaryIdentity=stableRegularIdentity(
                tempAttributes,"Snapshot temp file identity is not stable");
            if(temporaryIdentity.size()!=bytes.length)
                throw new IllegalArgumentException(
                    "Snapshot temp file identity is not stable");
            requireStableExportParent(parent,parentKey,parentCreationTime);

            // Bind the final path to the exact state observed before any temp
            // write. replaceExisting=true is permission to replace THAT file,
            // not permission to overwrite an unrelated file that appears or
            // replaces it while the export is being prepared.
            requireSameExportDestination(destination,originalDestination);

            if(replaceExisting && originalDestination!=null) {
                backup=createReplacementBackup(
                    parent,destination,originalDestination);
                requireSameExportDestination(destination,originalDestination);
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
                replacementPublished=true;
            } else {
                // Initial absence must stay create-no-overwrite even when the
                // caller allowed replacement; a concurrent foreign file wins
                // and is never silently overwritten.
                try {
                    Files.createLink(destination,temporary);
                } catch(UnsupportedOperationException unsupported) {
                    throw new IllegalArgumentException(
                        "Snapshot creation requires same-filesystem hard-link support",
                        unsupported);
                }
                replacementPublished=true;
            }

            try {
                requireStableExportParent(parent,parentKey,parentCreationTime);
                Loaded loaded=loadDetailed(destination);
                requireStableExportParent(parent,parentKey,parentCreationTime);
                String expectedSha=sha256(bytes);
                if(loaded.byteCount()!=bytes.length ||
                        !expectedSha.equals(loaded.transportSha256()))
                    throw new IllegalStateException(
                        "Published snapshot receipt does not match encoded bytes");
                if(backup!=null) {
                    deleteReplacementBackup(backup);
                    backup=null;
                }
                return loaded;
            } catch(IOException|RuntimeException failure) {
                try {
                    if(backup!=null) {
                        rollbackReplacement(parent,parentKey,parentCreationTime,
                            destination,temporaryIdentity,backup);
                        backup=null;
                    } else {
                        deleteIfSameFileIdentity(destination,
                            temporaryIdentity.key(),temporaryIdentity.creationTime(),
                            temporaryIdentity.size());
                    }
                    replacementPublished=false;
                } catch(IOException|RuntimeException rollbackFailure) {
                    failure.addSuppressed(rollbackFailure);
                }
                throw failure;
            }
        } finally {
            if(temporary!=null && temporaryIdentity!=null)
                deleteIfSameFileIdentity(temporary,temporaryIdentity.key(),
                    temporaryIdentity.creationTime(),temporaryIdentity.size());
            // Before publication a backup is only an extra hard link to the
            // still-current old destination and may be removed. After a
            // failed published replacement, preserve it if rollback could not
            // prove that overwriting destination was safe.
            if(backup!=null && !replacementPublished)
                deleteReplacementBackup(backup);
        }
    }

    private static FileIdentity stableRegularIdentity(
            BasicFileAttributes attributes,String failureMessage) {
        if(attributes==null || !attributes.isRegularFile() ||
                attributes.isSymbolicLink() || attributes.fileKey()==null ||
                attributes.creationTime()==null ||
                attributes.lastModifiedTime()==null || attributes.size()<0)
            throw new IllegalArgumentException(failureMessage);
        return new FileIdentity(attributes.fileKey(),attributes.creationTime(),
            attributes.lastModifiedTime(),attributes.size());
    }

    private static FileIdentity captureExportDestination(
            Path destination,boolean replaceExisting) throws IOException {
        if(!Files.exists(destination,LinkOption.NOFOLLOW_LINKS))
            return null;
        FileIdentity identity=stableRegularIdentity(
            Files.readAttributes(destination,BasicFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS),
            "Snapshot export destination must be a stable regular non-symlink file");
        if(!replaceExisting)
            throw new IllegalArgumentException(
                "Snapshot export destination already exists");
        return identity;
    }

    private static void requireSameExportDestination(
            Path destination,FileIdentity expected) throws IOException {
        boolean exists=Files.exists(destination,LinkOption.NOFOLLOW_LINKS);
        if(expected==null) {
            if(exists)
                throw new IllegalArgumentException(
                    "Snapshot export destination appeared during publication");
            return;
        }
        if(!exists)
            throw new IllegalArgumentException(
                "Snapshot export destination disappeared during publication");
        FileIdentity current=stableRegularIdentity(
            Files.readAttributes(destination,BasicFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS),
            "Snapshot export destination changed during publication");
        if(!expected.equals(current))
            throw new IllegalArgumentException(
                "Snapshot export destination changed during publication");
    }

    private static ReplacementBackup createReplacementBackup(
            Path parent,Path destination,FileIdentity expected) throws IOException {
        for(int attempt=0;attempt<32;attempt++) {
            Path candidate=parent.resolve(
                "."+destination.getFileName()+".ghidrassist-backup-"+
                UUID.randomUUID()+".tmp");
            try {
                Files.createLink(candidate,destination);
            } catch(java.nio.file.FileAlreadyExistsException collision) {
                continue;
            } catch(UnsupportedOperationException unsupported) {
                throw new IllegalArgumentException(
                    "Snapshot replacement rollback requires hard-link support",
                    unsupported);
            }
            try {
                FileIdentity backupIdentity=stableRegularIdentity(
                    Files.readAttributes(candidate,BasicFileAttributes.class,
                        LinkOption.NOFOLLOW_LINKS),
                    "Snapshot replacement backup identity is not stable");
                requireSameExportDestination(destination,expected);
                if(!expected.equals(backupIdentity))
                    throw new IllegalArgumentException(
                        "Snapshot replacement backup does not match destination");
                return new ReplacementBackup(candidate,backupIdentity);
            } catch(IOException|RuntimeException failure) {
                deleteIfSameIdentity(candidate,expected);
                throw failure;
            }
        }
        throw new IOException("Could not allocate snapshot replacement backup");
    }

    private static void deleteReplacementBackup(ReplacementBackup backup)
            throws IOException {
        if(backup==null)return;
        if(!deleteIfSameIdentity(backup.path(),backup.identity()))
            throw new IllegalArgumentException(
                "Snapshot replacement backup changed before cleanup");
    }

    private static void rollbackReplacement(Path parent,Object parentKey,
            FileTime parentCreationTime,Path destination,
            FileIdentity publishedIdentity,ReplacementBackup backup)
            throws IOException {
        requireStableExportParent(parent,parentKey,parentCreationTime);
        if(publishedIdentity==null || backup==null)
            throw new IllegalArgumentException(
                "Missing snapshot replacement rollback identity");
        FileIdentity current=stableRegularIdentity(
            Files.readAttributes(destination,BasicFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS),
            "Published snapshot changed before rollback");
        if(!publishedIdentity.equals(current))
            throw new IllegalArgumentException(
                "Published snapshot changed before rollback");
        FileIdentity retained=stableRegularIdentity(
            Files.readAttributes(backup.path(),BasicFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS),
            "Snapshot replacement backup changed before rollback");
        if(!backup.identity().equals(retained))
            throw new IllegalArgumentException(
                "Snapshot replacement backup changed before rollback");
        try {
            Files.move(backup.path(),destination,
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING);
        } catch(AtomicMoveNotSupportedException unsupported) {
            throw new IllegalArgumentException(
                "Snapshot rollback requires atomic same-filesystem move",
                unsupported);
        }
        requireStableExportParent(parent,parentKey,parentCreationTime);
        FileIdentity restored=stableRegularIdentity(
            Files.readAttributes(destination,BasicFileAttributes.class,
                LinkOption.NOFOLLOW_LINKS),
            "Restored snapshot identity is not stable");
        if(!backup.identity().equals(restored))
            throw new IllegalStateException(
                "Snapshot rollback did not restore original destination");
    }

    private static boolean deleteIfSameIdentity(
            Path path,FileIdentity expected) throws IOException {
        if(path==null || expected==null ||
                !Files.exists(path,LinkOption.NOFOLLOW_LINKS))
            return false;
        BasicFileAttributes attributes=Files.readAttributes(
            path,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        FileIdentity current;
        try {
            current=stableRegularIdentity(attributes,
                "Snapshot cleanup candidate is not a stable regular file");
        } catch(IllegalArgumentException changed) {
            return false;
        }
        if(!expected.equals(current))return false;
        Files.delete(path);
        return true;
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
