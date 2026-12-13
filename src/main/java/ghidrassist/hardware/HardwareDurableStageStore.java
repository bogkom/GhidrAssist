package ghidrassist.hardware;

import java.io.*;
import java.nio.file.*;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.FileTime;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.Optional;
import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

/**
 * GA-12 durable, fail-closed, opt-in completed-stage byte storage.
 * Only a caller-supplied SHA-256 of the FULL current analysis input is
 * eligible: original firmware SHA and Ghidra modification number alone
 * never authenticate the current Listing after a Ghidra restart.
 */
public final class HardwareDurableStageStore {
    private HardwareDurableStageStore(){}
    public static final String SCHEMA="GA12-CFG-DISK-1";
    public static final int MAX_PAYLOAD_BYTES=4*1024*1024;
    static final int MAX_FILE_BYTES=MAX_PAYLOAD_BYTES+4096;
    private static final int MAX_HEADER_BYTES=2048;
    private static final int MAGIC=0x47413132;

    public record Key(String programIdSha256,String importedSha256,
                      String inputSha256,String analyzerSha256,
                      String language,boolean mc68332) {
        public Key {
            if(!hex(programIdSha256)||!hex(importedSha256)||
                    !hex(inputSha256)||!hex(analyzerSha256)||
                    language==null || language.isBlank() || language.length()>128)
                throw new IllegalArgumentException("Weak durable checkpoint key");
        }
    }
    private static boolean hex(String s){return s!=null && s.matches("[a-f0-9]{64}");}
    private static byte[] sha(byte[] bytes){
        try{return MessageDigest.getInstance("SHA-256").digest(bytes);}
        catch(NoSuchAlgorithmException e){throw new AssertionError(e);}
    }
    public static String hash(byte[] data){
        return java.util.HexFormat.of().formatHex(sha(data));
    }
    public static String hash(String data){
        return hash(data.getBytes(StandardCharsets.UTF_8));
    }
    public static Path checkpointPath(Path directory,Key key){
        if(directory==null || key==null)
            throw new IllegalArgumentException("Missing checkpoint path/key");
        return directory.resolve("ga12-"+key.programIdSha256()+".chk");
    }
    /**
     * The checkpoint SHA-256 is a corruption check, not a MAC. Reject
     * shared-writable POSIX locations: another local account could replace
     * a syntactically valid report together with its unkeyed checksum.
     * POSIX metadata is optional on other supported filesystems.
     */
    private static void rejectSharedWriter(Path path)throws IOException {
        try {
            var mode=Files.getPosixFilePermissions(path,NOFOLLOW_LINKS);
            if(mode.contains(PosixFilePermission.GROUP_WRITE) ||
                    mode.contains(PosixFilePermission.OTHERS_WRITE))
                throw new IOException(
                    "Refusing group/other-writable GA-12 checkpoint source");
        }catch(UnsupportedOperationException nonPosix) {
            // Do not infer POSIX permissions on a non-POSIX filesystem.
        }
    }
    private static void checkDirectory(Path dir)throws IOException{
        if(dir==null || Files.isSymbolicLink(dir) ||
                !Files.isDirectory(dir,NOFOLLOW_LINKS))
            throw new IOException("Checkpoint directory missing or unsafe");
        rejectSharedWriter(dir);
    }
    /**
     * An existing checkpoint slot must be a regular, non-shared-writable
     * file. A missing slot is normal. Do not replace directories, devices,
     * symlinks or an explicitly untrusted checkpoint as a side effect of
     * recomputing a report. This is a local filesystem safety check, not
     * authentication against concurrent hostile directory owners.
     */
    private record DestinationIdentity(Object fileKey,FileTime creationTime,
            FileTime lastModifiedTime,long size) {}

    private static DestinationIdentity captureDestination(Path target)
            throws IOException {
        BasicFileAttributes attrs;
        try {
            attrs=Files.readAttributes(target,BasicFileAttributes.class,
                NOFOLLOW_LINKS);
        }catch(NoSuchFileException absent) {
            return null;
        }
        if(!attrs.isRegularFile() || attrs.isSymbolicLink())
            throw new IOException("Refusing non-regular checkpoint destination");
        rejectSharedWriter(target);
        if(attrs.fileKey()==null || attrs.creationTime()==null ||
                attrs.lastModifiedTime()==null || attrs.size()<0)
            throw new IOException(
                "Checkpoint replacement target has no stable file identity");
        return new DestinationIdentity(attrs.fileKey(),attrs.creationTime(),
            attrs.lastModifiedTime(),attrs.size());
    }

    private static void requireSameDestination(Path target,
            DestinationIdentity expected) throws IOException {
        DestinationIdentity current=captureDestination(target);
        if(expected==null) {
            if(current!=null)
                throw new IOException(
                    "Checkpoint destination appeared during publication");
            return;
        }
        if(current==null || !expected.equals(current))
            throw new IOException(
                "Checkpoint destination changed during publication");
    }
    /** Exact byte prefix shared by the writer and the strict reader. */
    private static void writePrefix(DataOutputStream out,Key key)
            throws IOException {
        out.writeInt(MAGIC);
        out.writeUTF(SCHEMA);
        out.writeUTF(key.programIdSha256());
        out.writeUTF(key.importedSha256());
        out.writeUTF(key.inputSha256());
        out.writeUTF(key.analyzerSha256());
        out.writeUTF(key.language());
        out.writeBoolean(key.mc68332());
    }

    public static void save(Path directory,Key key,byte[] stage)
            throws IOException{
        save(directory,key,stage,null);
    }

    /**
     * Package-private deterministic race hook for the isolated regression.
     * Production callers use the public overload above. The hook runs only
     * after the complete temp file is fsynced and before the final
     * destination-identity check; it grants no replacement authority.
     */
    static void save(Path directory,Key key,byte[] stage,Runnable beforePublish)
            throws IOException{
        checkDirectory(directory);
        if(key==null || stage==null || stage.length==0 ||
                stage.length>MAX_PAYLOAD_BYTES)
            throw new IllegalArgumentException("Invalid complete-stage payload");
        Path target=checkpointPath(directory,key);
        DestinationIdentity originalDestination=captureDestination(target);
        ByteArrayOutputStream body=new ByteArrayOutputStream();
        try(DataOutputStream out=new DataOutputStream(body)){
            writePrefix(out,key);
            out.writeInt(stage.length);
            out.write(stage);
        }
        byte[] headerAndBody=body.toByteArray();
        if(headerAndBody.length>MAX_FILE_BYTES-32)
            throw new IllegalArgumentException("Checkpoint too large");
        Path temp=Files.createTempFile(directory,"ga12-",".tmp");
        try{
            try{
                Files.setPosixFilePermissions(temp,
                    EnumSet.of(PosixFilePermission.OWNER_READ,
                               PosixFilePermission.OWNER_WRITE));
            }catch(UnsupportedOperationException ignored){}
            // Flush the complete framed payload and checksum to storage
            // before publishing its name. A failed write/force leaves the
            // previous checkpoint intact. Atomic rename is still required;
            // this does not promise directory-entry persistence after a
            // power loss on every filesystem.
            try(FileChannel channel=FileChannel.open(temp,
                    StandardOpenOption.WRITE,StandardOpenOption.TRUNCATE_EXISTING,
                    NOFOLLOW_LINKS)){
                OutputStream output=Channels.newOutputStream(channel);
                output.write(headerAndBody);
                output.write(sha(headerAndBody));
                channel.force(true);
            }
            if(beforePublish!=null)beforePublish.run();
            // The publication permission is bound to the exact destination
            // state seen before the slow temp write. A new foreign file may
            // not be silently overwritten, and replacement authority applies
            // only to the same stable regular file identity.
            checkDirectory(directory);
            requireSameDestination(target,originalDestination);
            Files.move(temp,target,StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING);
        }finally{
            Files.deleteIfExists(temp);
        }
    }
    /**
     * The second Ghidra fingerprint is a consistency check, not a replacement
     * identity. Never write a completed report under a key first captured
     * AFTER the source CFG analysis. In particular, changed Listing/P-code,
     * source import, engine, language, project or MCU profile must not turn
     * stale evidence into a new restart checkpoint. The two Key records are
     * immutable and compare every field; this check does not authenticate
     * a hostile local writer or replace the independent generation/epoch gate.
     *
     * A mismatched/absent capture is a no-write cache miss. A matching
     * capture uses the existing atomic file replacement and permission gate.
     */
    static boolean saveIfSameSource(Path directory,Key atStart,Key atEnd,
            byte[] completeStage) throws IOException {
        if(atStart==null || atEnd==null || !atStart.equals(atEnd))
            return false;
        save(directory,atEnd,completeStage);
        return true;
    }

    /**
     * Read a file opened by the caller with an absolute byte limit. This
     * second bound is required even when an earlier file-size stat succeeded:
     * an external writer can grow/replace the checkpoint between stat/open.
     * The digest is a corruption check, not attacker authentication.
     */
    static Optional<byte[]> decodeBounded(InputStream source, Key key) {
        if(source==null || key==null)return Optional.empty();
        try {
            // At most one byte beyond the limit is read, even if the input
            // changes size during this operation or never reaches EOF.
            byte[] bytes=source.readNBytes(MAX_FILE_BYTES+1);
            if(bytes.length>MAX_FILE_BYTES ||
                    bytes.length<32+MAX_HEADER_BYTES/20)
                return Optional.empty();
            byte[] body=Arrays.copyOf(bytes,bytes.length-32);
            if(!MessageDigest.isEqual(sha(body),
                    Arrays.copyOfRange(bytes,bytes.length-32,bytes.length)))
                return Optional.empty();
            // Compare the actual bytes, not just decoded values. readUTF
            // accepts alternative modified-UTF encodings of ASCII and NUL;
            // readBoolean similarly accepts any nonzero byte. The frame
            // must use exactly the prefix emitted for the requested key.
            ByteArrayOutputStream prefix=new ByteArrayOutputStream();
            try(DataOutputStream out=new DataOutputStream(prefix)){
                writePrefix(out,key);
            }
            byte[] expected=prefix.toByteArray();
            if(body.length<expected.length+4 ||
                    !Arrays.equals(body,0,expected.length,
                        expected,0,expected.length))
                return Optional.empty();
            try(DataInputStream in=new DataInputStream(
                    new ByteArrayInputStream(body,expected.length,
                        body.length-expected.length))){
                int size=in.readInt();
                if(size<=0 || size>MAX_PAYLOAD_BYTES ||
                        size!=in.available())return Optional.empty();
                return Optional.of(in.readNBytes(size));
            }
        }catch(IOException|RuntimeException bad){
            return Optional.empty();
        }
    }

    /** Corrupt, stale, foreign or incomplete files are a cache miss. */
    public static Optional<byte[]> load(Path directory,Key key){
        if(key==null)return Optional.empty();
        try {
            checkDirectory(directory);
            Path path=checkpointPath(directory,key);
            BasicFileAttributes attrs=Files.readAttributes(path,
                BasicFileAttributes.class,NOFOLLOW_LINKS);
            if(!attrs.isRegularFile() || attrs.size()>MAX_FILE_BYTES ||
                    attrs.size()<32+MAX_HEADER_BYTES/20)
                return Optional.empty();
            rejectSharedWriter(path);
            // Refuse a symlink at the opened final file component even if
            // the path has changed since the non-following attribute check.
            try(InputStream input=Files.newInputStream(path,NOFOLLOW_LINKS)){
                return decodeBounded(input,key);
            }
        }catch(IOException|RuntimeException bad){
            return Optional.empty();
        }
    }
}
