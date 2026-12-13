package ghidrassist.hardware;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.Arrays;
import static ghidrassist.hardware.HardwareDurableStageStore.*;

public final class HardwareDurableStageStoreSelfTest {
    private HardwareDurableStageStoreSelfTest(){}
    private static void ok(boolean b,String why){if(!b)throw new AssertionError(why);}
    /** Synthetic source can grow forever after an optimistic size check. */
    private static final class EndlessSource extends java.io.InputStream {
        int consumed;
        @Override public int read() {
            consumed++;return 0;
        }
        @Override public int read(byte[] bytes,int offset,int length) {
            Arrays.fill(bytes,offset,offset+length,(byte)0);
            consumed+=length;
            return length;
        }
    }
    private static byte[] rehash(byte[] body)throws Exception {
        byte[] frame=Arrays.copyOf(body,body.length+32);
        byte[] digest=java.security.MessageDigest.getInstance("SHA-256")
            .digest(body);
        System.arraycopy(digest,0,frame,body.length,32);
        return frame;
    }

    /** Overlong two-byte modified UTF spelling of an ASCII character. */
    private static byte[] overlongAscii(byte[] frame,int field)throws Exception {
        byte[] body=Arrays.copyOf(frame,frame.length-32);
        int start=4;
        for(int i=0;i<field;i++)
            start+=2+((body[start]&255)<<8)+(body[start+1]&255);
        int size=((body[start]&255)<<8)+(body[start+1]&255);
        int ascii=body[start+2]&255;
        ok(size>0 && ascii>0 && ascii<128,"ASCII header fixture");
        byte[] changed=new byte[body.length+1];
        System.arraycopy(body,0,changed,0,start);
        changed[start]=(byte)((size+1)>>>8);
        changed[start+1]=(byte)(size+1);
        changed[start+2]=(byte)(0xc0|(ascii>>>6));
        changed[start+3]=(byte)(0x80|(ascii&63));
        System.arraycopy(body,start+3,changed,start+4,body.length-start-3);
        // Verify that the former readUTF-based decoder saw identical values.
        try(var oldIn=new java.io.DataInputStream(new java.io.ByteArrayInputStream(body));
            var newIn=new java.io.DataInputStream(new java.io.ByteArrayInputStream(changed))){
            ok(oldIn.readInt()==newIn.readInt(),"same magic");
            for(int i=0;i<6;i++)ok(oldIn.readUTF().equals(newIn.readUTF()),
                "same decoded header field "+i);
            ok(Arrays.equals(oldIn.readAllBytes(),newIn.readAllBytes()),
                "same flag, length and payload");
        }
        return rehash(changed);
    }

    public static void main(String[] args)throws Exception {
        Path dir=Files.createTempDirectory("ga12-durable-synthetic-");
        try{
            String project=hash("isolated-project-id");
            String original=hash("synthetic-import-bytes");
            String input=hash("entire-program-analysis-state-v1");
            String code=hash("GhidrAssist-algorithm-v1");
            var identity=new Key(project,original,input,code,
                "68000:BE:32:CPU32",true);
            var data="read-only synthetic completed CFG evidence".getBytes(
                StandardCharsets.UTF_8);
            ok(load(dir,identity).isEmpty(),"fresh project is a cache miss");
            save(dir,identity,data);
            ok(Arrays.equals(load(dir,identity).orElseThrow(),data),
                "durable checkpoint survives independent disk load");
            ok(Arrays.equals(decodeBounded(
                    new java.io.ByteArrayInputStream(Files.readAllBytes(
                        checkpointPath(dir,identity))),identity).orElseThrow(),data),
                "bounded stream decode preserves exact existing checkpoint content");
            // GA-12: a second full-source fingerprint must be compared to
            // the source captured BEFORE the analysis, never replace it.
            // Every variant retains the same disk slot when project ID
            // matches, but must not overwrite the legitimate prior proof.
            var recreatedKey=new Key(project,original,input,code,
                "68000:BE:32:CPU32",true);
            ok(saveIfSameSource(dir,identity,recreatedKey,data) &&
                Arrays.equals(load(dir,identity).orElseThrow(),data),
                "same complete pre/post-analysis source permits publication");
            byte[] trustedBytes=Files.readAllBytes(checkpointPath(dir,identity));
            byte[] otherStage="forged report from another source".getBytes(
                StandardCharsets.UTF_8);
            var staleInputs=java.util.Arrays.asList(
                new Key(project,original,hash("edited Listing"),code,
                    "68000:BE:32:CPU32",true),
                new Key(project,hash("changed import"),input,code,
                    "68000:BE:32:CPU32",true),
                new Key(project,original,input,hash("changed engine"),
                    "68000:BE:32:CPU32",true),
                new Key(project,original,input,code,"OTHER",true),
                new Key(project,original,input,code,
                    "68000:BE:32:CPU32",false),
                new Key(hash("other project"),original,input,code,
                    "68000:BE:32:CPU32",true));
            for(var changed:staleInputs){
                ok(!saveIfSameSource(dir,identity,changed,otherStage) &&
                    !saveIfSameSource(dir,changed,identity,otherStage) &&
                    Arrays.equals(Files.readAllBytes(
                        checkpointPath(dir,identity)),trustedBytes),
                    "pre/post source drift must never overwrite a proven checkpoint");
            }
            ok(!saveIfSameSource(dir,null,identity,otherStage) &&
                !saveIfSameSource(dir,identity,null,otherStage) &&
                Arrays.equals(Files.readAllBytes(
                    checkpointPath(dir,identity)),trustedBytes),
                "missing first capture or failed second capture never publishes");
            ok(Arrays.equals(load(dir,identity).orElseThrow(),data),
                "rejected replay publication preserves genuine existing evidence");
            // Tiny read chunks still form a valid record; no readAllBytes needed.
            byte[] exact=Files.readAllBytes(checkpointPath(dir,identity));
            var chunked=new java.io.ByteArrayInputStream(exact){
                @Override public synchronized int read(byte[] bytes,int off,int len){
                    return super.read(bytes,off,Math.min(7,len));
                }
            };
            ok(Arrays.equals(decodeBounded(chunked,identity).orElseThrow(),data),
                "partial InputStream reads do not corrupt checkpoint decode");
            var endless=new EndlessSource();
            ok(decodeBounded(endless,identity).isEmpty() &&
                endless.consumed==MAX_FILE_BYTES+1,
                "file growth after stat cannot cause an unbounded read");
            ok(decodeBounded(null,identity).isEmpty() &&
                decodeBounded(new java.io.ByteArrayInputStream(exact),null).isEmpty(),
                "missing stream/key must remain a cache miss");

            ok(load(dir,new Key(project,original,
                hash("same-import-but-modified-ghidra-listing"),code,
                "68000:BE:32:CPU32",true)).isEmpty(),
                "Ghidra analysis edits reject stale import-SHA-only match");
            ok(load(dir,new Key(project,original,input,
                hash("new-extension-bytecode"),"68000:BE:32:CPU32",true)).isEmpty(),
                "changed analysis engine cannot reuse previous findings");
            ok(load(dir,new Key(project,original,input,code,
                "68000:BE:32:CPU32",false)).isEmpty(),
                "different MCU selection cannot reuse checkpoint");
            ok(load(dir,new Key(hash("another-project"),original,input,code,
                "68000:BE:32:CPU32",true)).isEmpty(),
                "same firmware from different project cannot cross-reuse");
            ok(load(dir,new Key(project,original,input,code,
                "OTHER",true)).isEmpty(),"language mismatch fails closed");
            Path file=checkpointPath(dir,identity);
            byte[] correct=Files.readAllBytes(file);

            // GA-12 publication identity: permission to refresh an existing
            // cache slot applies only to the exact regular file observed
            // before the potentially slow temp write. A same-owner
            // replacement in that window is foreign and must survive.
            byte[] foreignReplacement="foreign concurrent checkpoint".getBytes(
                StandardCharsets.UTF_8);
            boolean raceRefused=false;
            try {
                save(dir,identity,otherStage,()->{
                    try {
                        Files.delete(file);
                        Files.write(file,foreignReplacement,
                            StandardOpenOption.CREATE_NEW,
                            StandardOpenOption.WRITE);
                    } catch(IOException failure) {
                        throw new RuntimeException(failure);
                    }
                });
            } catch(IOException expected) {
                raceRefused=true;
            }
            ok(raceRefused &&
                Arrays.equals(Files.readAllBytes(file),foreignReplacement) &&
                load(dir,identity).isEmpty(),
                "changed destination identity is never overwritten by durable refresh");
            try(var entries=Files.list(dir)) {
                ok(entries.toList().equals(java.util.List.of(file)),
                    "refused replacement race leaves no durable temp file");
            }
            Files.write(file,correct,StandardOpenOption.WRITE,
                StandardOpenOption.TRUNCATE_EXISTING);
            ok(Arrays.equals(load(dir,identity).orElseThrow(),data),
                "canonical checkpoint can be restored after replacement-race refusal");

            // A missing slot is create-only for the duration of one save.
            // If another process creates the pathname after preflight, the
            // durable cache must not use REPLACE_EXISTING to erase it.
            var appearedKey=new Key(hash("different-project-for-create-race"),
                original,input,code,"68000:BE:32:CPU32",true);
            Path appeared=checkpointPath(dir,appearedKey);
            byte[] appearedBytes="foreign newly-created slot".getBytes(
                StandardCharsets.UTF_8);
            raceRefused=false;
            try {
                save(dir,appearedKey,data,()->{
                    try {
                        Files.write(appeared,appearedBytes,
                            StandardOpenOption.CREATE_NEW,
                            StandardOpenOption.WRITE);
                    } catch(IOException failure) {
                        throw new RuntimeException(failure);
                    }
                });
            } catch(IOException expected) {
                raceRefused=true;
            }
            ok(raceRefused &&
                Arrays.equals(Files.readAllBytes(appeared),appearedBytes) &&
                load(dir,appearedKey).isEmpty(),
                "concurrent creation of missing checkpoint slot wins without overwrite");
            Files.delete(appeared);
            // The on-disk boolean is a single canonical byte. Java's
            // readBoolean would otherwise accept 2 as true, even though
            // this is not a frame our writer can emit.
            byte[] noncanonical=correct.clone();
            try(var header=new java.io.DataInputStream(
                    new java.io.ByteArrayInputStream(noncanonical))){
                header.readInt();
                for(int i=0;i<6;i++)header.readUTF();
                int flag=noncanonical.length-header.available();
                ok(noncanonical[flag]==1,"canonical MC68332 flag location");
                noncanonical[flag]=2;
            }
            byte[] recomputed=java.security.MessageDigest.getInstance("SHA-256")
                .digest(Arrays.copyOf(noncanonical,noncanonical.length-32));
            System.arraycopy(recomputed,0,noncanonical,
                noncanonical.length-32,32);
            Files.write(file,noncanonical);
            ok(load(dir,identity).isEmpty(),
                "noncanonical MCU flag rejected even with valid digest");
            // All six UTF fields must match the writer's exact byte spelling,
            // not merely decode to the same String with a valid checksum.
            for(int field=0;field<6;field++){
                Files.write(file,overlongAscii(correct,field));
                ok(load(dir,identity).isEmpty(),
                    "overlong modified UTF in header field "+field+" refused");
            }
            Files.write(file,correct);
            ok(Arrays.equals(load(dir,identity).orElseThrow(),data),
                "canonical frame still accepted after all malformed headers");
            // Modified UTF has its own canonical representation of NUL,
            // supplementary characters and non-ASCII BMP characters.
            var unicodeKey=new Key(project,original,input,code,
                "CPU32-"+(char)0+"-\u03a9-\ud83d\ude00",true);
            save(dir,unicodeKey,data);
            ok(Arrays.equals(load(dir,unicodeKey).orElseThrow(),data) &&
                load(dir,identity).isEmpty(),
                "canonical modified UTF survives exact-key comparison");
            save(dir,identity,data);
            var generic=new Key(project,original,input,code,
                "68000:BE:32:CPU32",false);
            save(dir,generic,otherStage);
            ok(Arrays.equals(load(dir,generic).orElseThrow(),otherStage) &&
                load(dir,identity).isEmpty(),
                "canonical false flag and replacement payload survive disk load");
            save(dir,identity,data);
            ok(Arrays.equals(Files.readAllBytes(file),correct),
                "canonical true frame restored by atomic replacement");
            byte[] damaged=correct.clone();
            damaged[damaged.length-40]^=0x7f;
            Files.write(file,damaged);
            ok(load(dir,identity).isEmpty(),"tampered digest is a miss");
            Files.write(file,Arrays.copyOf(correct,correct.length-5));
            ok(load(dir,identity).isEmpty(),"truncated file is a miss");
            Files.write(file,correct);
            ok(Arrays.equals(load(dir,identity).orElseThrow(),data),
                "unchanged stage restored after rejected corrupt snapshots");
            boolean refused=false;
            try{save(dir,identity,new byte[MAX_PAYLOAD_BYTES+1]);}
            catch(IllegalArgumentException e){refused=true;}
            ok(refused,"oversized stage rejected");
            ok(Arrays.equals(Files.readAllBytes(file),correct),
                "oversized save preserves previous canonical checkpoint");
            refused=false;
            try{save(dir,identity,new byte[0]);}
            catch(IllegalArgumentException e){refused=true;}
            ok(refused && Arrays.equals(Files.readAllBytes(file),correct),
                "empty save preserves previous checkpoint");
            byte[] max=new byte[MAX_PAYLOAD_BYTES];
            max[0]=42;
            max[max.length-1]=99;
            save(dir,identity,max);
            ok(Arrays.equals(load(dir,identity).orElseThrow(),max),
                "maximum legal payload accepted without truncation");
            save(dir,identity,data);
            ok(Arrays.equals(Files.readAllBytes(file),correct),
                "canonical small payload restored after maximum-size save");
            refused=false;
            try{new Key(project,original,original,code,"",true);}
            catch(IllegalArgumentException e){refused=true;}
            ok(refused,"empty analysis language rejected");
            // Sparse oversized file: metadata guard rejects it before
            // allocating its apparent length. Restoring exact bytes works.
            try(java.io.RandomAccessFile oversized=
                    new java.io.RandomAccessFile(file.toFile(),"rw")){
                oversized.setLength(MAX_FILE_BYTES+100L);
            }
            ok(load(dir,identity).isEmpty(),
                "oversized on-disk checkpoint refuses to load");
            Files.write(file,correct);
            ok(Arrays.equals(load(dir,identity).orElseThrow(),data),
                "oversized rejection cannot poison future valid loads");
            // A group/world-writable cache directory permits another
            // account to replace the report and its unkeyed checksum.
            // This is an opt-in local cache, not a trusted actor journal.
            if(Files.getFileStore(dir).supportsFileAttributeView("posix")) {
                var originalMode=Files.getPosixFilePermissions(dir);
                var restoredMode=Files.getPosixFilePermissions(file);
                try {
                    var shared=new java.util.HashSet<>(originalMode);
                    shared.add(java.nio.file.attribute.PosixFilePermission.GROUP_WRITE);
                    Files.setPosixFilePermissions(dir,shared);
                    refused=false;
                    try{save(dir,identity,data);}catch(IOException expected){
                        refused=true;
                    }
                    ok(refused && load(dir,identity).isEmpty(),
                        "group-writable checkpoint directory rejects save AND restore");
                    shared.remove(java.nio.file.attribute.PosixFilePermission.GROUP_WRITE);
                    shared.add(java.nio.file.attribute.PosixFilePermission.OTHERS_WRITE);
                    Files.setPosixFilePermissions(dir,shared);
                    refused=false;
                    try{save(dir,identity,data);}catch(IOException expected){
                        refused=true;
                    }
                    ok(refused && load(dir,identity).isEmpty(),
                        "other-writable cache directory never authenticates SHA record");
                }finally{
                    Files.setPosixFilePermissions(dir,originalMode);
                }
                ok(Arrays.equals(load(dir,identity).orElseThrow(),data),
                    "restored private directory permits unchanged valid checkpoint");
                try {
                    var sharedFile=new java.util.HashSet<>(restoredMode);
                    sharedFile.add(
                        java.nio.file.attribute.PosixFilePermission.GROUP_WRITE);
                    Files.setPosixFilePermissions(file,sharedFile);
                    ok(load(dir,identity).isEmpty(),
                        "group-writable checkpoint file rejected before decode");
                    refused=false;
                    try{save(dir,identity,otherStage);}
                    catch(IOException expected){refused=true;}
                    ok(refused && Arrays.equals(Files.readAllBytes(file),correct),
                        "group-writable destination not overwritten by recompute");
                    sharedFile.remove(
                        java.nio.file.attribute.PosixFilePermission.GROUP_WRITE);
                    sharedFile.add(
                        java.nio.file.attribute.PosixFilePermission.OTHERS_WRITE);
                    Files.setPosixFilePermissions(file,sharedFile);
                    ok(load(dir,identity).isEmpty(),
                        "world-writable checkpoint file rejected");
                    refused=false;
                    try{saveIfSameSource(dir,identity,identity,otherStage);}
                    catch(IOException expected){refused=true;}
                    ok(refused && Arrays.equals(Files.readAllBytes(file),correct),
                        "matching source keys cannot bypass unsafe destination");
                }finally{
                    Files.setPosixFilePermissions(file,restoredMode);
                }
                ok(Arrays.equals(load(dir,identity).orElseThrow(),data),
                    "owner-only checkpoint file remains restorable after safety tests");
            }
            // A non-regular slot must be rejected, even when it is an
            // empty directory that a platform's rename might replace.
            Files.delete(file);
            Files.createDirectory(file);
            refused=false;
            try{save(dir,identity,data);}
            catch(IOException expected){refused=true;}
            ok(refused && Files.isDirectory(file) && load(dir,identity).isEmpty(),
                "non-regular checkpoint slot remains untouched");
            try(var entries=Files.list(dir)){
                ok(entries.toList().equals(java.util.List.of(file)),
                    "rejected publication leaves no temporary checkpoint");
            }
            Files.delete(file);
            save(dir,identity,data);
            ok(Arrays.equals(load(dir,identity).orElseThrow(),data),
                "normal missing slot permits fresh publication after refusal");
            // A hostile redirect cannot trick checkpoint writes.
            Files.delete(file);
            Path outside=Files.createTempFile("ga12-other",".bin");
            Files.writeString(outside,"do not alter");
            try{
                Files.createSymbolicLink(file,outside);
                refused=false;
                try{save(dir,identity,data);}
                catch(IOException e){refused=true;}
                ok(refused && Files.readString(outside).equals("do not alter") &&
                    load(dir,identity).isEmpty(),
                    "symbolic-link destination never read/written");
            }finally{Files.deleteIfExists(file);Files.deleteIfExists(outside);}
            System.out.println("HardwareDurableStageStoreSelfTest OK");
        }finally{
            try(var stream=Files.list(dir)){
                for(Path p:stream.toList())Files.deleteIfExists(p);
            }
            Files.delete(dir);
        }
    }
}
