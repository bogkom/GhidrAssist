package ghidrassist.hardware;

import java.lang.reflect.Modifier;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.StandardCopyOption;
import java.nio.file.LinkOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Comparator;
import java.util.List;

public final class HardwareFirmwareSnapshotFileIOSelfTest {
    private HardwareFirmwareSnapshotFileIOSelfTest() {}

    private static final String SHA_A=
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String SHA_B=
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private static final String LANGUAGE=HardwareFirmwareComparison.MC68332_LANGUAGE;

    @FunctionalInterface
    private interface Checked {
        void run() throws Exception;
    }

    private static void ok(boolean value,String reason) {
        if(!value)throw new AssertionError(reason);
    }

    private static void rejected(Checked action,String reason) {
        boolean refused=false;
        try { action.run(); }
        catch(IllegalArgumentException expected) { refused=true; }
        catch(Exception unexpected) {
            throw new AssertionError(reason+" (unexpected exception)",unexpected);
        }
        ok(refused,reason);
    }

    private static String sha256(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(
            MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private static HardwareFirmwareComparison.Snapshot snapshot(
            String path,String sha,String language,int simcr) {
        return HardwareFirmwareComparison.snapshot(
            path,sha,language,"MC68332",7,
            List.of(new HardwareFirmwareComparison.RegisterObservation(
                0x100,0x120,"SIMCR",0xfffa00L,simcr,true,false)),
            true,0,
            List.of(),true,0,
            List.of(),true,0);
    }

    public static void main(String[] args) throws Exception {
        Path root=Files.createTempDirectory("ga14-offline-snapshot-");
        try {
            Path leftFile=root.resolve("left.ghfs");
            Path rightFile=root.resolve("right.ghfs");
            Path otherLanguage=root.resolve("other-language.ghfs");
            Path malformed=root.resolve("malformed.ghfs");
            Path legacyV1=root.resolve("legacy-v1.ghfs");
            Path nonAscii=root.resolve("non-ascii.ghfs");
            Path oversized=root.resolve("oversized.ghfs");
            Path symlink=root.resolve("left-link.ghfs");
            Path directory=root.resolve("not-a-snapshot");
            Path exported=root.resolve("exported.ghfs");
            Path permitTarget=root.resolve("permit-target.ghfs");
            Path permitOriginal=root.resolve("permit-original-preserved.tmp");
            Path permitOther=root.resolve("permit-other.ghfs");
            Path permitParent=root.resolve("permit-parent");
            Path permitParentOld=root.resolve("permit-parent-old");
            Path exportSymlink=root.resolve("export-link.ghfs");
            Path exportTarget=root.resolve("export-target.txt");
            Path exportRealParent=root.resolve("export-real-parent");
            Path exportParentLink=root.resolve("export-parent-link");
            Path swapParent=root.resolve("swap-parent");
            Path swappedParentOld=root.resolve("swap-parent-old");

            var leftSource=snapshot(
                "/private/workstation/project/Firmware A",SHA_A,LANGUAGE,0x40ca);
            var rightSource=snapshot(
                "C:\\Users\\owner\\Ghidra\\Firmware B",SHA_B,LANGUAGE,0x4848);
            Files.writeString(leftFile,
                HardwareFirmwareSnapshotCodec.encode(leftSource),
                StandardCharsets.US_ASCII);
            Files.writeString(rightFile,
                HardwareFirmwareSnapshotCodec.encode(rightSource),
                StandardCharsets.US_ASCII);

            var legacyEncoder=HardwareFirmwareSnapshotCodec.class
                .getDeclaredMethod("encodeVersion",
                    HardwareFirmwareComparison.Snapshot.class,int.class);
            legacyEncoder.setAccessible(true);
            String legacy=(String)legacyEncoder.invoke(
                null,leftSource,HardwareFirmwareSnapshotCodec.LEGACY_VERSION);
            var migrationOnly=HardwareFirmwareSnapshotCodec.decode(legacy);
            ok(migrationOnly.programPath().equals(leftSource.programPath()),
                "package-private legacy decoder must remain available for trusted migration");
            Files.writeString(legacyV1,legacy,StandardCharsets.US_ASCII);
            rejected(()->HardwareFirmwareSnapshotFileIO.loadDetailed(legacyV1),
                "public FileIO must reject path-bearing legacy v1 snapshots");
            rejected(()->HardwareFirmwareSnapshotFileIO.compare(
                    legacyV1,rightFile),
                "offline comparison must reject legacy input before any rendered path can leak");

            byte[] leftBefore=Files.readAllBytes(leftFile);
            byte[] rightBefore=Files.readAllBytes(rightFile);
            var pair=HardwareFirmwareSnapshotFileIO.compare(leftFile,rightFile);
            var pairAgain=HardwareFirmwareSnapshotFileIO.compare(leftFile,rightFile);
            ok(pair.equals(pairAgain) &&
                    pair.hashCode()==pairAgain.hashCode() &&
                    pair.left().equals(pairAgain.left()) &&
                    pair.left().hashCode()==pairAgain.left().hashCode() &&
                    pair.right().equals(pairAgain.right()) &&
                    pair.right().hashCode()==pairAgain.right().hashCode(),
                "independent reads of identical .ghfs inputs must yield equal transport receipts");
            var pairCtor=HardwareFirmwareSnapshotFileIO.Pair.class
                .getDeclaredConstructor(
                    HardwareFirmwareSnapshotFileIO.Loaded.class,
                    HardwareFirmwareSnapshotFileIO.Loaded.class,
                    HardwareFirmwareComparison.Report.class);
            pairCtor.setAccessible(true);
            boolean crossReadBindingRejected=false;
            try {
                pairCtor.newInstance(
                    pairAgain.left(),pairAgain.right(),pair.report());
            } catch(java.lang.reflect.InvocationTargetException expected) {
                crossReadBindingRejected=
                    expected.getCause() instanceof IllegalArgumentException;
            }
            ok(crossReadBindingRejected,
                "value equality must not weaken Pair binding to the exact loaded Snapshot objects");

            ok(HardwareFirmwareSnapshotFileIO.Loaded.class.getConstructors().length==0 &&
                    java.util.Arrays.stream(
                        HardwareFirmwareSnapshotFileIO.Loaded.class
                            .getDeclaredConstructors())
                        .allMatch(ctor->Modifier.isPrivate(ctor.getModifiers())) &&
                    HardwareFirmwareSnapshotFileIO.Pair.class.getConstructors().length==0 &&
                    java.util.Arrays.stream(
                        HardwareFirmwareSnapshotFileIO.Pair.class
                            .getDeclaredConstructors())
                        .allMatch(ctor->Modifier.isPrivate(ctor.getModifiers())),
                "transport receipt types must remain constructible only by FileIO");

            ok(pair.report().evidenceChanged(),
                "offline file comparison must surface changed evidence");
            ok(pair.report().exactCandidateChanges()==1 &&
                    pair.report().ambiguousChanges()==0,
                "complete non-uncertain SIMCR literals must be one exact candidate change");
            ok(!pair.report().sameOriginalExecutableSha(),
                "distinct import SHA metadata must remain distinct offline");
            ok(HardwareFirmwareSnapshotCodec.PORTABLE_PROGRAM_ID.equals(
                    pair.left().snapshot().programPath()) &&
                    HardwareFirmwareSnapshotCodec.PORTABLE_PROGRAM_ID.equals(
                    pair.right().snapshot().programPath()),
                "offline file comparison must use privacy-preserving v2 identities");
            ok(sha256(leftBefore).equals(pair.left().transportSha256()) &&
                    sha256(rightBefore).equals(pair.right().transportSha256()),
                "offline receipt must bind the exact bytes of both .ghfs inputs");
            ok(pair.left().byteCount()==leftBefore.length &&
                    pair.right().byteCount()==rightBefore.length,
                "offline receipt must retain exact bounded transport sizes");
            String rendered=pair.render();
            ok(rendered.contains(pair.left().transportSha256()) &&
                    rendered.contains(pair.right().transportSha256()) &&
                    rendered.contains("# GA-14 static firmware-configuration source diff"),
                "offline rendered receipt must bind transport identity to the GA-14 report");
            ok(!rendered.contains("/private/workstation") &&
                    !rendered.contains("C:\\Users\\owner"),
                "v2 offline receipt must not reintroduce redacted local Program paths");
            ok(!HardwareFirmwareSnapshotCodec.PORTABLE_PROGRAM_ID.equals(
                    migrationOnly.programPath()) &&
                    migrationOnly.programPath().contains("/private/workstation"),
                "legacy migration fixture must genuinely retain the private path that FileIO refuses");
            ok(Arrays.equals(leftBefore,Files.readAllBytes(leftFile)) &&
                    Arrays.equals(rightBefore,Files.readAllBytes(rightFile)),
                "offline comparison must not modify either input snapshot");

            var same=HardwareFirmwareSnapshotFileIO.compare(leftFile,leftFile);
            ok(!same.report().evidenceChanged(),
                "comparing one canonical file with itself must be evidence-equal");
            ok(same.left().transportSha256().equals(same.right().transportSha256()) &&
                    same.left().equals(same.right()) &&
                    same.left().hashCode()==same.right().hashCode(),
                "same-file comparison must expose equal transport receipts");

            rejected(()->snapshot(
                    "/ignored",SHA_B,"68000:BE:32:MC68020",0x4848),
                "non-CPU32 MC68332 snapshot must be rejected before file publication");
            ok(!Files.exists(otherLanguage),
                "invalid-language snapshot must not produce an offline artifact");

            Files.writeString(malformed,"not-a-ghfs\n",StandardCharsets.US_ASCII);
            rejected(()->HardwareFirmwareSnapshotFileIO.load(malformed),
                "malformed local file must be rejected");

            Files.write(nonAscii,new byte[]{(byte)0xff,'\n'});
            rejected(()->HardwareFirmwareSnapshotFileIO.load(nonAscii),
                "non-ASCII transport bytes must be rejected before parsing");

            try(var channel=Files.newByteChannel(oversized,
                    StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)) {
                channel.position(HardwareFirmwareSnapshotCodec.MAX_FILE_BYTES);
                channel.write(ByteBuffer.wrap(new byte[]{1}));
            }
            rejected(()->HardwareFirmwareSnapshotFileIO.load(oversized),
                "file larger than the portable transport bound must be rejected");

            Files.createDirectory(directory);
            rejected(()->HardwareFirmwareSnapshotFileIO.load(directory),
                "directory cannot be consumed as a portable snapshot");

            Files.createSymbolicLink(symlink,leftFile.getFileName());
            rejected(()->HardwareFirmwareSnapshotFileIO.load(symlink),
                "symlink to a valid portable snapshot must fail closed");

            var hardlink=root.resolve("left-hardlink.ghfs");
            Files.createLink(hardlink,leftFile);
            var hardLoaded=HardwareFirmwareSnapshotFileIO.loadDetailed(hardlink);
            ok(hardLoaded.transportSha256().equals(pair.left().transportSha256()) &&
                    hardLoaded.byteCount()==pair.left().byteCount() &&
                    hardLoaded.equals(pair.left()) &&
                    hardLoaded.hashCode()==pair.left().hashCode(),
                "ordinary hard link to the same canonical bytes yields the same Loaded receipt");

            BasicFileAttributes stableReadAttributes=Files.readAttributes(
                leftFile,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
            var readIdentityFence=HardwareFirmwareSnapshotFileIO.class
                .getDeclaredMethod("requireStableReadIdentity",
                    BasicFileAttributes.class,Object.class,FileTime.class,
                    long.class,FileTime.class);
            readIdentityFence.setAccessible(true);
            readIdentityFence.invoke(null,stableReadAttributes,
                stableReadAttributes.fileKey(),
                stableReadAttributes.creationTime(),
                stableReadAttributes.size(),
                stableReadAttributes.lastModifiedTime());
            boolean creationMismatchRejected=false;
            try {
                readIdentityFence.invoke(null,stableReadAttributes,
                    stableReadAttributes.fileKey(),
                    FileTime.fromMillis(
                        stableReadAttributes.creationTime().toMillis()+1),
                    stableReadAttributes.size(),
                    stableReadAttributes.lastModifiedTime());
            } catch(java.lang.reflect.InvocationTargetException expected) {
                creationMismatchRejected=
                    expected.getCause() instanceof IllegalArgumentException;
            }
            ok(creationMismatchRejected,
                "read identity fence must reject creation-time mismatch even when fileKey/size/mtime agree");

            rejected(()->HardwareFirmwareSnapshotFileIO.load(
                    root.resolve("missing.ghfs")),
                "missing local snapshot must be rejected");

            var captureDestination=HardwareFirmwareSnapshotFileIO.class
                .getDeclaredMethod("captureExportDestination",
                    Path.class,boolean.class);
            captureDestination.setAccessible(true);
            Class<?> fileIdentityType=captureDestination.getReturnType();
            var requireDestination=HardwareFirmwareSnapshotFileIO.class
                .getDeclaredMethod("requireSameExportDestination",
                    Path.class,fileIdentityType);
            requireDestination.setAccessible(true);
            var createBackup=HardwareFirmwareSnapshotFileIO.class
                .getDeclaredMethod("createReplacementBackup",
                    Path.class,Path.class,fileIdentityType);
            createBackup.setAccessible(true);
            Class<?> backupType=createBackup.getReturnType();
            var rollback=HardwareFirmwareSnapshotFileIO.class
                .getDeclaredMethod("rollbackReplacement",
                    Path.class,Object.class,FileTime.class,Path.class,
                    fileIdentityType,backupType);
            rollback.setAccessible(true);
            var backupPathAccessor=backupType.getDeclaredMethod("path");
            backupPathAccessor.setAccessible(true);

            Path appeared=root.resolve("appeared-during-export.ghfs");
            Object absent=captureDestination.invoke(null,appeared,true);
            ok(absent==null,"initially absent destination must capture absent state");
            Files.writeString(appeared,"FOREIGN",StandardCharsets.US_ASCII);
            boolean appearedRejected=false;
            try {
                requireDestination.invoke(null,appeared,absent);
            } catch(java.lang.reflect.InvocationTargetException expected) {
                appearedRejected=
                    expected.getCause() instanceof IllegalArgumentException;
            }
            ok(appearedRejected &&
                    Files.readString(appeared).equals("FOREIGN"),
                "file appearing after preflight must not become replaceExisting target");
            Files.delete(appeared);

            Path swapped=root.resolve("swapped-during-export.ghfs");
            Path swappedOriginal=root.resolve("swapped-original-preserved.tmp");
            Files.writeString(swapped,"ORIGINAL",StandardCharsets.US_ASCII);
            Object originalIdentity=captureDestination.invoke(null,swapped,true);
            Files.move(swapped,swappedOriginal);
            Files.writeString(swapped,"FOREIGN!",StandardCharsets.US_ASCII);
            boolean swappedRejected=false;
            try {
                requireDestination.invoke(null,swapped,originalIdentity);
            } catch(java.lang.reflect.InvocationTargetException expected) {
                swappedRejected=
                    expected.getCause() instanceof IllegalArgumentException;
            }
            ok(swappedRejected &&
                    Files.readString(swapped).equals("FOREIGN!"),
                "replaced regular inode must fail destination identity fence");
            Files.delete(swapped);
            Files.delete(swappedOriginal);

            BasicFileAttributes rollbackParent=Files.readAttributes(
                root,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
            Path rollbackDest=root.resolve("rollback-destination.ghfs");
            Path rollbackNew=root.resolve("rollback-new.tmp");
            Files.writeString(rollbackDest,"OLD_RECEIPT",StandardCharsets.US_ASCII);
            Object rollbackOld=captureDestination.invoke(null,rollbackDest,true);
            Object backup=createBackup.invoke(null,root,rollbackDest,rollbackOld);
            Path backupPath=(Path)backupPathAccessor.invoke(backup);
            Files.writeString(rollbackNew,"NEW_RECEIPT",StandardCharsets.US_ASCII);
            Object rollbackNewIdentity=
                captureDestination.invoke(null,rollbackNew,true);
            Files.move(rollbackNew,rollbackDest,
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING);
            rollback.invoke(null,root,rollbackParent.fileKey(),
                rollbackParent.creationTime(),rollbackDest,
                rollbackNewIdentity,backup);
            ok(Files.readString(rollbackDest).equals("OLD_RECEIPT") &&
                    !Files.exists(backupPath,LinkOption.NOFOLLOW_LINKS),
                "post-publication rollback must atomically restore old inode");
            Files.delete(rollbackDest);

            Path foreignDest=root.resolve("rollback-foreign.ghfs");
            Path foreignNew=root.resolve("rollback-foreign-new.tmp");
            Files.writeString(foreignDest,"OLD_KEEP",StandardCharsets.US_ASCII);
            Object foreignOld=captureDestination.invoke(null,foreignDest,true);
            Object foreignBackup=createBackup.invoke(
                null,root,foreignDest,foreignOld);
            Path foreignBackupPath=(Path)backupPathAccessor.invoke(foreignBackup);
            Files.writeString(foreignNew,"OUR_NEW",StandardCharsets.US_ASCII);
            Object foreignNewIdentity=
                captureDestination.invoke(null,foreignNew,true);
            Files.move(foreignNew,foreignDest,
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING);
            Path preservedPublished=root.resolve(
                "rollback-our-new-preserved.tmp");
            Files.move(foreignDest,preservedPublished);
            Files.writeString(foreignDest,"FOREIGN_NOW",StandardCharsets.US_ASCII);
            boolean foreignRollbackRejected=false;
            try {
                rollback.invoke(null,root,rollbackParent.fileKey(),
                    rollbackParent.creationTime(),foreignDest,
                    foreignNewIdentity,foreignBackup);
            } catch(java.lang.reflect.InvocationTargetException expected) {
                foreignRollbackRejected=
                    expected.getCause() instanceof IllegalArgumentException;
            }
            ok(foreignRollbackRejected &&
                    Files.readString(foreignDest).equals("FOREIGN_NOW") &&
                    Files.exists(foreignBackupPath,LinkOption.NOFOLLOW_LINKS) &&
                    Files.readString(foreignBackupPath).equals("OLD_KEEP"),
                "rollback must never overwrite foreign destination and must retain recovery backup");
            Files.delete(foreignDest);
            Files.delete(preservedPublished);
            Files.delete(foreignBackupPath);

            var permitSeed=HardwareFirmwareSnapshotFileIO.save(
                permitTarget,leftSource);
            byte[] permitSeedBytes=Files.readAllBytes(permitTarget);
            var stalePermit=HardwareFirmwareSnapshotFileIO.prepareReplacement(
                permitTarget);
            ok(HardwareFirmwareSnapshotFileIO.ReplacementPermit.class
                    .getConstructors().length==0 &&
                    java.util.Arrays.stream(
                        HardwareFirmwareSnapshotFileIO.ReplacementPermit.class
                            .getDeclaredConstructors())
                        .allMatch(ctor->Modifier.isPrivate(ctor.getModifiers())),
                "replacement permit must remain opaque and FileIO-sealed");
            Files.move(permitTarget,permitOriginal);
            Files.writeString(permitTarget,"FOREIGN_AFTER_DIALOG",
                StandardCharsets.US_ASCII);
            rejected(()->HardwareFirmwareSnapshotFileIO.save(
                    permitTarget,rightSource,stalePermit),
                "permit must refuse a destination swapped after user authorization");
            ok(Files.readString(permitTarget,StandardCharsets.US_ASCII)
                    .equals("FOREIGN_AFTER_DIALOG") &&
                    Arrays.equals(permitSeedBytes,Files.readAllBytes(permitOriginal)),
                "stale permit refusal must preserve both foreign and originally authorized bytes");
            Files.delete(permitTarget);
            Files.move(permitOriginal,permitTarget);
            rejected(()->HardwareFirmwareSnapshotFileIO.save(
                    permitTarget,rightSource,stalePermit),
                "failed replacement attempt must consume its permit");
            ok(Arrays.equals(permitSeedBytes,Files.readAllBytes(permitTarget)),
                "consumed permit retry must preserve the restored authorized bytes");

            var freshPermit=HardwareFirmwareSnapshotFileIO.prepareReplacement(
                permitTarget);
            var permitReplaced=HardwareFirmwareSnapshotFileIO.save(
                permitTarget,rightSource,freshPermit);
            byte[] permitReplacedBytes=Files.readAllBytes(permitTarget);
            ok(!Arrays.equals(permitSeedBytes,permitReplacedBytes) &&
                    permitReplaced.snapshot().executableSha256().equals(SHA_B),
                "fresh exact replacement permit must publish the confirmed target");
            rejected(()->HardwareFirmwareSnapshotFileIO.save(
                    permitTarget,leftSource,freshPermit),
                "replacement permit must become stale after successful replacement");
            ok(Arrays.equals(permitReplacedBytes,Files.readAllBytes(permitTarget)),
                "stale permit reuse must preserve current snapshot bytes");

            HardwareFirmwareSnapshotFileIO.save(permitOther,leftSource);
            var otherBefore=Files.readAllBytes(permitOther);
            rejected(()->HardwareFirmwareSnapshotFileIO.save(
                    permitOther,rightSource,
                    HardwareFirmwareSnapshotFileIO.prepareReplacement(permitTarget)),
                "replacement permit cannot authorize another pathname");
            ok(Arrays.equals(otherBefore,Files.readAllBytes(permitOther)),
                "wrong-path permit refusal must preserve unrelated snapshot");
            Files.delete(permitTarget);
            Files.delete(permitOther);

            Files.createDirectory(permitParent);
            Path parentBoundTarget=permitParent.resolve("bound.ghfs");
            HardwareFirmwareSnapshotFileIO.save(
                parentBoundTarget,leftSource);
            var parentBoundPermit=
                HardwareFirmwareSnapshotFileIO.prepareReplacement(
                    parentBoundTarget);
            Files.move(permitParent,permitParentOld);
            Files.createDirectory(permitParent);
            Path oldBoundTarget=permitParentOld.resolve("bound.ghfs");
            Path newBoundTarget=permitParent.resolve("bound.ghfs");
            Files.createLink(newBoundTarget,oldBoundTarget);
            rejected(()->HardwareFirmwareSnapshotFileIO.save(
                    newBoundTarget,rightSource,parentBoundPermit),
                "replacement permit must reject a swapped parent even when target inode is unchanged");
            ok(Arrays.equals(Files.readAllBytes(oldBoundTarget),
                    Files.readAllBytes(newBoundTarget)),
                "parent-swap refusal must preserve the authorized inode");
            Files.delete(newBoundTarget);
            Files.delete(permitParent);
            Files.delete(oldBoundTarget);
            Files.delete(permitParentOld);

            var saved=HardwareFirmwareSnapshotFileIO.save(
                exported,leftSource);
            byte[] exportedFirst=Files.readAllBytes(exported);
            ok(saved.byteCount()==exportedFirst.length &&
                    saved.transportSha256().equals(sha256(exportedFirst)) &&
                    HardwareFirmwareSnapshotCodec.PORTABLE_PROGRAM_ID.equals(
                        saved.snapshot().programPath()),
                "new snapshot export must return receipt for exact canonical bytes");
            rejected(()->HardwareFirmwareSnapshotFileIO.save(
                    exported,rightSource),
                "existing snapshot cannot be replaced without explicit permission");
            ok(Arrays.equals(exportedFirst,Files.readAllBytes(exported)),
                "refused no-replace export must preserve existing bytes");

            rejected(()->HardwareFirmwareSnapshotFileIO.save(
                    exported,rightSource,true),
                "legacy boolean overwrite authority must fail closed");
            ok(Arrays.equals(exportedFirst,Files.readAllBytes(exported)),
                "rejected legacy boolean overwrite must preserve existing bytes");

            var exportPermit=HardwareFirmwareSnapshotFileIO.prepareReplacement(
                exported);
            var replaced=HardwareFirmwareSnapshotFileIO.save(
                exported,rightSource,exportPermit);
            byte[] exportedSecond=Files.readAllBytes(exported);
            ok(!Arrays.equals(exportedFirst,exportedSecond) &&
                    replaced.transportSha256().equals(sha256(exportedSecond)) &&
                    replaced.snapshot().executableSha256().equals(SHA_B),
                "explicit replacement must atomically publish the new canonical snapshot");

            Files.writeString(exportTarget,"DO_NOT_TOUCH",StandardCharsets.US_ASCII);
            Files.createSymbolicLink(exportSymlink,exportTarget.getFileName());
            rejected(()->HardwareFirmwareSnapshotFileIO.prepareReplacement(
                    exportSymlink),
                "replacement permit preparation must refuse a symlink destination");
            ok(Files.readString(exportTarget,StandardCharsets.US_ASCII)
                    .equals("DO_NOT_TOUCH"),
                "refused symlink export must not modify the symlink target");

            Files.createDirectory(exportRealParent);
            Files.createSymbolicLink(exportParentLink,exportRealParent.getFileName());
            rejected(()->HardwareFirmwareSnapshotFileIO.save(
                    exportParentLink.resolve("through-parent-link.ghfs"),
                    leftSource),
                "snapshot export must refuse a symlink final parent directory");

            Files.createDirectory(swapParent);
            BasicFileAttributes originalParentAttributes=Files.readAttributes(
                swapParent,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
            Object originalParentKey=originalParentAttributes.fileKey();
            var originalParentCreation=originalParentAttributes.creationTime();
            ok(originalParentKey!=null,
                "test filesystem must expose parent fileKey for export fence");
            var parentFence=HardwareFirmwareSnapshotFileIO.class
                .getDeclaredMethod("requireStableExportParent",Path.class,
                    Object.class,java.nio.file.attribute.FileTime.class);
            parentFence.setAccessible(true);
            parentFence.invoke(null,swapParent,originalParentKey,originalParentCreation);
            Files.move(swapParent,swappedParentOld);
            Files.createDirectory(swapParent);
            boolean parentSwapRejected=false;
            try {
                parentFence.invoke(null,swapParent,originalParentKey,originalParentCreation);
            } catch(java.lang.reflect.InvocationTargetException expected) {
                parentSwapRejected=expected.getCause() instanceof IllegalArgumentException;
            }
            ok(parentSwapRejected,
                "replaced export parent path must fail stable-file identity fence");

            Path cleanupOwned=swappedParentOld.resolve("owned.tmp");
            Files.writeString(cleanupOwned,"owned",StandardCharsets.US_ASCII);
            BasicFileAttributes ownedAttributes=Files.readAttributes(
                cleanupOwned,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
            Object ownedKey=ownedAttributes.fileKey();
            var cleanup=HardwareFirmwareSnapshotFileIO.class
                .getDeclaredMethod("deleteIfSameFileIdentity",Path.class,Object.class,
                    java.nio.file.attribute.FileTime.class,long.class);
            cleanup.setAccessible(true);
            cleanup.invoke(null,cleanupOwned,ownedKey,
                ownedAttributes.creationTime(),ownedAttributes.size());
            ok(!Files.exists(cleanupOwned),
                "cleanup may remove the exact inode created by this publication");

            Path cleanupForeign=swappedParentOld.resolve("foreign.tmp");
            Files.writeString(cleanupForeign,"first",StandardCharsets.US_ASCII);
            BasicFileAttributes oldAttributes=Files.readAttributes(
                cleanupForeign,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
            Object oldKey=oldAttributes.fileKey();
            Files.delete(cleanupForeign);
            Files.writeString(cleanupForeign,"replacement",StandardCharsets.US_ASCII);
            cleanup.invoke(null,cleanupForeign,oldKey,
                oldAttributes.creationTime(),oldAttributes.size());
            ok(Files.readString(cleanupForeign,StandardCharsets.US_ASCII)
                    .equals("replacement"),
                "cleanup must not delete a replacement with a different fileKey");

            try(var entries=Files.list(root)) {
                ok(entries.noneMatch(path->
                        path.getFileName().toString().contains(".ghidrassist-") &&
                        path.getFileName().toString().endsWith(".tmp")),
                    "snapshot export must clean all same-directory temp files");
            }

            System.out.println("GA-14 offline two-snapshot file comparison: PASS");
        } finally {
            try(var paths=Files.walk(root)) {
                paths.sorted(Comparator.reverseOrder()).forEach(path->{
                    try { Files.deleteIfExists(path); }
                    catch(Exception ignored) {}
                });
            }
        }
    }
}
