package ghidrassist.hardware;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;

public final class HardwareTextExportFileIOSelfTest {
    private HardwareTextExportFileIOSelfTest() {}
    private static int assertions;

    private static void ok(boolean value,String reason) {
        assertions++;
        if(!value)throw new AssertionError(reason);
    }

    private static void denies(Throwing action,String reason) {
        boolean denied=false;
        try { action.run(); }
        catch(IllegalArgumentException|IllegalStateException|IOException expected) {
            denied=true;
        }
        ok(denied,reason);
    }

    @FunctionalInterface
    private interface Throwing { void run() throws IOException; }

    private static byte[] bytes(Path path)throws IOException {
        return Files.readAllBytes(path);
    }

    private static void noTemps(Path dir,Path... allowed)throws IOException {
        var allow=java.util.Set.of(allowed);
        try(var stream=Files.list(dir)) {
            for(Path path:stream.toList())
                ok(allow.contains(path),"unexpected text-export temp: "+path);
        }
    }

    public static void main(String[] args)throws Exception {
        Path dir=Files.createTempDirectory("ga-text-export-");
        Path file=dir.resolve("review.csv");
        Path other=dir.resolve("other.csv");
        try {
            String first="header\nα,review-only\n";
            HardwareTextExportFileIO.save(file,first);
            ok(Files.readString(file,StandardCharsets.UTF_8).equals(first),
                "create-only publication preserves exact UTF-8 text");
            noTemps(dir,file);

            denies(()->HardwareTextExportFileIO.save(file,"overwrite"),
                "create-only API never overwrites an existing export");
            ok(Files.readString(file).equals(first),
                "refused create-only write preserves prior export");

            var permit=HardwareTextExportFileIO.prepareReplacement(file);
            String second="replacement\nsource-only\n";
            HardwareTextExportFileIO.save(file,second,permit);
            ok(Files.readString(file).equals(second),
                "exact replacement permit publishes approved content");
            denies(()->HardwareTextExportFileIO.save(file,"retry",permit),
                "replacement permit is single-use");
            ok(Files.readString(file).equals(second),
                "reused permit cannot change published export");

            var wrongPathPermit=HardwareTextExportFileIO.prepareReplacement(file);
            denies(()->HardwareTextExportFileIO.save(other,"wrong path",wrongPathPermit),
                "permit cannot authorize another pathname");
            HardwareTextExportFileIO.save(file,"still usable",wrongPathPermit);
            ok(Files.readString(file).equals("still usable"),
                "wrong-path refusal does not consume unrelated-path check");
            noTemps(dir,file);

            // Replace the exact authorized file before final publication.
            // A same-owner regular file is still foreign if it is another inode.
            var stale=HardwareTextExportFileIO.prepareReplacement(file);
            byte[] foreign="foreign concurrent replacement".getBytes(
                StandardCharsets.UTF_8);
            denies(()->HardwareTextExportFileIO.saveForTest(file,"must not win",stale,()->{
                try {
                    Files.delete(file);
                    Files.write(file,foreign,StandardOpenOption.CREATE_NEW,
                        StandardOpenOption.WRITE);
                } catch(IOException failure) {
                    throw new RuntimeException(failure);
                }
            }),"stale permit refuses changed destination identity");
            ok(Arrays.equals(bytes(file),foreign),
                "foreign replacement survives stale permit refusal");
            noTemps(dir,file);

            Files.delete(file);
            byte[] appeared="foreign newly-created pathname".getBytes(
                StandardCharsets.UTF_8);
            denies(()->HardwareTextExportFileIO.saveForTest(file,"new export",null,()->{
                try {
                    Files.write(file,appeared,StandardOpenOption.CREATE_NEW,
                        StandardOpenOption.WRITE);
                } catch(IOException failure) {
                    throw new RuntimeException(failure);
                }
            }),"concurrently appearing file wins create-only publication");
            ok(Arrays.equals(bytes(file),appeared),
                "concurrent new file is never silently overwritten");
            noTemps(dir,file);

            Files.delete(file);
            Files.createDirectory(file);
            denies(()->HardwareTextExportFileIO.prepareReplacement(file),
                "directory cannot become overwrite target");
            denies(()->HardwareTextExportFileIO.save(file,"not a directory"),
                "directory cannot be overwritten by create-only export");
            ok(Files.isDirectory(file,LinkOption.NOFOLLOW_LINKS),
                "non-regular destination remains untouched");
            Files.delete(file);

            Path outside=Files.createTempFile("ga-text-outside-", ".txt");
            Files.writeString(outside,"outside");
            try {
                Files.createSymbolicLink(file,outside);
                denies(()->HardwareTextExportFileIO.prepareReplacement(file),
                    "symlink cannot become replacement target");
                denies(()->HardwareTextExportFileIO.save(file,"through link"),
                    "create-only export never follows final symlink");
                ok(Files.readString(outside).equals("outside"),
                    "symlink refusal preserves external file");
            } catch(UnsupportedOperationException unsupported) {
                // Platform without symlink support still exercises all other gates.
            } finally {
                Files.deleteIfExists(file);
                Files.deleteIfExists(outside);
            }

            HardwareTextExportFileIO.save(file,"final");
            var finalPermit=HardwareTextExportFileIO.prepareReplacement(file);
            Files.writeString(file,"same inode modified",StandardOpenOption.WRITE,
                StandardOpenOption.TRUNCATE_EXISTING);
            denies(()->HardwareTextExportFileIO.save(file,"stale metadata",finalPermit),
                "same inode modified after consent invalidates permit metadata");
            ok(Files.readString(file).equals("same inode modified"),
                "metadata-stale permit preserves changed destination");
            noTemps(dir,file);

            denies(()->HardwareTextExportFileIO.save(
                    dir.resolve("too-large.csv"),"x".repeat(
                        HardwareTextExportFileIO.MAX_UTF8_BYTES+1)),
                "UTF-8 byte budget is bounded before publication");

            System.out.println("HardwareTextExportFileIOSelfTest PASS assertions="+assertions);
        } finally {
            try(var stream=Files.list(dir)) {
                for(Path path:stream.toList())Files.deleteIfExists(path);
            }
            Files.deleteIfExists(dir);
        }
    }
}
