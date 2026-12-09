package ghidrassist.automation;

import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;

/** Pure Java GA-18 readiness publication regression. */
public final class AutomationReadyReceiptPublisherSelfTest {
    private static int assertions;

    public static void main(String[] args) throws Exception {
        Path root=Files.createTempDirectory("ga18-ready-publisher-");
        try {
            byte[] receipt=("{\"schema\":3,\"port\":37351,\"pid\":1234}\n")
                .getBytes(StandardCharsets.UTF_8);
            Path target=root.resolve("session.ready");
            AutomationReadyReceiptPublisher.publish(target,receipt);
            check(Files.isRegularFile(target,LinkOption.NOFOLLOW_LINKS),
                "published receipt is regular");
            check(Arrays.equals(receipt,Files.readAllBytes(target)),
                "published receipt bytes exact");
            try(var entries=Files.list(root)) {
                check(entries.noneMatch(path->
                    path.getFileName().toString().startsWith(
                        ".ghidrassist-ready-")),
                    "temporary receipt removed");
            }

            boolean collision=false;
            try {
                AutomationReadyReceiptPublisher.publish(
                    target,"replacement".getBytes(StandardCharsets.UTF_8));
            } catch(FileAlreadyExistsException expected) {
                collision=true;
            }
            check(collision,"existing receipt not replaced");
            check(Arrays.equals(receipt,Files.readAllBytes(target)),
                "collision leaves original bytes unchanged");

            boolean empty=false;
            try {
                AutomationReadyReceiptPublisher.publish(
                    root.resolve("empty.ready"),new byte[0]);
            } catch(java.io.IOException expected) {
                empty=true;
            }
            check(empty,"empty receipt refused");

            Path real=root.resolve("real-parent");
            Files.createDirectory(real);
            Path linked=root.resolve("linked-parent");
            try {
                Files.createSymbolicLink(linked,real);
                boolean refused=false;
                try {
                    AutomationReadyReceiptPublisher.publish(
                        linked.resolve("bad.ready"),receipt);
                } catch(java.io.IOException expected) {
                    refused=true;
                }
                check(refused,"symlinked readiness parent refused");
                check(!Files.exists(real.resolve("bad.ready"),
                    LinkOption.NOFOLLOW_LINKS),"symlink target untouched");
            } catch(UnsupportedOperationException |
                    java.nio.file.FileSystemException unsupported) {
                // Platform cannot create a test symlink; core publication
                // assertions above still execute.
            }

            System.out.println(
                "AUTOMATION READY RECEIPT PUBLICATION PASS: assertions="+
                assertions);
        } finally {
            try(var paths=Files.walk(root)) {
                paths.sorted(Comparator.reverseOrder()).forEach(path->{
                    try { Files.deleteIfExists(path); }
                    catch(Exception ignored) {}
                });
            }
        }
    }

    private static void check(boolean condition,String label) {
        assertions++;
        if(!condition)throw new AssertionError(label);
    }
}
