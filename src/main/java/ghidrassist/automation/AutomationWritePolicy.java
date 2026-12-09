package ghidrassist.automation;

import ghidra.program.model.listing.Program;
import ghidra.framework.model.Project;
import java.nio.file.Path;

/**
 * Write capability for an explicitly launched local agent session.
 * This gate never grants write access merely because an RPC is authenticated.
 */
public final class AutomationWritePolicy {
    public enum Mode { READ_ONLY, AUTO_SAFE, FULL_CONTROL }

    private AutomationWritePolicy() {}

    public static Mode mode() {
        String configured=System.getProperty("ghidrassist.automation.writeMode","");
        if(configured.isBlank()) {
            // Preserve existing isolated synthetic CI pilot behavior only.
            return Boolean.getBoolean("ghidrassist.automation.syntheticWrites")
                ? Mode.AUTO_SAFE : Mode.READ_ONLY;
        }
        try {
            return Mode.valueOf(configured);
        } catch(IllegalArgumentException ex) {
            throw new IllegalStateException("Unknown automation write mode",ex);
        }
    }

    public static void requireSyntheticSafe(Program program, Project project) {
        if(mode()!=Mode.AUTO_SAFE)
            throw new IllegalStateException(
                "Synthetic writes require AUTO_SAFE automation mode");
        if(!Boolean.getBoolean("ghidrassist.automation.syntheticWrites") ||
                Boolean.getBoolean("ghidrassist.automation.reviewCopy"))
            throw new IllegalStateException(
                "Synthetic write test capability not exclusively enabled");
        if(program==null || project==null || program.getDomainFile()==null ||
                !program.getDomainFile().canSave() ||
                program.getDomainFile().isReadOnly())
            throw new IllegalStateException(
                "Writable synthetic project and program required");

        // The JVM capability flag is not an identity receipt. Bind every
        // prepare/commit/undo to the exact project and domain path selected
        // by the launcher/test harness, not merely a familiar filename.
        String expectedProject=System.getProperty(
            "ghidrassist.automation.project","");
        String expectedProgram=System.getProperty(
            "ghidrassist.automation.openProgram","");
        if(expectedProject.isBlank() || expectedProgram.isBlank() ||
                expectedProgram.startsWith("/") || expectedProgram.contains("..") ||
                expectedProgram.contains("\\") || expectedProgram.contains(":") ||
                expectedProgram.contains("//"))
            throw new IllegalStateException(
                "Synthetic project/program identity receipt incomplete");
        Path actualProject=Path.of(project.getProjectLocator().getLocation(),
            project.getProjectLocator().getName()+".gpr")
            .toAbsolutePath().normalize();
        String actualProgram=program.getDomainFile().getPathname();
        if(!actualProject.equals(
                Path.of(expectedProject).toAbsolutePath().normalize()) ||
                !("/"+expectedProgram).equals(actualProgram) ||
                !"synthetic-mmio.bin".equals(program.getName()))
            throw new IllegalStateException(
                "Active synthetic project/program differs from launch receipt");
    }

    /**
     * An explicit *copy-only* operator attestation. Neither a token nor a filename
     * proves a project was copied: launchers must require the user to supply a
     * separate working-copy project and verify it before granting this capability.
     */
    public static void requireReviewCopy(Program program, Project project) {
        if(mode()!=Mode.AUTO_SAFE ||
                !Boolean.getBoolean("ghidrassist.automation.reviewCopy") ||
                Boolean.getBoolean("ghidrassist.automation.syntheticWrites"))
            throw new IllegalStateException("Review-copy AUTO_SAFE capability not enabled");
        if(program==null || project==null || program.getDomainFile()==null ||
                !program.getDomainFile().canSave() || program.getDomainFile().isReadOnly())
            throw new IllegalStateException("Writable project copy and program required");
        String expectedProject=System.getProperty("ghidrassist.automation.reviewCopyProject","");
        String expectedProgram=System.getProperty("ghidrassist.automation.reviewCopyProgram","");
        String expectedHash=System.getProperty("ghidrassist.automation.reviewCopySha256","");
        if(expectedProject.isBlank() || !expectedProgram.startsWith("/") ||
                !expectedHash.matches("(?i)[0-9a-f]{64}"))
            throw new IllegalStateException("Review-copy identity receipt incomplete");
        Path actual=Path.of(project.getProjectLocator().getLocation(),
            project.getProjectLocator().getName()+".gpr").toAbsolutePath().normalize();
        if(!actual.equals(Path.of(expectedProject).toAbsolutePath().normalize()) ||
                !expectedProgram.equals(program.getDomainFile().getPathname()) ||
                program.getExecutableSHA256()==null ||
                !expectedHash.equalsIgnoreCase(program.getExecutableSHA256()))
            throw new IllegalStateException("Active project/program/source hash differs from copy receipt");
    }

    /** FULL_CONTROL is a declared capability, not blanket authorization. */
    public static void requireProductionWrite(Program program) {
        throw new IllegalStateException(
            "Production agent writes not enabled; use GUI Review/Apply or an isolated test fixture");
    }
}
