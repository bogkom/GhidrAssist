package ghidrassist.automation;

import java.util.Map;
import java.util.Set;

/**
 * Closed parameter-name schemas for every Automation API v3 method.
 *
 * <p>Type, value, revision/generation and authorization validation remains in
 * the existing endpoint code. This layer only guarantees that a typo or
 * unexpected field is never silently ignored before those validators run.</p>
 */
public final class AutomationRpcParams {
    private static final Set<String> NONE=Set.of();

    private static final Map<String,Set<String>> ALLOWED=Map.ofEntries(
        Map.entry("agentic.review.binding.create",Set.of(
            "confirm_local_sidecar","expected_program_revision",
            "expected_import_sha256","expected_program_path","profile",
            "objective","source_file","output_file")),
        Map.entry("agentic.findings.page",Set.of(
            "expected_program_revision","offset","limit","expected_run",
            "expected_findings_revision")),
        Map.entry("agentic.history.page",Set.of(
            "expected_program_revision","offset","limit","expected_run",
            "expected_findings_revision")),
        Map.entry("session.status",NONE),
        Map.entry("listing.snapshot",NONE),
        Map.entry("listing.range",Set.of(
            "address","offset","limit","expected_revision")),
        Map.entry("listing.goto",Set.of("address")),
        Map.entry("decompiler.start",NONE),
        Map.entry("decompiler.status",Set.of("task_id","offset","limit")),
        Map.entry("analysis.paths",Set.of(
            "origin","entry","max_depth","offset","limit","expected_revision",
            "expected_root","expected_origin","expected_max_depth")),
        Map.entry("analysis.bundle",NONE),
        Map.entry("function.snapshot",NONE),
        Map.entry("function.xrefs.body",Set.of(
            "direction","offset","limit","expected_revision","expected_entry",
            "expected_direction")),
        Map.entry("function.mmio.refs",Set.of(
            "offset","limit","expected_revision","expected_entry")),
        Map.entry("function.xrefs",Set.of(
            "offset","limit","expected_revision","expected_entry")),
        Map.entry("hardware.review.prepare",Set.of("index")),
        Map.entry("hardware.review.apply",Set.of("token","name")),
        Map.entry("hardware.review.undo",NONE),
        Map.entry("hardware.apply.prepare",Set.of("index")),
        Map.entry("hardware.apply.commit",Set.of("token","name")),
        Map.entry("hardware.apply.undo",NONE),
        Map.entry("ui.tab.select",Set.of("tab")),
        Map.entry("project.program.open",Set.of("path")),
        Map.entry("ui.table.select",Set.of("table","row")),
        Map.entry("hardware.cancel",NONE),
        Map.entry("hardware.source_pairs.page",Set.of(
            "offset","limit","expected_revision","expected_generation")),
        Map.entry("analysis.report.manifest",NONE),
        Map.entry("analysis.report",Set.of(
            "format","offset","limit","expected_revision","expected_generation")),
        Map.entry("analysis.export",Set.of(
            "format","offset","limit","expected_revision","expected_generation")),
        Map.entry("hardware.profile.select",Set.of("profile")),
        Map.entry("hardware.task",NONE),
        Map.entry("hardware.mmio.rows",Set.of(
            "filter","offset","limit","expected_revision",
            "expected_generation","expected_filter")),
        Map.entry("hardware.review.preview",Set.of(
            "offset","limit","expected_revision","expected_generation")),
        Map.entry("ui.snapshot",NONE),
        Map.entry("hardware.analyze",NONE)
    );

    private AutomationRpcParams() {}

    public static void validate(String method,Set<String> keys) {
        Set<String> allowed=ALLOWED.get(method);
        if(allowed==null)
            throw new IllegalArgumentException("Unknown method: "+method);
        for(String key:keys)
            if(!allowed.contains(key))
                // Do not reflect attacker-controlled parameter names into the
                // HTTP error response. The method is already bounded to 64.
                throw new IllegalArgumentException(
                    "Unknown Automation parameter for "+method);
    }

    static Set<String> allowedForTest(String method) {
        Set<String> allowed=ALLOWED.get(method);
        return allowed==null?null:Set.copyOf(allowed);
    }

    static int methodCountForTest() {
        return ALLOWED.size();
    }
}
