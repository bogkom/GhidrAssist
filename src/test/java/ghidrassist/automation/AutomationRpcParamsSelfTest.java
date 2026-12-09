package ghidrassist.automation;

import java.util.Set;

/** Pure Java deterministic GA-18 closed RPC parameter-schema regression. */
public final class AutomationRpcParamsSelfTest {
    private static int assertions;

    public static void main(String[] args) {
        allMethodsAreClosed();
        protectedAndPagedSchemas();
        typoAndUnknownMethodRefused();
        System.out.println("AUTOMATION RPC PARAM SCHEMAS PASS: assertions="+assertions);
    }

    private static void allMethodsAreClosed() {
        eq(35,AutomationRpcParams.methodCountForTest(),"all v3 methods enumerated");
        for(String noArgs:new String[]{
                "session.status","listing.snapshot","decompiler.start",
                "analysis.bundle","function.snapshot","hardware.review.undo",
                "hardware.apply.undo","hardware.cancel","analysis.report.manifest",
                "hardware.task","ui.snapshot","hardware.analyze"}) {
            eq(Set.of(),AutomationRpcParams.allowedForTest(noArgs),
                noArgs+" takes no params");
            AutomationRpcParams.validate(noArgs,Set.of());
            rejects(()->AutomationRpcParams.validate(noArgs,Set.of("typo")),
                noArgs+" rejects ignored param");
        }
    }

    private static void protectedAndPagedSchemas() {
        eq(Set.of("index"),AutomationRpcParams.allowedForTest(
            "hardware.review.prepare"),"review prepare schema");
        eq(Set.of("token","name"),AutomationRpcParams.allowedForTest(
            "hardware.review.apply"),"review apply schema");
        eq(Set.of("token","name"),AutomationRpcParams.allowedForTest(
            "hardware.apply.commit"),"apply commit schema");
        eq(Set.of("filter","offset","limit","expected_revision",
                  "expected_generation","expected_filter"),
            AutomationRpcParams.allowedForTest("hardware.mmio.rows"),
            "MMIO pagination schema");
        eq(Set.of("origin","entry","max_depth","offset","limit",
                  "expected_revision","expected_root","expected_origin",
                  "expected_max_depth"),
            AutomationRpcParams.allowedForTest("analysis.paths"),
            "paths pagination schema");
        eq(Set.of("confirm_local_sidecar","expected_program_revision",
                  "expected_import_sha256","expected_program_path","profile",
                  "objective","source_file","output_file"),
            AutomationRpcParams.allowedForTest("agentic.review.binding.create"),
            "binding schema");
    }

    private static void typoAndUnknownMethodRefused() {
        AutomationRpcParams.validate("listing.range",
            Set.of("address","offset","limit","expected_revision"));
        rejects(()->AutomationRpcParams.validate("listing.range",
            Set.of("adress")),"address typo rejected");
        rejects(()->AutomationRpcParams.validate("hardware.review.apply",
            Set.of("token","name","approved")),"approval smuggling rejected");
        rejects(()->AutomationRpcParams.validate("not.a.method",Set.of()),
            "unknown method rejected");
        String huge="x".repeat(1_000_000);
        try {
            AutomationRpcParams.validate("session.status",Set.of(huge));
            throw new AssertionError("huge unknown field accepted");
        } catch(IllegalArgumentException expected) {
            check(expected.getMessage().length()<128,
                "unknown field is not reflected into bounded error");
            check(!expected.getMessage().contains(huge),
                "unknown field content absent from error");
        }
    }

    private static void rejects(Runnable action,String label) {
        boolean failed=false;
        try{action.run();}catch(IllegalArgumentException expected){failed=true;}
        check(failed,label);
    }

    private static void eq(Object expected,Object actual,String label) {
        check(expected.equals(actual),label);
    }

    private static void eq(int expected,int actual,String label) {
        check(expected==actual,label);
    }

    private static void check(boolean condition,String label) {
        assertions++;
        if(!condition)throw new AssertionError(label);
    }
}
