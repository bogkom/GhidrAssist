package ghidrassist.agent.react;

import java.lang.reflect.Modifier;
import java.time.Duration;
import java.util.List;

public final class ReActResultSelfTest {
    private static int assertions;
    private static void yes(boolean condition,String message) {
        assertions++;
        if(!condition)throw new AssertionError(message);
    }

    public static void main(String[] args) throws Exception {
        var constructor=FindingsCache.TerminalSnapshot.class.getDeclaredConstructors()[0];
        yes(Modifier.isPrivate(constructor.getModifiers()),
            "terminal source receipt constructor must stay private");
        var snapshotMethod=ReActResult.Builder.class.getDeclaredMethod(
            "sourceSnapshot",FindingsCache.TerminalSnapshot.class);
        yes(!Modifier.isPublic(snapshotMethod.getModifiers()),
            "public result builders cannot certify source completeness");

        var raw=new ReActResult.Builder()
            .status(ReActResult.Status.SUCCESS)
            .answer("display-only answer")
            .findings(List.of("caller supplied"))
            .iterationSummaries(List.of("caller supplied"))
            .duration(Duration.ZERO)
            .build();
        yes(!raw.isSourceComplete() &&
            raw.toMarkdown().contains("INCOMPLETE / NOT CERTIFIED") &&
            raw.toMarkdown().contains("Treat this result as partial") &&
            raw.toSummary().contains("sourceComplete=false"),
            "ordinary builder success stays explicitly uncertified");

        var cache=new FindingsCache();
        cache.addFinding("SIMCR write candidate",
            "synthetic Listing source","listing",9);
        cache.addIterationSummary("untrusted model turn");
        var terminal=cache.terminalSnapshot();
        var certified=new ReActResult.Builder()
            .status(ReActResult.Status.SUCCESS)
            .answer("bounded synthesis")
            .sourceSnapshot(terminal)
            .iterationCount(1)
            .toolCallCount(1)
            .duration(Duration.ofSeconds(2))
            .build();
        yes(certified.isSourceComplete() &&
            certified.getFindings().equals(List.of("SIMCR write candidate")) &&
            certified.getIterationSummaries().equals(List.of("untrusted model turn")) &&
            certified.toMarkdown().contains("Evidence Source**: COMPLETE") &&
            certified.toSummary().contains("sourceComplete=true"),
            "one cache-owned terminal generation can certify the result");

        cache.addFinding("late evidence","new source","listing",8);
        cache.addIterationSummary("late model turn");
        yes(certified.isSourceComplete() && certified.getFindings().size()==1 &&
            certified.getIterationSummaries().size()==1,
            "issued terminal result is immutable across later cache edits");

        boolean immutable=false;
        try { terminal.findings().add("injected"); }
        catch(UnsupportedOperationException expected) { immutable=true; }
        yes(immutable && terminal.iterationSummaries().size()==1,
            "terminal snapshot lists are immutable");

        var incompleteCache=new FindingsCache();
        incompleteCache.addFinding("retained fact","synthetic Listing source","listing",7);
        incompleteCache.extractFromToolOutput("listing","SIMCR=0x40CA");
        var incomplete=new ReActResult.Builder()
            .status(ReActResult.Status.SUCCESS)
            .sourceSnapshot(incompleteCache.terminalSnapshot())
            .build();
        yes(!incomplete.isSourceComplete() &&
            incomplete.toMarkdown().contains("INCOMPLETE / NOT CERTIFIED"),
            "ignored nonblank source cannot be laundered by SUCCESS");

        var changedAfterSnapshot=new ReActResult.Builder()
            .status(ReActResult.Status.SUCCESS)
            .sourceSnapshot(terminal)
            .findings(List.of("replacement"))
            .build();
        yes(!changedAfterSnapshot.isSourceComplete(),
            "manual finding replacement invalidates snapshot certification");

        var cancelled=ReActResult.cancelled(cache,Duration.ZERO,3);
        yes(!cancelled.isSourceComplete() && cancelled.getToolCallCount()==3,
            "cancelled results remain uncertified and preserve observed calls");
        System.out.println("REACT RESULT SNAPSHOT PASS assertions="+assertions);
    }
}
