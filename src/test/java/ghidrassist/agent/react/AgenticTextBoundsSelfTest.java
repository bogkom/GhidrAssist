package ghidrassist.agent.react;

/** Pure Java GA-12/15 Unicode bounds regressions; no model or Ghidra calls. */
public final class AgenticTextBoundsSelfTest {
    private static int assertions;

    public static void main(String[] args) {
        prefixBoundaries();
        promptBoundaries();
        malformedInputRefused();
        System.out.println("AGENTIC UTF16 BOUNDS PASS: assertions="+assertions);
    }

    private static void prefixBoundaries() {
        String rocket=new String(Character.toChars(0x1f680));
        String source="A"+rocket+"B";
        check("A".equals(AgenticTextBounds.prefix(source,2)),
            "bound backs up before supplementary pair");
        check(("A"+rocket).equals(AgenticTextBounds.prefix(source,3)),
            "pair fits exactly in UTF-16 bound");
        check(source.equals(AgenticTextBounds.prefix(source,4)),
            "complete source retained");
        check(AgenticTextBounds.prefix(null,8).isEmpty(),"null remains empty");
    }

    private static void promptBoundaries() {
        String rocket=new String(Character.toChars(0x1f680));
        String planningContext="P".repeat(999)+rocket+"TAIL";
        String planning=ReActPrompts.getPlanningPrompt("Inspect hardware evidence",
            planningContext);
        check(validUtf16(planning),"planning prompt is valid UTF-16");
        check(planning.contains("P".repeat(999)+"\n... [truncated]"),
            "planning prompt omits pair crossing 1000-unit bound");
        check(!planning.contains(rocket),"planning boundary never keeps half/pair over cap");

        String investigationContext="I".repeat(1999)+rocket+"TAIL";
        String investigation=ReActPrompts.buildInvestigationPrompt(
            "Inspect hardware evidence",investigationContext,
            "- [->] inspect","No significant findings yet.",1);
        check(validUtf16(investigation),"investigation prompt is valid UTF-16");
        check(investigation.contains("I".repeat(1999)+"\n... [truncated]"),
            "investigation prompt omits pair crossing 2000-unit bound");
        check(!investigation.contains(rocket),
            "investigation boundary never keeps half/pair over cap");
    }

    private static void malformedInputRefused() {
        char high=(char)0xd83d,low=(char)0xde80;
        rejects(()->AgenticTextBounds.prefix("bad"+high+"x",20),
            "isolated high surrogate rejected");
        rejects(()->AgenticTextBounds.prefix("bad"+low+"x",20),
            "isolated low surrogate rejected");
        rejects(()->AgenticTextBounds.requireWellFormed("bad"+high),
            "full validation rejects malformed source");
        rejects(()->ReActPrompts.getPlanningPrompt(
            "Inspect hardware evidence","bad"+high+"context"),
            "prompt refuses malformed retained context");
    }

    private static boolean validUtf16(String input) {
        for(int i=0;i<input.length();i++) {
            char c=input.charAt(i);
            if(Character.isHighSurrogate(c)) {
                if(i+1>=input.length() ||
                        !Character.isLowSurrogate(input.charAt(i+1)))return false;
                i++;
            } else if(Character.isLowSurrogate(c))return false;
        }
        return true;
    }

    private static void rejects(Runnable action,String label) {
        boolean failed=false;
        try{action.run();}catch(IllegalArgumentException expected){failed=true;}
        check(failed,label);
    }

    private static void check(boolean condition,String label) {
        assertions++;
        if(!condition)throw new AssertionError(label);
    }
}
