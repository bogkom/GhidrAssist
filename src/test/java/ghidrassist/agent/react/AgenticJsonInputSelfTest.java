package ghidrassist.agent.react;

import java.nio.charset.StandardCharsets;

/** Dependency-free strict UTF-8 and structural-bound regression for GA-12/15. */
public final class AgenticJsonInputSelfTest {
    private AgenticJsonInputSelfTest() {}
    private static int checks;
    private static void check(boolean ok,String message) {
        checks++;
        if(!ok)throw new AssertionError(message);
    }
    private static void reject(byte[] raw,String contains) {
        boolean denied=false;
        try { AgenticJsonInput.decode(raw); }
        catch(IllegalArgumentException expected) {
            denied=expected.getMessage()!=null &&
                expected.getMessage().contains(contains);
        }
        check(denied,"expected rejection: "+contains);
    }
    public static void main(String[] args) {
        String unicode="{\"text\":\"MC68332 😀\"}";
        check(AgenticJsonInput.decode(
                unicode.getBytes(StandardCharsets.UTF_8)).equals(unicode),
            "valid supplementary Unicode retained exactly");

        String accepted="{\"payload\":"+"[".repeat(63)+"0"+
            "]".repeat(63)+"}";
        check(AgenticJsonInput.decode(
                accepted.getBytes(StandardCharsets.UTF_8)).equals(accepted),
            "root plus 63 nested arrays is exact 64-level boundary");

        String rejected="{\"payload\":"+"[".repeat(64)+"0"+
            "]".repeat(64)+"}";
        reject(rejected.getBytes(StandardCharsets.UTF_8),"nesting exceeds 64");

        String quoted="{\"text\":\"[{\\\"nested\\\":true}]\",\"x\":[1]}";
        check(AgenticJsonInput.decode(
                quoted.getBytes(StandardCharsets.UTF_8)).equals(quoted),
            "brackets and escaped quotes inside JSON strings do not count");

        reject(new byte[]{'{','"', 'x','"',':','"',(byte)0xc3,0x28,'"', '}'},
            "Malformed Agentic JSON UTF-8");
        reject(new byte[]{'}'},"Malformed Agentic JSON structure");

        String malformed="{\"x\":[1}";
        check(AgenticJsonInput.decode(
                malformed.getBytes(StandardCharsets.UTF_8)).equals(malformed),
            "ordinary JSON grammar stays Gson responsibility");

        System.out.println("AgenticJsonInputSelfTest OK checks="+checks);
    }
}
