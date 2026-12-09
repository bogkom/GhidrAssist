package ghidrassist.automation;

/** Pure Java deterministic GA-18 startup/auth transport regression. */
public final class AutomationTransportPolicySelfTest {
    private static int assertions;

    public static void main(String[] args) {
        canonicalPorts();
        boundedBearer();
        declaredRequestLengths();
        requestFraming();
        System.out.println("AUTOMATION TRANSPORT POLICY PASS: assertions="+assertions);
    }

    private static void canonicalPorts() {
        eq(0,AutomationTransportPolicy.parsePort(null),"absent property uses ephemeral port");
        eq(0,AutomationTransportPolicy.parsePort("0"),"explicit zero");
        eq(1,AutomationTransportPolicy.parsePort("1"),"lowest fixed port");
        eq(65535,AutomationTransportPolicy.parsePort("65535"),"highest fixed port");
        for(String invalid:new String[]{
                "", "00", "01", "+1", "-1", " 1", "1 ", "0x10", "010",
                "65536", "999999", "abc", "1_000"}) {
            rejects(()->AutomationTransportPolicy.parsePort(invalid),
                "reject noncanonical port "+invalid);
        }
    }

    private static void declaredRequestLengths() {
        AutomationTransportPolicy.requireDeclaredRequestLength(null);
        AutomationTransportPolicy.requireDeclaredRequestLength("0");
        AutomationTransportPolicy.requireDeclaredRequestLength("00001");
        AutomationTransportPolicy.requireDeclaredRequestLength(
            Integer.toString(AutomationTransportPolicy.MAX_REQUEST_BYTES));
        for(String invalid:new String[]{
                "", "-1", "+1", " 1", "1 ", "1.0", "abc",
                Integer.toString(AutomationTransportPolicy.MAX_REQUEST_BYTES+1),
                "9999999999999999999", "1".repeat(20)}) {
            rejects(()->AutomationTransportPolicy.requireDeclaredRequestLength(invalid),
                "reject invalid/oversized declared request length "+invalid);
        }
    }

    private static void requestFraming() {
        AutomationTransportPolicy.requireRequestFraming(null,null);
        AutomationTransportPolicy.requireRequestFraming("0",null);
        AutomationTransportPolicy.requireRequestFraming("65536",null);
        AutomationTransportPolicy.requireRequestFraming(null,"chunked");
        AutomationTransportPolicy.requireRequestFraming(null,"ChUnKeD");
        rejects(()->AutomationTransportPolicy.requireRequestFraming(
                "1","chunked"),
            "Content-Length plus Transfer-Encoding is ambiguous");
        for(String invalid:new String[]{"gzip","gzip, chunked","identity",""}) {
            rejects(()->AutomationTransportPolicy.requireRequestFraming(
                    null,invalid),
                "unsupported transfer coding "+invalid);
        }
        rejects(()->AutomationTransportPolicy.requireRequestFraming(
                "65537",null),
            "declared-size ceiling retained by framing policy");
    }

    private static void boundedBearer() {
        String token="a".repeat(AutomationTransportPolicy.TOKEN_HEX_CHARS);
        check(AutomationTransportPolicy.validToken(token),"canonical token accepted");
        check(AutomationTransportPolicy.bearerMatches(token,"Bearer "+token),
            "canonical bearer accepted");
        check(!AutomationTransportPolicy.bearerMatches(token,
            "Bearer "+"b".repeat(AutomationTransportPolicy.TOKEN_HEX_CHARS)),
            "wrong same-length token rejected");
        for(String invalid:new String[]{
                null,
                token,
                "bearer "+token,
                "Bearer "+token+"0",
                "Bearer "+token.substring(1),
                "Bearer "+"A".repeat(AutomationTransportPolicy.TOKEN_HEX_CHARS),
                "Bearer "+"ż".repeat(AutomationTransportPolicy.TOKEN_HEX_CHARS)}) {
            check(!AutomationTransportPolicy.bearerMatches(token,invalid),
                "malformed bearer rejected");
        }
        check(!AutomationTransportPolicy.validToken("A".repeat(64)),
            "uppercase token rejected");
        check(!AutomationTransportPolicy.validToken("a".repeat(63)),
            "short token rejected");
    }

    private static void rejects(Runnable action,String label) {
        boolean failed=false;
        try{action.run();}catch(IllegalArgumentException expected){failed=true;}
        check(failed,label);
    }

    private static void eq(int expected,int actual,String label) {
        check(expected==actual,label);
    }

    private static void check(boolean condition,String label) {
        assertions++;
        if(!condition)throw new AssertionError(label);
    }
}
