package ghidrassist.hardware;

import java.nio.charset.StandardCharsets;

public final class HardwareReportPaginationSelfTest {
    private static int assertions;

    public static void main(String[] args) {
        asciiAndTerminalPages();
        supplementaryCodePointBoundary();
        invalidCursorAndMalformedInput();
        System.out.println("HARDWARE REPORT UTF16 PAGINATION PASS: assertions="+assertions);
    }

    private static void asciiAndTerminalPages() {
        var first=HardwareReportPagination.slice("abcd",0,3);
        check("abc".equals(first.text()),"ASCII text");
        check(first.nextOffset()==3,"ASCII next");
        check(first.hasMore(),"ASCII more");

        var last=HardwareReportPagination.slice("abcd",3,3);
        check("d".equals(last.text()),"last text");
        check(last.nextOffset()==4,"last next");
        check(!last.hasMore(),"last terminal");

        var beyond=HardwareReportPagination.slice("abcd",9,3);
        check(beyond.text().isEmpty(),"beyond empty");
        check(beyond.nextOffset()==9,"beyond cursor stable");
        check(!beyond.hasMore(),"beyond terminal");
    }

    private static void supplementaryCodePointBoundary() {
        String source="A\uD83D\uDE00B"; // A + U+1F600 + B, four UTF-16 units.

        // Candidate end=2 would cut high/low surrogate. The page backs up
        // one unit, and the next legal cursor starts at the high surrogate.
        var first=HardwareReportPagination.slice(source,0,2);
        check("A".equals(first.text()),"boundary backs up");
        check(first.nextOffset()==1,"boundary cursor");
        check(first.hasMore(),"boundary more");
        utf8RoundTrip(first.text());

        var middle=HardwareReportPagination.slice(source,1,2);
        check("\uD83D\uDE00".equals(middle.text()),"pair intact");
        check(middle.nextOffset()==3,"pair cursor");
        check(middle.hasMore(),"pair more");
        utf8RoundTrip(middle.text());

        var last=HardwareReportPagination.slice(source,3,2);
        check("B".equals(last.text()),"supplementary tail");
        check(last.nextOffset()==4,"supplementary terminal cursor");
        check(!last.hasMore(),"supplementary terminal");
        utf8RoundTrip(last.text());

        check((first.text()+middle.text()+last.text()).equals(source),
            "stitched content exact");
    }

    private static void invalidCursorAndMalformedInput() {
        String source="A\uD83D\uDE00B";
        expectFailure(()->HardwareReportPagination.slice(source,2,2),
            "cursor inside pair");
        expectFailure(()->HardwareReportPagination.slice(source,1,1),
            "limit cannot fit pair");
        expectFailure(()->HardwareReportPagination.slice("A\uD83DX",0,8),
            "isolated high surrogate");
        expectFailure(()->HardwareReportPagination.slice("A\uDE00X",0,8),
            "isolated low surrogate");
    }

    private static void utf8RoundTrip(String text) {
        String decoded=new String(text.getBytes(StandardCharsets.UTF_8),
            StandardCharsets.UTF_8);
        check(decoded.equals(text),"UTF-8 transport round trip");
    }

    private static void expectFailure(Runnable action,String label) {
        try {
            action.run();
            throw new AssertionError("Expected failure: "+label);
        } catch(IllegalArgumentException expected) {
            assertions++;
        }
    }

    private static void check(boolean value,String label) {
        assertions++;
        if(!value)throw new AssertionError(label);
    }
}
