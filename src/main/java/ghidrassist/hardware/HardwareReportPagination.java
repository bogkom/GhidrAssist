package ghidrassist.hardware;

/**
 * Bounded UTF-16 pagination for Automation report/export text.
 *
 * Java String offsets are UTF-16 code-unit offsets. HTTP transport is UTF-8,
 * so an isolated surrogate produced by substring() would be replaced during
 * encoding and silently change source evidence. This helper never splits a
 * valid surrogate pair and fails closed on malformed UTF-16 in a returned
 * page or on a cursor placed inside a pair.
 */
public final class HardwareReportPagination {
    private HardwareReportPagination() {}

    public record Slice(String text,int nextOffset,boolean hasMore) {
        public Slice {
            if(text==null || nextOffset<0)
                throw new IllegalArgumentException("Invalid report slice");
        }
    }

    public static Slice slice(String content,int offset,int limit) {
        if(content==null || offset<0 || limit<1)
            throw new IllegalArgumentException("Invalid report pagination");

        int length=content.length();
        int start=Math.min(offset,length);

        // A continuation cursor must never point at the low half of a pair.
        if(start>0 && start<length &&
                Character.isLowSurrogate(content.charAt(start)) &&
                Character.isHighSurrogate(content.charAt(start-1)))
            throw new IllegalArgumentException(
                "Report offset splits UTF-16 surrogate pair");

        int end=(int)Math.min((long)length,(long)start+limit);
        if(end>start && end<length &&
                Character.isHighSurrogate(content.charAt(end-1)) &&
                Character.isLowSurrogate(content.charAt(end)))
            end--;

        // With limit=1 at a supplementary code point there is no non-empty
        // valid page inside the requested bound. Fail rather than loop with
        // more=true and zero progress or exceed the caller's limit.
        if(end==start && start<length)
            throw new IllegalArgumentException(
                "Report page limit cannot contain next Unicode code point");

        requireWellFormed(content,start,end);
        String text=content.substring(start,end);
        int nextOffset=offset+text.length();
        return new Slice(text,nextOffset,end<length);
    }

    private static void requireWellFormed(String content,int start,int end) {
        for(int i=start;i<end;i++) {
            char current=content.charAt(i);
            if(Character.isHighSurrogate(current)) {
                if(i+1>=end || !Character.isLowSurrogate(content.charAt(i+1)))
                    throw new IllegalArgumentException(
                        "Report contains malformed UTF-16");
                i++;
            } else if(Character.isLowSurrogate(current)) {
                throw new IllegalArgumentException(
                    "Report contains malformed UTF-16");
            }
        }
    }
}
