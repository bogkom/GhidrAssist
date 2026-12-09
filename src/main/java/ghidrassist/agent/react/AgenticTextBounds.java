package ghidrassist.agent.react;

/**
 * UTF-16-safe bounded text used by Agentic prompts and durable review excerpts.
 *
 * Limits in Java Agentic code are Java String / UTF-16 code-unit limits.
 * A bounded prefix must never serialize half of a supplementary code point.
 */
final class AgenticTextBounds {
    private AgenticTextBounds() {}

    static String prefix(String input,int maxUnits) {
        if(input==null)return "";
        if(maxUnits<0)throw new IllegalArgumentException("Negative Agentic text bound");
        int end=Math.min(input.length(),maxUnits);
        StringBuilder out=new StringBuilder(end);
        for(int i=0;i<end;i++) {
            char current=input.charAt(i);
            if(Character.isHighSurrogate(current)) {
                if(i+1<end && Character.isLowSurrogate(input.charAt(i+1))) {
                    out.append(current).append(input.charAt(++i));
                    continue;
                }
                // A valid pair crossing the exact bound is omitted as a whole.
                if(i+1<input.length() && Character.isLowSurrogate(input.charAt(i+1)))
                    break;
                throw new IllegalArgumentException("Malformed UTF-16 Agentic text");
            }
            if(Character.isLowSurrogate(current))
                throw new IllegalArgumentException("Malformed UTF-16 Agentic text");
            out.append(current);
        }
        return out.toString();
    }

    static void requireWellFormed(String input) {
        if(input==null)return;
        for(int i=0;i<input.length();i++) {
            char current=input.charAt(i);
            if(Character.isHighSurrogate(current)) {
                if(i+1>=input.length() ||
                        !Character.isLowSurrogate(input.charAt(i+1)))
                    throw new IllegalArgumentException("Malformed UTF-16 Agentic text");
                i++;
            } else if(Character.isLowSurrogate(current)) {
                throw new IllegalArgumentException("Malformed UTF-16 Agentic text");
            }
        }
    }
}
