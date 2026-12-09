package ghidrassist.agent.react;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/**
 * Shared preflight for untrusted local Agentic JSON artifacts.
 *
 * The actual JSON grammar is still parsed by Gson. This guard only makes the
 * byte/text boundary canonical and bounds recursive structure before any
 * JsonElement tree or recursive canonicalization is created.
 */
public final class AgenticJsonInput {
    private AgenticJsonInput() {}
    public static final int MAX_NESTING=64;

    public static String decode(byte[] raw) {
        if(raw==null)throw new IllegalArgumentException("Missing Agentic JSON bytes");
        final String text;
        try {
            text=StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(raw)).toString();
        } catch(CharacterCodingException invalid) {
            throw new IllegalArgumentException("Malformed Agentic JSON UTF-8",invalid);
        }
        requireBoundedNesting(text);
        return text;
    }

    static void requireBoundedNesting(String text) {
        int depth=0;
        boolean quoted=false,escaped=false;
        for(int i=0;i<text.length();i++) {
            char ch=text.charAt(i);
            if(quoted) {
                if(escaped)escaped=false;
                else if(ch=='\\')escaped=true;
                else if(ch=='"')quoted=false;
                continue;
            }
            if(ch=='"') {
                quoted=true;
            } else if(ch=='{' || ch=='[') {
                if(++depth>MAX_NESTING)
                    throw new IllegalArgumentException(
                        "Agentic JSON nesting exceeds "+MAX_NESTING);
            } else if(ch=='}' || ch==']') {
                if(--depth<0)
                    throw new IllegalArgumentException(
                        "Malformed Agentic JSON structure");
            }
        }
        // Unterminated strings/brackets are rejected by Gson. Keeping that
        // responsibility there avoids maintaining a second JSON grammar.
    }
}
