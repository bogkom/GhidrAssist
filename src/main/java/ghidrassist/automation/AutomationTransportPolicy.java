package ghidrassist.automation;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.regex.Pattern;

/** Canonical startup and Bearer transport selectors for Automation v3. */
public final class AutomationTransportPolicy {
    public static final int TOKEN_HEX_CHARS=64;
    public static final int AUTHORIZATION_CHARS="Bearer ".length()+TOKEN_HEX_CHARS;
    public static final int MAX_REQUEST_BYTES=65536;
    public static final int MAX_RESPONSE_BYTES=1048576;
    private static final Pattern SESSION_TOKEN=Pattern.compile("[0-9a-f]{64}");
    private static final Pattern DECIMAL_PORT=
        Pattern.compile("0|[1-9][0-9]{0,4}");

    private AutomationTransportPolicy() {}

    public static void requireRequestBytes(int bytes) {
        if(bytes<0 || bytes>MAX_REQUEST_BYTES)
            throw new IllegalArgumentException("Automation request too large");
    }

    /**
     * Fail before reading a body whose declared HTTP length already exceeds
     * the bounded RPC envelope. Null preserves valid chunked/unknown-length
     * requests, which remain protected by the independent readNBytes cap.
     */
    public static void requireDeclaredRequestLength(String contentLength) {
        if(contentLength==null)return;
        if(!contentLength.matches("[0-9]{1,19}"))
            throw new IllegalArgumentException(
                "Invalid Automation Content-Length");
        final long declared;
        try {
            declared=Long.parseLong(contentLength);
        } catch(NumberFormatException invalid) {
            throw new IllegalArgumentException(
                "Invalid Automation Content-Length",invalid);
        }
        if(declared>MAX_REQUEST_BYTES)
            throw new IllegalArgumentException("Automation request too large");
    }

    /**
     * Keep HTTP request framing single-valued before the body is consumed.
     * Chunked remains supported when Content-Length is absent; mixed framing
     * is refused instead of relying on implementation-specific precedence.
     */
    public static void requireRequestFraming(
            String contentLength,String transferEncoding) {
        if(transferEncoding!=null) {
            if(contentLength!=null)
                throw new IllegalArgumentException(
                    "Ambiguous Automation request framing");
            if(!"chunked".equalsIgnoreCase(transferEncoding))
                throw new IllegalArgumentException(
                    "Unsupported Automation Transfer-Encoding");
        }
        requireDeclaredRequestLength(contentLength);
    }

    public static void requireResponseBytes(int bytes) {
        if(bytes<0 || bytes>MAX_RESPONSE_BYTES)
            throw new IllegalStateException("Automation response too large");
    }

    public static boolean validToken(String token) {
        return token!=null && SESSION_TOKEN.matcher(token).matches();
    }

    /**
     * Null means the property was not supplied and preserves the documented
     * ephemeral-port default. An explicitly supplied value must be canonical
     * unsigned decimal, never Java Integer.decode syntax or a silent fallback.
     */
    public static int parsePort(String configured) {
        if(configured==null)return 0;
        if(!DECIMAL_PORT.matcher(configured).matches())
            throw new IllegalArgumentException(
                "Automation port must be canonical decimal 0..65535");
        int port=Integer.parseInt(configured);
        if(port>65535)
            throw new IllegalArgumentException(
                "Automation port must be canonical decimal 0..65535");
        return port;
    }

    /**
     * Bound public header shape before allocating comparison byte arrays.
     * Only the 64 hexadecimal token bytes remain secret-comparison material.
     */
    public static boolean bearerMatches(String token,String authorization) {
        if(!validToken(token) || authorization==null ||
                authorization.length()!=AUTHORIZATION_CHARS ||
                !authorization.startsWith("Bearer "))
            return false;
        byte[] expected=token.getBytes(StandardCharsets.US_ASCII);
        byte[] provided=authorization.substring("Bearer ".length())
            .getBytes(StandardCharsets.US_ASCII);
        return MessageDigest.isEqual(expected,provided);
    }
}
