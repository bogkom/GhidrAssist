package ghidrassist.automation;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;

import java.io.IOException;
import java.io.StringReader;
import java.util.HashSet;
import java.util.Set;

/**
 * Strict structural preflight for one already size-bounded, UTF-8-decoded
 * Automation request.
 *
 * <p>Gson's tree parser is convenient for dispatch, but request identity must
 * never depend on duplicate-key overwrite behavior or parser recursion
 * tolerance. This streaming pass decodes object names before comparing them,
 * so escaped aliases such as {@code "m\u0065thod"} collide with
 * {@code "method"}.</p>
 */
public final class AutomationJsonRequest {
    public static final int MAX_NESTING=64;
    public static final int MAX_INTEGER_TOKEN=64;
    public static final int MAX_FLOAT_TOKEN=128;

    private static final Set<String> ROOT_FIELDS=Set.of("method","params");

    private AutomationJsonRequest() {}

    private static void requireWellFormedUtf16(String value) {
        for(int i=0;i<value.length();i++) {
            char current=value.charAt(i);
            if(Character.isHighSurrogate(current)) {
                if(i+1>=value.length() ||
                        !Character.isLowSurrogate(value.charAt(i+1)))
                    throw new IllegalArgumentException(
                        "Malformed UTF-16 Automation JSON string");
                i++;
            } else if(Character.isLowSurrogate(current)) {
                throw new IllegalArgumentException(
                    "Malformed UTF-16 Automation JSON string");
            }
        }
    }

    private static void validateNumber(String token) {
        boolean floating=token.indexOf('.')>=0 ||
            token.indexOf('e')>=0 || token.indexOf('E')>=0;
        int max=floating?MAX_FLOAT_TOKEN:MAX_INTEGER_TOKEN;
        if(token.length()>max)
            throw new IllegalArgumentException(
                "Oversized Automation JSON number");
    }

    private static void validateValue(JsonReader reader,int depth)
            throws IOException {
        JsonToken token=reader.peek();
        switch(token) {
            case BEGIN_OBJECT -> {
                if(depth>=MAX_NESTING)
                    throw new IllegalArgumentException(
                        "Automation JSON nesting exceeds "+MAX_NESTING);
                reader.beginObject();
                Set<String> names=new HashSet<>();
                while(reader.hasNext()) {
                    String name=reader.nextName();
                    requireWellFormedUtf16(name);
                    if(!names.add(name))
                        throw new IllegalArgumentException(
                            "Duplicate Automation JSON key: "+name);
                    validateValue(reader,depth+1);
                }
                reader.endObject();
            }
            case BEGIN_ARRAY -> {
                if(depth>=MAX_NESTING)
                    throw new IllegalArgumentException(
                        "Automation JSON nesting exceeds "+MAX_NESTING);
                reader.beginArray();
                while(reader.hasNext())
                    validateValue(reader,depth+1);
                reader.endArray();
            }
            case STRING -> requireWellFormedUtf16(reader.nextString());
            case NUMBER -> validateNumber(reader.nextString());
            case BOOLEAN -> reader.nextBoolean();
            case NULL -> reader.nextNull();
            default -> throw new IllegalArgumentException(
                "Invalid Automation JSON token: "+token);
        }
    }

    public static JsonObject parse(String decoded) {
        if(decoded==null || decoded.isBlank())
            throw new IllegalArgumentException("Empty Automation JSON request");
        try(JsonReader reader=new JsonReader(new StringReader(decoded))) {
            reader.setLenient(false);
            validateValue(reader,0);
            if(reader.peek()!=JsonToken.END_DOCUMENT)
                throw new IllegalArgumentException(
                    "Trailing Automation JSON content");
        } catch(IOException | IllegalStateException malformed) {
            throw new IllegalArgumentException(
                "Malformed Automation JSON request",malformed);
        }

        JsonElement parsed=JsonParser.parseString(decoded);
        if(!parsed.isJsonObject())
            throw new IllegalArgumentException(
                "Automation JSON request must be an object");
        JsonObject request=parsed.getAsJsonObject();
        for(String key:request.keySet())
            if(!ROOT_FIELDS.contains(key))
                throw new IllegalArgumentException(
                    "Unknown Automation request field: "+key);
        if(!request.has("method"))
            throw new IllegalArgumentException(
                "Required Automation request field missing: method");
        if(request.has("params") && !request.get("params").isJsonObject())
            throw new IllegalArgumentException(
                "Automation params must be an object");
        return request;
    }
}
