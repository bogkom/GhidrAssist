package ghidrassist.core;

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
 * Shared strict structural preflight for already size-bounded, UTF-8-decoded
 * JSON before Gson tree construction.
 *
 * Duplicate decoded object names, excessive nesting, oversized numeric tokens,
 * malformed UTF-16 strings and trailing JSON are rejected deterministically.
 */
public final class StrictJson {
    public static final int MAX_NESTING=64;
    public static final int MAX_INTEGER_TOKEN=64;
    public static final int MAX_FLOAT_TOKEN=128;

    private StrictJson() {}

    private static String scope(String value) {
        if(value==null || !value.matches("[A-Za-z][A-Za-z0-9_-]{0,31}"))
            throw new IllegalArgumentException("Invalid JSON scope");
        return value;
    }

    private static void requireWellFormedUtf16(String value,String scope) {
        for(int i=0;i<value.length();i++) {
            char current=value.charAt(i);
            if(Character.isHighSurrogate(current)) {
                if(i+1>=value.length() ||
                        !Character.isLowSurrogate(value.charAt(i+1)))
                    throw new IllegalArgumentException(
                        "Malformed UTF-16 "+scope+" JSON string");
                i++;
            } else if(Character.isLowSurrogate(current)) {
                throw new IllegalArgumentException(
                    "Malformed UTF-16 "+scope+" JSON string");
            }
        }
    }

    private static void validateNumber(String token,String scope) {
        boolean floating=token.indexOf('.')>=0 ||
            token.indexOf('e')>=0 || token.indexOf('E')>=0;
        int max=floating?MAX_FLOAT_TOKEN:MAX_INTEGER_TOKEN;
        if(token.length()>max)
            throw new IllegalArgumentException(
                "Oversized "+scope+" JSON number");
    }

    private static void validateValue(JsonReader reader,int depth,String scope)
            throws IOException {
        JsonToken token=reader.peek();
        switch(token) {
            case BEGIN_OBJECT -> {
                if(depth>=MAX_NESTING)
                    throw new IllegalArgumentException(
                        scope+" JSON nesting exceeds "+MAX_NESTING);
                reader.beginObject();
                Set<String> names=new HashSet<>();
                while(reader.hasNext()) {
                    String name=reader.nextName();
                    requireWellFormedUtf16(name,scope);
                    if(!names.add(name))
                        throw new IllegalArgumentException(
                            "Duplicate "+scope+" JSON key: "+name);
                    validateValue(reader,depth+1,scope);
                }
                reader.endObject();
            }
            case BEGIN_ARRAY -> {
                if(depth>=MAX_NESTING)
                    throw new IllegalArgumentException(
                        scope+" JSON nesting exceeds "+MAX_NESTING);
                reader.beginArray();
                while(reader.hasNext())
                    validateValue(reader,depth+1,scope);
                reader.endArray();
            }
            case STRING -> requireWellFormedUtf16(reader.nextString(),scope);
            case NUMBER -> validateNumber(reader.nextString(),scope);
            case BOOLEAN -> reader.nextBoolean();
            case NULL -> reader.nextNull();
            default -> throw new IllegalArgumentException(
                "Invalid "+scope+" JSON token: "+token);
        }
    }

    public static JsonElement parse(String decoded,String scopeName) {
        String scope=scope(scopeName);
        if(decoded==null || decoded.isBlank())
            throw new IllegalArgumentException("Empty "+scope+" JSON");
        try(JsonReader reader=new JsonReader(new StringReader(decoded))) {
            reader.setLenient(false);
            validateValue(reader,0,scope);
            if(reader.peek()!=JsonToken.END_DOCUMENT)
                throw new IllegalArgumentException(
                    "Trailing "+scope+" JSON content");
        } catch(IOException | IllegalStateException malformed) {
            throw new IllegalArgumentException(
                "Malformed "+scope+" JSON",malformed);
        }
        return JsonParser.parseString(decoded);
    }

    public static JsonObject parseObject(String decoded,String scopeName) {
        JsonElement parsed=parse(decoded,scopeName);
        if(!parsed.isJsonObject())
            throw new IllegalArgumentException(
                scope(scopeName)+" JSON must be an object");
        return parsed.getAsJsonObject();
    }
}
