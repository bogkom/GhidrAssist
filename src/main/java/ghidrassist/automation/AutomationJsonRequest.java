package ghidrassist.automation;

import com.google.gson.JsonObject;
import ghidrassist.core.StrictJson;

import java.util.Set;

/**
 * Strict structural preflight for one already size-bounded, UTF-8-decoded
 * Automation request.
 *
 * <p>Gson's tree parser is convenient for dispatch, but request identity must
 * never depend on duplicate-key overwrite behavior or parser recursion
 * tolerance. This streaming pass decodes object names before comparing them,
 * so different escaped spellings of the same decoded key still collide.</p>
 */
public final class AutomationJsonRequest {
    public static final int MAX_NESTING=StrictJson.MAX_NESTING;
    public static final int MAX_INTEGER_TOKEN=StrictJson.MAX_INTEGER_TOKEN;
    public static final int MAX_FLOAT_TOKEN=StrictJson.MAX_FLOAT_TOKEN;

    private static final Set<String> ROOT_FIELDS=Set.of("method","params");

    private AutomationJsonRequest() {}

    public static JsonObject parse(String decoded) {
        JsonObject request=StrictJson.parseObject(decoded,"Automation");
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
