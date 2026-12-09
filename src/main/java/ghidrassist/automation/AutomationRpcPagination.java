package ghidrassist.automation;

import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;
import java.util.regex.Pattern;

/**
 * Only canonical wire-format identities can authorize stitching two read-only
 * pages. Gson getAsLong/getAsInt silently coerces JSON strings, fractions,
 * exponents and numbers outside the target range; none are valid receipts.
 */
final class AutomationRpcPagination {
    private AutomationRpcPagination(){}
    private static final Pattern DECIMAL=Pattern.compile("(0|[1-9][0-9]{0,18})");
    private static final Pattern UUID=Pattern.compile(
        "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");

    private static void requireWellFormedUtf16(String field,String value) {
        for(int i=0;i<value.length();i++) {
            char current=value.charAt(i);
            if(Character.isHighSurrogate(current)) {
                if(i+1>=value.length() ||
                        !Character.isLowSurrogate(value.charAt(i+1)))
                    throw new IllegalArgumentException(
                        "Malformed UTF-16 string field: "+field);
                i++;
            } else if(Character.isLowSurrogate(current)) {
                throw new IllegalArgumentException(
                    "Malformed UTF-16 string field: "+field);
            }
        }
    }

    /**
     * Every paged selector is an actual (unquoted) JSON integer, not a Gson
     * coercion. Validate endpoint bounds BEFORE any scan or page allocation;
     * a large/overflowing offset must not turn into a negative int.
     */
    static int pageInt(JsonObject args,String field,int defaultValue,
                       int min,int max) {
        if(min<0 || max<min || defaultValue<min || defaultValue>max)
            throw new IllegalArgumentException("Invalid pagination contract");
        if(!args.has(field))return defaultValue;
        JsonPrimitive primitive;
        try { primitive=args.get(field).getAsJsonPrimitive(); }
        catch(RuntimeException invalid){
            throw new IllegalArgumentException("Invalid JSON page selector: "+field,invalid);
        }
        String raw=primitive.getAsString();
        if(!primitive.isNumber() || !DECIMAL.matcher(raw).matches())
            throw new IllegalArgumentException(
                "Page selector must be canonical JSON nonnegative integer: "+field);
        try {
            long number=Long.parseLong(raw);
            if(number<min || number>max)
                throw new IllegalArgumentException("Page selector out of range: "+field);
            return (int)number;
        }catch(NumberFormatException invalid){
            throw new IllegalArgumentException("Page selector overflow: "+field,invalid);
        }
    }

    /**
     * Indices used by UI selection or Review/Apply preparation must not be
     * accepted via Gson number coercion. Missing indices are never zero.
     * Their actual list range is checked by the target operation as well.
     */
    static int requiredIndex(JsonObject args,String field,int maximum) {
        if(!args.has(field))
            throw new IllegalArgumentException("Required index missing: "+field);
        return pageInt(args,field,0,0,maximum);
    }

    /**
     * Hardware report versions are opaque text, not coerced numeric values.
     * On subsequent pages both the exact old report revision and a per-scan
     * generation UUID are required; a new Analyze cannot revive an old cursor.
     */
    static String optionalReportRevision(JsonObject args,String field) {
        if(!args.has(field))return null;
        JsonPrimitive primitive;
        try { primitive=args.get(field).getAsJsonPrimitive(); }
        catch(RuntimeException invalid) {
            throw new IllegalArgumentException("Invalid report revision",invalid);
        }
        if(!primitive.isString() || primitive.getAsString().isBlank() ||
                primitive.getAsString().length()>512)
            throw new IllegalArgumentException("Invalid report revision");
        return primitive.getAsString();
    }

    static Long optionalRevision(JsonObject args,String field){
        if(!args.has(field))return null;
        JsonPrimitive primitive;
        try {
            primitive=args.get(field).getAsJsonPrimitive();
        }catch(RuntimeException invalid){
            throw new IllegalArgumentException("Invalid expected revision: "+field,invalid);
        }
        if(!primitive.isNumber() || !DECIMAL.matcher(primitive.getAsString()).matches())
            throw new IllegalArgumentException(
                "Expected revision must be canonical JSON nonnegative integer: "+field);
        try {
            return Long.parseLong(primitive.getAsString());
        }catch(NumberFormatException invalid){
            throw new IllegalArgumentException("Expected revision out of range: "+field,invalid);
        }
    }

    static String boundedString(JsonObject args,String field,
            String defaultValue,int maxLength,boolean allowBlank) {
        if(maxLength<1)
            throw new IllegalArgumentException("Invalid string bound");
        if(!args.has(field))return defaultValue;
        JsonPrimitive primitive;
        try { primitive=args.get(field).getAsJsonPrimitive(); }
        catch(RuntimeException invalid) {
            throw new IllegalArgumentException(
                "Invalid JSON string field: "+field,invalid);
        }
        if(!primitive.isString())
            throw new IllegalArgumentException(
                "Expected JSON string field: "+field);
        String value=primitive.getAsString();
        if(value.length()>maxLength || !allowBlank && value.isBlank())
            throw new IllegalArgumentException(
                "Invalid bounded string field: "+field);
        requireWellFormedUtf16(field,value);
        return value;
    }

    static String requiredString(JsonObject args,String field,
            int maxLength,boolean allowBlank) {
        if(!args.has(field))
            throw new IllegalArgumentException(
                "Required JSON string field missing: "+field);
        return boundedString(args,field,null,maxLength,allowBlank);
    }

    static String optionalString(JsonObject args,String field,
            int maxLength,boolean allowBlank) {
        return args.has(field)?
            boundedString(args,field,null,maxLength,allowBlank):null;
    }

    static String optionalUuid(JsonObject args,String field){
        if(!args.has(field))return null;
        JsonPrimitive primitive;
        try { primitive=args.get(field).getAsJsonPrimitive(); }
        catch(RuntimeException invalid){
            throw new IllegalArgumentException("Invalid generation/run identity: "+field,invalid);
        }
        if(!primitive.isString() || !UUID.matcher(primitive.getAsString()).matches())
            throw new IllegalArgumentException("Expected UUID identity required: "+field);
        return primitive.getAsString();
    }

    static void requiredAfterFirst(int offset,Long revision,
            String identity,String name) {
        if(offset>0 && (revision==null ||
                (identity!=null && identity.isBlank())))
            throw new IllegalArgumentException(
                "Nonzero "+name+" offset requires exact Program revision");
    }

    static void requiredAfterFirst(int offset,Long revision,
            Long pageRevision,String generation,String name) {
        if(offset>0 && (revision==null || pageRevision==null ||
                generation==null))
            throw new IllegalArgumentException(
                "Nonzero "+name+" offset requires Program revision, evidence revision and run");
    }
}
