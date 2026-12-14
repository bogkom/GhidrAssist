package ghidrassist.hardware;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/**
 * GA-08/13: exact function/ordinal/storage receipts for explicitly approved
 * pointer variable renames. Stored in the SAME Ghidra Program transaction as
 * the name edit, never in a user profile, external file or remote service.
 * SHA-256 protects against accidental corruption, NOT hostile edits or
 * authenticates a human/model actor. Native Undo can remove the record.
 */
public final class HardwareScopedVariableReceipt {
    private HardwareScopedVariableReceipt() {}
    public static final String OPTIONS_CATEGORY="GhidrAssist Pointer Variable Rename Receipts";
    public static final String VERSION="GA13-POINTER-VARIABLE-2";
    public static final String LEGACY_VERSION="GA13-POINTER-VARIABLE-1";
    public static final int MAX_BYTES=4096;
    private static final String UNKNOWN_TYPE=
        HardwareScopedVariableReview.LEGACY_TYPE_UNVERIFIED;
    public static final int MAX_ROWS=4096;
    /** Reject unmatched surrogates: Java's UTF-8 encoder would replace them
     * with '?', making distinct source identities indistinguishable. */
    static boolean malformedUtf16(String value) {
        for(int i=0;i<value.length();i++) {
            char c=value.charAt(i);
            if(Character.isHighSurrogate(c)) {
                if(i+1>=value.length() ||
                        !Character.isLowSurrogate(value.charAt(i+1))) return true;
                i++;
            } else if(Character.isLowSurrogate(c)) return true;
        }
        return false;
    }

    public record Entry(long function,
            HardwareScopedVariableReview.Kind kind,int ordinal,String storage,
            String beforeName,String afterName,long reviewedModification,
            String importSha256,String dataTypeIdentity,int firstUseOffset) {
        public Entry {
            if(function<0 || function>0xffffffL || kind==null ||
                    ordinal<0 || ordinal>1024 ||
                    storage==null || storage.isBlank() || storage.length()>256 ||
                    beforeName==null || beforeName.isBlank() ||
                    beforeName.length()>256 ||
                    afterName==null || afterName.isBlank() ||
                    afterName.length()>128 || reviewedModification<0 ||
                    importSha256==null || importSha256.isBlank() ||
                    importSha256.length()>128 ||
                    dataTypeIdentity==null || dataTypeIdentity.isBlank() ||
                    dataTypeIdentity.length()>1024 ||
                    malformedUtf16(storage) ||
                    malformedUtf16(beforeName) ||
                    malformedUtf16(afterName) ||
                    malformedUtf16(importSha256) ||
                    malformedUtf16(dataTypeIdentity) ||
                    (UNKNOWN_TYPE.equals(dataTypeIdentity) !=
                        (firstUseOffset==Integer.MIN_VALUE)) ||
                    dataTypeIdentity.codePoints().anyMatch(cp->
                        Character.isISOControl(cp) ||
                        Character.getType(cp)==Character.FORMAT))
                throw new IllegalArgumentException("Invalid variable rename receipt");
        }
        /** Existing GA13-v1 records stay readable, not verified typed identities. */
        public Entry(long function,HardwareScopedVariableReview.Kind kind,
                int ordinal,String storage,String beforeName,String afterName,
                long reviewedModification,String importSha256) {
            this(function,kind,ordinal,storage,beforeName,afterName,
                reviewedModification,importSha256,UNKNOWN_TYPE,Integer.MIN_VALUE);
        }
        public boolean hasTypedIdentity() {
            return !UNKNOWN_TYPE.equals(dataTypeIdentity) &&
                firstUseOffset!=Integer.MIN_VALUE;
        }
        public String optionKey(){return HardwareScopedVariableReceipt.optionKey(
            function,kind,ordinal);}
        public String origin(){
            return "GhidrAssist explicit pointer variable approval; actor UNKNOWN";
        }
    }
    public static String optionKey(long function,
            HardwareScopedVariableReview.Kind kind,int ordinal) {
        if(function<0 || function>0xffffffL || kind==null ||
                ordinal<0 || ordinal>1024)
            throw new IllegalArgumentException("Variable key outside MCU24 scope");
        return String.format(Locale.ROOT,"PV_%08X_%s_%04d",
            function,kind==HardwareScopedVariableReview.Kind.PARAMETER?"P":"L",
            ordinal);
    }
    private static String encoded(String source) {
        return Base64.getUrlEncoder().withoutPadding()
            .encodeToString(source.getBytes(StandardCharsets.UTF_8));
    }
    private static String decoded(String base64){
        byte[] bytes=Base64.getUrlDecoder().decode(base64);
        String value=new String(bytes,StandardCharsets.UTF_8);
        if(!java.util.Arrays.equals(bytes,value.getBytes(StandardCharsets.UTF_8)))
            throw new IllegalArgumentException("Noncanonical UTF-8 in stored receipt");
        return value;
    }
    private static String checksum(String text) {
        try{
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(text.getBytes(StandardCharsets.UTF_8)));
        }catch(NoSuchAlgorithmException impossible){
            throw new IllegalStateException("SHA-256 unavailable",impossible);
        }
    }
    public static String encode(Entry receipt) {
        if(receipt==null)throw new IllegalArgumentException("Null variable receipt");
        String source=String.join("\t",
            receipt.hasTypedIdentity()?VERSION:LEGACY_VERSION,
            receipt.optionKey(),Integer.toString(receipt.ordinal()),
            encoded(receipt.storage()),encoded(receipt.beforeName()),
            encoded(receipt.afterName()),Long.toString(receipt.reviewedModification()),
            encoded(receipt.importSha256()));
        if(receipt.hasTypedIdentity())
            source+="\t"+encoded(receipt.dataTypeIdentity())+
                "\t"+receipt.firstUseOffset();
        String payload=source+"\t"+checksum(source);
        if(payload.getBytes(StandardCharsets.UTF_8).length>MAX_BYTES)
            throw new IllegalArgumentException("Oversized variable receipt");
        return payload;
    }
    public static Entry decode(String encodedReceipt) {
        if(encodedReceipt==null || encodedReceipt.isEmpty() ||
                encodedReceipt.length()>MAX_BYTES ||
                encodedReceipt.getBytes(StandardCharsets.UTF_8).length>MAX_BYTES)
            throw new IllegalArgumentException("Missing/oversized variable receipt");
        String[] p=encodedReceipt.split("\t",-1);
        boolean typed=VERSION.equals(p[0]);
        if(!((typed && p.length==11) ||
                    (LEGACY_VERSION.equals(p[0]) && p.length==9)) ||
                !p[1].matches("PV_[0-9A-F]{8}_[PL]_[0-9]{4}") ||
                !p[p.length-1].matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("Unsupported variable receipt version");
        String source=encodedReceipt.substring(0,encodedReceipt.lastIndexOf('\t'));
        if(!MessageDigest.isEqual(checksum(source).getBytes(StandardCharsets.US_ASCII),
                p[p.length-1].getBytes(StandardCharsets.US_ASCII)))
            throw new IllegalArgumentException("Variable receipt checksum mismatch");
        try {
            String[] key=p[1].split("_");
            long function=Long.parseLong(key[1],16);
            var kind="P".equals(key[2])?
                HardwareScopedVariableReview.Kind.PARAMETER:
                HardwareScopedVariableReview.Kind.LOCAL;
            var entry=typed ?
                new Entry(function,kind,Integer.parseInt(p[2]),
                    decoded(p[3]),decoded(p[4]),decoded(p[5]),
                    Long.parseLong(p[6]),decoded(p[7]),
                    decoded(p[8]),Integer.parseInt(p[9])) :
                new Entry(function,kind,Integer.parseInt(p[2]),
                    decoded(p[3]),decoded(p[4]),decoded(p[5]),
                    Long.parseLong(p[6]),decoded(p[7]));
            if(!entry.optionKey().equals(p[1]) ||
                    !encode(entry).equals(encodedReceipt))
                throw new IllegalArgumentException("Noncanonical variable receipt");
            return entry;
        }catch(IllegalArgumentException invalid){
            throw new IllegalArgumentException("Invalid persisted variable receipt",invalid);
        }
    }

    public enum State {
        CURRENT_APPROVED_NAME, NAME_CHANGED_AFTER_APPROVAL,
        VARIABLE_MISSING, STORAGE_CHANGED, TYPE_OR_SOURCE_CHANGED,
        SOURCE_CHANGED, SOURCE_UNVERIFIED,
        LEGACY_TYPE_UNVERIFIED, TYPE_IDENTITY_UNVERIFIED, TYPE_IDENTITY_CHANGED
    }
    /** One decoded stored record correlated with the *current* live Variable. */
    public record Observation(String optionKey,String serialized,
            String liveName,String liveStorage,
            boolean pointerType,boolean userDefined,boolean autoParameter,
            String liveTypeIdentity,int liveFirstUseOffset) {
        /** Source-only callers can inspect v1/v2 records, but cannot certify
         * current approved typed identity without live Ghidra observations. */
        public Observation(String key,String serialized,String liveName,
                String liveStorage,boolean pointerType,boolean userDefined,
                boolean autoParameter) {
            this(key,serialized,liveName,liveStorage,pointerType,userDefined,
                autoParameter,UNKNOWN_TYPE,Integer.MIN_VALUE);
        }
        public Observation(String key,String serialized,String liveName,
                String liveStorage,boolean pointerType,boolean userDefined) {
            this(key,serialized,liveName,liveStorage,pointerType,userDefined,false);
        }
        public Observation {
            if(optionKey==null || serialized==null ||
                    optionKey.length()>64 || serialized.length()>MAX_BYTES ||
                    (liveName!=null && liveName.length()>512) ||
                    (liveStorage!=null && liveStorage.length()>512) ||
                    (liveTypeIdentity!=null && liveTypeIdentity.length()>1024) ||
                    malformedUtf16(optionKey) ||
                    malformedUtf16(serialized) ||
                    (liveName!=null && malformedUtf16(liveName)) ||
                    (liveStorage!=null && malformedUtf16(liveStorage)) ||
                    (liveTypeIdentity!=null && malformedUtf16(liveTypeIdentity)))
                throw new IllegalArgumentException("Invalid variable audit observation");
        }
    }
    public static final class Row {
        private final Entry receipt;
        private final String currentName;
        private final String currentStorage;
        private final boolean pointerType;
        private final boolean userDefined;
        private final boolean autoParameter;
        private final String liveTypeIdentity;
        private final int liveFirstUseOffset;
        private final State state;

        Row(Entry receipt,String currentName,String currentStorage,
                boolean pointerType,boolean userDefined,boolean autoParameter,
                State state) {
            this(receipt,currentName,currentStorage,pointerType,userDefined,
                autoParameter,UNKNOWN_TYPE,Integer.MIN_VALUE,state);
        }

        Row(Entry receipt,String currentName,String currentStorage,
                boolean pointerType,boolean userDefined,boolean autoParameter,
                String liveTypeIdentity,int liveFirstUseOffset,State state) {
            if(receipt==null || state==null ||
                    (currentName!=null && currentName.length()>512) ||
                    (currentStorage!=null && currentStorage.length()>512) ||
                    (liveTypeIdentity!=null && liveTypeIdentity.length()>1024) ||
                    (currentName!=null && malformedUtf16(currentName)) ||
                    (currentStorage!=null && malformedUtf16(currentStorage)) ||
                    (liveTypeIdentity!=null && malformedUtf16(liveTypeIdentity)))
                throw new IllegalArgumentException("Malformed variable audit row");
            this.receipt=receipt;
            this.currentName=currentName;
            this.currentStorage=currentStorage;
            this.pointerType=pointerType;
            this.userDefined=userDefined;
            this.autoParameter=autoParameter;
            this.liveTypeIdentity=liveTypeIdentity;
            this.liveFirstUseOffset=liveFirstUseOffset;
            this.state=state;
        }

        public Entry receipt(){ return receipt; }
        public String currentName(){ return currentName; }
        public String currentStorage(){ return currentStorage; }
        public boolean pointerType(){ return pointerType; }
        public boolean userDefined(){ return userDefined; }
        public boolean autoParameter(){ return autoParameter; }
        public String liveTypeIdentity(){ return liveTypeIdentity; }
        public int liveFirstUseOffset(){ return liveFirstUseOffset; }
        public State state(){ return state; }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Row row))return false;
            return pointerType==row.pointerType &&
                userDefined==row.userDefined &&
                autoParameter==row.autoParameter &&
                liveFirstUseOffset==row.liveFirstUseOffset &&
                java.util.Objects.equals(receipt,row.receipt) &&
                java.util.Objects.equals(currentName,row.currentName) &&
                java.util.Objects.equals(currentStorage,row.currentStorage) &&
                java.util.Objects.equals(liveTypeIdentity,row.liveTypeIdentity) &&
                state==row.state;
        }

        @Override public int hashCode() {
            return java.util.Objects.hash(receipt,currentName,currentStorage,
                pointerType,userDefined,autoParameter,liveTypeIdentity,
                liveFirstUseOffset,state);
        }

        @Override public String toString() {
            return "Row[receipt="+receipt+", currentName="+currentName+
                ", currentStorage="+currentStorage+", pointerType="+pointerType+
                ", userDefined="+userDefined+", autoParameter="+autoParameter+
                ", liveTypeIdentity="+liveTypeIdentity+
                ", liveFirstUseOffset="+liveFirstUseOffset+
                ", state="+state+"]";
        }
    }
    /**
     * A public audit State must be derived from the saved operation and the
     * live variable identity. Callers cannot certify a stale, non-pointer,
     * externally renamed or auto/forced parameter by passing CURRENT.
     * SHA syntax is only a metadata check, not authentication of source bytes.
     */
    private static State classify(Entry receipt,String liveName,
            String liveStorage,boolean pointerType,boolean userDefined,
            boolean autoParameter,String liveTypeIdentity,
            int liveFirstUseOffset,String importSha256) {
        if(liveName==null)return State.VARIABLE_MISSING;
        if(!HardwareAnalysisRevision.isVerifiableExecutableSha256(
                    receipt.importSha256()) ||
                !HardwareAnalysisRevision.isVerifiableExecutableSha256(
                    importSha256))
            return State.SOURCE_UNVERIFIED;
        if(!receipt.importSha256().equalsIgnoreCase(importSha256))
            return State.SOURCE_CHANGED;
        if(!Objects.equals(receipt.storage(),liveStorage))
            return State.STORAGE_CHANGED;
        if(!pointerType || !userDefined || autoParameter)
            return State.TYPE_OR_SOURCE_CHANGED;
        if(!receipt.afterName().equals(liveName))
            return State.NAME_CHANGED_AFTER_APPROVAL;
        if(!receipt.hasTypedIdentity())return State.LEGACY_TYPE_UNVERIFIED;
        if(liveTypeIdentity==null || liveTypeIdentity.isBlank() ||
                UNKNOWN_TYPE.equals(liveTypeIdentity) ||
                liveFirstUseOffset==Integer.MIN_VALUE)
            return State.TYPE_IDENTITY_UNVERIFIED;
        if(!receipt.dataTypeIdentity().equals(liveTypeIdentity) ||
                receipt.firstUseOffset()!=liveFirstUseOffset)
            return State.TYPE_IDENTITY_CHANGED;
        return State.CURRENT_APPROVED_NAME;
    }
    private static final Comparator<Row> ROW_ORDER=
        Comparator.comparingLong((Row row)->row.receipt().function())
            .thenComparing(row->row.receipt().kind())
            .thenComparingInt(row->row.receipt().ordinal());
    public static final class Snapshot {
        private final List<Row> rows;
        private final long revision;
        private final String sourceSha256;

        Snapshot(List<Row> rows,long revision,String sourceSha256) {
            if(rows==null || rows.size()>MAX_ROWS || revision<0 ||
                    sourceSha256==null || sourceSha256.length()>128 ||
                    malformedUtf16(sourceSha256))
                throw new IllegalArgumentException("Unbounded variable audit snapshot");
            Row prior=null;
            for(Row row:rows) {
                if(row==null || prior!=null && ROW_ORDER.compare(prior,row)>=0 ||
                        row.state()!=classify(row.receipt(),row.currentName(),
                            row.currentStorage(),row.pointerType(),row.userDefined(),
                            row.autoParameter(),row.liveTypeIdentity(),
                            row.liveFirstUseOffset(),sourceSha256))
                    throw new IllegalArgumentException(
                        "Forged, reordered or contradictory variable receipt audit");
                prior=row;
            }
            this.rows=List.copyOf(rows);
            this.revision=revision;
            this.sourceSha256=sourceSha256;
        }

        public List<Row> rows(){ return rows; }
        public long revision(){ return revision; }
        public String sourceSha256(){ return sourceSha256; }

        public long count(State state){
            return rows.stream().filter(r->r.state()==state).count();
        }
        public String csv() {
            StringBuilder b=new StringBuilder(
                "function,kind,ordinal,storage,before_name,approved_name,"+
                "current_name,current_storage,reviewed_revision,program_revision,"+
                "reviewed_sha256,current_sha256,state,operation_origin,"+
                "reviewed_type_identity,reviewed_first_use,"+
                "current_type_identity,current_first_use\n");
            int sourceLossRows=0;
            for(var row:rows) {
                var r=row.receipt();
                List<String> values=List.of(r.optionKey(),r.kind().name(),
                    Integer.toString(r.ordinal()),r.storage(),r.beforeName(),
                    r.afterName(),row.currentName()==null?
                        "(variable missing)":row.currentName(),
                    row.currentStorage()==null?"UNKNOWN":row.currentStorage(),
                    Long.toString(r.reviewedModification()),Long.toString(revision),
                    r.importSha256(),sourceSha256,row.state().name(),r.origin(),
                    r.dataTypeIdentity(),
                    r.hasTypedIdentity()?Integer.toString(r.firstUseOffset()):"UNKNOWN",
                    row.liveTypeIdentity()==null?"UNKNOWN":row.liveTypeIdentity(),
                    row.liveFirstUseOffset()==Integer.MIN_VALUE?
                        "UNKNOWN":Integer.toString(row.liveFirstUseOffset()));
                // A long but otherwise valid datatype identity can be
                // shortened by the shared 512-character CSV cell limit.
                // Count affected rows exactly once, not shortened fields.
                // The saved Options receipt and live identity remain intact.
                if(values.stream().anyMatch(HardwareChangeProvenance::losesSource))
                    sourceLossRows++;
                if(b.length()>64_000_000)
                    throw new IllegalStateException("Unbounded variable receipt CSV");
                for(int i=0;i<values.size();i++) {
                    if(i>0)b.append(',');
                    b.append(HardwareChangeProvenance.cell(values.get(i)));
                }
                b.append('\n');
            }
            if(sourceLossRows>0) {
                // Preserve the full 18-column schema. A clipped CSV must
                // not be mistaken for an exact, complete operation ledger
                // or imported back into Ghidra as Apply instructions.
                List<String> incomplete=List.of(
                    "INCOMPLETE_AUDIT_SOURCE", "", "", "", "", "", "",
                    "", "", "", "", "", "EXPORT_INCOMPLETE",
                    "LOCAL_READ_ONLY_CSV",
                    sourceLossRows+" rows lost source text", "", "", "");
                for(int i=0;i<incomplete.size();i++) {
                    if(i>0)b.append(',');
                    b.append(HardwareChangeProvenance.cell(incomplete.get(i)));
                }
                b.append('\n');
            }
            return b.toString();
        }
        public String csvRevisionBound(HardwareAnalysisRevision captured,
                Supplier<HardwareAnalysisRevision> current) {
            if(captured==null || current==null ||
                    !captured.mc68332Selected() ||
                    captured.modificationNumber()!=revision ||
                    !Objects.equals(captured.sourceSha256(),sourceSha256))
                throw new IllegalArgumentException("Wrong variable audit revision fence");
            if(!captured.same(current.get()))
                throw new IllegalStateException("STALE_REVISION variable receipt audit");
            String rendered=csv();
            if(!captured.same(current.get()))
                throw new IllegalStateException("STALE_REVISION during variable receipt CSV");
            return rendered;
        }
    }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof Snapshot snapshot))return false;
            return revision==snapshot.revision &&
                rows.equals(snapshot.rows) &&
                java.util.Objects.equals(sourceSha256,snapshot.sourceSha256);
        }

        @Override public int hashCode() {
            return java.util.Objects.hash(rows,revision,sourceSha256);
        }

        @Override public String toString() {
            return "Snapshot[rows="+rows+", revision="+revision+
                ", sourceSha256="+sourceSha256+"]";
        }
    }

    /** Pure policy: a current name is never trusted without exact storage,
     * pointer type, source type, matching import checksum and the receipt. */
    public static Snapshot inspect(List<Observation> observations,long revision,
                                   String importSha256) {
        if(observations==null || observations.size()>MAX_ROWS || revision<0 ||
                importSha256==null || importSha256.length()>128 ||
                malformedUtf16(importSha256))
            throw new IllegalArgumentException("Unbounded variable receipt inventory");
        Set<String> keys=new HashSet<>();
        List<Row> rows=new ArrayList<>();
        for(var observed:observations) {
            if(observed==null || !keys.add(observed.optionKey()))
                throw new IllegalArgumentException("Duplicate/null variable receipt key");
            Entry record=decode(observed.serialized());
            if(!record.optionKey().equals(observed.optionKey()))
                throw new IllegalArgumentException("Variable receipt option key mismatch");
            State state=classify(record,observed.liveName(),
                observed.liveStorage(),observed.pointerType(),
                observed.userDefined(),observed.autoParameter(),
                observed.liveTypeIdentity(),observed.liveFirstUseOffset(),
                importSha256);
            rows.add(new Row(record,observed.liveName(),observed.liveStorage(),
                observed.pointerType(),observed.userDefined(),
                observed.autoParameter(),observed.liveTypeIdentity(),
                observed.liveFirstUseOffset(),state));
        }
        rows.sort(ROW_ORDER);
        return new Snapshot(rows,revision,importSha256);
    }
}
