package ghidrassist.hardware;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * STRICT preview-only manifest parser. External profile input is untrusted:
 * parsing never creates a HardwareProfiles.Profile and has no Apply path.
 *
 * No URL is fetched; user-supplied edition/hash/page text is *not* verified.
 * The format is tab-delimited to make field boundaries unambiguous.
 */
public final class HardwareProfileManifestPreview {
    private HardwareProfileManifestPreview() {}
    public static final int MAX_BYTES=1_048_576;
    public static final int MAX_ROWS=1024;
    public record Source(String device,String manualId,String url,
                         String edition,String claimedSha256) {
        public Source {
            HardwareProfileManifestPreview.id(device,0);
            HardwareProfileManifestPreview.id(manualId,0);
            HardwareProfileManifestPreview.documentUrl(url,0);
            if(edition==null || !edition.matches("[A-Za-z0-9 ._/-]{1,64}") ||
                    claimedSha256==null ||
                    !("UNKNOWN".equals(claimedSha256) ||
                        claimedSha256.matches("[a-fA-F0-9]{64}")))
                throw new IllegalArgumentException("Invalid external profile provenance");
        }
    }
    public record Module(String id,int offset,int size,String page) {
        public Module {
            HardwareProfileManifestPreview.id(id,0);
            HardwareProfileManifestPreview.page(page,0);
            if(offset<0 || size<1 || (long)offset+size>4096)
                throw new IllegalArgumentException("Invalid external module aperture");
        }
        public int end(){return offset+size;}
    }
    public record Register(String module,String name,int offset,
                           int widthBits,String page) {
        public Register {
            HardwareProfileManifestPreview.id(module,0);
            HardwareProfileManifestPreview.id(name,0);
            HardwareProfileManifestPreview.page(page,0);
            if(widthBits!=8 && widthBits!=16 && widthBits!=32 ||
                    offset<0 || (long)offset+widthBits/8>4096 ||
                    offset%(widthBits/8)!=0)
                throw new IllegalArgumentException("Invalid external register definition");
        }
        public int end(){return offset+widthBits/8;}
    }
    public record Field(String register,String name,long mask,String page) {
        public Field {
            HardwareProfileManifestPreview.id(register,0);
            HardwareProfileManifestPreview.id(name,0);
            HardwareProfileManifestPreview.page(page,0);
            if(mask<1 || mask>0xffffffffL)
                throw new IllegalArgumentException("Invalid external field mask");
        }
    }
    /**
     * Schema-v2 register reset claim. value contains only bits declared
     * defined by mask; mask==0 is never a reset claim. Page is unverified
     * source metadata exactly like MODULE/REGISTER/FIELD pages.
     */
    public record Reset(String register,long value,long mask,String page) {
        public Reset {
            HardwareProfileManifestPreview.id(register,0);
            HardwareProfileManifestPreview.page(page,0);
            if(value<0 || value>0xffffffffL || mask<1 || mask>0xffffffffL ||
                    (value & ~mask)!=0)
                throw new IllegalArgumentException("Invalid external reset claim");
        }
    }
    public record Preview(Source source,List<Module> modules,List<Register> registers,
                          List<Field> fields,List<Reset> resets,int ambiguousPages) {
        /** Legacy schema-v1/public callers have no RESET rows. */
        public Preview(Source source,List<Module> modules,List<Register> registers,
                List<Field> fields,int ambiguousPages) {
            this(source,modules,registers,fields,List.of(),ambiguousPages);
        }
        public Preview {
            // Public records are also built by other callers, not necessarily
            // by parse(). Protect the Comparison boundary from fabricated
            // "VALIDATED STRUCTURE" reports built from raw arbitrary records.
            if(source==null || modules==null || registers==null ||
                    fields==null || resets==null ||
                    modules.isEmpty() || registers.isEmpty() ||
                    (long)modules.size()+registers.size()+fields.size()+resets.size()>MAX_ROWS ||
                    modules.stream().anyMatch(Objects::isNull) ||
                    registers.stream().anyMatch(Objects::isNull) ||
                    fields.stream().anyMatch(Objects::isNull) ||
                    resets.stream().anyMatch(Objects::isNull) ||
                    ambiguousPages<0 ||
                    ambiguousPages>modules.size()+registers.size()+fields.size()+resets.size())
                throw new IllegalArgumentException(
                    "Unbounded or incomplete external profile snapshot");
            Map<String,Module> moduleById=new LinkedHashMap<>();
            Map<String,Register> registerById=new LinkedHashMap<>();
            Map<String,Long> masksByRegister=new LinkedHashMap<>();
            Map<String,Boolean> fieldNames=new LinkedHashMap<>();
            Map<String,Reset> resetByRegister=new LinkedHashMap<>();
            int ambiguous=0;
            for(Module module:modules) {
                String key=module.id().toUpperCase(Locale.ROOT);
                if(moduleById.putIfAbsent(key,module)!=null)
                    throw new IllegalArgumentException(
                        "Duplicate external module identity");
                for(Module old:moduleById.values())
                    if(old!=module && module.offset()<old.end() &&
                            old.offset()<module.end())
                        throw new IllegalArgumentException(
                            "Overlapping external module apertures");
                if(!paginated(module.page()))ambiguous++;
            }
            for(Register register:registers) {
                Module owner=moduleById.get(
                    register.module().toUpperCase(Locale.ROOT));
                if(owner==null || !owner.id().equals(register.module()) ||
                        register.offset()<owner.offset() ||
                        register.end()>owner.end())
                    throw new IllegalArgumentException(
                        "Register outside declared canonical module aperture");
                String key=register.name().toUpperCase(Locale.ROOT);
                if(registerById.putIfAbsent(key,register)!=null)
                    throw new IllegalArgumentException(
                        "Duplicate external register identity");
                for(Register old:registerById.values())
                    if(old!=register && register.offset()<old.end() &&
                            old.offset()<register.end())
                        throw new IllegalArgumentException(
                            "Overlapping external register apertures");
                if(!paginated(register.page()))ambiguous++;
            }
            for(Field field:fields) {
                Register owner=registerById.get(
                    field.register().toUpperCase(Locale.ROOT));
                if(owner==null || !owner.name().equals(field.register()) ||
                        (field.mask() & ~((1L<<owner.widthBits())-1))!=0)
                    throw new IllegalArgumentException(
                        "External bitfield without exact register/width source");
                String key=owner.name().toUpperCase(Locale.ROOT);
                String qualified=key+"/"+field.name().toUpperCase(Locale.ROOT);
                if(fieldNames.putIfAbsent(qualified,Boolean.TRUE)!=null)
                    throw new IllegalArgumentException(
                        "Duplicate external field identity");
                long used=masksByRegister.getOrDefault(key,0L);
                if((used&field.mask())!=0)
                    throw new IllegalArgumentException(
                        "Overlapping external bitfield mask");
                masksByRegister.put(key,used|field.mask());
                if(!paginated(field.page()))ambiguous++;
            }
            for(Reset reset:resets) {
                Register owner=registerById.get(
                    reset.register().toUpperCase(Locale.ROOT));
                long full=owner==null?0:(1L<<owner.widthBits())-1;
                if(owner==null || !owner.name().equals(reset.register()) ||
                        (reset.mask() & ~full)!=0 || (reset.value() & ~reset.mask())!=0)
                    throw new IllegalArgumentException(
                        "External reset without exact register/width source");
                String key=owner.name().toUpperCase(Locale.ROOT);
                if(resetByRegister.putIfAbsent(key,reset)!=null)
                    throw new IllegalArgumentException(
                        "Duplicate external reset identity");
                if(!paginated(reset.page()))ambiguous++;
            }
            if(ambiguous!=ambiguousPages)
                throw new IllegalArgumentException(
                    "Claimed missing PDF page count contradicts manifest source");
            modules=List.copyOf(modules);
            registers=List.copyOf(registers);
            fields=List.copyOf(fields);
            resets=List.copyOf(resets);
        }
        public String report() {
            StringBuilder b=new StringBuilder();
            b.append("EXTERNAL CPU PROFILE — VALIDATED STRUCTURE ONLY\n\n")
             .append("Device: ").append(source.device()).append("\n")
             .append("Manual ID: ").append(source.manualId()).append("\n")
             .append("Document URL (not downloaded): ").append(source.url()).append("\n")
             .append("Claimed edition: ").append(source.edition()).append("\n")
             .append("Claimed PDF SHA-256: ").append(source.claimedSha256()).append("\n\n")
             .append("Module apertures: ").append(modules.size())
             .append("; register definitions: ").append(registers.size())
             .append("; bitfields: ").append(fields.size())
             .append("; sourced reset claims: ").append(resets.size())
             .append("; absent/ambiguous physical PDF-page references: ")
             .append(ambiguousPages).append("\n\n")
             .append("No MCU identification, manual edition, PDF bytes, claimed checksum, ")
             .append("bitfield/reset semantics or physical memory map has been verified.\n")
             .append("RESET rows are source claims only; absent rows mean UNKNOWN, never zero.\n")
             .append(HardwareProfileExchangeFeasibility.previewSummary()).append("\n")
             .append("NOT IMPORTED into Ghidra. No symbols, blocks, RAG or projects modified.\n\n");
            int shown=Math.min(registers.size(),20);
            for(int i=0;i<shown;i++) {
                Register r=registers.get(i);
                b.append("- ").append(r.module()).append(".").append(r.name())
                 .append(" @ 0x").append(Integer.toHexString(r.offset())
                     .toUpperCase(Locale.ROOT))
                 .append(" / ").append(r.widthBits()).append(" bits")
                 .append("; page label: ").append(r.page()).append("\n");
            }
            if(shown<registers.size())
                b.append("- ").append(registers.size()-shown)
                 .append(" further registers omitted from preview display.\n");
            return b.toString();
        }
    }
    private static int parseHex(String s,String label,int line){
        if(s==null || !s.matches("0[xX][0-9a-fA-F]{1,8}"))
            throw fail(line,label+" must be 0x-prefixed hexadecimal");
        long n=Long.parseLong(s.substring(2),16);
        if(n>Integer.MAX_VALUE)throw fail(line,label+" exceeds supported range");
        return (int)n;
    }
    private static long parseMask(String s,int line) {
        if(s==null || !s.matches("0[xX][0-9a-fA-F]{1,8}"))
            throw fail(line,"bit mask must be 0x-prefixed 32-bit hexadecimal");
        return Long.parseUnsignedLong(s.substring(2),16);
    }
    private static String id(String s,int line) {
        if(s==null || !s.matches("[A-Za-z][A-Za-z0-9_]{0,63}"))
            throw fail(line,"invalid identifier");
        return s;
    }
    /** Read-only source URL gate: no Unicode disguises or embedded credentials. */
    private static String documentUrl(String raw,int line) {
        if(raw==null || raw.length()<9 || raw.length()>308)
            throw fail(line,"invalid HTTPS documentation URL length");
        for(int i=0;i<raw.length();i++){
            char ch=raw.charAt(i);
            if(ch<0x21 || ch>0x7e || ch=='<' || ch=='>')
                throw fail(line,"documentation URL contains non-printable or non-ASCII text");
        }
        try {
            URI url=new URI(raw);
            if(!"https".equalsIgnoreCase(url.getScheme()) ||
                    url.getHost()==null || url.getHost().isBlank() ||
                    url.getRawUserInfo()!=null)
                throw fail(line,"documentation URL must have HTTPS host without credentials");
            return raw;
        } catch(URISyntaxException invalid) {
            throw fail(line,"invalid HTTPS documentation URL syntax");
        }
    }
    private static String page(String s,int line){
        if(s==null || !s.matches("[A-Za-z0-9 .()/_-]{1,96}"))
            throw fail(line,"invalid source-page label");
        return s;
    }
    private static boolean paginated(String page) {
        // External source-page labels are unverified claims, never an
        // authenticated copy of the referenced PDF or a verified edition.
        return ManualPdfPageClaim.hasSingleConsistentClaim(page);
    }
    private static IllegalArgumentException fail(int line,String why){
        return new IllegalArgumentException("Manifest line "+line+": "+why);
    }
    public static Preview parse(String text) {
        if(text==null || text.isBlank() || text.length()>MAX_BYTES ||
                text.getBytes(java.nio.charset.StandardCharsets.UTF_8).length>MAX_BYTES)
            throw new IllegalArgumentException("Manifest empty or larger than 1 MiB");
        String[] rows=text.split("\n",-1);
        if(rows.length>MAX_ROWS+5)
            throw new IllegalArgumentException("Manifest contains too many rows");
        Source src=null;
        Map<String,Module> modules=new LinkedHashMap<>();
        Map<String,Register> registers=new LinkedHashMap<>();
        List<Field> fields=new ArrayList<>();
        List<Reset> resets=new ArrayList<>();
        Map<String,Long> usedMasks=new LinkedHashMap<>();
        int pageMissing=0,seen=0,schemaVersion=0;
        for(int i=0;i<rows.length;i++){
            // Accept a standard CRLF terminator only, not embedded CR
            // characters that could splice an untrusted URL or identifier.
            String line=rows[i];
            if(line.endsWith("\r"))line=line.substring(0,line.length()-1);
            if(line.indexOf('\r')>=0)
                throw fail(i+1,"embedded carriage return");
            line=line.strip();
            if(line.isEmpty() || line.startsWith("#"))continue;
            seen++;
            String[] v=line.split("\t",-1);
            int ln=i+1;
            if(seen==1) {
                if(v.length!=2 || !"GHIDRASSIST_PROFILE".equals(v[0]) ||
                        !("1".equals(v[1]) || "2".equals(v[1])))
                    throw fail(ln,"expected GHIDRASSIST_PROFILE tab 1 or 2 header");
                schemaVersion=Integer.parseInt(v[1]);
                continue;
            }
            switch(v[0]){
                case "DOCUMENT" -> {
                    if(src!=null || v.length!=6 || !modules.isEmpty() ||
                            !registers.isEmpty() || !fields.isEmpty() || !resets.isEmpty())
                        throw fail(ln,"exactly one DOCUMENT must precede definitions");
                    String dev=id(v[1],ln),manual=id(v[2],ln);
                    String url=documentUrl(v[3],ln);
                    if(!v[4].matches("[A-Za-z0-9 ._/-]{1,64}"))
                        throw fail(ln,"invalid document edition");
                    if(!("UNKNOWN".equals(v[5]) || v[5].matches("[a-fA-F0-9]{64}")))
                        throw fail(ln,"SHA-256 must be 64 hex characters or UNKNOWN");
                    src=new Source(dev,manual,url,v[4],v[5]);
                }
                case "MODULE" -> {
                    if(src==null || v.length!=5)
                        throw fail(ln,"MODULE requires DOCUMENT and four fields");
                    String name=id(v[1],ln);
                    int offset=parseHex(v[2],"module offset",ln);
                    int size=parseHex(v[3],"module size",ln);
                    if(size<1 || (long)offset+size>4096)
                        throw fail(ln,"module must lie in the 4 KiB device aperture");
                    Module proposed=new Module(name,offset,size,page(v[4],ln));
                    if(modules.containsKey(name.toUpperCase(Locale.ROOT)))
                        throw fail(ln,"duplicate module (case-insensitive)");
                    for(Module m:modules.values())
                        if(offset<m.end() && m.offset()<proposed.end())
                            throw fail(ln,"overlapping module apertures");
                    modules.put(name.toUpperCase(Locale.ROOT),proposed);
                    if(!paginated(proposed.page()))pageMissing++;
                }
                case "REGISTER" -> {
                    if(src==null || v.length!=6)
                        throw fail(ln,"REGISTER requires DOCUMENT and five fields");
                    String module=id(v[1],ln),name=id(v[2],ln);
                    Module m=modules.get(module.toUpperCase(Locale.ROOT));
                    if(m==null)throw fail(ln,"unknown module: "+module);
                    int offset=parseHex(v[3],"register offset",ln);
                    int width;
                    try{width=Integer.parseInt(v[4]);}
                    catch(NumberFormatException e){throw fail(ln,"invalid register width");}
                    if(width!=8 && width!=16 && width!=32)
                        throw fail(ln,"register width must be 8, 16 or 32");
                    if(offset%(width/8)!=0 ||
                            offset<m.offset() || (long)offset+width/8>m.end())
                        throw fail(ln,"unaligned or outside module");
                    Register candidate=new Register(m.id(),name,offset,width,page(v[5],ln));
                    if(registers.containsKey(name.toUpperCase(Locale.ROOT)))
                        throw fail(ln,"duplicate register name");
                    for(Register old:registers.values())
                        if(offset<old.end() && old.offset()<candidate.end())
                            throw fail(ln,"overlapping register ranges");
                    registers.put(name.toUpperCase(Locale.ROOT),candidate);
                    if(!paginated(candidate.page()))pageMissing++;
                }
                case "FIELD" -> {
                    if(src==null || v.length!=5)
                        throw fail(ln,"FIELD requires DOCUMENT and four fields");
                    String register=id(v[1],ln),field=id(v[2],ln);
                    Register reg=registers.get(register.toUpperCase(Locale.ROOT));
                    if(reg==null)throw fail(ln,"field refers to unknown register");
                    long mask=parseMask(v[3],ln);
                    long full=(1L<<reg.widthBits())-1;
                    if(mask==0 || (mask & ~full)!=0)
                        throw fail(ln,"field mask exceeds register width or is zero");
                    String key=register.toUpperCase(Locale.ROOT);
                    long prior=usedMasks.getOrDefault(key,0L);
                    if((prior&mask)!=0)throw fail(ln,"overlapping field masks");
                    for(Field previous:fields)
                        if(previous.register().equalsIgnoreCase(register) &&
                                previous.name().equalsIgnoreCase(field))
                            throw fail(ln,"duplicate field identifier");
                    usedMasks.put(key,prior|mask);
                    Field parsed=new Field(reg.name(),field,mask,page(v[4],ln));
                    fields.add(parsed);
                    if(!paginated(parsed.page()))pageMissing++;
                }
                case "RESET" -> {
                    if(schemaVersion<2)
                        throw fail(ln,"RESET records require GHIDRASSIST_PROFILE version 2");
                    if(src==null || v.length!=5)
                        throw fail(ln,"RESET requires register, value, mask and source page");
                    String register=id(v[1],ln);
                    Register reg=registers.get(register.toUpperCase(Locale.ROOT));
                    if(reg==null)throw fail(ln,"reset refers to unknown register");
                    long value=parseMask(v[2],ln),mask=parseMask(v[3],ln);
                    long full=(1L<<reg.widthBits())-1;
                    if(mask==0 || (mask & ~full)!=0 || (value & ~mask)!=0)
                        throw fail(ln,
                            "reset value/mask exceeds register width or defines unknown bits");
                    for(Reset old:resets)
                        if(old.register().equalsIgnoreCase(register))
                            throw fail(ln,"duplicate reset claim for register");
                    Reset parsed=new Reset(reg.name(),value,mask,page(v[4],ln));
                    resets.add(parsed);
                    if(!paginated(parsed.page()))pageMissing++;
                }
                default -> throw fail(ln,"unsupported manifest record");
            }
        }
        if(src==null || modules.isEmpty() || registers.isEmpty())
            throw new IllegalArgumentException(
                "Manifest requires DOCUMENT, MODULE and REGISTER records");
        return new Preview(src,new ArrayList<>(modules.values()),
            new ArrayList<>(registers.values()),fields,resets,pageMissing);
    }
}
