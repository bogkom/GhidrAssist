package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/** GA-06/16: independent static geometry witness for MC68332UM D-5/D-6.
 * The 100 conventional parameter words are not the full physical RAM.
 * Publisher PDF integrity is verified separately by CI.
 */
public final class HardwareTpuTableWitness {
    private HardwareTpuTableWitness(){}
    public static final int REGISTER_PAGE=244,PARAMETER_PAGE=251;
    public static final int MAX_PAGE_CHARS=256*1024;
    public static final int EXPECTED_ENTRIES=120;
    private static final String[] NAMES={"TPUMCR","TCR","DSCR","DSSR","TICR",
        "CIER","CFSR0","CFSR1","CFSR2","CFSR3","HSQR0","HSQR1","HSRR0",
        "HSRR1","CPR0","CPR1","CISR","LR","SGLR","DCNR"};
    private record Spec(String name,int offset,int page,HardwareProfiles.Access access){}
    private static final List<Spec> SPECS=specs();
    private static List<Spec> specs(){
        var out=new ArrayList<Spec>();
        for(int i=0;i<NAMES.length;i++)out.add(new Spec(NAMES[i],0xe00+2*i,
            REGISTER_PAGE,i>=10 && i<=13?
                HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER:
                HardwareProfiles.Access.SUPERVISOR));
        for(int ch=0;ch<16;ch++)for(int p=0;p<(ch<14?6:8);p++)
            out.add(new Spec("TPU_CH"+ch+"_P"+p,0xf00+16*ch+2*p,
                PARAMETER_PAGE,HardwareProfiles.Access.UNKNOWN));
        return List.copyOf(out);
    }
    public enum State { MATCHED, SOURCE_MISSING_OR_DIFFERENT, PROFILE_MISMATCH }
    public record Row(String name,int offset,int widthBits,int physicalPage,
        HardwareProfiles.Access access,State state){}
    public record Report(String device,List<Row> rows){
        public Report{
            if(device==null || rows==null)
                throw new IllegalArgumentException("Missing TPU report");
            rows=List.copyOf(rows);
            if(!"MC68332".equals(device)){
                if(!rows.isEmpty())throw new IllegalArgumentException("Foreign device evidence");
            }else{
                if(rows.size()!=EXPECTED_ENTRIES)
                    throw new IllegalArgumentException("Incomplete TPU inventory");
                for(int i=0;i<SPECS.size();i++){
                    var r=rows.get(i);var s=SPECS.get(i);
                    if(!s.name().equals(r.name()) || s.offset()!=r.offset() ||
                            r.widthBits()!=16 || s.page()!=r.physicalPage() ||
                            s.access()!=r.access() || r.state()==null)
                        throw new IllegalArgumentException("Noncanonical TPU witness row");
                }
            }
        }
        public long matched(){return rows.stream().filter(r->r.state()==State.MATCHED).count();}
        public boolean complete(){return "MC68332".equals(device)&&matched()==EXPECTED_ENTRIES;}
    }

    private static String table(String raw,String heading,String end){
        if(raw==null)return "";
        String text=raw.replace('\u00a0',' ').toUpperCase(Locale.ROOT);
        var h=Pattern.compile(heading).matcher(text);
        if(!h.find())return "";
        int start=h.end();
        if(h.find())throw new IllegalArgumentException("Repeated TPU table heading");
        var stop=Pattern.compile(end).matcher(text);
        if(!stop.find(start))return "";
        return text.substring(start,stop.start());
    }
    private record RegisterCell(String name,String access){}
    private static Map<Integer,RegisterCell> registers(String raw){
        String body=table(raw,"TABLE\\s+D-5\\s+TPU\\s+ADDRESS\\s+MAP",
            "(?m)^\\h*Y\\s*=\\s*M111\\b");
        var matcher=Pattern.compile(
            "(?m)^\\h*(S/U|S)\\h+\\$YFF(E[0-9A-F]{2})\\h+[^\\r\\n]*?\\(([A-Z0-9]+)\\)\\h*$")
            .matcher(body);
        var out=new HashMap<Integer,RegisterCell>();
        while(matcher.find()){
            int off=Integer.parseInt(matcher.group(2),16);
            if(out.putIfAbsent(off,new RegisterCell(matcher.group(3),matcher.group(1)))!=null)
                throw new IllegalArgumentException("Duplicate TPU register row");
        }
        return out;
    }
    private static Map<Integer,Boolean> parameters(String raw){
        String body=table(raw,"TABLE\\s+D-6\\s+PARAMETER\\s+RAM\\s+ADDRESS\\s+MAP",
            "(?m)^\\h*Y\\s*=\\s*M111\\b");
        var matcher=Pattern.compile("(?m)^\\h*(\\d{1,2})\\h+\\$YFFF##\\h+([^\\r\\n]+)$")
            .matcher(body);
        var out=new HashMap<Integer,Boolean>();
        while(matcher.find()){
            int ch=Integer.parseInt(matcher.group(1));
            if(ch<0||ch>=16)throw new IllegalArgumentException("Unknown TPU channel");
            String[] cells=matcher.group(2).strip().split("\\h+");
            boolean valid=cells.length==8;
            for(int i=0;valid && i<8;i++){
                if(ch<14 && i>=6)valid=cells[i].matches("[-–—]");
                else valid=cells[i].equals(String.format(Locale.ROOT,"%02X",ch*16+2*i));
            }
            if(out.putIfAbsent(ch,valid)!=null)
                throw new IllegalArgumentException("Duplicate TPU channel row");
        }
        return out;
    }
    public static Report inspect(HardwareProfiles.Profile profile,Map<Integer,String> pages){
        if(profile==null||pages==null||pages.size()>2)
            throw new IllegalArgumentException("Explicit device and two-page budget required");
        for(var e:pages.entrySet()){
            if(e.getKey()==null||(e.getKey()!=REGISTER_PAGE&&e.getKey()!=PARAMETER_PAGE)||
                    e.getValue()==null||e.getValue().length()>MAX_PAGE_CHARS)
                throw new IllegalArgumentException("Unexpected TPU source page");
        }
        if(!profile.concreteDevice||!"MC68332".equals(profile.id))
            return new Report(profile.id,List.of());
        var registers=registers(pages.get(REGISTER_PAGE));
        var parameters=parameters(pages.get(PARAMETER_PAGE));
        var rows=new ArrayList<Row>();
        for(var spec:SPECS){
            var live=profile.register(spec.name());
            var page=live==null?null:ManualPdfPageClaim.physicalRange(live.sourcePage);
            boolean geometry=live!=null && "TPU".equals(live.module) &&
                live.offset==spec.offset() && live.widthBits==16 &&
                live.access==spec.access() && page!=null &&
                page.first()==spec.page() && page.last()==spec.page();
            boolean source;
            if(spec.page()==REGISTER_PAGE){
                var cell=registers.get(spec.offset());
                source=cell!=null && cell.name().equals(spec.name()) &&
                    cell.access().equals(spec.access()==HardwareProfiles.Access.SUPERVISOR?"S":"S/U");
            }else source=Boolean.TRUE.equals(parameters.get((spec.offset()-0xf00)/16));
            rows.add(new Row(spec.name(),spec.offset(),16,spec.page(),spec.access(),
                !geometry?State.PROFILE_MISMATCH:source?State.MATCHED:State.SOURCE_MISSING_OR_DIFFERENT));
        }
        return new Report(profile.id,rows);
    }
}
