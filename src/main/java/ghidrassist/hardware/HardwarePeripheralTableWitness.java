package ghidrassist.hardware;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * GA-06/16: independent, read-only MC68332UM Table D-3/D-4 geometry
 * and access-class source witness. The publisher PDF byte pin is checked
 * by CI, not by this bounded text parser. No runtime access is inferred.
 */
public final class HardwarePeripheralTableWitness {
    private HardwarePeripheralTableWitness() {}
    public static final int TPURAM_PAGE=230,QSM_PAGE=232;
    public static final int MAX_PAGE_CHARS=256*1024;
    private static final HardwareProfiles.Access S=HardwareProfiles.Access.SUPERVISOR;
    private static final HardwareProfiles.Access SU=
        HardwareProfiles.Access.CONFIGURABLE_SUPERVISOR_USER;

    private record Slot(String name,int offset,int width) {}
    private record Spec(String module,int page,int start,int end,
            HardwareProfiles.Access access,List<String> cells,List<Slot> slots) {}

    private static Spec word(String module,int page,int offset,
            HardwareProfiles.Access access,String name) {
        return new Spec(module,page,offset,offset+1,access,List.of(name),
            List.of(new Slot(name,offset,16)));
    }
    private static Spec pair(int offset,HardwareProfiles.Access access,
            String high,String low) {
        var slots=new ArrayList<Slot>();
        if(!"NOT USED".equals(high))slots.add(new Slot(high,offset,8));
        if(!"NOT USED".equals(low))slots.add(new Slot(low,offset+1,8));
        return new Spec("QSM",QSM_PAGE,offset,offset+1,access,
            List.of(high,low),List.copyOf(slots));
    }
    private static Spec queue(String family,int first,int width) {
        var slots=new ArrayList<Slot>();
        int bytes=width/8;
        for(int i=0;i<16;i++)
            slots.add(new Slot(family+i,first+i*bytes,width));
        return new Spec("QSM",QSM_PAGE,first,first+16*bytes-1,SU,
            List.of(family+"[0:F]"),List.copyOf(slots));
    }
    private static final List<Spec> SPECS=List.of(
        word("TPURAM",TPURAM_PAGE,0xb00,S,"TRAMMCR"),
        word("TPURAM",TPURAM_PAGE,0xb02,S,"TRAMTST"),
        word("TPURAM",TPURAM_PAGE,0xb04,S,"TRAMBAR"),
        word("QSM",QSM_PAGE,0xc00,S,"QSMCR"),
        word("QSM",QSM_PAGE,0xc02,S,"QTEST"),
        pair(0xc04,S,"QILR","QIVR"),
        word("QSM",QSM_PAGE,0xc08,SU,"SCCR0"),
        word("QSM",QSM_PAGE,0xc0a,SU,"SCCR1"),
        word("QSM",QSM_PAGE,0xc0c,SU,"SCSR"),
        word("QSM",QSM_PAGE,0xc0e,SU,"SCDR"),
        pair(0xc14,SU,"NOT USED","PORTQS"),
        pair(0xc16,SU,"PQSPAR","DDRQS"),
        word("QSM",QSM_PAGE,0xc18,SU,"SPCR0"),
        word("QSM",QSM_PAGE,0xc1a,SU,"SPCR1"),
        word("QSM",QSM_PAGE,0xc1c,SU,"SPCR2"),
        pair(0xc1e,SU,"SPCR3","SPSR"),
        queue("RR",0xd00,16),queue("TR",0xd20,16),queue("CR",0xd40,8));
    public static final int EXPECTED_ENTRIES=67;

    public enum State { MATCHED, MISSING_OR_WRONG_TABLE_ROW, PROFILE_MISMATCH }
    public record Row(String module,String name,int offset,int width,
            HardwareProfiles.Access access,int physicalPage,State state) {}
    public record Report(String device,List<Row> rows) {
        public Report {
            if(device==null || rows==null)
                throw new IllegalArgumentException("Missing peripheral source report");
            rows=List.copyOf(rows);
            if(!"MC68332".equals(device)) {
                if(!rows.isEmpty())throw new IllegalArgumentException("Foreign device sources");
            } else {
                if(rows.size()!=EXPECTED_ENTRIES)
                    throw new IllegalArgumentException("Incomplete peripheral inventory");
                int i=0;
                for(Spec spec:SPECS)for(Slot slot:spec.slots()) {
                    Row row=rows.get(i++);
                    if(!spec.module().equals(row.module()) ||
                            !slot.name().equals(row.name()) ||
                            slot.offset()!=row.offset() || slot.width()!=row.width() ||
                            spec.access()!=row.access() || spec.page()!=row.physicalPage() ||
                            row.state()==null)
                        throw new IllegalArgumentException("Noncanonical peripheral source row");
                }
            }
        }
        public long matched(){return rows.stream().filter(r->r.state()==State.MATCHED).count();}
        public boolean complete(){return "MC68332".equals(device) && matched()==EXPECTED_ENTRIES;}
    }

    private record Parsed(String access,String body) {}
    private static final Pattern START=Pattern.compile(
        "(?m)^\\h*(S/U|S)\\s+(?:QUEUE\\s+RAM\\s+)?\\$YFF([BCD][0-9A-F]{2})\\b");
    private static final Pattern CELL=Pattern.compile(
        "\\(([^()]*)\\)|\\bNOT\\s+USED\\b");
    private static final Pattern END_ADDRESS=Pattern.compile(
        "^\\s*[-–—]\\s*|\\$YFF([BCD][0-9A-F]{2})\\b");

    private static Map<Integer,Parsed> parse(int page,String raw) {
        String table=page==TPURAM_PAGE?"D-3":"D-4";
        String module=page==TPURAM_PAGE?"TPURAM":"QSM";
        String section=page==TPURAM_PAGE?"D.3.1":"D.4.1";
        String text=raw.replace('\u00a0',' ').toUpperCase(Locale.ROOT);
        var heading=Pattern.compile("TABLE\\s+"+table+"\\s+"+module+
            "\\s+ADDRESS\\s+MAP").matcher(text);
        if(!heading.find())return Map.of();
        int from=heading.end();
        if(heading.find())throw new IllegalArgumentException("Repeated table heading");
        var stop=Pattern.compile("(?m)^\\h*"+Pattern.quote(section)+"\\b").matcher(text);
        if(!stop.find(from))return Map.of();
        String body=text.substring(from,stop.start());
        var note=Pattern.compile("(?m)^\\h*Y\\s*=\\s*M111\\b").matcher(body);
        if(note.find())body=body.substring(0,note.start());
        var starts=START.matcher(body);
        var offsets=new ArrayList<Integer>();
        var beginnings=new ArrayList<Integer>();
        var ends=new ArrayList<Integer>();
        var access=new ArrayList<String>();
        while(starts.find()){
            if(offsets.size()>=64)throw new IllegalArgumentException("Too many peripheral rows");
            offsets.add(Integer.parseInt(starts.group(2),16));
            beginnings.add(starts.start());ends.add(starts.end());
            access.add(starts.group(1));
        }
        var result=new HashMap<Integer,Parsed>();
        for(int i=0;i<offsets.size();i++){
            int next=i+1<offsets.size()?beginnings.get(i+1):body.length();
            // The final table row may be followed by the Y=M111 note.
            String row=body.substring(ends.get(i),next);
            if(row.length()>1024)throw new IllegalArgumentException("Oversized table row");
            if(result.putIfAbsent(offsets.get(i),new Parsed(access.get(i),row))!=null)
                throw new IllegalArgumentException("Duplicate peripheral table address");
        }
        return result;
    }

    private static boolean matches(Spec spec,Parsed parsed) {
        if(parsed==null || !parsed.access().equals(spec.access()==S?"S":"S/U"))
            return false;
        String body=parsed.body();
        var cells=new ArrayList<String>();
        var m=CELL.matcher(body);
        while(m.find())cells.add(m.group(1)==null?"NOT USED":
            m.group(1).replaceAll("\\s+",""));
        if(!cells.equals(spec.cells()))return false;
        // A queue row is a printed inclusive byte range, not 16 invented
        // individual source rows. Its exact endpoint and family must agree.
        var end=END_ADDRESS.matcher(body);
        int count=0,last=-1;boolean dash=false;
        while(end.find()){
            if(end.group(1)==null)dash=true;
            else {count++;last=Integer.parseInt(end.group(1),16);}
        }
        if(spec.start()>=0xd00)
            return dash && count==1 && last==spec.end();
        return !dash && count==0;
    }

    public static Report inspect(HardwareProfiles.Profile profile,Map<Integer,String> pages) {
        if(profile==null || pages==null || pages.size()>2)
            throw new IllegalArgumentException("Explicit device and bounded pages required");
        var parsed=new HashMap<Integer,Map<Integer,Parsed>>();
        for(var e:pages.entrySet()){
            if(e.getKey()==null || (e.getKey()!=TPURAM_PAGE && e.getKey()!=QSM_PAGE) ||
                    e.getValue()==null || e.getValue().length()>MAX_PAGE_CHARS)
                throw new IllegalArgumentException("Invalid peripheral PDF page");
        }
        if(!profile.concreteDevice || !"MC68332".equals(profile.id))
            return new Report(profile.id,List.of());
        for(var e:pages.entrySet())parsed.put(e.getKey(),parse(e.getKey(),e.getValue()));
        var rows=new ArrayList<Row>();
        for(Spec spec:SPECS){
            boolean source=matches(spec,parsed.getOrDefault(spec.page(),Map.of()).get(spec.start()));
            for(Slot slot:spec.slots()){
                var live=profile.register(slot.name());
                var claim=live==null?null:ManualPdfPageClaim.physicalRange(live.sourcePage);
                boolean geometry=live!=null && spec.module().equals(live.module) &&
                    live.offset==slot.offset() && live.widthBits==slot.width() &&
                    live.access==spec.access() && claim!=null &&
                    claim.first()==spec.page() && claim.last()==spec.page();
                rows.add(new Row(spec.module(),slot.name(),slot.offset(),slot.width(),
                    spec.access(),spec.page(),!geometry?State.PROFILE_MISMATCH:
                        source?State.MATCHED:State.MISSING_OR_WRONG_TABLE_ROW));
            }
        }
        return new Report(profile.id,rows);
    }
}
