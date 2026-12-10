package ghidrassist.hardware;

import java.util.List;

public final class HardwareWatchdogServiceSourceSelfTest {
    private static int checks;
    private static void ok(boolean v,String m){checks++;if(!v)throw new AssertionError(m);}
    private static HardwareWatchdogServiceSource.Write w(
            long fn,long pc,Integer value,boolean direct) {
        return new HardwareWatchdogServiceSource.Write(fn,pc,value,direct);
    }
    public static void main(String[] args) {
        var good=HardwareWatchdogServiceSource.inspect(List.of(
            w(0x100,0x108,0x55,true),
            w(0x100,0x118,0xaa,true)),0);
        ok(good.pairs().size()==1 &&
            good.pairs().get(0).firstPc()==0x108 &&
            good.pairs().get(0).secondPc()==0x118 &&
            !good.incomplete(),"adjacent same-function 55-AA source pair");
        var barrier=HardwareWatchdogServiceSource.inspect(List.of(
            w(0x100,0x108,0x55,true),
            w(0x100,0x110,0x00,true),
            w(0x100,0x118,0xaa,true)),0);
        ok(barrier.pairs().isEmpty() && barrier.otherOrUnknownWrites()==1,
            "intervening SWSR write blocks source pair");
        var unknown=HardwareWatchdogServiceSource.inspect(List.of(
            w(0x100,0x108,0x55,true),
            w(0x100,0x110,null,false),
            w(0x100,0x118,0xaa,true)),0);
        ok(unknown.pairs().isEmpty() && unknown.otherOrUnknownWrites()==1,
            "unknown/non-direct SWSR write blocks source pair");
        var reverse=HardwareWatchdogServiceSource.inspect(List.of(
            w(0x100,0x108,0xaa,true),
            w(0x100,0x118,0x55,true)),0);
        ok(reverse.pairs().isEmpty(),"AA-55 is not documented order");
        var cross=HardwareWatchdogServiceSource.inspect(List.of(
            w(0x100,0x108,0x55,true),
            w(0x200,0x208,0xaa,true)),0);
        ok(cross.pairs().isEmpty(),"different functions never form one pair");
        var shuffled=HardwareWatchdogServiceSource.inspect(List.of(
            w(0x100,0x118,0xaa,true),
            w(0x100,0x108,0x55,true)),0);
        ok(shuffled.equals(good),"input order does not change canonical source result");
        var incomplete=HardwareWatchdogServiceSource.inspect(
            List.of(w(0x100,0x108,0x55,true)),3);
        ok(incomplete.incomplete() &&
            incomplete.markdown().contains("INCOMPLETE SOURCE INVENTORY"),
            "source cap prevents negative inference");
        ok(good.markdown().contains("NOT CFG reachability") &&
            good.markdown().contains("No SWE=1") &&
            good.markdown().contains("STATIC_SOURCE_ORDER_ONLY"),
            "human report preserves execution/timing caveats");
        boolean bad=false;
        try {
            HardwareWatchdogServiceSource.inspect(List.of(
                w(0x100,0x108,0x55,true),w(0x100,0x108,0xaa,true)),0);
        } catch(IllegalArgumentException expected){bad=true;}
        ok(bad,"duplicate source PC rejected");
        bad=false;
        try {w(0x101,0x108,0x55,true);}
        catch(IllegalArgumentException expected){bad=true;}
        ok(bad,"unaligned function source rejected");
        System.out.println("HardwareWatchdogServiceSourceSelfTest PASS checks="+checks);
    }
}
