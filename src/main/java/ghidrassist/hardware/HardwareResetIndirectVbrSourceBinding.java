package ghidrassist.hardware;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * GA-03/11/12 production binding for retained RESET/indirect-JSR/MOVEC pages.
 * Kept separate from the dependency-free correlation/pagination class so
 * legacy pure source consumers do not inherit CALL/MM solver dependencies.
 */
public final class HardwareResetIndirectVbrSourceBinding {
    private HardwareResetIndirectVbrSourceBinding(){}

    private static Set<Long> callEntries(
            List<HardwareCallEffects.FunctionNode> graph) {
        if(graph==null ||
                graph.size()>HardwareResetIndirectVbrCorrelation.MAX_SOURCE_FUNCTIONS)
            throw new IllegalArgumentException("Invalid source CALL graph");
        Set<Long> entries=new HashSet<>();
        for(var node:graph)
            if(node==null || !entries.add(node.entry()))
                throw new IllegalArgumentException(
                    "Duplicate/null source CALL function");
        return Set.copyOf(entries);
    }

    private static Set<Long> mmEntries(
            List<HardwareInterproceduralMmEffects.FunctionNode> graph) {
        if(graph==null ||
                graph.size()>HardwareResetIndirectVbrCorrelation.MAX_SOURCE_FUNCTIONS)
            throw new IllegalArgumentException("Invalid source MM graph");
        Set<Long> entries=new HashSet<>();
        for(var node:graph)
            if(node==null || !entries.add(node.entry()))
                throw new IllegalArgumentException(
                    "Duplicate/null source MM function");
        return Set.copyOf(entries);
    }

    /**
     * The exact target of a byte-witnessed indirect JSR must exist in the
     * source function universe but is deliberately NOT required in the
     * caller's direct adjacency. This validates source identity only.
     */
    public static HardwareResetIndirectVbrCorrelation.SourceInventory bind(
            List<HardwareResetIndirectVbrCorrelation.Indirect> indirect,
            List<HardwareResetIndirectVbrCorrelation.Vbr> vbr,Long resetRoot,
            Set<Long> resetVisited,boolean resetRecognized,
            boolean resetIncomplete,int omittedIndirect,int omittedVbr,
            List<HardwareCallEffects.FunctionNode> callGraph,
            List<HardwareInterproceduralMmEffects.FunctionNode> mmGraph) {
        if(indirect==null || vbr==null || resetVisited==null ||
                indirect.size()>HardwareResetIndirectVbrCorrelation.MAX_INDIRECT_SOURCES ||
                vbr.size()>HardwareResetIndirectVbrCorrelation.MAX_VBR_SOURCES ||
                resetVisited.size()>
                    HardwareResetIndirectVbrCorrelation.MAX_SOURCE_FUNCTIONS ||
                omittedIndirect<0 || omittedVbr<0)
            throw new IllegalArgumentException(
                "Missing or unbounded source inventory");
        Set<Long> calls=callEntries(callGraph);
        Set<Long> mm=mmEntries(mmGraph);
        if(!calls.equals(mm))
            throw new IllegalArgumentException(
                "CALL/MM source graphs describe different function inventories");
        Map<Long,List<Long>> directShape=new HashMap<>();
        for(var node:callGraph)directShape.put(node.entry(),node.directCallees());
        for(var node:mmGraph)
            if(!Objects.equals(directShape.get(node.entry()),node.calls()))
                throw new IllegalArgumentException(
                    "CALL/MM source graphs describe different direct adjacency");
        HardwareResetFlow.requireSourceBound(resetRoot,resetRecognized,
            resetIncomplete,resetVisited,callGraph);
        for(var item:indirect)
            if(item==null || !calls.contains(item.caller()) ||
                    !calls.contains(item.target()))
                throw new IllegalArgumentException(
                    "Indirect caller/target missing from source graph");
        for(var item:vbr)
            if(item==null || !calls.contains(item.function()))
                throw new IllegalArgumentException(
                    "MOVEC owner missing from source graph");
        var receipt=new HardwareResetIndirectVbrCorrelation.SourceBinding(
            indirect,vbr,resetVisited,resetRecognized,resetIncomplete,
            omittedIndirect,omittedVbr,calls,resetRoot);
        return new HardwareResetIndirectVbrCorrelation.SourceInventory(
            indirect,vbr,resetVisited,resetRecognized,resetIncomplete,
            omittedIndirect,omittedVbr,receipt);
    }
}
