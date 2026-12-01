package ghidrassist.hardware;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * GA-02/03: bounded, source-only context propagation through exactly TWO
 * direct calls: source CALL -> fully decoded bridge -> direct leaf CALL.
 *
 * This is a MAY-source per particular outer CALL PC, not a global callee
 * summary or an execution trace. No recursive fixpoint, no cycles, no unknown
 * memory operations and no durable cache or Review/Apply evidence.
 */
public final class HardwareTwoHopRegisterFlow {
    private HardwareTwoHopRegisterFlow(){}
    public static final int MAX_OUTER_CALLS=32;
    public static final int MAX_BRIDGE_STEPS=64;
    public static final int MAX_ROWS=48;
    private static final Pattern BRANCH=Pattern.compile(
        "B(?:RA|CC|CS|EQ|NE|GE|GT|HI|LE|LS|LT|MI|PL|VC|VS)(?:\\.[BWSL])?");
    private static final Pattern RETURNING_CALL=Pattern.compile(
        "JSR|BSR(?:\\.[BWSL])?");
    private static final Pattern UNCONDITIONAL=Pattern.compile(
        "BRA(?:\\.[BWSL])?");
    // DBcc changes Dn AND branches. It must never pass as a linear
    // CLOBBER_POINTER step with a fabricated fallthrough successor.
    private static final Pattern DECREMENT_BRANCH=Pattern.compile(
        "DB(?:CC|CS|EQ|NE|GE|GT|HI|LE|LS|LT|MI|PL|VC|VS|F|T|RA)(?:\\.W)?");
    private static final Set<String> COPY=Set.of("MOVE.L","MOVEA.L");
    private static final Pattern ADJUST=Pattern.compile(
        "(?:ADDQ|SUBQ|ADDA|SUBA)\\.[BWL]");

    /**
     * Exact decoded intermediate function. The PC is an actual direct CALL
     * instruction; finalTarget is an exact Ghidra function entry or null.
     */
    public record Bridge(long entry,List<HardwareDataflow.Step> steps,
            long innerCallPc,Long finalTarget,boolean complete) {
        public Bridge {
            if(!sourcePc(entry) || !sourcePc(innerCallPc) ||
                    innerCallPc<entry ||
                    finalTarget!=null && (!sourcePc(finalTarget) ||
                        finalTarget==entry) ||
                    steps==null || steps.size()>MAX_BRIDGE_STEPS ||
                    steps.stream().anyMatch(java.util.Objects::isNull))
                throw new IllegalArgumentException("Invalid two-hop bridge");
            steps=List.copyOf(steps);
            Set<Long> pcs=new HashSet<>();
            for(HardwareDataflow.Step step:steps) {
                if(!sourcePc(step.address) || !pcs.add(step.address))
                    throw new IllegalArgumentException("Invalid bridge source PC");
                for(Long successor:step.successors)
                    if(successor==null || !sourcePc(successor))
                        throw new IllegalArgumentException("Invalid bridge CFG successor");
            }
        }
    }
    public record Candidate(long outerCaller,long outerCallPc,
            long bridgeEntry,long innerCallPc,long leafEntry,long storePc,
            Long effectiveAddress,Integer writtenWord,int bits,
            int knownEntryRegisters,int knownInnerRegisters,
            boolean priorUnknownCall,boolean priorUnknownStore) {
        public Candidate {
            if(!sourcePc(outerCaller) || !sourcePc(outerCallPc) ||
                    !sourcePc(bridgeEntry) || !sourcePc(innerCallPc) ||
                    !sourcePc(leafEntry) || !sourcePc(storePc) ||
                    outerCallPc<outerCaller || innerCallPc<bridgeEntry ||
                    storePc<leafEntry || outerCaller==bridgeEntry ||
                    outerCaller==leafEntry || bridgeEntry==leafEntry ||
                    // Only a resolved tracked STORE may become a row.
                    // Unknown addresses belong in unknownAliases, not a
                    // fabricated row with an UNKNOWN location.
                    (effectiveAddress==null || effectiveAddress<0 ||
                        effectiveAddress>HardwareDataflow.MASK24) ||
                    writtenWord!=null && (writtenWord<0 || writtenWord>0xffff) ||
                    bits!=8 && bits!=16 && bits!=32 ||
                    knownEntryRegisters<1 || knownEntryRegisters>
                        HardwareCallsiteRegisterFlow.MAX_REGISTER_CELLS ||
                    knownInnerRegisters<1 || knownInnerRegisters>
                        HardwareCallsiteRegisterFlow.MAX_REGISTER_CELLS)
                throw new IllegalArgumentException("Invalid two-hop source candidate");
        }
    }

    public record Summary(int sampled,int eligibleOuter,int rejectedOuter,
            int rejectedBridge,int unresolvedInner,int rejectedLeaf,
            int unknownInnerRegisters,int solverTruncated,int unknownAliases,
            int possibleStores,boolean displayTruncated,List<Candidate> rows) {
        public Summary {
            // Each eligible outer CALL reaches at most one terminal outcome:
            // rejected bridge, unknown inner target, unsafe leaf, missing
            // inner context, solver cutoff, or a completed contextual leaf.
            // A public report must not claim overlapping rejections or
            // manufacture STORE evidence after every context was rejected.
            long rejectedContexts=(long)rejectedBridge+unresolvedInner+
                rejectedLeaf+unknownInnerRegisters+solverTruncated;
            long completedContexts=(long)eligibleOuter-rejectedContexts;
            if(sampled<0 || sampled>MAX_OUTER_CALLS || eligibleOuter<0 ||
                    rejectedOuter<0 || eligibleOuter+rejectedOuter!=sampled ||
                    rejectedBridge<0 || rejectedBridge>eligibleOuter ||
                    unresolvedInner<0 || unresolvedInner>eligibleOuter ||
                    rejectedLeaf<0 || rejectedLeaf>eligibleOuter ||
                    unknownInnerRegisters<0 || unknownInnerRegisters>eligibleOuter ||
                    solverTruncated<0 || solverTruncated>eligibleOuter ||
                    rejectedContexts>eligibleOuter ||
                    unknownAliases<0 || possibleStores<0 || rows==null ||
                    rows.size()>MAX_ROWS || possibleStores<rows.size() ||
                    // Each successful closed leaf contains at most the
                    // documented MAX_CALLEE_STEPS source instructions.
                    // Count in long before comparing untrusted int fields.
                    // A decoded leaf step yields at most one aggregated
                    // STORE snapshot for this caller: unknown aliases and
                    // known tracked stores share ONE instruction budget.
                    // Independent caps would permit a forged report with
                    // twice as many observations as decoded instructions.
                    (long)possibleStores+unknownAliases>
                        completedContexts*
                            HardwareCallsiteRegisterFlow.MAX_CALLEE_STEPS ||
                    displayTruncated!=(possibleStores>rows.size()) ||
                    rows.stream().anyMatch(java.util.Objects::isNull))
                throw new IllegalArgumentException("Invalid two-hop source summary");
            // A published subset cannot present one source STORE instruction
            // twice for the same outer CALL, even with a different value,
            // address, bridge or leaf claim. Each sampled CALL has only one
            // fresh, bounded leaf solve and one snapshot per decoded step.
            Set<String> storeKeys=new HashSet<>();
            Map<String,Candidate> contexts=new HashMap<>();
            for(Candidate row:rows) {
                String context=row.outerCaller()+":"+row.outerCallPc();
                Candidate first=contexts.putIfAbsent(context,row);
                // One outer direct CALL resolves to exactly one bridge,
                // one inner CALL and one leaf for its fresh solve. Distinct
                // STORE PCs may be reported, but must not silently borrow
                // a different chain or a different register receipt.
                if(first!=null &&
                        (first.bridgeEntry()!=row.bridgeEntry() ||
                         first.innerCallPc()!=row.innerCallPc() ||
                         first.leafEntry()!=row.leafEntry() ||
                         first.knownEntryRegisters()!=row.knownEntryRegisters() ||
                         first.knownInnerRegisters()!=row.knownInnerRegisters()))
                    throw new IllegalArgumentException(
                        "Conflicting two-hop CALL source context");
                if(!storeKeys.add(context+":"+row.storePc()))
                    throw new IllegalArgumentException(
                        "Duplicate two-hop CALL/STORE source");
            }
            if(contexts.size()>completedContexts)
                throw new IllegalArgumentException(
                    "Two-hop rows exceed completed CALL contexts");
            rows=List.copyOf(rows);
        }
        private static String hex(long x){
            return String.format(Locale.ROOT,"0x%08X",x);
        }
        public String markdown(){
            StringBuilder b=new StringBuilder();
            b.append("## Bounded two-hop CALL argument/MMIO source candidates (GA-02/03)\n\n")
             .append("- **SOURCE-ONLY MAY-CANDIDATES — NOT EXECUTION**. ")
             .append("One distinct outer direct CALL -> a fully decoded, ")
             .append("acyclic intermediate function with exactly one direct ")
             .append("CALL -> a closed direct leaf. Every inner A/D register ")
             .append("value must agree at that precise nested CALL site; ")
             .append("conditional branches are not evaluated for feasibility. ")
             .append("CALL stack register A7 is NEVER propagated across ")
             .append("either call boundary.\n")
             .append("- Sampled outer CALLs: ").append(sampled)
             .append("; with source arguments: ").append(eligibleOuter)
             .append("; rejected outer: ").append(rejectedOuter)
             .append("; unsafe/incomplete/recursive bridge: ").append(rejectedBridge)
             .append("; unknown inner target: ").append(unresolvedInner)
             .append("; absent/unsafe leaf: ").append(rejectedLeaf)
             .append("; no agreed inner A/D: ").append(unknownInnerRegisters)
             .append("; CFG solver truncated: ").append(solverTruncated)
             .append("; unknown STORE alias: ").append(unknownAliases)
             .append("; tracked possible STORE sites: ").append(possibleStores)
             .append(".\n")
             .append("- No values from other callers, unknown indirect ")
             .append("targets, unknown P-code effects, memory operations ")
             .append("or further CALLs are merged. No runtime RESET/CALL, ")
             .append("SIMCR/MM latch, physical CS mapping, active VBR/ISR ")
             .append("or Review/Apply entitlement is inferred. Neither ")
             .append("the seeded bridge nor the leaf result is stored ")
             .append("in GA-12 checkpoints or RAG completeness.\n\n");
            if(!rows.isEmpty()){
                b.append("| Outer function | CALL PC | Bridge | Inner CALL PC | ")
                 .append("Leaf | STORE PC | Possible address | Word | Bits | ")
                 .append("Outer A/D | Inner A/D | Unknown leaf CALL | ")
                 .append("Unknown leaf STORE |\n")
                 .append("|---|---|---|---|---|---|---|---|---|---|---|---|---|\n");
                for(Candidate c:rows)
                    b.append("| ").append(hex(c.outerCaller()))
                     .append(" | ").append(hex(c.outerCallPc()))
                     .append(" | ").append(hex(c.bridgeEntry()))
                     .append(" | ").append(hex(c.innerCallPc()))
                     .append(" | ").append(hex(c.leafEntry()))
                     .append(" | ").append(hex(c.storePc()))
                     .append(" | ").append(c.effectiveAddress()==null?
                         "UNKNOWN":hex(c.effectiveAddress()))
                     .append(" | ").append(c.writtenWord()==null?"UNKNOWN":
                         hex(c.writtenWord()&0xffffL))
                     .append(" | ").append(c.bits())
                     .append(" | ").append(c.knownEntryRegisters())
                     .append(" | ").append(c.knownInnerRegisters())
                     .append(" | ").append(c.priorUnknownCall())
                     .append(" | ").append(c.priorUnknownStore())
                     .append(" |\n");
            }else b.append("- No two-hop candidates observed within the ")
                .append("bounded source subset; this does NOT prove ")
                .append("absence of calls or MMIO writes.\n");
            if(displayTruncated)
                b.append("- **INCOMPLETE DISPLAY:** additional source STORE ")
                 .append("sites omitted by the fixed output cap.\n");
            return b.append("\n").toString();
        }
    }

    /**
     * CPU32/68000 JSR/BSR pushes return PC on the supervisor or user stack.
     * Even a known A7 just before CALL is NOT the callee's entry value.
     */
    private static Map<String,Long> noStack(Map<String,Long> known){
        if(!known.containsKey("A7"))return known;
        Map<String,Long> copy=new HashMap<>(known);
        copy.remove("A7");
        return Map.copyOf(copy);
    }

    /**
     * Entire bridge must be a closed DAG with a single CALL_BARRIER to the
     * stated direct target; NO memory, VBR or unknown instructions. A finite
     * cycle is rejected rather than summarized by an unproved fixed point.
     */
    /** MC68332 source-address identity, not a runtime active-bus claim. */
    private static boolean sourcePc(long address) {
        return address>=0 && address<=HardwareDataflow.MASK24 &&
            (address&1L)==0;
    }

    /**
     * Only a true CPU32 control-flow instruction can fork or redirect a
     * closed bridge path. P-code register propagation must never run on
     * fake one-successor Bcc, two-successor BRA/NOP, or dangling implicit
     * fallthrough. The caller-supplied steps remain untrusted until the
     * separate real Ghidra instruction decoder verifies them.
     */
    private static boolean sourceSuccessors(HardwareDataflow.Step step) {
        int size=step.successors.size();
        // Pure control-flow instructions in the audited bridge cannot
        // carry hidden register operands, indexed STORE metadata, a width
        // or a value from a different decoded instruction. The real Ghidra
        // Listing adapter emits these CPU32 steps with empty operands.
        // Fail closed on synthetic or reconstructed contradictory tuples.
        if((step.kind==HardwareDataflow.Kind.CALL_BARRIER ||
                step.kind==HardwareDataflow.Kind.OTHER &&
                    ("RTS".equals(step.mnemonic) ||
                     "NOP".equals(step.mnemonic) ||
                     BRANCH.matcher(step.mnemonic).matches())) &&
                (step.register!=null || step.sourceRegister!=null ||
                 step.indexRegister!=null || step.indexBits!=0 ||
                 step.indexScale!=1 || step.operand!=0 ||
                 step.displacement!=0 || step.literalWord!=null ||
                 step.writeBits!=0 || !step.verifiedCallReturns.isEmpty()))
            return false;
        // An extra JSR/BSR disguised as a register clobber would hide an
        // unsummarized CALL while carrying another register's value into a
        // seemingly direct two-hop MMIO source. The single audited nested
        // CALL_BARRIER is the only permitted returning call in the bridge.
        if(step.kind!=HardwareDataflow.Kind.CALL_BARRIER &&
                RETURNING_CALL.matcher(step.mnemonic).matches())
            return false;
        // Returns, traps and STOP/RESET cannot be reclassified as benign
        // A/D operations to evade the closed-bridge control-flow boundary.
        if(step.kind!=HardwareDataflow.Kind.OTHER &&
                step.kind!=HardwareDataflow.Kind.CALL_BARRIER &&
                ("RTE".equals(step.mnemonic) || "RTR".equals(step.mnemonic) ||
                 "RTD".equals(step.mnemonic) || "STOP".equals(step.mnemonic) ||
                 "RESET".equals(step.mnemonic) ||
                 step.mnemonic.startsWith("TRAP")))
            return false;
        // Opcode/kind disagreement must never reinterpret control flow
        // as a linear A/D clobber. In particular DBcc mutates Dn while
        // conditionally branching, and JMP/exception instructions cannot
        // be carried across the exact inner CALL by a fake fallthrough.
        if(step.kind!=HardwareDataflow.Kind.OTHER &&
                step.kind!=HardwareDataflow.Kind.CALL_BARRIER &&
                ("RTS".equals(step.mnemonic) ||
                 "JMP".equals(step.mnemonic) ||
                 "ILLEGAL".equals(step.mnemonic) ||
                 "BKPT".equals(step.mnemonic) ||
                 "TRAPV".equals(step.mnemonic) ||
                 BRANCH.matcher(step.mnemonic).matches() ||
                 DECREMENT_BRANCH.matcher(step.mnemonic).matches()))
            return false;
        if("RTS".equals(step.mnemonic))return
            step.kind==HardwareDataflow.Kind.OTHER && size==0 &&
            (step.sideEffectRegisters.isEmpty() ||
                step.sideEffectRegisters.equals(Set.of("A7")));
        if(step.kind==HardwareDataflow.Kind.CALL_BARRIER)
            return size==1 && RETURNING_CALL.matcher(step.mnemonic).matches() &&
                (step.sideEffectRegisters.isEmpty() ||
                    step.sideEffectRegisters.equals(Set.of("A7")));
        if(step.kind==HardwareDataflow.Kind.OTHER &&
                UNCONDITIONAL.matcher(step.mnemonic).matches())
            return size==1 && step.sideEffectRegisters.isEmpty();
        if(step.kind==HardwareDataflow.Kind.OTHER &&
                BRANCH.matcher(step.mnemonic).matches())
            return size==2 && !step.successors.get(0).equals(
                step.successors.get(1)) && step.sideEffectRegisters.isEmpty();
        // A true NOP has no implicit A/D writes. Even a synthetic OTHER
        // step labelled NOP must not launder unaccounted P-code effects into
        // a complete, trusted intermediate bridge.
        if(step.kind==HardwareDataflow.Kind.OTHER &&
                "NOP".equals(step.mnemonic))
            return size==1 && step.sideEffectRegisters.isEmpty() &&
                step.register==null && step.sourceRegister==null;
        // All modeled A/D operations still require one exact successor.
        return size==1;
    }

    /**
     * The decoded ADDA/SUBA source is an immediate, not an arbitrary
     * unbounded Java long. Ghidra may expose a negative literal as a signed
     * long or as its unsigned 32-bit sign extension. SUBA is represented as
     * the negated source because the dataflow solver ADDS the delta.
     * Reject any other representation before 24-bit bus truncation.
     */
    private static boolean cpu32AddressImmediate(String mnemonic,long delta) {
        long source=mnemonic.startsWith("SUBA")?-delta:delta;
        if(source< -0x80000000L || source>0xffffffffL)return false;
        if(mnemonic.endsWith(".L"))return true;
        if(!mnemonic.endsWith(".W"))return false;
        return cpu32SignedWord(source);
    }

    /**
     * CPU32 MOVEA.W and ADDA/SUBA.W sign-extend a 16-bit word into An.
     * The decoder can represent a negative value as a signed Java long
     * or a zero-extended unsigned 32-bit *sign-extended* register word.
     * A raw unsigned 0x8000..0xffff is not a canonical full-width value.
     */
    private static boolean cpu32SignedWord(long value) {
        return value>= -0x8000L && value<=0x7fffL ||
            value>=0xffff8000L && value<=0xffffffffL;
    }

    private static boolean safeBridge(Bridge bridge){
        if(!sourcePc(bridge.entry()) || !sourcePc(bridge.innerCallPc()) ||
                bridge.innerCallPc()<bridge.entry() ||
                bridge.finalTarget()!=null &&
                    (!sourcePc(bridge.finalTarget()) ||
                     bridge.finalTarget()==bridge.entry()) ||
                !bridge.complete() || bridge.steps().isEmpty())return false;
        Map<Long,HardwareDataflow.Step> nodes=new HashMap<>();
        Map<Long,Integer> degree=new HashMap<>();
        int calls=0,returns=0,edges=0;
        for(HardwareDataflow.Step step:bridge.steps()){
            if(step==null || !sourcePc(step.address) ||
                    step.address<bridge.entry() ||
                    nodes.putIfAbsent(step.address,step)!=null)
                return false;
            degree.put(step.address,0);
        }
        if(!nodes.containsKey(bridge.entry()))return false;
        for(HardwareDataflow.Step step:bridge.steps()){
            String m=step.mnemonic;
            if(!sourceSuccessors(step))return false;
            if(step.kind==HardwareDataflow.Kind.CALL_BARRIER){
                if(step.address!=bridge.innerCallPc() ||
                        !step.verifiedCallReturns.isEmpty() ||
                        step.successors.size()!=1)return false;
                calls++;
            }else if(step.kind==HardwareDataflow.Kind.SET_POINTER) {
                if(step.register==null ||
                        !step.register.matches("[AD][0-7]") ||
                        step.sourceRegister!=null)return false;
                // The decoder supplies at most a 32-bit CPU32 operand.
                // Truncating a forged larger constant to the 24-bit MMIO
                // bus before checking it could produce a false source.
                if(step.operand< -0x80000000L ||
                        step.operand>0xffffffffL)return false;
                // MOVEQ sign-extends an *8-bit* immediate to Dn. The
                // read-only solver permits the decoded signed Long, 24-bit
                // bus representation or 32-bit register representation,
                // but never an arbitrary high word with the same low24.
                // LEA/MOVEA address only An, MOVE.L immediate only Dn.
                if("MOVEQ".equals(m)){
                    long signed=(byte)step.operand;
                    if(!step.register.startsWith("D") ||
                            step.operand!=signed &&
                            step.operand!=(signed&HardwareDataflow.MASK24) &&
                            step.operand!=(signed&0xffffffffL))
                        return false;
                }else if("MOVEA.W".equals(m)){
                    // The real decoder sign-extends MOVEA.W to the full
                    // address register. Allow this legitimate source, but
                    // reject truncated/raw 16-bit or oversized forgeries.
                    if(!step.register.startsWith("A") ||
                            !cpu32SignedWord(step.operand))return false;
                }else if("LEA".equals(m) || "MOVEA.L".equals(m)){
                    if(!step.register.startsWith("A"))return false;
                }else if(!"MOVE.L".equals(m) ||
                        !step.register.startsWith("D"))return false;
            }else if(step.kind==HardwareDataflow.Kind.COPY_POINTER){
                if(!COPY.contains(m) || step.sourceRegister==null ||
                        !step.sourceRegister.matches("[AD][0-7]") ||
                        step.register==null ||
                        !step.register.matches("[AD][0-7]") ||
                        ("MOVEA.L".equals(m) != step.register.startsWith("A")))
                    return false;
            }else if(step.kind==HardwareDataflow.Kind.ADJUST_POINTER){
                // Dn .B/.W arithmetic preserves its high bits; accepting a
                // forged full-word writeBits would corrupt the subsequent
                // indexed MMIO address. ADDA/SUBA only target An; quick
                // byte arithmetic is never legal with An destinations.
                if(step.register==null ||
                        !step.register.matches("[AD][0-7]") ||
                        !ADJUST.matcher(m).matches() ||
                        step.writeBits!=HardwareDataflow.registerAdjustWidth(
                            step.register,m) ||
                        (m.startsWith("ADDA") || m.startsWith("SUBA")) &&
                            !step.register.startsWith("A") ||
                        m.endsWith(".B") && step.register.startsWith("A"))
                    return false;
                // CPU32 encodes ADDQ/SUBQ with a 3-bit quick immediate
                // (zero encoding means eight), never an arbitrary delta.
                // The solver adds step.operand, so SUBQ must supply the
                // NEGATIVE signed delta. Otherwise a forged source tuple
                // could manufacture an MMIO address across the inner CALL.
                if(m.startsWith("ADDQ") &&
                        (step.operand<1 || step.operand>8) ||
                        m.startsWith("SUBQ") &&
                        (step.operand< -8 || step.operand> -1) ||
                        (m.startsWith("ADDA") || m.startsWith("SUBA")) &&
                        !cpu32AddressImmediate(m,step.operand))
                    return false;
            }else if(step.kind==HardwareDataflow.Kind.CLOBBER_POINTER){
                if(step.register==null || !step.register.matches("[AD][0-7]"))
                    return false;
            }else if(step.kind==HardwareDataflow.Kind.OTHER) {
                if("RTS".equals(m)) {
                    if(!step.successors.isEmpty())return false;
                    returns++;
                }else if(!"NOP".equals(m) && !BRANCH.matcher(m).matches())
                    return false;
            }else return false; // Any STORE, MOVEC, unknown alias or effect.
            for(Long successor:step.successors){
                if(successor==null || !degree.containsKey(successor))
                    return false;
                degree.put(successor,degree.get(successor)+1);
                edges++;
            }
        }
        if(calls!=1 || returns==0 || edges>2*MAX_BRIDGE_STEPS)return false;
        // Topological sort and reachability in one pass. Every byte of the
        // checked bridge must be on a possible path from the exact entry.
        ArrayDeque<Long> ready=new ArrayDeque<>();
        for(var entry:degree.entrySet())
            if(entry.getValue()==0)ready.add(entry.getKey());
        if(ready.size()!=1 || ready.peekFirst()!=bridge.entry())return false;
        int examined=0;
        while(!ready.isEmpty()){
            long pc=ready.removeFirst();examined++;
            for(Long next:nodes.get(pc).successors){
                int left=degree.get(next)-1;
                degree.put(next,left);
                if(left==0)ready.addLast(next);
            }
        }
        return examined==nodes.size();
    }

    /**
     * Each outer CALL context uses a fresh, uncached bridge fixed point and
     * then invokes the existing one-hop closed-leaf validator on the inner
     * CALL. Only potential source STOREs at tracked MC68332 addresses are
     * returned; never a global function summary or Apply proposal.
     */
    public static Summary analyze(Collection<HardwareCallsiteRegisterFlow.Call> outer,
            Collection<Bridge> bridges,
            Collection<HardwareCallsiteRegisterFlow.Callee> leaves,
            Collection<Long> trackedAddresses,int displayLimit){
        if(outer==null || bridges==null || leaves==null ||
                outer.size()>MAX_OUTER_CALLS ||
                bridges.size()>MAX_OUTER_CALLS || leaves.size()>MAX_OUTER_CALLS ||
                displayLimit<1 || displayLimit>MAX_ROWS)
            throw new IllegalArgumentException("Two-hop source budget exceeded");
        // Apply the same source-address validation as the direct CALL lane
        // before running any seeded bridge or leaf fixed point.
        Set<Long> tracked=HardwareCallsiteRegisterFlow
            .validatedTargets(trackedAddresses);
        Map<Long,Bridge> bridgeByEntry=new HashMap<>();
        for(Bridge b:bridges)
            if(b==null || bridgeByEntry.putIfAbsent(b.entry(),b)!=null)
                throw new IllegalArgumentException("Duplicate/null bridge");
        Map<Long,HardwareCallsiteRegisterFlow.Callee> leafByEntry=
            new HashMap<>();
        for(var c:leaves)
            if(c==null || leafByEntry.putIfAbsent(c.entry(),c)!=null)
                throw new IllegalArgumentException("Duplicate/null final leaf");
        List<HardwareCallsiteRegisterFlow.Call> sorted=new ArrayList<>(outer);
        if(sorted.contains(null))
            throw new IllegalArgumentException("Null outer CALL");
        sorted.sort(Comparator.comparingLong(
                HardwareCallsiteRegisterFlow.Call::caller)
            .thenComparingLong(HardwareCallsiteRegisterFlow.Call::callPc));
        Set<String> seen=new HashSet<>();
        int eligible=0,rejected=0,unsafe=0,unresolved=0,badLeaf=0,
            unknownInner=0,truncated=0,unknownAliases=0,possible=0;
        List<Candidate> out=new ArrayList<>();
        for(var call:sorted){
            if(!seen.add(call.caller()+":"+call.callPc()))
                throw new IllegalArgumentException("Duplicate outer CALL");
            if(call.callerIncomplete() || call.directCallee()==null){
                rejected++;continue;
            }
            Map<String,Long> entryRegisters=noStack(call.agreedRegisters());
            if(entryRegisters.isEmpty()){rejected++;continue;}
            eligible++;
            Bridge bridge=bridgeByEntry.get(call.directCallee());
            // No recursive fixpoint exists here. The two distinct CALL
            // boundaries must not return to either earlier function entry,
            // even if otherwise individually decoded source tuples look safe.
            if(bridge==null || !safeBridge(bridge) ||
                    bridge.entry()==call.caller() ||
                    bridge.finalTarget()!=null &&
                        bridge.finalTarget()==call.caller()){
                unsafe++;continue;
            }
            if(bridge.finalTarget()==null){unresolved++;continue;}
            var leaf=leafByEntry.get(bridge.finalTarget());
            if(leaf==null){badLeaf++;continue;}
            int iterations=Math.min(30000,Math.max(300,
                bridge.steps().size()*20));
            var state=HardwareDataflow.analyzeWithEntryRegisters(
                bridge.entry(),bridge.steps(),tracked,iterations,
                entryRegisters);
            if(state.truncated){truncated++;continue;}
            Map<String,Long> inner=noStack(state.knownPointersAtEntry
                .getOrDefault(bridge.innerCallPc(),Map.of()));
            if(inner.isEmpty()){unknownInner++;continue;}
            var nestedCall=new HardwareCallsiteRegisterFlow.Call(
                bridge.entry(),bridge.innerCallPc(),bridge.finalTarget(),
                inner,false);
            var innerEvidence=HardwareCallsiteRegisterFlow.analyze(
                List.of(nestedCall),List.of(leaf),tracked,
                HardwareCallsiteRegisterFlow.MAX_REPORTED_ROWS);
            if(innerEvidence.rejectedNestedOrBadCfg()!=0 ||
                    innerEvidence.rejectedIncomplete()!=0 ||
                    innerEvidence.rejectedMissingCallee()!=0 ||
                    innerEvidence.truncatedCalls()!=0) {
                badLeaf++;continue;
            }
            unknownAliases+=innerEvidence.unresolvedAliases();
            possible+=innerEvidence.possibleStoreSites();
            for(var candidate:innerEvidence.candidates()){
                if(out.size()>=displayLimit)break;
                out.add(new Candidate(call.caller(),call.callPc(),
                    bridge.entry(),bridge.innerCallPc(),leaf.entry(),
                    candidate.storePc(),candidate.address(),
                    candidate.writtenWord(),candidate.writeBits(),
                    entryRegisters.size(),inner.size(),
                    candidate.priorUnknownCall(),
                    candidate.priorUnknownStore()));
            }
        }
        return new Summary(sorted.size(),eligible,rejected,unsafe,
            unresolved,badLeaf,unknownInner,truncated,unknownAliases,
            possible,possible>out.size(),out);
    }
}
