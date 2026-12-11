package ghidrassist.hardware;

import ghidrassist.automation.AutomationCallPaths;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Intraprocedural Ghidra Listing CFG translation with conservative abstract
 * values for A0..A7 and D0..D7. No MCU detection, no database writes,
 * no physical/program execution and no interprocedural call state.
 */
public final class GhidraHardwareFlowService {
    private static final int MAX_CFG_MMIO_SITES=12000;
    private static final int MAX_POINTER_ROLE_SITES=8000;
    private static final HardwareFunctionStageCache<Program> FUNCTION_STAGES=
        new HardwareFunctionStageCache<>();

    /** Read-only count of process-local completed function CFG checkpoints. */
    public static int checkpointedFunctionStages(Program program){
        return program==null?0:FUNCTION_STAGES.completed(program);
    }
    /** Explicit revision/authorization invalidation also retires function stages. */
    public static void invalidateFunctionStages(Program program){
        if(program!=null)FUNCTION_STAGES.invalidate(program);
    }
    private static final Pattern REG=Pattern.compile("(?<![A-Z0-9])([AD][0-7])(?![A-Z0-9])");
    private static final Pattern OFFSET=Pattern.compile("(?<![A-Z0-9])(-?0[Xx][0-9A-F]+|-?[0-9]+)(?![A-Z0-9])");
    public static final class Report {
        public final String markdown;
        public final String configurationEvidenceCsv;
        public final List<HardwareCfgWriteAudit.Site> rawCfgMmioSites;
        public final List<HardwarePointerRoleReview.Proposal> pointerRoles;
        public final java.util.Set<Long> resetCandidateFunctions;
        public final boolean resetCandidateRecognized,resetGraphIncomplete;
        public final int functions,indirect,vbr,unresolved,visited;
        public final boolean limited;
        public final boolean cfgReviewComplete;
        public final long cfgSitesOmitted,pointerSitesOmitted;
        /** Null when recovered from a durable checkpoint without live sources. */
        public final HardwareResetIndirectVbrCorrelation.SourceInventory sourceInventory;
        /**
         * Function-local CS source contexts. Durable CFG display restore never
         * reconstructs these from Markdown/CSV and therefore marks them
         * incomplete until a fresh exact-revision Analyze.
         */
        public final HardwareChipSelectSourceEvidence.Inventory chipSelectSourceInventory;
        /**
         * Dedicated bounded CFG relations between SWSR source writes.
         * These never enter startup/configuration evidence or Apply CSV.
         */
        public final List<HardwareCfgStorePaths.Pair> watchdogCfgRelations;
        public final int watchdogCfgLimitedFunctions;
        Report(String md,int fn,int indirect,int vbr,int unresolved,int visited,
                boolean limited,List<HardwarePointerRoleReview.Proposal> pointers,
                java.util.Set<Long> resetCandidates,boolean resetRecognized,
                boolean resetUnresolved,String configurationCsv,
                List<HardwareCfgWriteAudit.Site> cfgSites,
                boolean cfgReviewComplete,long cfgOmitted,long pointerOmitted){
            this(md,fn,indirect,vbr,unresolved,visited,limited,pointers,
                resetCandidates,resetRecognized,resetUnresolved,
                configurationCsv,cfgSites,cfgReviewComplete,cfgOmitted,
                pointerOmitted,null);
        }
        Report(String md,int fn,int indirect,int vbr,int unresolved,int visited,
                boolean limited,List<HardwarePointerRoleReview.Proposal> pointers,
                java.util.Set<Long> resetCandidates,boolean resetRecognized,
                boolean resetUnresolved,String configurationCsv,
                List<HardwareCfgWriteAudit.Site> cfgSites,
                boolean cfgReviewComplete,long cfgOmitted,long pointerOmitted,
                HardwareResetIndirectVbrCorrelation.SourceInventory sourceInventory){
            this(md,fn,indirect,vbr,unresolved,visited,limited,pointers,
                resetCandidates,resetRecognized,resetUnresolved,
                configurationCsv,cfgSites,cfgReviewComplete,cfgOmitted,
                pointerOmitted,sourceInventory,
                new HardwareChipSelectSourceEvidence.Inventory(
                    List.of(),false,0));
        }
        Report(String md,int fn,int indirect,int vbr,int unresolved,int visited,
                boolean limited,List<HardwarePointerRoleReview.Proposal> pointers,
                java.util.Set<Long> resetCandidates,boolean resetRecognized,
                boolean resetUnresolved,String configurationCsv,
                List<HardwareCfgWriteAudit.Site> cfgSites,
                boolean cfgReviewComplete,long cfgOmitted,long pointerOmitted,
                HardwareResetIndirectVbrCorrelation.SourceInventory sourceInventory,
                HardwareChipSelectSourceEvidence.Inventory chipSelectSourceInventory){
            this(md,fn,indirect,vbr,unresolved,visited,limited,pointers,
                resetCandidates,resetRecognized,resetUnresolved,
                configurationCsv,cfgSites,cfgReviewComplete,cfgOmitted,
                pointerOmitted,sourceInventory,chipSelectSourceInventory,
                List.of(),0);
        }
        Report(String md,int fn,int indirect,int vbr,int unresolved,int visited,
                boolean limited,List<HardwarePointerRoleReview.Proposal> pointers,
                java.util.Set<Long> resetCandidates,boolean resetRecognized,
                boolean resetUnresolved,String configurationCsv,
                List<HardwareCfgWriteAudit.Site> cfgSites,
                boolean cfgReviewComplete,long cfgOmitted,long pointerOmitted,
                HardwareResetIndirectVbrCorrelation.SourceInventory sourceInventory,
                HardwareChipSelectSourceEvidence.Inventory chipSelectSourceInventory,
                List<HardwareCfgStorePaths.Pair> watchdogCfgRelations,
                int watchdogCfgLimitedFunctions){
            if(sourceInventory!=null && !sourceInventory.sourceBound())
                throw new IllegalArgumentException(
                    "Production report refuses unbound joint source inventory");
            this.sourceInventory=sourceInventory;
            this.chipSelectSourceInventory=java.util.Objects.requireNonNull(
                chipSelectSourceInventory);
            if(watchdogCfgRelations==null || watchdogCfgLimitedFunctions<0)
                throw new IllegalArgumentException("Invalid watchdog CFG evidence");
            this.watchdogCfgRelations=List.copyOf(watchdogCfgRelations);
            this.watchdogCfgLimitedFunctions=watchdogCfgLimitedFunctions;
            markdown=md;configurationEvidenceCsv=configurationCsv;
            rawCfgMmioSites=List.copyOf(cfgSites);
            pointerRoles=List.copyOf(pointers);
            resetCandidateFunctions=java.util.Set.copyOf(resetCandidates);
            resetCandidateRecognized=resetRecognized;
            resetGraphIncomplete=resetUnresolved;
            functions=fn;this.indirect=indirect;this.vbr=vbr;
            this.unresolved=unresolved;this.visited=visited;this.limited=limited;
            this.cfgReviewComplete=cfgReviewComplete;
            this.cfgSitesOmitted=cfgOmitted;this.pointerSitesOmitted=pointerOmitted;
        }
    }
    private static String opcode(Instruction i){
        String name=i.getMnemonicString().toUpperCase(Locale.ROOT);
        int dot=name.indexOf('.');
        return dot<0?name:name.substring(0,dot);
    }
    private static String op(Instruction i,int slot){
        if(slot<0||slot>=i.getNumOperands())return "";
        String s=i.getDefaultOperandRepresentation(slot);
        return s==null?"":s.toUpperCase(Locale.ROOT).trim();
    }
    private static String plainReg(Instruction i,int slot){
        return HardwareRegisterOperand.sourceOrDestination(
            op(i,slot),i.getMnemonicString());
    }
    private static String indirectReg(Instruction i,int slot){
        String s=op(i,slot);
        if(!s.contains("(")||!s.contains(")")||s.contains("[")||
                s.contains("+")||s.contains("-(")||s.contains("PC"))return null;
        Matcher m=REG.matcher(s);
        if(!m.find())return null;
        String a=m.group(1);
        return a.startsWith("A")&&!m.find()?a:null;
    }
    private static long displacement(Instruction i,int slot){
        String s=op(i,slot);
        Matcher m=OFFSET.matcher(s);
        while(m.find()){
            try{return Long.decode(m.group(1));}
            catch(NumberFormatException e){return 0;}
        }
        return 0;
    }
    private static Long immediate(Instruction i,int slot){
        // Ghidra renders CPU32 MOVEQ #-1,D1 as "-0x1" (no '#').
        // Its encoded signed 8-bit immediate is unambiguous; for all
        // other instructions retain the original explicit marker gate.
        if(!HardwareRegisterOperand.isImmediateToken(
                op(i,slot),i.getMnemonicString()))return null;
        Scalar s=i.getScalar(slot);
        return s==null?null:s.getUnsignedValue();
    }
    private static Long absolute(Instruction i,int slot){
        if(op(i,slot).isEmpty()||op(i,slot).startsWith("#")||
                indirectReg(i,slot)!=null)return null;
        Object[] objects=i.getOpObjects(slot);
        if(objects==null)return null;
        for(Object o:objects)if(o instanceof Register)return null;
        for(Object o:objects)if(o instanceof Address a)
            return HardwareDataflow.possibleExternalAddress(a.getOffset());
        return null;
    }
    private static Long value(Varnode v,Map<Varnode,Long> constants){
        if(v==null)return null;
        // A missing dataflow constant is UNKNOWN, not zero or an error.
        // Primitive long vs boxed Long in a ternary expression would unbox
        // the null returned by Map.get() and crash on normal P-code.
        if(v.isConstant())return HardwareDataflow.pcodeInputValue(true,v.getOffset(),null);
        return HardwareDataflow.pcodeInputValue(false,0L,constants.get(v));
    }
    /**
     * Ghidra's raw Listing P-code has TWO legitimate memory write forms:
     * indirect STORE(space,pointer,value), and a direct RAM varnode output
     * (notably MOVE.W #literal,(absolute).L becomes COPY -> (ram,...)).
     * Both must participate in the conservative unknown-alias barrier.
     */
    private static boolean directMemoryOutput(Varnode output) {
        return output!=null && output.getAddress()!=null &&
            output.getAddress().isMemoryAddress();
    }
    /** Count every raw memory write, including direct COPY-to-RAM.
     * Unknown count (null P-code) is NOT proof of a single memory effect. */
    static int pcodeMemoryWrites(Instruction instruction) {
        if(instruction==null)return -1;
        PcodeOp[] ops=instruction.getPcode();
        if(ops==null)return -1;
        int count=0;
        for(PcodeOp op:ops) {
            if(op.getOpcode()==PcodeOp.STORE ||
                    directMemoryOutput(op.getOutput())) {
                count++;
                if(count>64)return -1;
            }
        }
        return count;
    }
    private static boolean hasPcodeStore(Instruction instruction) {
        PcodeOp[] ops=instruction.getPcode();
        if(ops==null)return false;
        for(PcodeOp p:ops)
            if(p.getOpcode()==PcodeOp.STORE ||
                    directMemoryOutput(p.getOutput()))return true;
        return false;
    }

    /**
     * Resolve exactly one raw P-code memory effect: indirect STORE or
     * a direct RAM destination varnode. Track raw varnode widths through
     * signed/unsigned extensions and modular arithmetic; masking
     * intermediate values to 24 bits can invent an MMIO pointer.
     * Ghidra 12.1.4 emits MOVE.W #literal,(absolute).L as COPY -> RAM,
     * not STORE, so neither representation may be silently ignored.
     *
     * Package-private for the isolated genuine CodeBrowser fixture.
     */
    static Long pcodeStore(Instruction i){
        Map<Varnode,Long> computed=new HashMap<>();
        List<Long> destinations=new ArrayList<>();
        PcodeOp[] ops=i.getPcode();
        if(ops==null)return null;
        for(PcodeOp p:ops){
            Long result=null;
            int k=p.getOpcode();
            Varnode out=p.getOutput();
            if(k==PcodeOp.STORE){
                Varnode ptrNode=p.getNumInputs()>=3?p.getInput(1):null;
                Long ptr=value(ptrNode,computed);
                destinations.add(HardwarePcodeConstantMath.externalAddress(
                    ptr,ptrNode==null?0:ptrNode.getSize()));
            }
            if(directMemoryOutput(out)) {
                long address=out.getAddress().getOffset();
                // Direct RAM destinations and indirect P-code STOREs
                // must pass the SAME full-width MCU24 source gate.
                // Do not promote 0x01FFFA00 simply because low24 is SIMCR.
                destinations.add(HardwarePcodeConstantMath.externalAddress(
                    address,4));
            }
            if(k!=PcodeOp.STORE){
                HardwarePcodeConstantMath.Operation operation=switch(k){
                    case PcodeOp.COPY -> HardwarePcodeConstantMath.Operation.COPY;
                    case PcodeOp.INT_ZEXT -> HardwarePcodeConstantMath.Operation.ZERO_EXTEND;
                    case PcodeOp.INT_SEXT -> HardwarePcodeConstantMath.Operation.SIGN_EXTEND;
                    case PcodeOp.INT_ADD -> HardwarePcodeConstantMath.Operation.ADD;
                    case PcodeOp.INT_SUB -> HardwarePcodeConstantMath.Operation.SUBTRACT;
                    default -> null;
                };
                if(operation!=null && out!=null && p.getNumInputs()>0){
                    Varnode left=p.getInput(0);
                    Varnode right=p.getNumInputs()>1?p.getInput(1):null;
                    result=HardwarePcodeConstantMath.evaluate(operation,
                        value(left,computed),left.getSize(),
                        value(right,computed),right==null?0:right.getSize(),
                        out.getSize());
                }
            }
            if(out!=null){
                // A RAM destination is a side effect, not a reusable
                // constant-register definition. Never silently cache the
                // contents of an unmodeled memory cell as pointer evidence.
                if(result!=null && !directMemoryOutput(out))
                    computed.put(out,result);
                else computed.remove(out);
            }
        }
        return HardwarePcodeStoreSafety.uniqueTarget(destinations);
    }
    private static List<Long> edges(Instruction i,Function fun){
        LinkedHashSet<Long> out=new LinkedHashSet<>();
        Address fall=i.getFallThrough();
        if(fall!=null && fun.getBody().contains(fall))out.add(fall.getOffset());
        if(!i.getFlowType().isCall())for(Address flow:i.getFlows())
            if(fun.getBody().contains(flow))out.add(flow.getOffset());
        return new ArrayList<>(out);
    }
    private static boolean writesMemory(String mnemonic){
        return switch(mnemonic){
            case "MOVE","CLR","ANDI","ORI","EORI","BCLR","BSET","ADD","SUB",
                "ADDI","SUBI","NEG","NOT" -> true;
            default -> false;
        };
    }
    // Package-private read-only translation for real isolated Ghidra CI fixtures.
    static HardwareDataflow.Step translate(Instruction i,Function function){
        HardwareDataflow.Step modeled=translateCore(i,function);
        // P-code output varnodes expose implicit and multi-register updates
        // invisible to the mnemonic parser (EXG, MOVEM load, LINK/UNLK, etc.).
        // Unknown/partial register definitions invalidate the full A/D
        // constant. Only an explicitly modeled destination can retain its
        // newly computed value.
        LinkedHashSet<String> written=new LinkedHashSet<>();
        PcodeOp[] pcode=i.getPcode();
        if(pcode!=null)for(PcodeOp p:pcode) {
            Varnode out=p.getOutput();
            if(out==null || !out.isRegister())continue;
            Register reg=i.getProgram().getLanguage()
                .getRegister(out.getAddress(),out.getSize());
            if(reg==null)continue;
            Register base=reg.getBaseRegister();
            String name=(base==null?reg:base).getName().toUpperCase(Locale.ROOT);
            if(name.matches("[AD][0-7]"))written.add(name);
        }
        for(int slot=0;slot<i.getNumOperands();slot++)
            written.addAll(HardwareAutoUpdateRegisters.changedByOperand(op(i,slot)));
        return modeled.withSideEffects(
            HardwareAutoUpdateRegisters.unmodeledOutputs(
                modeled.kind,modeled.register,written));
    }

    private static HardwareDataflow.Step translateCore(Instruction i,Function function){
        String m=opcode(i), full=i.getMnemonicString().toUpperCase(Locale.ROOT);
        List<Long> next=edges(i,function);
        int last=i.getNumOperands()-1;
        long pc=i.getAddress().getOffset();
        if(i.getFlowType().isCall())
            return new HardwareDataflow.Step(pc,HardwareDataflow.Kind.CALL_BARRIER,
                null,0,0,null,0,next,full);
        if(m.equals("MOVEC") && op(i,last).equals("VBR"))
            return new HardwareDataflow.Step(pc,HardwareDataflow.Kind.VBR_FROM_REGISTER,
                plainReg(i,0),0,0,null,0,next,full);
        String dst=plainReg(i,last),src=plainReg(i,0);
        Long imm=i.getNumOperands()==2?immediate(i,0):null;
        if(dst!=null){
            // MOVE.W into Dn preserves unknown upper bits; it must not be
            // promoted to a full 24-bit address-register/constant value.
            boolean fullOverwrite=m.equals("MOVEQ")||
                full.endsWith(".L")||m.equals("MOVEA");
            if((m.equals("MOVE")||m.equals("MOVEA")||m.equals("MOVEQ"))&&
                    imm!=null&&fullOverwrite){
                long v=imm;
                if(m.equals("MOVEQ")&&(v&0x80)!=0)v|=0xffffff00L;
                if(m.equals("MOVEA")&&full.endsWith(".W")&&(v&0x8000)!=0)
                    v|=0xffff0000L;
                return new HardwareDataflow.Step(pc,HardwareDataflow.Kind.SET_POINTER,
                    dst,v,0,null,0,next,full);
            }
            if(m.equals("LEA") && i.getNumOperands()==2){
                Long addr=absolute(i,0);
                if(addr!=null)return new HardwareDataflow.Step(pc,
                    HardwareDataflow.Kind.SET_POINTER,dst,addr,0,null,0,next,full);
            }
            if((m.equals("MOVE")||m.equals("MOVEA"))&&src!=null &&
                    full.endsWith(".L")){
                return new HardwareDataflow.Step(pc,HardwareDataflow.Kind.COPY_POINTER,
                    dst,src,0,0,null,0,next,full);
            }
            if(imm!=null&&(m.equals("ADDA")||m.equals("SUBA")||
                    m.equals("ADDQ")||m.equals("SUBQ"))){
                long signed=imm;
                if((m.equals("ADDA")||m.equals("SUBA"))&&
                        full.endsWith(".W")&&(signed&0x8000L)!=0)
                    signed|=0xffff0000L;
                int adjustedBits=HardwareDataflow.registerAdjustWidth(dst,full);
                // A missing size for Dn cannot be modeled as long-register
                // arithmetic. ADDQ.W #1,Dn keeps its upper word intact.
                if(adjustedBits==0)return new HardwareDataflow.Step(pc,
                    HardwareDataflow.Kind.CLOBBER_POINTER,
                    dst,0,0,null,0,next,full);
                return new HardwareDataflow.Step(pc,HardwareDataflow.Kind.ADJUST_POINTER,
                    dst,m.startsWith("SUB")?-signed:signed,0,null,
                    adjustedBits,next,full);
            }
            return new HardwareDataflow.Step(pc,HardwareDataflow.Kind.CLOBBER_POINTER,
                dst,0,0,null,0,next,full);
        }
        if(last>=0&&writesMemory(m)){
            // One source-level instruction can perform multiple underlying
            // writes (MOVEM, auto-update or unusual CALLOTHER expansions).
            // A syntactically visible destination must NOT hide the other
            // possible writes. Keep a conservative unknown-alias barrier.
            int effects=pcodeMemoryWrites(i);
            if(effects<0 || effects>1)
                return new HardwareDataflow.Step(pc,
                    HardwareDataflow.Kind.STORE_INDIRECT,null,0,0,
                    null,0,next,full);
            Long address=absolute(i,last);
            String pointer=indirectReg(i,last);
            HardwareIndexedAddress.Expression indexed =
                HardwareIndexedAddress.parse(op(i,last));
            Integer word=null;String from=m.equals("MOVE")?src:null;
            int width=full.endsWith(".W")?16:full.endsWith(".L")?32:
                full.endsWith(".B")?8:0;
            if(width==16&&m.equals("CLR"))word=0;
            if(width==16&&m.equals("MOVE")&&imm!=null)word=(int)(imm&0xffff);
            if(!m.equals("MOVE"))from=null;
            Long actualPcodeAddress=effects==1?pcodeStore(i):null;
            // The disassembly and P-code must agree when both give an
            // absolute destination. Any disagreement is unknown alias.
            if(!HardwarePcodeStoreSafety.oneConsistentMemoryEffect(
                    effects,address,actualPcodeAddress))
                return new HardwareDataflow.Step(pc,
                    HardwareDataflow.Kind.STORE_INDIRECT,null,0,0,
                    null,0,next,full);
            if(address==null && pointer==null && indexed==null)
                address=actualPcodeAddress;
            if(indexed!=null)return new HardwareDataflow.Step(pc,
                indexed.base(),from,indexed.index(),indexed.indexBits(),
                indexed.scale(),indexed.displacement(),word,width,next,full);
            if(address!=null)return new HardwareDataflow.Step(pc,
                HardwareDataflow.Kind.STORE_DIRECT,null,from,address,0,word,width,next,full);
            if(pointer!=null)return new HardwareDataflow.Step(pc,
                HardwareDataflow.Kind.STORE_INDIRECT,pointer,from,0,
                displacement(i,last),word,width,next,full);
        }
        // Includes unmodeled MOVEM, stack/predecrement and other P-code
        // STORE operations. Unknown alias may overwrite an earlier SIMCR,
        // CSBAR or TRAMBAR value and must invalidate peripheral snapshots.
        if(hasPcodeStore(i))
            return new HardwareDataflow.Step(pc,
                HardwareDataflow.Kind.STORE_INDIRECT,null,0,0,null,0,next,full);
        return new HardwareDataflow.Step(pc,HardwareDataflow.Kind.OTHER,
            null,0,0,null,0,next,full);
    }
    /**
     * Strict Ghidra Listing gate. Supports either a simple unconditional
     * leaf or a bounded acyclic conditional-branch leaf where ALL paths
     * produce agreeing output registers before an ordinary RTS. No unknown
     * P-code effects, out-of-function jumps or incomplete body accepted.
     */
    /**
     * Single-hop source-only callee input. A closed, contiguous, fully
     * disassembled local body is required; any nested CALL, computed flow,
     * off-body jump, CALLOTHER or truncated function rejects the candidate.
     * This is NOT a verified output summary for the caller and is not cached.
     */
    /**
     * Exact and fully decoded single nested CALL bridge for GA-02/03.
     * Ghidra's actual Listing and exact function-entry CALL target are
     * required; no other calls, stores, CALLOTHER, computed/outside jumps
     * or hidden undecoded bytes may provide a propagated register context.
     * A CALL may push return PC on A7, handled by the separate pure solver.
     */
    private static HardwareTwoHopRegisterFlow.Bridge contextualBridge(
            Program program,Function middle,TaskMonitor monitor)
            throws CancelledException {
        if(middle==null)return null;
        long entry=middle.getEntryPoint().getOffset();
        long bodyBytes=middle.getBody().getNumAddresses();
        if(bodyBytes<8 || bodyBytes>
                HardwareTwoHopRegisterFlow.MAX_BRIDGE_STEPS*16L)
            return null;
        List<HardwareDataflow.Step> steps=new ArrayList<>();
        long pc=entry,innerPc=-1;
        Long innerEntry=null;
        int calls=0;
        boolean complete=true;
        InstructionIterator it=program.getListing()
            .getInstructions(middle.getBody(),true);
        while(it.hasNext()){
            monitor.checkCancelled();
            Instruction insn=it.next();
            if(steps.size()>=HardwareTwoHopRegisterFlow.MAX_BRIDGE_STEPS ||
                    insn.getAddress().getOffset()!=pc ||
                    insn.getFlowType().isComputed()){
                complete=false;break;
            }
            boolean isCall=insn.getFlowType().isCall();
            PcodeOp[] ops=insn.getPcode();
            if(ops!=null)for(PcodeOp op:ops)
                if(op.getOpcode()==PcodeOp.CALLOTHER ||
                        // CPU32 JSR itself pushes the return PC. The
                        // injected context never includes the original A7.
                        op.getOpcode()==PcodeOp.STORE && !isCall)
                    complete=false;
            if(insn.getFlowType().isJump()){
                Address[] flows=insn.getFlows();
                if(flows==null || flows.length==0)complete=false;
                else for(Address dst:flows)
                    if(!middle.getBody().contains(dst))complete=false;
            }
            if(!complete)break;
            if(isCall) {
                calls++;
                if(calls!=1){complete=false;break;}
                innerPc=pc;
                Address[] flows=insn.getFlows();
                if(flows!=null && flows.length==1){
                    Function leaf=program.getFunctionManager().getFunctionAt(
                        flows[0]);
                    if(leaf!=null)
                        innerEntry=leaf.getEntryPoint().getOffset();
                }
            }
            steps.add(translate(insn,middle));
            pc+=insn.getLength();
        }
        if(calls!=1)return null;
        return new HardwareTwoHopRegisterFlow.Bridge(
            entry,steps,innerPc,innerEntry,complete &&
            pc-entry==bodyBytes);
    }

    private static HardwareCallsiteRegisterFlow.Callee contextualCallee(
            Program program,Function callee,TaskMonitor monitor)
            throws CancelledException{
        if(callee==null)return null;
        long entry=callee.getEntryPoint().getOffset();
        if(!HardwareCallsiteRegisterFlow.sourcePc(entry))return null;
        long bodyBytes=callee.getBody().getNumAddresses();
        if(bodyBytes<2 || bodyBytes>
                HardwareCallsiteRegisterFlow.MAX_CALLEE_STEPS*16L)
            return new HardwareCallsiteRegisterFlow.Callee(
                entry,List.of(),false);
        List<HardwareDataflow.Step> steps=new ArrayList<>();
        long cursor=entry;
        boolean safe=true;
        InstructionIterator it=program.getListing()
            .getInstructions(callee.getBody(),true);
        while(it.hasNext()){
            monitor.checkCancelled();
            Instruction insn=it.next();
            if(steps.size()>=HardwareCallsiteRegisterFlow.MAX_CALLEE_STEPS ||
                    !HardwareCallsiteRegisterFlow.sourcePc(
                        insn.getAddress().getOffset()) ||
                    insn.getAddress().getOffset()!=cursor ||
                    insn.getFlowType().isCall() ||
                    insn.getFlowType().isComputed()){
                safe=false;break;
            }
            PcodeOp[] ops=insn.getPcode();
            if(ops!=null)for(PcodeOp op:ops)
                if(op.getOpcode()==PcodeOp.CALLOTHER)
                    safe=false;
            if(insn.getFlowType().isJump()){
                Address[] destinations=insn.getFlows();
                if(destinations==null || destinations.length==0)
                    safe=false;
                else for(Address dst:destinations)
                    if(!callee.getBody().contains(dst) ||
                            !HardwareCallsiteRegisterFlow.sourcePc(
                                dst.getOffset()))safe=false;
            }
            if(!safe)break;
            HardwareDataflow.Step translated=translate(insn,callee);
            // A Ghidra function body may be discontiguous and include
            // a branch into a lower-addressed chunk. That may be valid
            // Listing data, but not the CLOSED one-hop CALL source proof:
            // discard the unsafe callee before constructing the strict
            // Callee record, rather than throwing during full analysis.
            if(translated.successors.stream().anyMatch(
                    successor->!HardwareCallsiteRegisterFlow.sourcePc(successor) ||
                        successor<entry)){
                safe=false;break;
            }
            steps.add(translated);
            cursor+=insn.getLength();
        }
        return new HardwareCallsiteRegisterFlow.Callee(
            entry,steps,safe && cursor-entry==bodyBytes);
    }

    private static Map<String,Long> verifiedLeafReturn(
            Program program,Function callee,TaskMonitor monitor)
            throws CancelledException{
        // MOVEQ #signed8,Dn + RTS is a complete four-byte CPU32
        // leaf. Do not discard it using the previous MOVE.L-only 8-byte
        // minimum, while keeping all complete Listing/P-code gates.
        if(callee==null || callee.getBody().getNumAddresses()<4 ||
                callee.getBody().getNumAddresses()>
                    HardwareVerifiedBranchReturn.MAX_INSTRUCTIONS*6L)
            return Map.of();
        List<HardwareDataflow.Step> steps=new ArrayList<>();
        Map<Long,Integer> lengths=new LinkedHashMap<>();
        long decoded=0;
        InstructionIterator iterator=program.getListing()
            .getInstructions(callee.getBody(),true);
        while(iterator.hasNext()){
            monitor.checkCancelled();
            if(steps.size()>=HardwareVerifiedBranchReturn.MAX_INSTRUCTIONS)
                return Map.of();
            Instruction instruction=iterator.next();
            if(instruction.getFlowType().isComputed() ||
                    instruction.getFlowType().isCall())
                return Map.of();
            if(instruction.getFlowType().isJump()){
                Address[] destinations=instruction.getFlows();
                if(destinations==null || destinations.length==0)
                    return Map.of();
                for(Address target:destinations)
                    if(!callee.getBody().contains(target))return Map.of();
            }
            decoded+=instruction.getLength();
            lengths.put(instruction.getAddress().getOffset(),
                instruction.getLength());
            steps.add(translate(instruction,callee));
        }
        if(decoded!=callee.getBody().getNumAddresses())
            return Map.of();
        Map<String,Long> simple=HardwareVerifiedLeafReturn.summarize(
            callee.getEntryPoint().getOffset(),decoded,steps);
        if(!simple.isEmpty())return simple;
        return HardwareVerifiedBranchReturn.summarize(
            callee.getEntryPoint().getOffset(),decoded,steps,lengths);
    }

    private static String csEpoch(HardwareDataflow.Snapshot hit,String changed,
            long base,int mm){
        Map<Long,Integer> values=hit.knownPeripheralWords;
        StringBuilder report=new StringBuilder();
        int from=0,to=10;
        if(changed.equals("CSPAR0")){from=-1;to=5;}
        if(changed.equals("CSPAR1")){from=6;to=10;}
        if(changed.startsWith("CSBAR")||changed.startsWith("CSOR")){
            String suffix=changed.startsWith("CSBAR")?
                changed.substring(5):changed.substring(4);
            int cs=suffix.equals("BT")?-1:Integer.parseInt(suffix);
            from=cs;to=cs;
        }
        ChipSelectModel.Decoder model=new ChipSelectModel.Decoder(
            "MC68332","MC68332 mapping hypothesis; CFG local only");
        for(int cs=from;cs<=to;cs++){
            String suffix=cs<0?"BT":String.valueOf(cs);
            long offset=cs<0?0:4L*(cs+1);
            Integer bar=values.get(base+0xa48+offset);
            Integer or=values.get(base+0xa4a+offset);
            Integer par=values.get(base+(cs<=5?0xa44:0xa46));
            if(bar==null)continue;
            ChipSelectModel.Window win=model.window(cs,bar,or,par);
            report.append("  - snapshot after write, address-map candidate MM=")
                .append(mm).append(": ").append(win.toSummary()).append("\n");
        }
        return report.toString();
    }
    private static final class CallerFrame {
        final Function function;
        final String chain;
        final int depth;
        final LinkedHashSet<Long> seen;
        CallerFrame(Function f,String chain,int depth,LinkedHashSet<Long> seen){
            function=f;this.chain=chain;this.depth=depth;this.seen=seen;
        }
    }
    private static String callerAncestors(Program program,Function function){
        // Direct-call XREF chains are possibilities only. They do not resolve
        // dynamic dispatch, indirect calls, reset vectors or branch conditions.
        java.util.ArrayDeque<CallerFrame> frontier=new java.util.ArrayDeque<>();
        LinkedHashSet<Long> initial=new LinkedHashSet<>();
        initial.add(function.getEntryPoint().getOffset());
        frontier.add(new CallerFrame(function,function.getName(),0,initial));
        StringBuilder lines=new StringBuilder();
        int found=0;
        while(!frontier.isEmpty() && found<5){
            CallerFrame at=frontier.removeFirst();
            if(at.depth>=3)continue;
            ReferenceIterator refs=program.getReferenceManager()
                .getReferencesTo(at.function.getEntryPoint());
            int cap=0;
            while(refs.hasNext() && cap++<80 && found<5){
                Reference ref=refs.next();
                if(!ref.getReferenceType().isCall())continue;
                Function caller=program.getFunctionManager()
                    .getFunctionContaining(ref.getFromAddress());
                if(caller==null)continue;
                long id=caller.getEntryPoint().getOffset();
                if(at.seen.contains(id))continue;
                String path=caller.getName()+" [call site "+ref.getFromAddress()+"] -> "+at.chain;
                lines.append("  - possible static-call ancestor chain (depth ")
                    .append(at.depth+1).append("): ").append(path).append("\n");
                found++;
                LinkedHashSet<Long> branch=new LinkedHashSet<>(at.seen);
                branch.add(id);
                frontier.add(new CallerFrame(caller,path,at.depth+1,branch));
            }
        }
        return lines.toString();
    }
    /**
     * Candidate boot vector and direct-call graph. The zero address is only
     * inspected for a compatible 68000 big-endian language. Reset vectors,
     * static edges and MMIO sightings are NOT evidence that code ran.
     */
    private record ResetCandidates(String markdown,java.util.Set<Long> visited,
            boolean recognized,boolean incomplete,Long rootEntry) {
        ResetCandidates(String markdown,java.util.Set<Long> visited,
                boolean recognized,boolean incomplete) {
            this(markdown,visited,recognized,incomplete,null);
        }
    }
    private static final int MAX_REPORTED_RESET_SITES=80;

    /**
     * Independent decoded PC witnesses for effect-bearing functions in
     * the already observed RESET subset. Never expand the original graph
     * or assert absence of effects in other functions. The caller fences
     * the complete rendered report against the same Program revision.
     */
    private static String resetEffectSiteMarkdown(Program program,
            ResetCandidates reset,List<HardwareCallEffects.FunctionNode> graph,
            TaskMonitor monitor)throws CancelledException {
        String heading="## RESET decoded instruction-site evidence (bounded subset)\n\n";
        if(!reset.recognized() || reset.rootEntry()==null)
            return heading+"UNKNOWN: no recognized exact RESET root; no decoded site correlation.\n\n";
        monitor.checkCancelled();
        try {
            // Restrict to original observed function identities. Edges
            // beyond that horizon stay unknown, even when a wider graph
            // contains their destinations.
            var subset=graph.stream().filter(n->reset.visited().contains(n.entry())).toList();
            var witness=HardwareResetHandlerWitness.inspect(reset.rootEntry(),
                reset.incomplete(),subset,List.of());
            var selected=new java.util.TreeSet<Long>();
            for(var chain:witness.memoryStoreSources())
                selected.add(chain.get(chain.size()-1));
            for(var chain:witness.vbrWriteSources())
                selected.add(chain.get(chain.size()-1));
            if(selected.isEmpty())
                return heading+"No selected effect-bearing functions in the bounded RESET subset; "+
                    "UNKNOWN outside this source scope, not proof of no STORE or MOVEC.\n\n";
            var decoded=HardwareGhidraEffectSiteDecoder.decodeFunctions(
                program,selected,MAX_REPORTED_RESET_SITES,monitor);
            monitor.checkCancelled();
            if(decoded.sourceIncomplete())
                return heading+"UNKNOWN: incomplete or ambiguous Listing in selected effect-bearing functions; "+
                    "decoded correlation WITHHELD. Not evidence of absent effects.\n\n";
            var report=decoded.correlateRetained(witness,subset);
            return heading+"- Scope: "+selected.size()+" selected effect-bearing functions; "+
                "inspected decoded instructions: "+decoded.inspected()+
                "; maximum retained sites: "+MAX_REPORTED_RESET_SITES+
                ". Independent source check limited to the bounded RESET direct-CALL subset; "+
                "not a complete firmware inventory.\n\n"+report.markdown()+"\n";
        }catch(IllegalArgumentException | IllegalStateException incompatible) {
            return heading+"UNKNOWN: inconsistent bounded graph or decoded source identity; "+
                "decoded correlation WITHHELD. Not evidence of absent effects.\n\n";
        }
    }
    private static ResetCandidates resetStaticCandidates(Program program,
            List<HardwareCallEffects.FunctionNode> graph,
            List<Long> evidencedFunctions,boolean mc68332Selected) {
        StringBuilder md=new StringBuilder();
        md.append("## Candidate RESET vector and bounded static-call paths\n\n");
        String language=program.getLanguageID().toString().toUpperCase(Locale.ROOT);
        if(!language.startsWith("68000:BE:")){
            md.append("- Not evaluated: this program is not a 68000 big-endian "+
                "language. No reset-vector format is assumed.\n\n");
            return new ResetCandidates(md.toString(),java.util.Set.of(),false,true);
        }
        Address zero=program.getAddressFactory().getDefaultAddressSpace().getAddress(0);
        if(!program.getMemory().contains(zero)){
            md.append("- UNKNOWN: address 0 is not mapped; no candidate "+
                "vector can be read. No assumption about ROM base/relocation.\n\n");
            return new ResetCandidates(md.toString(),java.util.Set.of(),false,true);
        }
        byte[] data=new byte[8];
        try {
            if(program.getMemory().getBytes(zero,data)!=data.length){
                md.append("- UNKNOWN: reset vector at image 0 is incomplete.\n\n");
                return new ResetCandidates(md.toString(),java.util.Set.of(),false,true);
            }
        }catch(MemoryAccessException e){
            md.append("- UNKNOWN: reset vector bytes at image 0 "+
                "could not be read.\n\n");
            return new ResetCandidates(md.toString(),java.util.Set.of(),false,true);
        }
        HardwareResetFlow.Vector vector=HardwareResetFlow.readVector(data);
        md.append("- Image-zero vector candidate SP: ")
          .append(String.format(Locale.ROOT,"0x%08X",vector.initialSp()))
          .append("; PC: ")
          .append(String.format(Locale.ROOT,"0x%08X",vector.resetPc()))
          .append("; plausible: ").append(vector.valid())
          .append("; ").append(vector.reason()).append("\n")
          .append("- Initial SSP source quality: ")
          .append(HardwareResetFlow.inspectInitialStack(
              vector.initialSp(),mc68332Selected))
          .append("; static 32-bit word only, NOT proof of mapped RAM, ")
          .append("a usable stack, executed RESET or an active CPU mode. ")
          .append("This stack assessment does not certify or reject the PC.\n");
        if(!HardwareResetFlow.sourceResetPcEligible(vector,mc68332Selected)){
            if(!vector.valid())
                md.append("- No direct-call path inferred from invalid PC vector.\n\n");
            else
                md.append("- **UNKNOWN RESET ROOT — SELECTED MC68332 24-BIT ")
                  .append("SOURCE BOUND:** RESET PC contains upper address bits. ")
                  .append("No Ghidra function/RESET CALL graph is inferred ")
                  .append("from a 32-bit CPU32 source pointer by silently ")
                  .append("truncating it to a 24-bit physical alias. ")
                  .append("Generic CPU32 projects remain 32-bit; real bus ")
                  .append("remapping/actual RESET execution are UNKNOWN.\n\n");
            return new ResetCandidates(md.toString(),java.util.Set.of(),false,true);
        }
        Address reset;
        try {
            reset=program.getAddressFactory().getDefaultAddressSpace()
                .getAddress(vector.resetPc());
        }catch(RuntimeException invalidAddress){
            md.append("- UNKNOWN: reset PC is outside the current program "+
                "address space.\n\n");
            return new ResetCandidates(md.toString(),java.util.Set.of(),false,true);
        }
        Function root=program.getFunctionManager().getFunctionContaining(reset);
        if(root==null){
            md.append("- UNKNOWN: reset PC is not contained in a recognized "+
                "Ghidra function. No candidate execution path is asserted.\n\n");
            return new ResetCandidates(md.toString(),java.util.Set.of(),false,true);
        }
        md.append("- Function containing vector PC: ").append(root.getName())
          .append(" at ").append(root.getEntryPoint())
          .append("; candidate only, not verified entry execution.\n");
        if(!HardwareResetFlow.exactFunctionEntry(vector.resetPc(),
                root.getEntryPoint().getOffset())){
            // A Ghidra body containing RESET PC is not an entry at RESET PC.
            // The prefix from the function entry to RESET PC would be
            // artificially reachable and could include an earlier JSR to
            // MMIO/ISR. Fail closed before computing any direct-CALL subset.
            md.append("- **UNKNOWN RESET ROOT — INTERIOR FUNCTION POINTER:** ")
              .append("vector PC is not a function entry. No CALL graph is ")
              .append("rooted at the containing function's earlier entry; ")
              .append("instructions preceding the vector PC are NOT ")
              .append("reachable evidence. Disassemble/define a genuine entry ")
              .append("at the vector PC in an isolated working copy for ")
              .append("further analysis. Not proof of executed RESET.\n\n");
            return new ResetCandidates(md.toString(),java.util.Set.of(),
                false,true);
        }
        HardwareResetFlow.Summary candidate=HardwareResetFlow.trace(
            root.getEntryPoint().getOffset(),graph,evidencedFunctions,
            HardwareResetFlow.GHIDRA_JOIN_MAX_DEPTH,
            HardwareResetFlow.GHIDRA_JOIN_MAX_NODES,
            HardwareResetFlow.GHIDRA_JOIN_MAX_EVIDENCE);
        md.append(candidate.markdown(vector.resetPc(),
            root.getEntryPoint().getOffset())).append("\n");
        return new ResetCandidates(md.toString(),candidate.visitedEntries(),
            candidate.rootRecognized(),candidate.unresolved()||candidate.truncated(),
            candidate.rootRecognized()?root.getEntryPoint().getOffset():null);
    }

    public Report analyze(Program program,TaskMonitor monitor)throws CancelledException{
        return analyze(program,monitor,false);
    }
    public Report analyze(Program program,TaskMonitor monitor,
            boolean mc68332Selected)throws CancelledException{
        return analyze(program,monitor,mc68332Selected,null,null);
    }

    // The disk opt-in is passed exclusively by HardwareFlowStageCache AFTER
    // the exact full Ghidra program and extension JAR were fingerprinted.
    Report analyze(Program program,TaskMonitor monitor,boolean mc68332Selected,
            java.nio.file.Path privateDirectory,
            HardwareDurableStageStore.Key fullInput)throws CancelledException{
        if(program==null)throw new IllegalArgumentException("Open Ghidra program required");
        if(monitor==null)monitor=TaskMonitor.DUMMY;
        long functionEpoch=FUNCTION_STAGES.begin(program);
        HardwareFunctionStageCache.Scope functionScope=
            new HardwareFunctionStageCache.Scope(
                program.getModificationNumber(),
                program.getLanguageID().toString(),
                program.getExecutableSHA256(),mc68332Selected);
        // Bind the ENTIRE published report, not merely individual
        // CALL/CFG rows, to one input revision and stage epoch.
        HardwareAnalysisRevision publicationRevision=
            HardwareAnalysisRevision.capture(program,functionScope.modification(),
                functionScope.language(),functionScope.sourceSha(),
                mc68332Selected);
        java.util.function.Supplier<HardwareAnalysisRevision> liveRevision=()->
            HardwareAnalysisRevision.capture(program,
                program.getModificationNumber(),
                program.getLanguageID().toString(),
                program.getExecutableSHA256(),mc68332Selected);
        java.util.function.BooleanSupplier liveStages=()->
            FUNCTION_STAGES.current(program,functionEpoch);
        Map<Long,String> targets=new LinkedHashMap<>();
        HardwareProfiles.Profile p=HardwareProfiles.mc68332();
        for(HardwareProfiles.Register r:p.registers)
            for(int mm=0;mm<2;mm++)targets.put(p.absoluteAddress(r,mm),r.name);
        StringBuilder detail=new StringBuilder();
        List<HardwareCallEffects.FunctionNode> staticCalls=new ArrayList<>();
        List<HardwareVbrRelocationEvidence.Site> vbrSourceSites=new ArrayList<>();
        int vbrSourceSitesOmitted=0;
        List<HardwareInterproceduralMmEffects.FunctionNode> mmEffectNodes=
            new ArrayList<>();
        List<HardwareInterproceduralMmEffects.CallSite> mmCallSites=
            new ArrayList<>();
        Map<Long,Map<String,Long>> verifiedLeafByEntry=new HashMap<>();
        List<HardwareCallsiteRegisterFlow.Call> callerContexts=
            new ArrayList<>();
        int callerContextsOmitted=0;
        List<HardwareIndirectCallEvidence.Site> indirectCandidates=
            new ArrayList<>();
        int indirectUnknownCalls=0,indirectCandidatesOmitted=0;
        int provenLeafCallSites=0;
        List<Long> evidencedFunctions=new ArrayList<>();
        HardwareEvidenceBudget<HardwarePointerRoleReview.Site> pointerSites=
            new HardwareEvidenceBudget<>(MAX_POINTER_ROLE_SITES);
        HardwareEvidenceBudget<HardwareCfgWriteAudit.Site> cfgMmioSites=
            new HardwareEvidenceBudget<>(MAX_CFG_MMIO_SITES);
        List<HardwareCfgStorePaths.Pair> cfgStoreRelations=new ArrayList<>();
        List<HardwareCfgStorePaths.Pair> watchdogCfgRelations=new ArrayList<>();
        // Captured only for bounded co-located JSR/MOVEC source functions.
        Map<Long,List<HardwareCfgSiteOrder.Node>> cfgSiteGraphs=new HashMap<>();
        List<HardwareSimcrLocalFirst.Result> localFirstPaths=new ArrayList<>();
        int localFirstOmittedFunctions=0;
        int cfgPathLimitedFunctions=0;
        int watchdogCfgLimitedFunctions=0;
        int foundFunctions=0,indirect=0,vbr=0,unresolved=0,visited=0,shown=0;
        int csSnapshotTablesShown=0,csSnapshotTablesOmitted=0;
        final int maxCsSnapshotTables=8;
        List<HardwareChipSelectSourceEvidence.Source> chipSelectSources=
            new ArrayList<>();
        long chipSelectSourcesOmitted=0;
        boolean chipSelectSourceInvalid=false;
        int reusedFunctions=0,computedFunctions=0;
        int restoredDiskFunctions=0,savedDiskFunctions=0,eligibleDiskFunctions=0;
        int restoredMidFunctionWorklists=0,savedMidFunctionWorklists=0;
        boolean limited=false;
        FunctionIterator funs=program.getFunctionManager().getFunctions(true);
        while(funs.hasNext()){
            monitor.checkCancelled();
            Function fun=funs.next();
            List<HardwareDataflow.Step> steps=new ArrayList<>();
            List<Long> directCallees=new ArrayList<>();
            boolean localStore=false,localVbr=false,uncertainFlow=false;
            boolean cfgSiteUnknownFlow=false;
            long decodedBytes=0;
            int firstFunctionCallSite=mmCallSites.size();
            InstructionIterator it=program.getListing().getInstructions(fun.getBody(),true);
            while(it.hasNext()){
                monitor.checkCancelled();
                Instruction insn=it.next();
                decodedBytes+=insn.getLength();
                PcodeOp[] ops=insn.getPcode();
                if(ops!=null)for(PcodeOp op:ops){
                    if(op.getOpcode()==PcodeOp.STORE)localStore=true;
                    if(op.getOpcode()==PcodeOp.CALLOTHER){
                        uncertainFlow=true;cfgSiteUnknownFlow=true;
                    }
                }
                String mnemonic=opcode(insn);
                if(mnemonic.equals("MOVEC") &&
                        op(insn,insn.getNumOperands()-1).equals("VBR"))
                    localVbr=true;
                if(insn.getFlowType().isComputed()){
                    uncertainFlow=true;
                    if(!insn.getFlowType().isCall())cfgSiteUnknownFlow=true;
                }
                if(mc68332Selected && insn.getFlowType().isCall() &&
                        insn.getFlowType().isComputed()) {
                    // Display-only MAY evidence. The same byte-proven
                    // Automation API verifier proves either an adjacent
                    // MOVEA/JSR or <=3 NOP/MOVEQ instructions between
                    // the two. The owner scope checks EVERY instruction
                    // belongs to this exact Function body. Do NOT make
                    // inferred CALL edges, RESET paths, cache checkpoints
                    // or Review/Apply-eligible MMIO writes from this.
                    AutomationCallPaths.BoundedCallSource witness=null;
                    try {
                        witness=AutomationCallPaths
                            .boundedConstantRegisterSource(
                                program,insn,fun);
                    } catch(MemoryAccessException unavailable) {
                        // Incomplete or invalid Ghidra memory is UNKNOWN.
                    }
                    long pc=insn.getAddress().getOffset();
                    if(witness!=null &&
                            fun.getEntryPoint().getOffset()<=
                                HardwareDataflow.MASK24 &&
                            witness.movePc().getOffset()<=
                                HardwareDataflow.MASK24 &&
                            pc<=HardwareDataflow.MASK24 &&
                            witness.target().getOffset()<=
                                HardwareDataflow.MASK24) {
                        if(indirectCandidates.size()<
                                HardwareIndirectCallEvidence.MAX_SITES)
                            indirectCandidates.add(
                                new HardwareIndirectCallEvidence.Site(
                                    fun.getEntryPoint().getOffset(),
                                    witness.movePc().getOffset(),
                                    pc,witness.target().getOffset(),
                                    witness.evidence()));
                        else indirectCandidatesOmitted++;
                    }else indirectUnknownCalls++;
                }
                if(insn.getFlowType().isJump()) {
                    // A direct tail-jump outside the current Function can
                    // behave like a call to other code without a CALL opcode.
                    // Never classify its effect as a closed/no-store graph.
                    Address[] jumpTargets=insn.getFlows();
                    if(jumpTargets==null || jumpTargets.length==0){
                        uncertainFlow=true;cfgSiteUnknownFlow=true;
                    }else for(Address destination:jumpTargets)
                        if(!fun.getBody().contains(destination)){
                            uncertainFlow=true;cfgSiteUnknownFlow=true;
                        }
                }
                Long callTarget=null;
                if(insn.getFlowType().isCall()){
                    Address[] destinations=insn.getFlows();
                    // Ghidra's getFlows() may contain ONE manually added
                    // COMPUTED_CALL reference for JSR (An). It does not
                    // make that instruction a direct CALL. Only decoded
                    // non-computed CALLs with a single exact Function
                    // entry may populate static RESET/CALL/MMIO/ISR edges.
                    // The separate bounded indirect byte witness is
                    // display-only and NEVER upgrades graph reachability.
                    if(!HardwareDirectCallGate.directCandidate(
                            true,insn.getFlowType().isComputed(),
                            destinations==null?0:destinations.length))
                        uncertainFlow=true;
                    else {
                        Function callee=program.getFunctionManager()
                            .getFunctionAt(destinations[0]);
                        if(callee==null)uncertainFlow=true;
                        else {
                            callTarget=callee.getEntryPoint().getOffset();
                            directCallees.add(callTarget);
                        }
                    }
                    mmCallSites.add(new HardwareInterproceduralMmEffects.CallSite(
                        fun.getEntryPoint().getOffset(),
                        insn.getAddress().getOffset(),callTarget));
                }
                HardwareDataflow.Step translated=translate(insn,fun);
                if(mc68332Selected && callTarget!=null &&
                        verifiedLeafByEntry.size()<256){
                    Map<String,Long> proved=verifiedLeafByEntry.get(callTarget);
                    if(proved==null){
                        Function callee=program.getFunctionManager()
                            .getFunctionAt(insn.getFlows()[0]);
                        proved=verifiedLeafReturn(program,callee,monitor);
                        verifiedLeafByEntry.put(callTarget,proved);
                    }
                    if(!proved.isEmpty()){
                        translated=translated.withVerifiedCallReturns(proved);
                        provenLeafCallSites++;
                    }
                }
                // Ghidra represents some absolute-address MOVE.W stores
                // as P-code COPY to an address-space varnode rather than
                // PcodeOp.STORE. The existing Listing translator recognizes
                // these as STORE_DIRECT. Count BOTH forms as static source
                // memory effects; this is not an MMIO or execution proof.
                if(translated.kind==HardwareDataflow.Kind.STORE_DIRECT ||
                        translated.kind==HardwareDataflow.Kind.STORE_INDIRECT)
                    localStore=true;
                steps.add(translated);
            }
            // Undecoded bytes inside the Ghidra function body are not proof
            // of absence of hidden memory operations/call targets.
            if(decodedBytes!=fun.getBody().getNumAddresses())
                uncertainFlow=true;
            staticCalls.add(new HardwareCallEffects.FunctionNode(
                fun.getEntryPoint().getOffset(),localStore,localVbr,
                uncertainFlow,directCallees));
            if(steps.isEmpty()){
                mmEffectNodes.add(new HardwareInterproceduralMmEffects.FunctionNode(
                    fun.getEntryPoint().getOffset(),false,false,true,directCallees));
                callerContextsOmitted+=mmCallSites.size()-firstFunctionCallSite;
                continue;
            }
            long functionEntry=fun.getEntryPoint().getOffset();
            int budget=Math.min(30000,Math.max(300,steps.size()*20));
            HardwareDataflow.Result result=FUNCTION_STAGES.get(
                program,functionEpoch,functionScope,functionEntry,budget,
                steps,targets.keySet());
            boolean diskEligible=privateDirectory!=null && fullInput!=null &&
                ++eligibleDiskFunctions<=
                    HardwareDurableFunctionStages.MAX_DURABLE_FUNCTIONS;
            if(result==null && diskEligible){
                monitor.checkCancelled();
                if(program.getModificationNumber()!=functionScope.modification())
                    throw new CancelledException();
                result=HardwareDurableFunctionStages.load(
                    privateDirectory,fullInput,functionEntry,budget,
                    steps,targets.keySet()).orElse(null);
                if(result!=null){
                    monitor.checkCancelled();
                    if(program.getModificationNumber()!=functionScope.modification())
                        throw new CancelledException();
                    if(FUNCTION_STAGES.put(program,functionEpoch,functionScope,
                            functionEntry,budget,steps,targets.keySet(),result))
                        restoredDiskFunctions++;
                    else result=null;
                }
            }
            if(result==null){
                var sliced=HardwarePartialStageRunner.analyze(
                    functionEntry,steps,targets.keySet(),budget,
                    diskEligible?privateDirectory:null,
                    diskEligible?fullInput:null,monitor,
                    ()->program.getModificationNumber()==
                            functionScope.modification() &&
                        FUNCTION_STAGES.current(program,functionEpoch));
                result=sliced.result();
                if(sliced.restoredPartial())restoredMidFunctionWorklists++;
                savedMidFunctionWorklists+=sliced.storedPartial();
                // NEVER save an unfinished function, or a stale generation
                // after Cancel/explicit invalidate or Ghidra Program edit.
                monitor.checkCancelled();
                if(program.getModificationNumber()!=functionScope.modification())
                    throw new CancelledException();
                boolean completed=FUNCTION_STAGES.put(
                    program,functionEpoch,functionScope,functionEntry,budget,
                    steps,targets.keySet(),result);
                if(diskEligible && completed &&
                        program.getModificationNumber()==functionScope.modification() &&
                        HardwareDurableFunctionStages.save(privateDirectory,
                            fullInput,functionEntry,budget,steps,targets.keySet(),result))
                    savedDiskFunctions++;
                computedFunctions++;
            }else{
                reusedFunctions++;
            }
            visited+=result.reachedNodes;
            limited|=result.truncated;
            // Existing Ghidra Listing CFG, not byte-address ordering.
            // Exclude incomplete, computed-jump and oversized functions;
            // no source pair may borrow another Function's CFG.
            if(mc68332Selected && localVbr && !cfgSiteUnknownFlow &&
                    !result.truncated &&
                    decodedBytes==fun.getBody().getNumAddresses() &&
                    steps.size()<=HardwareCfgSiteOrder.MAX_NODES &&
                    cfgSiteGraphs.size()<32 &&
                    functionEntry>=0 && functionEntry<=0xffffffL &&
                    (functionEntry&1)==0 &&
                    indirectCandidates.stream().anyMatch(
                        candidate->candidate.caller()==functionEntry)){
                List<HardwareCfgSiteOrder.Node> nodes=new ArrayList<>();
                boolean valid=true;
                for(HardwareDataflow.Step step:steps){
                    if(step.address<0 || step.address>0xffffffL ||
                            (step.address&1)!=0){valid=false;break;}
                    for(Long successor:step.successors)
                        if(successor==null || successor<0 ||
                                successor>0xffffffL || (successor&1)!=0)
                            valid=false;
                    if(!valid)break;
                    nodes.add(new HardwareCfgSiteOrder.Node(
                        step.address,step.successors));
                }
                if(valid)cfgSiteGraphs.put(functionEntry,List.copyOf(nodes));
            }
            if(mc68332Selected)for(int idx=firstFunctionCallSite;
                    idx<mmCallSites.size();idx++){
                if(callerContexts.size()>=
                        HardwareCallsiteRegisterFlow.MAX_CALL_SITES){
                    callerContextsOmitted++;
                    continue;
                }
                var call=mmCallSites.get(idx);
                if(!HardwareCallsiteRegisterFlow.sourcePc(call.function()) ||
                        !HardwareCallsiteRegisterFlow.sourcePc(call.pc()) ||
                        call.target()!=null &&
                            !HardwareCallsiteRegisterFlow.sourcePc(call.target())){
                    callerContextsOmitted++;
                    continue;
                }
                Map<String,Long> registers=result.knownPointersAtEntry
                    .getOrDefault(call.pc(),Map.of());
                callerContexts.add(new HardwareCallsiteRegisterFlow.Call(
                    functionEntry,call.pc(),call.target(),registers,
                    uncertainFlow || result.truncated));
            }
            // A MOVEC-to-VBR source is only an intraprocedural CFG candidate.
            // Correlate its containing function with the static RESET graph
            // after scanning every function; never treat it as active VBR.
            if(mc68332Selected)for(HardwareDataflow.Snapshot hit:result.snapshots){
                if(hit.kind!=HardwareDataflow.Kind.VBR_FROM_REGISTER)continue;
                if(vbrSourceSites.size()>=
                        HardwareVbrRelocationEvidence.MAX_SOURCE_SITES ||
                        fun.getEntryPoint().getOffset()>
                            HardwareVbrRelocationEvidence.MAX_24BIT ||
                        hit.instruction>HardwareVbrRelocationEvidence.MAX_24BIT){
                    vbrSourceSitesOmitted++;
                    continue;
                }
                vbrSourceSites.add(new HardwareVbrRelocationEvidence.Site(
                    functionEntry,hit.instruction,hit.vbr,
                    result.truncated || uncertainFlow,hit.priorUnknownCall));
            }
            boolean localMmCandidate=false,localUnknownStore=false;
            for(HardwareDataflow.Snapshot hit:result.snapshots){
                if(hit.kind!=HardwareDataflow.Kind.STORE_DIRECT &&
                        hit.kind!=HardwareDataflow.Kind.STORE_INDIRECT)continue;
                if(HardwareInterproceduralMmEffects.unknownMemoryWrite(
                        hit.effectiveAddress,hit.writeBits))
                    localUnknownStore=true;
                else if(mc68332Selected &&
                        HardwareDataflow.mayTouchSimcrMmLowByte(
                            hit.effectiveAddress,hit.writeBits))
                    localMmCandidate=true;
            }
            mmEffectNodes.add(new HardwareInterproceduralMmEffects.FunctionNode(
                fun.getEntryPoint().getOffset(),localMmCandidate,localUnknownStore,
                uncertainFlow || result.truncated,directCallees));
            for(HardwareDataflow.Snapshot hit:result.snapshots){
                if(!hit.indirect || hit.effectiveAddress==null ||
                        hit.pointerRegister==null ||
                        !hit.pointerRegister.matches("A[0-7]"))continue;
                for(HardwareProfiles.Register reg:p.registers) {
                    int matchedMm=-1;
                    if(p.absoluteAddress(reg,0)==hit.effectiveAddress)matchedMm=0;
                    if(p.absoluteAddress(reg,1)==hit.effectiveAddress)matchedMm=1;
                    if(matchedMm<0)continue;
                    pointerSites.offer(new HardwarePointerRoleReview.Site(
                        fun.getEntryPoint().getOffset(),fun.getName(),hit.instruction,
                        hit.pointerRegister,reg.module,matchedMm,reg.name,
                        result.truncated || uncertainFlow ||
                            hit.priorUnknownCall || hit.priorUnknownStore));
                    break;
                }
            }
            java.util.Map<Long,HardwareDataflow.Step> sourceSteps=
                new java.util.HashMap<>();
            for(HardwareDataflow.Step step:steps)
                sourceSteps.putIfAbsent(step.address,step);
            for(HardwareDataflow.Snapshot hit:result.snapshots) {
                if(hit.kind!=HardwareDataflow.Kind.STORE_DIRECT &&
                        hit.kind!=HardwareDataflow.Kind.STORE_INDIRECT)continue;
                String target=hit.effectiveAddress==null?null:
                    targets.get(hit.effectiveAddress);
                if(target==null &&
                        !(hit.kind==HardwareDataflow.Kind.STORE_INDIRECT &&
                          hit.effectiveAddress==null))continue;
                Integer sourceLiteral=hit.writtenWord;
                if(sourceLiteral==null && hit.writeBits==8) {
                    HardwareDataflow.Step sourceStep=sourceSteps.get(hit.instruction);
                    if(sourceStep!=null &&
                            (sourceStep.kind==HardwareDataflow.Kind.STORE_DIRECT ||
                             sourceStep.kind==HardwareDataflow.Kind.STORE_INDIRECT) &&
                            sourceStep.writeBits==8 &&
                            sourceStep.literalWord!=null &&
                            sourceStep.literalWord>=0 &&
                            sourceStep.literalWord<=0xff)
                        sourceLiteral=sourceStep.literalWord;
                }
                cfgMmioSites.offer(new HardwareCfgWriteAudit.Site(
                    fun.getEntryPoint().getOffset(),hit.instruction,
                    target==null?"UNRESOLVED_ALIAS":target,
                    hit.effectiveAddress==null?-1L:hit.effectiveAddress,
                    hit.indirect,hit.writeBits,sourceLiteral,
                    hit.priorMmCandidateMin,hit.priorMmCandidateMax,
                    hit.priorUnknownCall,hit.priorUnknownStore,
                    result.truncated || uncertainFlow));
            }
            if(mc68332Selected) {
                // Separate function-local CFG path alternatives from the
                // global reset/latch question. The entry may itself be
                // statically unreachable from the real hardware reset.
                boolean foundSimcr=false;
                java.util.Map<Long,HardwareSimcrLocalFirst.Effect> effects=
                    new java.util.HashMap<>();
                java.util.Map<Long,Integer> words=new java.util.HashMap<>();
                for(HardwareDataflow.Step step:steps)
                    if(step.kind==HardwareDataflow.Kind.CALL_BARRIER)
                        effects.put(step.address,
                            HardwareSimcrLocalFirst.Effect.ALIAS_OR_CALL_BARRIER);
                for(HardwareDataflow.Snapshot hit:result.snapshots){
                    if(hit.kind!=HardwareDataflow.Kind.STORE_DIRECT &&
                            hit.kind!=HardwareDataflow.Kind.STORE_INDIRECT)
                        continue;
                    HardwareSimcrLocalFirst.Effect next=null;
                    Integer word=null;
                    boolean exactSimcr=hit.effectiveAddress!=null &&
                        "SIMCR".equals(targets.get(hit.effectiveAddress));
                    // A long STORE spanning SIMCR or a low-byte STORE may be
                    // the first source write; keep UNKNOWN_WORD, not a full
                    // word or evidence of an accepted hardware MM latch.
                    boolean overlapsMm=HardwareDataflow.mayTouchSimcrMmLowByte(
                        hit.effectiveAddress,hit.writeBits);
                    if(exactSimcr || overlapsMm){
                        foundSimcr=true;
                        if(exactSimcr && hit.writeBits==16 &&
                                hit.writtenWord!=null){
                            next=HardwareSimcrLocalFirst.Effect.WORD_LITERAL;
                            word=hit.writtenWord;
                        }else next=HardwareSimcrLocalFirst.Effect.UNKNOWN_WORD;
                    }else if(hit.indirect && hit.effectiveAddress==null)
                        next=HardwareSimcrLocalFirst.Effect.ALIAS_OR_CALL_BARRIER;
                    if(next==null)continue;
                    var previous=effects.putIfAbsent(hit.instruction,next);
                    if(previous!=null &&
                            (previous!=HardwareSimcrLocalFirst.Effect.WORD_LITERAL ||
                             next!=HardwareSimcrLocalFirst.Effect.WORD_LITERAL ||
                             !java.util.Objects.equals(words.get(hit.instruction),word))){
                        // Multiple P-code stores at one PC may be
                        // competing values; don't invent intra-PC order.
                        effects.put(hit.instruction,
                            HardwareSimcrLocalFirst.Effect.UNKNOWN_WORD);
                        words.remove(hit.instruction);
                    }else if(previous==null && word!=null)
                        words.put(hit.instruction,word);
                }
                if(foundSimcr){
                    // A concrete MC68332 source report must never borrow
                    // instruction/edge coordinates before a function entry
                    // or outside the MCU24 aperture. Do not let malformed
                    // Listing/P-code crash the whole read-only scan: record
                    // the function as omitted/UNKNOWN instead.
                    long localEntry=fun.getEntryPoint().getOffset();
                    boolean validLocalGraph=
                        HardwareCallsiteRegisterFlow.sourcePc(localEntry);
                    long localEdges=0;
                    if(validLocalGraph)for(HardwareDataflow.Step step:steps) {
                        if(!HardwareCallsiteRegisterFlow.sourcePc(step.address) ||
                                step.address<localEntry) {
                            validLocalGraph=false;break;
                        }
                        localEdges+=step.successors.size();
                        if(localEdges>HardwareSimcrLocalFirst.MAX_SOURCE_EDGES) {
                            validLocalGraph=false;break;
                        }
                        for(Long successor:step.successors)
                            if(successor==null ||
                                    !HardwareCallsiteRegisterFlow.sourcePc(successor) ||
                                    successor<localEntry) {
                                validLocalGraph=false;break;
                            }
                        if(!validLocalGraph)break;
                    }
                    if(steps.size()>HardwareSimcrLocalFirst.MAX_SOURCE_NODES ||
                            localFirstPaths.size()>=
                                HardwareSimcrLocalFirst.MAX_LOCAL_FUNCTIONS ||
                            !validLocalGraph)
                        localFirstOmittedFunctions++;
                    else {
                        List<HardwareSimcrLocalFirst.Node> graph=new ArrayList<>();
                        for(HardwareDataflow.Step step:steps){
                            var effect=effects.getOrDefault(step.address,
                                HardwareSimcrLocalFirst.Effect.NONE);
                            graph.add(new HardwareSimcrLocalFirst.Node(
                                step.address,step.successors,effect,
                                effect==HardwareSimcrLocalFirst.Effect.WORD_LITERAL?
                                    words.get(step.address):null));
                        }
                        localFirstPaths.add(HardwareSimcrLocalFirst.inspect(
                            fun.getEntryPoint().getOffset(),fun.getEntryPoint().getOffset(),
                            graph,uncertainFlow || result.truncated,1500));
                    }
                }
            }
            if(mc68332Selected){
                List<HardwareCfgStorePaths.Store> pathStores=new ArrayList<>();
                boolean invalidPathStoreSource=false;
                for(HardwareDataflow.Snapshot hit:result.snapshots){
                    if(hit.effectiveAddress==null ||
                            (hit.kind!=HardwareDataflow.Kind.STORE_DIRECT &&
                             hit.kind!=HardwareDataflow.Kind.STORE_INDIRECT))continue;
                    String register=targets.get(hit.effectiveAddress);
                    if(register==null ||
                            !(register.equals("SIMCR") || register.equals("TRAMBAR") ||
                              register.startsWith("CSBAR") || register.startsWith("CSOR") ||
                              register.startsWith("CSPAR")))continue;
                    if(hit.instruction<0 ||
                            hit.instruction>0xffffffffL) {
                        invalidPathStoreSource=true;
                        continue;
                    }
                    pathStores.add(new HardwareCfgStorePaths.Store(hit.instruction,register));
                }
                // A function may have repeated P-code STORE sites at one
                // instruction, or huge disassembly. Both are UNCERTAIN,
                // not a reason to abort the whole hardware analysis.
                java.util.LinkedHashMap<Long,HardwareCfgStorePaths.Store> uniqueStores=
                    new java.util.LinkedHashMap<>();
                for(var store:pathStores)
                    if(uniqueStores.putIfAbsent(store.pc(),store)!=null)
                        cfgPathLimitedFunctions++;
                pathStores=new ArrayList<>(uniqueStores.values());
                if(invalidPathStoreSource) {
                    // A foreign STORE PC invalidates the entire function's
                    // bounded write-path evidence; never publish its
                    // remaining pairs as if this observation were absent.
                    cfgPathLimitedFunctions++;
                }else if(pathStores.size()>1 &&
                        (steps.size()>HardwareCfgStorePaths.MAX_SOURCE_NODES ||
                         pathStores.size()>HardwareCfgStorePaths.MAX_SOURCE_STORES)){
                    cfgPathLimitedFunctions++;
                }else if(pathStores.size()>1 && cfgStoreRelations.size()<500){
                    // A single malformed/foreign successor or overloaded CFG
                    // invalidates this function's STORE-path provenance. It
                    // must not abort every other read-only Ghidra source.
                    // Do not retain partial pairs from an unknown function.
                    try {
                        List<HardwareCfgStorePaths.Node> pathNodes=new ArrayList<>();
                        for(HardwareDataflow.Step node:steps)
                            pathNodes.add(new HardwareCfgStorePaths.Node(
                                node.address,node.successors));
                        var pairs=HardwareCfgStorePaths.analyzeOrUnknown(
                            fun.getEntryPoint().getOffset(),pathNodes,pathStores,
                            uncertainFlow || result.truncated,1500);
                        if(pairs.truncated())cfgPathLimitedFunctions++;
                        if(cfgStoreRelations.size()+pairs.relations().size()<=500)
                            cfgStoreRelations.addAll(pairs.relations());
                        else cfgPathLimitedFunctions++;
                    }catch(IllegalArgumentException invalidSource) {
                        cfgPathLimitedFunctions++;
                    }
                }else if(pathStores.size()>1)cfgPathLimitedFunctions++;
            }
            if(mc68332Selected){
                List<HardwareCfgStorePaths.Store> swsrStores=new ArrayList<>();
                boolean invalidWatchdogStoreSource=false;
                for(HardwareDataflow.Snapshot hit:result.snapshots){
                    if(hit.effectiveAddress==null ||
                            (hit.kind!=HardwareDataflow.Kind.STORE_DIRECT &&
                             hit.kind!=HardwareDataflow.Kind.STORE_INDIRECT))
                        continue;
                    String register=targets.get(hit.effectiveAddress);
                    if(!"SWSR".equals(register))continue;
                    if(hit.instruction<0 || hit.instruction>0xffffffffL) {
                        invalidWatchdogStoreSource=true;
                        continue;
                    }
                    swsrStores.add(new HardwareCfgStorePaths.Store(
                        hit.instruction,"SWSR"));
                }
                java.util.LinkedHashMap<Long,HardwareCfgStorePaths.Store>
                    uniqueWatchdogStores=new java.util.LinkedHashMap<>();
                for(var store:swsrStores)
                    if(uniqueWatchdogStores.putIfAbsent(store.pc(),store)!=null)
                        watchdogCfgLimitedFunctions++;
                swsrStores=new ArrayList<>(uniqueWatchdogStores.values());
                if(invalidWatchdogStoreSource) {
                    watchdogCfgLimitedFunctions++;
                } else if(swsrStores.size()>1 &&
                        (steps.size()>HardwareCfgStorePaths.MAX_SOURCE_NODES ||
                         swsrStores.size()>HardwareCfgStorePaths.MAX_SOURCE_STORES)) {
                    watchdogCfgLimitedFunctions++;
                } else if(swsrStores.size()>1 &&
                        watchdogCfgRelations.size()<500) {
                    try {
                        List<HardwareCfgStorePaths.Node> watchdogNodes=
                            new ArrayList<>();
                        for(HardwareDataflow.Step node:steps)
                            watchdogNodes.add(new HardwareCfgStorePaths.Node(
                                node.address,node.successors));
                        var watchdogPaths=HardwareCfgStorePaths.analyzeOrUnknown(
                            fun.getEntryPoint().getOffset(),watchdogNodes,
                            swsrStores,uncertainFlow || result.truncated,1500);
                        if(watchdogPaths.truncated())
                            watchdogCfgLimitedFunctions++;
                        if(watchdogCfgRelations.size()+
                                watchdogPaths.relations().size()<=500)
                            watchdogCfgRelations.addAll(
                                watchdogPaths.relations());
                        else watchdogCfgLimitedFunctions++;
                    } catch(IllegalArgumentException invalidSource) {
                        watchdogCfgLimitedFunctions++;
                    }
                } else if(swsrStores.size()>1) {
                    watchdogCfgLimitedFunctions++;
                }
            }
            List<HardwareDataflow.Snapshot> found=new ArrayList<>();
            for(HardwareDataflow.Snapshot hit:result.snapshots){
                if(hit.kind==HardwareDataflow.Kind.VBR_FROM_REGISTER){
                    found.add(hit);vbr++;
                } else if(hit.effectiveAddress!=null &&
                        targets.containsKey(hit.effectiveAddress) &&
                        HardwareReportScope.isInitializationRegister(
                            targets.get(hit.effectiveAddress))){
                    found.add(hit);
                    if(hit.indirect)indirect++;
                } else if(hit.kind==HardwareDataflow.Kind.STORE_INDIRECT &&
                        hit.effectiveAddress==null){
                    unresolved++;
                }
            }
            ChipSelectTable.SelectedSnapshot selectedCsSource=null;
            boolean badCsSource=false;
            if(mc68332Selected) {
                List<ChipSelectTable.Snapshot> sourceContexts=new ArrayList<>();
                // GA-14 evidence MUST scan the complete CFG snapshot set.
                // HardwareReportScope/found is presentation-only and
                // intentionally omits CSPAR, so using it here would make a
                // structurally complete CSBAR/CSOR/CSPAR context impossible.
                for(HardwareDataflow.Snapshot hit:result.snapshots) {
                    if(hit.effectiveAddress==null ||
                            (hit.kind!=HardwareDataflow.Kind.STORE_DIRECT &&
                             hit.kind!=HardwareDataflow.Kind.STORE_INDIRECT))
                        continue;
                    String name=targets.get(hit.effectiveAddress);
                    if(name==null || !(name.startsWith("CSBAR") ||
                            name.startsWith("CSOR") || name.startsWith("CSPAR")))
                        continue;
                    int mm=hit.effectiveAddress<0x800000?0:1;
                    long base=mm==0?0x7ff000L:0xfff000L;
                    try {
                        sourceContexts.add(new ChipSelectTable.Snapshot(
                            hit.instruction,base,hit.knownPeripheralWords));
                    } catch(IllegalArgumentException invalidSource) {
                        badCsSource=true;
                        break;
                    }
                }
                if(!badCsSource && !sourceContexts.isEmpty()) {
                    try {
                        selectedCsSource=ChipSelectTable.chooseSource(sourceContexts);
                    } catch(IllegalArgumentException invalidSource) {
                        badCsSource=true;
                    }
                }
                if(badCsSource) {
                    chipSelectSourcesOmitted++;
                    chipSelectSourceInvalid=true;
                } else if(selectedCsSource!=null) {
                    try {
                        var source=HardwareChipSelectSourceEvidence.from(
                            fun.getEntryPoint().getOffset(),selectedCsSource,
                            result.truncated || uncertainFlow);
                        if(chipSelectSources.size()<
                                HardwareChipSelectSourceEvidence.MAX_SOURCES)
                            chipSelectSources.add(source);
                        else {
                            chipSelectSourcesOmitted++;
                            chipSelectSourceInvalid=true;
                        }
                    } catch(IllegalArgumentException invalidSource) {
                        chipSelectSourcesOmitted++;
                        chipSelectSourceInvalid=true;
                    }
                }
            }
            if(found.isEmpty())continue; // Retain global truncation warning, omit unrelated functions.
            foundFunctions++;
            evidencedFunctions.add(fun.getEntryPoint().getOffset());
            if(shown>=350)continue;
            detail.append("### ").append(fun.getName()).append(" at ")
                .append(fun.getEntryPoint()).append("\n\n");
            int callers=0;
            ReferenceIterator refs=program.getReferenceManager()
                .getReferencesTo(fun.getEntryPoint());
            StringBuilder callerSites=new StringBuilder();
            while(refs.hasNext()){
                Reference reference=refs.next();
                if(!reference.getReferenceType().isCall())continue;
                callers++;
                if(callers<=6){
                    Function caller=program.getFunctionManager()
                        .getFunctionContaining(reference.getFromAddress());
                    callerSites.append("- Static caller reference ")
                        .append(reference.getFromAddress()).append(" in ")
                        .append(caller==null?"UNKNOWN":caller.getName())
                        .append(" (not proof of runtime execution)\n");
                }
            }
            detail.append(callerAncestors(program,fun));
            detail.append("- CFG nodes reached: ").append(result.reachedNodes)
                .append("; direct call references: ").append(callers)
                .append("; propagation limit: ").append(result.truncated).append("\n")
                .append(callerSites);
            for(HardwareDataflow.Snapshot hit:found){
                if(shown++>=350)break;
                detail.append("- PC ")
                    .append(ChipSelectModel.hex(hit.instruction,6)).append(": ");
                if(hit.kind==HardwareDataflow.Kind.VBR_FROM_REGISTER){
                    detail.append("MOVEC to VBR; source inferred value ")
                        .append(hit.vbr==null?"UNKNOWN":ChipSelectModel.hex(hit.vbr,6));
                }else{
                    String name=targets.get(hit.effectiveAddress);
                    detail.append(name).append(" at ")
                        .append(ChipSelectModel.hex(hit.effectiveAddress,6))
                        .append(hit.indirect?" [CFG-resolved indirect/indexed candidate]":" [direct/P-code]")
                        .append(" value ")
                        .append(hit.writtenWord==null?"UNKNOWN":
                            ChipSelectModel.hex(hit.writtenWord,4));
                    int mm=hit.effectiveAddress<0x800000?0:1;
                    long base=mm==0?0x7ff000L:0xfff000L;
                    if(name.equals("SIMCR")) {
                        if(hit.writtenWord!=null)
                            detail.append(" ; candidate MM=")
                                .append((hit.writtenWord&0x40)!=0?1:0);
                        detail.append(" ; earlier matched SIMCR writes within FUNCTION "+
                            "CFG (0/1/2+): ")
                            .append(hit.priorMmCandidateMin==2?"2+":
                                Integer.toString(hit.priorMmCandidateMin))
                            .append("..")
                            .append(hit.priorMmCandidateMax==2?"2+":
                                Integer.toString(hit.priorMmCandidateMax))
                            .append("; unknown called-code effects=")
                            .append(hit.priorUnknownCall)
                            .append("; earlier unknown-destination STORE=")
                            .append(hit.priorUnknownStore)
                            .append("; MM write-once after reset: first successful "+
                                "write UNKNOWN");
                    }
                    if(name.startsWith("CSBAR")||name.startsWith("CSOR")||
                            name.startsWith("CSPAR"))
                        detail.append("\n").append(csEpoch(hit,name,base,mm));
                    if(name.equals("TRAMBAR") && hit.writtenWord!=null){
                        long ramBase=((long)(hit.writtenWord&0xfff8)<<8)&0xffffffL;
                        detail.append(" ; possible MC68332 TPURAM=")
                            .append(ChipSelectModel.hex(ramBase,6)).append("..")
                            .append(ChipSelectModel.hex(ramBase+2047,6))
                            .append(" [not active until MCU/reset state verified]");
                    }
                }
                detail.append("\n");
            }
            if(mc68332Selected && (badCsSource || selectedCsSource!=null)) {
                if(badCsSource || csSnapshotTablesShown>=maxCsSnapshotTables) {
                    csSnapshotTablesOmitted++;
                    detail.append("- Source-scoped twelve-select CS table ")
                        .append("WITHHELD: invalid source/duplicate or ")
                        .append("bounded display cap; no active CS map.\n");
                }else {
                    try {
                        var selected=selectedCsSource;
                        detail.append("\n#### Function-local MC68332 CSBOOT/CS0–CS10 ")
                            .append("source snapshot (NOT active hardware)\n\n")
                            .append("- SOURCE PC ")
                            .append(ChipSelectModel.hex(selected.pc(),6))
                            .append("; possible SIM mapping ")
                            .append(selected.simBase()==0x7ff000L?"MM0":"MM1")
                            .append("; one retained CFG context of ")
                            .append(selected.candidateContexts())
                            .append("; known 16-bit CS words ")
                            .append(selected.words().size())
                            .append(". Selection uses source coverage/PC ")
                            .append("only, NOT execution order, first/last ")
                            .append("write or physical CS assertion.\n\n")
                            .append(ChipSelectTable.markdown(
                                selected.words(),true));
                        csSnapshotTablesShown++;
                    }catch(IllegalArgumentException invalidSource) {
                        csSnapshotTablesOmitted++;
                        detail.append("- Source-scoped CS table WITHHELD: ")
                            .append("ambiguous source identity, no active CS map.\n");
                    }
                }
            }
            detail.append("\n");
        }
        if(csSnapshotTablesOmitted>0)
            detail.append("- **INCOMPLETE CS TABLE DISPLAY:** ")
                .append(csSnapshotTablesOmitted)
                .append(" function-local sources omitted or invalid. ")
                .append("Missing alternatives remain UNKNOWN; no ")
                .append("cross-function active map.\n\n");
        // This is a call-tree MAY-effect inventory. No callee state is
        // imported into callers, and none of these paths are known to execute.
        StringBuilder effects=new StringBuilder();
        effects.append("## Bounded transitive static-call side-effect inventory\n\n")
            .append("Potential callee memory STORE and MOVEC VBR effects from "+
                "recognized function references only. Unknown targets, "+
                "computed branches, cycles, gaps and limits are explicit. "+
                "No reset-path or hardware MM latch is inferred.\n\n");
        int sideEffectsShown=0;
        for(long entry:evidencedFunctions){
            if(sideEffectsShown>=60)break;
            HardwareCallEffects.Summary summary=HardwareCallEffects.summarize(
                entry,staticCalls,4,100);
            effects.append("- Function ").append(ChipSelectModel.hex(entry,6))
                .append(": ").append(summary.description()).append("\n");
            sideEffectsShown++;
        }
        if(evidencedFunctions.size()>sideEffectsShown)
            effects.append("- Additional functions omitted by 60-row limit.\n");
        effects.append("\n");
        String callsiteRegisters;
        String twoHopRegisters;
        if(mc68332Selected){
            List<HardwareCallsiteRegisterFlow.Callee> contextualCallees=
                new ArrayList<>();
            java.util.LinkedHashSet<Long> needed=new java.util.LinkedHashSet<>();
            for(var call:callerContexts)
                if(call.directCallee()!=null &&
                        !call.agreedRegisters().isEmpty() &&
                        !call.callerIncomplete())
                    needed.add(call.directCallee());
            for(Long entry:needed){
                monitor.checkCancelled();
                if(program.getModificationNumber()!=
                        functionScope.modification() ||
                        !FUNCTION_STAGES.current(program,functionEpoch))
                    throw new CancelledException();
                Address addr=program.getAddressFactory()
                    .getDefaultAddressSpace().getAddress(entry);
                Function callee=program.getFunctionManager().getFunctionAt(addr);
                var decoded=contextualCallee(program,callee,monitor);
                if(decoded!=null)contextualCallees.add(decoded);
            }
            var contextual=HardwareCallsiteRegisterFlow.analyze(
                callerContexts,contextualCallees,targets.keySet(),80);
            callsiteRegisters=contextual.markdown()+
                HardwareRegisterByteCoverage.analyze(p,
                    contextual.candidates().stream()
                        .map(c->new HardwareRegisterByteCoverage.Store(
                            c.callPc(),c.storePc(),c.address(),c.writeBits()))
                        .toList()).markdown("one-hop");
            if(callerContextsOmitted>0)
                callsiteRegisters+="- **INCOMPLETE INPUT:** "+
                    callerContextsOmitted+
                    " source CALL sites omitted by the 96-site budget, "+
                    "unavailable CFG, or invalid/out-of-scope source coordinates. "+
                    "Missing calls are "+
                    "UNKNOWN, not proven side-effect-free.\n\n";
            // Reconcile only sampled exact direct CALL sites. Contextual
            // results never enter FUNCTION_STAGES, durable GA-12 caches
            // or Review/Apply: this report remains MAY-source evidence.
            if(program.getModificationNumber()!=functionScope.modification() ||
                    !FUNCTION_STAGES.current(program,functionEpoch))
                throw new CancelledException();
            var reconciliationRevision=HardwareAnalysisRevision.capture(
                program,functionScope.modification(),
                program.getLanguage().getLanguageID().toString(),
                program.getExecutableSHA256(),mc68332Selected);
            callsiteRegisters+=HardwareCallsiteConsensus.markdown(
                callerContexts,contextual,callerContextsOmitted,24,
                reconciliationRevision,
                ()->HardwareAnalysisRevision.capture(program,
                    program.getModificationNumber(),
                    program.getLanguage().getLanguageID().toString(),
                    program.getExecutableSHA256(),mc68332Selected));
            if(program.getModificationNumber()!=functionScope.modification() ||
                    !FUNCTION_STAGES.current(program,functionEpoch))
                throw new CancelledException();

            // A separate two-hop analysis is intentionally NOT attached
            // to the ordinary GA-12 FUNCTION_STAGES or durable checkpoint.
            // Its scope is one chosen outer CALL PC and ONE nested CALL.
            List<HardwareCallsiteRegisterFlow.Call> twoHopInputs=
                new ArrayList<>();
            int twoHopInputsOmitted=callerContextsOmitted;
            for(var call:callerContexts)
                if(twoHopInputs.size()<
                        HardwareTwoHopRegisterFlow.MAX_OUTER_CALLS)
                    twoHopInputs.add(call);
                else twoHopInputsOmitted++;
            java.util.LinkedHashMap<Long,HardwareTwoHopRegisterFlow.Bridge>
                bridgeByEntry=new java.util.LinkedHashMap<>();
            java.util.LinkedHashMap<Long,HardwareCallsiteRegisterFlow.Callee>
                leafByEntry=new java.util.LinkedHashMap<>();
            for(var call:twoHopInputs) {
                monitor.checkCancelled();
                if(call.directCallee()==null || call.callerIncomplete() ||
                        call.agreedRegisters().isEmpty())continue;
                if(program.getModificationNumber()!=
                        functionScope.modification() ||
                        !FUNCTION_STAGES.current(program,functionEpoch))
                    throw new CancelledException();
                if(!bridgeByEntry.containsKey(call.directCallee())) {
                    Address middleAddr=program.getAddressFactory()
                        .getDefaultAddressSpace()
                        .getAddress(call.directCallee());
                    Function middle=program.getFunctionManager()
                        .getFunctionAt(middleAddr);
                    var bridge=contextualBridge(program,middle,monitor);
                    if(bridge!=null)
                        bridgeByEntry.put(bridge.entry(),bridge);
                }
                var bridge=bridgeByEntry.get(call.directCallee());
                if(bridge==null || bridge.finalTarget()==null ||
                        leafByEntry.containsKey(bridge.finalTarget()))
                    continue;
                Address leafAddr=program.getAddressFactory()
                    .getDefaultAddressSpace().getAddress(bridge.finalTarget());
                Function leaf=program.getFunctionManager()
                    .getFunctionAt(leafAddr);
                var decoded=contextualCallee(program,leaf,monitor);
                if(decoded!=null)leafByEntry.put(decoded.entry(),decoded);
            }
            var twoHop=HardwareTwoHopRegisterFlow.analyze(
                twoHopInputs,bridgeByEntry.values(),leafByEntry.values(),
                targets.keySet(),40);
            twoHopRegisters=twoHop.markdown()+
                HardwareRegisterByteCoverage.analyze(p,
                    twoHop.rows().stream()
                        .map(c->new HardwareRegisterByteCoverage.Store(
                            c.outerCallPc(),c.storePc(),
                            c.effectiveAddress(),c.bits()))
                        .toList()).markdown("two-hop");
            if(twoHopInputsOmitted>0)
                twoHopRegisters+="- **INCOMPLETE INPUT:** "+
                    twoHopInputsOmitted+" CALL sites beyond the combined "+
                    "32-site two-hop and 96-site one-hop source caps. "+
                    "Unseen two-hop paths remain UNKNOWN.\n\n";            // Report only read-only MAY-source consensus from two-hop
            // contexts. A changed Program revision or invalidated function
            // cache epoch prevents publishing stale source observations.
            if(program.getModificationNumber()!=functionScope.modification() ||
                    !FUNCTION_STAGES.current(program,functionEpoch))
                throw new CancelledException();
            var twoHopRevision=HardwareAnalysisRevision.capture(
                program,functionScope.modification(),
                program.getLanguage().getLanguageID().toString(),
                program.getExecutableSHA256(),mc68332Selected);
            twoHopRegisters+=HardwareTwoHopConsensus.markdown(
                twoHopInputs,twoHop,twoHopInputsOmitted,20,twoHopRevision,
                ()->HardwareAnalysisRevision.capture(program,
                    program.getModificationNumber(),
                    program.getLanguage().getLanguageID().toString(),
                    program.getExecutableSHA256(),mc68332Selected));
            if(program.getModificationNumber()!=functionScope.modification() ||
                    !FUNCTION_STAGES.current(program,functionEpoch))
                throw new CancelledException();

        }else {
            callsiteRegisters="## One-hop CALL-site A/D register and "+
                "MMIO candidates (GA-02/03)\n\n"+
                "Not evaluated: explicit MC68332 profile required. "+
                "Generic CPU32 does not imply MCU MMIO.\n\n";
            twoHopRegisters="## Bounded two-hop CALL argument/MMIO "+
                "source candidates (GA-02/03)\n\n"+
                "Not evaluated: explicit MC68332 profile required. "+
                "Generic CPU32 does not imply MCU MMIO.\n\n";
        }

        String indirectCallEvidence=mc68332Selected?
            HardwareIndirectCallEvidence.markdown(indirectCandidates,
                indirectUnknownCalls,indirectCandidatesOmitted):
            "## CPU32 adjacent-immediate indirect JSR source candidates (GA-02/03)\n\n"+
            "Not evaluated: explicit MC68332 profile required. "+
            "Generic CPU32 has no verified MCU-specific MMIO mapping.\n\n";

        // A source-proven computed JSR may point to a function with
        // transitive STORE/VBR sites. This is separate, bounded **MAY**
        // evidence: never a direct CALL/RESET/ISR graph edge.
        String indirectMayEffects=mc68332Selected?
            HardwareIndirectMayEffects.analyzeSourceBound(
                indirectCandidates,staticCalls,HardwareIndirectMayEffects.MAX_ROWS)
                .markdown():
            "## Byte-witnessed indirect JSR transitive MAY effects (GA-02/03/11)\n\n"+
            "Not evaluated: explicit MC68332 profile required. "+
            "Generic CPU32 cannot imply MCU-specific MMIO effects.\n\n";

        // A byte-witnessed computed JSR may have SIMCR/MM candidates in
        // its target subtree, but it is NOT a direct RESET/ISR CALL edge.
        // Use the existing conservative per-function MM source graph.
        HardwareIndirectMmMay.Report indirectMmEvidence=mc68332Selected?
            HardwareIndirectMmMay.analyzeSourceBound(
                indirectCandidates,mmEffectNodes,HardwareIndirectMmMay.MAX_ROWS):
            null;
        String indirectMmMay=indirectMmEvidence!=null?
            indirectMmEvidence.markdown():
            "## Byte-witnessed indirect JSR SIMCR/MM MAY effects (GA-02/03/11)\n\n"+
            "Not evaluated: explicit MC68332 profile required. "+
            "Generic CPU32 cannot imply model-specific SIMCR/MM.\n\n";

        String interproceduralMm=mc68332Selected?
            HardwareInterproceduralMmEffects.analyzeSourceBound(
                mmEffectNodes,mmCallSites,evidencedFunctions,4,100,80).markdown():
            "## Interprocedural SIMCR/MM candidates by CALL instruction\n\n"+
            "Generic CPU32: manual MC68332 profile selection required.\n\n";

        ResetCandidates reset=resetStaticCandidates(program,staticCalls,evidencedFunctions,mc68332Selected);
        HardwareJointSourcePublication.requireCurrent(
            publicationRevision,liveRevision,liveStages);
        String resetDecodedSites=resetEffectSiteMarkdown(program,reset,staticCalls,monitor);
        HardwareJointSourcePublication.requireCurrent(
            publicationRevision,liveRevision,liveStages);
        // Correlate only sources already collected in this SAME bounded
        // Program analysis. This creates NO indirect graph edge and NO
        // SIMCR/MM -> MOVEC chronological or ISR execution inference.
        String resetIndirectVbr;
        HardwareResetIndirectVbrCorrelation.SourceInventory publicationSources=null;
        if(mc68332Selected) {
            var vbrPlan=HardwareVbrRelocationEvidence.plan(
                vbrSourceSites,reset.recognized(),reset.incomplete(),
                reset.visited(),3,HardwareVbrRelocationEvidence.MAX_REPORTED_SITES);
            // The prior byte-witness lane can retain non-executable
            // odd targets as static possibilities. They are NOT valid
            // MC68332 instruction identities for this co-location join:
            // count them as omitted/UNKNOWN, never abort full Analyze.
            var joinEligible=indirectMmEvidence.rows().stream()
                .filter(row->((row.witness().caller() |
                    row.witness().callPc() |
                    row.witness().target())&1L)==0)
                .toList();
            var indirectSources=joinEligible.stream()
                .map(row->new HardwareResetIndirectVbrCorrelation.Indirect(
                    row.witness().caller(),row.witness().callPc(),
                    row.witness().target(),row.source().mayMm(),
                    row.source().unknownAlias() ||
                    row.source().unknownControl() || row.source().cycle() ||
                    row.source().limited())).toList();
            var movecSources=vbrPlan.rows().stream()
                .map(row->new HardwareResetIndirectVbrCorrelation.Vbr(
                    row.functionEntry(),row.instruction(),
                    row.tableState()==
                        HardwareVbrRelocationEvidence.TableState.TABLE_BYTES_CANDIDATE?
                        row.sourceValue():null,
                    row.incompleteCfg() || row.priorUnknownCall() ||
                    row.tableState()!=
                        HardwareVbrRelocationEvidence.TableState.TABLE_BYTES_CANDIDATE))
                .toList();
            publicationSources=HardwareResetIndirectVbrSourceBinding.bind(
                indirectSources,movecSources,reset.rootEntry(),reset.visited(),
                reset.recognized(),reset.incomplete(),
                indirectMmEvidence.omittedWitnesses()+indirectCandidatesOmitted+
                    indirectUnknownCalls+
                    indirectMmEvidence.rows().size()-joinEligible.size(),
                vbrSourceSitesOmitted+vbrSourceSites.size()-vbrPlan.rows().size(),
                staticCalls,mmEffectNodes);
            var correlation=publicationSources.page(
                0,HardwareResetIndirectVbrCorrelation.MAX_DISPLAY);
            StringBuilder cfgRoutes=new StringBuilder(correlation.markdown())
                .append("## Bounded same-function JSR / MOVEC CFG routes (GA-01/02/03/11)\n\n")
                .append("STATIC POSSIBLE INSTRUCTION ROUTES ONLY; CALL fallthrough ")
                .append("does not prove callee return, MM activation, MOVEC execution, ")
                .append("selected VBR or interrupt activation. UNKNOWN means no ")
                .append("complete trusted CFG source; NO_OBSERVED_ORDERED_ROUTE ")
                .append("is not a runtime impossibility claim.\n\n")
                .append("| Function | Indirect JSR PC | MOVEC PC | CFG relation |\n")
                .append("|---|---|---|---|\n");
            for(var pair:correlation.rows()){
                var graph=cfgSiteGraphs.get(pair.function());
                var relation=HardwareCfgSiteOrder.inspect(
                    pair.function(),graph,graph!=null,
                    pair.indirectPc(),pair.vbrPc());
                cfgRoutes.append(String.format(java.util.Locale.ROOT,
                    "| 0x%08X | 0x%08X | 0x%08X | %s |\n",
                    pair.function(),pair.indirectPc(),pair.vbrPc(),relation));
            }
            resetIndirectVbr=HardwareJointSourcePublication.render(
                publicationRevision,liveRevision,liveStages,
                ()->cfgRoutes.append("\n").toString());
        }else
            resetIndirectVbr="## RESET / indirect MMIO / VBR source co-location\n\n"+
                "Not evaluated: explicit MC68332 profile required. "+
                "Generic CPU32 cannot infer device MMIO or VBR.\n\n";
        String relocatedVbr=mc68332Selected?
            GhidraInterruptVectorService.analyzeRelocatedSourceTablesSourceBound(
                program,HardwareProfiles.mc68332(),monitor,
                vbrSourceSites,vbrSourceSitesOmitted,reset.rootEntry(),
                reset.recognized(),reset.incomplete(),reset.visited(),
                staticCalls,mmEffectNodes):
            "## Relocated VBR source-table candidates (GA-11)\n\n"+
            "Not evaluated: MC68332 profile not explicitly selected. "+
            "Generic CPU32 does not imply a device-specific vector table.\n\n";
        StringBuilder out=new StringBuilder();
        out.append("## CFG/P-code initialization evidence (SIMCR/MM, TRAMBAR, CSBAR, CSOR, VBR)\n\n")
           .append("Only predecessor-agreed intraprocedural constants survive branch joins. ")
           .append("Calls and unknown-destination memory stores invalidate "+
               "previous peripheral constants; ")
           .append("indirect jumps, pointer aliases and real execution are not proven.\n")
           .append("SIMCR write histories are bounded *local* candidate counts, "+
               "NOT counts since the hardware reset. Unresolved indirect writes "+
               "and callers can add unknown writes; MM bit is write-once after reset.\n\n")
           .append("- Evidence functions: ").append(foundFunctions).append("\n")
           .append("- Reachable instruction nodes: ").append(visited).append("\n")
           .append("- Register-indirect matched writes: ").append(indirect).append("\n")
           .append("- VBR control-register sites: ").append(vbr).append("\n")
           .append("- Unresolved register-based stores: ").append(unresolved).append("\n")
           .append("- Strictly verified leaf CALL return-register sites: ")
               .append(provenLeafCallSites).append(" (read-only static sources; ")
               .append("all peripheral state remains UNKNOWN after CALL).\n")
           .append("- Propagation cap reached: ").append(limited).append("\n")
           .append("- Completed per-function fixed points reused: ")
               .append(reusedFunctions).append("; computed in this pass: ")
               .append(computedFunctions).append(". These are exact-revision ")
               .append("process-local checkpoints, not a partially published ")
               .append("finished report or a runtime RESET trace.\n")
           .append("- Completed per-function fixed points restored from disk: ")
               .append(restoredDiskFunctions).append("; newly saved: ")
               .append(savedDiskFunctions).append(" (at most ")
               .append(HardwareDurableFunctionStages.MAX_DURABLE_FUNCTIONS)
               .append(" function slots in this isolated opt-in pass).\n")
           .append("- Mid-function CFG worklists restored from disk: ")
               .append(restoredMidFunctionWorklists)
               .append("; stored: ").append(savedMidFunctionWorklists)
               .append(" (bounded unfinished computation only).\n\n")
           .append(reset.markdown())
           .append(resetDecodedSites)
           .append(GhidraInterruptVectorService.analyzeSourceBound(program,monitor,
               reset.rootEntry(),reset.recognized(),reset.incomplete(),
               reset.visited(),staticCalls,mc68332Selected,mmEffectNodes))
           .append(relocatedVbr)
           .append(detail).append(effects).append(interproceduralMm)
           .append(indirectCallEvidence)
           .append(indirectMayEffects).append(indirectMmMay)
           .append(resetIndirectVbr)
           .append(callsiteRegisters).append(twoHopRegisters);
        if(shown>=350)out.append("\n[Detailed report bounded at 350 sites.]\n");
        boolean cfgSourcesComplete=cfgMmioSites.safeAsComplete(!limited);
        boolean chipSelectSourceComplete=mc68332Selected && !limited &&
            !chipSelectSourceInvalid && chipSelectSourcesOmitted==0;
        out.append("\n- Bounded CFG source capture: ")
            .append(cfgMmioSites.provenance()).append("; pointer hints: ")
            .append(pointerSites.provenance())
            .append("; CSBAR source Review eligible for complete evidence: ")
            .append(cfgSourcesComplete)
            .append(". Missing sites MUST NOT be inferred as absent.\n")
            .append("- Function-local CS source snapshots retained: ")
            .append(chipSelectSources.size()).append("; omitted/invalid: ")
            .append(chipSelectSourcesOmitted).append("; complete: ")
            .append(chipSelectSourceComplete)
            .append(". Each row remains one function-local CFG context; ")
            .append("contexts are never merged into an active map.\n");
        List<HardwarePointerRoleReview.Proposal> roles=
            HardwarePointerRoleReview.propose(mc68332Selected,pointerSites.snapshot(),
                limited || pointerSites.truncated());
        out.append(HardwarePointerRoleReview.report(roles));
        out.append(HardwareCfgWriteAudit.inspect(mc68332Selected,
            cfgMmioSites.snapshot()).markdown());
        out.append(HardwareCfgStorePaths.markdown(
            cfgStoreRelations,cfgPathLimitedFunctions));
        out.append(mc68332Selected?
            HardwareSimcrLocalFirst.markdown(localFirstPaths,localFirstOmittedFunctions):
            "## Possible local first SIMCR sites\n\nGeneric CPU32: explicit "+
            "MC68332 profile required for these candidate source paths.\n\n");
        String evidenceCsv=HardwareConfigurationEvidenceCsv.serialize(
            HardwareCfgWriteAudit.inspect(mc68332Selected,cfgMmioSites.snapshot()),
            cfgStoreRelations,mc68332Selected);
        String publishedMarkdown=HardwareJointSourcePublication.render(
            publicationRevision,liveRevision,liveStages,out::toString);
        HardwareJointSourcePublication.requireCurrent(
            publicationRevision,liveRevision,liveStages);
        return new Report(publishedMarkdown,foundFunctions,indirect,vbr,unresolved,
            visited,limited || !cfgSourcesComplete || pointerSites.truncated(),
            roles,reset.visited(),reset.recognized(),reset.incomplete(),
            evidenceCsv,cfgMmioSites.snapshot(),
            cfgSourcesComplete,cfgMmioSites.omitted(),pointerSites.omitted(),
            publicationSources,new HardwareChipSelectSourceEvidence.Inventory(
                chipSelectSources,chipSelectSourceComplete,
                chipSelectSourcesOmitted),
            watchdogCfgRelations,watchdogCfgLimitedFunctions);
    }
}
