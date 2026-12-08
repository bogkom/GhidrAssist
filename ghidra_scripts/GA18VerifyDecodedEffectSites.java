// GA-01/02/03/11 genuine CPU32 decoder acceptance fixture.
// @category GhidrAssist.Tests
// Run ONLY on an isolated, disposable synthetic CPU32 program.
// Import a raw binary at 0x100 with the bytes documented below, disassemble
// 0x100..0x110 and create a single function covering all four instructions.
// Never run against ECU411 or a production Ghidra project.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.lang.Register;
import ghidra.program.model.pcode.PcodeOp;
import ghidrassist.hardware.HardwareDecodedEffectSites;
import ghidrassist.hardware.HardwareGhidraEffectSiteDecoder;
import java.util.List;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.util.Arrays;

public class GA18VerifyDecodedEffectSites extends GhidraScript {
    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError("GA18_DECODED_SITES_FAIL: " + message);
    }
    private Instruction at(long offset, String mnemonic) {
        Instruction ins = currentProgram.getListing().getInstructionAt(
                currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(offset));
        require(ins != null, "missing instruction at " + Long.toHexString(offset));
        require(mnemonic.equalsIgnoreCase(ins.getMnemonicString()),
                "unexpected mnemonic at " + Long.toHexString(offset) + ": " + ins.getMnemonicString());
        return ins;
    }
    private boolean hasStore(Instruction ins) {
        PcodeOp[] ops = ins.getPcode();
        require(ops != null, "null pcode");
        for (PcodeOp op : ops) {
            require(op != null, "null pcode op");
            if (op.getOpcode() == PcodeOp.STORE) return true;
            // Observed in genuine Ghidra 12.1.4 CPU32: direct absolute
            // MOVE.W emits COPY with a RAM output rather than STORE.
            // Require the exact fixture destination and width; an unrelated
            // memory COPY must not satisfy this positive witness.
            if (op.getOpcode() == PcodeOp.COPY && op.getOutput() != null &&
                    op.getOutput().getAddress() != null &&
                    op.getOutput().getAddress().getAddressSpace().isMemorySpace() &&
                    op.getOutput().getOffset() == 0x00fffa00L &&
                    op.getOutput().getSize() == 2) {
                // The acceptance witness must obey the same COPY contract
                // as the production decoder, not just match an address.
                var inputs = op.getInputs();
                if (inputs != null && inputs.length == 1 && inputs[0] != null &&
                        inputs[0].getSize() == op.getOutput().getSize()) return true;
            }
        }
        return false;
    }
    private String register(Instruction ins, int operand) {
        Object[] objects = ins.getOpObjects(operand);
        require(objects != null && objects.length == 1 && objects[0] instanceof Register,
                "ambiguous register operand at " + ins.getAddress());
        return ((Register) objects[0]).getName();
    }
    @Override
    protected void run() throws Exception {
        require(currentProgram != null, "no program");
        // Attest the actual loaded decoder class, not merely the installed ZIP.
        // CI independently checks this CodeSource JAR against the extension archive.
        var origin = HardwareGhidraEffectSiteDecoder.class.getProtectionDomain().getCodeSource();
        require(origin != null && origin.getLocation() != null,
                "decoder runtime CodeSource unavailable");
        var decoderJar = java.nio.file.Path.of(origin.getLocation().toURI()).toRealPath();
        require(java.nio.file.Files.isRegularFile(decoderJar) &&
                decoderJar.getFileName().toString().endsWith(".jar"),
                "decoder runtime source is not an installed JAR");
        println("GA01_RUNTIME_DECODER_JAR=" + decoderJar);
        require(currentProgram.getLanguageID().toString().startsWith("68000:BE:32:CPU32"),
                "fixture requires CPU32 language");
        // Fail closed on a wrong import base, mutated input or extra functions.
        byte[] expected = new byte[] {(byte)0x33,(byte)0xfc,0x40,(byte)0xca,0x00,(byte)0xff,(byte)0xfa,0x00,0x4e,0x7b,0x08,0x01,0x4e,0x7a,0x08,0x01,0x70,0x01};
        byte[] actual = new byte[expected.length];
        int read = currentProgram.getMemory().getBytes(
                currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0x100), actual);
        require(read == expected.length && Arrays.equals(actual, expected), "fixture bytes/base mismatch");
        FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
        require(functions.hasNext(), "missing fixture function");
        Function only = functions.next();
        require(only.getEntryPoint().getOffset() == 0x100, "wrong fixture function entry");
        require(!functions.hasNext(), "unexpected additional function");
        for (long pc : new long[] {0x100, 0x108, 0x10c, 0x110}) {
            require(only.getBody().contains(currentProgram.getAddressFactory()
                    .getDefaultAddressSpace().getAddress(pc)), "function body omits " + Long.toHexString(pc));
        }
        // Raw bytes at 0x100:
        // 33 fc 40 ca 00 ff fa 00  MOVE.W #0x40ca,($00fffa00).L
        // 4e 7b 08 01              MOVEC D0,VBR
        // 4e 7a 08 01              MOVEC VBR,D0
        // 70 01                    MOVEQ #1,D0
        Instruction store = at(0x100, "MOVE.W");
        Instruction toVbr = at(0x108, "MOVEC");
        Instruction fromVbr = at(0x10c, "MOVEC");
        Instruction registerOnly = at(0x110, "MOVEQ");
        // Preserve the real CPU32 p-code witness on failure. Require a
        // typed RAM output or STORE, never a mnemonic/operand guess.
        if (!hasStore(store)) {
            StringBuilder witness = new StringBuilder();
            for (PcodeOp op : store.getPcode()) {
                if (op == null) {
                    witness.append("null; ");
                    continue;
                }
                witness.append(op.getMnemonic()).append(" ").append(op.toString());
                if (op.getOutput() != null) {
                    var out = op.getOutput();
                    witness.append(" outputSpace=").append(out.getAddress().getAddressSpace().getName())
                           .append(" outputOffset=0x").append(Long.toHexString(out.getOffset()))
                           .append(" outputSize=").append(out.getSize());
                }
                witness.append("; ");
            }
            println("GA18_CPU32_STORE_DIAGNOSTIC pc=0x100 mnemonic=" +
                    store.getMnemonicString() + " pcode=" + witness);
        }
        require(hasStore(store), "positive p-code memory write not decoded");
        require(!hasStore(toVbr) && !hasStore(fromVbr) && !hasStore(registerOnly),
                "negative p-code STORE control failed");
        require("VBR".equalsIgnoreCase(register(toVbr, 1)) &&
                !"VBR".equalsIgnoreCase(register(toVbr, 0)),
                "MOVEC-to-VBR decoded operand direction");
        require("VBR".equalsIgnoreCase(register(fromVbr, 0)) &&
                !"VBR".equalsIgnoreCase(register(fromVbr, 1)),
                "MOVEC-from-VBR decoded operand direction");
        HardwareDecodedEffectSites.Result result = HardwareGhidraEffectSiteDecoder.decode(currentProgram);
        require(!result.incomplete() && result.omitted() == 0,
                "decoder inventory incomplete");
        List<ghidrassist.hardware.HardwareResetEffectSites.Site> sites = result.sites();
        require(sites.size() == 2, "expected exactly STORE and MOVEC-to-VBR sites: " + sites);
        require(sites.stream().anyMatch(s -> s.instructionPc() == 0x100 &&
                s.kind() == ghidrassist.hardware.HardwareResetEffectSites.Kind.MEMORY_STORE),
                "missing STORE site");
        require(sites.stream().anyMatch(s -> s.instructionPc() == 0x108 &&
                s.kind() == ghidrassist.hardware.HardwareResetEffectSites.Kind.MOVEC_VBR),
                "missing MOVEC-to-VBR site");
        require(sites.stream().noneMatch(s -> s.instructionPc() == 0x10c || s.instructionPc() == 0x110),
                "negative MOVEC-from-VBR/register-only site included");
        // A complete real Listing with a deliberately small retained-site
        // budget must not lose the positive STORE or certify absent MOVEC.
        var graph=List.of(new ghidrassist.hardware.HardwareCallEffects.FunctionNode(
                0x100L,true,true,false,List.of()));
        var reset=ghidrassist.hardware.HardwareResetHandlerWitness.inspect(
                0x100L,false,graph,List.of());
        var capped=HardwareGhidraEffectSiteDecoder.decode(currentProgram,1);
        require(capped.incomplete() && !capped.sourceIncomplete() &&
                capped.omitted()==1 && capped.inspected()==4,
                "complete Listing and display omission must remain distinct");
        boolean strictRefused=false;
        try {capped.correlate(reset,graph);}
        catch(IllegalStateException expectedFailure){strictRefused=true;}
        require(strictRefused,"strict correlation accepted omitted source sites");
        var retained=HardwareGhidraEffectSiteDecoder.correlateRetained(
                currentProgram,reset,graph,1);
        require(retained.incomplete() && retained.omittedSites()==1 &&
                retained.rows().size()==1 &&
                retained.rows().get(0).site().instructionPc()==0x100L &&
                retained.rows().get(0).status()==
                    ghidrassist.hardware.HardwareResetEffectSites.Status.STATIC_CALL_CHAIN &&
                retained.markdown().contains("RETAINED SITES ONLY"),
                "retained STORE correlation and exact omitted MOVEC count");
        require(result.correlateRetained(reset,graph).equals(
                result.correlate(reset,graph)),
                "full real Listing retained mode differs from strict correlation");
        var scoped=HardwareGhidraEffectSiteDecoder.decodeFunctions(
                currentProgram,java.util.Set.of(0x100L),1,
                ghidra.util.task.TaskMonitor.DUMMY);
        require(scoped.equals(capped),"exact-function scope differs on single-function fixture");
        boolean missingScopeRefused=false;
        try {
            HardwareGhidraEffectSiteDecoder.decodeFunctions(
                currentProgram,java.util.Set.of(0x108L),1,
                ghidra.util.task.TaskMonitor.DUMMY);
        }catch(IllegalArgumentException expectedFailure){missingScopeRefused=true;}
        require(missingScopeRefused,"scoped decoder rounded interior PC to function entry");
        var cancelled=new ghidra.util.task.TaskMonitorAdapter();
        // TaskMonitorAdapter defaults to cancellation disabled. Enable it
        // explicitly and verify the precondition before probing the decoder.
        cancelled.setCancelEnabled(true);
        cancelled.cancel();
        require(cancelled.isCancelled(),"test monitor did not enter cancelled state");
        boolean cancellationObserved=false;
        try {
            HardwareGhidraEffectSiteDecoder.decodeFunctions(
                currentProgram,java.util.Set.of(0x100L),1,cancelled);
        }catch(ghidra.util.exception.CancelledException expectedFailure){cancellationObserved=true;}
        require(cancellationObserved,"scoped source scan ignored cancellation");
        // Negative control on this disposable program: an undefined instruction
        // inside an otherwise recognized function is not a complete scan.
        var negativePc = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0x110);
        currentProgram.getListing().clearCodeUnits(negativePc, negativePc.add(1), false);
        require(currentProgram.getListing().getInstructionAt(negativePc) == null,
                "negative control did not clear instruction");
        HardwareDecodedEffectSites.Result partial = HardwareGhidraEffectSiteDecoder.decode(currentProgram);
        require(partial.incomplete(), "undefined function bytes must be UNKNOWN, not complete");
        require(partial.sourceIncomplete(),"undefined bytes are source uncertainty, not display loss");
        require(partial.inspected()==3 && partial.omitted()==0,
                "Listing gap must retain actual inspected instruction count and no display omission");
        boolean partialRefused=false;
        try {partial.correlateRetained(reset,graph);}
        catch(IllegalStateException expectedFailure){partialRefused=true;}
        require(partialRefused,"retained mode must refuse actual incomplete source scan");
        println("GA01_RETAINED_SOURCE_CORRELATION_PASS retained=1 omitted=1 source_gap_refused=true");
        require(partial.sites().stream().anyMatch(s -> s.instructionPc() == 0x100),
                "negative control lost independently decoded STORE evidence");
        // Second negative: removing a positive MOVEC must not manufacture
        // a complete negative VBR inventory. The STORE remains independently
        // observed even when the function body is only partially decoded.
        var movecPc = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0x108);
        currentProgram.getListing().clearCodeUnits(movecPc, movecPc.add(3), false);
        require(currentProgram.getListing().getInstructionAt(movecPc) == null,
                "second negative control did not clear MOVEC");
        HardwareDecodedEffectSites.Result withoutMovec = HardwareGhidraEffectSiteDecoder.decode(currentProgram);
        require(withoutMovec.incomplete(), "missing MOVEC must produce incomplete evidence");
        require(withoutMovec.sites().stream().anyMatch(s -> s.instructionPc() == 0x100 &&
                s.kind() == ghidrassist.hardware.HardwareResetEffectSites.Kind.MEMORY_STORE),
                "second negative lost STORE evidence");
        require(withoutMovec.sites().stream().noneMatch(s -> s.instructionPc() == 0x108),
                "cleared MOVEC was still reported as decoded");
        // Third negative: removing the remaining STORE must not leave a
        // cached source site after a fresh read-only Listing scan.
        var storePc = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(0x100);
        currentProgram.getListing().clearCodeUnits(storePc, storePc.add(7), false);
        require(currentProgram.getListing().getInstructionAt(storePc) == null,
                "third negative control did not clear STORE");
        HardwareDecodedEffectSites.Result withoutEffects = HardwareGhidraEffectSiteDecoder.decode(currentProgram);
        require(withoutEffects.incomplete(), "cleared STORE must keep inventory incomplete");
        require(withoutEffects.sites().isEmpty(),
                "stale STORE/MOVEC evidence survived clearing both positive instructions");
        // Recovery control: re-disassembly of the two source instructions must
        // restore both independent sites, but the still-undefined MOVEQ must
        // keep the overall inventory incomplete. No cached negative result.
        require(disassemble(storePc), "recovery STORE disassembly failed");
        require(disassemble(movecPc), "recovery MOVEC disassembly failed");
        HardwareDecodedEffectSites.Result recovered = HardwareGhidraEffectSiteDecoder.decode(currentProgram);
        require(recovered.incomplete(), "recovery must not hide undefined MOVEQ");
        require(recovered.sites().size() == 2 &&
                recovered.sites().stream().anyMatch(s -> s.instructionPc() == 0x100 &&
                    s.kind() == ghidrassist.hardware.HardwareResetEffectSites.Kind.MEMORY_STORE) &&
                recovered.sites().stream().anyMatch(s -> s.instructionPc() == 0x108 &&
                    s.kind() == ghidrassist.hardware.HardwareResetEffectSites.Kind.MOVEC_VBR),
                "recovery must independently rediscover STORE and MOVEC-to-VBR");
        require(recovered.sites().stream().noneMatch(s -> s.instructionPc() == 0x10c ||
                s.instructionPc() == 0x110), "recovery introduced false positive");
        // Full round-trip: restore the last undefined MOVEQ as well. A fresh
        // Listing scan must now become complete again, with precisely the same
        // two effect sites and no stale uncertainty from the negative phases.
        require(disassemble(negativePc), "full recovery MOVEQ disassembly failed");
        require(at(0x110, "MOVEQ") != null, "full recovery missing MOVEQ");
        HardwareDecodedEffectSites.Result completeAgain =
                HardwareGhidraEffectSiteDecoder.decode(currentProgram);
        require(!completeAgain.incomplete() && completeAgain.omitted() == 0,
                "full recovery must restore complete decoded coverage");
        require(completeAgain.sites().size() == 2 &&
                completeAgain.sites().stream().anyMatch(s -> s.instructionPc() == 0x100 &&
                    s.kind() == ghidrassist.hardware.HardwareResetEffectSites.Kind.MEMORY_STORE) &&
                completeAgain.sites().stream().anyMatch(s -> s.instructionPc() == 0x108 &&
                    s.kind() == ghidrassist.hardware.HardwareResetEffectSites.Kind.MOVEC_VBR) &&
                completeAgain.sites().stream().noneMatch(s -> s.instructionPc() == 0x10c ||
                    s.instructionPc() == 0x110),
                "full recovery changed independent source-site evidence");
        // Fourth negative: a raw program with no recognized function must not
        // be certified as having no STORE or MOVEC source sites.
        require(currentProgram.getFunctionManager().removeFunction(only.getEntryPoint()),
                "fourth negative failed to remove fixture function");
        HardwareDecodedEffectSites.Result noFunctions = HardwareGhidraEffectSiteDecoder.decode(currentProgram);
        require(noFunctions.incomplete() && noFunctions.sites().isEmpty() &&
                noFunctions.inspected()==0 && noFunctions.omitted()==0,
                "empty function inventory must remain UNKNOWN");
        println("GA18_DECODED_SITES_GHIDRA_PASS sites=2 positive=2 negative=4 recovery=2");
    }
}
