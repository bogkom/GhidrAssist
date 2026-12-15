package ghidrassist.hardware;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Program;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Read-only, source-provenanced Ghidra evidence for hypothetical internal MCU
 * registers. The same MC68332 candidate address may be shared by other CPU32
 * devices. All generated windows are configuration *sketches* grouped by Ghidra
 * function; they do not imply that those functions execute or execute in order.
 */
public final class HardwareInventoryService {
    public static final class Site {
        public final Address pc;
        public final long registerAddress;
        public final String register;
        public final String function;
        public final String asm;
        public final boolean write;
        public final Integer literal;
        private Site(Address pc,long address,String register,String function,
                String asm,boolean write,Integer literal){
            this.pc=pc;
            this.registerAddress=address;
            this.register=register;
            this.function=function;
            this.asm=asm;
            this.write=write;
            this.literal=literal;
        }
    }
    public static final class Report {
        public final String program,language,selection;
        public final int uniqueSites,functions;
        public final List<Site> sites;
        public final String markdown;
        public final String overviewMarkdown;
        public final String detailsMarkdown;
        public final String namePreviewCsv;
        public final String configurationEvidenceCsv;
        public final HardwareCsbarUnifiedReview.Review csbarReview;
        /** Non-owning exact Program/input revision receipt for GA-14 detachment. */
        private final HardwareAnalysisRevision.Binding analysisRevisionBinding;
        /** Deduplicated Listing + CFG/P-code source rows retained for GA-14 compare. */
        public final HardwareStartupEvidenceMerge.Report startupEvidence;
        /** False when CFG evidence was bounded/truncated or otherwise incomplete. */
        public final boolean cfgSourceComplete;
        public final long cfgSitesOmitted;
        /** Null on safe durable CFG restore: never reconstruct from Markdown. */
        public final HardwareResetIndirectVbrCorrelation.SourceInventory sourceInventory;
        /** Structured function-local CS evidence; never reconstructed from prose. */
        public final HardwareChipSelectSourceEvidence.Inventory chipSelectSourceInventory;
        public final List<HardwareFunctionNamingReview.Proposal> functionProposals;
        private Report(HardwareAnalysisRevision analysisRevision,
                String program,String language,String selection,List<Site> sites,
                String overviewMarkdown,String detailsMarkdown,String namePreviewCsv,
                String configurationEvidenceCsv,int functions,
                List<HardwareFunctionNamingReview.Proposal> functionProposals,
                HardwareCsbarUnifiedReview.Review csbarReview,
                HardwareResetIndirectVbrCorrelation.SourceInventory sourceInventory,
                HardwareStartupEvidenceMerge.Report startupEvidence,
                boolean cfgSourceComplete,long cfgSitesOmitted,
                HardwareChipSelectSourceEvidence.Inventory chipSelectSourceInventory){
            if(analysisRevision==null || cfgSitesOmitted<0)
                throw new IllegalArgumentException("Invalid analysis report revision/count");
            this.analysisRevisionBinding=analysisRevision.binding();
            this.sourceInventory=sourceInventory;
            this.startupEvidence=java.util.Objects.requireNonNull(startupEvidence);
            this.cfgSourceComplete=cfgSourceComplete;
            this.cfgSitesOmitted=cfgSitesOmitted;
            this.chipSelectSourceInventory=java.util.Objects.requireNonNull(
                chipSelectSourceInventory);
            this.program=program;
            this.language=language;
            this.selection=selection;
            this.uniqueSites=(int)sites.stream().filter(site->
                HardwareReportScope.isInitializationRegister(site.register)).count();
            this.sites=List.copyOf(sites);
            this.overviewMarkdown=overviewMarkdown;
            this.detailsMarkdown=detailsMarkdown;
            this.markdown=HardwareReportOverview.combine(overviewMarkdown,detailsMarkdown);
            this.namePreviewCsv=namePreviewCsv;
            this.configurationEvidenceCsv=configurationEvidenceCsv;
            this.functions=functions;
            this.functionProposals=List.copyOf(functionProposals);
            this.csbarReview=java.util.Objects.requireNonNull(csbarReview);
        }

        /** Package-only receipt check used by GA-14 snapshot publication. */
        boolean sourceRevisionSame(HardwareAnalysisRevision candidate) {
            return analysisRevisionBinding.same(candidate);
        }
    }

    private static String hex(long v,int n) {
        return ChipSelectModel.hex(v,n);
    }

    private static String mnemonic(Instruction insn){
        String name=insn.getMnemonicString().toUpperCase(Locale.ROOT);
        int dot=name.indexOf('.');
        return dot<0?name:name.substring(0,dot);
    }
    private static long referenceDestination(Instruction insn,int op){
        Object[] obj=insn.getOpObjects(op);
        if(obj==null)return -1;
        for(Object o:obj)if(o instanceof Address a)return a.getOffset();
        return -1;
    }
    private static Integer literalRegister(Instruction i,long target,int widthBits) {
        if(i.getNumOperands()<1 ||
                widthBits!=8 && widthBits!=16 && widthBits!=32)return null;
        int last=i.getNumOperands()-1;
        String dest=i.getDefaultOperandRepresentation(last);
        if(dest==null || dest.contains("#") || referenceDestination(i,last)!=target)
            return null;
        String suffix=switch(widthBits){
            case 8 -> ".B";
            case 16 -> ".W";
            case 32 -> ".L";
            default -> throw new AssertionError();
        };
        if(!i.getMnemonicString().toUpperCase(Locale.ROOT).endsWith(suffix))
            return null;
        if(i.getNumOperands()==1 && mnemonic(i).equals("CLR"))
            return 0;
        if(i.getNumOperands()==2 && mnemonic(i).equals("MOVE")){
            String source=i.getDefaultOperandRepresentation(0);
            Scalar s=i.getScalar(0);
            if(source!=null && source.trim().startsWith("#") && s!=null){
                long mask=widthBits==32?0xffffffffL:(1L<<widthBits)-1;
                return (int)(s.getUnsignedValue()&mask);
            }
        }
        return null;
    }
    private static int sourcedLiteralWidth(String register) {
        return switch(register){
            case "SIMCR","SYNCR","PICR","PITR" -> 16;
            case "SYPCR","PORTE0","PORTE1","DDRE","PEPAR",
                 "PORTF0","PORTF1","DDRF","PFPAR" -> 8;
            default -> 0;
        };
    }
    private static boolean knownWrite(Instruction i,long target){
        int last=i.getNumOperands()-1;
        if(last<0||referenceDestination(i,last)!=target)return false;
        return switch(mnemonic(i)){
            case "MOVE","MOVEA","CLR","ORI","ANDI","EORI",
                 "BSET","BCLR","ADD","ADDI","SUB","SUBI" -> true;
            default -> false;
        };
    }
    public Report scan(Program program,boolean concreteDevice,TaskMonitor monitor)
            throws CancelledException {
        if(program==null)throw new IllegalArgumentException("A loaded Ghidra program is required");
        return scan(program,concreteDevice,monitor,HardwareAnalysisRevision.capture(
            program,program.getModificationNumber(),
            program.getLanguageID().toString(),program.getExecutableSHA256(),
            concreteDevice));
    }

    public Report scan(Program program,boolean concreteDevice,TaskMonitor monitor,
            HardwareAnalysisRevision revision) throws CancelledException {
        if(program==null)throw new IllegalArgumentException("A loaded Ghidra program is required");
        if(revision==null)
            throw new IllegalArgumentException("Missing analysis revision");
        if(!revision.matches(program,program.getModificationNumber(),
                program.getLanguageID().toString(),program.getExecutableSHA256(),
                concreteDevice))
            throw new CancelledException();
        if(monitor==null)monitor=TaskMonitor.DUMMY;
        monitor.checkCancelled();
        // A complete CFG stage is saved BEFORE the reference-inventory stage.
        // If the user cancels the later stage, a same-revision retry can
        // reuse this exact conservative CFG evidence without recalculating it.
        HardwareFlowStageCache.Result flowStage=
            HardwareFlowStageCache.loadOrAnalyze(program,revision,monitor);
        monitor.checkCancelled();
        HardwareProfiles.Profile profile=HardwareProfiles.mc68332();
        var simPartition=HardwareSimEvidencePartitionAudit.inspect(concreteDevice?
            profile:HardwareProfiles.cpu32Family());
        var devicePartition=HardwareDeviceEvidencePartitionAudit.inspect(concreteDevice?
            profile:HardwareProfiles.cpu32Family());
        var simAuxGeometry=HardwareSimAuxGeometryEvidence.inspect(concreteDevice?
            profile:HardwareProfiles.cpu32Family());
        var tpuRamGeometry=HardwareTpuRamGeometryEvidence.inspect(concreteDevice?
            profile:HardwareProfiles.cpu32Family());
        var tpuGeometry=HardwareTpuGeometryEvidence.inspect(concreteDevice?
            profile:HardwareProfiles.cpu32Family());
        var qsmGeometry=HardwareQsmGeometryEvidence.inspect(concreteDevice?
            profile:HardwareProfiles.cpu32Family());
        Map<Long,HardwareProfiles.Register> byAddress=new LinkedHashMap<>();
        for(HardwareProfiles.Register r:profile.registers)
            for(int mm=0;mm<2;mm++)
                byAddress.put(profile.absoluteAddress(r,mm),r);
        Map<String,Site> found=new LinkedHashMap<>();
        for(Map.Entry<Long,HardwareProfiles.Register> record:byAddress.entrySet()){
            monitor.checkCancelled();
            Address dest=program.getAddressFactory().getDefaultAddressSpace()
                .getAddress(record.getKey());
            ReferenceIterator refs=program.getReferenceManager().getReferencesTo(dest);
            while(refs.hasNext()){
                monitor.checkCancelled();
                Reference ref=refs.next();
                Instruction i=program.getListing().getInstructionContaining(ref.getFromAddress());
                if(i==null)continue;
                Function f=program.getFunctionManager().getFunctionContaining(i.getAddress());
                String fn=f==null?"<unrecognized>":f.getName()+" @ "+f.getEntryPoint();
                boolean write=knownWrite(i,record.getKey());
                String key=i.getAddress()+"/"+record.getKey();
                Site current=new Site(i.getAddress(),record.getKey(),record.getValue().name,
                    fn,i.toString(),write,write?literalRegister(i,record.getKey(),record.getValue().widthBits):null);
                found.putIfAbsent(key,current);
            }
        }
        // For raw binary programs whose references have not been initialized:
        // supplement only direct absolute destination forms, not generic
        // constants that might accidentally equal internal-module addresses.
        InstructionIterator iterator=program.getListing().getInstructions(true);
        int scanned=0;
        StringBuilder vbrEvidence=new StringBuilder();
        int vbrCount=0;
        while(iterator.hasNext()){
            monitor.checkCancelled();
            Instruction i=iterator.next();scanned++;
            if(mnemonic(i).equals("MOVEC") &&
                    i.toString().toUpperCase(Locale.ROOT).contains("VBR")){
                Function f=program.getFunctionManager().getFunctionContaining(i.getAddress());
                vbrEvidence.append("- `").append(i.getAddress()).append("` `")
                    .append(i).append("` — ")
                    .append(f==null?"<unrecognized>":f.getName())
                    .append("; control register operation, VBR base UNKNOWN without flow analysis\n");
                vbrCount++;
            }
            int last=i.getNumOperands()-1;
            if(last<0)continue;
            long addr=referenceDestination(i,last);
            HardwareProfiles.Register reg=byAddress.get(addr);
            if(reg!=null && knownWrite(i,addr)) {
                String key=i.getAddress()+"/"+addr;
                if(!found.containsKey(key)) {
                    Function f=program.getFunctionManager()
                        .getFunctionContaining(i.getAddress());
                    String fn=f==null?"<unrecognized>":
                        f.getName()+" @ "+f.getEntryPoint();
                    found.put(key,new Site(i.getAddress(),addr,reg.name,fn,
                        i.toString(),true,literalRegister(i,addr,reg.widthBits)));
                }
            }
            // Raw binary fallback for the one focused read-only status source:
            // accept only an exact byte MOVE from an explicit absolute RSR
            // source operand. Do not treat arbitrary constants or wider reads
            // as device-status evidence.
            if(i.getNumOperands()>=2 && mnemonic(i).equals("MOVE") &&
                    i.getMnemonicString().toUpperCase(Locale.ROOT).endsWith(".B")) {
                long sourceAddress=referenceDestination(i,0);
                HardwareProfiles.Register source=byAddress.get(sourceAddress);
                if(source!=null &&
                        HardwareReportScope.isReadOnlyStatusRegister(source.name)) {
                    String key=i.getAddress()+"/"+sourceAddress;
                    if(!found.containsKey(key)) {
                        Function f=program.getFunctionManager()
                            .getFunctionContaining(i.getAddress());
                        String fn=f==null?"<unrecognized>":
                            f.getName()+" @ "+f.getEntryPoint();
                        found.put(key,new Site(i.getAddress(),sourceAddress,
                            source.name,fn,i.toString(),false,null));
                    }
                }
            }
        }
        List<Site> sites=new ArrayList<>(found.values());
        sites.sort(Comparator.comparing((Site s)->s.function)
            .thenComparing(s->s.pc).thenComparingLong(s->s.registerAddress));
        Map<String,List<Site>> grouped=new LinkedHashMap<>();
        // Keep the full register set for CS pin-state inference; display below
        // only the focused initialization sites and their parent functions.
        for(Site site:sites)
            grouped.computeIfAbsent(site.function,k->new ArrayList<>()).add(site);
        String choice=concreteDevice?"MC68332 (MANUALLY ASSUMED)":"CPU32 (MC68332-ADDRESS RECONNAISSANCE)";
        StringBuilder md=new StringBuilder();
        md.append("# Hardware Evidence — read-only\n\n")
          .append("- Program: `").append(program.getName()).append("`\n")
          .append("- Ghidra language: `").append(program.getLanguageID()).append("`\n")
          .append("- Selection: **").append(choice).append("**\n")
          .append("- Scanned Listing instructions: ").append(scanned).append("\n")
          .append("- Initialization-register reference sites shown: ")
            .append(sites.stream().filter(s->HardwareReportScope.isInitializationRegister(s.register)).count())
            .append("\n")
          .append("- Read-only status-register reference sites shown: ")
            .append(sites.stream().filter(s->
                HardwareReportScope.isReadOnlyStatusRegister(s.register)).count())
            .append("\n")
          .append("- Watchdog-service register write/reference sites shown: ")
            .append(sites.stream().filter(s->
                HardwareReportScope.isWatchdogServiceRegister(s.register)).count())
            .append("\n")
          .append("- Shared CSPAR pin-assignment source sites shown: ")
            .append(concreteDevice ? sites.stream().filter(s->
                HardwareReportScope.isChipSelectPinAssignmentRegister(
                    s.register)).count() : 0)
            .append("\n")
          .append("- MC68332 device evidence partition audit: ")
            .append(concreteDevice?
                devicePartition.rows().size()+" of "+devicePartition.rows().size()+
                " modeled register rows classified exactly once":
                "generic CPU32; MC68332 partition not applied")
            .append("\n")
          .append("- SIM evidence partition audit: ")
            .append(concreteDevice?
                simPartition.rows().size()+" of "+simPartition.rows().size()+
                " modeled SIM rows classified exactly once":
                "generic CPU32; MC68332 partition not applied")
            .append("\n")
          .append("- SIM auxiliary D-2 geometry-only reference sites shown: ")
            .append(sites.stream().filter(s->
                simAuxGeometry.row(s.register)!=null).count())
            .append("\n")
          .append("- TPURAM additional geometry-only reference sites shown: ")
            .append(sites.stream().filter(s->
                tpuRamGeometry.row(s.register)!=null &&
                !HardwareReportScope.isInitializationRegister(s.register)).count())
            .append("\n")
          .append("- TPU geometry-only reference sites shown: ")
            .append(sites.stream().filter(s->
                tpuGeometry.row(s.register)!=null).count())
            .append("\n")
          .append("- QSM geometry-only reference sites shown: ")
            .append(sites.stream().filter(s->
                qsmGeometry.row(s.register)!=null).count())
            .append("\n")
          .append("- Other MCU register references: ")
            .append(sites.stream().filter(s->
                !HardwareReportScope.isInitializationRegister(s.register) &&
                !HardwareReportScope.isReadOnlyStatusRegister(s.register) &&
                !HardwareReportScope.isWatchdogServiceRegister(s.register) &&
                !(concreteDevice &&
                    HardwareReportScope.isChipSelectPinAssignmentRegister(
                        s.register)) &&
                !(concreteDevice &&
                    HardwareReportScope.isGeometryOnlyPeripheralRegister(
                        s.register))).count())
            .append(" (retained internally; definitions available in Review / Apply)\n")
          .append("- Firmware origin: currently loaded Ghidra project, NOT a device readback\n")
          .append("- MCU identity, active MM map, reached branches, connected chips and memory wiring: **NOT VERIFIED**\n")
          .append("- Register address provenance: [MC68332 User's Manual](https://www.nxp.com/docs/en/user-guide/MC68332UM.pdf)\n\n");
        md.append(HardwareProfileAudit.inspect(concreteDevice ?
            profile : HardwareProfiles.cpu32Family()).markdown());
        // Include all modeled field-to-physical-page claims in the same
        // read-only Full Evidence / Markdown export / current-revision RAG.
        // A numeric claim alone does not authenticate a PDF or edition.
        md.append(HardwareBitfieldSourceLedger.inspect(concreteDevice ?
            profile : HardwareProfiles.cpu32Family()).markdown());
        md.append("## Initialization/memory-map evidence (SIMCR/MM, SYNCR, SYPCR, PICR/PITR, Port E/F, CSPAR, TRAMBAR, CSBAR, CSOR, VBR)\n\n")
          .append("With an explicitly selected MC68332 profile, CSPAR0/1 source sites are shown as raw shared 16-bit chip-select pin-assignment words. They are not bitfield-decoded here and do not establish active pin functions, physical CS assertion, bus wiring or one simultaneous chip-select state.\n\nMC68332 sourced bitfields are shown only for exact full-register immediate MOVEs: 16-bit SIMCR/SYNCR/PICR/PITR and 8-bit SYPCR/Port E/F registers. They are static candidate values, not proven execution, clock/watchdog/timer/interrupt operation, first accepted write, physical pin logic/direction, bus-control or IRQ/MODCLK assertion, ISR entry or latched MM state.\n\n");
        for(Map.Entry<String,List<Site>> group:grouped.entrySet()){
            monitor.checkCancelled();
            if(group.getValue().stream().noneMatch(site->
                    HardwareReportScope.isInitializationRegister(site.register) ||
                    "CSPAR0".equals(site.register) ||
                    "CSPAR1".equals(site.register)))
                continue;
            md.append("### ").append(group.getKey()).append("\n\n");
            // Different MM windows never form one combined state.
            for(int mm=0;mm<=1;mm++){
                List<HardwareStaticWordConsensus.Observation> localWrites=
                    new ArrayList<>();
                for(Site site:group.getValue()) {
                    HardwareProfiles.Register definition=profile.register(site.register);
                    if((site.registerAddress<0x800000L?0:1)==mm &&
                            definition!=null && definition.widthBits==16)
                        localWrites.add(new HardwareStaticWordConsensus.Observation(
                            site.register,site.write,site.literal));
                }
                var consensus=HardwareStaticWordConsensus.inspect(localWrites);
                // No source-PC last-write-wins: any conflicting or unknown
                // write excludes the register from a single-value sketch.
                Map<String,Integer> values=consensus.singleLiteralCandidates();
                boolean any=false,csSource=false;
                for(Site site:group.getValue()){
                    if((site.registerAddress<0x800000L?0:1)!=mm)continue;
                    // Recognize even CSPAR-only or conflicting CS sources.
                    // The table remains UNKNOWN where BAR/OR are missing.
                    csSource |= site.register.matches("CS(?:BAR|OR)(?:BT|10|[0-9])") ||
                        "CSPAR0".equals(site.register) ||
                        "CSPAR1".equals(site.register);
                    // CSPAR contributes to the same function-local conditional
                    // CS snapshot, but is exposed only for an explicitly selected
                    // MC68332 profile and remains a raw shared source word.
                    boolean csparSource=concreteDevice &&
                        HardwareReportScope.isChipSelectPinAssignmentRegister(
                            site.register);
                    if(!HardwareReportScope.isInitializationRegister(site.register) &&
                            !csparSource)
                        continue;
                    any=true;
                    md.append("- `").append(site.pc).append("` ")
                      .append(site.register).append(" `")
                      .append(hex(site.registerAddress,6)).append("` — ")
                      .append(site.write?"WRITE":"READ/REFERENCE")
                      .append("; ").append(site.literal==null?"value UNKNOWN":hex(site.literal,4))
                      .append("; `").append(site.asm).append("`");
                    if(csparSource)
                        md.append("; RAW CSPAR WORD ONLY; shared chip-select ")
                          .append("pin-assignment source; active pin function, ")
                          .append("physical assertion and wiring UNKNOWN");
                    // Decode only exact full-register immediate MOVEs whose
                    // literal was proven above. Partial/indirect/derived writes
                    // stay UNKNOWN. SYPCR and Port E/F are byte-wide; PICR/PITR
                    // are word-wide static interrupt/timer configuration candidates only.
                    int sourcedWidth=sourcedLiteralWidth(site.register);
                    String sourcedMove=sourcedWidth==8?"MOVE\\.B\\s+#.*":
                        sourcedWidth==16?"MOVE\\.W\\s+#.*":"";
                    if (concreteDevice && site.write && site.literal != null &&
                            sourcedWidth!=0 &&
                            site.asm.stripLeading().toUpperCase(Locale.ROOT)
                                .matches(sourcedMove)) {
                        md.append("; ")
                          .append(HardwareBitfieldDecoder.decode(
                              profile,site.register,site.literal,sourcedWidth).summary());
                    }
                    md.append("\n");
                }
                if(!any && !csSource)continue;
                md.append("\n**MM=").append(mm)
                    .append(" conditional candidate snapshot (NOT active state)**\n\n");
                md.append("- ").append(consensus.description()).append(". ")
                    .append("Alternative/unknown sites are excluded from any ")
                    .append("single-value CS table.\n\n");
                // Emit all 12 UNKNOWN/conditional rows even when every local
                // literal was excluded by conflicts, aliases or unknown writes.
                // Absence of a single-value snapshot is not absence of CS.
                if(concreteDevice && csSource){
                    md.append("**Per-select Chip Select table (conditional; function-local code sites)**\n\n");
                    md.append(ChipSelectTable.markdown(values, true));
                } else if(!concreteDevice) {
                    md.append(ChipSelectTable.markdown(values, false));
                }
                md.append("\n");
            }
        }
        long rsrReferences=sites.stream().filter(site->
            HardwareReportScope.isReadOnlyStatusRegister(site.register)).count();
        if(rsrReferences>0) {
            md.append("## Read-only reset-status address references (RSR)\n\n")
              .append("- **STATIC LISTING/XREF SOURCE REFERENCES ONLY**. ")
              .append("No live MCU register was read; the runtime RSR byte and ")
              .append("actual reset cause remain UNKNOWN. ");
            if(concreteDevice)
                md.append("For the explicitly selected MC68332 profile, RSR is ")
                  .append("READ_ONLY and writes have no effect; sourced field ")
                  .append("meanings are available through the dedicated RSR ")
                  .append("citation view, but no field value is inferred here.\n");
            else
                md.append("CPU32 survey mode does not promote this address match ")
                  .append("to MC68332 reset-status semantics.\n");
            for(Site site:sites) {
                if(!HardwareReportScope.isReadOnlyStatusRegister(site.register))
                    continue;
                md.append("- `").append(site.pc).append("` RSR `")
                  .append(hex(site.registerAddress,6)).append("` — ")
                  .append(site.write?"WRITE SOURCE":"READ/REFERENCE SOURCE");
                if(site.literal!=null)
                    md.append("; source literal ").append(hex(site.literal,2));
                md.append("; `").append(site.asm).append("`; ")
                  .append("runtime RSR byte UNKNOWN; no reset cause inferred");
                if(concreteDevice && site.write)
                    md.append("; selected MC68332 source definition: writes have no effect");
                md.append("\n");
            }
            md.append("\n");
        }
        List<HardwareWatchdogServiceEvidence.Write> swsrWrites=new ArrayList<>();
        for(Site site:sites) {
            if(!HardwareReportScope.isWatchdogServiceRegister(site.register))
                continue;
            swsrWrites.add(new HardwareWatchdogServiceEvidence.Write(
                site.function,site.pc.getOffset(),site.registerAddress,
                site.write?site.literal:null));
        }
        var swsrEvidence=HardwareWatchdogServiceEvidence.analyze(swsrWrites,concreteDevice);
        int swsrCfgMay=0,swsrCfgCycle=0,swsrCfgNoPath=0,swsrCfgUnknown=0;
        if(concreteDevice)for(var candidate:swsrEvidence.candidates()) {
            switch(HardwareWatchdogServiceEvidence.cfgPathEvidence(
                    candidate,flowStage.report().watchdogCfgRelations)) {
                case MAY_55_PRECEDE_AA -> swsrCfgMay++;
                case MAY_BOTH_DIRECTIONS_IN_CYCLE -> swsrCfgCycle++;
                case NO_55_TO_AA_PATH_IN_MODELED_CFG -> swsrCfgNoPath++;
                case UNKNOWN_CFG -> swsrCfgUnknown++;
            }
        }
        if(!swsrEvidence.writes().isEmpty()) {
            md.append("## Software-watchdog service source writes (SWSR)\n\n");
            if(concreteDevice) {
                md.append("- **STATIC SOURCE ORDER ONLY**. SWSR $55 -> $AA is the ")
                  .append("publisher-described MC68332 service sequence, but a candidate pair ")
                  .append("below proves neither execution nor control-flow feasibility, ")
                  .append("SWE=1, timing before timeout, successful watchdog service, ")
                  .append("watchdog reset avoidance, or hardware readback.\n")
                  .append("- SWSR source writes: ").append(swsrEvidence.writes().size())
                  .append("; literal $55: ").append(swsrEvidence.known55())
                  .append("; literal $AA: ").append(swsrEvidence.knownAa())
                  .append("; other/UNKNOWN: ").append(swsrEvidence.otherOrUnknown())
                  .append("; same-function adjacent-write 55-AA candidates: ")
                  .append(swsrEvidence.candidates().size())
                  .append("; bounded CFG MAY 55->AA: ").append(swsrCfgMay)
                  .append("; MAY cycle: ").append(swsrCfgCycle)
                  .append("; no modeled 55->AA path: ").append(swsrCfgNoPath)
                  .append("; CFG UNKNOWN: ").append(swsrCfgUnknown)
                  .append("; functions with bounded/invalid watchdog CFG: ")
                  .append(flowStage.report().watchdogCfgLimitedFunctions)
                  .append(".\n");
            } else {
                md.append("- **GENERIC CPU32 ADDRESS SURVEY ONLY**. SWSR is only an ")
                  .append("MC68332-address hypothesis here; source literals are retained ")
                  .append("without applying MC68332 $55/$AA watchdog-service semantics.\n")
                  .append("- SWSR-address source sites: ")
                  .append(swsrEvidence.writes().size()).append(".\n");
            }
            for(Site site:sites) {
                if(!HardwareReportScope.isWatchdogServiceRegister(site.register))
                    continue;
                md.append("- `").append(site.pc).append("` SWSR `")
                  .append(hex(site.registerAddress,6)).append("` — ")
                  .append(site.write?"WRITE SOURCE":"READ/REFERENCE SOURCE");
                if(site.literal!=null)
                    md.append("; source literal ").append(hex(site.literal,2));
                else
                    md.append("; source literal UNKNOWN");
                md.append("; `").append(site.asm).append("`");
                var pair=concreteDevice?
                    swsrEvidence.endingAt(site.pc.getOffset()):null;
                if(pair!=null) {
                    var cfgPath=HardwareWatchdogServiceEvidence.cfgPathEvidence(
                        pair,flowStage.report().watchdogCfgRelations);
                    md.append("; STATIC 55-AA SOURCE-ORDER CANDIDATE after PC ")
                      .append(String.format(Locale.ROOT,"0x%08X",
                          pair.first().pc()))
                      .append("; bounded CFG=")
                      .append(cfgPath)
                      .append("; arbitrary non-SWSR instructions may lie between; ")
                      .append("CFG reachability is only MAY/static and no ")
                      .append("execution/timing/success is inferred");
                }
                md.append("\n");
            }
            md.append("\n");
        }
        if(concreteDevice) {
            md.append("## MC68332 device evidence partition integrity\n\n")
              .append("- Modeled register rows: ").append(devicePartition.rows().size())
              .append("; initialization: ")
              .append(devicePartition.count(
                  HardwareDeviceEvidencePartitionAudit.Category.INITIALIZATION))
              .append("; read-only status: ")
              .append(devicePartition.count(
                  HardwareDeviceEvidencePartitionAudit.Category.READ_ONLY_STATUS))
              .append("; watchdog service: ")
              .append(devicePartition.count(
                  HardwareDeviceEvidencePartitionAudit.Category.WATCHDOG_SERVICE))
              .append("; CSPAR pin-assignment: ")
              .append(devicePartition.count(
                  HardwareDeviceEvidencePartitionAudit.Category.CHIP_SELECT_PIN_ASSIGNMENT))
              .append("; geometry-only: ")
              .append(devicePartition.count(
                  HardwareDeviceEvidencePartitionAudit.Category.GEOMETRY_ONLY))
              .append(".\n")
              .append("- **SOURCE/PRESENTATION PARTITION ONLY**. This 237-row ")
              .append("completeness check does not prove execution, register values, ")
              .append("active MM, chip-select assertion, peripheral state, pin state, ")
              .append("watchdog service or live hardware behavior.\n\n");
        }
        if(concreteDevice) {
            md.append("## SIM evidence partition integrity\n\n")
              .append("- Modeled SIM rows: ").append(simPartition.rows().size())
              .append("; initialization: ")
              .append(simPartition.count(
                  HardwareSimEvidencePartitionAudit.Category.INITIALIZATION))
              .append("; read-only status: ")
              .append(simPartition.count(
                  HardwareSimEvidencePartitionAudit.Category.READ_ONLY_STATUS))
              .append("; watchdog service: ")
              .append(simPartition.count(
                  HardwareSimEvidencePartitionAudit.Category.WATCHDOG_SERVICE))
              .append("; CSPAR pin-assignment: ")
              .append(simPartition.count(
                  HardwareSimEvidencePartitionAudit.Category.CHIP_SELECT_PIN_ASSIGNMENT))
              .append("; geometry-only: ")
              .append(simPartition.count(
                  HardwareSimEvidencePartitionAudit.Category.GEOMETRY_ONLY))
              .append(".\n")
              .append("- **SOURCE/PRESENTATION PARTITION ONLY**. This completeness ")
              .append("check proves only that every modeled SIM row has exactly one ")
              .append("reporting class; it does not prove execution, register values, ")
              .append("active MM, chip-select assertion, pin state, watchdog service ")
              .append("or live hardware state.\n\n");
        }
        List<Site> simAuxSites=sites.stream().filter(s->
            simAuxGeometry.row(s.register)!=null).toList();
        if(!simAuxSites.isEmpty()) {
            md.append("## SIM auxiliary Table D-2 geometry source references\n\n")
              .append("- **GEOMETRY ONLY, EXPLICIT MC68332 PROFILE**. ")
              .append("Table D-2 address/width/access provenance is independently ")
              .append("checked in publisher-SHA CI. These rows do not decode ")
              .append("test/control semantics, establish reset values, prove ")
              .append("instruction execution or expose live SIM/test state.\n")
              .append("- Matched firmware reference sites: ").append(simAuxSites.size())
              .append("; canonical profile rows available: ")
              .append(simAuxGeometry.rows().size()).append(" of ")
              .append(HardwareSimAuxGeometryEvidence.EXPECTED_ROWS).append(".\n");
            for(Site site:simAuxSites) {
                var row=simAuxGeometry.row(site.register);
                md.append("- `").append(site.pc).append("` ")
                  .append(site.register).append(" `")
                  .append(hex(site.registerAddress,6)).append("` — ")
                  .append(site.write?"WRITE SOURCE":"READ/REFERENCE SOURCE")
                  .append("; width ").append(row.widthBits())
                  .append("; access ").append(row.access())
                  .append("; source ").append(row.sourcePage())
                  .append("; `").append(site.asm).append("`; ")
                  .append("GEOMETRY ONLY; register value, test/control meaning ")
                  .append("and runtime SIM state UNKNOWN\n");
            }
            md.append("\n");
        }
        List<Site> tpuRamSites=sites.stream().filter(s->
            tpuRamGeometry.row(s.register)!=null).toList();
        if(!tpuRamSites.isEmpty()) {
            md.append("## TPURAM control-register geometry source references\n\n")
              .append("- **GEOMETRY ONLY, EXPLICIT MC68332 PROFILE**. ")
              .append("Table D-3 source geometry is independently checked in ")
              .append("publisher-SHA CI. These rows do not authenticate a local PDF, ")
              .append("decode TRAMMCR/TRAMTST/TRAMBAR fields, establish TPURAM base/test ")
              .append("state, prove instruction execution or expose live TPURAM contents.\n")
              .append("- Matched firmware reference sites: ").append(tpuRamSites.size())
              .append("; canonical profile rows available: ")
              .append(tpuRamGeometry.rows().size()).append(" of ")
              .append(HardwareTpuRamGeometryEvidence.EXPECTED_ROWS).append(".\n");
            for(Site site:tpuRamSites) {
                var row=tpuRamGeometry.row(site.register);
                md.append("- `").append(site.pc).append("` ")
                  .append(site.register).append(" `")
                  .append(hex(site.registerAddress,6)).append("` — ")
                  .append(site.write?"WRITE SOURCE":"READ/REFERENCE SOURCE")
                  .append("; width ").append(row.widthBits())
                  .append("; access ").append(row.access())
                  .append("; source ").append(row.sourcePage())
                  .append("; `").append(site.asm).append("`; ")
                  .append("GEOMETRY ONLY; register value, active TPURAM base/test mode, ")
                  .append("RAM contents and runtime TPURAM state UNKNOWN\n");
            }
            md.append("\n");
        }
        List<Site> tpuSites=sites.stream().filter(s->
            tpuGeometry.row(s.register)!=null).toList();
        if(!tpuSites.isEmpty()) {
            md.append("## TPU register/parameter geometry source references\n\n")
              .append("- **GEOMETRY ONLY, EXPLICIT MC68332 PROFILE**. ")
              .append("Table D-5/D-6 source geometry is independently checked in ")
              .append("publisher-SHA CI. These rows do not authenticate a local PDF, ")
              .append("decode TPU fields, establish parameter contents/channel functions, ")
              .append("prove instruction execution or expose live TPU state.\n")
              .append("- Matched firmware reference sites: ").append(tpuSites.size())
              .append("; canonical profile rows available: ")
              .append(tpuGeometry.rows().size()).append(" of ")
              .append(HardwareTpuGeometryEvidence.EXPECTED_ROWS).append(".\n");
            for(Site site:tpuSites) {
                var row=tpuGeometry.row(site.register);
                md.append("- `").append(site.pc).append("` ")
                  .append(site.register).append(" `")
                  .append(hex(site.registerAddress,6)).append("` — ")
                  .append(site.write?"WRITE SOURCE":"READ/REFERENCE SOURCE")
                  .append("; width ").append(row.widthBits())
                  .append("; access ").append(row.access())
                  .append("; source ").append(row.sourcePage())
                  .append("; `").append(site.asm).append("`; ")
                  .append("GEOMETRY ONLY; register value, parameter content, ")
                  .append("channel behavior and runtime TPU state UNKNOWN\n");
            }
            md.append("\n");
        }
        List<Site> qsmSites=sites.stream().filter(s->
            qsmGeometry.row(s.register)!=null).toList();
        if(!qsmSites.isEmpty()) {
            md.append("## QSM register/queue geometry source references\n\n")
              .append("- **GEOMETRY ONLY, EXPLICIT MC68332 PROFILE**. ")
              .append("Table D-4 source geometry is independently checked in ")
              .append("publisher-SHA CI. These rows do not authenticate a local PDF, ")
              .append("decode SCI/QSPI fields, establish queue contents or serial activity, ")
              .append("prove instruction execution or expose live QSM state.\n")
              .append("- Matched firmware reference sites: ").append(qsmSites.size())
              .append("; canonical profile rows available: ")
              .append(qsmGeometry.rows().size()).append(" of ")
              .append(HardwareQsmGeometryEvidence.EXPECTED_ROWS).append(".\n");
            for(Site site:qsmSites) {
                var row=qsmGeometry.row(site.register);
                md.append("- `").append(site.pc).append("` ")
                  .append(site.register).append(" `")
                  .append(hex(site.registerAddress,6)).append("` — ")
                  .append(site.write?"WRITE SOURCE":"READ/REFERENCE SOURCE")
                  .append("; width ").append(row.widthBits())
                  .append("; access ").append(row.access())
                  .append("; source ").append(row.sourcePage())
                  .append("; `").append(site.asm).append("`; ")
                  .append("GEOMETRY ONLY; register value, queue content, ")
                  .append("SCI/QSPI behavior and runtime QSM state UNKNOWN\n");
            }
            md.append("\n");
        }
        md.append("## VBR control register evidence (not memory-mapped SIM)\n\n")
          .append("- Candidate MOVEC VBR instructions: ").append(vbrCount).append("\n")
          .append(vbrEvidence).append("\n");
        md.append("## Important limitations\n\n")
          .append("1. Site order is address order, **not a proven execution trace**. Last-write-wins cannot be assumed across branches/calls.\n")
          .append("2. The direct Listing table above does not itself propagate values. Separate bounded CFG/P-code and interprocedural analyses recover some register-pointer, indirect-STORE and CALL provenance, but unknown aliases, loops, truncated graphs and unresolved flows remain UNKNOWN; missing recovered evidence is not proof of no write.\n")
          .append("3. CSBAR gives only a *potential* window. CSOR, CSPAR, MM, CPU function codes, exception/boot state, bus wiring and external device presence remain separate requirements.\n")
          .append("4. VBR is a CPU control register; read separate VBR analysis. A register address match is not proof of a particular physical MCU.\n")
          .append("5. This report is usable as RAG context with uncertainty preserved; do not automatically rename functions, set memory blocks or program any u-Link NT address from it.\n");
        Map<Long,String> registerNames=new LinkedHashMap<>();
        Map<Long,String> existingLabels=new LinkedHashMap<>();
        Map<Long,Integer> evidenceCounts=new LinkedHashMap<>();
        for(Site site:sites) {
            registerNames.putIfAbsent(site.registerAddress,site.register);
            evidenceCounts.merge(site.registerAddress,1,Integer::sum);
        }
        for(long address:registerNames.keySet()) {
            monitor.checkCancelled();
            Address pointer=program.getAddressFactory().getDefaultAddressSpace()
                .getAddress(address);
            Symbol existing=program.getSymbolTable().getPrimarySymbol(pointer);
            existingLabels.put(address,existing==null?"":existing.getName());
        }
        Set<String> reserved=new HashSet<>();
        // Global collision detection: a candidate label must not already
        // exist elsewhere in the program's symbol table.
        SymbolIterator symbols=program.getSymbolTable().getAllSymbols(true);
        while(symbols.hasNext()){
            monitor.checkCancelled();
            Symbol sym=symbols.next();
            if(sym!=null && sym.getName()!=null)reserved.add(sym.getName());
        }
        String csv=HardwareNamingReview.toCsv(
            HardwareNamingReview.propose(concreteDevice,"MC68332",
                registerNames,existingLabels,evidenceCounts,reserved));
        // Function roles require separate, direct WRITE evidence across
        // multiple distinct register names. Existing user names are preserved.
        // Proposals share the seven-column register CSV and remain review-only.
        List<HardwareFunctionNamingReview.Observation> functionWrites=new ArrayList<>();
        for(Site site:sites) {
            if(!site.write ||
                    HardwareReportScope.isWatchdogServiceRegister(site.register) ||
                    HardwareReportScope.isGeometryOnlyPeripheralRegister(site.register))
                continue;
            Function function=program.getFunctionManager().getFunctionContaining(site.pc);
            if(function==null)continue;
            functionWrites.add(new HardwareFunctionNamingReview.Observation(
                function.getEntryPoint().getOffset(),function.getName(),
                site.pc.getOffset(),site.register,true));
        }
        List<HardwareFunctionNamingReview.Proposal> functionProposals =
            HardwareFunctionNamingReview.propose(concreteDevice,functionWrites,reserved);
        csv+=HardwareFunctionNamingReview.toCsvRows(functionProposals);
        md.append("\n## Naming review\n\n")
          .append("Naming is preview-only, exported as separate CSV. ")
          .append("Generic CPU32 mode deliberately emits no device-specific proposed names. ")
          .append("A manually selected MCU is still unverified: review before any future application.\n")
          .append("Candidate function roles: ").append(functionProposals.size())
          .append(" (direct multi-register write evidence only; no renaming performed).\n")
          .append("Function rows in the same CSV have register column FUNCTION_ROLE; ")
          .append("unknown/indirect-only roles and runtime reachability remain unresolved.\n");
        // The completed CFG stage came from the matching program revision;
        // never treat this as a successful partial CFG resume.
        md.append("\n\n- CFG/P-code completed-stage checkpoint: ")
            .append(flowStage.reused()?"REUSED same revision":"COMPUTED for this revision")
            .append("; no cross-session resume or runtime execution asserted.\n\n")
            .append(flowStage.report().markdown);
        int initializationFunctions=(int)grouped.values().stream().filter(group->
            group.stream().anyMatch(site->
                HardwareReportScope.isInitializationRegister(site.register))).count();
        List<HardwareReportOverview.Site> overviewSites=new ArrayList<>();
        for(Site site:sites)
            overviewSites.add(new HardwareReportOverview.Site(
                site.register,site.write,site.literal!=null));
        String overview=HardwareReportOverview.render(concreteDevice,scanned,
            initializationFunctions,vbrCount,flowStage.report().unresolved,
            flowStage.report().limited,overviewSites);
        csv+=HardwarePointerRoleReview.csvRows(flowStage.report().pointerRoles);
        // One source PC can be observed in both Listing/XREF and CFG/P-code.
        // The reconciler counts it only once and refuses to combine
        // contradictory widths/words into a confident literal.
        List<HardwareStartupEvidenceMerge.Observation> sources=new ArrayList<>();
        for(Site site:sites){
            monitor.checkCancelled();
            if(HardwareReportScope.isWatchdogServiceRegister(site.register) ||
                    HardwareReportScope.isGeometryOnlyPeripheralRegister(site.register))
                continue; // protocol/geometry evidence is not startup configuration
            Function f=program.getFunctionManager().getFunctionContaining(site.pc);
            if(f==null)continue; // UNKNOWN owning function: do not invent call ancestry
            Instruction instruction=program.getListing().getInstructionAt(site.pc);
            String mnemonic=instruction==null?"":instruction.getMnemonicString()
                .toUpperCase(Locale.ROOT);
            int width=mnemonic.endsWith(".W")?16:
                mnemonic.endsWith(".B")?8:mnemonic.endsWith(".L")?32:0;
            sources.add(new HardwareStartupEvidenceMerge.Observation(
                f.getEntryPoint().getOffset(),site.pc.getOffset(),
                site.registerAddress,site.register,
                HardwareStartupEvidenceMerge.Source.LISTING_REFERENCE,
                site.write,width,site.literal,false));
        }
        for(HardwareCfgWriteAudit.Site s:flowStage.report().rawCfgMmioSites){
            monitor.checkCancelled();
            if(HardwareReportScope.isWatchdogServiceRegister(s.register()) ||
                    HardwareReportScope.isGeometryOnlyPeripheralRegister(s.register()))
                continue; // keep protocol/geometry evidence out of startup configuration
            HardwareProfiles.Register definition=profile.register(s.register());
            Integer fullRegisterLiteral=definition!=null &&
                    definition.widthBits==s.widthBits()?s.literal():null;
            sources.add(new HardwareStartupEvidenceMerge.Observation(
                s.function(),s.pc(),s.address(),s.register(),
                HardwareStartupEvidenceMerge.Source.CFG_PCODE,
                true,s.widthBits(),fullRegisterLiteral,
                s.unknownCall() || s.unknownStore() || s.functionIncomplete()));
        }
        var merged=HardwareStartupEvidenceMerge.reconcile(sources);
        md.append("\n\n").append(merged.markdown(concreteDevice));
        overview=HardwareReportOverview.withUnifiedSources(overview,merged);
        List<HardwareStartupConfig.Site> startupSites=new ArrayList<>();
        for(var item:merged.rows())
            startupSites.add(item.forStartup(
                merged.functionsWithUnknownAlias().contains(item.function())));
        var startup=HardwareStartupConfig.analyze(concreteDevice,
            flowStage.report().resetCandidateRecognized,
            flowStage.report().resetCandidateFunctions,
            flowStage.report().resetGraphIncomplete,startupSites);
        md.append("\n\n").append(startup.markdown());
        var guardedCsbar=HardwareCsbarUnifiedReview.inspect(concreteDevice,merged,
            flowStage.report().cfgReviewComplete);
        md.append("\n\n## Review / Apply source-safety gate\n\n- ")
            .append(guardedCsbar.summary()).append("\n");
        // Listing/XREF and reconciliation continue after the completed CFG
        // stage. A concurrent Program edit in that interval must not let a
        // mixed-revision inventory escape merely because the CFG checkpoint
        // itself was revision-safe.
        monitor.checkCancelled();
        if(!revision.matches(program,program.getModificationNumber(),
                program.getLanguageID().toString(),program.getExecutableSHA256(),
                concreteDevice))
            throw new CancelledException();
        return new Report(revision,program.getName(),program.getLanguageID().toString(),choice,sites,
            overview,md.toString(),csv,
            HardwareConfigurationEvidenceCsv.withUnifiedSources(
                flowStage.report().configurationEvidenceCsv,merged,concreteDevice),
            initializationFunctions,functionProposals,guardedCsbar,
            flowStage.report().sourceInventory,merged,
            flowStage.report().cfgReviewComplete,
            flowStage.report().cfgSitesOmitted,
            flowStage.report().chipSelectSourceInventory);
    }
}
