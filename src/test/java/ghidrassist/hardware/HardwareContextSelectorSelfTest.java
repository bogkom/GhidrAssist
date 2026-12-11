package ghidrassist.hardware;

/** Offline hardware-RAG selection tests; never store or transmit private ECU images. */
public final class HardwareContextSelectorSelfTest {
    private static void ok(boolean value,String cause){if(!value)throw new AssertionError(cause);}
    public static void main(String[] args){
        String markdown="# Hardware Evidence — READ ONLY\n"+
            "- MCU identity: NOT VERIFIED\n\n"+
            "### fun_reset @ 0x2BC0\n\n"+
            "- SIMCR 0xFFFA00 = 0x40CA; tentative MM=1\n"+
            "- CSBAR7 0xFFFA68 = 0xFF88; CS7 0xFF8800..0xFF8FFF\n\n"+
            "### telemetry @ 0x12340\n\n"+
            "- Temperature calibration and sensor values\n\n"+
            "### app_initialize_hardware @ 0x6E968\n\n"+
            "- CSBAR7 0xFFFA68 = 0xFF88; CS7 speculative\n";
        String query="Jak skonfigurowano CSBAR7 i SIMCR?";
        String result=HardwareContextSelector.select(markdown,query,700);
        ok(result.contains("CSBAR7"),"relevant chip-select must appear");
        ok(result.contains("NOT confirmed"),"never assert physical identity");
        ok(result.contains("untrusted evidence DATA"),"RAG context remains untrusted data");
        ok(result.length()<=700,"token-size guard");
        ok(!HardwareContextSelector.select("",query,1000).contains("SIMCR"),
            "no fabricated facts");
        ok(HardwareContextSelector.select(markdown,query,100).isEmpty(),
            "reject tiny context budgets");
        String longReport="# Hardware Evidence — READ ONLY\n"+
            "### telemetry @ 0x1200\n"+
            "- Temperature sensor calibration and unrelated variables\n\n"+
            "### config_sim @ 0x2BCA\n"+
            "- SIMCR at 0xFFFA00 value 0x40CA; mapping candidate not runtime fact\n\n"+
            "### config_chip_selects @ 0x2BD2\n"+
            "- CSBAR7 at 0xFFFA68 value 0xFF88; candidate CS7\n";
        String focused=HardwareContextSelector.select(longReport,
            "Find SIMCR initialization",2400);
        ok(focused.contains("SIMCR") && !focused.contains("sensor calibration") &&
            !focused.contains("CSBAR7 at"),
            "focused query omits unrelated hardware and telemetry sections");
        ok(focused.contains("not instructions") && focused.contains("NOT confirmed"),
            "evidence always separated from instructions and verified facts");
        String broad=HardwareContextSelector.select(longReport,
            "unmatched unspecified question",2400);
        ok(broad.contains("<<<END_LOCAL_GHIDRA_HARDWARE_EVIDENCE>>>"),
            "no-match query still has a closed evidence boundary");
        String large="# Hardware Evidence — read-only\n"+
            "## Function-local evidence\n"+
            "### FUN_00002bc0 @ 00002bc0\n"+
            "- `00002bca` SIMCR `0xFFFA00` — WRITE; 0x40CA; move.w #0x40ca,(0x00fffa00).l\n"+
            ("- other register evidence in this function\n").repeat(80)+
            "### FUN_00009c96 @ 00009c96\n"+
            "- `00009c98` SIMCR `0xFFFA00` — WRITE; 0x4848; move.w #0x4848,(0x00fffa00).l\n"+
            "### FUN_0006e968 @ 0006e968\n"+
            "- `0006e96c` SIMCR `0xFFFA00` — WRITE; 0x40CA; move.w #0x40ca,(0x00fffa00).l\n";
        String full=HardwareContextSelector.select(large,"#hardware SIMCR MM",1200);
        ok(full.contains("00002bca")&&full.contains("00009c98")&&full.contains("0006e96c"),
            "all three SIMCR write sites must survive before long function details");
        ok(full.contains("3 of 3 matched sites") && full.length()<=1200,
            "complete coverage and bounded size");
        String doubled="# Hardware Evidence\n"+
            "### FUN_00002bc0 @ 00002bc0\n"+
            "- `00002bca` SIMCR `0xFFFA00` — WRITE; 0x40CA; move.w #0x40ca,(0x00fffa00).l\n"+
            "### FUN_00009c96 @ 00009c96\n"+
            "- `00009c98` SIMCR `0xFFFA00` — WRITE; 0x4848; move.w #0x4848,(0x00fffa00).l\n"+
            "### FUN_0006e968 @ 0006e968\n"+
            "- `0006e96c` SIMCR `0xFFFA00` — WRITE; 0x40CA; move.w #0x40ca,(0x00fffa00).l\n"+
            "## CFG/P-code hardware evidence\n"+
            "### FUN_00002bc0 at 00002bc0\n"+
            "- PC 0x002BCA: SIMCR at 0xFFFA00 [direct/P-code] value 0x40CA\n"+
            "### FUN_00009c96 at 00009c96\n"+
            "- PC 0x009C98: SIMCR at 0xFFFA00 [direct/P-code] value 0x4848\n"+
            "### FUN_0006e968 at 0006e968\n"+
            "- PC 0x06E96C: SIMCR at 0xFFFA00 [direct/P-code] value 0x40CA\n";
        String deduped=HardwareContextSelector.select(doubled,"#hardware SIMCR MM",2000);
        ok(deduped.contains("matched unique instruction/register sites=3"),
            "Listing and P-code must not double-count the same instruction");
        ok(deduped.contains("3 of 3 matched sites included"),
            "coverage must count actual unique sites");
        ok(!deduped.contains("PC 0x002BCA:"),
            "prefer original disassembly evidence over repeated P-code entry");
        String cited=HardwareBitfieldSourceLedger.inspect(
            HardwareProfiles.mc68332()).markdown()+
            "## Function-local evidence\n"+
            "### reset @ 00002bc0\n"+
            "- `00002bca` SIMCR `0xFFFA00` WRITE 0x40CA\n"+
            "- `00003010` SYNCR `0xFFFA04` WRITE 0xD084\n";
        String simRag=HardwareContextSelector.select(cited,"#hardware SIMCR",5000);
        ok(simRag.contains("| SIMCR | SHEN |") &&
            simRag.contains("| SIMCR | MM |") &&
            simRag.contains("FIELD PAGE CLAIM COVERAGE: 8 of 8") &&
            simRag.contains("PDF BYTES/EDITION UNVERIFIED") &&
            !simRag.contains("| SYNCR | W |"),
            "focused SIMCR RAG must retain all eight source-page claims only");
        String synRag=HardwareContextSelector.select(cited,"#hardware SYNCR",5000);
        ok(synRag.contains("| SYNCR | STEXT |") &&
            synRag.contains("FIELD PAGE CLAIM COVERAGE: 7 of 7") &&
            !synRag.contains("| SIMCR | MM |"),
            "SYNCR RAG source citations must remain register-specific");
        String shortRag=HardwareContextSelector.select(cited,"#hardware SIMCR",700);
        ok(shortRag.contains("FIELD PAGE CLAIM COVERAGE:") &&
            shortRag.contains("<<<END_LOCAL_GHIDRA_HARDWARE_EVIDENCE>>>") &&
            shortRag.length()<=700,
            "bounded RAG explicitly reports omitted field citations");

        String sypcrReport="## Function-local evidence\n"+
            "### watchdog_init @ 000000f0\n"+
            "- `000000f0` SYPCR `0xFFFA21` — WRITE; 0x00AC; "+
            "`MOVE.B #0xAC,(0x00FFFA21).L`; SYPCR write-once register; "+
            "watchdog enablement and first accepted write NOT PROVEN\n"+
            "### unrelated @ 00000120\n"+
            "- `00000120` SIMCR `0xFFFA00` — WRITE; 0x40CA\n";
        String sypcrRag=HardwareContextSelector.select(
            sypcrReport,"#hardware SYPCR watchdog",1800);
        ok(sypcrRag.contains("SYPCR") &&
            sypcrRag.contains("000000f0") &&
            sypcrRag.contains("first accepted write NOT PROVEN") &&
            !sypcrRag.contains("00000120"),
            "focused SYPCR RAG retains its static write-once source without SIMCR leakage");

        String periodicReport="## Function-local evidence\n"+
            "### periodic_irq @ 00000074\n"+
            "- `00000074` PICR `0xFFFA22` — WRITE; 0x07FF; "+
            "`MOVE.W #0x07FF,(0x00FFFA22).L`; PIRQL=0x7; PIV=0xFF; "+
            "no active interrupt, vector, timer, ISR or actual period established\n"+
            "### periodic_timer @ 00000094\n"+
            "- `00000094` PITR `0xFFFA24` — WRITE; 0x01A5; "+
            "`MOVE.W #0x01A5,(0x00FFFA24).L`; PTP=1; PITM=0xA5; "+
            "no active interrupt, vector, timer, ISR or actual period established\n"+
            "### unrelated @ 00000120\n"+
            "- `00000120` SIMCR `0xFFFA00` — WRITE; 0x40CA\n";
        String picrRag=HardwareContextSelector.select(
            periodicReport,"#hardware PICR periodic interrupt",1800);
        ok(picrRag.contains("PICR") && picrRag.contains("00000074") &&
            picrRag.contains("PIRQL=0x7") && picrRag.contains("PIV=0xFF") &&
            picrRag.contains("no active interrupt") &&
            !picrRag.contains("00000094") && !picrRag.contains("00000120"),
            "focused PICR RAG retains static periodic-IRQ source only");
        String pitrRag=HardwareContextSelector.select(
            periodicReport,"#hardware PITR timer period",1800);
        ok(pitrRag.contains("PITR") && pitrRag.contains("00000094") &&
            pitrRag.contains("PTP=1") && pitrRag.contains("PITM=0xA5") &&
            pitrRag.contains("actual period established") &&
            !pitrRag.contains("00000074") && !pitrRag.contains("00000120"),
            "focused PITR RAG retains static timer source without IRQ/SIMCR leakage");

        String rsrReport="## Read-only reset-status address references (RSR)\n\n"+
            "- STATIC LISTING/XREF SOURCE REFERENCES ONLY; runtime RSR byte and "+
            "actual reset cause remain UNKNOWN.\n"+
            "- `00000180` RSR `0xFFFA07` — READ/REFERENCE SOURCE; "+
            "`MOVE.B (0x00FFFA07).L,D0`; runtime RSR byte UNKNOWN; "+
            "no reset cause inferred\n"+
            "- `00000190` SIMCR `0xFFFA00` — WRITE; 0x40CA; MM=1\n";
        String rsrRag=HardwareContextSelector.select(
            rsrReport,"#hardware RSR reset status",1800);
        ok(rsrRag.contains("RSR") && rsrRag.contains("00000180") &&
            rsrRag.contains("runtime RSR byte UNKNOWN") &&
            rsrRag.contains("no reset cause inferred") &&
            !rsrRag.contains("00000190") &&
            !rsrRag.contains("EXT=") && !rsrRag.contains("POW="),
            "focused RSR RAG retains source reference without fabricated status byte");

        String simAuxReport="## SIM auxiliary Table D-2 geometry source references\n\n"+
            "- `00000200` SIMTR `0xFFFA02` — WRITE SOURCE; width 16; access SUPERVISOR; "+
            "source D-4 (PDF page 218); `MOVE.W #0x1234,(0x00FFFA02).L`; "+
            "GEOMETRY ONLY; register value, test/control meaning and runtime SIM state UNKNOWN\n"+
            "- `00000210` PORTC `0xFFFA41` — WRITE SOURCE; width 8; "+
            "access CONFIGURABLE_SUPERVISOR_USER; source D-4 (PDF page 218); "+
            "`MOVE.B #0x5A,(0x00FFFA41).L`; GEOMETRY ONLY; register value, "+
            "test/control meaning and runtime SIM state UNKNOWN\n"+
            "- `00000220` SIMCR `0xFFFA00` — WRITE; 0x40CA\n";
        String simtrRag=HardwareContextSelector.select(
            simAuxReport,"#hardware SIMTR test register",1800);
        ok(simtrRag.contains("SIMTR") && simtrRag.contains("00000200") &&
            simtrRag.contains("GEOMETRY ONLY") &&
            simtrRag.contains("D-4 (PDF page 218)") &&
            !simtrRag.contains("00000210") && !simtrRag.contains("00000220"),
            "focused SIMTR RAG keeps only auxiliary geometry source");
        String portcRag=HardwareContextSelector.select(
            simAuxReport,"#hardware PORTC register",1800);
        ok(portcRag.contains("PORTC") && portcRag.contains("00000210") &&
            portcRag.contains("CONFIGURABLE_SUPERVISOR_USER") &&
            portcRag.contains("GEOMETRY ONLY") &&
            !portcRag.contains("00000200") && !portcRag.contains("00000220"),
            "focused PORTC RAG keeps only auxiliary geometry source");

        String swsrReport="## Software-watchdog service source writes (SWSR)\n\n"+
            "- STATIC SOURCE ORDER ONLY; no execution/timing/success is inferred\n"+
            "- `00000190` SWSR `0xFFFA27` — WRITE SOURCE; source literal 0x55; "+
            "`MOVE.B #0x55,(0x00FFFA27).L`\n"+
            "- `0000019a` SWSR `0xFFFA27` — WRITE SOURCE; source literal 0xAA; "+
            "`MOVE.B #0xAA,(0x00FFFA27).L`; STATIC 55-AA SOURCE-ORDER CANDIDATE "+
            "after PC 0x00000190; no execution/timing/success is inferred\n"+
            "- `000001b0` SYPCR `0xFFFA21` — WRITE; 0xAC\n";
        String swsrRag=HardwareContextSelector.select(
            swsrReport,"#hardware SWSR watchdog service",1800);
        ok(swsrRag.contains("SWSR") &&
            swsrRag.contains("00000190") && swsrRag.contains("0000019a") &&
            swsrRag.contains("source literal 0x55") &&
            swsrRag.contains("source literal 0xAA") &&
            swsrRag.contains("STATIC 55-AA SOURCE-ORDER CANDIDATE") &&
            swsrRag.contains("no execution/timing/success") &&
            !swsrRag.contains("000001b0") && !swsrRag.contains("SWE=1"),
            "focused SWSR RAG retains both service-source writes and no-success caveat");

        String csparReport="## Initialization/memory-map evidence\n\n"+
            "### cspar0 @ 000001d0\n"+
            "- `000001d0` CSPAR0 `0xFFFA44` — WRITE; 0x2F7F; "+
            "`MOVE.W #0x2F7F,(0x00FFFA44).L`; RAW CSPAR WORD ONLY; "+
            "shared chip-select pin-assignment source; active pin function, "+
            "physical assertion and wiring UNKNOWN\n"+
            "### cspar1 @ 000001e0\n"+
            "- `000001e0` CSPAR1 `0xFFFA46` — WRITE; 0x00AA; "+
            "`MOVE.W #0x00AA,(0x00FFFA46).L`; RAW CSPAR WORD ONLY; "+
            "shared chip-select pin-assignment source; active pin function, "+
            "physical assertion and wiring UNKNOWN\n"+
            "### unrelated @ 000001f0\n"+
            "- `000001f0` SIMCR `0xFFFA00` — WRITE; 0x40CA\n";
        String cspar0Rag=HardwareContextSelector.select(
            csparReport,"#hardware CSPAR0 chip select pin assignment",1800);
        ok(cspar0Rag.contains("CSPAR0") && cspar0Rag.contains("000001d0") &&
            cspar0Rag.contains("0x2F7F") &&
            cspar0Rag.contains("RAW CSPAR WORD ONLY") &&
            cspar0Rag.contains("physical assertion and wiring UNKNOWN") &&
            !cspar0Rag.contains("000001e0") && !cspar0Rag.contains("000001f0") &&
            !cspar0Rag.contains("CONDITIONAL: possible assertion"),
            "focused CSPAR0 RAG retains raw shared source without pin assertion");
        String cspar1Rag=HardwareContextSelector.select(
            csparReport,"#hardware CSPAR1",1800);
        ok(cspar1Rag.contains("CSPAR1") && cspar1Rag.contains("000001e0") &&
            cspar1Rag.contains("0x00AA") &&
            !cspar1Rag.contains("000001d0"),
            "focused CSPAR1 RAG isolates its own raw source row");

        String tpuramReport="## TPURAM control-register geometry source references\n\n"+
            "- GEOMETRY ONLY, EXPLICIT MC68332 PROFILE; runtime TPURAM state UNKNOWN\n"+
            "- `00000230` TRAMMCR `0xFFFB00` — WRITE SOURCE; width 16; access SUPERVISOR; "+
            "source D-16 (PDF page 230); GEOMETRY ONLY; active TPURAM base/test mode UNKNOWN\n"+
            "- `00000240` TRAMTST `0xFFFB02` — WRITE SOURCE; width 16; access SUPERVISOR; "+
            "source D-16 (PDF page 230); GEOMETRY ONLY; runtime TPURAM state UNKNOWN\n"+
            "- `00000250` TRAMBAR `0xFFFB04` — WRITE SOURCE; width 16; access SUPERVISOR; "+
            "source D-16 (PDF page 230); GEOMETRY ONLY; active TPURAM base/test mode UNKNOWN\n";
        String tramTstRag=HardwareContextSelector.select(
            tpuramReport,"#hardware TPURAM TRAMTST geometry",1800);
        ok(tramTstRag.contains("TRAMTST") && tramTstRag.contains("00000240") &&
            tramTstRag.contains("D-16 (PDF page 230)") &&
            tramTstRag.contains("runtime TPURAM state UNKNOWN") &&
            !tramTstRag.contains("00000230") && !tramTstRag.contains("00000250"),
            "focused TPURAM TRAMTST RAG isolates one geometry-only source");

        String portReport="## Function-local evidence\n"+
            "### porte @ 00000100\n"+
            "- `00000100` PORTE0 `0xFFFA11` — WRITE; 0x81; "+
            "`MOVE.B #0x81,(0x00FFFA11).L`; PE7=1; PE0=1; "+
            "static data-latch candidate only; physical pin logic NOT established\n"+
            "### ddre @ 00000110\n"+
            "- `00000110` DDRE `0xFFFA15` — WRITE; 0x81; "+
            "`MOVE.B #0x81,(0x00FFFA15).L`; DDE7=1; DDE0=1; "+
            "static direction-bit candidate only; active pin direction NOT established\n"+
            "### pepar @ 00000120\n"+
            "- `00000120` PEPAR `0xFFFA17` — WRITE; 0x81; "+
            "`MOVE.B #0x81,(0x00FFFA17).L`; PEPA7=1; PEPA0=1; "+
            "static pin-assignment candidate only; no active bus-control signal established\n"+
            "### pfpar @ 00000130\n"+
            "- `00000130` PFPAR `0xFFFA1F` — WRITE; 0x81; "+
            "`MOVE.B #0x81,(0x00FFFA1F).L`; PFPA7=1; PFPA0=1; "+
            "static pin-assignment candidate only; no active IRQ or MODCLK signal established\n"+
            "### unrelated @ 00000140\n"+
            "- `00000140` SIMCR `0xFFFA00` — WRITE; 0x40CA\n";
        String porteRag=HardwareContextSelector.select(
            portReport,"#hardware PORTE0 port data",1800);
        ok(porteRag.contains("PORTE0") && porteRag.contains("00000100") &&
            porteRag.contains("PE7=1") && porteRag.contains("physical pin logic") &&
            !porteRag.contains("00000110") && !porteRag.contains("00000140"),
            "focused PORTE0 RAG retains only static port-data source");
        String ddreRag=HardwareContextSelector.select(
            portReport,"#hardware DDRE direction",1800);
        ok(ddreRag.contains("DDRE") && ddreRag.contains("00000110") &&
            ddreRag.contains("DDE7=1") && ddreRag.contains("active pin direction") &&
            !ddreRag.contains("00000100"),
            "focused DDRE RAG retains only static direction source");
        String peparRag=HardwareContextSelector.select(
            portReport,"#hardware PEPAR bus control",1800);
        ok(peparRag.contains("PEPAR") && peparRag.contains("00000120") &&
            peparRag.contains("PEPA7=1") && peparRag.contains("bus-control") &&
            !peparRag.contains("00000130"),
            "focused PEPAR RAG retains only static assignment source");
        String pfparRag=HardwareContextSelector.select(
            portReport,"#hardware PFPAR IRQ MODCLK",1800);
        ok(pfparRag.contains("PFPAR") && pfparRag.contains("00000130") &&
            pfparRag.contains("PFPA7=1") && pfparRag.contains("MODCLK") &&
            !pfparRag.contains("00000120"),
            "focused PFPAR RAG retains only static assignment source");

        String tpuReport="## TPU register/parameter geometry source references\n\n"+
            "- GEOMETRY ONLY, EXPLICIT MC68332 PROFILE; runtime TPU state UNKNOWN\n"+
            "- `000001d0` TPUMCR `0xFFFE00` — WRITE SOURCE; width 16; "+
            "access SUPERVISOR; source D-30 (PDF page 244); "+
            "`MOVE.W #0x1234,(0x00FFFE00).L`; GEOMETRY ONLY; "+
            "register value, parameter content, channel behavior and runtime TPU state UNKNOWN\n"+
            "- `000001e0` TPU_CH15_P7 `0xFFFFFE` — WRITE SOURCE; width 16; "+
            "access UNKNOWN; source D-37 (PDF page 251); "+
            "`MOVE.W #0x5678,(0x00FFFFFE).L`; GEOMETRY ONLY; "+
            "register value, parameter content, channel behavior and runtime TPU state UNKNOWN\n"+
            "- `000001f0` QSMCR `0xFFFC00` — WRITE SOURCE\n";
        String tpumcrRag=HardwareContextSelector.select(
            tpuReport,"#hardware TPU TPUMCR geometry",2200);
        ok(tpumcrRag.contains("TPUMCR") && tpumcrRag.contains("000001d0") &&
            tpumcrRag.contains("D-30 (PDF page 244)") &&
            tpumcrRag.contains("runtime TPU state UNKNOWN") &&
            !tpumcrRag.contains("000001e0") && !tpumcrRag.contains("000001f0"),
            "focused TPUMCR RAG retains only geometry-only control source");
        String tpuParamRag=HardwareContextSelector.select(
            tpuReport,"#hardware TPU TPU_CH15_P7 parameter geometry",2200);
        ok(tpuParamRag.contains("TPU_CH15_P7") &&
            tpuParamRag.contains("000001e0") &&
            tpuParamRag.contains("D-37 (PDF page 251)") &&
            tpuParamRag.contains("access UNKNOWN") &&
            !tpuParamRag.contains("000001d0") && !tpuParamRag.contains("000001f0"),
            "focused TPU parameter RAG retains final conventional word only");

        String tpuNamedReport=tpuReport+
            "- `000001e8` CFSR0 `0xFFFE0C` — WRITE SOURCE; width 16; "+
            "access SUPERVISOR; source D-30 (PDF page 244); GEOMETRY ONLY; "+
            "register value, parameter content, channel behavior and runtime TPU state UNKNOWN\n"+
            "- `000001f8` HSRR1 `0xFFFE1A` — WRITE SOURCE; width 16; "+
            "access CONFIGURABLE_SUPERVISOR_USER; source D-30 (PDF page 244); "+
            "GEOMETRY ONLY; runtime TPU state UNKNOWN\n"+
            "- `00000208` CPR0 `0xFFFE1C` — WRITE SOURCE; width 16; "+
            "access CONFIGURABLE_SUPERVISOR_USER; source D-30 (PDF page 244); "+
            "GEOMETRY ONLY; runtime TPU state UNKNOWN\n";
        String cfsrDirect=HardwareContextSelector.select(
            tpuNamedReport,"#hardware CFSR0 geometry",2200);
        ok(cfsrDirect.contains("CFSR0") && cfsrDirect.contains("000001e8") &&
            cfsrDirect.contains("D-30 (PDF page 244)") &&
            cfsrDirect.contains("runtime TPU state UNKNOWN") &&
            !cfsrDirect.contains("000001d0") && !cfsrDirect.contains("000001f8"),
            "direct CFSR0 query must enter focused TPU-register path without TPU keyword");
        String hsrrDirect=HardwareContextSelector.select(
            tpuNamedReport,"#hardware HSRR1",2200);
        ok(hsrrDirect.contains("HSRR1") && hsrrDirect.contains("000001f8") &&
            !hsrrDirect.contains("000001e8") && !hsrrDirect.contains("00000208"),
            "direct HSRR1 query must isolate its TPU geometry source");
        String cprDirect=HardwareContextSelector.select(
            tpuNamedReport,"#hardware CPR0",2200);
        ok(cprDirect.contains("CPR0") && cprDirect.contains("00000208") &&
            !cprDirect.contains("000001e8") && !cprDirect.contains("000001f8"),
            "direct CPR0 query must isolate its TPU geometry source");

        String qsmReport="## QSM register/queue geometry source references\n\n"+
            "- GEOMETRY ONLY, EXPLICIT MC68332 PROFILE; runtime QSM state UNKNOWN\n"+
            "- `00000200` QSMCR `0xFFFC00` — WRITE SOURCE; width 16; "+
            "access SUPERVISOR; source D-18 (PDF page 232); "+
            "`MOVE.W #0x1234,(0x00FFFC00).L`; GEOMETRY ONLY; "+
            "register value, queue content, SCI/QSPI behavior and runtime QSM state UNKNOWN\n"+
            "- `00000210` SPCR0 `0xFFFC18` — WRITE SOURCE; width 16; "+
            "access CONFIGURABLE_SUPERVISOR_USER; source D-18 (PDF page 232); "+
            "`MOVE.W #0x5678,(0x00FFFC18).L`; GEOMETRY ONLY; "+
            "register value, queue content, SCI/QSPI behavior and runtime QSM state UNKNOWN\n"+
            "- `00000220` CR15 `0xFFFD4F` — WRITE SOURCE; width 8; "+
            "access CONFIGURABLE_SUPERVISOR_USER; source D-18 (PDF page 232); "+
            "`MOVE.B #0x9A,(0x00FFFD4F).L`; GEOMETRY ONLY; "+
            "register value, queue content, SCI/QSPI behavior and runtime QSM state UNKNOWN\n"+
            "- `00000230` TPUMCR `0xFFFE00` — WRITE SOURCE\n";
        String qsmcrRag=HardwareContextSelector.select(
            qsmReport,"#hardware QSM QSMCR geometry",2200);
        ok(qsmcrRag.contains("QSMCR") && qsmcrRag.contains("00000200") &&
            qsmcrRag.contains("D-18 (PDF page 232)") &&
            qsmcrRag.contains("runtime QSM state UNKNOWN") &&
            !qsmcrRag.contains("00000210") && !qsmcrRag.contains("00000220") &&
            !qsmcrRag.contains("00000230"),
            "focused QSMCR RAG retains only geometry-only control source");
        String spcrRag=HardwareContextSelector.select(
            qsmReport,"#hardware QSPI SPCR0 geometry",2200);
        ok(spcrRag.contains("SPCR0") && spcrRag.contains("00000210") &&
            spcrRag.contains("CONFIGURABLE_SUPERVISOR_USER") &&
            spcrRag.contains("SCI/QSPI behavior") &&
            !spcrRag.contains("00000200") && !spcrRag.contains("00000220"),
            "focused SPCR0 RAG retains only QSPI geometry source");
        String queueRag=HardwareContextSelector.select(
            qsmReport,"#hardware QSM queue CR15 geometry",2200);
        ok(queueRag.contains("CR15") && queueRag.contains("00000220") &&
            queueRag.contains("width 8") &&
            queueRag.contains("queue content") &&
            !queueRag.contains("00000200") && !queueRag.contains("00000210"),
            "focused CR15 RAG retains final QSM queue byte only");
        String queueDirect=HardwareContextSelector.select(
            qsmReport,"#hardware CR15 geometry",2200);
        ok(queueDirect.contains("CR15") && queueDirect.contains("00000220") &&
            queueDirect.contains("queue content") &&
            !queueDirect.contains("00000200") && !queueDirect.contains("00000210"),
            "direct CR15 query must enter focused QSM-register path without QSM keyword");

        // A real selected-MCU full report has 12 independent conditional CS
        // rows, but the old fast register-site RAG path returned before
        // any of these source-scoped rows could reach the question.
        String sourceHeader=
            "#### Function-local MC68332 CSBOOT/CS0–CS10 source snapshot (NOT active hardware)\n\n";
        String sourceTail=
            ". Selection uses source coverage/PC only, NOT execution order, "+
            "first/last write or physical CS assertion.\n\n";
        String firstTable=sourceHeader+
            "- SOURCE PC 0x000050; possible SIM mapping MM1; "+
            "one retained CFG context of 1; known 16-bit CS words 1"+
            sourceTail+
            ChipSelectTable.markdown(java.util.Map.of("CSBAR0",0xf803),true);
        String secondTable=sourceHeader+
            "- SOURCE PC 0x000070; possible SIM mapping MM0; "+
            "one retained CFG context of 1; known 16-bit CS words 1"+
            sourceTail+
            ChipSelectTable.markdown(java.util.Map.of("CSBAR7",0xff83),true);
        String focusedCs=HardwareContextSelector.select(
            firstTable+secondTable,"#hardware CSBAR0 map",5000);
        ok(focusedCs.contains("SOURCE PC 0x000050") &&
            !focusedCs.contains("SOURCE PC 0x000070") &&
            focusedCs.contains("CS TABLE ROW COVERAGE: 12 of 12") &&
            focusedCs.contains("other valid source contexts omitted=1") &&
            focusedCs.contains(
                "| CS0 | 0xF80000 | 0xF8FFFF | 64 KiB | 0xF803 | "+
                "UNKNOWN | UNKNOWN | PARTIAL: CSOR/CSPAR unknown |") &&
            focusedCs.contains("| CS10 | UNKNOWN | UNKNOWN | UNKNOWN |") &&
            !focusedCs.contains("CONDITIONAL: possible assertion") &&
            focusedCs.contains("NOT a combined map"),
            "focused RAG must retain one full CSBAR0 snapshot with source "+
            "PC/MM and all 12 conditional rows, not combine function sources");
        String cs7=HardwareContextSelector.select(firstTable+secondTable,
            "#hardware CSBAR7",5000);
        ok(cs7.contains("SOURCE PC 0x000070") &&
            !cs7.contains("SOURCE PC 0x000050") &&
            cs7.contains("| CS7 |") &&
            cs7.contains("12 of 12"),
            "requested register with known value outranks unrelated function");
        String reversedCs=HardwareContextSelector.select(
            secondTable+firstTable,"#hardware CSBAR0",5000);
        ok(reversedCs.contains("SOURCE PC 0x000050") &&
            !reversedCs.contains("SOURCE PC 0x000070"),
            "source selection independent of report function traversal order");
        String withSites=firstTable+
            "## Listing/XREF inventory\n"+
            "### FUN_00000050\n"+
            "- PC 0x000050: CSBAR0 at 0xFFFA4C [direct/P-code] value 0xF803\n"+
            "### FUN_00000020\n"+
            "- PC 0x000020: SIMCR at 0xFFFA00 [direct/P-code] value 0x40CA\n";
        String csWithSite=HardwareContextSelector.select(
            withSites,"#hardware CSBAR0",5000);
        ok(csWithSite.contains("CS TABLE ROW COVERAGE: 12 of 12") &&
            csWithSite.contains("matched unique instruction/register sites=1") &&
            csWithSite.contains("PC 0x000050: CSBAR0"),
            "fast matched register-site route must not omit matching CS table");
        String simWithCs=HardwareContextSelector.select(
            withSites,"#hardware SIMCR",5000);
        ok(simWithCs.contains("PC 0x000020: SIMCR") &&
            !simWithCs.contains("CS TABLE SOURCE SNAPSHOT"),
            "SIMCR-only query must not consume budget for unrelated CS table");
        String shortCs=HardwareContextSelector.select(
            withSites,"#hardware CSBAR0",1400);
        ok(shortCs.length()<=1400 &&
            shortCs.contains("<<<END_LOCAL_GHIDRA_HARDWARE_EVIDENCE>>>") &&
            (shortCs.contains("CS TABLE ROW COVERAGE:") ||
                shortCs.contains("CS TABLE CONTEXT:")) &&
            !shortCs.contains("CS TABLE ROW COVERAGE: 12 of 12"),
            "tight context reports bounded subset/omission, never fake full table");
        String brokenCs=firstTable.replace(
            "| CS10 | UNKNOWN | UNKNOWN | UNKNOWN |",
            "| CS11 | UNKNOWN | UNKNOWN | UNKNOWN |");
        String refused=HardwareContextSelector.select(
            brokenCs,"#hardware CSBAR0",5000);
        ok(refused.contains("no complete, distinct 12-row") &&
            !refused.contains("CS TABLE ROW COVERAGE: 12 of 12"),
            "malformed 12-select source cannot become complete RAG evidence");
        // Shape-valid hostile rows must NOT become RAG hardware evidence.
        // The full table is a deterministic rendering of one snapshot,
        // not an arbitrary list of twelve source-looking Markdown rows.
        String falseRange=firstTable.replace(
            "| CS0 | 0xF80000 | 0xF8FFFF | 64 KiB |",
            "| CS0 | 0xE80000 | 0xE8FFFF | 64 KiB |");
        String falseEligibility=firstTable.replace(
            "PARTIAL: CSOR/CSPAR unknown |",
            "CONDITIONAL: possible assertion |");
        String fakeWordCount=firstTable.replace(
            "known 16-bit CS words 1.", "known 16-bit CS words 2.");
        String falseWord=firstTable.replace(
            "0xF803 | UNKNOWN | UNKNOWN |",
            "0xE803 | UNKNOWN | UNKNOWN |");
        String badPin=ChipSelectTable.markdown(
            java.util.Map.of("CSBAR0",0xf803,"CSPAR0",0x2f7f),true);
        String conflictingSharedPin=sourceHeader+
            "- SOURCE PC 0x000050; possible SIM mapping MM1; "+
            "one retained CFG context of 1; known 16-bit CS words 2"+
            sourceTail+badPin.replaceFirst(
                "(?m)^(\\| CS1 \\|[^\\n]*?\\| )0x2F7F( \\|)",
                "$1"+"0x0000"+"$2");
        for(String forged:java.util.List.of(falseRange,falseEligibility,
                fakeWordCount,falseWord,conflictingSharedPin)) {
            String rejected=HardwareContextSelector.select(
                forged,"#hardware CSBAR0",5000);
            ok(rejected.contains("no complete, distinct 12-row") &&
                !rejected.contains("CS TABLE ROW COVERAGE: 12 of 12") &&
                !rejected.contains("CONDITIONAL: possible assertion"),
                "forged CS range, status, word count, or shared pin "+
                "must not enter AI evidence");
            String fallback=HardwareContextSelector.select(
                forged+secondTable,"#hardware CSBAR7",5000);
            ok(fallback.contains("SOURCE PC 0x000070") &&
                !fallback.contains("SOURCE PC 0x000050") &&
                fallback.contains("12 of 12"),
                "invalid source cannot poison separate canonical CS7 context");
        }
        String canonicalPin=sourceHeader+
            "- SOURCE PC 0x000050; possible SIM mapping MM1; "+
            "one retained CFG context of 1; known 16-bit CS words 2"+
            sourceTail+badPin;
        String validPin=HardwareContextSelector.select(
            canonicalPin,"#hardware CSPAR0",5000);
        ok(validPin.contains("CS TABLE ROW COVERAGE: 12 of 12") &&
            validPin.contains("0x2F7F") &&
            validPin.contains("SOURCE PC 0x000050"),
            "shared CSPAR0 source counted once and preserved in valid table");
        String rawPinSite=
            "- `00000260` CSPAR0 `0xFFFA44` — WRITE; 0x2F7F; "+
            "`MOVE.W #0x2F7F,(0x00FFFA44).L`; RAW CSPAR WORD ONLY; "+
            "shared chip-select pin-assignment source; active pin function, "+
            "physical assertion and wiring UNKNOWN\n";
        String boundedPin=HardwareContextSelector.select(
            canonicalPin+rawPinSite,"#hardware CSPAR0",2600);
        ok(boundedPin.contains("00000260") &&
            boundedPin.contains("RAW CSPAR WORD ONLY") &&
            boundedPin.contains("physical assertion and wiring UNKNOWN") &&
            boundedPin.contains("0x2F7F") &&
            (boundedPin.contains("CS TABLE ROW COVERAGE:") ||
             boundedPin.contains("CS TABLE CONTEXT:")) &&
            boundedPin.contains("Listing matches are static, not an execution trace"),
            "CSPAR-focused bounded RAG must retain exact raw source alongside "+
            "bounded conditional CS context");

        var completeProfile=HardwareProfiles.mc68332();
        ok(completeProfile.registers.size()==237,
            "profile-to-RAG vocabulary audit requires the complete 237-row MC68332 profile");
        StringBuilder allRegisterSites=new StringBuilder();
        java.util.Map<String,String> registerPcs=new java.util.LinkedHashMap<>();
        int vocabularyIndex=0;
        for(HardwareProfiles.Register register:completeProfile.registers) {
            String pc=String.format(java.util.Locale.ROOT,"%08X",0x1000+vocabularyIndex++);
            ok(registerPcs.put(register.name,pc)==null,
                "canonical MC68332 RAG vocabulary must not contain duplicate register names: "+
                    register.name);
            allRegisterSites.append("- `").append(pc).append("` ")
                .append(register.name)
                .append(" `0xFFFFFF` — WRITE SOURCE; GEOMETRY/STATIC SOURCE ONLY\n");
        }
        ok(registerPcs.size()==237,
            "canonical MC68332 RAG vocabulary must cover exactly 237 unique names");
        String combinedRegisterReport=allRegisterSites.toString();
        for(HardwareProfiles.Register register:completeProfile.registers) {
            String pc=registerPcs.get(register.name);
            String direct=HardwareContextSelector.select(
                combinedRegisterReport,"#hardware "+register.name,1800);
            ok(direct.contains("COMPLETE REPORT SCAN: requested registers") &&
                direct.contains("["+register.name+"]") &&
                direct.contains(pc) &&
                direct.contains("matched unique instruction/register sites=1") &&
                direct.contains("COVERAGE: 1 of 1 matched sites included"),
                "direct name must isolate exactly one site inside the full 237-row report: "+
                    register.name);
        }
        String embeddedRegisterMention=
            "- `00009000` QSMCR `0xFFFC00` — WRITE SOURCE; "+
            "`MOVE.W #0x1234,(CR15_ALIAS).L`; comment mentions CR15 but row is QSMCR\n"+
            "- `00009010` CR15 `0xFFFD4F` — WRITE SOURCE; actual CR15 row\n";
        String embeddedFocus=HardwareContextSelector.select(
            embeddedRegisterMention,"#hardware CR15",1800);
        ok(embeddedFocus.contains("00009010") &&
            !embeddedFocus.contains("00009000") &&
            embeddedFocus.contains("matched unique instruction/register sites=1"),
            "requested token inside another row's operand/comment must not relabel that row");

        for(String[] family:new String[][]{
                {"RR1","RR10","RR11","RR12","RR13","RR14","RR15"},
                {"TR1","TR10","TR11","TR12","TR13","TR14","TR15"},
                {"CR1","CR10","CR11","CR12","CR13","CR14","CR15"},
                {"TPU_CH1_P0","TPU_CH10_P0","TPU_CH11_P0","TPU_CH12_P0",
                    "TPU_CH13_P0","TPU_CH14_P0","TPU_CH15_P0"}}) {
            String target=family[0];
            String familyFocus=HardwareContextSelector.select(
                combinedRegisterReport,"#hardware "+target,1800);
            ok(familyFocus.contains(registerPcs.get(target)),
                "prefix-family focus lost requested site: "+target);
            for(int i=1;i<family.length;i++)
                ok(!familyFocus.contains(registerPcs.get(family[i])),
                    "prefix-family focus leaked "+family[i]+" into "+target);
        }

        String genericCs=HardwareContextSelector.select(
            "# Generic CPU32 — no MC68332 profile\n", "#hardware CSBAR0",5000);
        ok(!genericCs.contains("CS TABLE SOURCE SNAPSHOT") &&
            !genericCs.contains("CS TABLE ROW COVERAGE"),
            "generic CPU32 must not inherit MC68332 CS source snapshots");

        System.out.println("HardwareContextSelectorSelfTest OK");
    }
}
