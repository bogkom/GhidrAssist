package ghidrassist.hardware;

import java.util.List;

/** Dependency-free three-part overview safety and consistency regression. */
public final class HardwareReportOverviewSelfTest {
    private HardwareReportOverviewSelfTest() {}
    private static void require(boolean ok,String message){
        if(!ok)throw new AssertionError(message);
    }
    public static void main(String[] args) {
        List<HardwareReportOverview.Site> sites=List.of(
            new HardwareReportOverview.Site("SIMCR",true,true),
            new HardwareReportOverview.Site("SIMCR",true,false),
            new HardwareReportOverview.Site("SYPCR",true,true),
            new HardwareReportOverview.Site("PICR",true,true),
            new HardwareReportOverview.Site("PITR",true,true),
            new HardwareReportOverview.Site("TRAMBAR",false,false),
            new HardwareReportOverview.Site("CSBAR0",true,true),
            new HardwareReportOverview.Site("CSOR0",true,false),
            new HardwareReportOverview.Site("CSPAR0",true,true),
            new HardwareReportOverview.Site("QSMCR",true,true)
        );
        String selected=HardwareReportOverview.render(true,1500,3,4,9,true,sites);
        require(selected.indexOf("## 1. Initialization") <
            selected.indexOf("## 2. Register write history") &&
            selected.indexOf("## 2. Register write history") <
            selected.indexOf("## 3. Chip Select map"),"stable three-part order");
        require(selected.contains("focused initialization register sites: 8") &&
            selected.contains("SIMCR/MM sites: 2") &&
            selected.contains("SYPCR protection/watchdog sites: 1") &&
            selected.contains("PICR periodic-IRQ sites: 1") &&
            selected.contains("PITR periodic-timer sites: 1") &&
            selected.contains("CSBAR sites: 1") &&
            selected.contains("CSOR sites: 1") &&
            selected.contains("Shared CSPAR pin-assignment source sites: 1") &&
            selected.contains("raw source words only") &&
            selected.contains("Other/omitted register references: 0") &&
            selected.contains("Geometry-only peripheral references: SIM auxiliary 0; TPURAM additional 0; TPU 0; QSM 1"),
            "focused site counts and complete inventory count are separate");
        // GA-04/07: twelve distinct source-coverage rows, not a
        // function-spanning or MM-spanning synthetic configuration.
        require(selected.lines().filter(line -> line.matches(
                "\\| CS(?:BOOT|[0-9]+) \\|.*")).count()==12,
            "three-part overview must show exactly twelve CS source rows");
        require(selected.contains("| CS0 | 1/1 | 0/1 | 1/1 |") &&
                selected.contains("| CS6 | 0/0 | 0/0 | 0/0 |"),
            "known and unknown literal counts remain select-local");
        require(selected.contains("CSPAR0/1 sources are shared") &&
                selected.contains("physical CS remains UNKNOWN") &&
                selected.contains("NOT a decoded map"),
            "source counts cannot promote values into a physical bus map");
        require(selected.contains("direct full-register literal values: 5") &&
            selected.contains("writes with UNKNOWN literal: 2") &&
            selected.contains("stores in bounded CFG pass: at least 9"),
            "known/unknown only for visible candidate writes");
        require(selected.contains("propagation cap reached: true") &&
            selected.contains("first successful write") &&
            selected.contains("remain UNKNOWN") &&
            selected.contains("NOT a single proven active CS map"),
            "status must not assert a dynamic execution history");
        String cpu=HardwareReportOverview.render(false,0,0,0,0,false,List.of());
        require(!cpu.contains("Twelve-select Listing/XREF source coverage") &&
                !cpu.contains("| CS0 |"),
            "generic CPU32 never displays MC68332-specific CS evidence");
        var noSource=HardwareReportOverview.render(true,0,0,0,0,false,
            List.of());
        require(noSource.lines().filter(line -> line.matches(
                "\\| CS(?:BOOT|[0-9]+) \\|.*")).count()==12 &&
                noSource.contains("0/0 means no write source was observed"),
            "empty source inventory retains all twelve honest unknown selects");
        require(cpu.contains("CPU32 — address survey ONLY") &&
            cpu.contains("No MC68332 CS ranges are asserted") &&
            cpu.contains("focused initialization register sites: 0"),
            "generic CPU32 does not inherit MCU-specific map");
        String details="## Full evidence\n\nStatic candidate observations ONLY.\n";
        String canonical=HardwareReportOverview.combine(selected,details);
        require(canonical.startsWith(selected+"\n\n---\n\n") &&
                canonical.endsWith(details) &&
                canonical.contains("Twelve-select Listing/XREF source coverage"),
            "export/RAG canonical text must contain exact displayed Overview and details");
        for(String incomplete:new String[]{
                selected.replace("## 3. Chip Select map","## 3. Missing"),
                "not a report", ""
        }){
            boolean refused=false;
            try {HardwareReportOverview.combine(incomplete,details);}
            catch(IllegalArgumentException expected){refused=true;}
            require(refused,"incomplete GUI overview must not be published to RAG");
        }
        // Merely containing the three heading substrings is not enough:
        // require unique complete lines in the canonical order, both when
        // publishing and when inserting Listing/CFG reconciliation counts.
        String reordered=selected.replace(
            "## 1. Initialization candidates","__SWAP_HEADING__")
            .replace("## 3. Chip Select map — conditional hypothesis",
                "## 1. Initialization candidates")
            .replace("__SWAP_HEADING__",
                "## 3. Chip Select map — conditional hypothesis");
        for(String forged:new String[]{
                reordered,
                selected+"\n## 1. Initialization candidates\n\n",
                selected+"\n## 3. Chip Select map — conditional hypothesis\n\n",
                selected.replace("## 1. Initialization candidates",
                    "prefix ## 1. Initialization candidates"),
                selected.replace("## 2. Register write history — static evidence",
                    "## 2. Register write history"),
                selected.replace("## 3. Chip Select map — conditional hypothesis",
                    "## 3. Chip Select map")
        }) {
            boolean rejected=false;
            try {HardwareReportOverview.combine(forged,details);}
            catch(IllegalArgumentException expected){rejected=true;}
            require(rejected,"forged/reordered/duplicate overview must not publish");
            rejected=false;
            try {HardwareReportOverview.withUnifiedSources(forged,
                HardwareStartupEvidenceMerge.reconcile(List.of()));}
            catch(IllegalArgumentException expected){rejected=true;}
            require(rejected,"forged overview must not inherit reconciled source counts");
        }
        boolean noDetails=false;
        try {HardwareReportOverview.combine(selected," ");}
        catch(IllegalArgumentException expected){noDetails=true;}
        require(noDetails,"missing Full evidence must block export/RAG report");

        var merged=HardwareStartupEvidenceMerge.reconcile(List.of(
            new HardwareStartupEvidenceMerge.Observation(
                0x2bc0,0x2bca,0xfffa00,"SIMCR",
                HardwareStartupEvidenceMerge.Source.LISTING_REFERENCE,
                true,16,0x40ca,false),
            new HardwareStartupEvidenceMerge.Observation(
                0x2bc0,0x2bca,0xfffa00,"SIMCR",
                HardwareStartupEvidenceMerge.Source.CFG_PCODE,
                true,16,0x40ca,false),
            new HardwareStartupEvidenceMerge.Observation(
                0x2bc0,0x2bcc,-1,"UNRESOLVED_ALIAS",
                HardwareStartupEvidenceMerge.Source.CFG_PCODE,
                true,0,null,true)));
        String unified=HardwareReportOverview.withUnifiedSources(selected,merged);
        require(unified.contains("Source-reconciled Listing + CFG/P-code candidate sites: 1") &&
            unified.contains("raw source observations: 3") &&
            unified.contains("deduplicated matches: 1") &&
            unified.contains("unresolved ANY-MMIO pointer aliases: 1") &&
            unified.contains("NOT an execution count"),
            "overview displays honest deduplicated candidate count");
        require(unified.indexOf("## 1.")<unified.indexOf("## 2.") &&
            unified.indexOf("## 2.")<unified.indexOf("## 3."),
            "unified provenance must preserve overview hierarchy");
        // Regression: a weakened prefix guard accepted an altered heading
        // even though the exact replace() anchor was absent, silently
        // omitting reconciled Listing/CFG provenance from Overview.
        for(String malformed:new String[]{
                selected.replace("## 2. Register write history — static evidence",
                    "## 2. Register write history (reformatted)"),
                selected+"## 2. Register write history — static evidence\n\n"
        }){
            boolean rejectedAnchor=false;
            try{HardwareReportOverview.withUnifiedSources(malformed,merged);}
            catch(IllegalArgumentException expected){rejectedAnchor=true;}
            require(rejectedAnchor,
                "malformed or repeated Overview anchor must reject absent source counts");
        }
        boolean invalid=false;
        try{HardwareReportOverview.render(true,-1,0,0,0,false,sites);}
        catch(IllegalArgumentException expected){invalid=true;}
        require(invalid,"reject negative counts");
        invalid=false;
        try{HardwareReportOverview.render(true,0,0,0,0,false,null);}
        catch(IllegalArgumentException expected){invalid=true;}
        require(invalid,"reject absent source evidence");
        require(selected.contains("INCOMPLETE / TRUNCATED") &&
            selected.contains("lower bound; scan truncated"),
            "bounded CFG counts must not appear exhaustive");
        require(cpu.contains("BOUNDED PASS COMPLETE") &&
            !cpu.contains("INCOMPLETE / TRUNCATED"),
            "nontruncated scan should not invent truncation");
        for(HardwareReportOverview.Site invalidSite:new HardwareReportOverview.Site[]{
                null,new HardwareReportOverview.Site(null,true,true),
                new HardwareReportOverview.Site(" ",false,false),
                new HardwareReportOverview.Site("SIMCR",false,true)
        }){
            boolean rejected=false;
            var badRows=new java.util.ArrayList<HardwareReportOverview.Site>(sites);
            badRows.add(invalidSite);
            try{HardwareReportOverview.render(true,1500,3,4,9,true,badRows);}
            catch(IllegalArgumentException expected){rejected=true;}
            require(rejected,"corrupt/inconsistent overview input must fail closed");
        }
        boolean largeRejected=false;
        try{HardwareReportOverview.render(true,1500,3,4,9,false,
            java.util.Collections.nCopies(200001,
                new HardwareReportOverview.Site("SIMCR",true,true)));}
        catch(IllegalArgumentException expected){largeRejected=true;}
        require(largeRejected,"oversized source inventory must fail closed");
        String clock=HardwareReportOverview.render(true,2,1,0,0,false,
            List.of(new HardwareReportOverview.Site("SYNCR",true,true)));
        require(clock.contains("SYNCR clock sites: 1") &&
                clock.contains("focused initialization register sites: 1") &&
                clock.contains("direct full-register literal values: 1") &&
                clock.contains("actual MM/VBR states UNKNOWN"),
            "focused SYNCR must be visible but never assert clock execution");
        String watchdog=HardwareReportOverview.render(true,1,1,0,0,false,
            List.of(new HardwareReportOverview.Site("SYPCR",true,true)));
        require(watchdog.contains("SYPCR protection/watchdog sites: 1") &&
                watchdog.contains("direct full-register literal values: 1") &&
                watchdog.contains("write-once SIMCR/MM or SYPCR") &&
                watchdog.contains("actual execution ordering remain UNKNOWN"),
            "focused SYPCR literal remains static write-once source evidence");
        String periodic=HardwareReportOverview.render(true,2,2,0,0,false,
            List.of(new HardwareReportOverview.Site("PICR",true,true),
                new HardwareReportOverview.Site("PITR",true,true)));
        require(periodic.contains("PICR periodic-IRQ sites: 1") &&
                periodic.contains("PITR periodic-timer sites: 1") &&
                periodic.contains("direct full-register literal values: 2") &&
                periodic.contains("do not establish an active interrupt, vector, ISR") &&
                periodic.contains("running timer or actual period"),
            "PICR/PITR overview must remain static source evidence only");
        String ports=HardwareReportOverview.render(true,8,8,0,0,false,
            List.of(
                new HardwareReportOverview.Site("PORTE0",true,true),
                new HardwareReportOverview.Site("PORTE1",true,true),
                new HardwareReportOverview.Site("DDRE",true,true),
                new HardwareReportOverview.Site("PEPAR",true,true),
                new HardwareReportOverview.Site("PORTF0",true,true),
                new HardwareReportOverview.Site("PORTF1",true,true),
                new HardwareReportOverview.Site("DDRF",true,true),
                new HardwareReportOverview.Site("PFPAR",true,true)));
        require(ports.contains("Port E/F data/direction/assignment sites: 8") &&
                ports.contains("focused initialization register sites: 8") &&
                ports.contains("direct full-register literal values: 8") &&
                ports.contains("do not establish physical pin logic") &&
                ports.contains("bus-control, IRQ or MODCLK state"),
            "Port E/F overview must expose bounded byte sources without runtime pin claims");
        String csparOnly=HardwareReportOverview.render(true,2,0,0,0,false,
            List.of(
                new HardwareReportOverview.Site("CSPAR0",true,true),
                new HardwareReportOverview.Site("CSPAR1",true,true)));
        require(csparOnly.contains("focused initialization register sites: 0") &&
                csparOnly.contains("Shared CSPAR pin-assignment source sites: 2") &&
                csparOnly.contains("raw source words only") &&
                csparOnly.contains("no active pin function, physical CS assertion") &&
                csparOnly.contains("Other/omitted register references: 0") &&
                csparOnly.contains("direct full-register literal values: 0"),
            "selected MC68332 CSPAR sources must remain separate from initialization values");
        String csparGeneric=HardwareReportOverview.render(false,2,0,0,0,false,
            List.of(
                new HardwareReportOverview.Site("CSPAR0",true,true),
                new HardwareReportOverview.Site("CSPAR1",true,true)));
        require(csparGeneric.contains("Shared CSPAR pin-assignment source sites: 0") &&
                csparGeneric.contains("Other/omitted register references: 2") &&
                csparGeneric.contains("CPU32 — address survey ONLY"),
            "generic CPU32 must not promote CSPAR hypotheses to MC68332 pin evidence");

        String geometry=HardwareReportOverview.render(true,4,0,0,0,false,
            List.of(
                new HardwareReportOverview.Site("TRAMMCR",true,true),
                new HardwareReportOverview.Site("TPUMCR",true,true),
                new HardwareReportOverview.Site("QSMCR",true,true),
                new HardwareReportOverview.Site("PORTC",true,true)));
        require(geometry.contains("focused initialization register sites: 0") &&
                geometry.contains(
                    "Geometry-only peripheral references: SIM auxiliary 1; TPURAM additional 1; TPU 1; QSM 1") &&
                geometry.contains(
                    "source/address geometry only and do not establish register values") &&
                geometry.contains(
                    "Other/omitted register references: 0") &&
                geometry.contains("direct full-register literal values: 0"),
            "selected MC68332 Overview must partition geometry-only rows from true Other");
        String geometryGeneric=HardwareReportOverview.render(
            false,3,0,0,0,false,List.of(
                new HardwareReportOverview.Site("TRAMMCR",true,true),
                new HardwareReportOverview.Site("TPUMCR",true,true),
                new HardwareReportOverview.Site("QSMCR",true,true)));
        require(geometryGeneric.contains(
                    "Other/omitted register references: 3") &&
                geometryGeneric.contains(
                    "Geometry-only peripheral references: SIM auxiliary 0; TPURAM additional 0; TPU 0; QSM 0") &&
                geometryGeneric.contains("CPU32 — address survey ONLY"),
            "generic CPU32 must not promote MC68332 address hypotheses to sourced geometry");

        String rsr=HardwareReportOverview.render(true,1,0,0,0,false,
            List.of(new HardwareReportOverview.Site("RSR",false,false)));
        require(rsr.contains("focused initialization register sites: 0") &&
                rsr.contains("Read-only RSR Listing/XREF references: 1") &&
                rsr.contains("runtime RSR byte and actual reset cause UNKNOWN") &&
                rsr.contains("Other/omitted register references: 0") &&
                rsr.contains("direct full-register literal values: 0"),
            "RSR reference must remain separate from initialization/write evidence");
        String swsr=HardwareReportOverview.render(true,2,0,0,0,false,
            List.of(
                new HardwareReportOverview.Site("SWSR",true,true),
                new HardwareReportOverview.Site("SWSR",true,true)));
        require(swsr.contains("focused initialization register sites: 0") &&
                swsr.contains("SWSR watchdog-service write/reference sites: 2") &&
                swsr.contains("55-AA source ordering is reported only in Full evidence") &&
                swsr.contains("does NOT prove execution, SWE=1") &&
                swsr.contains("direct full-register literal values: 0") &&
                swsr.contains("Other/omitted register references: 0"),
            "SWSR must remain separate from initialization/configuration counts");
        String swsrGeneric=HardwareReportOverview.render(false,2,0,0,0,false,
            List.of(
                new HardwareReportOverview.Site("SWSR",true,true),
                new HardwareReportOverview.Site("SWSR",true,true)));
        require(swsrGeneric.contains(
                    "SWSR watchdog-service write/reference sites: 2") &&
                swsrGeneric.contains(
                    "generic CPU32 address survey does not apply MC68332 55-AA service semantics") &&
                !swsrGeneric.contains(
                    "55-AA source ordering is reported only in Full evidence"),
            "generic CPU32 SWSR address matches must not inherit MC68332 service semantics");
        String simAux=HardwareReportOverview.render(true,9,0,0,0,false,
            List.of(
                new HardwareReportOverview.Site("SIMTR",true,false),
                new HardwareReportOverview.Site("SIMTRE",true,false),
                new HardwareReportOverview.Site("TSTMSRA",true,false),
                new HardwareReportOverview.Site("TSTMSRB",true,false),
                new HardwareReportOverview.Site("TSTSC",true,false),
                new HardwareReportOverview.Site("TSTRC",true,false),
                new HardwareReportOverview.Site("CREG",true,false),
                new HardwareReportOverview.Site("DREG",true,false),
                new HardwareReportOverview.Site("PORTC",true,false)));
        require(simAux.contains("Geometry-only peripheral references: SIM auxiliary 9") &&
                simAux.contains("Other/omitted register references: 0") &&
                simAux.contains("focused initialization register sites: 0") &&
                simAux.contains("direct full-register literal values: 0"),
            "SIM auxiliary rows must remain geometry-only and out of initialization/Other counts");
        String clockGeneric=HardwareReportOverview.render(false,2,1,0,0,false,
            List.of(new HardwareReportOverview.Site("SYNCR",true,true)));
        require(clockGeneric.contains("SYNCR clock sites: 1") &&
                clockGeneric.contains("CPU32 — address survey ONLY") &&
                !clockGeneric.contains("Twelve-select Listing/XREF source coverage"),
            "generic CPU32 listing sees SYNCR address only, no device interpretation");
        System.out.println("HardwareReportOverviewSelfTest OK");
    }
}
