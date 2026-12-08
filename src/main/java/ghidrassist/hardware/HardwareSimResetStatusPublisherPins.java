package ghidrassist.hardware;

import java.util.Map;

/**
 * GA-06/10/16: frozen source-excerpt SHA-256 references for MC68332 RSR.
 *
 * Observed by GitHub Actions run 47994234383 on head
 * cad5a3710587ea524f5bc5c3f33f3a50d2685fb4 after validating the
 * publisher-hosted MC68332UM as the pinned 265-page NXP PDF and extracting
 * physical PDF page 221 / printed D-7. These hashes authenticate only the
 * normalized bounded excerpt shape when paired with that publisher gate;
 * they do not prove current local/RAG bytes or runtime reset status.
 * Do not update automatically if the publisher source changes.
 */
public final class HardwareSimResetStatusPublisherPins {
    private HardwareSimResetStatusPublisherPins(){}
    private static final Map<String,String> KNOWN=Map.ofEntries(
        Map.entry("EXT","5cc7a590ef507a0e27dc451b902960e94b2ad9df2846f9c067d90fd67dac6830"),
        Map.entry("POW","9fb135560df3e28be00bcfb15c46aa4e77031cb2235506d7d2365701d27eff98"),
        Map.entry("SW","02ff141f93fff68ecdbf45619b6558054548792a426d05eb2ff4e591813fb0cc"),
        Map.entry("HLT","bf4fc14f105fa267fc1557fa8877de033f20daf6ef304d3b57305e143f48b3df"),
        Map.entry("LOC","59b8e3b9baef0c71eac6257d516afce0f3466195ebec645ed6982bfc6a0226bd"),
        Map.entry("SYS","bed401772947c1eaf1b1544b9d00888c38e03b03b851b187840498d5e425ef3d"),
        Map.entry("TST","688351f0482664ea9b0cae68e2559861624dbd64d6f7f1d09d59c8733ed90b7d")
    );
    public static String expected(String field){
        return field==null?null:KNOWN.get(field);
    }
    public static boolean matches(HardwareSimResetStatusWitness.Row row){
        if(row==null || row.state()!=
                HardwareSimResetStatusWitness.State.MATCHED_TEXT_CANDIDATE)
            return false;
        String expected=expected(row.reviewed().field());
        return expected!=null && expected.equals(row.excerptSha256());
    }
    public static int matches(HardwareSimResetStatusWitness.Report report){
        if(report==null)return 0;
        return (int)report.rows().stream()
            .filter(HardwareSimResetStatusPublisherPins::matches).count();
    }
    /** Pure frozen-source comparison, not current-file authentication. */
    public static boolean allSevenMatch(HardwareSimResetStatusWitness.Report report){
        return report!=null && report.allSevenCandidatesMatch() &&
            report.rows().size()==KNOWN.size() &&
            matches(report)==KNOWN.size();
    }
}
