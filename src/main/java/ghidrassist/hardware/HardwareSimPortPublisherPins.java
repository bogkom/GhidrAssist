package ghidrassist.hardware;

import java.util.Map;

/**
 * Frozen normalized source-excerpt SHA-256 references for MC68332 Port E/F.
 *
 * Values were emitted by GitHub Actions run 48010703187 on exact head
 * bcfc2aa1adb54e9e80030da96cc977a83fde2e67 only after authenticating the
 * NXP-hosted 265-page MC68332UM PDF as SHA-256
 * 02c2cb99738dd45a785798bba3e7dcc34bb0d54fb5fba42900e6ecb8356bf28a
 * and extracting physical PDF pages 222/223 (printed D-8/D-9).
 *
 * Six pins cover register-level prose because the manual does not provide
 * independent prose paragraphs for all PE/PF or DDE/DDF bits. Sixteen pins
 * cover the individually printed PEPAR/PFPAR assignment rows. Hash equality
 * is not current-file/RAG authentication and never proves MCU pin state.
 * Do not update automatically if publisher bytes or extraction changes.
 */
public final class HardwareSimPortPublisherPins {
    private HardwareSimPortPublisherPins(){}

    private static final Map<String,String> SEMANTIC=Map.ofEntries(
        Map.entry("PORTE","a943ff8c22d768b02b6215513e869d5c0419d8dbf615fa3d58ff1c55976b4ac9"),
        Map.entry("DDRE","6ef73af9b2a3f36bb1d6567cca7b6eba91e227cf3c14be3c07ab854765dc399d"),
        Map.entry("PEPAR","a57fdcee735346b4516865775cc39b53d3e86089b1edca090361fda98e1eed37"),
        Map.entry("PORTF","7d32e92b22edb6fe9ff393f43621be32ff7374832630372e0787df6305881dba"),
        Map.entry("DDRF","4a68184c4f00beb5904fd532fd4a9cf02af48b67ffe42e5e18cbe35ebed2e923"),
        Map.entry("PFPAR","8a505caa4bdf3bcf3b1d82d7f3a71ca98ab4439ee1b4bfeb33d2e24231a93d84")
    );
    private static final Map<String,String> ASSIGNMENT=Map.ofEntries(
        Map.entry("PEPA7","a205752d650ff78aba546290f6617f620b822fb71dbeb44a5ab40cf5440100f7"),
        Map.entry("PEPA6","871c1a171f82be877d4119eea087020350b46aa66f72b05213c76dc88b951c95"),
        Map.entry("PEPA5","e0c2fe4f6532338ee9f4ba28552c7838a00edb12cec49236977d880ea94d9bdd"),
        Map.entry("PEPA4","c7a88b8c830023413aaaa306ee93533958557fb06d976858baf13f12699e9e16"),
        Map.entry("PEPA3","bdefb541efc930b4a1f23fe0a09007ef5db03425948df7077605a3ab6e5d6f6b"),
        Map.entry("PEPA2","598199d23c9af2bb62a34b11082fd13178dc5f8d84f3c0b4a3003ca8567f969d"),
        Map.entry("PEPA1","b402c75ae9bb39f97f9ea448bf97b0d34bfd19cf22be80d9a06ae47d3bc11753"),
        Map.entry("PEPA0","97a3691a6672aced7ec4e46713b27c7b6099427d0c330d83f6fe11f34752c1a8"),
        Map.entry("PFPA7","7d69c49a65ef493319483c9bc237c02aff90f5a3cb06ba931e4d6e3c7bca94b8"),
        Map.entry("PFPA6","b5a66ce873de81af9ae6d447647c1660e6e25e015ca85b47f096d8201d349236"),
        Map.entry("PFPA5","5d0f5ae33ba8633a3584ebea5821dc21217277743b0cca469b2c139fdeec52fc"),
        Map.entry("PFPA4","f4f9ae9271969e914737a78dbfc4b141d8e96e5823964049ebfcc8a0974739a5"),
        Map.entry("PFPA3","009a28360c74eb385c11586edcb62bfa185d9fc257164735c2a41e497e28d574"),
        Map.entry("PFPA2","617b7ee71a282f4a2307571ccbc68f3e6023ec4b4f2c5c2c1c89f29f2ed52873"),
        Map.entry("PFPA1","85396a81b8db34b01128af6577ac18b770f77c3aa42a436b2044c93d03bc51d2"),
        Map.entry("PFPA0","f28059e35f42ea83797988f52f53ae7978ebd6c8b1735021ecdd74e140055192")
    );

    public static String expectedSemantic(String key){
        return key==null?null:SEMANTIC.get(key);
    }
    public static String expectedAssignment(String field){
        return field==null?null:ASSIGNMENT.get(field);
    }
    public static boolean matchesSemantic(HardwareSimPortPublisherEvidence.Excerpt ex){
        if(ex==null)return false;
        String expected=expectedSemantic(ex.key());
        return expected!=null && expected.equals(ex.sha256());
    }
    public static boolean matchesAssignment(HardwareSimPortPublisherEvidence.Excerpt ex){
        if(ex==null)return false;
        String expected=expectedAssignment(ex.key());
        return expected!=null && expected.equals(ex.sha256());
    }
    public static int semanticMatches(HardwareSimPortPublisherEvidence.Report report){
        if(report==null)return 0;
        return (int)report.semanticExcerpts().stream()
            .filter(HardwareSimPortPublisherPins::matchesSemantic).count();
    }
    public static int assignmentMatches(HardwareSimPortPublisherEvidence.Report report){
        if(report==null)return 0;
        return (int)report.assignmentExcerpts().stream()
            .filter(HardwareSimPortPublisherPins::matchesAssignment).count();
    }
    /** Frozen-source equality only; current file/index bytes remain separate evidence. */
    public static boolean all22Match(HardwareSimPortPublisherEvidence.Report report){
        return report!=null && report.complete() && report.structuralMatch() &&
            report.semanticExcerpts().size()==SEMANTIC.size() &&
            report.assignmentExcerpts().size()==ASSIGNMENT.size() &&
            semanticMatches(report)==SEMANTIC.size() &&
            assignmentMatches(report)==ASSIGNMENT.size();
    }
}
