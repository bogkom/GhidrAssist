package ghidrassist.hardware;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;

/**
 * GA-06/10/16: source-only MC68332 software-watchdog service witness.
 *
 * The official CI authenticates the complete publisher PDF before supplying
 * physical pages 46 (printed 4-6) and 225 (printed D-11). This class never
 * authenticates arbitrary caller text and never proves watchdog execution.
 */
public final class HardwareSimWatchdogServiceWitness {
    private HardwareSimWatchdogServiceWitness() {}

    /** Values are source semantics only; using them never proves execution. */
    public static final int FIRST_SERVICE_BYTE=0x55;
    public static final int SECOND_SERVICE_BYTE=0xaa;
    public static final int SERVICE_PHYSICAL_PAGE=46;
    public static final int REGISTER_PHYSICAL_PAGE=225;
    public static final int MAX_PAGE_CHARS=256*1024;
    public static final String EXPECTED_PUBLISHER_SHA256=
        HardwareBitfieldSourceLedger.MC68332_PUBLIC_PDF_SHA256;
    public static final String EXPECTED_EDITION=
        HardwareBitfieldSourceLedger.MC68332_EDITION_CLAIM;

    public enum State {
        MATCHED_SOURCE_CANDIDATE,
        PROFILE_REGISTER_MISSING,
        PROFILE_GEOMETRY_DIFFERENT,
        PAGE_TEXT_MISSING,
        PAGE_IDENTITY_MISMATCH,
        REGISTER_SECTION_MISSING,
        SERVICE_SEQUENCE_MISSING_OR_REORDERED,
        READ_ZERO_MEANING_MISSING
    }

    public record Report(String device,String expectedEdition,
            String expectedPublisherSha256,State state,
            String serviceExcerptSha256,String registerExcerptSha256) {
        public Report {
            if(device==null || expectedEdition==null ||
                    expectedPublisherSha256==null || state==null)
                throw new IllegalArgumentException("Invalid SWSR source report");
            if("MC68332".equals(device)) {
                if(!EXPECTED_EDITION.equals(expectedEdition) ||
                        !EXPECTED_PUBLISHER_SHA256.equals(expectedPublisherSha256))
                    throw new IllegalArgumentException(
                        "Foreign MC68332 watchdog source identity");
                if(state==State.MATCHED_SOURCE_CANDIDATE) {
                    if(!digest(serviceExcerptSha256) ||
                            !digest(registerExcerptSha256))
                        throw new IllegalArgumentException(
                            "Positive SWSR source requires two bounded excerpt digests");
                } else if(serviceExcerptSha256!=null ||
                        registerExcerptSha256!=null)
                    throw new IllegalArgumentException(
                        "Unverified SWSR source cannot retain positive digests");
            } else if(!"UNKNOWN".equals(expectedEdition) ||
                    !"UNKNOWN".equals(expectedPublisherSha256) ||
                    state!=State.PROFILE_REGISTER_MISSING ||
                    serviceExcerptSha256!=null || registerExcerptSha256!=null)
                throw new IllegalArgumentException(
                    "Generic CPU32 cannot publish MC68332 watchdog semantics");
        }
        public boolean matched() {
            return "MC68332".equals(device) &&
                state==State.MATCHED_SOURCE_CANDIDATE;
        }
        public String markdown() {
            return "## GA-06/10/16 MC68332 SWSR software-watchdog service source\n\n"+
                "- Device: "+device+"; edition claim: "+expectedEdition+
                "; expected publisher PDF SHA-256 (CI ONLY): "+
                expectedPublisherSha256+".\n"+
                "- Source state: "+state+". Service page: printed 4-6 / PDF 46; "+
                "register page: printed D-11 / PDF 225.\n"+
                "- Static source meaning only: the documented service order is "+
                "$55 then $AA when the watchdog is enabled. This does NOT prove "+
                "SWE=1, instruction execution, timing before timeout, successful "+
                "watchdog service, a reset, or any device readback. SWSR reads "+
                "return $00 according to the source; a firmware write literal is "+
                "not a runtime register value.\n";
        }
    }

    public static Report inspect(HardwareProfiles.Profile profile,
            Map<Integer,String> rawPages) {
        if(profile==null || rawPages==null || rawPages.size()>4)
            throw new IllegalArgumentException("Invalid SWSR source input");
        if(!profile.concreteDevice || !"MC68332".equals(profile.id))
            return new Report(profile.id,"UNKNOWN","UNKNOWN",
                State.PROFILE_REGISTER_MISSING,null,null);
        var reg=profile.register("SWSR");
        if(reg==null)
            return negative(profile.id,State.PROFILE_REGISTER_MISSING);
        if(reg.offset!=0x0a27 || reg.widthBits!=8 ||
                reg.access!=HardwareProfiles.Access.SUPERVISOR)
            return negative(profile.id,State.PROFILE_GEOMETRY_DIFFERENT);

        String rawService=rawPage(rawPages,SERVICE_PHYSICAL_PAGE);
        String rawRegister=rawPage(rawPages,REGISTER_PHYSICAL_PAGE);
        if(rawService==null || rawRegister==null)
            return negative(profile.id,State.PAGE_TEXT_MISSING);
        if(!printedFolio(rawService,"4-6") ||
                !printedFolio(rawRegister,"D-11"))
            return negative(profile.id,State.PAGE_IDENTITY_MISMATCH);
        String service=normalize(rawService);
        String register=normalize(rawRegister);
        if(!service.contains("SYSTEM INTEGRATION MODULE") ||
                !register.contains("REGISTER SUMMARY"))
            return negative(profile.id,State.PAGE_IDENTITY_MISMATCH);

        int first=service.indexOf("WRITE $55 TO SWSR");
        int second=service.indexOf("WRITE $AA TO SWSR");
        int order=service.indexOf("BOTH WRITES MUST OCCUR BEFORE TIME-OUT");
        if(first<0 || second<=first || order<=second ||
                !service.substring(second,Math.min(service.length(),order+220))
                    .contains("IN THE ORDER LISTED"))
            return negative(profile.id,State.SERVICE_SEQUENCE_MISSING_OR_REORDERED);

        int section=register.indexOf("D.2.15 SWSR");
        int next=register.indexOf("D.2.16",Math.max(0,section));
        if(section<0 || next<=section ||
                !register.substring(section,next).contains("$YFFA27"))
            return negative(profile.id,State.REGISTER_SECTION_MISSING);
        String swsr=register.substring(section,next);
        if(!swsr.contains("SOFTWARE WATCHDOG IS ENABLED") ||
                !swsr.contains("SERVICE SEQUENCE MUST BE WRITTEN") ||
                !swsr.contains("WHEN READ, SWSR ALWAYS RETURNS $00"))
            return negative(profile.id,State.READ_ZERO_MEANING_MISSING);

        String serviceExcerpt=service.substring(first,
            Math.min(service.length(),order+220));
        return new Report(profile.id,EXPECTED_EDITION,
            EXPECTED_PUBLISHER_SHA256,State.MATCHED_SOURCE_CANDIDATE,
            sha256(serviceExcerpt),sha256(swsr));
    }

    private static Report negative(String device,State state) {
        return new Report(device,EXPECTED_EDITION,
            EXPECTED_PUBLISHER_SHA256,state,null,null);
    }
    private static String rawPage(Map<Integer,String> rawPages,int number) {
        String raw=rawPages.get(number);
        if(raw==null || raw.isBlank())return null;
        if(raw.length()>MAX_PAGE_CHARS)
            throw new IllegalArgumentException("Oversized SWSR source page");
        return raw;
    }
    private static boolean printedFolio(String raw,String expected) {
        var hint=ManualPrintedPage.fromText(raw);
        return expected.equalsIgnoreCase(hint.label()) &&
            "PDF_TEXT_HEADER_CANDIDATE".equals(hint.confidence());
    }
    private static String normalize(String value) {
        return value.replace('\u2014','-').replace('\u2013','-')
            .replace('\u00a0',' ').replace("\u00ad","")
            .replaceAll("\\s+"," ").strip().toUpperCase(Locale.ROOT);
    }
    private static boolean digest(String value) {
        return value!=null && value.matches("[0-9a-f]{64}");
    }
    private static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch(NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
