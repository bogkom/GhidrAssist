package ghidrassist.hardware;

import java.lang.ref.WeakReference;
import java.util.Objects;

/**
 * Process-local, immutable analysis input revision. The original executable
 * SHA-256 is Ghidra metadata, NOT a hash of later program analysis edits.
 * Ghidra's monotonically changed DomainObject modification number guards
 * analysis actions, undo and redo; object identity stops cross-project reuse.
 *
 * This is a foundation for future stage checkpoints. It does NOT persist
 * progress across Ghidra restarts or claim a resumable CFG implementation.
 */
public final class HardwareAnalysisRevision {
    public static final String ALGORITHM="GA12-REV1";

    /**
     * A matching arbitrary source label is not a verified executable digest.
     * This is only SHA-256 metadata syntax validation, NOT a recomputation of
     * source bytes, an author signature or proof of trusted Ghidra provenance.
     * Unknown or legacy/invalid labels remain usable as revision identifiers
     * but must never confer a CURRENT_APPROVED_NAME audit classification.
     */
    public static boolean isVerifiableExecutableSha256(String source) {
        if(source==null || source.length()!=64)return false;
        for(int i=0;i<source.length();i++) {
            char c=source.charAt(i);
            if(!(c>='0' && c<='9' ||
                    c>='a' && c<='f' ||
                    c>='A' && c<='F'))return false;
        }
        return true;
    }
    private final Object identity;
    private final long modificationNumber;
    private final String language;
    private final String sourceSha256;
    private final boolean mc68332Selected;

    private HardwareAnalysisRevision(Object identity,long modificationNumber,
            String language,String sourceSha256,boolean mc68332Selected) {
        if(identity==null || modificationNumber<0 || language==null ||
                language.isBlank())
            throw new IllegalArgumentException("Invalid Ghidra input revision");
        this.identity=identity;
        this.modificationNumber=modificationNumber;
        this.language=language;
        this.sourceSha256=sourceSha256;
        this.mc68332Selected=mc68332Selected;
    }

    public static HardwareAnalysisRevision capture(Object identity,long modificationNumber,
            String language,String originalExecutableSha256,boolean mc68332Selected) {
        return new HardwareAnalysisRevision(identity,modificationNumber,language,
            originalExecutableSha256,mc68332Selected);
    }

    public long modificationNumber() { return modificationNumber; }
    public String language() { return language; }
    public String sourceSha256() { return sourceSha256; }
    public boolean mc68332Selected() { return mc68332Selected; }

    /**
     * Non-owning receipt for evidence objects that need to remain tied to the
     * exact in-memory Program/revision without keeping a closed Program alive.
     * Package-private: only trusted hardware evidence adapters may mint/use it.
     */
    static final class Binding {
        private final WeakReference<Object> identity;
        private final long modificationNumber;
        private final String language;
        private final String sourceSha256;
        private final boolean mc68332Selected;

        private Binding(HardwareAnalysisRevision revision) {
            identity=new WeakReference<>(revision.identity);
            modificationNumber=revision.modificationNumber;
            language=revision.language;
            sourceSha256=revision.sourceSha256;
            mc68332Selected=revision.mc68332Selected;
        }

        boolean same(HardwareAnalysisRevision candidate) {
            Object program=identity.get();
            return program!=null && candidate!=null &&
                candidate.matches(program,modificationNumber,language,
                    sourceSha256,mc68332Selected);
        }
    }

    Binding binding() { return new Binding(this); }

    /**
     * Strict same-in-memory-program and same analysis input revision.
     * Never accept another Program object even if its name/hash are identical.
     */
    public boolean matches(Object currentProgram,long currentModification,
            String currentLanguage,String currentExecutableSha,
            boolean selectedMc68332) {
        return identity==currentProgram &&
            modificationNumber==currentModification &&
            language.equals(currentLanguage) &&
            Objects.equals(sourceSha256,currentExecutableSha) &&
            mc68332Selected==selectedMc68332;
    }

    public boolean same(HardwareAnalysisRevision candidate) {
        return candidate!=null &&
            matches(candidate.identity,candidate.modificationNumber,
                candidate.language,candidate.sourceSha256,candidate.mc68332Selected);
    }
}
