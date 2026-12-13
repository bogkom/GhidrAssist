package ghidrassist.agent.react;

import java.lang.ref.Reference;
import java.lang.ref.ReferenceQueue;
import java.lang.ref.WeakReference;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.WeakHashMap;

/**
 * GA-12/15: read-only bridge between a real ReAct findings cache and the
 * authenticated, process-local Automation API. Never runs a model, accepts
 * a remote finding, resumes an LLM conversation or authorizes Apply.
 *
 * Weak identity keys permit independent evidence for distinct Program
 * objects even when their equals()/hashCode() methods compare equal.
 * Collected owners are removed without retaining their Programs.
 */
public final class AgenticEvidenceRegistry<K> {
    private static final AgenticEvidenceRegistry<Object> SHARED =
        new AgenticEvidenceRegistry<>();

    public static AgenticEvidenceRegistry<Object> shared() {
        return SHARED;
    }

    private static final class Bound<K> {
        final WeakReference<K> owner;
        final long revision;
        final String importSha;
        final String run;
        final FindingsCache findings;
        final Runnable onInvalidated;
        String state="RUNNING";
        // Exact provenance revision at the first terminal SUCCESS. The
        // mutable source cache must never be able to make this run complete
        // again after late callbacks, scoring edits or a clear/repopulate.
        long successfulSourceRevision=-1;
        Bound(K owner,long revision,String importSha,FindingsCache findings,
                Runnable onInvalidated) {
            this.owner=new WeakReference<>(owner);
            this.revision=revision;
            this.importSha=importSha;
            this.findings=findings;
            this.onInvalidated=onInvalidated;
            this.run=UUID.randomUUID().toString();
        }
    }

    /** A truthful *page of retained findings*, not proof of full analysis. */
    public static final class EvidencePage {
        private final String run;
        private final long programRevision;
        private final String importSha256;
        private final String state;
        private final boolean complete;
        private final FindingsCache.FindingsPage findings;
        private final boolean runSourceComplete;

        private EvidencePage(String run,long programRevision,String importSha256,
                String state,boolean complete,FindingsCache.FindingsPage findings,
                boolean runSourceComplete) {
            if(run==null || run.isBlank() || programRevision<0 ||
                    importSha256==null || !validState(state) || findings==null)
                throw new IllegalArgumentException(
                    "Invalid Agentic evidence-page receipt");
            try {
                UUID.fromString(run);
            } catch(IllegalArgumentException invalidRun) {
                throw new IllegalArgumentException(
                    "Invalid Agentic evidence run identity",invalidRun);
            }
            if(runSourceComplete && (!"SUCCESS".equals(state) ||
                    !importSha256.matches("(?i)[a-f0-9]{64}") ||
                    findings.retainedCount()==0 ||
                    findings.sourceIncomplete() || findings.evictedCount()!=0))
                throw new IllegalArgumentException(
                    "Contradictory Agentic whole-source receipt");
            if(complete && (!runSourceComplete || !findings.complete()))
                throw new IllegalArgumentException(
                    "Contradictory Agentic complete-page receipt");
            this.run=run;
            this.programRevision=programRevision;
            this.importSha256=importSha256;
            this.state=state;
            this.complete=complete;
            this.findings=findings;
            this.runSourceComplete=runSourceComplete;
        }

        public String run() { return run; }
        public long programRevision() { return programRevision; }
        public String importSha256() { return importSha256; }
        public String state() { return state; }
        public boolean complete() { return complete; }
        public FindingsCache.FindingsPage findings() { return findings; }
        public boolean runSourceComplete() { return runSourceComplete; }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof EvidencePage page))return false;
            return programRevision==page.programRevision &&
                complete==page.complete &&
                runSourceComplete==page.runSourceComplete &&
                run.equals(page.run) &&
                importSha256.equals(page.importSha256) &&
                state.equals(page.state) && findings.equals(page.findings);
        }

        @Override public int hashCode() {
            return Objects.hash(run,programRevision,importSha256,state,
                complete,findings,runSourceComplete);
        }

        @Override public String toString() {
            return "EvidencePage[run="+run+", programRevision="+programRevision+
                ", importSha256="+importSha256+", state="+state+
                ", complete="+complete+", findings="+findings+
                ", runSourceComplete="+runSourceComplete+"]";
        }
    }

    /**
     * Chronological untrusted MODEL summaries with absolute ordinal numbers.
     * This is a read-only run-local receipt, never model/approval state and
     * never proof of full evidence completeness or authorization to resume.
     */
    public static final class HistoryPage {
        private final String run;
        private final long programRevision;
        private final String importSha256;
        private final String state;
        private final FindingsCache.IterationPage history;

        private HistoryPage(String run,long programRevision,String importSha256,
                String state,FindingsCache.IterationPage history) {
            if(run==null || run.isBlank() || programRevision<0 ||
                    importSha256==null || !validState(state) || history==null)
                throw new IllegalArgumentException(
                    "Invalid Agentic history-page receipt");
            try {
                UUID.fromString(run);
            } catch(IllegalArgumentException invalidRun) {
                throw new IllegalArgumentException(
                    "Invalid Agentic history run identity",invalidRun);
            }
            this.run=run;
            this.programRevision=programRevision;
            this.importSha256=importSha256;
            this.state=state;
            this.history=history;
        }

        public String run() { return run; }
        public long programRevision() { return programRevision; }
        public String importSha256() { return importSha256; }
        public String state() { return state; }
        public FindingsCache.IterationPage history() { return history; }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof HistoryPage page))return false;
            return programRevision==page.programRevision &&
                run.equals(page.run) &&
                importSha256.equals(page.importSha256) &&
                state.equals(page.state) && history.equals(page.history);
        }

        @Override public int hashCode() {
            return Objects.hash(run,programRevision,importSha256,state,history);
        }

        @Override public String toString() {
            return "HistoryPage[run="+run+", programRevision="+programRevision+
                ", importSha256="+importSha256+", state="+state+
                ", history="+history+"]";
        }
    }

    private static boolean validState(String state) {
        if(state==null)return false;
        return switch(state) {
            case "RUNNING","SUCCESS","CANCELLED","MAX_ITERATIONS",
                 "MAX_TOOLS","ERROR" -> true;
            default -> false;
        };
    }

    /**
     * WeakHashMap indexes by equals(), which collides across independent
     * Program wrappers. A stored key is weak, but hashes and compares by
     * referent identity. Temporary lookup keys are never retained.
     */
    private static final class OwnerKey<T> extends WeakReference<T> {
        private final int hash;
        OwnerKey(T owner,ReferenceQueue<T> queue) {
            super(owner,queue);
            hash=System.identityHashCode(owner);
        }
        @Override public int hashCode() { return hash; }
        @Override public boolean equals(Object candidate) {
            if(this==candidate)return true;
            if(!(candidate instanceof OwnerKey<?> other))return false;
            Object owner=get();
            return owner!=null && owner==other.get();
        }
    }

    private final ReferenceQueue<K> collectedOwners=new ReferenceQueue<>();
    private final Map<OwnerKey<K>,Bound<K>> programs=new HashMap<>();
    // A FindingsCache is one run's mutable provenance. Reusing it even
    // after invalidate() lets an old callback confuse two generations
    // if the caller still uses the legacy completion overload. Keep a
    // weak single-use allocation ledger: neither the owner nor cache is
    // retained solely for this safety gate.
    private final Map<FindingsCache,Boolean> allocatedCaches=new WeakHashMap<>();

    /** Called only while the registry monitor is held. */
    private void discardCollectedOwners() {
        Reference<? extends K> key;
        while((key=collectedOwners.poll())!=null)
            programs.remove(key);
    }

    /** Called only while the registry monitor is held. */
    private Bound<K> ownerBinding(K owner) {
        discardCollectedOwners();
        return programs.get(new OwnerKey<>(owner,null));
    }

    public String begin(K owner,long revision,String importSha,
                        FindingsCache findings) {
        return begin(owner,revision,importSha,findings,null);
    }

    /**
     * Optional cancellation belongs to this exact run. Production ReAct
     * registers its own cancel callback; synthetic/static users can omit it.
     * Invalidation removes the source before invoking any callback.
     */
    public String begin(K owner,long revision,String importSha,
                        FindingsCache findings,Runnable onInvalidated) {
        if(owner==null || revision<0 || findings==null)
            throw new IllegalArgumentException("Missing evidence Program or revision");
        Runnable previousCancellation=null;
        String run;
        synchronized(this) {
            Bound<K> existing=ownerBinding(owner);
            // A caller cannot pass one mutable findings cache to two Program
            // owners. Separate run tokens alone would not isolate its rows,
            // revisions or source-incomplete status.
            for(Bound<K> another:programs.values()) {
                K distinctOwner=another.owner.get();
                if(distinctOwner!=null && distinctOwner!=owner &&
                        another.findings==findings)
                    throw new IllegalArgumentException(
                        "Agentic findings cache already bound to another Program");
            }
            // Reject cache reuse BEFORE replacing/cancelling the old run.
            // Even after invalidation, old asynchronous listeners may still
            // hold this mutable cache and attempt a late completion.
            if(allocatedCaches.containsKey(findings))
                throw new IllegalArgumentException(
                    "Agentic findings cache already used by an earlier run");
            // Publish a new generation only for the same exact owner.
            // Equals-equivalent Programs retain independent run bindings.
            Bound<K> bound=new Bound<>(owner,revision,
                importSha==null?"UNKNOWN":importSha,findings,onInvalidated);
            allocatedCaches.put(findings,Boolean.TRUE);
            programs.put(new OwnerKey<>(owner,collectedOwners),bound);
            run=bound.run;
            if(existing!=null && "RUNNING".equals(existing.state))
                previousCancellation=existing.onInvalidated;
        }
        // Never invoke provider cancellation while holding the registry lock:
        // providers may synchronously call finish() on the old run.
        if(previousCancellation!=null)previousCancellation.run();
        return run;
    }

    /**
     * Complete only a precise run generation. A late provider callback
     * must not finish another run, even for the same Program and cache
     * object. Null/unknown tokens are harmless no-ops for async callers.
     */
    public synchronized void finish(K owner,FindingsCache findings,
            String expectedRun,String outcome) {
        if(owner==null || findings==null || expectedRun==null)return;
        Bound<K> bound=ownerBinding(owner);
        if(bound!=null && bound.owner.get()==owner && bound.findings==findings &&
                bound.run.equals(expectedRun) && "RUNNING".equals(bound.state)) {
            String terminal=switch(outcome==null?"":outcome) {
                case "SUCCESS" -> "SUCCESS";
                case "CANCELLED" -> "CANCELLED";
                case "MAX_ITERATIONS" -> "MAX_ITERATIONS";
                case "MAX_TOOLS" -> "MAX_TOOLS";
                default -> "ERROR";
            };
            // Page() acquires the same locks in registry -> findings order.
            // A source callback racing this receipt is either included
            // before SUCCESS or makes the subsequent revision mismatch.
            if("SUCCESS".equals(terminal))
                bound.successfulSourceRevision=findings.currentRevision();
            bound.state=terminal;
        }
    }

    /**
     * Legacy in-process completion contract. Safe only because begin()
     * refuses rebinding any previously registered FindingsCache object.
     * New async producers MUST use the exact generation-token overload.
     */
    @Deprecated
    public synchronized void finish(K owner,FindingsCache findings,String outcome) {
        if(owner==null || findings==null)return;
        Bound<K> bound=ownerBinding(owner);
        if(bound!=null && bound.findings==findings)
            finish(owner,findings,bound.run,outcome);
    }

    /** Shared owner/revision/run fence for findings and history pages. */
    private Bound<K> checkedPageOwner(K owner,long revision,String importSha,
            int offset,String expectedRun,Long expectedFindingsRevision) {
        if(owner==null || revision<0)
            throw new IllegalArgumentException("No active Program to inspect");
        Bound<K> bound=ownerBinding(owner);
        if(bound==null || bound.owner.get()!=owner)
            throw new IllegalStateException("No Agentic findings for current Program");
        String sha=importSha==null?"UNKNOWN":importSha;
        if(bound.revision!=revision || !bound.importSha.equals(sha))
            throw new IllegalStateException("Agentic findings Program revision changed");
        if(offset>0 && (expectedRun==null || expectedFindingsRevision==null))
            throw new IllegalArgumentException(
                "Nonzero offset requires expected_run and expected_findings_revision");
        if(expectedRun!=null && !bound.run.equals(expectedRun))
            throw new IllegalStateException("Agentic run changed during pagination");
        return bound;
    }

    public synchronized EvidencePage page(K owner,long revision,String importSha,
            int offset,int limit,String expectedRun,Long expectedFindingsRevision) {
        Bound<K> bound=checkedPageOwner(owner,revision,importSha,offset,
            expectedRun,expectedFindingsRevision);
        synchronized(bound.findings) {
            FindingsCache.FindingsPage page=expectedFindingsRevision==null ?
                bound.findings.page(offset,limit) :
                bound.findings.page(offset,limit,expectedFindingsRevision);
            // The run-level flag is not tied to page size or offset. It
            // attests only the unchanged terminal retained source, never
            // exhaustive firmware analysis or authenticated authorship.
            boolean runSourceComplete="SUCCESS".equals(bound.state) &&
                bound.successfulSourceRevision==page.revision() &&
                bound.findings.retainedSourceComplete() &&
                bound.importSha.matches("(?i)[a-f0-9]{64}");
            return new EvidencePage(bound.run,bound.revision,bound.importSha,
                bound.state,runSourceComplete && page.complete(),page,runSourceComplete);
        }
    }

    /**
     * History pages use the SAME monotone source revision as finding pages.
     * For nonzero offsets an exact run id and pinned generation are required.
     * A history receipt cannot upgrade an incomplete findings checkpoint.
     */
    public synchronized HistoryPage historyPage(K owner,long revision,String importSha,
            int offset,int limit,String expectedRun,Long expectedFindingsRevision) {
        Bound<K> bound=checkedPageOwner(owner,revision,importSha,offset,
            expectedRun,expectedFindingsRevision);
        FindingsCache.IterationPage history=expectedFindingsRevision==null ?
            bound.findings.iterationPage(offset,limit) :
            bound.findings.iterationPage(offset,limit,expectedFindingsRevision);
        return new HistoryPage(bound.run,bound.revision,bound.importSha,
            bound.state,history);
    }

    public void invalidate(K owner) {
        Runnable callback=null;
        synchronized(this) {
            if(owner!=null) {
                Bound<K> bound=ownerBinding(owner);
                // Do not delete or cancel an equals()-equivalent but
                // different Program. This guard also protects key identity.
                if(bound!=null && bound.owner.get()==owner) {
                    programs.remove(new OwnerKey<>(owner,null));
                    if("RUNNING".equals(bound.state))
                        callback=bound.onInvalidated;
                }
            }
        }
        // No registry lock is held: cancelling a ReAct future synchronously
        // may trigger a completion handler that re-enters finish().
        if(callback!=null)callback.run();
    }
}
