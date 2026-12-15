package ghidrassist.agent.react;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Accumulates findings/evidence during analysis.
 * Tracks what tools discovered and maintains relevance scoring.
 * Enhanced with BinAssist keyword-based scoring for automatic relevance detection.
 */
public class FindingsCache {

    // BinAssist keyword scoring constants
    public static final int RELEVANCE_HIGH = 9;
    public static final int RELEVANCE_MEDIUM = 6;
    public static final int RELEVANCE_LOW = 3;

    // High-relevance keywords (security, vulnerabilities, critical findings)
    private static final Set<String> HIGH_KEYWORDS = new HashSet<>(Arrays.asList(
        "vulnerability", "exploit", "buffer overflow", "unsafe", "injection",
        "backdoor", "malware", "shellcode", "rop chain", "heap spray",
        "use after free", "double free", "stack overflow", "format string",
        "integer overflow", "null pointer", "race condition", "privilege",
        "escalation", "arbitrary code", "remote code execution"
    ));

    // Medium-relevance keywords (structural, functional analysis)
    private static final Set<String> MEDIUM_KEYWORDS = new HashSet<>(Arrays.asList(
        "function", "address", "reference", "import", "export",
        "symbol", "call", "jump", "branch", "loop", "condition",
        "parameter", "return", "register", "stack", "heap",
        "pointer", "structure", "class", "method", "variable",
        "string", "constant", "offset", "section", "segment"
    ));

    // Default relevance for findings without keyword matches
    private static final int DEFAULT_RELEVANCE = RELEVANCE_LOW;

    public static class Finding {
        private final String fact;
        private final String evidence;
        private final String toolUsed;
        private final long timestamp;
        private int relevance;  // Mutable - can be updated
        /** Cache-owned findings invalidate page revisions on public score edits. */
        private final Runnable onRelevanceChange;
        private final Object ownerLock;
        // A caller may retain a Finding after eviction/clear. Its score
        // is no longer part of this run and must not bump a new page epoch.
        private boolean retained=true;

        public Finding(String fact, String evidence, String toolUsed, int relevance) {
            this(fact,evidence,toolUsed,relevance,null,null);
        }
        private Finding(String fact,String evidence,String toolUsed,
                int relevance,Runnable onRelevanceChange,Object ownerLock) {
            this.fact = fact;
            this.evidence = evidence;
            this.toolUsed = toolUsed;
            this.relevance = relevance;
            this.timestamp = System.currentTimeMillis();
            this.onRelevanceChange=onRelevanceChange;
            this.ownerLock=ownerLock;
        }

        public String getFact() { return fact; }
        public String getEvidence() { return evidence; }
        public String getToolUsed() { return toolUsed; }
        public int getRelevance() { return relevance; }
        public long getTimestamp() { return timestamp; }

        public void setRelevance(int relevance) {
            if(ownerLock!=null) {
                synchronized(ownerLock) {
                    updateRelevance(relevance);
                }
            } else updateRelevance(relevance);
        }
        private void updateRelevance(int relevance) {
            int boundedScore=Math.max(0,Math.min(10,relevance));
            if(this.relevance!=boundedScore) {
                this.relevance=boundedScore;
                if(retained && onRelevanceChange!=null)onRelevanceChange.run();
            }
        }
    }

    public static final int MAX_FINDINGS_LIMIT = 1000;
    public static final int MAX_FACT_CHARS = 2048;
    public static final int MAX_EVIDENCE_CHARS = 2048;
    public static final int MAX_TOOL_TEXT_SCAN = 128 * 1024;
    public static final int MAX_ITERATION_SUMMARIES = 100;
    public static final int MAX_ITERATION_SUMMARY_CHARS = 2048;
    private long totalIterationSummaries;
    private long acceptedFindings;
    private long evictedFindings;
    // An uncited finding can remain in the ranked cache as a hypothesis,
    // but no terminal run may certify the findings set as source-complete.
    // Count accepted omissions, not just retained rows: pruning cannot
    // erase earlier evidence gaps.
    private long unattributedFindings;
    // Monotone revision of ALL evidence associated with a run, including
    // iteration summaries. Consumers must not stitch snapshots taken on
    // opposite sides of a source mutation, even when ranked rows match.
    private long findingsRevision;
    public static final int MAX_PAGE_SIZE=100;

    /** Current source generation without sorting or copying retained rows. */
    synchronized long currentRevision() { return findingsRevision; }

    /** Whole retained source, independent of the requested page window.
     * The registry holds this same cache monitor while taking its page
     * snapshot and consulting this flag, so no late source edit can split
     * the two observations across revisions.
     */
    synchronized boolean retainedSourceComplete() {
        return !findings.isEmpty() && !sourceIncomplete &&
            evictedFindings==0 && unattributedFindings==0;
    }

    /**
     * One immutable terminal-source generation for ReActResult. The private
     * constructor prevents callers from attaching a fabricated completeness
     * flag to independently copied findings and iteration history.
     */
    static final class TerminalSnapshot {
        private final long revision;
        private final boolean sourceComplete;
        private final List<String> findings;
        private final List<String> iterationSummaries;

        private TerminalSnapshot(long revision,boolean sourceComplete,
                List<String> findings,List<String> iterationSummaries) {
            if(revision<0 || findings==null || iterationSummaries==null)
                throw new IllegalArgumentException("Invalid terminal source snapshot");
            this.revision=revision;
            this.sourceComplete=sourceComplete;
            this.findings=List.copyOf(findings);
            this.iterationSummaries=List.copyOf(iterationSummaries);
        }

        long revision() { return revision; }
        boolean sourceComplete() { return sourceComplete; }
        List<String> findings() { return findings; }
        List<String> iterationSummaries() { return iterationSummaries; }
    }

    /**
     * Capture result findings, model history and completeness under one cache
     * monitor. ReActResult must not combine copies observed across revisions.
     */
    synchronized TerminalSnapshot terminalSnapshot() {
        return new TerminalSnapshot(findingsRevision,retainedSourceComplete(),
            findings.stream().map(Finding::getFact).toList(),
            new ArrayList<>(iterationSummaries));
    }

    /** Immutable evidence copies, not mutable references to cache Findings. */
    public record FindingView(String fact,String evidence,String toolUsed,
                              int relevance,long timestamp) {}

    /**
     * Sealed page receipt produced only by this cache. Public callers can
     * inspect a page but cannot manufacture retained-count/completeness
     * metadata that did not come from one synchronized cache snapshot.
     */
    public static final class FindingsPage {
        private final long revision;
        private final int offset;
        private final int limit;
        private final int retainedCount;
        private final long acceptedCount;
        private final long evictedCount;
        private final boolean sourceIncomplete;
        private final boolean hasMore;
        private final boolean complete;
        private final List<FindingView> rows;

        private FindingsPage(long revision,int offset,int limit,int retainedCount,
                long acceptedCount,long evictedCount,boolean sourceIncomplete,
                boolean hasMore,boolean complete,List<FindingView> rows) {
            if(revision<0 || offset<0 || limit<1 || limit>MAX_PAGE_SIZE ||
                    retainedCount<0 || retainedCount>MAX_FINDINGS_LIMIT ||
                    acceptedCount<retainedCount || evictedCount<0 ||
                    evictedCount>acceptedCount || rows==null)
                throw new IllegalArgumentException("Invalid findings page receipt");
            int start=Math.min(offset,retainedCount);
            int expectedRows=Math.min(limit,retainedCount-start);
            boolean expectedMore=start+expectedRows<retainedCount;
            if(rows.size()!=expectedRows || hasMore!=expectedMore ||
                    complete && (offset!=0 || hasMore || sourceIncomplete ||
                        evictedCount!=0))
                throw new IllegalArgumentException(
                    "Contradictory findings page receipt");
            this.revision=revision;
            this.offset=offset;
            this.limit=limit;
            this.retainedCount=retainedCount;
            this.acceptedCount=acceptedCount;
            this.evictedCount=evictedCount;
            this.sourceIncomplete=sourceIncomplete;
            this.hasMore=hasMore;
            this.complete=complete;
            this.rows=List.copyOf(rows);
        }

        public long revision() { return revision; }
        public int offset() { return offset; }
        public int limit() { return limit; }
        public int retainedCount() { return retainedCount; }
        public long acceptedCount() { return acceptedCount; }
        public long evictedCount() { return evictedCount; }
        public boolean sourceIncomplete() { return sourceIncomplete; }
        public boolean hasMore() { return hasMore; }
        public boolean complete() { return complete; }
        public List<FindingView> rows() { return rows; }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof FindingsPage page))return false;
            return revision==page.revision && offset==page.offset &&
                limit==page.limit && retainedCount==page.retainedCount &&
                acceptedCount==page.acceptedCount &&
                evictedCount==page.evictedCount &&
                sourceIncomplete==page.sourceIncomplete &&
                hasMore==page.hasMore && complete==page.complete &&
                rows.equals(page.rows);
        }

        @Override public int hashCode() {
            return Objects.hash(revision,offset,limit,retainedCount,
                acceptedCount,evictedCount,sourceIncomplete,hasMore,complete,rows);
        }

        @Override public String toString() {
            return "FindingsPage[revision="+revision+", offset="+offset+
                ", limit="+limit+", retainedCount="+retainedCount+
                ", acceptedCount="+acceptedCount+", evictedCount="+evictedCount+
                ", sourceIncomplete="+sourceIncomplete+", hasMore="+hasMore+
                ", complete="+complete+", rows="+rows+"]";
        }
    }

    /**
     * Refuse stale page stitching. The first page supplies its revision;
     * later pages must use exactly the same cache generation.
     */
    public synchronized FindingsPage page(int offset,int limit,long requiredRevision) {
        if(requiredRevision!=findingsRevision)
            throw new IllegalStateException("Stale findings page / analysis revision");
        return page(offset,limit);
    }

    /**
     * GA-15 deterministic relevance-ranked pagination of the RETAINED
     * evidence. Explicitly labels all omitted findings and source truncation.
     * Page coordinates do not imply stable snapshot identity across updates:
     * the caller must not stitch pages from different cache revisions.
     */
    public synchronized FindingsPage page(int offset,int limit) {
        if(offset<0 || limit<1 || limit>MAX_PAGE_SIZE)
            throw new IllegalArgumentException("Invalid bounded findings page");
        List<Finding> ordered=new ArrayList<>(findings);
        ordered.sort(Comparator.comparingInt(Finding::getRelevance).reversed());
        int start=Math.min(offset,ordered.size());
        int end=(int)Math.min((long)ordered.size(),(long)start+limit);
        List<FindingView> views=new ArrayList<>();
        for(Finding finding:ordered.subList(start,end))
            views.add(new FindingView(finding.getFact(),
                finding.getEvidence(),finding.getToolUsed(),
                finding.getRelevance(),finding.getTimestamp()));
        boolean more=end<ordered.size();
        return new FindingsPage(findingsRevision,offset,limit,ordered.size(),
            acceptedFindings,evictedFindings,sourceIncomplete,more,
            offset==0 && !more && !sourceIncomplete &&
                evictedFindings==0 && unattributedFindings==0,
            views);
    }


    /**
     * Read-only model iteration history, distinct from ranked tool findings.
     * Each ordinal is the absolute one-based iteration number within this
     * cache generation, even when the oldest summaries have been evicted.
     * Content is untrusted model text, never an executed step or authority.
     */
    public record IterationView(long ordinal,String summary) {}

    /**
     * Sealed chronological-history receipt. The source revision, absolute
     * ordinals and omission counters can only be emitted by this cache.
     */
    public static final class IterationPage {
        private final long revision;
        private final int offset;
        private final int limit;
        private final int retainedCount;
        private final long totalAccepted;
        private final long omittedPrior;
        private final boolean sourceIncomplete;
        private final boolean historyIncomplete;
        private final boolean hasMore;
        private final List<IterationView> rows;

        private IterationPage(long revision,int offset,int limit,int retainedCount,
                long totalAccepted,long omittedPrior,boolean sourceIncomplete,
                boolean historyIncomplete,boolean hasMore,List<IterationView> rows) {
            if(revision<0 || offset<0 || limit<1 || limit>MAX_PAGE_SIZE ||
                    retainedCount<0 || retainedCount>MAX_ITERATION_SUMMARIES ||
                    totalAccepted<retainedCount || omittedPrior<0 ||
                    omittedPrior!=totalAccepted-retainedCount || rows==null)
                throw new IllegalArgumentException("Invalid iteration page receipt");
            int start=Math.min(offset,retainedCount);
            int expectedRows=Math.min(limit,retainedCount-start);
            boolean expectedMore=start+expectedRows<retainedCount;
            if(rows.size()!=expectedRows || hasMore!=expectedMore ||
                    omittedPrior>0 && (!historyIncomplete || !sourceIncomplete))
                throw new IllegalArgumentException(
                    "Contradictory iteration page receipt");
            for(int i=0;i<rows.size();i++) {
                IterationView row=rows.get(i);
                long expectedOrdinal=omittedPrior+start+i+1L;
                if(row==null || row.ordinal()!=expectedOrdinal)
                    throw new IllegalArgumentException(
                        "Invalid iteration page ordinal");
            }
            this.revision=revision;
            this.offset=offset;
            this.limit=limit;
            this.retainedCount=retainedCount;
            this.totalAccepted=totalAccepted;
            this.omittedPrior=omittedPrior;
            this.sourceIncomplete=sourceIncomplete;
            this.historyIncomplete=historyIncomplete;
            this.hasMore=hasMore;
            this.rows=List.copyOf(rows);
        }

        public long revision() { return revision; }
        public int offset() { return offset; }
        public int limit() { return limit; }
        public int retainedCount() { return retainedCount; }
        public long totalAccepted() { return totalAccepted; }
        public long omittedPrior() { return omittedPrior; }
        public boolean sourceIncomplete() { return sourceIncomplete; }
        public boolean historyIncomplete() { return historyIncomplete; }
        public boolean hasMore() { return hasMore; }
        public List<IterationView> rows() { return rows; }

        @Override public boolean equals(Object other) {
            if(this==other)return true;
            if(!(other instanceof IterationPage page))return false;
            return revision==page.revision && offset==page.offset &&
                limit==page.limit && retainedCount==page.retainedCount &&
                totalAccepted==page.totalAccepted &&
                omittedPrior==page.omittedPrior &&
                sourceIncomplete==page.sourceIncomplete &&
                historyIncomplete==page.historyIncomplete &&
                hasMore==page.hasMore && rows.equals(page.rows);
        }

        @Override public int hashCode() {
            return Objects.hash(revision,offset,limit,retainedCount,
                totalAccepted,omittedPrior,sourceIncomplete,
                historyIncomplete,hasMore,rows);
        }

        @Override public String toString() {
            return "IterationPage[revision="+revision+", offset="+offset+
                ", limit="+limit+", retainedCount="+retainedCount+
                ", totalAccepted="+totalAccepted+", omittedPrior="+omittedPrior+
                ", sourceIncomplete="+sourceIncomplete+
                ", historyIncomplete="+historyIncomplete+
                ", hasMore="+hasMore+", rows="+rows+"]";
        }
    }

    /** Reject stitching iteration history across any findings/source edit. */
    public synchronized IterationPage iterationPage(int offset,int limit,
            long requiredRevision) {
        if(requiredRevision!=findingsRevision)
            throw new IllegalStateException("Stale Agentic iteration history revision");
        return iterationPage(offset,limit);
    }

    /**
     * Bounded, immutable slice of retained iteration history in chronological
     * order. A displayed page is NOT proof of complete history, successful
     * analysis, provenance authenticity, or permission to resume a model.
     */
    public synchronized IterationPage iterationPage(int offset,int limit) {
        if(offset<0 || limit<1 || limit>MAX_PAGE_SIZE)
            throw new IllegalArgumentException("Invalid bounded iteration page");
        int count=iterationSummaries.size();
        int start=Math.min(offset,count);
        int end=(int)Math.min((long)count,(long)start+limit);
        long omitted=totalIterationSummaries-count;
        List<IterationView> views=new ArrayList<>(end-start);
        for(int i=start;i<end;i++)
            views.add(new IterationView(omitted+i+1,iterationSummaries.get(i)));
        return new IterationPage(findingsRevision,offset,limit,count,
            totalIterationSummaries,omitted,sourceIncomplete,
            iterationHistoryIncomplete,end<count,views);
    }

    // Persist structural source truncation independently of ranked findings.
    // A 1-item findings budget may evict even a score-10 warning when another
    // score-10 finding was encountered first; it must never hide this fact.
    private boolean sourceIncomplete;
    private static final String SOURCE_INCOMPLETE_WARNING =
        "SOURCE INCOMPLETE: some tool output was not inspected; " +
        "retrieve the original tool source before claiming completeness.";
    public synchronized boolean isSourceIncomplete() { return sourceIncomplete; }
    /** Legacy text renderers must carry the same loss receipts as pages. */
    private String evidenceOmissionWarning() {
        if(evictedFindings==0 && unattributedFindings==0)return "";
        return "EVIDENCE INCOMPLETE: "+evictedFindings+
            " accepted findings evicted by the relevance budget; "+
            unattributedFindings+
            " accepted findings lacked evidence or tool attribution. "+
            "Do not claim a complete inventory; consult original tool outputs.";
    }

    private String textWarnings() {
        String omitted=evidenceOmissionWarning();
        if(!sourceIncomplete)return omitted;
        return omitted.isEmpty() ? SOURCE_INCOMPLETE_WARNING :
            SOURCE_INCOMPLETE_WARNING+"\n"+omitted;
    }

    /** A top-N view is not the whole retained snapshot, even if the
     * paginated run can still be fully source-complete. Keep this
     * distinct from actual source omission and stale-page receipts.
     */
    private String previewCoverage(int shown) {
        int omitted=findings.size()-shown;
        return omitted>0 ? "PREVIEW ONLY: showing "+shown+" of "+
            findings.size()+" retained findings; "+omitted+
            " retained findings omitted from this text view." : "";
    }

    private static String combineWarnings(String warnings,String preview) {
        if(preview.isEmpty())return warnings;
        return warnings.isEmpty() ? preview : warnings+"\n"+preview;
    }

    /**
     * Record discarded provider bytes independently from ranked findings.
     * A tiny result budget must never evict the only evidence of source loss.
     * Invalidate previously issued pages on the first loss event.
     */
    public synchronized void markSourceIncomplete() {
        if(!sourceIncomplete) {
            sourceIncomplete=true;
            findingsRevision++;
        }
    }

    /**
     * Copy a bounded, well-formed UTF-16 prefix. An invalid isolated surrogate
     * is omitted, and a valid pair is NEVER split at the display boundary.
     * Callers retaining source evidence must separately record any loss.
     */
    private static String safePrefix(String input,int max) {
        int end=Math.min(input.length(),max);
        StringBuilder result=new StringBuilder(end);
        for(int i=0;i<end;i++) {
            char c=input.charAt(i);
            if(Character.isHighSurrogate(c)) {
                if(i+1<end && Character.isLowSurrogate(input.charAt(i+1)))
                    result.append(c).append(input.charAt(++i));
            } else if(!Character.isLowSurrogate(c)) {
                result.append(c);
            }
        }
        return result.toString();
    }

    private static boolean malformedUtf16(String input,int maximumScan) {
        if(input==null)return false;
        int end=Math.min(input.length(),maximumScan);
        for(int i=0;i<end;i++) {
            char c=input.charAt(i);
            if(Character.isHighSurrogate(c)) {
                if(i+1>=end || !Character.isLowSurrogate(input.charAt(i+1)))
                    return true;
                i++;
            } else if(Character.isLowSurrogate(c)) {
                return true;
            }
        }
        return false;
    }

    private static String bounded(String input,int max) {
        if(input==null)return null;
        if(input.length()<=max)return safePrefix(input,max);
        return safePrefix(input,max-15)+" [TRUNCATED]";
    }

    private final List<Finding> findings;
    private final List<String> iterationSummaries;
    // Unlike a bounded display, discarded investigation history must
    // never be upgraded to complete evidence, even after terminal SUCCESS.
    private boolean iterationHistoryIncomplete;
    private final int maxFindings;

    public FindingsCache() {
        this(100);  // Keep up to 100 findings
    }

    public FindingsCache(int maxFindings) {
        if(maxFindings<1 || maxFindings>MAX_FINDINGS_LIMIT)
            throw new IllegalArgumentException("maxFindings must be 1.."+MAX_FINDINGS_LIMIT);
        this.findings = new ArrayList<>();
        this.iterationSummaries = new ArrayList<>();
        this.maxFindings = maxFindings;
    }

    /**
     * Add a finding from tool observation.
     */
    public synchronized void addFinding(String fact, String evidence, String toolUsed, int relevance) {
        if(fact==null || fact.isBlank())return;
        // A bounded local copy is not the full observation. Preserve this
        // loss independently of the finding relevance budget and pagination.
        if(fact.length()>MAX_FACT_CHARS ||
                (evidence!=null && evidence.length()>MAX_EVIDENCE_CHARS) ||
                (toolUsed!=null && toolUsed.length()>128) ||
                malformedUtf16(fact,MAX_FACT_CHARS) ||
                malformedUtf16(evidence,MAX_EVIDENCE_CHARS) ||
                malformedUtf16(toolUsed,128))
            sourceIncomplete=true;
        acceptedFindings++;
        if(evidence==null || evidence.isBlank() ||
                toolUsed==null || toolUsed.isBlank())
            unattributedFindings++;
        findingsRevision++;
        findings.add(new Finding(bounded(fact,MAX_FACT_CHARS),
            bounded(evidence,MAX_EVIDENCE_CHARS),bounded(toolUsed,128),
            Math.max(0,Math.min(10,relevance)),()->findingsRevision++,this));

        // Prune old low-relevance findings if we exceed max
        if (findings.size() > maxFindings) {
            pruneFindings();
        }
    }

    /**
     * Add a simple finding with default relevance.
     */
    public void addFinding(String fact, String toolUsed) {
        addFinding(fact, null, toolUsed, 5);  // Default medium relevance
    }

    /**
     * Extract key findings from tool output using keyword-based scoring.
     * Enhanced with BinAssist keyword matching for automatic relevance.
     */
    public synchronized void extractFromToolOutput(String toolName, String output) {
        if (output == null || output.isEmpty()) {
            return;
        }

        // Simple heuristics for extracting important information
        // Never allocate a giant String[] or preserve the entire untrusted
        // tool transcript in every finding. Extraction is intentionally
        // bounded and cannot claim to have inspected omitted source bytes.
        int length=Math.min(MAX_TOOL_TEXT_SCAN,output.length());
        // Even malformed UTF-16 inside a skipped short/long line is missing
        // source evidence. Never silently present the retained prefix as whole.
        if(malformedUtf16(output,length))markSourceIncomplete();
        String[] lines=output.substring(0,length).split("\n");
        int scanned=0;
        boolean omittedLongLine=false;
        boolean omittedShortLine=false;
        for (String line : lines) {
            if(scanned++>=2000)break;
            line = line.trim();
            if(line.isEmpty())continue;

            // The heuristic intentionally ignores lines shorter than 20
            // characters, but a short address/status value can still carry
            // significant source evidence. Report the omission rather than
            // certifying a partial tool transcript as fully retained.
            if(line.length()<20) {
                omittedShortLine=true;
                continue;
            }
            // Long lines are also deliberately omitted from the extracted
            // findings: their uninspected content cannot be certified.
            if(line.length()>300) {
                omittedLongLine=true;
                continue;
            }
            addFinding(line,line,toolName,calculateRelevance(line));
        }
        if(output.length()>length || lines.length>2000 ||
                omittedLongLine || omittedShortLine) {
            sourceIncomplete=true;
            addFinding("SOURCE INCOMPLETE: tool output omitted during bounded finding extraction",
                "Tool output exceeded scan, line or row bounds, or nonblank short lines were filtered; omitted content NOT analyzed",
                toolName,10); // Kept as a finding where the budget permits.
        }
    }

    /**
     * Calculate relevance score based on keyword matching.
     * Returns highest matching keyword category score.
     */
    private int calculateRelevance(String text) {
        // Stable keyword classification across host default locales, even
        // when Ghidra runs under a Turkish or Lithuanian UI locale.
        String lowerText = text.toLowerCase(Locale.ROOT);

        // Check for high-relevance keywords first
        for (String keyword : HIGH_KEYWORDS) {
            if (lowerText.contains(keyword)) {
                return RELEVANCE_HIGH;
            }
        }

        // Check for medium-relevance keywords
        for (String keyword : MEDIUM_KEYWORDS) {
            if (lowerText.contains(keyword)) {
                return RELEVANCE_MEDIUM;
            }
        }

        // Default to low relevance
        return RELEVANCE_LOW;
    }

    /**
     * Remove low-relevance findings to stay within max limit.
     */
    private void pruneFindings() {
        if (findings.size() <= maxFindings) {
            return;
        }

        // Sort by relevance (descending) and keep top findings
        findings.sort(Comparator.comparingInt(Finding::getRelevance).reversed());

        // Remove lowest relevance findings
        while (findings.size() > maxFindings) {
            Finding removed=findings.remove(findings.size() - 1);
            removed.retained=false;
            evictedFindings++;
        }
    }

    /**
     * Text from Ghidra/tool outputs and model iteration summaries is not
     * Markdown authority. Render it as inert inline text without changing
     * the retained source in versioned findings pages. The input is already
     * bounded at acceptance (fact/evidence/tool/iteration limits).
     *
     * Formatting controls and line breaks cannot create false headings,
     * rows, extra bullets, hyperlinks, HTML tags or forged completion text.
     * This is PRESENTATION escaping, not prompt-injection detection.
     */
    private static String inertSourceMarkdown(String source) {
        if(source==null)return "";
        StringBuilder out=new StringBuilder(source.length()+16);
        for(int at=0;at<source.length();) {
            int cp=source.codePointAt(at);
            at+=Character.charCount(cp);
            int kind=Character.getType(cp);
            if(Character.isISOControl(cp) || kind==Character.FORMAT ||
                    kind==Character.SURROGATE ||
                    kind==Character.LINE_SEPARATOR ||
                    kind==Character.PARAGRAPH_SEPARATOR) {
                out.append(' ');
            } else if(cp=='&')out.append("&amp;");
            else if(cp=='<')out.append("&lt;");
            else if(cp=='>')out.append("&gt;");
            else if(cp=='\\' || cp=='|' || cp=='[' || cp==']' ||
                    cp=='(' || cp==')' || cp=='`' || cp=='*' ||
                    cp=='_' || cp=='~' || cp=='!' || cp=='#' ||
                    cp=='+' || cp=='-') {
                out.append('\\').appendCodePoint(cp);
            } else out.appendCodePoint(cp);
        }
        return out.toString();
    }

    /**
     * Format findings for LLM prompt - show most relevant.
     * Default: top 10 findings, no character limit.
     */
    public String formatForPrompt() {
        return formatForPrompt(10, 0);
    }

    /**
     * Format top N findings for prompt (no character limiting).
     */
    public String formatForPrompt(int maxShow) {
        return formatForPrompt(maxShow, 0);
    }

    /**
     * Format top N findings for prompt with optional character limiting.
     * Enhanced version supporting BinAssist parity (top 50 for iterations).
     *
     * @param maxShow Maximum number of findings to show
     * @param maxCharsPerFinding Maximum characters per finding (0 = no limit)
     * @return Formatted findings string
     */
    public synchronized String formatForPrompt(int maxShow, int maxCharsPerFinding) {
        if (findings.isEmpty()) {
            return textWarnings().isEmpty() ? "No significant findings yet." :
                textWarnings();
        }

        int shown=Math.max(0,Math.min(maxShow,findings.size()));
        List<Finding> visible=findings.stream()
            .sorted(Comparator.comparingInt(Finding::getRelevance).reversed())
            .limit(shown).toList();
        long shortened=0;
        if(maxCharsPerFinding>0)
            shortened=visible.stream()
                .filter(f->f.getFact().length()>maxCharsPerFinding).count();
        String formatted=visible.stream()
            .map(f -> {
                String fact = f.getFact();
                // Shortening the display must never change retained source.
                if (maxCharsPerFinding > 0 && fact.length() > maxCharsPerFinding) {
                    fact = maxCharsPerFinding>3 ?
                        safePrefix(fact,maxCharsPerFinding-3)+"..." :
                        safePrefix(fact,maxCharsPerFinding);
                }
                return "• " + inertSourceMarkdown(fact);
            })
            .collect(Collectors.joining("\n"));
        String warnings=combineWarnings(textWarnings(),previewCoverage(shown));
        if(shortened>0)
            warnings=combineWarnings(warnings,
                "PREVIEW ONLY: "+shortened+" of "+shown+
                " displayed finding facts shortened by the character limit; "+
                "retrieve full versioned findings pages for complete facts.");
        if(formatted.isEmpty())return warnings;
        return warnings.isEmpty() ? formatted : warnings+"\n"+formatted;
    }

    /**
     * Get detailed findings with evidence.
     * Enhanced for synthesis with top 100 findings + iteration summaries (BinAssist parity).
     */
    public String formatDetailed() {
        return formatDetailed(100, true);
    }

    /**
     * Get detailed findings with custom limits.
     *
     * @param maxFindings Maximum number of findings to include
     * @param includeIterationSummaries Whether to include iteration summaries
     * @return Formatted detailed findings
     */
    public synchronized String formatDetailed(int maxFindings, boolean includeIterationSummaries) {
        StringBuilder sb = new StringBuilder();
        int shown=Math.max(0,Math.min(maxFindings,findings.size()));
        List<Finding> visible=findings.stream()
            .sorted(Comparator.comparingInt(Finding::getRelevance).reversed())
            .limit(shown).toList();
        long shortenedEvidence=visible.stream().filter(f->
            f.getEvidence()!=null && f.getEvidence().length()>200).count();
        String warnings=combineWarnings(textWarnings(),previewCoverage(shown));
        if(shortenedEvidence>0)
            warnings=combineWarnings(warnings,
                "PREVIEW ONLY: "+shortenedEvidence+" of "+shown+
                " displayed evidence fields shortened at 200 characters; "+
                "retrieve full versioned findings pages.");
        if(!includeIterationSummaries && !iterationSummaries.isEmpty())
            warnings=combineWarnings(warnings,
                "PREVIEW ONLY: showing 0 of "+iterationSummaries.size()+
                " retained iteration summaries; all omitted from this text view.");
        if(!warnings.isEmpty())sb.append(warnings).append("\n\n");

        // Add iteration summaries first (provides context)
        if (includeIterationSummaries && !iterationSummaries.isEmpty()) {
            sb.append("## Investigation History\n\n");
            sb.append(formatIterationSummaries()).append("\n");
        }

        // Add findings
        if (findings.isEmpty()) {
            sb.append("## Findings\n\nNo findings accumulated.\n");
            return sb.toString();
        }

        sb.append("## Key Findings\n\n");
        visible.forEach(f -> {
                sb.append("**")
                    .append(inertSourceMarkdown(f.getFact())).append("**");
                if (f.getToolUsed() != null) {
                    sb.append(" (from ")
                      .append(inertSourceMarkdown(f.getToolUsed())).append(")");
                }
                sb.append("\n");
                if (f.getEvidence() != null && !f.getEvidence().isEmpty()) {
                    String truncated = f.getEvidence().length() > 200
                        ? safePrefix(f.getEvidence(), 200) + "..."
                        : f.getEvidence();
                    sb.append("Evidence: ")
                        .append(inertSourceMarkdown(truncated)).append("\n");
                }
                sb.append("\n");
            });

        return sb.toString();
    }

    /**
     * Summarize findings into compact form.
     * Used when context needs to be compressed.
     */
    public synchronized String summarize() {
        if (findings.isEmpty()) {
            return textWarnings().isEmpty() ? "No findings to summarize." :
                textWarnings();
        }

        // Get top findings by relevance
        List<Finding> topFindings = findings.stream()
            .sorted(Comparator.comparingInt(Finding::getRelevance).reversed())
            .limit(15)
            .collect(Collectors.toList());

        StringBuilder sb = new StringBuilder();
        String warnings=combineWarnings(textWarnings(),
            previewCoverage(topFindings.size()));
        if(!warnings.isEmpty())sb.append(warnings).append("\n");
        sb.append("Key Findings Summary:\n");
        for (Finding f : topFindings) {
            sb.append("- ")
                .append(inertSourceMarkdown(f.getFact())).append("\n");
        }

        return sb.toString();
    }

    /**
     * Get count of findings.
     */
    public synchronized int getCount() {
        return findings.size();
    }

    /**
     * Get all findings.
     */
    public synchronized List<Finding> getAllFindings() {
        return new ArrayList<>(findings);
    }

    /**
     * Clear all findings (for context reset).
     */
    public synchronized void clear() {
        findingsRevision++;
        // References returned by getAllFindings() may outlive this cache
        // generation. Detach before the list is emptied under our lock.
        for(Finding old:findings)old.retained=false;
        findings.clear();
        iterationSummaries.clear();
        totalIterationSummaries=0;
        iterationHistoryIncomplete=false;
        acceptedFindings=0;
        evictedFindings=0;
        unattributedFindings=0;
        sourceIncomplete=false;
    }

    /**
     * Get compact representation for progress tracking.
     */
    public synchronized String toCompactString() {
        String warnings=textWarnings();
        return String.format("%d findings accumulated%s", findings.size(),
            warnings.isEmpty() ? "" : "; "+warnings);
    }

    /**
     * Add a summary from an iteration.
     * This captures the LLM's analytical summary after each iteration.
     */
    public synchronized void addIterationSummary(String summary) {
        if(summary==null)return;
        // Avoid a full-length trim() copy of untrusted model text. Examine
        // a bounded prefix after finding the exact legacy trim boundaries.
        int first=0,end=summary.length();
        while(first<end && summary.charAt(first)<=' ')first++;
        while(end>first && summary.charAt(end-1)<=' ')end--;
        if(first==end)return;
        int size=end-first;
        String boundedInput=summary.substring(first,
            first+Math.min(size,MAX_ITERATION_SUMMARY_CHARS+1));
        if(size>MAX_ITERATION_SUMMARY_CHARS ||
                malformedUtf16(boundedInput,boundedInput.length())) {
            iterationHistoryIncomplete=true;
            markSourceIncomplete();
        }
        iterationSummaries.add(bounded(boundedInput,
            MAX_ITERATION_SUMMARY_CHARS));
        // Even a well-formed short summary changes the source transcript:
        // a completed run must never silently accept later provider text,
        // and an earlier findings cursor cannot certify the newer run.
        findingsRevision++;
        totalIterationSummaries++;
        if(iterationSummaries.size()>MAX_ITERATION_SUMMARIES) {
            iterationSummaries.remove(0);
            iterationHistoryIncomplete=true;
            markSourceIncomplete();
        }
    }

    /**
     * Format iteration summaries for synthesis prompt.
     * Shows last 10 iterations by default.
     */
    public String formatIterationSummaries() {
        return formatIterationSummaries(10);
    }

    /**
     * Format iteration summaries with custom limit.
     */
    public synchronized String formatIterationSummaries(int maxIterations) {
        // A zero-size (or negative legacy) preview must not look like
        // missing history. Distinguish *hidden presentation* from actual
        // source history lost through truncation/eviction.
        if(maxIterations<=0) {
            String missing=iterationHistoryIncomplete ?
                "SOURCE INCOMPLETE: iteration summaries were shortened or older history was omitted.\n" : "";
            return iterationSummaries.isEmpty() ?
                missing+"No iteration summaries available." :
                missing+"PREVIEW ONLY: showing 0 of "+iterationSummaries.size()+
                " retained iteration summaries; all omitted from this text view.";
        }
        if (iterationSummaries.isEmpty()) {
            return iterationHistoryIncomplete ?
                "SOURCE INCOMPLETE: iteration history was shortened or omitted." :
                "No iteration summaries available.";
        }

        // Get last N iterations (most recent)
        int startIdx = Math.max(0, iterationSummaries.size() -
            Math.min(maxIterations,MAX_ITERATION_SUMMARIES));
        List<String> recent = iterationSummaries.subList(startIdx, iterationSummaries.size());

        StringBuilder sb = new StringBuilder();
        if(iterationHistoryIncomplete)
            sb.append("SOURCE INCOMPLETE: iteration summaries were shortened ")
              .append("or older history was omitted.\n");
        if(startIdx>0)
            sb.append("PREVIEW ONLY: showing ").append(recent.size())
              .append(" of ").append(iterationSummaries.size())
              .append(" retained iteration summaries; ")
              .append(startIdx).append(" omitted from this text view.\n");
        for (int i = 0; i < recent.size(); i++) {
            sb.append("### Iteration ")
                .append(totalIterationSummaries-iterationSummaries.size()+startIdx+i+1)
                .append("\n");
            sb.append(inertSourceMarkdown(recent.get(i))).append("\n\n");
        }
        return sb.toString();
    }

    /**
     * Get all iteration summaries.
     * @return Copy of iteration summaries list
     */
    public synchronized List<String> getIterationSummaries() {
        return new ArrayList<>(iterationSummaries);
    }
}
