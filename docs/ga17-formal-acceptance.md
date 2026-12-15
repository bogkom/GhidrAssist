# GA-17 formal acceptance — isolated Ghidra 12.1.4 CI and rollback

This file is an acceptance trigger, not a feature implementation. Changing it
forces the GA-17 acceptance set below to execute on one exact pull-request HEAD.
GA-17 may be marked DONE only after every named workflow is SUCCESS on that
SHA, review has no unresolved findings, and the result is merged without
weakening the tested contracts.

## Roadmap criterion

> Compile 12.1.4, record artifacts/hashes, reversible actual-Ghidra test.

The formal acceptance tests these invariants together.

1. **Exact Ghidra 12.1.4 PUBLIC is used.**
   CI downloads the official release ZIP and verifies the pinned SHA-256 before
   extraction. The full extension is compiled with Java 25 using buildExtension.
2. **The tested installable artifact is recorded with a digest.**
   The complete extension workflow verifies the generated installable ZIP,
   writes SHA256SUMS.txt, verifies that checksum and uploads the ZIP plus digest
   as an Actions artifact.
3. **Actual Ghidra mutation tests are reversible.**
   Disposable synthetic CPU32 Programs exercise production Apply preflight,
   transaction rollback, late rollback, collision refusal, idempotent positive
   Apply and independent reopen persistence without touching a production
   project.
4. **Native Undo/Redo is independently exercised.**
   The real-Ghidra pointer-variable workflow builds the exact extension, records
   its SHA-256 and verifies explicit Review/Apply followed by native Undo/Redo
   and stale-identity refusal in an isolated Ghidra 12.1.4 Program.
5. **Dependency retry cannot hide product failures.**
   The GA-17 retry helper's deterministic negative controls prove bounded retry
   is limited to dependency-resolution HTTP 429 and refuses compiler/mixed or
   arbitrary failures.

## Required exact-HEAD workflows

- **Hardware Analysis extension integration build**
- **GA-05/08 real Ghidra pointer variables Review Apply Undo Redo**
- **GA-17 isolated Gradle dependency retry negative controls**

## Boundaries of acceptance

DONE means the public GitHub Actions path satisfies the criterion above using
synthetic/isolated Ghidra 12.1.4 projects. It does not mean every workflow is
immune to third-party outages, does not run or certify the private ECU411
firmware/project, does not re-enable Wyse/Precision/Supervisor workers, and is
not a manual GUI or formal Supervisor PASS. Runtime MCU execution and physical
hardware state remain outside GA-17.

### 2026-12-10 — combined GA-02/03 + GA-12 real-Ghidra build retry migration

`ga02-ga12-real-ghidra-integration.yml` now uses the same pinned network
bootstrap and bounded Gradle dependency-retry helper as the existing migrated
real-Ghidra workflows. The Ghidra archive SHA-256, Java 25 requirement,
isolated `ghidra_12.1.4_PUBLIC` root, real headless integration mode and
artifact checks are unchanged.

The helper retries only when the failed build log contains an explicit Maven
dependency HTTP 429 together with dependency-resolution failure text. Java
compile errors, test failures, configuration errors and integrity failures
remain immediate failures. Three bounded attempts are the maximum.

This migration is motivated by a real same-SHA CI event: the combined
branch-call/checkpoint workflow failed before compilation because Maven
Central returned HTTP 429, while sibling workflows on the same product
change passed. The same failed job later succeeded without a code change.

`tools/ci/ga17-pinned-workflow-batch-selftest.py` now freezes twelve migrated
workflows and requires each one to preserve the exact Ghidra archive pin,
fixed isolated installation root, network policy, retry helper, Java 25,
genuine-Ghidra success assertion and absence of `continue-on-error`.

### 2026-12-10 — five additional genuine-Ghidra builds use bounded dependency retry

Five remaining high-value genuine-Ghidra workflows now use the same pinned
`ghidra-gradle-ci-network.sh` plus `ghidra-gradle-build-extension-retry.sh`
path instead of invoking `gradlew buildExtension` directly:

- GA-02/03 branch-convergent register returns;
- GA-11 baseline vector-table headless integration;
- GA-11 relocated-VBR integration;
- GA-15/18 real CodeBrowser ReAct JSON-RPC/CLI E2E;
- GA-09 real CodeBrowser Listing/GUI regression.

All five retain the exact Ghidra 12.1.4 archive SHA-256, Java 25 and their
existing real-Ghidra/GUI/Agentic assertions. ReAct's former local
`networkTimeout=120000` edit is replaced by the common network policy, which
sets the same timeout while also pinning the Gradle 9.7.1 distribution SHA-256
and bounded wrapper retries.

The GA-17 workflow source contract now covers 17 migrated genuine-Ghidra
workflows. Every member must contain the pinned archive, fixed isolated
`ghidra_12.1.4_PUBLIC` root, common network policy, bounded dependency-429
retry helper, Java 25, helper path triggers, no raw `gradlew buildExtension`
and no `continue-on-error`. Headless workflows that already expose the
`PASSED_SYNTHETIC_REAL_GHIDRA_HEADLESS` marker continue to require it;
CodeBrowser/ReAct and the baseline GA-11 vector workflow retain their own
existing success assertions.

### 2026-12-10 — ten more genuine-Ghidra builds use the bounded retry path

Ten additional SHA-pinned Java 25 workflows now use the same common network
policy and bounded dependency-resolution HTTP-429 retry helper instead of a raw
`gradlew buildExtension` invocation:

- GA-01 RESET exact-entry/interior-source integration;
- GA-02/03 bounded indirect JSR;
- GA-02/03 adjacent indirect JSR provenance;
- GA-02/03 x GA-11 joint CALL-context / relocated-VBR integration;
- GA-05/08 real pointer Review/Apply/Undo/Redo;
- GA-12 durable real-Ghidra restart;
- GA-12/15 real Program Agentic evidence;
- GA-12 real mid-function restart;
- GA-12 V2 native-JVM source restore;
- GA-13 cross-JVM receipt/restart persistence.

Each workflow keeps the exact Ghidra 12.1.4 archive SHA-256, Java 25 and its
existing genuine-Ghidra assertions. The extraction root is fixed to
`ghidra_12.1.4_PUBLIC` and verified by the wrapper executable before the
shared network/retry helpers run. Both helper paths are workflow triggers.

The GA-17 source contract now freezes **27** migrated genuine-Ghidra workflows.
It requires the pinned archive, fixed isolated root, common network policy,
bounded 429 retry helper, Java 25, helper triggers, absence of raw
`gradlew buildExtension`, absence of `continue-on-error`, and each
workflow's existing genuine-Ghidra success marker where that marker is part of
the workflow contract. Retry remains limited to dependency-resolution HTTP 429;
compiler, test, integrity and arbitrary failures remain immediate failures.

### 2026-12-10 — core extension and GUI builds use the bounded retry path

Four additional Java 25 workflows now use the shared
`ghidra-gradle-ci-network.sh` plus bounded
`ghidra-gradle-build-extension-retry.sh` path:

- GA-15/18 ReAct cancel / Program-switch CodeBrowser E2E;
- GA-18 isolated review-copy Automation API regression;
- the primary Hardware Analysis extension integration build;
- the isolated real-Swing GUI smoke/policy regression.

The two CodeBrowser workflows no longer carry private copies of the Gradle
wrapper timeout-edit logic; the common network helper applies the same timeout
while also pinning the wrapper distribution and retry policy. All four keep
their existing Ghidra 12.1.4 archive SHA-256, Java 25, isolated execution,
artifact checks and pre-existing success assertions.

The extraction root is fixed to `ghidra_12.1.4_PUBLIC` and verified by the
wrapper executable before build. Both shared helper paths are workflow
triggers. The GA-17 source contract now freezes **31** migrated
genuine-Ghidra/GUI workflows and rejects a return to raw
`gradlew buildExtension`, missing helper triggers, a nonfixed extraction
root or `continue-on-error`. Dependency retry remains bounded and applies
only to dependency-resolution HTTP 429; product/compiler/test/integrity
failures remain immediate failures.

### 2026-12-10 — persistence, package-discovery and release builds use bounded retry

Four more Java 25 Ghidra 12.1.4 build paths now use the shared
`ghidra-gradle-ci-network.sh` plus bounded
`ghidra-gradle-build-extension-retry.sh` policy:

- GA-12 durable function-stage restart across JVMs;
- GA-13 receipt fail-closed extension build;
- PluginPackage registration/discovery packaging;
- release-candidate compile before any manual publication step.

The release workflow changes only the compile path. Its existing
`workflow_dispatch` version/stage validation, immutable-version checks and
publish permissions are unchanged; no automatic release authority is added.

All four keep the exact Ghidra 12.1.4 archive SHA-256, Java 25 and their
existing package/persistence assertions. The extraction root is fixed to
`ghidra_12.1.4_PUBLIC` and verified by the wrapper executable. Both shared
helper paths are pull-request triggers; PluginPackage registration also reruns
on `master` push when either shared helper changes.

The GA-17 source contract now freezes **35** migrated Ghidra build workflows.
It continues to reject raw `gradlew buildExtension`, missing helper triggers,
nonfixed extraction roots and `continue-on-error`. Retry remains bounded to
dependency-resolution HTTP 429; compiler/test/package/integrity/publish
failures remain immediate failures.

### 2026-12-10 — dynamic extension-build workflow coverage

The GA-17 retry source contract no longer depends on a manually maintained list
of migrated workflow names. It scans every `.github/workflows/*.yml` file and
selects any workflow that either contains a raw `buildExtension` token or
invokes the shared bounded retry helper. Every discovered extension-build path
must use the pinned Ghidra 12.1.4 archive/SHA, Java 25, fixed extraction root,
network preflight and bounded 429 retry helper, and must not contain raw
`buildExtension` or `continue-on-error: true`.

The GA-17 workflow itself is now triggered by any `.github/workflows/*.yml`
change, so adding a new extension-build workflow cannot bypass the audit merely
because its filename was not appended to a frozen list. Existing explicit
exceptions remain only for workflows whose purpose does not emit the standard
`PASSED_SYNTHETIC_REAL_GHIDRA_HEADLESS` status marker; a newly discovered
workflow is fail-closed by default.

### 2026-12-10 — mixed-failure 429 classification fails closed

The bounded Gradle retry helper now treats HTTP 429 as retryable only when the
failed build remains a pure dependency-resolution throttle. If the same log
also contains an independent compiler, test, Gradle configuration, missing
dependency, authentication/authorization, or TLS/certificate failure, the
helper exits after the first wrapper invocation.

Deterministic no-network regressions cover mixed 429+compile, 429+test,
429+configuration, 429+401, 429+missing-dependency and 429+TLS cases. None may
consume a retry attempt. The existing positive throttle/recovery controls and
three-attempt cap remain unchanged.


### 2026-12-13 — reduce dependency-resolution herd during broad PR fan-out

Recent Hardware UI/store changes legitimately triggered 30–50 independent
genuine-Ghidra workflows on one pull request. The previous deterministic
initial stagger covered only 0–60 seconds; multiple Java25 `buildExtension`
jobs still reached Maven Central together and several exhausted five bounded
HTTP 429 attempts before any product compilation. One run also showed an
unrelated JitPack 401 after Maven Central throttling, which made a transient
dependency event look like a mixed non-transient authentication failure.

GA-17 now keeps dependency resolution inside Maven Central but uses the
official `https://repo1.maven.org/maven2` endpoint directly. Testing showed
that Gradle treats HTTP 429 from an earlier repository as a terminal resolution
failure instead of consulting a later repository, so an ordered Central
"fallback" did not provide the intended protection. The unrelated JitPack
resolver remains removed, preventing a Central throttle from being converted
into a JitPack auth 401. Pull-request `buildExtension` runs are deterministically spread across
0–900 seconds; adjacent GitHub run IDs advance by 367 modulo 901 instead of
landing a few seconds apart. After the first three-minute version still left
four exact-head jobs exhausting five pure-429 attempts, retry cool-down was
also widened from 15/30/60/120 to 30/60/120/240 seconds plus bounded
deterministic jitter. Retry backoff remains separately bounded to five attempts. It activates for
pure dependency HTTP 429 resolution failures and for one additional observed
runner failure mode: a single resolution pass reporting at least four distinct
known Maven coordinates as missing under the same runtimeClasspath/dependency
failure, even when the upstream HTTP status is absent. One/few missing
coordinates remain a genuine configuration/dependency failure and are not
retried. Compiler/test/configuration failures, 4xx authentication/authorization
errors, TLS failures and wrapper-policy violations still fail immediately.

The no-network GA-17 self-test freezes adjacent-run stagger receipts, the
direct-repo1-Maven-Central resolver policy, recovery/persistence for the repository-wide
mass-miss case, and a negative mass-miss+compile case, while retaining all
existing mixed-failure controls. This change reduces CI request bursts only; it does not
weaken exact Ghidra 12.1.4 archive pinning, Java25 build requirements or any
product acceptance gate.

### 2026-12-14 — resilient pinned Ghidra fetch batch 2

Thirteen additional genuine-Ghidra extension-build workflows now use the
shared `tools/ci/fetch-pinned-ghidra-12.1.4.sh` boundary instead of carrying
their own release URL, SHA-256 pin, `curl`, `unzip` and `GHIDRA_DIR` logic.
The migrated set spans GA-02 same-Program/joint and indirect/leaf flows,
GA-09 CodeBrowser GUI, GA-12 durable/restart/partial-resume and agentic
workflows, GA-13 receipt restart, GA-14 two-program comparison and GA-15/18
ReAct cancel/program-switch E2E.

Every migrated workflow now triggers on changes to the shared fetch helper
and invokes it before the shared Gradle network/build retry helpers. The
dynamic GA-17 source contract has been expanded from the batch-1 set to all
26 migrated workflows and requires exactly one helper invocation, forbids
retained inline archive URL/SHA/unzip/root logic, and preserves Java25,
bounded dependency retry and genuine-Ghidra gate ordering.

This removes another set of ad-hoc download retry policies, including older
`curl --retry 3` and workflow-specific retry variants, without changing the
reviewed Ghidra 12.1.4 PUBLIC URL/SHA identity or any product test semantics.
Transport retry remains bounded and checksum/layout validation remains
fail-closed in the shared helper.

### 2026-12-14 — pinned Ghidra fetch batch 3

Six remaining formal/current extension-build workflows that still duplicated
the Ghidra 12.1.4 release URL, SHA-256 verification, extraction and
`GHIDRA_INSTALL_DIR` publication are migrated to the shared
`tools/ci/fetch-pinned-ghidra-12.1.4.sh` boundary: real ReAct JSON-RPC/CLI
E2E, Review Copy, isolated GUI regression, GA-13 receipt fail-closed, plugin
package registration and publish-release.

The dynamic GA-17 source contract now treats these workflows as migrated:
each must include the helper path trigger, invoke the helper exactly once
before the network/build helpers, and must not retain the old inline archive
URL, digest, root assignment or unzip sequence. Their GUI, receipt, packaging
and release-specific steps are intentionally unchanged.

This remains CI transport hardening only. The shared helper keeps the exact
official Ghidra 12.1.4 PUBLIC URL and reviewed SHA-256 pin, bounded
`curl --retry-all-errors`, fail-closed target/layout checks and only publishes
`GHIDRA_INSTALL_DIR` after checksum verification and extraction. Product
evidence semantics, buildExtension retry classification and release artifact
contents are unchanged.

### 2026-12-14 — eliminate the legacy inline Ghidra fetch exception

The dynamic GA-17 workflow contract no longer permits a legacy branch where
new or existing `buildExtension` workflows may carry their own Ghidra URL,
digest, extraction and root-publication logic. Every discovered extension
build must use the single shared pinned fetch helper.

The strengthened contract deterministically identified the final eleven
legacy workflows: GA-12 durable function restart, GA-12 v2 native-JVM source
restore, and nine GA-18 real/headless package or hardware-boundary suites.
All eleven are migrated in the same change to
`fetch-pinned-ghidra-12.1.4.sh`, retain their existing network/build helper
ordering and product assertions, and add the helper path trigger.

The explicit `MIGRATED_FETCH_WORKFLOWS` set remains only a historical
inventory. It is no longer an allow-list controlling whether a workflow may
use the shared helper: future `buildExtension` workflows are shared-fetch by
default and fail the source contract if they reintroduce inline transport.

This closes duplicated Ghidra transport logic across the discovered extension
build surface. Exact release identity, SHA-256 verification, Java25 build,
bounded dependency retry and all genuine-Ghidra product assertions remain
unchanged.


### 2026-12-15 — shared exact-head extension build batch 2

Four additional real-Ghidra suites now consume the exact extension artifact
produced once by `shared-ghidra-headless.yml` for pull requests:

- GA-14 two-Program firmware configuration comparison;
- GA-11 baseline synthetic vector integration;
- GA-05/08 pointer Review/Apply/Undo/Redo;
- GA-13 cross-JVM saved rename receipt persistence.

Each reusable consumer still fetches and verifies the pinned Ghidra 12.1.4
PUBLIC installation independently, downloads exactly one extension ZIP from the
shared build, verifies its SHA-256 against the caller-provided digest and checks
ZIP integrity before running its existing isolated Ghidra assertions. Direct
`workflow_dispatch` remains available and uses the existing bounded
buildExtension path when no shared artifact is supplied.

The shared orchestrator retains the previous per-suite path-filter behavior:
workflow/document-only changes select the corresponding suites, while broad
hardware/test/helper changes fail open to the full shared regression set. The
GA-17 dynamic source contract now explicitly freezes these four batch-2 routes,
their reusable/manual dual mode, exact-artifact digest verification and local
fallback.

This is CI deduplication only. A shared artifact does not let one suite certify
another suite's assertions, does not weaken exact-head SHA identity, Ghidra
12.1.4 pinning or Java 25 compilation, and does not change any product,
firmware, runtime-hardware or Review/Apply semantics.


### 2026-12-15 — shared exact-head build batch 3: GA-12 restart/persistence cluster

Four GA-12 real-Ghidra restart workflows now consume the same SHA-256-attested
extension artifact produced by `shared-ghidra-headless.yml`: durable CFG reopen
with explicit clear, interrupted fixed-point/mid-function restore, interrupted
function restore, and the V2 JSR/MOVEC source checkpoint across fresh JVMs.

Each reusable workflow retains `workflow_dispatch` as a standalone fallback.
A direct/manual invocation still fetches pinned Ghidra 12.1.4 PUBLIC and builds
the extension locally through the bounded network/retry helpers. On pull
requests, the shared caller builds once, passes the artifact name and SHA-256,
and every GA-12 consumer verifies exactly one installable extension ZIP against
that digest before starting its isolated multi-JVM test. The durable-real
workflow's two Java 21 identity/fingerprint jobs remain part of the reusable
workflow and are not bypassed by artifact reuse.

The shared path router preserves the previous GA-12 trigger surfaces, including
the durable/mid-function/function test trees and V2 Review-binding scripts.
Unlike the earlier exact-path-only selector, it now evaluates route entries with
Python `fnmatchcase`, so a changed file below `tests/ga12_*/*` selects the
matching GA-12 suites instead of conservatively expanding to the whole shared
matrix. Unknown changed paths still fail safe to the full shared set. The
dynamic GA-17 source contract requires all four workflows to expose
`workflow_call`, remove their independent pull-request trigger, retain manual
fallback, verify the supplied digest, and be reachable from the shared caller.

This is CI build deduplication only. It does not merge Ghidra projects between
tests, weaken fresh-JVM/reopen assertions, reuse Program state, relax exact-head
artifact identity, or turn static checkpoint evidence into runtime firmware or
hardware proof.


### 2026-12-15 — shared exact-head build batch 4: full Hardware integration consumer

The broad `Hardware Analysis extension integration build` now consumes the same
SHA-256-attested extension artifact as the shared real-Ghidra suites on pull
requests. This removes the last second full `buildExtension` that previously
ran in parallel with `shared-ghidra-headless.yml` for broad Hardware changes
and repeatedly exhausted the bounded Maven Central HTTP-429 policy even after
the shared build had already succeeded.

The integration workflow keeps its existing Java 21 GA-08 source regression,
all disposable real-Ghidra Apply/rollback/persistence tests, CFG/JSR/MOVEC and
register-flow regressions, package structure checks and artifact publication.
Only the PR build step is replaced by download + exact SHA-256 verification of
the shared ZIP. Direct `workflow_dispatch` and the existing selected
`push` branches retain the original pinned-Ghidra, Java25 bounded local-build
fallback, so master/push evidence is not coupled to a PR artifact.
Pull-request concurrency is owned by the shared caller only; the reusable
called workflow intentionally has no top-level `concurrency` group, avoiding
caller/called cancellation collisions while preserving the shared caller's
superseded-PR cancellation policy.

The shared path router now contains the prior Hardware integration PR trigger
surface and invokes the reusable workflow only when those paths match (or when
an unknown changed path intentionally forces the fail-safe full shared matrix).
The GA-17 source contract requires `workflow_call`, digest verification,
push/manual preservation, removal of the duplicate PR trigger and the local
fallback for non-PR execution. The existing GA-08 atomic-Apply source contract
is updated without weakening trigger coverage: executable Ghidra scripts and
synthetic generators must remain in the called workflow's push paths and also
in the shared caller's pull-request trigger plus the
`hardware-extension-build` route.

This is build deduplication and CI-throttle hardening only. It does not skip the
full integration assertions, weaken exact-head identity, share Ghidra Program
state between jobs, or treat a failed/cancelled SHA as accepted evidence.


### 2026-12-15 — shared exact-head build batch 5: Agentic real-Ghidra consumers

Three remaining high-cost Agentic/Automation acceptance workflows now reuse the
single SHA-256-attested extension artifact produced by
`shared-ghidra-headless.yml` on pull requests: the GA-15/18 ReAct
cancel/Program-switch delayed-callback CodeBrowser E2E, the GA-15/18 real
ReAct JSON-RPC/CLI CodeBrowser E2E, and the GA-12/15 read-only Program evidence
bridge.

Each workflow is reusable through `workflow_call`, retains direct
`workflow_dispatch`, independently fetches the pinned Ghidra 12.1.4 PUBLIC
runtime, verifies exactly one downloaded extension ZIP against the
caller-provided SHA-256 and keeps its prior bounded local Java25 build fallback
when invoked standalone. Pull-request concurrency is owned only by the shared
caller, preventing caller/called cancellation collisions.

The shared route table carries each workflow's former pull-request path surface,
including CodeBrowser harness and Agentic/Automation inputs. Changes to the
shared workflow or any of the three common Ghidra fetch/network/build helpers
now deliberately force the full shared matrix instead of being narrowed by an
incidental route match. This preserves the historical expectation that shared
CI infrastructure changes exercise every reusable real-Ghidra consumer.

This is CI build deduplication and trigger-integrity hardening only. The
individual Xvfb/CodeBrowser, JSON-RPC/CLI, cancellation, delayed-callback,
Program-identity and source-completeness assertions remain isolated and
unchanged; no model/OAuth use, firmware execution claim or Review/Apply
authority is introduced.


### 2026-12-15 — shared exact-head build batch 6: RESET interior and isolated reopen

Two remaining high-cost real-Ghidra workflows now reuse the exact SHA-256-
attested extension artifact produced by `shared-ghidra-headless.yml` on pull
requests: GA-01/11 RESET exact-entry/interior-entry refusal and the GA-12
isolated project copy/reopen persistence suite.

Both workflows retain their non-PR execution modes. GA-01 keeps its existing
push path and manual `workflow_dispatch`; GA-12 keeps the historical
work-branch push triggers and gains an explicit manual fallback. Those direct
runs still fetch pinned Ghidra 12.1.4 PUBLIC and build locally with Java 25
through the bounded network/retry helpers. When called from the shared PR
orchestrator, each consumer independently fetches the pinned Ghidra runtime,
downloads exactly one extension ZIP, validates the caller-provided 64-hex
SHA-256 and ZIP/JAR integrity, then runs the unchanged isolated assertions.

The shared route table carries the former pull-request path surfaces for the
RESET flow and GA-12 project-copy/reopen scripts. Pull-request concurrency is
owned only by the shared caller, avoiding caller/called cancellation collisions.
The deterministic GA-17 source contract freezes routing, digest verification,
push/manual preservation and the local-build fallback.

This is CI build deduplication only. It does not weaken exact RESET entry
classification, synthetic CPU32 isolation, GA-12 corruption/tamper rejection,
authorized annotation persistence, Review/Apply boundaries, or convert static
evidence into firmware-execution or physical-hardware proof.


### 2026-12-15 — shared exact-head build batch 7: vector/RESET runtime provenance

The GA-01/02/03/11 vector/RESET correlation workflow now reuses the shared
SHA-256-attested Java25 extension artifact on pull requests while preserving its
Java21 static-correlation job, master push path and direct manual fallback.

The genuine CPU32 lane still fetches the pinned Ghidra 12.1.4 PUBLIC runtime.
For a shared invocation it downloads exactly one extension ZIP, validates the
caller-provided digest and ZIP integrity, installs that selected ZIP into the
isolated Ghidra tree and re-attests every installed member against the archive
before executing the existing STORE/MOVEC, structured-result and runtime
CodeSource-origin checks. Push/manual runs keep the prior bounded local
`buildExtension` fallback and pass through the same common install/provenance
step.

Pull-request trigger ownership moves to `shared-ghidra-headless.yml`; its
route carries the former workflow path surface, including the CPU32 fixture,
runner, checkpoint verifier, decoder scripts and source contracts. The
workflow-specific contract now verifies this caller-owned routing instead of
requiring duplicate PR trigger entries, and the GA-17 dynamic contract freezes
shared digest verification plus the non-PR fallback.

This is CI build deduplication only. It does not weaken RESET/vector
classification, runtime decoder-origin attestation, static-vs-executed evidence
boundaries, VBR/MM interpretation rules, or any Review/Apply authority.


### 2026-12-15 — shared exact-head build batch 8: isolated GUI consumers

Three Xvfb/Swing acceptance workflows now reuse the single SHA-256-attested
Java25 extension artifact from `shared-ghidra-headless.yml` on pull requests:
the GA-09 real CodeBrowser Listing suite, the isolated GUI smoke/policy harness,
and GA-18 Review Copy Automation API regression.

Each reusable consumer independently fetches the pinned Ghidra 12.1.4 PUBLIC
runtime, downloads exactly one extension ZIP and validates the caller-provided
64-hex SHA-256 plus ZIP integrity before executing its existing Xvfb/CodeBrowser
or Swing assertions. Direct `workflow_dispatch` remains available with the
bounded local Java25 build fallback. The isolated GUI workflow also retains its
existing `master` push trigger and uses the same local fallback there.

Pull-request trigger ownership and concurrency move to the shared caller. Its
route table carries each workflow's former PR path surface, including GUI
harnesses, CodeBrowser/Automation inputs and common Ghidra build helpers. The
dynamic GA-17 source contract freezes all three reusable routes, digest
verification, standalone fallback and caller-owned PR concurrency.

This is CI build deduplication only. It does not weaken Xvfb/Swing assertions,
CodeBrowser Listing/stale-program guards, Review/Apply/Undo boundaries,
GUI-06 BLOCKED semantics, controlled-model policy tests or any distinction
between synthetic CI evidence and manual/Supervisor GUI acceptance.


### 2026-12-15 — shared exact-head build batch 9: receipt, package registration and release validation

The final three pull-request build paths that still duplicated Java25
`buildExtension` are deduplicated without granting release authority to the
shared workflow.

GA-13 fail-closed rename receipt packaging and PluginPackage
registration/discovery are reusable consumers of the single SHA-256-attested
extension artifact from `shared-ghidra-headless.yml`. Each independently
fetches the pinned Ghidra 12.1.4 PUBLIC runtime, requires exactly one shared
extension ZIP, validates the caller-provided 64-hex SHA-256 and ZIP integrity,
and then runs its unchanged codec or package-discovery assertions. Direct
`workflow_dispatch` remains a local-build fallback; PluginPackage also retains
its existing master push path.

The release workflow is intentionally **not** reusable. Its former pull-request
compile check is represented by a read-only native job in the shared caller:
the shared Java25/Ghidra build supplies the exact ZIP, the job verifies the
digest and ZIP, generates and re-checks `SHA256SUMS.txt`, and uploads the
release-candidate validation artifact. It has only `contents: read` and no
release command.

Actual publication remains solely in `publish-ghidra-release.yml`, which is
manual-only through `workflow_dispatch`. Its `publish` job remains guarded
by master branch identity, retains `contents: write`, version/stage and
immutable tag/release checks, checksum verification and the existing
`gh release create` step. A pull request or reusable caller therefore cannot
acquire publication authority.

The shared route table carries all three former pull-request surfaces, and the
GA-17 source contract freezes exact-artifact verification, GA-13/PluginPackage
fallbacks, PluginPackage master push behavior, read-only release validation and
manual-master-only publication. This is CI deduplication only and does not
weaken GA-13 receipt integrity, package discovery assertions or release
authorization.


### 2026-12-15 — shared exact-head build batch 10: repository-wide no-private-PR-build invariant

After the packaging/release migration, the GA-17 source contract now freezes
the architectural end state rather than relying only on the historical batch
lists.

Dynamic discovery scans every workflow that invokes the bounded
`buildExtension` helper. `shared-ghidra-headless.yml` must be the **only**
such workflow that owns a `pull_request` trigger. The manual release workflow
is the sole non-reusable exception and must remain `workflow_dispatch`-only.
Every other discovered extension-build workflow must expose `workflow_call`,
must not own a private PR trigger, must download the shared artifact with a
standalone local-build fallback, must be invoked by the shared caller, and its
workflow file itself must appear in the shared caller's PR trigger surface.

The contract also asserts the discovered set of private PR extension builds is
exactly `[shared-ghidra-headless.yml]`. This makes a future workflow that
quietly recreates independent Java25/Ghidra builds fail deterministically in
the GA-17 source gate before expensive CI fan-out begins.

This is a CI topology invariant only. It does not change product behavior,
release authority, test assertions, firmware evidence semantics or the
18/18 formal GA acceptance state.


### 2026-12-15 — shared exact-head build batch 11: complete pinned-Ghidra archive restore coverage

The shared build already saves the SHA-pinned official Ghidra 12.1.4 PUBLIC
archive under the repository cache key derived from
`fetch-pinned-ghidra-12.1.4.sh`. Exact-head run #26 showed that 27 of 43
real-Ghidra consumer jobs restored that cache, while 16 reusable consumers still
went directly to the release download path.

Those sixteen consumers now restore the same
`${{ runner.temp }}/pinned-ghidra.zip` cache entry immediately before invoking
the shared fetch helper. The helper remains the trust boundary: it copies the
cached bytes to its private temporary path, verifies the fixed official
SHA-256, refuses redirected/pre-existing extraction paths, and only then
extracts Ghidra and publishes `GHIDRA_INSTALL_DIR`. A cache miss or unavailable
cache still falls back to the existing bounded official-network download and
the same checksum verification.

The GA-17 source contract now dynamically requires every reusable extension
build consumer to contain exactly one pinned-archive cache path/key before the
fetch helper. Only `shared-ghidra-headless.yml` may save that cache; consumers
are restore-only, avoiding concurrent cache writers. The manual release workflow
remains the explicit dispatch-only exception and keeps its direct verified fetch
fallback.

This reduces repeated external Ghidra downloads without weakening archive
identity, isolation, Java25 compilation, exact-head extension digest checks,
product assertions or release authority.
