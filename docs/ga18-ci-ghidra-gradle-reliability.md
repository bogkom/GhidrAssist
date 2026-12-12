# GA-17/18 — isolated Ghidra 12.1.4 Gradle wrapper download reliability

On 2026-11-05, several independent **real synthetic Ghidra** GitHub
Actions workflows failed during the Gradle 9.7.1 distribution download,
before compiling or running any product code. Failure evidence included
the Gradle Wrapper's 10,000 ms network timeout and HTTP 504 from the
redirected Gradle distribution host (for example workflow run
`41998282569`, an early attempt in PR #159). A successful rerun on
the **same product SHA** distinguishes this from a GhidrAssist regression,
but repeated manual reruns waste CI resources.

This *limited pilot* adds a shared, deterministic CI-only preparation
script and invokes it from the full extension build, GA-18 package A
and seven-gate synthetic hardware workflows. The Ghidra 12.1.4 PUBLIC
release ZIP is first downloaded and verified against the existing
pinned SHA-256. The script then edits **only the extracted throwaway
Gradle Wrapper properties file**, guarded by `GITHUB_ACTIONS=true`,
the expected `RUNNER_TEMP/ghidra/ghidra_12.1.4_PUBLIC*` prefix, a
regular nonsymlink file and an exact version-9.7.1
`services.gradle.org` distribution URL. No developer Ghidra
installation, repository's Gradle wrapper or original ZIP is altered.

The actual Ghidra 12.1.4 PUBLIC release uses the **flat**
`support/gradle/gradle-wrapper.properties` layout (not a conventional
`gradle/wrapper/` subdirectory). An early version of this pilot's
self-test used the wrong fixture layout: its shell test passed while all
three real CI jobs failed **before running Gradle**. The fixture and
helper were corrected together, retaining the failed job histories.

The isolated CI wrapper network policy is **120,000 ms timeout,
2 retries and 1,000 ms exponential initial backoff**. Existing
distribution URL, version, checksums, wrapper JAR and Ghidra build
inputs are retained. This does not bypass SHA verification, silently
upgrade Gradle, disable TLS, or claim that every external-network
failure can be resolved.

`tests/ci/ghidra-gradle-ci-network-selftest.sh` asserts expected
settings, checksum/URL preservation, byte-for-byte idempotence and
refusal on an unexpected version, symlink target, non-CI context or
non-isolated path. Full Ghidra 12.1.4 PUBLIC/Java25 build plus the
selected genuine synthetic Ghidra suites verify the pilot on the
exact PR SHA. Expanding the policy to other workflows should follow
successful evidence and a scoped review, not a blind repository-wide
change. No Wyse/Precision/legacy Supervisor or original ECU411 data.

## 2026-11-05 — GA-02/03 real-headless rollout and Gradle ZIP pin

The initial pilot passed both the full extension and two real synthetic
Ghidra suites on exact SHA `674ad8cd57c446b35ac8ef5cff9bd470c3989785`,
then merged as PR #163. The next bounded rollout reuses the identical,
isolated wrapper policy in **four** additional real headless GA-02/03
workflows: direct-call argument provenance, branch-convergent returns,
strict leaf returns and two-hop direct CALL register flow.

The **Gradle 9.7.1 -bin ZIP SHA-256** is now additionally pinned to
`acd53f1edaf02f1a8ff99879f8a34b302661a057d9b063ae9e35b552f804d20a`
(official source: https://gradle.org/release-checksums/).
If the Ghidra wrapper already contains this checksum, it is preserved;
if it is absent, the CI-only extracted copy receives it. A different,
duplicate, or ambiguous checksum refuses execution. The distribution
version, canonical URL, wrapper JAR and previously pinned Ghidra
PUBLIC ZIP SHA-256 are unchanged. Actual download checksum enforcement
belongs to the Gradle Wrapper and is exercised by the full real
Ghidra/Java25 CI build.

The shell regression covers official pin retention, insertion into
unpinned properties, idempotence, wrong pin, duplicated pin and all
earlier path/symlink/version checks. This is a security/reliability
improvement for **isolated GitHub Actions only**, not a production
firmware, MCU or user-environment change. All new tests must pass on the
exact PR commit before integration.

## 2026-12-11 — four-attempt pure dependency-429 cool-down

The repository-wide extension-build helper already retries only a fail-closed
class of Maven/Gradle dependency-resolution HTTP 429 failures. A real PR run
on 2026-12-11 demonstrated that three attempts could all fall inside the same
short Maven Central throttle window: the build failed before compilation,
while rerunning only that failed job later on the identical product SHA
completed the full extension build and genuine Ghidra integration.

The bounded policy is therefore extended from three attempts to four. Between
pure 429 attempts the helper sleeps 15, 30 and 60 seconds respectively
(105 seconds maximum cool-down before the fourth attempt). The extra attempt
is available **only** after the same strict dependency-resolution 429
classification. Compiler errors, failing tests, Gradle configuration errors,
missing artifacts, authentication/authorization failures, TLS/PKIX failures
and mixed 429+non-transient logs still fail immediately after one invocation.

The deterministic no-network self-test records the stubbed sleep arguments.
It requires normal recovery on attempt 2, late recovery only on attempt 4,
persistent throttle failure after exactly four calls with sleeps `15 30 60`,
and zero sleeps for every non-transient negative control. Wrapper SHA-256,
Ghidra 12.1.4 installation path and GitHub-Actions isolation guards are
unchanged.

## 2026-12-11 — retry-helper prepared-wrapper attestation

The shared dependency-429 retry helper now independently verifies the exact
wrapper policy that the isolated bootstrap is required to prepare before it
executes Gradle. It accepts exactly one canonical Gradle 9.7.1 distribution
URL, exactly one official `distributionSha256Sum`, and exactly one each of
`networkTimeout=120000`, `retries=2` and `retryBackOffMs=1000`.

This closes a defense-in-depth gap where the retry helper previously checked
only that the expected checksum line existed. A duplicated checksum key, a
second distribution URL, or a skipped/modified network-policy bootstrap could
therefore pass the helper's local preflight even though the earlier bootstrap
was expected to reject it. The workflows already call the bootstrap first;
the retry helper now enforces that contract itself rather than trusting call
ordering.

The deterministic no-network self-test now refuses a wrong or duplicated
checksum, duplicated or changed distribution URL, wrong timeout/retry/backoff
values, and duplicate network-policy keys before invoking the fake Gradle
wrapper or sleep stub. Normal attempt-2 recovery, attempt-4 recovery,
persistent pure-429 exhaustion and mixed/non-transient failure behavior are
unchanged. No product code, firmware, Ghidra project, Apply path or dependency
trust policy is widened.

## 2026-12-12 — fifth pure-429 attempt with run-scoped retry jitter

Repeated exact-SHA runs on PRs #615–#617 showed that four bounded attempts can
still all land inside a Maven Central throttle interval. The product build did
not start in those failures; selectively rerunning only the failed workflow on
the unchanged HEAD later completed the same full extension and genuine Ghidra
tests. With dozens of independent pull-request workflows running in parallel,
the previous fixed `15/30/60` sleeps also caused confirmed 429 jobs to retry
at nearly the same moments, recreating a small thundering herd.

The shared helper now permits a **fifth** wrapper invocation only after the
same strict pure dependency-resolution HTTP-429 classification. The four
pre-retry base delays are `15`, `30`, `60` and `120` seconds. Each receives
a deterministic `0..14` second offset derived from `GITHUB_RUN_ID`,
`GITHUB_RUN_ATTEMPT` and the retry number. Sibling workflow runs therefore
spread their retry requests instead of using one synchronized schedule. The
retry-only maximum total sleep before attempt five is 281 seconds.

The first live fan-out on this PR showed that retry jitter alone was not enough:
two jobs still received pure Maven 429 through all five attempts. Pull-request
runs therefore also receive one deterministic `0..60` second **initial**
stagger derived from the same run identity before the first Gradle invocation.
Sequential run IDs advance by 17 modulo 61, distributing the initial wave
instead of starting 40+ dependency resolutions together. Push,
`workflow_dispatch` and other non-PR events do not receive this startup
stagger. A pull-request job can therefore sleep at most 341 seconds in total
before attempt five (60 initial + 281 retry-only).

The jitter is not random and does not change dependency trust. The deterministic
no-network self-test freezes the run identity, verifies attempt-2, attempt-4
and attempt-5 recovery, persistent throttle exhaustion after exactly five
calls, distinct retry schedules for adjacent run IDs, and distinct bounded
initial PR staggers. Compiler/test/config, missing dependency,
authentication/authorization, TLS and mixed 429 failures still stop after the
first Gradle invocation with **zero retry sleeps**; a PR job may have only its
bounded pre-build fan-out stagger before that first invocation.

Gradle 9.7.1 SHA-256, Ghidra 12.1.4 archive identity, wrapper timeout/retry
properties and the isolated GitHub-Actions-only path guards are unchanged.
