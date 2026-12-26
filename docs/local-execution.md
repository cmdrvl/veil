# Run local scripts without putting protected inputs in the conversation

Design proposal for Veil, based on f4d7388. **No new command is installed by this plan.**
The first change ships on its own. The native path is opt-in and needs a working isolation backend.

Consider a 300-line script that prints a report. Line 300 might be `echo done`, a direct
read of `data/clients/holdings.csv`, or a request for an approved row count. These
deserve different answers. The first should work. The second should still be
identified at the hook and should have no access to that file inside a public
worker. The third should let real Bash produce the report without ever giving
Bash the rows. A count can itself be sensitive. Someone with authority over that
dataset must release that exact fact first.

| Decision | Who answers | Limit |
| --- | --- | --- |
| May this principal take this action with these resources, under what conditions? | The host, optionally using [Portal](https://github.com/cmdrvl/portal/blob/3b53570416974fe05e89fea3f4afbcca8e1488ad/src/Portal.hs#L93-L137) on facts it supplies | The host enforces obligations and effects. A grant alone tells us nothing about returned bytes. |
| Which local inputs and results can reach the agent? | Veil, at a hook where it can only predict reads, or inside an execution path it owns | Neither the existence of a script nor its length determines the sensitivity of its output. |
| What is in the actual model request and what was transmitted? | [Airlock](https://github.com/cmdrvl/airlock), with distinct verification and send paths | Local approval is insufficient evidence of transmission. |

No cross-repo change or required chain. Keep dcg and the calling host's controls over
destructive operations. A deployment may need a network connection, credentials
and writes. The hook fix helps ordinary long scripts. The isolated worker below
does **not** grant those effects.

## Three deliverables

1. **H · Fix bd-1c7 in hook-only mode.** Restore useful static coverage and accurate
   diagnostics with bounded work. Existing warn/deny semantics stay in force.
2. **B · Close a specific disclosure gap in `veil exec`.** A trusted tool can print a
   protected copy that fails registration and still reaches stdout. See
   [the existing fixture](../tests/derived.rs) and [the broker](../src/broker.rs).
   Protect immediate output and later read authority separately. This is a
   compatibility change for some tools. Ship with migration guidance.
3. **R · Prototype host-owned native execution.** Run a public immutable script in a
   fresh worker, optionally on one approved aggregate. Success means useful
   native output, zero source-path rereads on pinned replay and no observable
   protected canary in the specified tests. Availability stays off until proven
   for a named host, harness and OS. H and B do not depend on R.

Out of scope for this version are a new shell interpreter, general script approval
by path or hash, a global PostToolUse interceptor and claims about direct unmediated
reads. Defer unsupervised jobs with raw protected inputs, agent-chosen private
queries, publishing worker files and arbitrary runtimes. Each adds another way
to encode private input or regain host access. Existing approved spine tools can
continue to perform private processing under their own trust contract.

## H · Same command, a larger bounded file

At f4d7388 `decompose_in` uses 64 segments for a typed line and for a whole
shell file. Its opaque tail also represents unbalanced syntax and excessive
nesting. This explains the 64/65 echo boundary. It does not diagnose every
installer failure. Conditional-directory and git resolution stay with bd-0w7.

- Keep 64 inline segments. Trial **1,024 per shell file and 4,096 across all file
  occurrences in one hook call**. Count nonblank lexical segments before expansion,
  including assignment-only statements. Substitutions, shell wrappers and stored
  actions share the enclosing allowance. Propagate a budget stop out of
  `read_stored_code` even on the final action. Only a shell file gets the larger
  local limit. Keep 64 for command strings extracted from other languages and
  charge file-derived strings to the shared total. Charge each file occurrence,
  including collected writes and duplicate references. Preserve depth 8 for
  decomposition, depth 3 for traversal, 16 scripts, 256 KiB per file and 1 MiB total.
  (bd-30b.2 dropped the 1,024 per file after the trial, keeping the shared 4,096, and
  made what lies past a limit in a script file a log entry instead of a refusal.)
- Charge before allocating or probing. Trial additional file-work ceilings of
  8 MiB cumulative tokenized plus expanded bytes and 16,384 path-resolution
  attempts across that call. Include nested scans, intermediate expansions,
  assignment copies and failed probes. Bound the scanner itself. Today `scan`
  builds the whole vector before `take_segment`, and `end_segment` copies the
  scope stack even for blanks. Avoid multiplying nesting by separator count.
  Check arithmetic. Stop spending an exhausted budget. Preserve
  later siblings on a local depth cut. Retain the supervisor deadline as a backstop.
- Track one-based source line and byte offset through lexical spans. Report the
  first uninspected site, reason, limit and safe next step without quoting source.
  A typical message is `script_segments: build.sh, line 1025, limit 1024. Split the script or
  use the configured isolated runner.` Use a safe label and omit an unavailable
  location on generated text. Never invent a line. Keep `origin=script` and
  `dynamic_path_unresolvable` for file tails. Honor `policy.dynamic_args` for
  opaque text independently of the policy for recognized reads (`direct_read`)
  and existing size/inspection decisions.
- Avoid cloning and normalizing every assigned value per command solely
  to populate unused fallback paths. Restrict this change to the internal shell
  file hook route, after equivalence and cost comparison. Preserve public extraction
  APIs, variable expansion, cwd, redirects, collected writes and actual path checks.
  No unconditional positive cache. A pre-hook that inspects a live path cannot
  control the interpreter's later open.

## B · Check a result before returning it

In `BrokerContext::process` keep the fixed tool list and existing executable checks.
`BrokerOutputScanner` handles selected patterns. `Sources::judge` compares candidates
to named and protected inputs for later registration. Today rejection can become
a note, and append precedes the final allow audit. Fix those two decisions.

1. Capture both streams through completion on direct and socket paths at every
   exit status. Keep the 16 MiB combined limit. Check each nonempty channel and,
   when both exist, both orders joined exactly and with ASCII whitespace trimmed
   at the seam. Skip empty views. The detector and copy checks share these views
   (at most 5× the combined bytes). Build one join at a time. Keep pre-run hashes
   and compare all views and eligible files in **one post-run source pass**.
   Preserve exact matches at any length and existing normalized windows.
   Withhold on a stream copy, invalid UTF-8, NUL, size error, detector failure
   or hit. A source change or coverage gap invalidates the whole comparison.
   Restrict `registered_digests` source exemptions to authentic persisted or
   matching session approvals. Today it includes records from other sessions.
   A fallback process ID cannot establish a matching session. Scanner silence
   or Bloom misses cannot establish that an arbitrary transformation is safe.
2. Prepare digests in memory. Clean stdout remains eligible at any exit status.
   Only new eligible `--out` or `--output` files at exit 0 or 1 qualify. Never
   register stderr or joins. A file-specific rejection excludes that file alone.
   Even on success, emit at most one notice per applicable class in this
   order. Map pre-existing targets to `file_preexisting`, ineligible exit to
   `file_exit`, read or budget gaps to `file_unverified` and failed screening
   to `file_withheld`. No filenames, counts or free text. Never include paths,
   raw notes, findings or tool error text in refusals.
   A file written directly by a legacy tool may already exist. Denial of registry
   access cannot retract that write or guarantee isolation from unmediated reads.
3. Required audit of **authorization** must succeed before publishing any new
   authority. Then append a complete validated registry entry, then return only
   the authorized result. Serialize rotation and append across writers. Require
   a complete authenticated LF-terminated line for lookup and source exemptions.
   If append fails, withhold the result. Ensure a later append cannot complete
   a torn line. Record a separate failure where possible. An authorized entry can
   survive disconnect after commit. Never claim the client received it.
   A transport can deliver a prefix of already approved output. It must never
   deliver a prefix before approval.

This hardens trusted tools against known copies and missed checks. The private
computation still relies on the tool's semantics. Do not add Bash to that trust set.

## R · Load once, run a version

Use an opt-in host adapter. This is the proposed protocol, shown with invented
handles. Only the authenticated host control channel can select a runtime image,
load or refresh files, issue grants and revoke handles. The recipient channel
accepts only `stage_v1` and `run_v1`. Derive identity and role from the channel.
These are adapter calls outside Bash. The agent supplies no host path,
executable, policy, socket or environment.

```text
agent      stage_v1{literal:"echo done"}                   -> s16
agent      run_v1{script:s16, input:none}                  -> ok("done\n")
operator   load(public report.sh revision A, bash-v1)     -> s17
operator   grant(rows-v1, fixed snapshot Q, recipient)     -> g4
agent      run_v1{script:s17, input:g4}                    -> ok("Rows: 42\n")
agent      run_v1{script:s17, input:g4}                    -> ok("Rows: 42\n")
operator   refresh(public report.sh revision B, bash-v1)  -> s18, revoke s17
agent      run_v1{script:s17, input:g4}                    -> denied(run_stale)
```

An agent can stage its own large, dynamically generated public script without
extra operator approval per edit. Keep the literal scoped to the authenticated
recipient who supplied it. Never resolve a file reference or accept a caller's
public flag. Bound the frame before allocation and the decoded script before
staging. The same isolation applies. Public means already releasable to this
recipient, including all source text. Never infer it from an extension.

**First integration.** Use a plain shell with the feature-gated
`veil-runner request` client. Read one recipient request from stdin and return
one complete response. Exercise the client as a child of the real shell in
`tests/e2e_local_execution.sh`. No claim about Claude Code or Codex delivery.
On Linux, start one service per recipient session under a separate UID.
Use two host-created Unix stream listeners with protected parent directories
and distinct operator and recipient UIDs. Check
[peer credentials](https://man7.org/linux/man-pages/man7/unix.7.html)
on both ends against host configuration via a safe Rust API. Bind the accepted
connection to its listener role and that session. Reject shared identities,
missing credentials and cross-role requests. The worker inherits neither
channel. The host resolves control-side snapshot identifiers from its own
approved inventory. No raw dataset travels in a request.

Use one big-endian u32 length followed by a UTF-8 JSON object per direction.
Limit each encoded frame to 2 MiB before allocation, then enforce the smaller
decoded limits. Reject zero length, duplicate keys, invalid UTF-8, incomplete
frames and unknown fields. One exchange per connection. Set a one-second
deadline for each frame transfer independent of the job deadline. Never print
a partial response. Set an initial global limit of four active jobs and
sixteen sessions. These are trial limits, subject to the same success tests.

**Load.** Accept one regular public file through a trusted opened snapshot or one
bounded literal. Require a coherent immutable copy and validate its exact digest
against the operator-approved version for a path. Reject links, inconsistent
reads, untrusted parents and special files. Store up to 16 scripts, 256 KiB each,
4 MiB total per session, evict least recently used unpinned entries, refuse when
all are busy. Identity includes immutable bytes, runtime image and API version.
Scope opaque non-reused handles to a recipient, host session, project and policy
generation. The host serializes authorization and revocation. No disk cache.

**Run.** Request one handle with stdin at EOF or one released scalar grant. Reject
unknown fields. Resolve current host policy, principal, grant, expiry, runtime
and backend every time. Pin the entry for this execution. After audit, serialize
the final authority check and release decision with revocation. Withhold even
buffered results if the generation changed, the script went stale or the grant
expired or was revoked. Close a session on loss of authoritative state.
A live-path request always reloads. Editing a path cannot change the bytes
of a pinned version. No reliance on mtimes, watchers, markers or hook verdicts.
A warm run avoids reopening the original path or reparsing in Veil. Bash still
reads and interprets its copy. No claim of zero CPU or deterministic Bash output.

**Release one fact.** At grant creation a trusted host operation computes
`rows-v1` once from an operator-supplied sealed snapshot of at most 64 MiB.
Define it as the count of nonempty UTF-8 LF-delimited records, with an optional
final LF, no header, no empty records or CR, and empty input counting as zero.
Reject invalid input before any handle is exposed. Release the decimal u64 plus
LF on stdin only to the designated recipient's worker. Bind grant to operation,
version, immutable source, recipient, session, policy and expiry. No filters,
ranges, arbitrary names, worker-supplied values or per-run access to raw input.
A caller allowed to use this grant can learn the entire number. Revocation
stops future use and cannot retract a previously released number.

**Confinement experiment.** Start on a Linux test host with an isolated host
service running under a different identity. Prototype a pinned
[Bubblewrap](https://github.com/containers/bubblewrap/blob/main/README.md)
launcher with explicit namespaces and an empty mount tree plus a minimal
read-only runtime image, sealed `/job/main.sh` and 8 MiB private scratch at
`/work`. Launch pinned Bash with startup files disabled, a fixed locale and
PATH, cwd `/work`. No home, host mounts, inherited secrets, TTY, devices, host
processes, sockets, network, IPC, broker, registry, service credentials, debug
logs or other file descriptors. Use a reviewed syscall policy and drop privileges.
Host owns pipes and a non-delegated per-job [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)
subtree before untrusted code starts. Trial 32 processes, 128 MiB and 5 seconds.
Cap concurrent jobs across host sessions. When full, return `run_busy` before
spawn without queuing. Hold each slot until teardown is proven.
Kill the subtree on cancellation, timeout, parent loss, open pipes or overflow.
Run the supervisor as the trusted parent of all session services outside
the job subtrees. It owns job slots and cgroups, admits a job before spawn,
monitors service death, invokes `cgroup.kill` on abort and confirms
`cgroup.events` reports `populated 0` plus child reaping before freeing a slot
or permitting release. On supervisor loss, close sessions without release.
On restart reconcile all owned subtrees before accepting work. A surviving job
or unverifiable cleanup fails the backend gate. A binary's presence
or the current macOS Seatbelt profile is insufficient. Keep macOS native R off
pending equivalent tests. H and B apply on existing supported platforms.

**Return.** Buffer up to 64 KiB combined stdout and stderr privately. No PTY,
partial progress, worker files, registration or raw failure details. On successful
exit with clean EOF and a quiescent job, check UTF-8, NUL absence, both streams
and their four joins with the reusable scanner. Audit and recheck authority
before sending a complete framed response with separate channels. On any failure
return a fixed code only. Logs contain event IDs, contract versions, outcome
and coarse duration only. Known public input and the expressly released scalar
are the information boundary. Content detectors add defense in depth. No claim
about malicious kernels, microarchitectural channels or bypass paths outside
this adapter. Repeated workers never share writable state.

## Implementation map

One Rust 2024 crate. Keep safe Rust, explicit pinned dependencies and the
current CLI split. Arrows mean "calls". New files are proposals.

| Area | Modules and direction |
| --- | --- |
| H | `src/lib.rs` policy and rendering → `src/extract.rs` hook projection → `src/extract/script.rs` shared budgets and origin → `src/extract/decompose.rs` lexical spans and typed stops. `src/supervise.rs` keeps its independent deadline. |
| B | `src/broker.rs` authorization, audit and commit → new `src/release.rs` result preparation → `src/derived.rs` source comparisons and registry, `src/broker_output.rs` shared stream views. Neither checker publishes results. |
| R | New `src/runner/mod.rs` owns state machine and error mapping → `runner/session.rs` host channel, pinning and revocation, `runner/facts.rs` fixed reducer, `runner/linux.rs` confinement and job lifecycle, `release.rs` stream checks only. Set `required-features = ["local-runner"]` on `src/bin/veil-runner.rs` in Cargo and keep `default-run = "veil"`. |
| Host | `src/bin/veil-runner.rs` selects request client or service startup. New `src/runner/supervisor.rs` manages service processes and slots → `runner/linux.rs` for job cleanup. `runner/session.rs` owns both authenticated frame directions. |
| Integration | `src/main.rs`, `src/cli.rs` and `src/operator.rs` expose capability in doctor only. `operator.json` and `README.md` describe supported commands and limits. Adapter bypasses neither hooks nor existing tool checks. No hook dispatch by command prefix. |

### Contracts and threats

Each invariant is mandatory for the path it governs. T numbers identify the failure
each contract prevents. Tests below are implementation requirements.

| ID | Invariant | Threat and reason |
| --- | --- | --- |
| C01 | I01 Inline stays at 64 and complete file bodies within budget reach policy. | T01 A legitimate 70-line file is opaque or a late read disappears. |
| C02 | I02 Charge all file work once per occurrence under shared ceilings. | T02 Nested scans or expansion multiply work before the segment counter. |
| C03 | I03 Preserve opaque tails, type each stop, keep inspectable siblings. | T03 One local depth error hides an independent protected read. |
| C04 | I04 Within old bounds preserve policy outcomes and public projections. | T04 An assignment optimization silently changes a redirect or cwd. |
| C05 | I05 Full eligible result passes both stream and applicable source checks before any byte returns. | T05 A denied copy escapes on stderr, in joins or on failure. B1a–d distinguish `broker_output_copy`, `broker_output_unverified`, `broker_output_denied` and `broker_output_too_large`. |
| C06 | I06 Only authorized complete records grant later reads. | T06 Failed audit, torn append or another session grants new access. |
| C07 | I07 A handle always selects exactly the staged version. | T07 Same-size edit, symlink substitution or eviction reuses clearance. |
| C08 | I08 Check authority on entry and at release. | T08 A revoked grant survives a long job. |
| C09 | I09 Only the trusted fixed reducer can supply private-derived input. | T09 Arbitrary queries or a forged result turn an aggregate into a disclosure channel. |
| C10 | I10 Worker gets exactly its image, public script, permitted input and fresh scratch. | T10 Environment, descriptors or shared state convey private data. |
| C11 | I11 Require complete capture and proven shutdown, even on cancel. | T11 A descendant holds a pipe or survives a failed job. |
| C12 | I12 Only bounded screened success frames may contain worker bytes. | T12 Logs, exit codes, partial frames or later reads disclose rejected output. |
| C13 | I13 A missing capability disables only the requested runner. | T13 An untrusted marker or silent fallback claims isolation. |

### Exhaustive new error mapping

Use typed causes internally. Existing hook policy classes and unrelated broker
protocol errors stay intact. Map every new variant below, with no success default.
B denials keep exit 126. R denials carry only a fixed code. Loss of transport
means no result. H uses existing deny, warn and logging rules.

| Owner | Internal variant → stable detail or response |
| --- | --- |
| decompose | `Syntax → shell_syntax`, `Depth → shell_depth`, `Inline → inline_segments`, `File → script_segments` |
| script | `Total → script_total_segments`, `Work → script_work_bytes`, `Probes → script_probes`. Overflow maps to the charged limit. Existing unreadable and traversal failures stay distinct. |
| release and broker | `Copy → broker_output_copy`, `Incomplete → broker_output_unverified`, `InvalidText / Hit → broker_output_denied`, `Limit → broker_output_too_large`, `Audit → broker_audit_failed`, `Registry → broker_derived_registry_failed` |
| session | `Frame → run_invalid`, `Unauthorized / RevokedGrant → run_denied`, `Version → run_stale`, `Full → run_busy`, `Disconnected / TransferTimeout → run_cancelled` |
| facts | `Input / Format / Capacity → run_fact_unavailable` on operator side only. An invalid grant is `run_denied`. |
| linux | `Unsupported / Setup → run_unavailable`, `Start / Pipe / Exit → run_failed`, `Timeout → run_timeout`, `Teardown → run_uncontained` |
| runner | `Overflow → run_limit`, `Text / Detector → run_withheld`, `Audit → run_audit_failed`, `Internal → run_failed`. Cleanup failure takes precedence. |

## Tests and delivery

| ID and kind | Contract / threat | Input → required result |
| --- | --- | --- |
| H1 binary | C01/T01 | Inline 64/65, files 64/65/70/300/1024/1025 echoes under deny → only inline 65 and file 1025 hit limits. Protected last at 65/300/1024 → direct read. Move the existing opaque regression to 1025 and add the direct cases. |
| H2 unit + binary | C02/T02, C03/T03 | Multi-command lines, quotes, nested groups with many separators, depth + sibling, substitutions, final trap action, repeated files, collected writes and each work limit ±1 → correct first stop, sibling retained, no crash or timeout. Four files of 1,024 echoes fit. One more file with a single echo hits the shared limit. Verify `dynamic_args` blocks opaque tails under deny, audits only under warn and permits under allow. A protected prefix read still blocks under `default = "deny"`. Existing oversized-file behavior unchanged. |
| H3 differential | C04/T04 | Pre-change in-range corpus, assignments, redirects, cwd, warn, malformed scripts and realistic installer shapes → same verdicts and public fields, more precise reasons. Feed synthetic payloads only. Never execute installers. |
| B1a direct + socket | C05/T05 | Detector-clear protected memo on either channel or split in both orders with and without seam whitespace, including nonzero exit → `broker_output_copy`. |
| B1b direct + socket | C05/T05 | Source race or incomplete enumeration with clean text → `broker_output_unverified`. |
| B1c direct + socket | C05/T05 | Invalid UTF-8, NUL, detector failure or hit → `broker_output_denied`. |
| B1d direct + socket | C05/T05 | Combined 16 MiB + 1 byte → `broker_output_too_large`. For every B1 denial require exit 126, no tool bytes or new registration. |
| B1e direct + socket | C05/T05 | Clean summary, warning, empty streams and clean 16 MiB combined with complete coverage → unchanged channels and exit status. |
| B2a integration | C06/T06 | Fail final audit → `broker_audit_failed`, no new record, later Read denied. |
| B2b integration | C06/T06 | Tear just before LF then append another valid record → `broker_derived_registry_failed` for the first, only the second grants Read after restart. |
| B2c socket | C06/T06 | Disconnect after commit → no delivery claim, authorized same-session Read still succeeds. Foreign session denied unless persisted. |
| B2d integration | C06/T06 | Mix new, pre-existing, unreadable and rejected files. At exits 0/1 register only eligible new files. At 2 register no files. Preserve clean stdout eligibility at all three exits and return only applicable fixed notices. |
| R1 unit + host | C07/T07, C08/T08 | Replay A, edit live path with preserved size/time, refresh B, change image, evict, revoke mid-run, restart host → pinned A until refresh, B only by new handle, stale requests refused and no late release. |
| R2 integration | C09/T09 | 42 records and a private canary → Bash prints `Rows: 42` only. Empty → 0. Invalid, oversized, unapproved, foreign or filtered requests yield no fact. |
| R3 Linux e2e | C10/T10, C11/T11 | Real long script plus probes of ambient inputs, sibling scratch, networking, held pipes, detached child, crash, host loss, cancellation and overflow → useful public success, zero forbidden access and zero surviving descendants. |
| R4a shell e2e | C12/T12 | Stage and replay a 300-command literal → complete expected output. Split finding → `run_withheld`. Audit failure → `run_audit_failed`. Truncated response → no client bytes. |
| R4b shell e2e | C07/T07, C08/T08, C13/T13 | Recipient control request, expired grant or revocation during audit → `run_denied`. Replay the old script handle after explicit refresh → `run_stale`. Fifth concurrent job → `run_busy`. Unavailable backend with forged marker → `run_unavailable`, zero fallback starts. |
| R4c Linux e2e | C11/T11, C12/T12 | Kill session service under load → no result, empty subtree and slot recovery. Lose supervisor → no release or new jobs until reconciliation. Unverified teardown → `run_uncontained`. For every denial check client, logs, artifacts and later Reads for zero private canaries. |

### Build order and stop conditions

Epic `bd-30b.1`. The suffixes below belong to that epic. Stage numbers group
work. Depend only on the inputs named in each row.

| Stage and bead | Input → output | Gate before advancing |
| --- | --- | --- |
| D1 · bd-1c7 | Existing parser → bounded file budgets and diagnostics | I01–03, H1–H2, all existing decomposition performance tests unchanged |
| D2 · .1 | D1 → benchmark and optional assignment optimization | I04, H3 and hook comparison below |
| D3 · .2 | Current broker → common release checks | I05, B1 on direct and socket |
| D4 · .3 | D3 → audited registration | I06, B2 plus migration notes |
| D5 · .4 | Public bytes → pinned session API | I07–08, R1 including mid-run revocation |
| D6 · .5 | D5 → immutable fact grant | I09, R2 reducer and authority cases, exact stdin bytes for approved counts |
| D7 · .6 | D5 Cargo feature and runner module, Linux host → tested isolation backend | I10–11, real R3. Leave disabled on any failure |
| D8 · .7 | D3, D5–7 → feature-gated service | I05, I08–13, R2 real Bash report and R4 protocol checks |
| D9 · .8 | D8 plus benchmark target from D2 → compare warm and cold | I07–08, measured limits below |
| D10 · .9 | D9 → opt-in adapter, doctor, docs and end-to-end script | I12–13, independent verifier reruns R3–4 on Linux with the plain-shell receiver at the candidate revision |

**Measure before keeping complexity.** Register `benches/local_execution.rs`
in Cargo with `harness = false`. Keep `hook` available in the default build and
gate `runner` on `local-runner`. Fail on an unavailable or unknown selection.
On one quiet fixed host and release profile use 20 warmups and 200
alternating measured repetitions per cell and variant. Record p50/p95, peak RSS,
source opens, probe counts, allowed controls, missed reads and withheld results.
Include failures. Keep case IDs and coarse times in end-to-end logs, never bodies.
Separate staging, grant creation, authorization, spawn, execution, capture, scan
and audit. Time the receiving client as well.

- H compares D1 against D2 on 64/70/300/1024 segments, plain, assignment-heavy,
  nested and over-limit. Count assignments in each size. Time the hook route
  and measure worker RSS. Use matched completed work for the speed gate.
  Require both variants to finish eight short assignments followed by plain
  echoes at each size. Also test files where half the segments are assignments.
  Report newly completed inspections
  separately when D1 hits the probe cap. Keep the optimization only for ≥20%
  improvement in assignment-heavy p95 or peak RSS with ≤10% plain p95 regression.
- R compares cold load + run against pinned replay for 4/256 KiB scripts and
  empty/4/64 KiB output. Require zero live script or protected source opens on
  replay, ≤1 ms p95 lookup plus authorization for 4 KiB, ≥20% lower staging plus
  authorization p95 for 256 KiB and ≤10% end-to-end p95 regression. If reuse
  adds insufficient value, retain one-shot snapshots for experiments and stop
  before D10. Revising the interface requires revisiting the replay tests and
  gates before shipping. Keep scanner thresholds intact. The existing
  detector-only 256 KiB benchmark exceeded its 5 ms budget on two local runs.
  That is an unresolved baseline, not a runner measurement.
- Every gate also requires all expected useful controls and zero missed targeted
  reads, stale grants, denied canaries or surviving jobs in its suite. No change
  to detector thresholds, coverage or supervisor deadline to meet a speed goal.
  A missing real Linux or harness test is an unmet gate. Disable the adapter
  and invalidate sessions on rollback. Preserve ordinary hooks and broker policy.

### Commands from the repository root

Commands for new targets apply once their stage is implemented. Require focused
tests with each change and the common gates before landing. A filter matching
zero tests or a skipped capability check does not satisfy its gate.

```bash
# D1–2
cargo test --locked --lib extract::decompose::tests
cargo test --locked --test script_files --test shell_decomposition --test hook_crash
cargo bench --locked --bench local_execution -- hook
# D3–4
cargo test --locked --test derived --test sandbox --test broker_output
cargo bench --locked --bench boundary_detectors_latency
# D5 onward, in addition to default checks
cargo clippy --locked --all-targets --features local-runner -- -D warnings
cargo test --locked --features local-runner
# D5–8
cargo test --locked --features local-runner --lib runner::session
cargo test --locked --features local-runner --lib runner::facts
cargo test --locked --features local-runner --test runner_linux -- --ignored
cargo build --locked --release --features local-runner --bin veil-runner
cargo test --locked --features local-runner --test runner_protocol
# D9–10
cargo bench --locked --features local-runner --bench local_execution -- runner
cargo test --locked --features local-runner --test operator_manifest
bash tests/e2e_local_execution.sh
# All stages
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
git diff --check
git diff --cached --name-only -z | xargs -0 ubs
```

**Non-negotiable.** No approval from a hash alone, no opaque tail silently
discarded, no raw protected input in a public worker, no release before checks,
no side effect authority inferred from a successful read, and no claim of
containment based on a simulated test.
