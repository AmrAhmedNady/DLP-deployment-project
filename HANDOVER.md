# DLP Endpoint Agent - Developer Handover

Living document, updated with every finished step. Authoritative design: ARCH-DLP-REV7.2 (REV7.2) and
IMPL-DLP-01 rev 1.1 (IMPL). This file records what is built, how, which options were chosen and why,
and what is still pending.

Last updated: 2026-12-01 (post-review A1-A5 fixes and test teardown fix VM-verified: 316/316 tests pass, section 4.15; A6 next)

## 1. Repository and scope

| Path | Contents |
|---|---|
| `agent/` | .NET 10 solution `Dlp.Agent.slnx`: service, worker, helper, relay, connector, contracts, detection, trust, dlpctl, tests |
| `tools/corpus/` | Synthetic Arabic/English corpus generator (no real personal data) |
| `tools/test-vectors/` | Shared detector vectors and Spike 5 trust vectors (TEST keys only) |

Not in this repository (owned elsewhere or not started): `server/`, `tools/dlp-sign` (Python CLI),
`browser/` policies, `Dlp.Installer` (WiX), CI pipeline.

## 2. Build, test, run

```powershell
cd agent
dotnet build Dlp.Agent.slnx        # warnings are errors; NuGet audit fails on any advisory
dotnet test  Dlp.Agent.slnx
```

Environment notes:

- SDK pinned by `global.json` (10.0.100, roll forward to latest feature band).
- Smart App Control / WDAC on developer machines refuses to load some unsigned DLLs into
  `testhost.exe` (Code Integrity events 3033/3077). Tests therefore avoid extra helper assemblies:
  the corpus generator source is compiled into `Dlp.Detection.Tests` instead of referenced.
- `.gitattributes` marks signed material (`tools/test-vectors/**`, `*.sig`, `*.pem`) as `-text`.
  `core.autocrlf=true` would otherwise rewrite line endings and break signatures, which cover the
  exact file bytes (REV7.2 6.5.1).

## 3. Status against IMPL build steps

| Step | Status |
|---|---|
| A1 Detection library | Done, review defects fixed, 75 tests |
| A2 Dlp.Trust | Done, 43 tests (shared vectors, chain walk, expiry, hardening, TLS pins) |
| A3 Service skeleton | Done, "done when" verified by smoke run + 56 tests |
| A4 Worker sandbox + ScanScheduler | Done and VM-verified under the LocalSystem service (private worker desktop, D11): 40,159 files scanned, 0 worker failures |
| A5 FileMonitor | Done and VM-verified: `Verify-A5.ps1` full run 23/23 (journal, initial scan, live changes, restart replay, cache rescan, journal reset, FAT32 USB); see section 5 |
| A1-A5 audit remediation | High and Medium findings fixed with regression tests (section 4.14) and VM-verified: 314/314 tests, full `Verify-A5.ps1` run 28/28 |
| A1-A5 post-review fixes | `PolicyEvaluator` flagged-pending fix, `ScanScheduler` policy snapshot & canonical threshold ordering, doc sync, junction teardown fix (section 4.15); Debug/Release builds 0 warnings; **VM-verified 316/316 tests** |
| A6-A14 | Not started (out of scope of this pass) |

## 4. Finished steps (log)

### 4.1 Baseline (commit `7a050d4`)

- Added `.gitattributes` before the first commit (see section 2).
- Baseline build: 0 warnings, 0 errors. Baseline tests: 63 passed, 5 failed (all corpus tests, Smart
  App Control blocking `Dlp.Corpus.dll`); `Dlp.Trust.Tests` and `Dlp.Service.Tests` contained no tests.

### 4.2 Corpus tests unblocked

- `Dlp.Detection.Tests.csproj` links `CorpusBuilder.cs` and `SyntheticIdentifiers.cs` instead of a
  `ProjectReference`. Result: 68/68 detection tests pass.

### 4.3 Embedded trust material for development builds

Problem: `Dlp.Service.csproj` copied `trust\**\*` to the output. Windows paths are case-insensitive,
so the glob matched the `Trust/` source folder and shipped `TrustStore.cs` as "trust material", while
the real `roots.json` / `trust.json` / `trust.sig` were never present. The service could not bootstrap.

Fix: a Debug-only item group links the TEST ceremony output from `tools/test-vectors/trust/`
(`roots.json`, `v1/trust.json`, `v1/trust.sig`) into `bin\...\trust\`. Release builds embed nothing;
the installer (A12) must place the production ceremony output there.

### 4.4 Startup ordering (data directories before DI construction)

Problem: `ColumnProtector.LoadOrCreate` runs when the DI container constructs hosted services, which
happened before `AgentStartup` created the data directories. Result: `DirectoryNotFoundException` on a
clean machine, and (security) the DPAPI-wrapped column key could be written before the directory ACL.

Fix:
- `SecureDirectories.Prepare(AgentPaths)` is now called in `Program.cs` before `builder.Build()`.
  Each SYSTEM-only directory is created and ACL'd immediately (root first), the inbox gets
  SYSTEM + Administrators(modify). It returns `DataDirectoryStatus(AclsApplied)`.
- `AgentStartup` receives `DataDirectoryStatus` by injection and logs event 1002
  (`NotRunningAsSystem`) in development. Its catch filter now also covers `SqliteException`
  (a corrupt cache fails startup visibly with exit code 1 instead of crashing the host).
- A failure in `Prepare` is fatal by design: the unhandled exception reaches the Application log
  and service recovery restarts the process.

Verification: the host now builds and constructs all singletons on a clean data directory. The
end-to-end smoke run is blocked on this machine by Smart App Control refusing `Dlp.Trust.dll`
(see section 7, L1).

### 4.5 Detection fixes (A1 review)

| Defect | Fix | Test (`RemediationTests`) |
|---|---|---|
| A canary hit was Secret only if the bundle kept a `canary` threshold; a bundle omitting it or setting 0 downgraded planted Secret content | `LabelResolver.Resolve` returns Secret for any canary count > 0 before thresholds | `Canary_IsSecret_*` |
| Password-protected DOCX/XLSX/PPTX are CFB containers, so they were "unsupported_format" and labelled Internal + Scanned | New `Extraction/CfbInspector` walks the CFB directory chain (header DIFAT + DIFAT chain + FAT) looking for an `EncryptedPackage` stream; hit -> `EncryptedArchive` + `encrypted_content` (policy pending action applies) | `EncryptedOfficeDocument_IsEncryptedArchive`, `LegacyCompoundFile_IsUnsupported` |
| Hostile CFB | All sectors bounds-checked, loops capped (4096 directory sectors, 1024 DIFAT sectors) | `CompoundFile_WithFatCycle_Terminates`, `..._OutOfRangeSectors_IsRejected` |
| OOXML nested inside a ZIP was checked against the full per-file limit, not what remains | `ZipGuard.IsWithinLimits(content, options, remainingBytes, out declaredTotal)`; OOXML charges its declared size to `RemainingDecompressedBytes` (the SDK decompresses itself); plain ZIP entries keep being charged by real size in `CopyBounded` | `NestedDocx_UsesRemainingBudget` |

Result: 75/75 detection tests pass.

### 4.6 Policy fixes (A3 review)

- **Fail-safe baseline.** `PolicyBundle.Baseline` (version 0, Monitor, no rules, default thresholds,
  `signed_by = "builtin"`) and `PolicyStore.Effective => Current?.Bundle ?? Baseline`. Every later
  consumer (connector, scheduler, OS policy writer) must evaluate against `Effective`, never `Current`.
- **Revoked/rotated signer.** `PolicyStore.CheckSignerCurrent()` runs after the installed bundle
  re-verifies. If its `signed_by` is not in the *current* manifest's `policy_signing_keys`, the bundle
  stays enforced (REV7.2 6.5.1 rule 4) but: Critical event **1204** `PolicySignerNotCurrent`, one
  `tamper` outbox record, `SignerNotInCurrentManifest = true`, and a `dlpctl status` warning. The flag
  clears when a bundle from a current key installs. **A6 must call `CheckSignerCurrent()` after every
  `TrustStore.AcceptNext`.**
- **Tamper record.** Re-verification failure also queues a `tamper` outbox record. Payload (JSON,
  no content): `{"type":"policy_reverification_failed"|"policy_signer_not_current","policy_version":N,"detail":"..."}`.
  The server-side schema is not defined yet (A6/S-steps); the kind string is `tamper`.
- **Elevated tier on pending content.** `PolicyEvaluator.RuleAction` applies `elevated_action` as a
  tightening step to pending/unscanned content too.
- **Admin pipe.** Proto comment corrected (no separate elevation check exists; the DACL plus UAC
  deny-only Administrators SID is what requires an elevated client). Error loop now backs off
  1 s -> 60 s instead of logging every 250 ms.

### 4.7 Test suites

`Dlp.Trust.Tests` (43): `VectorTests` drives every case in `tools/test-vectors/trust/vectors.json`
(the same file the Python side must pass); `ChainTests` (walk v1->v3 with persistence order, stop at
first bad link, expired trusted manifest still accepts successor but freezes bundles, expired
embedded manifest bootstraps, already-expired successor rejected except on replay, delegated key
expiry, installed-bundle re-verification across rotation, policy key cannot sign a release);
`HardeningTests` (one root counted once, non-root ignored, threshold < 2 or > roots refused,
duplicate JSON properties, duplicate public keys, non-UTC timestamps, loose base64, wrong-length
signatures, P-384 keys, size limit, TLS pin validation against a CA generated per test).

`Dlp.Service.Tests` (56): `CacheTests` (AES-GCM column binding/tamper, DPAPI key file, cache-key
freshness, no plaintext path in `cache.db*`, flags only raise, pruning, newer-schema refusal),
`PolicyTests` (vector bundle, 9 malformed-bundle cases, baseline, mode caps, sanctioned, pending,
Elevated, panic, scoping, 12 destination-matcher cases incl. suffix and userinfo attacks, IDN),
`StoreTests` (trust bootstrap/replay/truncation/persist, policy install+restart, tamper fallback,
on-disk rollback, inbox downgrade, unknown signer, signer removed from manifest).

Helpers: `TrustTestSupport.cs` (fixed `TimeProvider` subclass, signing with TEST keys) is linked
as source into both suites (no helper DLL, see L1); `ServiceTestEnvironment` builds an isolated
installation in `%TEMP%\dlp-tests\<guid>`.

### 4.8 A3 smoke run (Development console)

`DOTNET_ENVIRONMENT=Development dotnet bin\Debug\net10.0-windows\Dlp.Service.dll` with the TEST
bundle `tools/test-vectors/trust/policy/v1` dropped in `Dlp.Service\DlpDev\inbox`:
events 1002 (not SYSTEM), 1300 cache opened, 1100 trust v1 accepted (embedded), 1203 no policy,
1200 policy v1 accepted (Monitor, pol-test-1), 1000 started. The admin pipe cannot be created
without administrator rights (expected; see 4.6 backoff).

### 4.9 Documentation referenced by code

- `docs/contracts/agent-server-crypto.md`: C1 encodings, C2 TLS pinning (server must send the CA),
  C3 sidecar, C4 manifest, C5 delegated documents, C6 chain walk endpoint, C7 canary hash format,
  C8 provisional tamper record. The Python side must implement against this file.
- `docs/architecture-validation.md`: items 5, 6, 7, 14, G10 (already cited in code) plus new
  items 15 (canary brute force, limitation), 16 (encrypted Office), 17 (policy baseline),
  18 (signer removed from manifest). Item numbers are stable.

### 4.10 A4 worker contract and Dlp.Worker

- `agent/contracts/worker.proto`: `WorkerJob` (file name, `today`, canary hashes, Meeza BIN
  prefixes, thresholds, flagged label or -1, decompression and character budgets, content length)
  and `WorkerResult` (SHA-256, label, state, detector counts, reasons, file type). Enum values are
  plain `int32` so the service validates the ranges itself.
- `Dlp.Contracts/WorkerFraming.cs`: stdin carries a u32le length, the `WorkerJob` and then exactly
  `content_length` raw bytes. Stdout carries a u32le length and the `WorkerResult`. Bounds: job header
  2 MiB, result 64 KiB, content 128 MiB. Malformed frames throw `InvalidDataException`.
- `Dlp.Worker/Program.cs`: reads one job, validates every field (`TryBuildOptions`), runs
  `DetectionPipeline.Analyze` on a read-only stream, writes one result, exits. Exit codes:
  0 OK, 3 `OutOfMemoryException`, 4 bad job or protocol error. There is no logging, file access
  or network code. Diagnostics are off (`EnableDiagnostics=false`) and it uses a
  non-concurrent workstation GC.
- `Dlp.Service` references `Dlp.Worker`, so `Dlp.Worker.exe/.dll/.runtimeconfig.json/.deps.json`
  are deployed next to the service.
- New reason codes in `Dlp.Detection.ReasonCodes`: `size_limit`, `scan_timeout`, `resource_limit`,
  `worker_failed` (set by the scheduler, not the detectors).

### 4.11 A4 WorkerSandbox (AppContainer + Job object)

`Scanning/WorkerSandbox.cs` and `Scanning/Native/SandboxNative.cs` (hand-written `LibraryImport`,
`DefaultDllImportSearchPaths(System32)` for CA5392). One process per file. Per run:

1. Create a job: 256 MB process memory, 1 active process, CPU hard cap of one core, 60 s CPU time,
   every UI restriction, kill on close, die on unhandled exception.
2. Create two anonymous pipes. Only their child ends are passed via
   `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
3. Start `Dlp.Worker.exe` suspended in AppContainer `Dlp.Worker` (no capabilities), with
   child process creation blocked, the mitigation policy, a minimal environment block and
   `DETACHED_PROCESS`.
4. Assign to the job (the process is terminated if that fails), then resume.
5. A wall-clock timer (60 s) calls `TerminateJobObject`. The job write and result read run
   concurrently. The process wait is bounded (timeout + 30 s).
6. Classify: `Completed` (exit 0 plus result), `Timeout` (killed by the timer), `ResourceLimit`
   (exit 3, or peak memory ≥ 95% of the limit), otherwise `Failed`, with a short detail string
   such as `exit:0x...` or `launch:<call>:<win32 error>`.

Launch problems found and fixed during the spike (details in validation item 7):
- Error 203: AppContainer launches need `LOCALAPPDATA`/`TEMP`/`TMP` in the block.
- 0xC0000142: a console process needs `conhost.exe`, which is forbidden in the job, so the worker
  uses `DETACHED_PROCESS`.

Tests: `SandboxTests` (6, real worker in the real sandbox):
- a text file with five NIDs is Confidential;
- a 64 MB zero zip bomb returns `archive_limit` and Pending;
- a malformed PDF is not Scanned;
- a 400 MB single-entry archive with the budget raised ends in `ResourceLimit`;
- a 50 ms limit gives `Timeout`;
- a bad job gives `Failed`.
The fixture grants the container SID read/execute on the test output directory, because a
user-profile path is not readable by AppContainers (see D4).

Full suite at that point: 75 + 43 + 62 = 180 tests pass.

### 4.12 A4 ScanScheduler

Files in `agent/Dlp.Service/Scanning/`:

- **`ScanQueue`.** Three priorities: `Connector`, then `Change`, then `Initial`.
  - Deduplicated by path (case-insensitive). Re-queuing a path at a higher priority moves it up;
    stale entries are skipped lazily and compacted.
  - Bounded at 50,000 paths. `TryEnqueue` returns false when full; the producer decides, so the
    A5 USN monitor must schedule a rescan.
  - `DequeueAsync` waits for work.
- **`ScanFile`.** Opens the file and reads its cache key from the same handle the bytes come from.
  Security rules (the service is SYSTEM, so the path is untrusted):
  - only `X:\...` paths are accepted: no `\\?\`, `\\.\PhysicalDrive0`, UNC, alternate data
    streams, `..` or forward slashes;
  - the first open does not follow reparse points, and symbolic links and junctions
    (name-surrogate tags) are refused;
  - other reparse files (OneDrive, dedup) are reopened normally and the file ID is compared;
  - offline or recall-on-access files are skipped unread, so a scan never hydrates cloud
    placeholders;
  - files are shared for read, write and delete, so the user is never blocked.
  The identity uses `FILE_ID_INFO` (64-bit serial, 128-bit ID), falling back to
  `BY_HANDLE_FILE_INFORMATION` on FAT. The USN comes from `FSCTL_READ_FILE_USN_DATA`
  (v2 and v3 records; 0 without a journal).
- **`ScanScheduler`** (BackgroundService, concurrency 1, starts after `AgentState.Ready`).
  For each path:
  1. Open the file; failures count as Skipped.
  2. Look up `TryGetFresh`. On a hit, apply any newer flag, rewrite the entry (current path,
     last seen) and return Cached.
  3. Files over 128 MiB are hashed in 1 MiB chunks and stored Pending + `size_limit` without
     parsing.
  4. Otherwise read the file, then check the identity again; if it changed, return Changed and
     let the next change event re-queue it.
  5. Hash in the service, look up the flag, and build the job from `PolicyStore.Effective`
     (thresholds ≥ 1, sorted canaries, today in UTC).
  6. Run the job. `Failed` and invalid results are retried twice with back-off (1 s, 2 s);
     `Timeout` and `ResourceLimit` are not retried.
  7. Validate the result: the hash must equal the service's, enums must be in range, there must
     be at most 32 detectors and all known, counts must be ≥ 0, and there must be at most 64
     reasons of `[a-z0-9_:]`, each up to 64 characters.
  8. Final label = max(result, flag). With no valid result the file is stored as Pending with
     `worker_failed`, `scan_timeout` or `resource_limit`, labelled Internal or the flag label.
  9. `UpsertFile`, and enqueue a `finding` record (contract C9) when the label is ≥ Confidential
     or the state is not Scanned.
  10. Wipe the bytes (`CryptographicOperations.ZeroMemory`).
  Paths are never logged (events 1500-1502 carry only status, kind and detail).
- **`LabelCache.PeekOutbox(max)`** and the `OutboxRecord` record were added; A6 drains with them.
- **Status.** `StatusResponse` fields 13-16 (queue depth, scanned, cached, worker failures) are
  shown by `dlpctl status` as the "scanner" line.
- **Wiring.** `Program.cs` registers `WorkerSandboxOptions` (`BinaryRoot\Dlp.Worker.exe`),
  `IWorkerSandbox`, `ScanQueue`, `ScanSchedulerOptions` and `ScanScheduler`, which is a singleton
  and also the hosted service, so the admin pipe reads the same counters. A Development smoke run
  starts cleanly (events 1000/1100/1200/1300).

Tests: `ScanSchedulerTests` (38 cases, fake sandbox):
- Confidential stored with a finding (JSON fields; `path_enc` decrypts to the path);
- no plain path in the payload;
- Internal + Scanned has no finding;
- cache hit; modified file rescanned; rename keeps one entry with the new path;
- Failed twice then OK; Failed three times gives `worker_failed`;
- timeout and resource limit are not retried;
- seven invalid-result defects are rejected;
- a flag is sent and raises the label, before and after the scan and on Pending files;
- oversize files are not parsed;
- missing files and directories are skipped;
- symlink refused;
- eight unsafe path shapes are rejected;
- the job carries the bundle's canaries;
- queue priority, dedupe and upgrade, bound, churn and waiting.
Plus `SandboxTests.Scheduler_WithRealWorker_LabelsFile` (end to end through the real sandbox).

Full suite: 75 + 43 + 101 = 219 tests pass, build has 0 warnings.

### 4.13 A5 file monitoring

Files in `agent/Dlp.Service/Monitoring/` (event IDs 1600-1621, no paths in any message):

- **`UsnRecordParser`.** Parses the `FSCTL_READ_USN_JOURNAL` buffer: an 8-byte next USN, then v2
  or v3 records. It checks record length (≥ 8, 8-byte aligned, inside the buffer), version, header
  size, name offset and length (even, 1-510 bytes, after the header, inside the record). It stops
  at the first inconsistency and keeps the records before it.
- **`UsnVolume`.**
  - Opens `\\.\X:` (administrator rights) plus the root directory as the `OpenFileById` hint.
  - `Query`, and `TryRead` with `READ_USN_JOURNAL_DATA_V1` (v2-v3 records, mask = content,
    name, create, delete and close reasons).
  - `ResolvePath` uses `OpenFileById` (attributes-only access, no reparse following) and then
    `GetFinalPathNameByHandle`; only `\\?\X:\...` results are accepted.
- **`ChangeDebouncer<T>`.** A file is queued only after 2 s without further changes. Capacity
  100,000; when full the caller requests a rescan.
- **`ScanExclusions`.** Excludes `%windir%`, both Program Files folders, the agent data and
  binary roots, `\$Recycle.Bin\`, `\System Volume Information\`, `\$Extend\`, and `~$*` owner
  files. Hidden files are deliberately not excluded.
- **`FileMonitor`** (fixed NTFS/ReFS volumes, 1 s poll, up to 64 reads per cycle). Deleted files
  leave the debouncer; due file IDs are resolved, filtered and queued at `Change`. The position is
  saved as `usn:X` = `<journal id hex>:<usn>` only when idle (validation item 8). On the first
  run it starts at the journal's end, because existing files are the initial scan's job. Every
  loss path requests a volume rescan.
- **`InitialScanner`.**
  - One dedicated thread in `THREAD_MODE_BACKGROUND_BEGIN`; its own manual stack walk (no
    recursion), so excluded directories are pruned before descending.
  - `EnumerationOptions` skip reparse points (no junction loops or redirection) and offline,
    recall-on-open and recall-on-data-access files.
  - Back-pressure: when the queue is full it waits 1 s and retries.
  - Fixed volumes are marked `initial:X = done` when complete. An interrupted walk restarts after
    a reboot, and the cache makes the repeat cheap.
  - `RequestScan(root)` is deduplicated. `RequestFullRescan()` re-walks every fixed volume.
- **`RemovableMediaWatcher`.** Polls `DriveInfo` every 5 s. A new removable root gets a
  `FileSystemWatcher` (subdirectories, name, write and size, 64 KiB buffer) and an inventory walk.
  Watcher callbacks only touch the debouncer under a lock; queuing happens on the service loop. A
  buffer overflow or a full debouncer requests a rescan of the drive. Detached drives are disposed.
- **`IVolumeCatalog` / `SystemVolumeCatalog`.** Fixed and removable ready volumes; journal =
  NTFS or ReFS. Network and optical drives are ignored.
- **Admin pipe.** New `RescanRequest` / `RescanResponse` (`dlpctl rescan`; it only adds work),
  and later the read-only `FileRequest` / `FileResponse` (`dlpctl file <path>`, D10).
  `StatusResponse` fields 17-21: active walk, pending walks, files queued, journal volumes and
  removable volumes. `dlpctl status` prints "initial scan" and "monitoring" lines.
- **Wiring.** `ScanExclusions` is registered through a factory, because DI saw its two
  constructors as ambiguous; the smoke run caught this.

Tests: `MonitoringTests` (35):
- parser: v2 and v3, an empty batch, 10 hostile-buffer cases, 2,000 random buffers;
- path resolution of a real file ID, and unknown IDs giving null;
- 4 extended-prefix cases; 9 exclusion cases, plus the agent directories;
- debouncer quiet period, remove and capacity;
- walk: files queued with exclusions applied, hidden files included, `~$` skipped;
- a junction is not followed;
- cancellation while the queue is full;
- full rescan covers fixed volumes only and is deduplicated;
- removable attach (inventory requested), change (one path queued after debounce, `~$` ignored)
  and detach.

Smoke run (Development, not elevated):
- 1600 initial scan started;
- 1610 the journal for C: cannot be opened without LocalSystem (expected);
- files reach the scheduler; locked files are skipped as Busy;
- the worker fails with `0x80008085` (see L8) and files end Pending + `worker_failed`, which is
  the fail-safe path.

Full suite: 75 + 43 + 137 = 255 tests pass, build has 0 warnings.

Verification-only walk limit (2026-11-17, D9): Debug builds read `Dlp:VerificationScanRoots`
(a list of directories). When set, initial scans and rescans of a fixed volume walk only the
listed directories on it, and event 1603 is logged at start. Removable volumes and live journal
monitoring are unaffected. The setting and its code path are compiled out of Release builds
(`#if DEBUG`), so a production agent cannot be told to skip its inventory. Test:
`WalkLimits_ReplaceFixedVolumesOnly`. On the dev machine, rebuilding re-triggered L1 (Smart App
Control blocked the new `Dlp.Detection.dll`); the 36 monitoring tests passed, and the full suite
is re-run on the VM.

Fixes from VM full-walk run 2 (2026-11-27):

- **Bug: initial scan marked done too early.** `InitialScanner` recorded `initial:X=done` as soon
  as enumeration finished, while most files were still waiting in the in-memory `ScanQueue`
  (the first walk of C: enumerates about 27,000 files in seconds and scans them for hours). A
  service restart in that window lost every unscanned file until it changed or a rescan ran. Now
  `WalkCompleted` only records the volume, and `MarkDrainedVolumesDone` (polled every 5 s) marks
  it done when no Initial-priority path is queued and no new walk of it is requested
  (`ScanQueue.CountAt`). Test: `FixedVolume_IsDoneOnlyAfterItsFilesLeaveTheQueue`.
- **New read-only diagnostic `dlpctl file <path>`** (D10): `FileRequest`/`FileResponse` on the
  admin pipe, `Hosting/FileLookup.cs`, `LabelCache.TryGetByFileId`. Opens the file with the
  scanner's safe-open rules, never reads content, reports open status, cache entry
  (`current`/`stale`/`none`), label, state and type. Tests: `FileLookup_ReportsNoneCurrentStaleAndMissing`,
  `Cache_TryGetByFileId_ReturnsStaleEntries`, `Queue_CountsByPriority`.
- **Script `Verify-A5.ps1`:**
  - the wipe of `%ProgramData%\Dlp` failed silently, because the directory is SYSTEM-only by
    design; the script now takes ownership, then deletes, and stops if anything is left;
  - per-file checks use `dlpctl file` instead of outbox deltas. Findings are also queued for
    every non-Scanned file (Pending, UnscannedImage, EncryptedArchive), so background Windows
    activity moves the outbox; that caused the false "exclusions" FAIL (outbox 180 to 185);
  - new checks: the completed inventory is not repeated after a restart (no 1600), and a
    rescan is answered from the cache (at least 90% hits, with numbers).

Full suite: 75 + 43 + 141 = 259 tests pass (dev machine), Debug and Release builds 0 warnings.

Fixes from the VM quick run (2026-11-27, commit `4adcc8b`):

- **Bug: every worker failed under the service (`exit:0xC0000142`, STATUS_DLL_INIT_FAILED).**
  A process inherits its creator's window station and desktop. The service runs in session 0
  on `Service-0x0-3e7$\Default`, which the AppContainer token cannot open, so user32
  initialisation in the worker failed before `Main`. `SandboxTests` passed because an
  interactive admin's `WinSta0` grants ALL APPLICATION PACKAGES (`AC`) access `0x20327`; the
  service's station does not. Fix (D11, commit `35d09b1`): `WorkerSandbox` creates a private
  desktop `DlpWorker-<random>` on the process's own window station (owner full control, the
  AppContainer SID read/write/execute, Low-integrity label) and points
  `STARTUPINFO.lpDesktop` at it. It also adds an allow ACE with the same `0x20327` for this
  AppContainer SID only to the station, unless the SID or `AC` already has it (so interactive
  test runs leave `WinSta0` unchanged). The ACE lasts until reboot. The desktop handle lives as
  long as the sandbox. Sandbox Win32 exceptions now carry the error text and code.
  A first attempt (commit `4adcc8b`) created a private named window station; it failed on the
  VM in `SandboxTests` with access denied (error 5), because only SYSTEM may create named window
  stations, and a null name returns the shared logon-session station.
  To verify on the VM: 259/259 tests, then worker failures near 0 in `dlpctl status`.
- **False FAIL "completed inventory is not repeated after restart (no 1600)".** The 1600 was the
  inventory of the removable `E:` drive, which is expected on every start (removable media are
  inventoried on arrival, D8). Events 1600/1601 now name the volume ("initial scan of volume C:
  started"), and the script checks only the `C:` events.
- The labelling checks failed in that run only because the workers failed (files stayed
  Internal/Pending); no separate fix.

On the dev machine the rebuild re-triggered L1, so tests run on the VM; both builds 0 warnings.

Fix from the VM full run (2026-11-28):

- **Bug: no file on FAT32/exFAT removable media could be scanned (`io_error`).**
  `ScanFile.Inspect` reads attributes and reparse tag with `GetFileInformationByHandleEx
  (FileAttributeTagInfo)`, which the FAT and exFAT drivers do not implement. It now falls back to
  `GetFileInformationByHandle` attributes; those file systems have no reparse points, and a
  reparse attribute without a readable tag is treated as a link (fail closed). Not covered by a
  unit test (needs a FAT volume); verified by the `-UsbDrive` check of `Verify-A5.ps1`.

### 4.14 A1-A5 audit remediation (2026-11-28)

A third-party audit of A1-A5 was checked finding by finding against the code, REV7.2 and IMPL.
The valid High and Medium findings were fixed in five commits, each with regression tests.

**Detection (commit `7388596`, `AuditFixTests.cs`).**

- The normaliser no longer joins a separator next to a complete identifier (13 or more digits).
  A row number, year or CVV written beside a NID or card cannot change its length and hide it.
- The IBAN detector joins the printed groups itself ("EG38 0019 0005 ..."), including after
  "EG". An IBAN followed by an extra digit is rejected.
- Reversed digit runs (visual-order PDF output): the masked NID sample shows the logical last two
  digits (REV7.2 9), and the canary matcher repairs reversed runs like the NID detector.
- Word and DrawingML paragraphs keep tabs and line breaks as separators, so two numbers on either
  side of a tab or Shift+Enter no longer merge.
- Short Windows-1256 files are no longer misread as UTF-8 by the encoding probe.
- `TypeDetector` needs a plausible BMP header, so text starting with "BM" is still scanned. A ZIP
  named `.jpg` is reported as a type mismatch.
- Keyword-gated detectors and the secrets detector honour `MinConfidence`.
- `ZipGuard`: the size budget check cannot overflow with huge ZIP64 sizes, and an entry with a
  zero compressed length counts as exceeding the compression ratio.

**Trust (commit `5e66ab8`, `TrustAuditTests.cs`).**

- `DelegatedVerifier` tries the key named in `signed_by` first and reports a mismatch when another
  key signed the bundle. The header is read before the expiry check.
- `TrustChain.AcceptNext` persists a manifest before adding it to the chain. A failed write
  leaves the chain unchanged, so memory and disk cannot diverge.
- A `backup` pin must be a string.
- Base64 must be canonical, so the same key has exactly one encoding.
- `TlsPinValidator` builds chains through intermediates the server presents, and treats a
  `CryptographicException` as "not pinned".

**Service crashes (commit `aab3d64`, `ServiceAuditTests.cs`).**

- Policy inbox: an oversized or invalid bundle is logged and deleted. A locked or unreadable one
  is kept for the next cycle (event 1205). The service no longer stops on either.
- Removable media: a volume that vanishes or cannot be watched is skipped and retried (1622).
  Every watcher cycle is guarded.
- Column key: an undecryptable or wrong-length `column.key` is moved to `column.key.unreadable`
  and replaced (1303). Rows sealed with the old key read as cache misses and are rescanned.
- `SecureDirectories` refuses data directories that are junctions or symlinks.

**Scanning (commit `343ff7c`).**

- Files stream to the worker in 1 MiB chunks, which are zeroed after use. The service never
  holds a whole file (REV7.2 3.2: under 100 MB). The hash comes first, and the file identity is
  checked before and after the worker runs.
- Long paths are opened with the `\\?\` prefix.
- A job CPU-time kill (exit `0x718`) counts as a timeout, not a retryable failure.
- A worker that runs out of memory while reading its job exits with "resource limit".
- `CreateProcess` gets an explicit application name and a mutable command line. The worker
  environment block is sorted, as Windows requires.
- Label cache schema v2 adds `detection_config`, a fingerprint of the Detection assembly plus the
  policy's detection settings. A policy or detector change makes old labels miss, so files are
  re-labelled when next scanned. Cache hits rewrite the row only when something changed.

**Monitoring (commit `b0e1f2d`, `MonitoringAuditTests.cs`).**

- **Initial-scan scope (D12).** Fixed volumes are inventoried only in user profiles and
  configured shared folders (REV7.2 4.3), not whole volumes.
  - Profiles come from the `ProfilesDirectory` value in the ProfileList registry key, plus every
    local, AD or Entra ID profile (`S-1-5-21-*`, `S-1-12-1-*`) stored elsewhere.
  - Shared folders come from `Dlp:SharedFolders`, which accepts absolute local drive paths only;
    UNC and relative entries are ignored with event 1604.
  - Nested roots are walked once.
  - Removable volumes are still inventoried whole.
  - Journal monitoring still covers the whole volume, so a new or changed file anywhere outside
    the exclusions is scanned.
- **Background mode (D13).** Initial-priority files are read with the VeryLow I/O priority hint
  on their handle and parsed by a worker in `BELOW_NORMAL_PRIORITY_CLASS`. Change-driven scans
  keep normal priority.
- **Journal re-creation (D14).** If the journal was deleted (`ERROR_JOURNAL_NOT_ACTIVE`), the
  service creates it again with Windows' defaults (32 MB, 8 MB growth), at most once every
  5 minutes (event 1614). It requests a rescan when a saved position existed. Before this change
  monitoring of that volume stopped until a restart.
- **Late fixed volumes.** The file monitor re-reads the volume list every minute. It follows
  volumes mounted after start (VHD, late BitLocker unlock) and requests their initial scan, and
  it drops vanished volumes.
- **Drain race.** A rescan requested while a finished walk waits for the queue to drain cancels
  the pending "done" mark. A volume being walked is never marked done.
- `Verify-A5.ps1` gained three checks: a pre-existing file in a configured shared folder is
  inventoried, a file outside the scope is not, and a journal deleted while the service runs is
  re-created (1614) with monitoring resuming. These need an elevated run.

**Policy (this commit, `PolicyTests.cs`).**

- A destination sanctioned for a label also accepts uploads of lower labels (D15).
- The exemption applies to the `browser_upload` channel only.
- Pending files are never exempt (D16).

Local test runs: Smart App Control blocked all three test assemblies on the development machine
in this session (L1), so the complete suite (Detection, Trust and Service, including the new
tests) runs on the VM. Debug and Release builds: 0 warnings, 0 errors.

### 4.15 A1-A5 post-review fixes (2026-12-01)

- **`PolicyEvaluator.RuleAction` (known sensitive label on Pending/Encrypted files).** When a file's
  state is not `Scanned` (e.g. an oversize, worker-failed, or encrypted-archive file) **and** its
  label already meets or exceeds `rule.MinLabel` (such as an admin-flagged `Secret` or
  `Confidential` file), `pending_action` can no longer soften the verdict below `rule.Action`.
  Regression tests: `PolicyTests.Evaluate_PendingWithKnownSensitiveLabel_IsNotSoftenedByPendingAction`
  (2 cases: `Pending` + `Confidential`, `EncryptedArchive` + `Secret`).
- **`ScanScheduler` single policy snapshot and canonical threshold ordering.** `ScanFileAsync` now
  captures `_policy.Effective` once and passes that snapshot into `AnalyzeAsync` and
  `RecordOversize`, eliminating a race where a concurrent policy update could pair a new bundle's
  scan with the old bundle's `detection_config` fingerprint. `BuildJob` also sorts thresholds by
  `(Label, Detector)` so `DetectionConfig` is strictly canonical regardless of dictionary order.
- **Documentation sync.** Updated the summary table in `docs/architecture-validation.md` so items
  6 and 7 show `Decided` (matching their body text) and added item 8 (lost change events).
- **Upcoming A8 note (network shares).** `ScanFile.IsPlainLocalPath` intentionally rejects UNC
  paths (`\\server\share\...`) for SYSTEM background scanning, and Session 0 cannot see per-user
  mapped drives. When A8 (`Dlp.Connector`) implements on-demand scanning of network-share uploads
  (REV7.2 4.3), it must handle user-accessible share paths separately (e.g. via client-user
  impersonation or Chrome-supplied bytes) rather than calling `ScanFile.TryOpen` as SYSTEM.

- **Test cleanup fix (`DataDirectory_Junction_IsRefused`).** VM run hit 315/316 because
  `ServiceTestEnvironment.Dispose()` threw `UnauthorizedAccessException` deleting the test
  junction `planted` recursively. `DataDirectory_Junction_IsRefused` now removes the junction
  non-recursively in a `finally` block, and `ServiceTestEnvironment.Dispose()` catches
  `UnauthorizedAccessException` alongside `IOException` during best-effort temp cleanup.

Local verification: Debug and Release builds pass with 0 warnings, 0 errors. VM verification
(Windows 10 Pro, build 19045.6456): **316/316 tests pass** after the teardown fix.

## 5. Pending steps

VM verification progress (Windows 10 Pro 21H2, build 19044.1288, .NET SDK 10.0.404):

| Part | Result | Date |
|---|---|---|
| 1. Build and unit tests on the VM | PASS: build 0 warnings; 254/254 tests (75 + 43 + 136), including the real AppContainer worker in `SandboxTests` | 2026-11-17 |
| 1b. Same, elevated, at commit `2bdac71` | PASS: Debug build 0 warnings; 255/255 tests (75 + 43 + 137). Elevated, so `SymbolicLink_IsSkipped` really created a link (L4 verified). Offline restore fails with NU1900 (audit data unreachable, warnings are errors); fixed by restoring network, `-p:NuGetAudit=false` is the offline-only fallback | 2026-11-27 |
| 1c. Part 1 at commit `0d54be9` | FAIL: builds 0 warnings, 252/259 tests; all 7 `SandboxTests` failed creating the named window station (access denied). Fixed in `35d09b1` (D11). Rerun pending | 2026-11-27 |
| 1d. Part 1 at commit `ee8762b` | PASS: Debug and Release builds 0 warnings; 259/259 tests, including all 7 `SandboxTests` on the private desktop (D11) | 2026-11-28 |
| 2. `Verify-A5.ps1 -Quick` (elevated) | Run 1 FAIL: workers could not start under the service (`0xC0000142`), so labelling checks failed; plus a false FAIL from the E: removable inventory event. Fixed in `4adcc8b` and `35d09b1` (section 4.13). Run 2 with `-IncludeJournalReset` at `ee8762b`: **PASS, 21/21 checks** (LocalSystem, journal, live labelling under the service, modification, exclusions, offline replay, no repeated inventory, cache-answered rescan, journal reset), 0 worker failures. No removable drive was attached, so the USB checks did not run | 2026-11-28 |
| 2b. `Verify-A5.ps1` full walk (before release) | Run 1 aborted after the first checks (service LocalSystem PASS, journal C: PASS): a script bug, `.Count` on an empty event result under PowerShell 5.1 strict mode; fixed in `cef62a6`. Run 2 invalid: leftover data from run 1 (the wipe failed on the SYSTEM-only directory), so the initial scan was skipped as "done"; it exposed the early-done bug and a false exclusions FAIL (outbox noise). All fixed, see section 4.13 notes. Under the LocalSystem service every scanned file was a worker failure (71 of 71); root cause `0xC0000142`, fixed in `4adcc8b` (private worker desktop, D11). The script fails when worker failures exceed 10% of scans. Rerun pending after the quick run passes | 2026-11-27 |
| 2c. `Verify-A5.ps1 -UsbDrive E: -IncludeJournalReset` full walk at `3fac407` | 22/23 PASS. Initial inventory of C: 60.9 min (33,880 files walked, 33,922 scanned, 0 worker failures, outbox 1,008); rescan 99.8% cache hits in 0.4 min; journal reset recovered. **FAIL: file on the USB stick not labelled (`open io_error`)**: FAT/exFAT do not implement `FileAttributeTagInfo`, so `ScanFile.TryOpen` rejected every removable file. Fixed in `a8314f9` (section 4.13). The VM restarted afterwards for Windows Update (now build 19045.6456) | 2026-11-28 |
| 2d. Part 1 and `Verify-A5.ps1 -Quick -UsbDrive E:` at `a00ea3c` (FAT32 stick) | PASS: 259/259 tests; 20/20 checks, including "File copied to USB labelled within 30 s" (entry current, Confidential). FAT/exFAT fix verified | 2026-11-28 |
| 2e. Final full run `Verify-A5.ps1 -UsbDrive E: -IncludeJournalReset` at `3ca6b3f` | **PASS, 23/23.** Initial inventory of C: 68.9 min (40,101 walked, 40,159 scanned, 0 worker failures, outbox 1,510); rescan 99.9% cache hits in 0.5 min; journal reset recovered; FAT32 USB file labelled. Transcript `C:\DlpVerify-full2.txt` on the VM | 2026-11-28 |
| 4a. Audit remediation, Part 1 at `7e5eec2` | PASS: Debug and Release builds 0 warnings; **314/314 tests** (Detection, Trust, Service including all new audit tests) | 2026-11-28 |
| 4b. Audit remediation, `Verify-A5.ps1 -Quick -UsbDrive E: -IncludeJournalReset` at `7e5eec2` | 26/28 checks PASS: the shared-folder inventory, the out-of-scope skip, journal reset and monitoring after a running deletion all pass. Two FAILs were problems in the script, not the agent. (1) "re-created by the service (1614)": Windows re-created the C: journal before the service's next poll, so the service saw only the loss (the journal was back and monitoring resumed). The check now accepts 1614 or 1612 and says which happened. (2) No `E:` drive was attached, so the script crashed in `Join-Path`; it now reports a missing drive and continues to the summary. Rerun pending | 2026-11-28 |
| 4c. Audit remediation, `Verify-A5.ps1 -Quick -UsbDrive E: -IncludeJournalReset` at `0f3962c` | **PASS, 30/30** (FAT32 stick attached as E:). Includes shared-folder inventory, out-of-scope skip, journal reset, and deletion while running (handled through 1612, Windows re-created the journal first, L13), USB labelling; 0 worker failures | 2026-11-29 |
| 4d. Audit remediation, full run `Verify-A5.ps1 -UsbDrive E: -IncludeJournalReset` at `0f3962c` | **PASS, 28/28.** Initial inventory of C: 74.3 min (41,191 walked, 41,372 scanned, 0 worker failures, outbox 1,607); rescan 99.9% cache hits in 0.1 min; journal reset and deletion while running handled; out-of-scope folder not inventoried; FAT32 USB file labelled. The scoped walk is about as large as the whole-volume walk of row 2e (40,101): on this VM almost all non-excluded files are inside the user profile (AppData, the NuGet package cache), so scoping removed little here (see D12). It was slightly slower because inventory now runs in background mode (D13) | 2026-11-29 |
| 3. Manual checks (Process Explorer, logs, ACLs, symlink) | After the full run: `%ProgramData%\Dlp` ACL is `NT AUTHORITY\SYSTEM:(OI)(CI)(F)` only (an elevated admin gets access denied; read via a one-off SYSTEM scheduled task); no file paths in the logs or in the last 300 Dlp events. Symlink skip verified by `SymbolicLink_IsSkipped` (row 1b). Process Explorer check of the worker pending | 2026-11-28 |

1. Done 2026-11-28 (row 2e above; only the optional Process Explorer look at a worker remains).
   Verify on an elevated test VM with `tools/verify/Verify-A5.ps1`. The script installs the Debug
   build as a LocalSystem service under `%ProgramFiles%\DlpTest`, checks everything below
   through `dlpctl file`, `dlpctl status` and Event Log IDs, prints a PASS/FAIL table, and exits 1 on any
   failure. Remove the installation afterwards with `-Cleanup`. `-Quick` limits the initial
   walk to the test folder (D9), so a run takes minutes instead of hours; run once without it
   before release to measure the full inventory. It checks:
   - live journal following: modify a file, then it is queued within about 3 s;
   - checkpoint and replay across a restart;
   - journal reset (`fsutil usn deletejournal`) triggers a rescan;
   - a USB stick (FAT32): attach, then inventory, then copy a file, then it is queued;
   - `dlpctl status` and `dlpctl rescan`.
2. Done 2026-11-27: `SymbolicLink_IsSkipped` passed elevated on the Windows 10 VM (L4).
3. A6 onwards (server link, outbox drain, connector, OS policy, helper, installer): not started.
   Contracts C8 (tamper) and C9 (finding) are agent-side drafts for alignment with the server.
4. Done 2026-11-29: the audit remediation (section 4.14) is VM-verified. 314/314 tests (row 4a),
   quick run 30/30 (row 4c), full run 28/28 (row 4d).
5. Installer (A12): create `%ProgramData%\Dlp` itself with the SYSTEM-only ACL, removing any
   directory that existed before installation (L11). Expose `Dlp:SharedFolders` as an install
   or policy setting.
6. Optional: proactive re-labelling after a policy change (L12).
7. Done 2026-12-01: `dotnet test Dlp.Agent.slnx` passed **316/316** on the Windows 10 VM.
8. Connector (A8): handle on-demand upload scanning for network shares / per-user mapped drives
   (REV7.2 4.3), since `ScanFile.TryOpen` rejects UNC paths as SYSTEM (section 4.15).

## 6. Decisions and options

| # | Decision | Options considered | Chosen because |
|---|---|---|---|
| D1 | Directory creation in `Program.cs` before host build | (a) lazy `ColumnProtector`; (b) ordered hosted service; (c) prepare before build | (c) guarantees ACL before any key/DB file exists, no hidden ordering coupling |
| D2 | Dev trust material linked from test vectors, Debug only | (a) commit a copy under `Dlp.Service/trust`; (b) link | (b) single source of truth, cannot leak into Release |
| D3 | No new NuGet packages | - | REV7.2 section 18 library list is closed; Win32 via `LibraryImport` |
| D4 | Worker sandbox is AppContainer + Job object | (a) restricted token at Low integrity (IMPL target); (b) AppContainer; (c) Low integrity only | Under SYSTEM, (a) either keeps network/disk reach or cannot load the runtime. (b) blocks network and user data while still reading `%ProgramFiles%`. Install directories outside `%ProgramFiles%` must grant ALL APPLICATION PACKAGES read access |
| D5 | One worker process per file | (a) per file; (b) pooled | A compromised parser never sees a second file; start-up cost is acceptable |
| D6 | Every lost-event path falls back to a volume rescan | (a) ignore; (b) full re-read of the journal; (c) rescan | (c) is always correct, and the cache makes it cheap; (b) is impossible once the journal has wrapped |
| D7 | Journal checkpoint only when idle | (a) after every read; (b) only when idle | (a) loses queued but unscanned changes on restart; (b) replays them, and replays are answered from the cache |
| D8 | Removable media via FileSystemWatcher | (a) USN where NTFS; (b) watcher for all removable | Most USB media are FAT/exFAT without a journal; one code path for all removable media |
| D10 | Per-file verification through `dlpctl file` | (a) outbox deltas; (b) debug-only hook; (c) read-only admin command in all builds | (a) is moved by background findings; (c) is also useful for support, is admin-only, reads no content and changes nothing (REV7.2 6.5.4 allows read-only diagnostics) |
| D9 | Fast VM verification via a Debug-only walk limit | (a) always wait for the full walk; (b) a config option in all builds; (c) Debug-only option | (a) costs hours per run; (b) would let a local admin silently narrow production scanning; (c) keeps Release behaviour fixed and is visible as event 1603 |
| D11 | Workers run on a private desktop; the AppContainer gets read access to the service window station | (a) grant access to the shared session-0 desktop; (b) private named window station plus desktop; (c) private desktop on the existing station, plus a station ACE for this AppContainer only | (a) exposes every service's windows on that desktop; (b) needs SYSTEM (fails in tests as admin, error 5); (c) works for both, the worker reaches no other desktop, and the station access equals what Windows grants every AppContainer on WinSta0 |

| D12 | Initial scan covers user profiles plus configured shared folders | (a) whole fixed volumes (A5 as first built); (b) profiles plus `Dlp:SharedFolders` | (b) is what REV7.2 4.3 specifies. It limits the inventory to where user data lives, while journal monitoring still sees new files anywhere. On the test VM it removed little (row 4d), because most non-excluded files are in the profile. AppData is deliberately not excluded: Outlook data files, downloads and synced files live there. Shared folders must be absolute local paths, so configuration cannot point the SYSTEM scanner at a network share |
| D13 | Background mode = VeryLow I/O hint + below-normal worker | (a) idle priority class; (b) below normal; (c) no change | (a) can starve the worker into its 60 s wall-clock timeout on a busy machine, so files would end Pending. (b) yields to the user and still finishes. The walk thread already runs in `THREAD_MODE_BACKGROUND_BEGIN` |
| D14 | Re-create a deleted change journal | (a) wait for a restart or an admin; (b) re-create it with Windows' defaults, throttled | Deleting the journal was a silent way to stop monitoring. (b) restores it within seconds and rescans what was missed. An admin can still delete it again, but every re-creation is logged (1614) |
| D15 | A sanctioned destination covers its label and every lower label, for uploads only | (a) exact label only; (b) at or below, any channel; (c) at or below, upload only | (a) blocks an Internal file where a Confidential one is allowed, which is inconsistent. (b) would also exempt paste and print, but REV7.2 5.1 sanctions uploads only. (c) is consistent and no wider than the specification |
| D16 | Pending files are never exempt and use `pending_action` (default: the rule's action) | (a) treat Pending like Internal; (b) fail closed | A Pending file could be anything (timeout, encrypted, too large), so (a) would let unscanned Secret data out. (b) never allows by default; administrators can soften a rule with `pending_action: warn` |

## 7. Known limitations

- L1 (dev environment): Smart App Control is On on the development machine and blocks unsigned,
  reputation-less DLLs (`Dlp.Trust.dll`, `Dlp.Corpus.dll`) with Code Integrity events 3033/3077.
  Production binaries are Authenticode-signed (A12), so this only affects local runs. The verdict
  is intermittent (the same `Dlp.Trust.dll` was blocked in one run and allowed in the next).
  Check `Microsoft-Windows-CodeIntegrity/Operational` events 3033/3077 when a load fails.
  Workarounds: rerun, run on a VM / machine without SAC, or sign dev builds.
- L2: the outbox `tamper` record is queued on every start while the condition persists
  (no de-duplication across restarts); the server side should de-duplicate.
- L3: `Dlp:DataDirectory` in Development is resolved relative to the current directory, not the
  content root (`DlpDev/` is git-ignored).
- L4: on the development machine, creating a symbolic link needs elevation, so
  `ScanSchedulerTests.SymbolicLink_IsSkipped` returns early (xunit 2 has no dynamic skip). The
  name-surrogate check is therefore unverified until it runs elevated or with Developer Mode.
- L5: files whose data is not local (OneDrive online-only, offline) are skipped, not inventoried.
  This is deliberate (no hydration by the SYSTEM scanner). The connector (A8) must treat such a
  file as Pending when the user copies it, because the copy hydrates it.
- L6: a rename changes the USN and therefore the cache key (REV7.2 4.3), so renamed files are
  re-hashed and re-parsed once. The entry is replaced (same file ID), not duplicated.
- L7: Meeza BIN prefixes are not in the policy bundle schema yet, so the Meeza detector stays
  inactive (an empty list, as designed in A1) until a bundle field is defined.
- L8 (dev environment): the worker runs in an AppContainer, which cannot read a build output under
  the user profile. A Development console run therefore ends every file as `worker_failed`
  (exit `0x80008085`). To scan for real in a dev run, grant ALL APPLICATION PACKAGES read access
  once:
  `icacls agent\Dlp.Service\bin\Debug\net10.0-windows /grant "*S-1-15-2-1:(OI)(CI)RX"`.
  Installed under `%ProgramFiles%` this access is inherited. The tests grant it to their own
  output directory.
- L9: reading the change journal needs administrator rights, so the live journal path
  (`UsnVolume.TryOpen`, `Query`, `TryRead`) is not exercised by the unprivileged test suite. The
  parser, path resolution and all fallbacks are. See pending step 1.
- L10: the saved journal position advances only when idle, so a file that is being scanned at
  the moment of a crash can be missed until it changes again or the volume is rescanned. The same
  applies to the last Initial-priority file: the volume is marked done when the queue is empty,
  which can be while that file is still in the worker.
- L11: if an administrator creates `%ProgramData%\Dlp` before the service first starts, files
  planted inside it keep their own ACLs. The service tightens the directory ACL and refuses
  junctions (section 4.14), but it does not audit every file it did not create. The installer
  must create the directory (pending step 5).
- L12: a policy or detector change does not rescan existing files. Their cached labels stop
  matching the new detection fingerprint (schema v2), so each file is re-labelled the next time
  it is scanned: on change or on `dlpctl rescan`. The scheduler never reuses an old-fingerprint
  label. Lookups by file ID or hash (for the connector, A8) do not check the fingerprint yet; A8
  must treat a stale fingerprint as a reason to rescan. A proactive rescan on policy change is
  optional pending step 6.
- L13: the service's own journal re-creation (1614) has no VM evidence yet: on Windows 10 the
  system re-creates the C: journal faster than the service polls. It can be exercised on a data
  volume that Windows does not journal by itself. A re-created journal uses Windows' default size (32 MB). A custom size an administrator
  had configured is not restored.
- L14: the scan scope reads profile locations when a walk starts. A profile created later is
  covered by journal monitoring at once, and by the inventory at the next rescan.
