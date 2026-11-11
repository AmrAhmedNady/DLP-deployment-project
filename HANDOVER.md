# DLP Endpoint Agent - Developer Handover

Living document, updated with every finished step. Authoritative design: ARCH-DLP-REV7.2 (REV7.2) and
IMPL-DLP-01 rev 1.1 (IMPL). This file records what is built, how, which options were chosen and why,
and what is still pending.

Last updated: 2026-11-11 (remediation in progress)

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
| A1 Detection library | Done (remediation in progress) |
| A2 Dlp.Trust | Code done; tests pending |
| A3 Service skeleton | Done except startup blocker (in progress) |
| A4 Worker sandbox + ScanScheduler | Pending |
| A5 FileMonitor | Pending |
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

## 5. Pending steps

1. policy-fixes: `PolicyStore.Effective` built-in Monitor baseline; alert when installed bundle signer
   is absent from the current manifest; Elevated tier tightens pending actions; admin proto comment.
3. `Dlp.Trust.Tests` (vectors-driven, chain walk, expiry semantics, parser hardening, TLS pin).
4. `Dlp.Service.Tests` (ColumnProtector, LabelCache, PolicyBundle, PolicyEvaluator,
   DestinationMatcher, PolicyStore, TrustStore).
5. Docs referenced by code: `docs/architecture-validation.md`, `docs/contracts/agent-server-crypto.md`.
6. A4 worker contract + `Dlp.Worker` + `WorkerSandbox`; A4 `ScanScheduler`.
7. A5 USN journal monitor, initial scan, removable-media watcher, `dlpctl rescan`.

## 6. Decisions and options

| # | Decision | Options considered | Chosen because |
|---|---|---|---|
| D1 | Directory creation in `Program.cs` before host build | (a) lazy `ColumnProtector`; (b) ordered hosted service; (c) prepare before build | (c) guarantees ACL before any key/DB file exists, no hidden ordering coupling |
| D2 | Dev trust material linked from test vectors, Debug only | (a) commit a copy under `Dlp.Service/trust`; (b) link | (b) single source of truth, cannot leak into Release |
| D3 | No new NuGet packages | - | REV7.2 section 18 library list is closed; Win32 via `LibraryImport` |

## 7. Known limitations

- L1 (dev environment): Smart App Control is On on the development machine and blocks unsigned,
  reputation-less DLLs (`Dlp.Trust.dll`, `Dlp.Corpus.dll`) with Code Integrity events 3033/3077.
  Production binaries are Authenticode-signed (A12), so this only affects local runs. Workarounds:
  run on a VM / machine without SAC, or sign dev builds with a certificate the CI policy trusts.
