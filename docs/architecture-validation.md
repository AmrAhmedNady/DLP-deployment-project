# Architecture validation notes

Points where the implementation had to interpret, tighten or deviate from REV7.2 / IMPL-DLP-01.
Code comments reference these items by number ("validation item N", "gap GN"); numbers are stable
and must not be reused. Status: **Decided** (implemented), **Open** (must be settled in the named
build step), **Limitation** (accepted risk, documented).

| # | Topic | Status |
|---|---|---|
| 5 | DPAPI scope for the cache column key | Decided |
| 6 | Worker process reuse | Decided |
| 7 | Worker sandbox: AppContainer instead of restricted token | Decided |
| 8 | File monitoring: lost change events | Decided |
| 14 | Toast AppUserModelID for the helper | Open (A7/A12) |
| 15 | Canary hashes are brute-forceable | Limitation |
| 16 | Password-protected Office documents | Decided |
| 17 | Policy fail-safe when no verified bundle is enforced | Decided |
| 18 | Installed bundle signed by a key removed from the manifest | Decided |
| G10 | dlpctl IPC not specified | Decided |

## 5. DPAPI scope for the cache column key

REV7.2 4.3 says the path/name column key is "protected by DPAPI" (machine scope is implied by the
deployment guide). Machine scope lets *any* local process that can read the blob decrypt it.
Decision: `DataProtectionScope.CurrentUser` while running as LocalSystem, so only SYSTEM can unwrap
it, plus a protected SYSTEM-only ACL on `%ProgramData%\Dlp\keys`. Consequence: the key cannot be
restored onto another machine or account (acceptable: the cache is rebuildable). Implemented in
`Dlp.Service/Cache/ColumnProtector.cs`.

## 6. Worker process reuse

IMPL 2.1.1 describes one sandboxed parser process. Options: (a) one process per file — strongest
isolation, ~50-100 ms .NET start-up per file; (b) a pooled worker for N files — faster but a parser
exploit could observe later files. **Decided (A4): (a) one process per file.** A compromised parser
never sees a second file, and the job limits are per process. The cost is one .NET start-up per
file. The whole sandbox test class (six launches) runs in about one second on the development
machine, so start-up is well under the per-file budget. A pool can be revisited if initial scans
are too slow.

## 7. Worker sandbox: AppContainer instead of a restricted token

The worker needs no file system, network or registry access (file bytes arrive on stdin). The
original target was a restricted token at Low integrity. Under LocalSystem this does not work:
a restricted token derived from SYSTEM either keeps enough groups to reach the network and most
of the disk, or loses read access to the .NET runtime and `%ProgramFiles%`.

**Decided (A4): AppContainer `Dlp.Worker` with no capabilities**, inside a Job object:

- AppContainer: no network (no `internetClient` capability), no access to user profiles, ProgramData,
  the agent data directory or the registry beyond what ALL APPLICATION PACKAGES may read. It
  can still read `%ProgramFiles%` and `%windir%` (runtime and install directory).
- Job: 256 MB process memory, active process limit 1, CPU hard cap of one core, 60 s user CPU time,
  every UI restriction, kill on job close, die on unhandled exception. The service also enforces
  a 60 s wall-clock limit (`TerminateJobObject`).
- Process attributes: inherited handle list limited to the two pipe ends, child process creation
  blocked, mitigations (heap terminate, extension points, untrusted fonts, no remote images, no
  low-label images). Created suspended and resumed only after job assignment.
- Environment: a minimal block. `DOTNET_GCHeapHardLimit` is set to 75% of the job limit so that
  managed allocation fails as `OutOfMemoryException` (exit code 3) before the job kills the process.

Launch findings (verified by `SandboxTests`):

- `CreateProcess` with an AppContainer fails with `ERROR_ENVVAR_NOT_FOUND` (203) unless the
  environment block contains `LOCALAPPDATA`, `TEMP` and `TMP`. Windows redirects them to the
  container folder.
- A console subsystem process started with `CREATE_NO_WINDOW` dies with `STATUS_DLL_INIT_FAILED`
  (0xC0000142) because it must spawn `conhost.exe`, which the job and the child-process policy
  refuse. The worker is started with `DETACHED_PROCESS`.
- Installation requirement: the worker binaries must be readable by ALL APPLICATION PACKAGES.
  `%ProgramFiles%` grants this by inheritance; a custom install directory must grant it
  explicitly (A12 installer).

## 8. File monitoring: what happens when change events are lost

REV7.2 and IMPL name the USN journal as the change source but do not say what to do when events
are lost. **Decided (A5):** every loss path falls back to a rescan of the affected volume by the
InitialScanner. A rescan is cheap because unchanged files are answered from the label cache. The
loss paths are:

- the journal ID changed or the saved USN fell out of the journal (reset, wrap, or a long outage);
- a read fails at the saved position;
- the debounce buffer is full (100,000 files) or the scan queue is full (50,000 paths);
- a removable-volume `FileSystemWatcher` overflows its buffer.

The saved journal position advances only while nothing is waiting (debouncer and queue empty),
so a restart replays from the last idle point instead of dropping queued work. Removable volumes
(usually FAT/exFAT, with no journal) are covered by a watcher plus an inventory on arrival.

## 14. Toast AppUserModelID

Toasts from an unpackaged WPF helper require a Start-menu shortcut carrying an AppUserModelID; the
WiX installer (A12) must create it. Without it, toasts silently do nothing.

## 15. Canary hashes are brute-forceable (Limitation)

Canaries are 14-digit NID-shaped values distributed as unsalted SHA-256 in every bundle (C7 of
`contracts/agent-server-crypto.md`). The valid NID space is ~1e11 after date/governorate/check-digit
constraints, which a GPU enumerates in minutes, so anyone holding a bundle can recover the planted
canary values and avoid them. Salting does not help (the agent must test every candidate with the
same salt). Mitigations: treat canaries as tripwires for careless exfiltration, not for an insider
who has read a bundle; rotate canary values; restrict who can read bundles on the server.

## 16. Password-protected Office documents

Encrypted DOCX/XLSX/PPTX are OLE compound files with an `EncryptedPackage` stream, not ZIPs, so they
were reported as "unsupported legacy format" with label Internal. Decision: `CfbInspector` walks the
CFB directory (bounded) and reports state `EncryptedArchive` + `encrypted_content`, so the rule's
pending action applies, as for encrypted ZIPs and PDFs.

## 17. Policy fail-safe

REV7.2 does not specify behaviour before the first bundle or after the installed bundle fails
re-verification. Decision: built-in baseline (Monitor, no rules, default thresholds) — detection and
findings continue, nothing is blocked on unverified configuration, and the tamper is reported.

## 18. Bundle signer removed from the current manifest

Installed bundles are re-verified against *all* manifests in the accepted chain, so a key rotation
does not strand an offline agent (REV7.2 6.5.1 rule 4: keep enforcing the last accepted policy).
The same rule would keep a bundle signed by a *revoked* key in force. Decision: keep enforcing,
but raise Critical event 1204, a `tamper` outbox record and a `dlpctl` warning; the server must push
a newer bundle signed by a current key. `PolicyStore.CheckSignerCurrent()` must run after every
manifest acceptance (A6).

## G10. dlpctl IPC

The architecture names `dlpctl` but not its transport. Decision: message-mode named pipe
`ProtectedPrefix\Administrators\Dlp.Admin`, DACL SYSTEM + Administrators, NETWORK denied,
protobuf messages (`contracts/admin_pipe.proto`), one client at a time, 4 KiB requests, 5 s timeout,
read-only commands only (REV7.2 6.5.4: nothing may relax policy locally).
