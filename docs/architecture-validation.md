# Architecture validation notes

Points where the implementation had to interpret, tighten or deviate from REV7.2 / IMPL-DLP-01.
Code comments reference these items by number ("validation item N", "gap GN"); numbers are stable
and must not be reused. Status: **Decided** (implemented), **Open** (must be settled in the named
build step), **Limitation** (accepted risk, documented).

| # | Topic | Status |
|---|---|---|
| 5 | DPAPI scope for the cache column key | Decided |
| 6 | Worker process reuse | Open (A4) |
| 7 | Worker restricted token | Open (A4) |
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
exploit could observe later files. To be decided and measured in A4 (see HANDOVER).

## 7. Worker restricted token

The worker needs no file system, network or registry access (file bytes arrive on stdin). Target:
restricted token (deny-only groups, no privileges), Low integrity, Job object (256 MB, 1 CPU,
kill-on-close, active process limit 1, UI restrictions). The .NET runtime must still be able to load
from the install directory under that token; this is the A4 spike. Fallback if the runtime cannot
start: AppContainer or Low integrity only, recorded here.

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
