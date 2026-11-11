# Agent / server cryptographic contract

Status: normative for the agent (`agent/Dlp.Trust`) and the server / `dlp-sign` CLI (Python).
Source: REV7.2 sections 3.1, 6.2, 6.5.1; IMPL-DLP-01 Appendix A.3/A.4. Shared test vectors:
`tools/test-vectors/trust/vectors.json` — both implementations must reach the same verdict on
every case.

## C1. Keys, signatures, encodings

| Item | Rule |
|---|---|
| Algorithm | ECDSA P-256 with SHA-256. No other curve or hash is accepted. |
| Public key | Base64 of the DER `SubjectPublicKeyInfo` (named curve P-256, no trailing bytes). |
| Signature | Base64 of the IEEE P1363 form `r || s`, exactly 64 bytes. DER signatures are rejected. |
| Signed bytes | The **exact file bytes** of `trust.json` / `policy.json` / `release.json`. There is no canonicalisation step; files must never be reformatted after signing (see `.gitattributes`). |
| Base64 | Standard alphabet, padding required, no whitespace (one value has exactly one encoding). |
| JSON | UTF-8, root must be an object, duplicate property names rejected, no comments, no trailing commas, depth <= 16. |
| Timestamps | RFC 3339 UTC with literal `Z`: `yyyy-MM-ddTHH:mm:ssZ`, optionally with fractional seconds. Offsets (`+02:00`) are rejected. |
| Integers | `version`, `threshold`, `max_hours` etc. are JSON integers >= 1. |

## C2. TLS pinning

- `tls_pins.current` / `tls_pins.backup` = `sha256/` + base64(SHA-256(DER SPKI of the **CA**)).
- The manifest carries only hashes, so the server **must send the CA certificate in its TLS chain**.
  The agent selects the presented certificate whose pin matches, uses it as the sole trust anchor
  (`CustomRootTrust`; the Windows root store is never consulted), and requires: a valid chain from
  the leaf to that anchor at the current time, serverAuth EKU, and a host name match.
- No revocation checks (private CA without CRL); rotation is done by publishing the backup pin in a
  manifest before switching CAs.

## C3. Detached signature files (`*.sig`)

```json
{"signatures":[{"key":"r1","sig":"<base64 P1363>"},{"key":"r3","sig":"<base64 P1363>"}]}
```

1 to 16 entries. Unknown key ids, repeated key ids and invalid signatures are ignored (they never
count towards a threshold and never abort verification).

## C4. Trust manifest (`trust.json`)

Fields: `version`, `expires`, `roots[] {id, pub}`, `threshold` (2 <= threshold <= roots),
`policy_signing_keys[] {id, pub, expires}`, `release_signing_keys[] {id, pub, expires}`,
`tls_pins {current, backup?}`. Key ids and public keys are unique within each list. Max 64 KiB.

Agent rules: bootstrap manifest needs `threshold` signatures from embedded `roots.json` (accepted
even if expired). Successor N+1 needs `threshold` signatures from the roots of manifest N, version
exactly N+1, and must not already be expired. An expired trusted manifest freezes new bundles and
releases but still accepts its successor.

## C5. Delegated documents (`policy.json`, `release.json`)

Header fields read before anything else: `version` (strictly greater than installed) and
`signed_by` (must equal the id of the key whose signature verified). The key must be listed in the
current manifest's list for that kind and not expired. Max 8 MiB. Policy bundle body: IMPL
Appendix A.3, parsed strictly by `PolicyBundle.Parse` (unknown modes/actions/labels reject the
whole bundle; `panic_override.policy_version` must equal `version`, `max_hours` <= 72).

## C6. Chain walking endpoint

`GET /v1/trust?after=N` returns `200` with manifest N+1 and its signature, or `204` when N is the
newest. The agent persists each accepted manifest before requesting the next, and stops after 1000
steps in one walk. (Transport/body framing to be fixed in A6 together with the server.)

## C7. Canary hashes (`canaries_sha256`)

Lower-case hex SHA-256 of the ASCII digits of the 14-digit canary value, no salt. See
`docs/architecture-validation.md` item 15 for the brute-force limitation of this format.

## C8. Tamper outbox record (provisional, agent side only)

Outbox kind `tamper`, payload JSON `{"type": "...", "policy_version": N, "detail": "..."}` with type
`policy_reverification_failed` (detail = failure code or `missing`) or `policy_signer_not_current`
(detail = signer id). Contains no content or paths. To be aligned with the server telemetry schema
in A6.

## C9. Finding outbox record (provisional, agent side only)

Outbox kind `finding`, written by the ScanScheduler when a file is Confidential or Secret, or when
its state is not `scanned` (the policy's pending action applies to it). Payload (UTF-8 JSON):

```json
{
  "sha256": "<64 lower-case hex>",
  "label": "public|internal|confidential|secret",
  "state": "scanned|pending|unscanned_image|encrypted_archive",
  "file_type": "unknown|plain_text|pdf|docx|xlsx|pptx|zip|image|legacy_ole|binary",
  "size": 12345,
  "detector_counts": { "nid": 5 },
  "reasons": ["nid:5"],
  "policy_version": 3,
  "scanned_at": "2026-11-11T20:00:00Z",
  "path_enc": "<base64>"
}
```

- No content, matched values or file names in clear. `reasons` are the stable reason codes of
  `Dlp.Detection.ReasonCodes`, plus `detector:count` entries.
- `path_enc` is the full path, sealed with the local AES-GCM column key (associated data
  `outbox.finding.path`, same blob format as the cache columns). It exists so that the path is
  never stored in clear at rest. ServerLink (A6) opens it at send time and transmits the path
  inside the pinned TLS channel. The server never receives the column key.
- `policy_version` 0 means the built-in Monitor baseline was in effect.
- To be aligned with the server telemetry schema in A6.
