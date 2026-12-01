# Agent / Server HTTP API & Wire Contract

**Status:** Normative for `agent` (A6 `ServerLink`, `DeviceIdentity`, `Outbox`) and `server` (`api`).  
**Sources:** `ARCH-DLP-REV7.2` (§3.1, §6.2, §6.5, §9, §10), `IMPL-DLP-01 rev 1.1` (§1.1.2, §1.1.3, Appendix A.1, A.3, A.4), and `docs/contracts/agent-server-crypto.md` (C1–C9).

---

## 1. Transport, Framing & Common Rules

| Rule | Specification |
|---|---|
| Base URL | `https://dlp.company.local/v1` (TLS 1.3 only, port 443) |
| TLS Chain & Pinning | Server (Caddy) **MUST** send the full chain (`server.crt` + `ca-a.crt`). Agent validates against `tls_pins.current` / `tls_pins.backup` (`sha256/<base64(SHA-256(DER SPKI))>`) per `agent-server-crypto.md` **C2**. |
| Content-Type | `application/json; charset=utf-8` for all request and response bodies. |
| Max Body Size | 8 MiB (enforced at Caddy and FastAPI). |
| Timestamps | RFC 3339 UTC with literal `Z` (`yyyy-MM-ddTHH:mm:ssZ`, optional fractional seconds). Non-UTC offsets (e.g., `+02:00`) are **rejected** per **C1**. |
| Base64 | Standard alphabet, padding (`=`) required, no whitespace per **C1**. |
| Raw Signed Bytes | Manifests (`trust.json`, `trust.sig`) and bundles (`policy.json`, `policy.sig`) are transported as Base64 of their **exact file bytes** (`*_b64`) so neither side ever reformats or canonicalises signed payloads (**C1**). |

---

## 2. Device Request Signing (`X-DLP-Sig`)

Every `/v1/*` endpoint **except `POST /v1/enrol`** requires the following four headers, signed with the device's ECDSA P-256 CNG private key:

| Header | Format |
|---|---|
| `X-DLP-Device` | Device UUID string returned by `POST /v1/enrol` (e.g., `550e8400-e29b-41d4-a716-446655440000`). |
| `X-DLP-Time` | Current UTC timestamp in RFC 3339 format with literal `Z` (e.g., `2026-12-01T21:30:00Z`). |
| `X-DLP-Nonce` | Standard Base64 of **16 cryptographically random bytes** (24 characters with `==` padding). |
| `X-DLP-Sig` | Standard Base64 of **IEEE P1363** (64-byte `r \|\| s`) ECDSA P-256 signature over SHA-256 of the canonical input below. DER signatures are **rejected** (**C1**). |

### Canonical Input for `X-DLP-Sig`

UTF-8 encoded string of 5 fields joined by a single ASCII newline (`\n`, `0x0A`), with **no trailing newline**:

```text
{HTTP_METHOD}\n{PATH_WITH_QUERY}\n{BODY_SHA256_LOWER_HEX}\n{X-DLP-Time}\n{X-DLP-Nonce}
```

- `HTTP_METHOD`: Uppercase (`GET`, `POST`).
- `PATH_WITH_QUERY`: Exact request path including `/v1` and query string if present (e.g., `/v1/trust?after=1`, `/v1/events`).
- `BODY_SHA256_LOWER_HEX`: Lowercase 64-character hex SHA-256 of the raw request body bytes. For requests with an empty body (`GET`), use the SHA-256 of empty bytes: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
- `X-DLP-Time` & `X-DLP-Nonce`: Exact header values as transmitted.

### Server Verification Rules
1. Reject with `401 Unauthorized` if any header is missing, device is unknown, revoked (`revoked_at IS NOT NULL`), or `pubkey_expires <= now`.
2. Reject with `401 Unauthorized` if `|server_now - X-DLP-Time| > 300 seconds` (5-minute skew tolerance).
3. Reject with `401 Unauthorized` if `(device_id, X-DLP-Nonce)` already exists in `nonces` (nonces retained for **10 minutes**).
4. Verify `X-DLP-Sig` against the device's stored P-256 public key. Record nonce on success.

---

## 3. Sealed-State Behavior Matrix

| Endpoint | Works While Server Sealed? | Status While Sealed |
|---|---|---|
| `POST /v1/enrol` | **No** | `503 Service Unavailable` |
| `GET /v1/trust?after=N` | **Yes** | `200` / `204` |
| `GET /v1/policy?since=N` | **Yes** | `200` / `304` |
| `GET /v1/flags?since=TS` | **No** (requires field DEK to decrypt raw hashes) | `503 Service Unavailable` |
| `GET /v1/tier` | **Yes** | `200` |
| `GET /v1/exceptions` | **No** (Should-have; encrypted hashes) | `503 Service Unavailable` |
| `POST /v1/events` | **No** | `503 Service Unavailable` (agent retains in 7-day Outbox) |
| `POST /v1/findings` | **No** | `503 Service Unavailable` (agent retains in 7-day Outbox) |
| `POST /v1/heartbeat` | **Yes** | `200` |

---

## 4. Endpoint Specifications

### 4.1 `POST /v1/enrol`
Onboards a new endpoint using a single-use 7-day enrolment token. **Not device-signed.** Returns `503` while sealed.

**Request:**
```json
{
  "enrolment_token": "ENROL-...",
  "device_pubkey_spki_b64": "<Base64 DER SubjectPublicKeyInfo ECDSA P-256 (per C1)>",
  "hostname": "DESK-FINANCE-01",
  "os_version": "Windows 11 Pro 24H2 (26100)",
  "tpm_backed": true
}
```

**Response (`200 OK`):**
```json
{
  "device_id": "550e8400-e29b-41d4-a716-446655440000",
  "ring": "pilot",
  "pubkey_expires": "2027-12-01T21:30:00Z",
  "trust_version": 1,
  "policy_version": 1,
  "server_time": "2026-12-01T21:30:00Z"
}
```
- **Errors:** `401` (invalid, expired, or already used enrolment token), `400` (invalid P-256 SPKI key), `503` (server sealed).
- Server atomically marks the enrolment token as used and encrypts `hostname` under the field DEK.

---

### 4.2 `GET /v1/trust?after=<version>`
Chain-walking trust manifest endpoint (**C6**). **Device-signed. Works while sealed.**

- Query parameter: `after` (integer `>= 1`, the agent's currently trusted manifest version).
- **Response (`200 OK`):** Returns **strictly** version `after + 1` (never skips versions):
```json
{
  "version": 2,
  "manifest_b64": "<Base64 exact bytes of trust.json v2>",
  "sig_b64": "<Base64 exact bytes of trust.sig v2>"
}
```
- **Response (`204 No Content`):** Returned when `after` is already the newest manifest version on the server (empty body).

---

### 4.3 `GET /v1/policy?since=<version>`
Returns the highest policy bundle released to the device's ring, plus the current ring panic state. **Device-signed. Works while sealed.**

- Query parameter: `since` (integer `>= 0`, the agent's currently installed policy version; `0` if none installed).
- **Response (`200 OK`):** Returned whenever `released_version > since` **OR** `panic_active == true`:
```json
{
  "released_version": 1,
  "bundle_b64": "<Base64 exact bytes of policy.json, or null if released_version <= since>",
  "sig_b64": "<Base64 exact bytes of policy.sig, or null if released_version <= since>",
  "panic_active": false,
  "panic_policy_version": null,
  "panic_activated_at": null
}
```
- **Response (`304 Not Modified`):** Returned when `released_version <= since` **AND** `panic_active == false` (empty body).
- **Panic rule:** When `panic_active` is `true`, `panic_policy_version` names the policy version it applies to; the agent honours at most one 72-hour activation per policy version.

---

### 4.4 `GET /v1/flags?since=<ts>`
Returns administrator-flagged raw file SHA-256 hashes (decrypted server-side from `sha256_enc`). **Device-signed. Returns `503` while sealed.**

- Query parameter: `since` (optional RFC 3339 UTC timestamp with `Z`; omit for full list).
- **Response (`200 OK`):**
```json
{
  "server_time": "2026-12-01T21:30:00Z",
  "flags": [
    {
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "label": "secret",
      "flagged_at": "2026-12-01T20:00:00Z"
    }
  ]
}
```

---

### 4.5 `GET /v1/tier`
Returns the current risk tier per mapped local Windows account SID on this device. **Device-signed. Works while sealed.**

- **Response (`200 OK`):**
```json
{
  "server_time": "2026-12-01T21:30:00Z",
  "tiers": {
    "S-1-5-21-3623811015-3361044348-30300820-1001": "normal",
    "S-1-5-21-3623811015-3361044348-30300820-1002": "elevated"
  }
}
```

---

### 4.6 `GET /v1/exceptions` *(Should-have — Core Stub)*
Returns active 24-hour administrator-approved exceptions for users on this device. **Device-signed. Returns `503` while sealed.**

- **Response (`200 OK`):**
```json
{
  "server_time": "2026-12-01T21:30:00Z",
  "exceptions": []
}
```

---

### 4.7 `POST /v1/events`
Submits a batch of DLP enforcement events and tamper records (**C8**). Signed **once per batch** via `X-DLP-Sig`. **Returns `503` while sealed.**

**Request:**
```json
{
  "batch_id": "9f8c7b6a-1234-4abc-8def-0123456789ab",
  "events": [
    {
      "kind": "dlp",
      "ts": "2026-12-01T21:25:00Z",
      "user_sid": "S-1-5-21-3623811015-3361044348-30300820-1001",
      "channel": "browser_upload",
      "action": "block",
      "final_action": "block",
      "label": "confidential",
      "destination_domain": "mail.personal.example",
      "sha256": "a1b2c3d4e5f6...64hex...",
      "detector_counts": { "nid": 12, "iban": 2 },
      "masked_sample": { "type": "nid", "count": 12, "last_two": "47" },
      "policy_version": 1
    },
    {
      "kind": "tamper",
      "ts": "2026-12-01T21:26:00Z",
      "type": "policy_reverification_failed",
      "policy_version": 1,
      "detail": "UnknownSigner"
    }
  ]
}
```
- `kind`: `"dlp"` or `"tamper"`.
- Allowed `channel` values: `browser_upload`, `browser_paste`, `browser_print`, `usb`, `clipboard`, `print_audit`, `tripwire`.
- Allowed `action` / `final_action` values: `allow`, `audit`, `warn`, `warn_bypassed`, `block`.
- **Privacy rule (§9):** Never include file content, extracted text, or unmasked identifiers.

**Response (`200 OK`):**
```json
{
  "accepted": 2,
  "server_time": "2026-12-01T21:30:00Z"
}
```

---

### 4.8 `POST /v1/findings`
Submits a batch of file classification finding records aligned with **C9**. Signed **once per batch** via `X-DLP-Sig`. **Returns `503` while sealed.**

> **Path handling (per C9):** In the local SQLite outbox, `path_enc` is encrypted with the agent's local DPAPI-protected column key. `ServerLink` decrypts `path_enc` at send time and transmits `path` inside the pinned TLS 1.3 channel. The server immediately encrypts `path` and `sha256` under the server's field DEK and stores `hmac_hash` for indexing.

**Request:**
```json
{
  "batch_id": "1a2b3c4d-5678-4def-9abc-fedcba987654",
  "findings": [
    {
      "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "label": "confidential",
      "state": "scanned",
      "file_type": "xlsx",
      "size": 12345,
      "detector_counts": { "nid": 5 },
      "reasons": ["nid:5"],
      "policy_version": 1,
      "scanned_at": "2026-12-01T20:00:00Z",
      "path": "C:\\Users\\ahmed\\Documents\\payroll_2026.xlsx"
    }
  ]
}
```

**Response (`200 OK`):**
```json
{
  "accepted": 1,
  "server_time": "2026-12-01T21:30:00Z"
}
```

---

### 4.9 `POST /v1/heartbeat`
Periodic device health report (every 5 minutes). **Device-signed. Works while sealed.**

**Request:**
```json
{
  "trust_version": 1,
  "policy_version": 1,
  "agent_version": "0.1.0",
  "helper_state": "running",
  "outbox_depth": 0,
  "outbox_dropped": 0,
  "last_power_event": "2026-12-01T08:00:00Z",
  "last_network_event": "2026-12-01T08:01:00Z",
  "initial_scan_progress": 100,
  "panic_state": "inactive",
  "panic_version_used": null
}
```

**Response (`200 OK`):**
```json
{
  "server_time": "2026-12-01T21:30:00Z",
  "sealed": false,
  "ring": "pilot",
  "latest_trust_version": 1,
  "released_policy_version": 1,
  "panic_active": false
}
```

---

## 5. Standard Error Envelope

All `4xx` and `5xx` responses return a consistent JSON body:

```json
{
  "error": "sealed",
  "detail": "Server is sealed (KEK unavailable)"
}
```

| HTTP Status | `error` Code | Meaning |
|---|---|---|
| `400` | `bad_request` | Malformed JSON, non-UTC timestamp, invalid key format, or schema violation. |
| `401` | `unauthorized` | Invalid/expired/used enrolment token, invalid `X-DLP-Sig`, clock skew > 5 min, replayed nonce, or revoked/expired device key. |
| `429` | `rate_limited` | Per-device rate limit exceeded (agent backs off exponentially). |
| `503` | `sealed` | Server KEK unavailable; agent keeps payload in local 7-day Outbox and retries. |