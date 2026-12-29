# ProofCam Live Proof Request Protocol (`LiveProofRequestV1`)

**License:** CC BY 4.0 (Open Layer 1 Specification)  
**Status:** Draft v1 (Milestone H85)

---

## 1. Purpose

`LiveProofRequestV1` defines a short-lived, single-use, cryptographically signed request for a fresh ProofCam capture. A verified response identifies the request it answers and establishes that the signed capture was registered within the request's 5-minute window. The recipient evaluates whether the photographed scene satisfies the requested instruction.

### Non-Negotiable Security Boundaries
1. **No Browser/WebView Capture:** A browser or Telegram WebView (`getUserMedia`) MUST NEVER fulfill a `LiveProofRequestV1`. Fulfillment strictly requires an attested native hardware camera client (ProofCam iOS v1.1+ using Secure Enclave + Apple App Attest + calibrated depth sensors).
2. **Curated Prompts Only:** Free-text prompts are strictly forbidden to prevent social-engineering abuse, harassment, prompt injection, and XSS across L2 UIs. Servers accept ONLY allowlisted `prompt_key` values and derive canonical `prompt_text` server-side.
3. **Minimal Data Retention & Zero-Enumeration:** No Telegram user ID, chat ID, or requester IP is stored in the live-request record. An optional `expected_handle` may be included in the shared request (and anyone holding the request link can inspect its public instructions and expected handle); creating a request NEVER checks whether `expected_handle` exists in the creator directory.
4. **Separate Requester Status Token:** Creating a request returns an opaque 256-bit `status_token` (stored server-side ONLY as SHA-256). Sharing the public `request_id` link in chat NEVER leaks requester-only fulfillment metadata.
5. **Single-Use & Bounded TTL:** Every `LiveProofRequestV1` expires strictly **300 seconds (5 minutes)** after issuance and can be fulfilled AT MOST ONCE via an atomic `BEGIN IMMEDIATE` SQLite state transition (`pending -> fulfilled`).

---

## 2. Curated Prompt Catalog (`v1`)

| `prompt_key` | Canonical `prompt_text` |
|---|---|
| `fresh_scene` | `Take a fresh live photo right now` |
| `item_side` | `Show the item from the side` |
| `item_detail` | `Show a close-up detail of the item` |
| `workspace_view` | `Show the scene from a fresh angle` |

The prompt digest is computed deterministically as:
```
prompt_digest_sha256 = SHA-256(UTF8(prompt_key) || 0x00 || UTF8(prompt_text))
```

---

## 3. Signed `LiveProofRequestV1` COSE_Sign1 Structure

Signed with the ProofCam service ES256 key (`alg = -7`, `kid = service_signing_key_id`, deterministic canonical CBOR payload):

```cddl
LiveProofRequestV1 = {
  "v": 1,
  "type": "live_proof_request_v1",         ; explicit COSE payload type separation
  "log_id": tstr,                          ; trust-domain / transparency log binding (prevents cross-env replay)
  "request_id": bstr .size 16,             ; 128-bit CSPRNG identifier (32-char lowercase hex in URLs)
  "request_nonce": bstr .size 16,          ; 128-bit CSPRNG challenge nonce bound into ReceiptV1
  "media_kind": "photo",                   ; v1 scope (extensible to "video" in future revisions)
  "prompt_key": tstr,                      ; allowlisted prompt key
  "prompt_text": tstr,                     ; server-derived canonical prompt string
  "prompt_digest_sha256": bstr .size 32,   ; SHA-256(prompt_key || 0x00 || prompt_text)
  "expected_handle": tstr / null,          ; optional canonical "@handle" (never existence-checked)
  "issued_at": tstr,                       ; UTC ISO-8601 timestamp (YYYY-MM-DDTHH:MM:SSZ)
  "expires_at": tstr,                      ; issued_at + 300 seconds
  "service_signing_key_id": bstr .size 16, ; pinned service root key ID
}
```

---

## 4. HTTP API Contract

### 4.1 `POST /v1/live-requests`
- **Rate limit:** 10 requests / 60s per client key (plus hard bounded active-row ceiling in SQLite with opportunistic expired-row pruning).
- **Max request body:** `2048` bytes (`Content-Type: application/json`).
- **Request JSON:**
```json
{
  "media_kind": "photo",
  "prompt_key": "item_side",
  "expected_handle": "@maya.daily"
}
```
- **Response (`201 Created`, `Cache-Control: no-store`):**
```json
{
  "v": 1,
  "request_id": "<32-hex>",
  "media_kind": "photo",
  "prompt_key": "item_side",
  "prompt_text": "Show the item from the side",
  "expected_handle": "@maya.daily",
  "issued_at": "2026-12-29T15:30:00Z",
  "expires_at": "2026-12-29T15:35:00Z",
  "status": "pending",
  "signed_request_cose_hex": "<hex>",
  "status_token": "<64-hex>"
}
```

### 4.2 `GET /v1/live-requests/<32-hex-request-id>`
- **Rate limit:** 120 requests / 60s per client key.
- **Headers:** `Cache-Control: no-store`, `X-Robots-Tag: noindex, nofollow`.
- **Response (`200 OK`):** Returns ONLY the public challenge fields (`v`, `request_id`, `media_kind`, `prompt_key`, `prompt_text`, `expected_handle`, `issued_at`, `expires_at`, `status` [`pending` | `fulfilled` | `expired`], `signed_request_cose_hex`).
- Never returns `status_token`, `status_token_hash_hex`, or unauthenticated `fulfilled_lookup_id_hex`.
- If the caller supplies the matching requester secret in `X-ProofCam-Status-Token` (verified via constant-time comparison against stored SHA-256 hash) and the request is `fulfilled`, the response MAY include `fulfilled_at`.

---

## 5. Honest Verification Semantics

When a capture fulfills a `LiveProofRequestV1` (native ProofCam iOS v1.1+):
- A verifier MUST check:
  1. The `LiveProofRequestV1` COSE_Sign1 signature and `"type": "live_proof_request_v1"` + `"log_id"` against a pinned ProofCam service root.
  2. The capture `ReceiptV1` freshness binding matches `request_id`, `request_nonce`, `SHA-256(signed_request_cose)`, and `issued_at <= registered_at <= expires_at`.
  3. Physical capture depth, device trust, and creator attribution independently (using `presentProofCamVerdict`).
- Verifiers MUST NEVER claim *"Human guaranteed"* or *"Identity proven"* — honest copy reads:
  **"Live proof request matched · This signed response was registered within the request window."**
