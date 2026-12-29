# ProofCam Receipt & Capability Encryption Protocol (v1)

> Wire specification for ProofCam's detached signed capture receipts, 128-bit capability-encrypted private evidence, and `.proofcam` archival bundles.

---

## 1. Cryptographic Primitives

| Primitive | Standard | iOS (`CryptoKit`) | Browser (`Web Crypto`) |
|---|---|---|---|
| Device Signature | ECDSA P-256 / SHA-256 (`ES256`, COSE alg `-7`) | `SecureEnclave.P256.Signing` | `ECDSA` (`P-256`, `SHA-256`) |
| Canonical Serialization | Deterministic CBOR (RFC 8949 §4.2) | SwiftCBOR (canonical mode) | `cbor-x` / minimal deterministic CBOR |
| Signature Envelope | COSE_Sign1 (RFC 9052) | Custom thin wrapper over CryptoKit | Custom thin wrapper over SubtleCrypto |
| Key Derivation | HKDF-SHA256 (RFC 5869) | `HKDF<SHA256>` | `SubtleCrypto.deriveBits("HKDF")` |
| Private Evidence AEAD | AES-256-GCM (96-bit random nonce, 128-bit tag) | `AES.GCM` | `SubtleCrypto.encrypt("AES-GCM")` |
| Exact Asset Digest | SHA-256 | `SHA256.hash` | `SubtleCrypto.digest("SHA-256")` |

---

## 2. Capability-Encrypted Private Evidence (`HKDF` Split)

For captures with `visibility = "private"` (default), the creator's device generates **128 bits** of CSPRNG randomness: `S` (16 bytes).

- `S` is embedded in the invisible watermark (if the benchmarked watermark achieves ≥128 usable bits) **and/or** placed in the URL fragment of the shareable receipt link (`https://verify.proofcam.app/r/<lookup_b64url>#s=<S_b64url>`).
- **Important:** URL fragments (`#s=...`) are never transmitted in HTTP requests.

### Key Derivation (RFC 5869 HKDF-SHA256)
- **Salt:** UTF-8 bytes of `"ProofCam-v1-Capability-Salt"` (fixed domain separator; `S` already has 128 bits of full uniform entropy).
- **PRK:** `HKDF-Extract(salt, IKM = S)`
- **Lookup Identifier (16 bytes, hex/base64url):**
  ```text
  lookup_id = HKDF-Expand(PRK, info = "proofcam-lookup-v1", L = 16)
  ```
- **Private Evidence Key (32 bytes, AES-256-GCM):**
  ```text
  receipt_enc_key = HKDF-Expand(PRK, info = "proofcam-enc-v1", L = 32)
  ```

### AEAD Encryption Envelope (`private_evidence`)
To prevent passive database correlation of private creator media, **both** the exact exported `final_sha256` and the perceptual visual descriptor (`pdq_256` + optional quadrant digests) are serialized as deterministic CBOR (`PrivateEvidencePayload`) and encrypted with **AES-256-GCM**:

- **Nonce:** 12-byte random CSPRNG nonce (unique per receipt; safe because each receipt has a fresh random `S` → fresh `receipt_enc_key`).
- **AAD (Associated Authenticated Data):** Deterministic CBOR of:
  ```text
  [ "proofcam-private-evidence-v1", lookup_id, creator_id, device_key_id ]
  ```
  Binding AAD prevents an adversary or compromised server from transplanting encrypted evidence across receipts or creators.

---

## 3. Canonical Receipt Schema (`ReceiptV1`)

Signed as the payload of a strict **COSE_Sign1** object:
- Mandatory CBOR tag `18`
- Protected header: `{ 1: -7, 4: device_key_id }` (`alg: ES256`, 16-byte `kid`)
- Unprotected header: `{}` (strictly empty)
- Max COSE object size: `16,384` bytes; raw 64-byte `(r || s)` ES256 signature.

### Independent Trust Root Chain
Verifiers MUST pin ProofCam service root public keys independently (see `verifier/trust.js`) and validate:
1. **`CreatorBindingV1` (COSE_Sign1 by pinned Service Root):** binds `binding_id`, `creator_id`, `device_key_id`, `device_pubkey_sec1`, `verified_handle`, `display_name`, `verified_official_links` (`https://` only), `issued_at`, `valid_until`, `is_test_fixture`.
2. **`AcceptanceV1` (COSE_Sign1 by pinned Service Root):** binds `receipt_cose_sha256`, `registered_at`, `creator_binding_id`, `device_enrollment_id`, `attestation_policy_version`, `attestation_verified`.
3. **`ReceiptV1` (COSE_Sign1 by bound `device_pubkey_sec1`):** validated strictly against `lookup_id`, `device_key_id`, `creator_id`, and `visibility`/`evidence.mode` invariants.

### `PrivateEvidencePayload` Visual Descriptor (`proofcam-msgrid-v2.2`, 136 bytes)
Uses `ProofCam Image Canonicalization v1`: exact BT.601 Float64 luminance + exact separable box-area downsampling + deterministic `+1e-9` median tie-break (`0/136` byte drift between Python and JavaScript):
- Bytes `0..7` (8 B): Global 64-bit `dct[1:9, 1:9]` on 32×32
- Bytes `8..39` (32 B): 4 Quadrant 64-bit `dct[1:9, 1:9]` on 32×32
- Bytes `40..135` (96 B): 16 Local 4×4-grid tiles × 6 bytes (`16b dct[1:5,1:5]`, quantized `z_mean`, `z_std`, `rel_grad`, `quality`)

```json
{
  "v": 1,
  "lookup_id": "<16-byte bytes>",
  "creator_id": "<16-byte stable random creator UUID bytes>",
  "device_key_id": "<16-byte registered key ID bytes>",
  "visibility": "private | public_promo",
  "capture": {
    "source": "in_app_camera",
    "camera_mode": "rear_lidar | front_truedepth | standard",
    "depth_evidence": "consistentWith3DScene | predominantlyPlanar | inconclusive | unavailable",
    "depth_policy_v": 1,
    "source_capture_sha256": "<32-byte bytes, omitted if private & moved into encrypted blob>",
    "processing": {
      "policy": "camera_pipeline_only | basic_adjustments_v1",
      "operations": ["crop", "exposure"],
      "generative_processing": false,
      "external_import": false
    }
  },
  "watermark": {
    "scheme": "dct-ecc-v1 | trustmark-v1 | none",
    "payload_bits": 128
  },
  "freshness": {
    "challenge_id": "<16-byte single-use server challenge>",
    "captured_at_claimed": "2026-12-27T01:00:00Z"
  },
  "evidence": {
    "mode": "encrypted_v1 | plaintext_v1",
    "nonce": "<12-byte bytes, when encrypted_v1>",
    "ciphertext": "<bytes, AEAD ciphertext+tag of PrivateEvidencePayload>"
  }
}
```

### `PrivateEvidencePayload` (Inside `evidence.ciphertext` when `private`, or plaintext map when `public_promo`)
```json
{
  "media_type": "image/jpeg",
  "final_sha256": "<32-byte digest of final exported JPEG>",
  "source_capture_sha256": "<32-byte pre-adjustment AVFoundation capture digest>",
  "width": 3024,
  "height": 4032,
  "visual_descriptor": {
    "alg": "pdq-dct-256-v1",
    "digest": "<32-byte 256-bit PDQ hash>",
    "quality": 95
  }
}
```

> **Critical privacy rule:** In `visibility: "private"`, **neither** `final_sha256`, `source_capture_sha256`, nor `visual_descriptor` appears in plaintext anywhere outside `evidence.ciphertext`.

---

## 4. App Attest Binding & Server Acceptance

1. Client fetches a fresh single-use `challenge_id` (128-bit random, TTL 5 minutes) from `/v1/challenges`.
2. Client builds `ReceiptV1`, encodes deterministic CBOR, and signs COSE_Sign1 with its Secure Enclave key (`receipt_cose`).
3. Client computes `clientDataHash = SHA256(receipt_cose || challenge_id)` and generates an Apple **App Attest assertion** covering `clientDataHash`.
4. Server verifies:
   - `challenge_id` is unused and unexpired (immediately marks consumed to stop replays).
   - App Attest assertion signature, App ID hash, and strictly increasing assertion counter.
   - `receipt_cose` ES256 signature against the enrolled `device_key_id`.
   - `device_key_id` belongs to `creator_id` and is not revoked.
5. Server signs and returns `AcceptanceV1` (COSE_Sign1 by ProofCam server key) containing `SHA256(receipt_cose)`, `registered_at`, and `attestation_verified: true`.

---

## 5. Verification Algorithm (100% Local in Fan Browser)

Given a local file `F` and optional capability `S` (from URL `#s=` or local watermark decoder):
1. If `S` not in URL, run local watermark decoder on `F` to extract candidate `S`.
2. Derive `lookup_id` and `receipt_enc_key` from `S` via Web Crypto HKDF.
3. Fetch `{ receipt_cose, acceptance_cose, creator_binding, device_public_key, checkpoint, ots_proof }` for `lookup_id` — **sending zero image bytes**.
4. Verify `creator_binding`, `device_public_key` revocation status, `receipt_cose` signature, and `acceptance_cose` signature.
5. If `evidence.mode == "encrypted_v1"`, decrypt `evidence.ciphertext` locally with `receipt_enc_key` and AAD.
6. Compute `SHA256(F)`:
   - **If `SHA256(F) == final_sha256`** → 🟢 **Exact file verified**.
   - **Else**, compute local `PDQ(F)` and Hamming distance `d = hamming(PDQ(F), digest)`:
     - `d <= T_MATCH` (benchmark-calibrated, e.g. `<= 32` of 256 bits) → 🔵 **Strong visual match** (*"Changes after signing cannot be ruled out"*).
     - `T_MATCH < d <= T_AMBIG` → ⚪ **Inconclusive**.
     - `d > T_AMBIG` → 🟠 **Image mismatch** (*"ProofCam ID detected, but image does not match the registered capture"*).
