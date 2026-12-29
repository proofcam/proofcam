# ProofCam Passport (`PortableBundleV1`) & Encrypted Mirror Envelope Specification

**Status:** Draft v1 (Milestone H28)  
**Product Name:** ProofCam Passport — *Your proof travels with your work.*  
**Media Type:** `application/vnd.proofcam.passport+json`  
**File Extension:** `*.proofcam.json`

---

## 1. Threat Model & Honest Privacy Boundaries

ProofCam Passport packages a capture's immutable signed L1 provenance records (`ReceiptV1`, `AcceptanceV1`, `CreatorBindingV1`) plus optional transparency evidence (`CheckpointV1` inclusion proofs, `WitnessCosignatureV1`s, and `.ots` proofs) into an authenticated, capability-encrypted portable JSON/CBOR envelope.

### Three Core Security Invariants

1. **Conditional Metadata Privacy (NOT "Zero Metadata"):**  
   Community mirrors store encrypted verification records without receiving the original media or its 128-bit verification capability `S`. Mirror operators cannot read `@handle`, `creator_id`, `device_key_id`, `registered_at`, or signed receipt contents from stored ciphertexts alone. However, anyone who independently obtains the photograph/video (containing a recoverable TileWM payload) or the complete `#s=` verification link can recover `S` and decrypt the bundle. Network timing, IP addresses, coarse padded sizes, and repeated retrievals remain observable to network/mirror operators.
2. **Encryption Does NOT Establish Authenticity:**  
   Because fans can recover `S`, anyone with `S` can construct an encrypted envelope. Authenticity ALWAYS derives strictly from verifying the inner COSE_Sign1 (ES256) chain (`AcceptanceV1`, `CreatorBindingV1`, `ReceiptV1`) and optional transparency proofs against caller-pinned trust roots. A passport NEVER introduces new trust roots automatically.
3. **Offline Verification Establishes Historical Evidence Only:**  
   An offline verifier cannot observe a device revocation or key compromise recorded after its last trusted policy update. Offline verification MUST ALWAYS report `deviceTrust.status = "historical_only"` (`currentStatusKnown = false`).

---

## 2. Key Derivation (HKDF-SHA256)

Preserves 100% compatibility with existing ProofCam V1 capability keys (`S` = 16-byte random capability, `salt = UTF8("ProofCam-v1-Capability-Salt")`):

| Purpose | HKDF Info (UTF-8) | Length |
|---|---|---:|
| Receipt lookup (existing) | `proofcam-lookup-v1` | 16 bytes |
| Private evidence AEAD (existing) | `proofcam-enc-v1` | 32 bytes |
| Portable Passport AEAD | `proofcam-portable-bundle-v1` | 32 bytes |
| Encrypted Mirror AEAD | `proofcam-mirror-bundle-v1` | 32 bytes |
| Encrypted Mirror Lookup ID | `proofcam-mirror-lookup-v1` | 32 bytes |

---

## 3. Envelope Encryption (AES-256-GCM)

- Algorithm: `A256GCM` (256-bit key, 12-byte CSPRNG random nonce, 16-byte authentication tag).
- Fresh random 12-byte nonce on EVERY encryption (including re-exports and transparency enrichments).
- No pre-encryption compression in v1.
- Canonical CBOR Associated Authenticated Data (AAD):
  ```cbor
  ["proofcam-envelope-v1", 1, purpose, object_id, "A256GCM"]
  ```
  - For `purpose = "portable"`: `object_id` is the 16-byte `lookup_id` (`bstr(16)`).
  - For `purpose = "mirror"`: `object_id` is the 32-byte `mirror_lookup_id` (`bstr(32)`).

---

## 4. Outer JSON Transport Envelope

```json
{
  "type": "proofcam.portable_bundle.v1",
  "v": 1,
  "purpose": "portable",
  "alg": "A256GCM",
  "kdf": "HKDF-SHA256",
  "object_id_hex": "<32 lowercase hex chars for portable; 64 for mirror>",
  "nonce_b64url": "<16-char base64url (12 bytes)>",
  "ciphertext_b64url": "<base64url (ciphertext || 16-byte GCM tag)>"
}
```

For mirror envelopes, `"type"` is `"proofcam.encrypted_mirror_bundle.v1"` and `"purpose"` is `"mirror"`.  
The outer JSON MUST NOT contain `S`, creator handles, creator IDs, device key IDs, media hashes, original filenames, or private keys.

---

## 5. Encrypted Inner Payload (Canonical CBOR Fixed-Position Array)

```cbor
[
  "proofcam.portable_payload.v1",
  1,
  lookup_id,                 ; bstr(16)
  receipt_cose,              ; bstr (exact signed COSE_Sign1 bytes, <= 16 KiB)
  acceptance_cose,           ; bstr (exact signed COSE_Sign1 bytes, <= 8 KiB)
  creator_binding_cose,      ; bstr (exact signed COSE_Sign1 bytes, <= 16 KiB)
  transparency_attachments,  ; array (0..4 items)
  padding                    ; bstr (random bytes padding payload to coarse bucket)
]
```

### Transparency Attachment Tuple (Optional, 0..4 items)

```cbor
[
  "proofcam.transparency_attachment.v1",
  1,
  checkpoint_cose,           ; bstr (exact signed CheckpointV1 COSE_Sign1, <= 8 KiB)
  leaf_index,                ; uint (0-based)
  audit_path,                ; array of 32-byte bstr (0..64 items)
  witness_cosignatures,      ; array of WitnessCosignatureV1 COSE_Sign1 bstr (0..16 items)
  ots_proof                  ; bstr (serialized .ots bytes or empty bstr, <= 64 KiB)
]
```

### Coarse Padding Buckets & Hard Safety Limits

- Coarse encrypted payload size buckets: `8 KiB`, `16 KiB`, `32 KiB`, `64 KiB`, `128 KiB`, `256 KiB`.
- Outer JSON transport file max size: `512 KiB`.
- Decoded inner CBOR payload max size: `256 KiB`.
- Exact field allowlist on outer JSON (reject unknown/duplicate keys, malformed encodings, or trailing CBOR bytes).

---

## 6. Offline Verification Policy

- Supplying a `portableBundle` to `ProofCamL1Client` defaults to `networkPolicy: "offline"`.
- A damaged, mismatched, or unsupported passport MUST fail locally with **zero network requests** — NEVER silently falling back to an online lookup.
- If neither TileWM nor a local share link yields `S`, return `E_CAPABILITY_REQUIRED` with zero network requests.
