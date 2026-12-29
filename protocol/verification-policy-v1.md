# ProofCam Verification Policy v1

This document defines the normative verification rules and user-facing verdict tiers for ProofCam L1 verifiers (`verifier/`, `ProofCamCore`, and any compliant L2 verifier).

A verifier MUST NEVER upgrade a verdict tier beyond what cryptographic and visual evidence strictly proves.

---

## 1. Mandatory Cryptographic Verification Chain

Before computing any positive verdict, a verifier MUST execute all of the following checks locally (zero image bytes uploaded):

1. **Capability Derivation:** Given a 16-byte capability secret `S` (discovered from an embedded TileWM v2.1 watermark or provided via a `#s=<base64url>` link fragment), derive:
   - `lookup_id` (16 bytes) via `HKDF-SHA256(S, info="proofcam-lookup-v1")`
   - `K_enc` (32 bytes) via `HKDF-SHA256(S, info="proofcam-enc-v1")`
   - **Rule:** Raw secret `S` MUST NEVER be transmitted in any HTTP URL, header, body, or log.
2. **Pinned Trust Root Verification:** Verify `AcceptanceV1` and `CreatorBindingV1` COSE_Sign1 signatures strictly against pinned service root public keys compiled into the verifier (never accept unpinned keys returned by the network).
   - Development/fixture roots MUST be visibly labeled as test fixtures and rejected in staging/production builds.
3. **Cross-Object Binding:**
   - `AcceptanceV1.receipt_cose_sha256 == SHA256(ReceiptV1_COSE_bytes)`
   - `AcceptanceV1.lookup_id == lookup_id`
   - `AcceptanceV1.creator_binding_id == CreatorBindingV1.binding_id`
   - `CreatorBindingV1.device_key_id == ReceiptV1.device_key_id`
   - `ReceiptV1` COSE_Sign1 verifies under `CreatorBindingV1.device_pubkey_sec1`.
   - `AcceptanceV1.registered_at` falls within `[CreatorBindingV1.issued_at, CreatorBindingV1.valid_until]` (historical verification remains valid after a device is later retired or a binding later expires).
4. **Private Evidence Decryption:** Decrypt `ReceiptV1.private_evidence_aead` using `K_enc` with AAD `CanonicalCBOR(["proofcam-aead-v1", lookup_id])`. Decryption failure is a fatal verification failure.
5. **Transparency Log & Timestamp Verification (when present):**
   - Verify RFC 6962 Merkle inclusion proof from `receipt_cose_sha256` to the signed `CheckpointV1.root_hash`.
   - Verify `CheckpointV1` COSE_Sign1 under a pinned service root (and optional independent `WitnessCosignatureV1` signatures).
   - Report OpenTimestamps status honestly (`not_submitted`, `calendar_pending`, `proof_available`, `bitcoin_confirmed`, `development_fixture`); NEVER claim on-chain Bitcoin confirmation without a verified Bitcoin header/proof.

---

## 2. Normative Verdict Tiers

| Verdict | Code | Exact Meaning | Strict Requirements |
| :--- | :--- | :--- | :--- |
| **🟢 Exact file verified** | `green_exact_file_verified` | Candidate file is bit-for-bit identical to the creator's signed export. | Cryptographic chain valid **AND** `SHA256(candidate_bytes) == ReceiptV1.final_sha256`. NEVER awarded via perceptual similarity alone. |
| **🔵 Strong visual match** | `blue_strong_match` | Candidate image was re-encoded, resized, or platform-processed (e.g., Instagram, Messages, Photo Library re-save, letterbox screenshot, or standard centered crop) without localized tampering. | Cryptographic chain valid, `SHA256` differs, global perceptual descriptor + block-grid checks pass within v2.1 tolerances, and zero localized tamper clusters detected. |
| **🟡 Inconclusive** | `yellow_inconclusive` | Candidate image shares provenance capability, but severe asymmetric cropping or heavy distortion leaves insufficient overlap to rule out tampering. | Cryptographic chain valid, overlap below safe floor, or non-standard geometry where tamper localization cannot be proven. |
| **🟠 Visual differences detected** | `amber_visual_differences` | Candidate image matches the receipt capability, but localized region(s) diverge significantly from the signed capture (e.g., face/object swap, patch edit, text insertion). | Cryptographic chain valid, global alignment found, localized tamper cluster exceeds threshold. |
| **⚠️ Association conflict** | `conflict_association` | The `#s=` verification link points to Receipt A, while the photo's embedded watermark points to a different Receipt B. | Always surface conflict explicitly; NEVER silently ignore one capability in favor of the other. |
| **⚪ Unverified — No record found** | `gray_unverified` | No embedded ProofCam watermark was found and no capability link was supplied (or lookup ID does not exist). | Zero network calls made when no watermark and no link are present. |

---

## 3. Rules for L2 Verifiers

1. **Honest Exactness:** An L2 app MUST NEVER display a green "Exact file verified" badge unless the exact byte-level SHA-256 digest matches `final_sha256`.
2. **Honest Attestation Level:** Verifiers MUST surface whether capture provenance was backed by production hardware attestation (`apple_app_attest_v1`) versus development/test fixtures.
3. **No Silent Media Uploads:** L2 verifiers claiming ProofCam Zero-Upload compliance MUST perform all image decoding, SHA-256 hashing, watermark extraction, and visual comparison locally on the user's device.
