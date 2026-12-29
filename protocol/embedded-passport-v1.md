# ProofCam Embedded Passport Specification (`EmbeddedPassportV1`)

- **Consumer Name:** **ProofCam Inside**
- **Technical Protocol Name:** `EmbeddedPassportV1`
- **Status:** Frozen V1 Specification (Milestone H39.0)
- **Cross-Language Parity:** Python (`protocol/embedded_passport_v1.py`), WebCrypto JavaScript (`verifier/embedded_passport.js`, `sdk/`), Swift (`ios/ProofCamCore/Sources/ProofCamCore/EmbeddedPassportV1.swift`)

---

## 1. Purpose & Trust Model

**ProofCam Inside** embeds an already-encrypted ProofCam Passport (`PortableBundleV1`, `purpose: "portable"`) directly inside an exported JPEG photograph or MP4 video so recipients can verify authenticity offline from **one single file** — without handling a separate `.proofcam.json` sidecar.

### Fundamental Byte-Equality Distinction

Let:
- `M` = Original registered JPEG or MP4 bytes whose digest `SHA-256(M)` is committed as `final_sha256` inside the signed capture receipt.
- `P` = Canonical UTF-8 JSON serialization of the encrypted `PortableBundleV1` Passport (`purpose: "portable"`).
- `F = Embed(M, P)` = Self-contained exported JPEG or MP4 containing `P`.

`F` and `M` are **distinct byte sequences**. Embedding NEVER modifies the archived original `M` and NEVER rewrites `final_sha256`.

Verification establishes:
1. `StrictExtract(F) -> (M, P)` removes **only** the validated ProofCam framing container structure while leaving every non-ProofCam byte untouched.
2. `VerifyPassport(P, S) -> VerifiedPassportEvidence` decrypts and cryptographically verifies `P` against pinned ProofCam service signing roots (`trust.js` / Swift trust store).
3. `SHA-256(M) == VerifiedPassportEvidence.final_sha256`.

When all three hold, the verifier reports:
- **Integrity level:** `exact_original_media`
- **Integrity scope:** `registered_media_bytes`
- **Evidence source:** `embedded_passport`
- **Outer file exact:** `false`
- **Consumer headline:** **Original media verified** (`✓ Proof included in this file`)

---

## 2. Explicit Resource Limits

All four limits are enforced **before allocation** and **after extraction**:

| Constant | Value | Purpose |
|---|---|---|
| `MAX_REGISTERED_PHOTO_BYTES` | `26,214,400` (25 MiB) | Maximum registered JPEG bytes `M` |
| `MAX_REGISTERED_VIDEO_BYTES` | `134,217,728` (128 MiB) | Maximum registered MP4 bytes `M` |
| `MAX_EMBEDDED_PASSPORT_BYTES` | `393,216` (384 KiB) | Maximum canonical UTF-8 JSON Passport `P` |
| `JPEG_CHUNK_DATA_BYTES` | `61,440` (60 KiB) | Fixed chunk size for non-final JPEG APP11 chunks |
| `MAX_JPEG_CHUNKS` | `7` | `ceil(393,216 / 61,440) = 7` |
| `MAX_JPEG_FRAMING_OVERHEAD_BYTES` | `483` | `7 × (2 marker + 2 length + 65 header)` |
| `MP4_FRAMING_OVERHEAD_BYTES` | `89` | `4 size + 4 'uuid' + 16 UUID + 65 header` |
| `MAX_EMBEDDED_PHOTO_FILE_BYTES` | `26,608,100` | `25 MiB + 384 KiB + 484` |
| `MAX_EMBEDDED_VIDEO_FILE_BYTES` | `134,611,033` | `128 MiB + 384 KiB + 89` |
| `MAX_MP4_CONTAINER_DEPTH` | `12` | Maximum recursive MP4 child-box nesting depth inside `moov` |
| `MAX_MP4_TOTAL_BOXES` | `16,384` | Maximum total inspected MP4 boxes across top-level + nested walks |
| `MAX_MP4_TOP_LEVEL_BOXES` | `4,096` | Maximum top-level MP4 boxes |
| `MAX_JPEG_MARKERS` | `4,096` | Maximum inspected JPEG marker segments |

Exceeding any structural limit MUST fail closed with `resource_limit_exceeded` before allocating unbounded collections.
The dedicated ProofCam MP4 `uuid` box MUST use an explicit canonical 32-bit `box_size` (`size32 != 0` and `size32 != 1`) equal to `89 + len(P)`.

---

## 3. Canonical Passport JSON Serialization (`P`)

The embedded payload `P` MUST be a valid `PortableBundleV1` JSON envelope with `"purpose": "portable"` serialized as canonical UTF-8 JSON:
- Exact 8-key allowlist: `alg`, `ciphertext_b64url`, `kdf`, `nonce_b64url`, `object_id_hex`, `purpose`, `type`, `v`.
- Lexicographic ordering of ASCII property names.
- No insignificant whitespace (`","` and `":"` separators only).
- No trailing newline and no UTF-8 BOM.
- Canonical unpadded Base64URL values and strict duplicate-key rejection.
- Byte length strictly in `[1, 393,216]`.

---

## 4. Common 65-Byte ProofCam Framing Header

All multi-byte integers use unsigned big-endian (network byte order).

| Offset | Size | Field | Requirement |
|---:|---:|---|---|
| `0` | `21` | Magic | ASCII `PROOFCAM_PASSPORT_V1` followed by `0x00` |
| `21` | `1` | `framing_version` | Must be `0x01` (other values fail with `unsupported_proof_version`) |
| `22` | `1` | `flags` | Must be `0x00` |
| `23` | `1` | `chunk_index` | Zero-based index (`0 .. chunk_count - 1`) |
| `24` | `1` | `chunk_count` | `1 .. 7` for JPEG; strictly `1` for MP4 |
| `25` | `4` | `total_passport_length` | `uint32_be`, `1 .. 393,216` |
| `29` | `4` | `chunk_offset` | `uint32_be`, byte offset in `P` |
| `33` | `32` | `passport_sha256` | `SHA-256(P)` (reassembly integrity check) |
| `65` | `N` | `chunk_data` | Payload slice `P[chunk_offset : chunk_offset + N]` |

---

## 5. JPEG `APP11` Framing

- **Marker:** `0xFF 0xEB` (`APP11`), segment length `uint16_be(2 + 65 + chunk_data_len)`.
- **Namespace Isolation:** Unrelated `APP11` segments (e.g., C2PA/JUMBF) whose payload does NOT begin with `PROOFCAM_PASSPORT_V1\0` are preserved verbatim.
- **Canonical Insertion Point:** Immediately before the **first `SOS` (`0xFF 0xDA`)** marker in the JPEG stream, preserving EXIF, ICC, JFIF, quantization/Huffman tables, and unrelated APP segments in exact original order.
- **Chunking Rules:**
  - Non-final chunks MUST carry exactly `61,440` bytes (`chunk_offset == chunk_index * 61,440`).
  - Final chunk MUST be non-empty (`1 .. 61,440` bytes).
  - All chunks MUST form **exactly one contiguous group** before the first `SOS`, with strictly ascending `chunk_index` (`0 .. chunk_count - 1`) and identical `framing_version`, `flags`, `chunk_count`, `total_passport_length`, and `passport_sha256`.
- **Container Validation:**
  - Walk complete JPEG marker structure from `SOI` (`0xFF 0xD8`) through entropy-coded scan(s) to `EOI` (`0xFF 0xD9`).
  - Reject trailing bytes after `EOI`, truncated segments, duplicate/disjoint/reordered ProofCam `APP11` groups, or ProofCam `APP11` markers after `SOS`.
- **Recovery:** Strip ONLY the validated contiguous ProofCam `APP11` byte range `[group_start, group_end)`.

---

## 6. MP4 Top-Level `uuid` Box Framing

- **Dedicated UUID (UUIDv5 of `https://proofcam.me/spec/embedded-passport/v1` under `NAMESPACE_URL`):**
  - String: `833336d5-f6dc-5d2b-a2c8-85f41572f724`
  - Bytes: `83 33 36 D5 F6 DC 5D 2B A2 C8 85 F4 15 72 F7 24`
- **Box Layout:**
  - `uint32_be(89 + len(P))`
  - ASCII `"uuid"` (4 bytes)
  - 16-byte ProofCam UUID
  - 65-byte common header (`chunk_index = 0`, `chunk_count = 1`, `chunk_offset = 0`, `total_passport_length = len(P)`)
  - `P` (`len(P)` bytes)
- **Container Validation:**
  - Walk all top-level ISO-BMFF boxes from offset `0` to exact EOF with checked arithmetic (supporting valid 32-bit and 64-bit `largesize` boxes on existing media).
  - Require `ftyp` first, plus `moov` and `mdat` boxes.
  - Reject zero-sized (`size == 0`) unbounded boxes when embedding.
  - Reject fragmented (`moof` / `mvex`) and non-self-contained external media references (`dref` without self-contained flag) when embedding.
  - Preserve unrelated `uuid` boxes.
  - Require at most ONE ProofCam `uuid` box, strictly as the **final top-level box terminating at EOF** (never scan inside `mdat`).
- **Recovery:** Return the exact validated prefix `file[0 : uuid_box_offset]`.

---

## 7. Security Boundaries

1. **Authenticate before trusting:** Extracting or even decrypting an embedded Passport never establishes provenance until the full pinned-root verification pipeline passes.
2. **Preserve all non-ProofCam bytes:** Only validated ProofCam framing may be removed. Any edit to unrelated EXIF/ICC/MP4 metadata invalidates `SHA-256(M) == final_sha256`.
3. **Render recovered media bytes:** When displaying an `exact_original_media` result, render the verified recovered bytes `M` through an isolated Blob/temporary file rather than an unvalidated outer container interpretation.
4. **Export self-test:** Every one-file export MUST verify extraction + watermark capability recovery + offline Passport verification + `SHA-256(M)` equality before offering the exported file.
