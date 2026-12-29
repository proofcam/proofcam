#!/usr/bin/env python3
"""
ProofCam Embedded Passport Reference Implementation (`EmbeddedPassportV1` — "ProofCam Inside")
(`protocol/embedded_passport_v1.py`, Milestone H39.1).

Byte-for-byte canonical framing for embedding encrypted `PortableBundleV1` Passports directly
inside JPEG (`APP11`) and MP4 (trailing top-level `uuid` box) exports without altering any
non-ProofCam container byte or rewriting `final_sha256`.
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import uuid
from dataclasses import dataclass
from typing import Literal

from protocol.portable_bundle_v1 import (
    ALLOWED_OUTER_KEYS,
    B64U_STRICT_RE,
    HEX32_RE,
    PORTABLE_ENVELOPE_TYPE,
)

# ---------------------------------------------------------------------------
# Frozen V1 Constants & Resource Limits (Astra Round 82 + 83)
# ---------------------------------------------------------------------------

PROOFCAM_PASSPORT_MAGIC = b"PROOFCAM_PASSPORT_V1\x00"  # 21 bytes
FRAMING_VERSION_V1 = 0x01
COMMON_HEADER_BYTES = 65  # 21 magic + 1 ver + 1 flags + 1 idx + 1 cnt + 4 total + 4 off + 32 sha256

JPEG_CHUNK_DATA_BYTES = 60 * 1024  # 61,440 bytes
MAX_EMBEDDED_PASSPORT_BYTES = 384 * 1024  # 393,216 bytes
MAX_JPEG_CHUNKS = (MAX_EMBEDDED_PASSPORT_BYTES + JPEG_CHUNK_DATA_BYTES - 1) // JPEG_CHUNK_DATA_BYTES  # 7
MAX_JPEG_FRAMING_OVERHEAD_BYTES = MAX_JPEG_CHUNKS * (2 + 2 + COMMON_HEADER_BYTES)  # 483 bytes
MP4_FRAMING_OVERHEAD_BYTES = 4 + 4 + 16 + COMMON_HEADER_BYTES  # 89 bytes

MAX_REGISTERED_PHOTO_BYTES = 25 * 1024 * 1024  # 25 MiB
MAX_REGISTERED_VIDEO_BYTES = 128 * 1024 * 1024  # 128 MiB
MAX_EMBEDDED_PHOTO_FILE_BYTES = MAX_REGISTERED_PHOTO_BYTES + MAX_EMBEDDED_PASSPORT_BYTES + MAX_JPEG_FRAMING_OVERHEAD_BYTES
MAX_EMBEDDED_VIDEO_FILE_BYTES = MAX_REGISTERED_VIDEO_BYTES + MAX_EMBEDDED_PASSPORT_BYTES + MP4_FRAMING_OVERHEAD_BYTES

# Shared defensive parser complexity caps (Astra Round 84 P0)
MAX_MP4_CONTAINER_DEPTH = 12
MAX_MP4_TOTAL_BOXES = 16_384
MAX_MP4_TOP_LEVEL_BOXES = 4_096
MAX_JPEG_MARKERS = 4_096

PROOFCAM_MP4_UUID_URL = "https://proofcam.me/spec/embedded-passport/v1"
PROOFCAM_MP4_UUID_OBJ = uuid.uuid5(uuid.NAMESPACE_URL, PROOFCAM_MP4_UUID_URL)
PROOFCAM_MP4_UUID_BYTES = PROOFCAM_MP4_UUID_OBJ.bytes
assert str(PROOFCAM_MP4_UUID_OBJ) == "833336d5-f6dc-5d2b-a2c8-85f41572f724"

MediaKind = Literal["photo", "video"]


# ---------------------------------------------------------------------------
# Structured Exceptions
# ---------------------------------------------------------------------------

class EmbeddedPassportError(ValueError):
    """Base error for malformed or unsupported EmbeddedPassportV1 framing."""
    code: str = "malformed_embedded_passport"

    def __init__(self, message: str, code: str | None = None) -> None:
        super().__init__(message)
        if code:
            self.code = code


class UnsupportedProofVersionError(EmbeddedPassportError):
    code: str = "unsupported_proof_version"


class UnsupportedContainerProfileError(EmbeddedPassportError):
    code: str = "unsupported_container_profile"


class ResourceLimitError(EmbeddedPassportError):
    code: str = "resource_limit_exceeded"


class TruncatedEmbeddedProofError(EmbeddedPassportError):
    code: str = "truncated_embedded_proof"


# ---------------------------------------------------------------------------
# Extraction Result
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class EmbeddedExtractionResult:
    media_kind: MediaKind
    has_embedded_passport: bool
    registered_media_bytes: bytes
    passport_json_bytes: bytes | None
    passport_sha256_hex: str | None
    chunk_count: int


# ---------------------------------------------------------------------------
# Canonical Passport JSON Validation & Serialization
# ---------------------------------------------------------------------------

def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise EmbeddedPassportError(f"Duplicate JSON key in Passport envelope: {k!r}")
        out[k] = v
    return out


def canonicalize_passport_json(passport_json_bytes: bytes, *, require_already_canonical: bool = False) -> bytes:
    """Validate a `PortableBundleV1` (`purpose='portable'`) envelope and serialize canonically."""
    if not isinstance(passport_json_bytes, (bytes, bytearray)):
        raise EmbeddedPassportError("Passport payload must be bytes")
    raw = bytes(passport_json_bytes)
    if len(raw) == 0:
        raise EmbeddedPassportError("Passport payload is empty")
    if len(raw) > MAX_EMBEDDED_PASSPORT_BYTES:
        raise ResourceLimitError(
            f"Passport payload ({len(raw)} bytes) exceeds {MAX_EMBEDDED_PASSPORT_BYTES}-byte limit"
        )
    if raw.startswith(b"\xef\xbb\xbf"):
        raise EmbeddedPassportError("Passport payload must not contain a UTF-8 BOM")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EmbeddedPassportError("Passport payload is not valid UTF-8") from exc
    if text.endswith("\n") or text.endswith("\r"):
        if require_already_canonical:
            raise EmbeddedPassportError("Embedded Passport JSON must not have trailing newline")
    try:
        obj = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except EmbeddedPassportError:
        raise
    except Exception as exc:
        raise EmbeddedPassportError("Passport payload is not valid JSON") from exc

    if not isinstance(obj, dict):
        raise EmbeddedPassportError("Passport envelope must be a JSON object")
    if set(obj.keys()) != ALLOWED_OUTER_KEYS:
        raise EmbeddedPassportError("Passport envelope keys do not match PortableBundleV1 allowlist")
    if obj.get("type") != PORTABLE_ENVELOPE_TYPE:
        raise EmbeddedPassportError(f"Unsupported Passport type: {obj.get('type')!r}")
    if type(obj.get("v")) is not int or obj.get("v") != 1:
        raise EmbeddedPassportError(f"Unsupported Passport version: {obj.get('v')!r}")
    if obj.get("purpose") != "portable":
        raise EmbeddedPassportError("Embedded Passport must have purpose='portable'")
    if obj.get("alg") != "A256GCM":
        raise EmbeddedPassportError(f"Unsupported Passport alg: {obj.get('alg')!r}")
    if obj.get("kdf") != "HKDF-SHA256":
        raise EmbeddedPassportError(f"Unsupported Passport kdf: {obj.get('kdf')!r}")
    oid = obj.get("object_id_hex")
    if not isinstance(oid, str) or not HEX32_RE.match(oid):
        raise EmbeddedPassportError("Invalid object_id_hex in Passport envelope")
    nonce_s = obj.get("nonce_b64url")
    if not isinstance(nonce_s, str) or len(nonce_s) != 16 or not B64U_STRICT_RE.match(nonce_s):
        raise EmbeddedPassportError("Invalid nonce_b64url in Passport envelope")
    try:
        nonce_raw = base64.urlsafe_b64decode(nonce_s + "=" * ((-len(nonce_s)) % 4))
    except Exception as exc:
        raise EmbeddedPassportError("Invalid nonce_b64url encoding in Passport envelope") from exc
    if len(nonce_raw) != 12 or base64.urlsafe_b64encode(nonce_raw).decode("ascii").rstrip("=") != nonce_s:
        raise EmbeddedPassportError("Non-canonical nonce_b64url in Passport envelope")
    ct_s = obj.get("ciphertext_b64url")
    if not isinstance(ct_s, str) or len(ct_s) < 23 or len(ct_s) > 349_547 or (len(ct_s) % 4) == 1 or not B64U_STRICT_RE.match(ct_s):
        raise EmbeddedPassportError("Invalid ciphertext_b64url in Passport envelope")
    try:
        ct_raw = base64.urlsafe_b64decode(ct_s + "=" * ((-len(ct_s)) % 4))
    except Exception as exc:
        raise EmbeddedPassportError("Invalid ciphertext_b64url encoding in Passport envelope") from exc
    if len(ct_raw) < 17 or base64.urlsafe_b64encode(ct_raw).decode("ascii").rstrip("=") != ct_s:
        raise EmbeddedPassportError("Non-canonical ciphertext_b64url in Passport envelope")

    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(canonical) > MAX_EMBEDDED_PASSPORT_BYTES:
        raise ResourceLimitError(
            f"Canonical Passport ({len(canonical)} bytes) exceeds {MAX_EMBEDDED_PASSPORT_BYTES}-byte limit"
        )
    if require_already_canonical and raw != canonical:
        raise EmbeddedPassportError("Embedded Passport JSON is not in canonical V1 serialization form")
    return canonical


# ---------------------------------------------------------------------------
# Common 65-Byte Header Pack / Unpack
# ---------------------------------------------------------------------------

def _pack_common_header(
    *,
    chunk_index: int,
    chunk_count: int,
    total_length: int,
    chunk_offset: int,
    passport_sha256: bytes,
) -> bytes:
    if len(passport_sha256) != 32:
        raise ValueError("passport_sha256 must be 32 bytes")
    return (
        PROOFCAM_PASSPORT_MAGIC
        + struct.pack(
            ">BBBBII",
            FRAMING_VERSION_V1,
            0x00,
            chunk_index,
            chunk_count,
            total_length,
            chunk_offset,
        )
        + passport_sha256
    )


def _parse_common_header(payload: bytes) -> tuple[int, int, int, int, int, int, bytes, bytes]:
    if len(payload) < COMMON_HEADER_BYTES:
        raise TruncatedEmbeddedProofError("Embedded Passport header is truncated")
    if payload[:21] != PROOFCAM_PASSPORT_MAGIC:
        raise EmbeddedPassportError("Missing PROOFCAM_PASSPORT_V1 magic header")
    version, flags, chunk_index, chunk_count, total_length, chunk_offset = struct.unpack(
        ">BBBBII", payload[21:33]
    )
    if version != FRAMING_VERSION_V1:
        raise UnsupportedProofVersionError(f"Unsupported EmbeddedPassport framing version: {version}")
    if flags != 0:
        raise EmbeddedPassportError(f"Non-zero EmbeddedPassport flags: {flags}")
    if total_length == 0 or total_length > MAX_EMBEDDED_PASSPORT_BYTES:
        raise ResourceLimitError(f"Invalid total_passport_length: {total_length}")
    if chunk_count == 0 or chunk_count > MAX_JPEG_CHUNKS:
        raise EmbeddedPassportError(f"Invalid chunk_count: {chunk_count}")
    if chunk_index >= chunk_count:
        raise EmbeddedPassportError(f"chunk_index ({chunk_index}) >= chunk_count ({chunk_count})")
    passport_sha256 = payload[33:65]
    chunk_data = payload[65:]
    if len(chunk_data) == 0:
        raise EmbeddedPassportError("Empty chunk_data in EmbeddedPassport segment")
    return version, flags, chunk_index, chunk_count, total_length, chunk_offset, passport_sha256, chunk_data


# ---------------------------------------------------------------------------
# Strict JPEG Parser, Embedder & Extractor (`APP11` = 0xFF 0xEB)
# ---------------------------------------------------------------------------

def _walk_jpeg_structure(data: bytes, *, for_embed: bool = False) -> tuple[int, list[tuple[int, int, int, bytes]]]:
    """
    Strictly walk a JPEG stream from SOI (FF D8) through SOS/entropy scan(s) to EOI (FF D9).
    Returns `(first_sos_offset, proofcam_app11_segments)` where each segment tuple is:
    `(seg_start, seg_end, pre_sos_flag, segment_payload)`.
    Rejects truncated markers, missing SOS/EOI, and trailing bytes after EOI!
    """
    n = len(data)
    if n < 4 or data[0] != 0xFF or data[1] != 0xD8:
        raise UnsupportedContainerProfileError("Not a valid JPEG file (missing SOI marker)")

    pos = 2
    first_sos_offset: int | None = None
    proofcam_segments: list[tuple[int, int, int, bytes]] = []
    saw_eoi = False
    marker_count = 0

    while pos < n:
        marker_count += 1
        if marker_count > MAX_JPEG_MARKERS:
            raise ResourceLimitError(f"JPEG marker count exceeds limit ({MAX_JPEG_MARKERS})")
        if data[pos] != 0xFF:
            raise EmbeddedPassportError(f"Invalid JPEG marker alignment at byte {pos}")
        seg_start = pos
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            raise TruncatedEmbeddedProofError("Truncated JPEG marker at EOF")
        marker = data[pos]
        pos += 1

        if marker == 0x00:
            raise EmbeddedPassportError(f"Unexpected stuffed byte 0xFF00 outside scan at {seg_start}")
        if marker == 0xD8:
            raise EmbeddedPassportError(f"Unexpected duplicate SOI marker at {seg_start}")
        if marker == 0xD9:
            saw_eoi = True
            if pos != n and (for_embed or proofcam_segments):
                raise EmbeddedPassportError(
                    f"Trailing data ({n - pos} bytes) after JPEG EOI marker"
                )
            break
        # Standalone markers without length field (TEM = 0x01, RST0..RST7 = 0xD0..0xD7)
        if marker == 0x01 or (0xD0 <= marker <= 0xD7):
            continue

        if pos + 2 > n:
            raise TruncatedEmbeddedProofError(f"Truncated JPEG marker 0xFF{marker:02X} length")
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2:
            raise EmbeddedPassportError(f"Invalid JPEG marker length {seg_len} at {seg_start}")
        seg_end = pos + seg_len
        if seg_end > n:
            raise TruncatedEmbeddedProofError(f"JPEG marker 0xFF{marker:02X} extends past EOF")
        payload = data[pos + 2 : seg_end]
        pos = seg_end

        if marker == 0xEB and payload.startswith(PROOFCAM_PASSPORT_MAGIC):
            proofcam_segments.append((seg_start, seg_end, 1 if first_sos_offset is None else 0, payload))

        if marker == 0xDA:  # SOS -> scan entropy-coded data until next non-stuffed/non-RST marker
            if first_sos_offset is None:
                first_sos_offset = seg_start
            while pos < n:
                ff_idx = data.find(0xFF, pos)
                if ff_idx == -1:
                    raise TruncatedEmbeddedProofError("JPEG entropy scan truncated before EOI")
                p = ff_idx + 1
                while p < n and data[p] == 0xFF:
                    p += 1
                if p >= n:
                    raise TruncatedEmbeddedProofError("JPEG truncated inside marker after scan")
                nxt = data[p]
                if nxt == 0x00 or (0xD0 <= nxt <= 0xD7):
                    pos = p + 1
                    continue
                # Found next real marker starting at ff_idx!
                pos = ff_idx
                break

    if not saw_eoi:
        raise TruncatedEmbeddedProofError("JPEG stream missing EOI marker")
    if first_sos_offset is None:
        raise UnsupportedContainerProfileError("JPEG stream missing SOS marker")
    return first_sos_offset, proofcam_segments


def embed_passport_in_jpeg(jpeg_bytes: bytes, passport_json_bytes: bytes) -> bytes:
    """Embed canonical `PortableBundleV1` Passport into a registered JPEG via APP11 before first SOS."""
    raw_jpeg = bytes(jpeg_bytes)
    if len(raw_jpeg) > MAX_REGISTERED_PHOTO_BYTES:
        raise ResourceLimitError(
            f"Registered JPEG ({len(raw_jpeg)} bytes) exceeds {MAX_REGISTERED_PHOTO_BYTES}-byte limit"
        )
    canonical_passport = canonicalize_passport_json(passport_json_bytes, require_already_canonical=False)
    first_sos_offset, existing_segments = _walk_jpeg_structure(raw_jpeg, for_embed=True)
    if existing_segments:
        raise EmbeddedPassportError("JPEG already contains an embedded ProofCam Passport")

    total_len = len(canonical_passport)
    passport_sha256 = hashlib.sha256(canonical_passport).digest()
    chunk_count = (total_len + JPEG_CHUNK_DATA_BYTES - 1) // JPEG_CHUNK_DATA_BYTES
    if chunk_count < 1 or chunk_count > MAX_JPEG_CHUNKS:
        raise ResourceLimitError(f"Unsupported JPEG chunk count: {chunk_count}")

    segments: list[bytes] = []
    for idx in range(chunk_count):
        offset = idx * JPEG_CHUNK_DATA_BYTES
        chunk = canonical_passport[offset : offset + JPEG_CHUNK_DATA_BYTES]
        header = _pack_common_header(
            chunk_index=idx,
            chunk_count=chunk_count,
            total_length=total_len,
            chunk_offset=offset,
            passport_sha256=passport_sha256,
        )
        seg_body_len = 2 + len(header) + len(chunk)
        assert seg_body_len <= 0xFFFF
        segments.append(b"\xff\xeb" + struct.pack(">H", seg_body_len) + header + chunk)

    embedded = raw_jpeg[:first_sos_offset] + b"".join(segments) + raw_jpeg[first_sos_offset:]
    if len(embedded) > MAX_EMBEDDED_PHOTO_FILE_BYTES:
        raise ResourceLimitError("Embedded JPEG exceeds maximum allowed file size")
    return embedded


def extract_passport_from_jpeg(jpeg_bytes: bytes) -> EmbeddedExtractionResult:
    """Strictly extract embedded Passport (if present) and recover bit-exact registered JPEG bytes."""
    raw = bytes(jpeg_bytes)
    if len(raw) > MAX_EMBEDDED_PHOTO_FILE_BYTES:
        raise ResourceLimitError(
            f"JPEG file ({len(raw)} bytes) exceeds maximum embedded photo size ({MAX_EMBEDDED_PHOTO_FILE_BYTES})"
        )
    _, segments = _walk_jpeg_structure(raw, for_embed=False)
    if not segments:
        if len(raw) > MAX_REGISTERED_PHOTO_BYTES:
            raise ResourceLimitError(
                f"JPEG file ({len(raw)} bytes) exceeds {MAX_REGISTERED_PHOTO_BYTES}-byte photo limit"
            )
        return EmbeddedExtractionResult(
            media_kind="photo",
            has_embedded_passport=False,
            registered_media_bytes=raw,
            passport_json_bytes=None,
            passport_sha256_hex=None,
            chunk_count=0,
        )

    # All ProofCam APP11 chunks MUST precede SOS and form ONE contiguous byte range!
    for seg_start, _, is_pre_sos, _ in segments:
        if not is_pre_sos:
            raise EmbeddedPassportError(f"ProofCam APP11 segment found after SOS at offset {seg_start}")
    for i in range(1, len(segments)):
        if segments[i][0] != segments[i - 1][1]:
            raise EmbeddedPassportError("ProofCam APP11 segments are not contiguous")

    expected_count: int | None = None
    expected_total_len: int | None = None
    expected_sha256: bytes | None = None
    chunks: list[bytes] = []

    for expected_idx, (_, _, _, payload) in enumerate(segments):
        _, _, chunk_idx, chunk_cnt, total_len, chunk_off, sha_digest, chunk_data = _parse_common_header(payload)
        if expected_count is None:
            expected_count = chunk_cnt
            expected_total_len = total_len
            expected_sha256 = sha_digest
        else:
            if chunk_cnt != expected_count or total_len != expected_total_len or sha_digest != expected_sha256:
                raise EmbeddedPassportError("Inconsistent header metadata across ProofCam APP11 chunks")
        if chunk_idx != expected_idx:
            raise EmbeddedPassportError(
                f"Out-of-order or duplicate ProofCam APP11 chunk index {chunk_idx} (expected {expected_idx})"
            )
        expected_offset = expected_idx * JPEG_CHUNK_DATA_BYTES
        if chunk_off != expected_offset:
            raise EmbeddedPassportError(
                f"Invalid chunk_offset {chunk_off} for chunk {expected_idx} (expected {expected_offset})"
            )
        if expected_idx < expected_count - 1 and len(chunk_data) != JPEG_CHUNK_DATA_BYTES:
            raise EmbeddedPassportError(
                f"Non-final JPEG chunk {expected_idx} length {len(chunk_data)} != {JPEG_CHUNK_DATA_BYTES}"
            )
        if expected_idx == expected_count - 1 and len(chunk_data) > JPEG_CHUNK_DATA_BYTES:
            raise EmbeddedPassportError("Final JPEG chunk exceeds 60 KiB limit")
        chunks.append(chunk_data)

    assert expected_count is not None and expected_total_len is not None and expected_sha256 is not None
    if len(chunks) != expected_count:
        raise TruncatedEmbeddedProofError(
            f"Incomplete ProofCam APP11 group: got {len(chunks)} of {expected_count} chunks"
        )

    assembled = b"".join(chunks)
    if len(assembled) != expected_total_len:
        raise TruncatedEmbeddedProofError(
            f"Assembled Passport length ({len(assembled)}) != declared total_length ({expected_total_len})"
        )
    actual_sha = hashlib.sha256(assembled).digest()
    if actual_sha != expected_sha256:
        raise EmbeddedPassportError("Embedded Passport SHA-256 digest mismatch")

    canonical_passport = canonicalize_passport_json(assembled, require_already_canonical=True)

    group_start = segments[0][0]
    group_end = segments[-1][1]
    recovered = raw[:group_start] + raw[group_end:]
    if len(recovered) > MAX_REGISTERED_PHOTO_BYTES:
        raise ResourceLimitError(
            f"Recovered registered JPEG ({len(recovered)} bytes) exceeds {MAX_REGISTERED_PHOTO_BYTES}-byte limit"
        )

    return EmbeddedExtractionResult(
        media_kind="photo",
        has_embedded_passport=True,
        registered_media_bytes=recovered,
        passport_json_bytes=canonical_passport,
        passport_sha256_hex=actual_sha.hex(),
        chunk_count=expected_count,
    )


# ---------------------------------------------------------------------------
# Strict MP4 Parser, Embedder & Extractor (Trailing Top-Level `uuid` Box)
# ---------------------------------------------------------------------------

def _check_moov_unsupported_profiles(moov_body: bytes, box_budget: list[int]) -> None:
    """Walk nested `moov` container boxes with strict depth & total-box limits."""
    CONTAINER_TYPES = {b"trak", b"mdia", b"minf", b"dinf"}

    def walk(buf: bytes, start: int, end: int, depth: int) -> None:
        if depth > MAX_MP4_CONTAINER_DEPTH:
            raise ResourceLimitError(f"MP4 container nesting exceeds maximum depth ({MAX_MP4_CONTAINER_DEPTH})")
        pos = start
        while pos < end:
            box_budget[0] += 1
            if box_budget[0] > MAX_MP4_TOTAL_BOXES:
                raise ResourceLimitError(f"Total MP4 box count exceeds limit ({MAX_MP4_TOTAL_BOXES})")
            if pos + 8 > end:
                raise EmbeddedPassportError("Truncated child box inside moov")
            bsize = struct.unpack(">I", buf[pos : pos + 4])[0]
            btype = buf[pos + 4 : pos + 8]
            hdr = 8
            if bsize == 1:
                if pos + 16 > end:
                    raise EmbeddedPassportError("Truncated 64-bit child box inside moov")
                bsize = struct.unpack(">Q", buf[pos + 8 : pos + 16])[0]
                hdr = 16
            elif bsize == 0:
                bsize = end - pos
            if bsize < hdr or pos + bsize > end:
                raise EmbeddedPassportError("Invalid child box size inside moov")
            if btype == b"mvex":
                raise UnsupportedContainerProfileError("Fragmented MP4 (mvex) is not supported for V1 embedding")
            if btype == b"dref":
                if bsize < hdr + 8:
                    raise EmbeddedPassportError("Truncated dref box inside moov")
                entry_count = struct.unpack(">I", buf[pos + hdr + 4 : pos + hdr + 8])[0]
                if entry_count > MAX_MP4_TOTAL_BOXES:
                    raise ResourceLimitError("Excessive dref entry count inside moov")
                ep = pos + hdr + 8
                e_end = pos + bsize
                for _ in range(entry_count):
                    box_budget[0] += 1
                    if box_budget[0] > MAX_MP4_TOTAL_BOXES:
                        raise ResourceLimitError(f"Total MP4 box count exceeds limit ({MAX_MP4_TOTAL_BOXES})")
                    if ep + 12 > e_end:
                        raise EmbeddedPassportError("Truncated dref entry inside moov")
                    esize = struct.unpack(">I", buf[ep : ep + 4])[0]
                    if esize < 12 or ep + esize > e_end:
                        raise EmbeddedPassportError("Invalid dref entry size inside moov")
                    eflags = struct.unpack(">I", buf[ep + 8 : ep + 12])[0] & 0x00FFFFFF
                    if (eflags & 0x000001) == 0:
                        raise UnsupportedContainerProfileError(
                            "MP4 with external non-self-contained data reference (dref) is unsupported"
                        )
                    ep += esize
            elif btype in CONTAINER_TYPES:
                walk(buf, pos + hdr, pos + bsize, depth + 1)
            pos += bsize

    walk(moov_body, 0, len(moov_body), 1)


def _walk_mp4_top_level(data: bytes, *, for_embed: bool) -> list[tuple[int, int, int, bytes, bool, bool]]:
    """
    Strictly walk top-level ISO-BMFF boxes from offset 0 to exact EOF with bounded complexity.
    Returns list of `(box_start, box_end, header_len, box_type, is_64bit, is_zero_sized)`.
    """
    n = len(data)
    if n < 16:
        raise UnsupportedContainerProfileError("File too small to be a valid MP4 container")
    boxes: list[tuple[int, int, int, bytes, bool, bool]] = []
    box_budget = [0]
    pos = 0
    while pos < n:
        if len(boxes) >= MAX_MP4_TOP_LEVEL_BOXES:
            raise ResourceLimitError(f"MP4 top-level box count exceeds limit ({MAX_MP4_TOP_LEVEL_BOXES})")
        box_budget[0] += 1
        if box_budget[0] > MAX_MP4_TOTAL_BOXES:
            raise ResourceLimitError(f"Total MP4 box count exceeds limit ({MAX_MP4_TOTAL_BOXES})")
        if pos + 8 > n:
            raise TruncatedEmbeddedProofError(f"Truncated MP4 box header at offset {pos}")
        size32 = struct.unpack(">I", data[pos : pos + 4])[0]
        btype = data[pos + 4 : pos + 8]
        is_zero = False
        if size32 == 1:
            if pos + 16 > n:
                raise TruncatedEmbeddedProofError(f"Truncated 64-bit MP4 box header at offset {pos}")
            box_size = struct.unpack(">Q", data[pos + 8 : pos + 16])[0]
            hdr_len = 16
            is_64 = True
            if box_size < 16:
                raise EmbeddedPassportError(f"Invalid 64-bit MP4 box size {box_size} at offset {pos}")
        elif size32 == 0:
            if for_embed:
                raise UnsupportedContainerProfileError(
                    "MP4 with unbounded size=0 box extending to EOF cannot safely be embedded"
                )
            box_size = n - pos
            hdr_len = 8
            is_64 = False
            is_zero = True
        else:
            box_size = size32
            hdr_len = 8
            is_64 = False
            if box_size < 8:
                raise EmbeddedPassportError(f"Invalid MP4 box size {box_size} at offset {pos}")

        if btype == b"uuid" and box_size < hdr_len + 16:
            raise EmbeddedPassportError(f"Truncated MP4 uuid box (size {box_size}) at offset {pos}")

        box_end = pos + box_size
        if box_end > n:
            raise TruncatedEmbeddedProofError(
                f"MP4 box {btype!r} at offset {pos} extends past EOF ({box_end} > {n})"
            )
        boxes.append((pos, box_end, hdr_len, btype, is_64, is_zero))
        pos = box_end

    if not boxes or boxes[0][3] != b"ftyp":
        raise UnsupportedContainerProfileError("Not a valid MP4 container (must begin with ftyp box)")
    types = {b[3] for b in boxes}
    if b"moov" not in types or b"mdat" not in types:
        raise UnsupportedContainerProfileError("MP4 container missing required moov or mdat box")
    if for_embed:
        if b"moof" in types:
            raise UnsupportedContainerProfileError("Fragmented MP4 (moof) is not supported for V1 embedding")
        for bstart, bend, bhdr, btype, _, _ in boxes:
            if btype == b"moov":
                _check_moov_unsupported_profiles(data[bstart + bhdr : bend], box_budget)
    else:
        # Also bound moov complexity during extraction so adversarial deeply-nested containers fail closed!
        for bstart, bend, bhdr, btype, _, _ in boxes:
            if btype == b"moov":
                _check_moov_depth_only(data[bstart + bhdr : bend], box_budget)
    return boxes


def _check_moov_depth_only(moov_body: bytes, box_budget: list[int]) -> None:
    CONTAINER_TYPES = {b"trak", b"mdia", b"minf", b"dinf"}

    def walk(buf: bytes, start: int, end: int, depth: int) -> None:
        if depth > MAX_MP4_CONTAINER_DEPTH:
            raise ResourceLimitError(f"MP4 container nesting exceeds maximum depth ({MAX_MP4_CONTAINER_DEPTH})")
        pos = start
        while pos < end:
            box_budget[0] += 1
            if box_budget[0] > MAX_MP4_TOTAL_BOXES:
                raise ResourceLimitError(f"Total MP4 box count exceeds limit ({MAX_MP4_TOTAL_BOXES})")
            if pos + 8 > end:
                return
            bsize = struct.unpack(">I", buf[pos : pos + 4])[0]
            btype = buf[pos + 4 : pos + 8]
            hdr = 8
            if bsize == 1:
                if pos + 16 > end:
                    return
                bsize = struct.unpack(">Q", buf[pos + 8 : pos + 16])[0]
                hdr = 16
            elif bsize == 0:
                bsize = end - pos
            if bsize < hdr or pos + bsize > end:
                return
            if btype in CONTAINER_TYPES:
                walk(buf, pos + hdr, pos + bsize, depth + 1)
            pos += bsize

    walk(moov_body, 0, len(moov_body), 1)


def embed_passport_in_mp4(mp4_bytes: bytes, passport_json_bytes: bytes) -> bytes:
    """Append canonical `PortableBundleV1` Passport as a single top-level ProofCam `uuid` box at EOF."""
    raw_mp4 = bytes(mp4_bytes)
    if len(raw_mp4) > MAX_REGISTERED_VIDEO_BYTES:
        raise ResourceLimitError(
            f"Registered MP4 ({len(raw_mp4)} bytes) exceeds {MAX_REGISTERED_VIDEO_BYTES}-byte limit"
        )
    canonical_passport = canonicalize_passport_json(passport_json_bytes, require_already_canonical=False)
    boxes = _walk_mp4_top_level(raw_mp4, for_embed=True)
    for bstart, _, bhdr, btype, _, _ in boxes:
        if btype == b"uuid" and raw_mp4[bstart + bhdr : bstart + bhdr + 16] == PROOFCAM_MP4_UUID_BYTES:
            raise EmbeddedPassportError("MP4 already contains an embedded ProofCam Passport uuid box")

    passport_sha256 = hashlib.sha256(canonical_passport).digest()
    header = _pack_common_header(
        chunk_index=0,
        chunk_count=1,
        total_length=len(canonical_passport),
        chunk_offset=0,
        passport_sha256=passport_sha256,
    )
    box_size = MP4_FRAMING_OVERHEAD_BYTES + len(canonical_passport)
    uuid_box = struct.pack(">I", box_size) + b"uuid" + PROOFCAM_MP4_UUID_BYTES + header + canonical_passport
    embedded = raw_mp4 + uuid_box
    if len(embedded) > MAX_EMBEDDED_VIDEO_FILE_BYTES:
        raise ResourceLimitError("Embedded MP4 exceeds maximum allowed file size")
    return embedded


def extract_passport_from_mp4(mp4_bytes: bytes) -> EmbeddedExtractionResult:
    """Strictly extract trailing ProofCam `uuid` box (if present) and recover bit-exact registered MP4 bytes."""
    raw = bytes(mp4_bytes)
    if len(raw) > MAX_EMBEDDED_VIDEO_FILE_BYTES:
        raise ResourceLimitError(
            f"MP4 file ({len(raw)} bytes) exceeds maximum embedded video size ({MAX_EMBEDDED_VIDEO_FILE_BYTES})"
        )
    boxes = _walk_mp4_top_level(raw, for_embed=False)
    proofcam_indices: list[int] = []
    for idx, (bstart, _, bhdr, btype, _, _) in enumerate(boxes):
        if btype == b"uuid" and raw[bstart + bhdr : bstart + bhdr + 16] == PROOFCAM_MP4_UUID_BYTES:
            proofcam_indices.append(idx)

    if not proofcam_indices:
        if len(raw) > MAX_REGISTERED_VIDEO_BYTES:
            raise ResourceLimitError(
                f"MP4 file ({len(raw)} bytes) exceeds {MAX_REGISTERED_VIDEO_BYTES}-byte video limit"
            )
        return EmbeddedExtractionResult(
            media_kind="video",
            has_embedded_passport=False,
            registered_media_bytes=raw,
            passport_json_bytes=None,
            passport_sha256_hex=None,
            chunk_count=0,
        )

    if len(proofcam_indices) > 1:
        raise EmbeddedPassportError("MP4 contains duplicate ProofCam Passport uuid boxes")
    pc_idx = proofcam_indices[0]
    if pc_idx != len(boxes) - 1:
        raise EmbeddedPassportError("ProofCam Passport uuid box MUST be the final top-level MP4 box at EOF")

    bstart, bend, bhdr, _, is_64, is_zero = boxes[pc_idx]
    if is_64 or is_zero:
        raise EmbeddedPassportError("ProofCam Passport uuid box must use explicit canonical 32-bit box size")
    if bend != len(raw):
        raise EmbeddedPassportError("Trailing data after ProofCam Passport uuid box")

    payload = raw[bstart + bhdr + 16 : bend]
    _, _, chunk_idx, chunk_cnt, total_len, chunk_off, sha_digest, chunk_data = _parse_common_header(payload)
    if chunk_cnt != 1 or chunk_idx != 0 or chunk_off != 0:
        raise EmbeddedPassportError("MP4 ProofCam Passport uuid box must have chunk_index=0, chunk_count=1, offset=0")
    if len(chunk_data) != total_len:
        raise TruncatedEmbeddedProofError(
            f"MP4 Passport payload length ({len(chunk_data)}) != declared total_length ({total_len})"
        )
    actual_sha = hashlib.sha256(chunk_data).digest()
    if actual_sha != sha_digest:
        raise EmbeddedPassportError("Embedded MP4 Passport SHA-256 digest mismatch")

    canonical_passport = canonicalize_passport_json(chunk_data, require_already_canonical=True)

    recovered = raw[:bstart]
    if len(recovered) > MAX_REGISTERED_VIDEO_BYTES:
        raise ResourceLimitError(
            f"Recovered registered MP4 ({len(recovered)} bytes) exceeds {MAX_REGISTERED_VIDEO_BYTES}-byte limit"
        )
    return EmbeddedExtractionResult(
        media_kind="video",
        has_embedded_passport=True,
        registered_media_bytes=recovered,
        passport_json_bytes=canonical_passport,
        passport_sha256_hex=actual_sha.hex(),
        chunk_count=1,
    )


# ---------------------------------------------------------------------------
# Auto-Detect Dispatcher
# ---------------------------------------------------------------------------

def extract_embedded_passport(media_bytes: bytes) -> EmbeddedExtractionResult:
    """Detect JPEG vs MP4 strictly from container signature and extract embedded Passport if present."""
    raw = bytes(media_bytes)
    if len(raw) >= 2 and raw[0] == 0xFF and raw[1] == 0xD8:
        return extract_passport_from_jpeg(raw)
    if len(raw) >= 12 and raw[4:8] == b"ftyp":
        return extract_passport_from_mp4(raw)
    raise UnsupportedContainerProfileError("Unsupported media container (expected JPEG or MP4)")
