#!/usr/bin/env python3
"""
ProofCam Passport (`PortableBundleV1`) & Encrypted Mirror Envelope Reference Implementation
(`protocol/portable_bundle_v1.py`) — Milestone H28.1.

Implements canonical, cross-language Python <-> WebCrypto capability-encrypted portable bundles:
- HKDF-SHA256 domain-separated key derivation from 16-byte capability secret `S`
- AES-256-GCM with canonical CBOR AAD `["proofcam-envelope-v1", 1, purpose, object_id, "A256GCM"]`
- Fixed-position canonical CBOR inner payload with coarse random padding buckets (8..256 KiB)
- Strict resource bounds, exact key allowlists, trailing-byte rejection, and constant-time digest checks
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from typing import Any

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from protocol.crypto_ref import (
    CAPABILITY_SALT,
    b64u_decode,
    b64u_encode,
    cbor_canonical,
    derive_capability_keys,
)

PORTABLE_ENVELOPE_TYPE = "proofcam.portable_bundle.v1"
MIRROR_ENVELOPE_TYPE = "proofcam.encrypted_mirror_bundle.v1"
PORTABLE_PAYLOAD_TYPE = "proofcam.portable_payload.v1"
TRANSPARENCY_ATTACHMENT_TYPE = "proofcam.transparency_attachment.v1"

# Hard V1 resource limits (Astra Round 58 spec)
MAX_OUTER_JSON_BYTES = 512 * 1024
MAX_DECODED_PAYLOAD_BYTES = 256 * 1024
MAX_RECEIPT_COSE_BYTES = 16 * 1024
MAX_ACCEPTANCE_COSE_BYTES = 8 * 1024
MAX_BINDING_COSE_BYTES = 16 * 1024
MAX_CHECKPOINT_COSE_BYTES = 8 * 1024
MAX_TRANSPARENCY_ATTACHMENTS = 4
MAX_AUDIT_PATH_SIBLINGS = 64
MAX_WITNESS_COSIGS = 16
MAX_WITNESS_COSIG_BYTES = 4 * 1024
MAX_OTS_PROOF_BYTES = 64 * 1024
MAX_PORTABLE_LEAF_INDEX = (2**53) - 1  # 9_007_199_254_740_991

MAX_CIPHERTEXT_BYTES = MAX_DECODED_PAYLOAD_BYTES + 16
MAX_CIPHERTEXT_B64U_LEN = (MAX_CIPHERTEXT_BYTES * 4 + 2) // 3
MIN_CIPHERTEXT_B64U_LEN = (17 * 4 + 2) // 3  # 23 chars for 17 bytes

PADDING_BUCKETS = (
    8 * 1024,
    16 * 1024,
    32 * 1024,
    64 * 1024,
    128 * 1024,
    256 * 1024,
)

ALLOWED_OUTER_KEYS = frozenset({
    "type",
    "v",
    "purpose",
    "alg",
    "kdf",
    "object_id_hex",
    "nonce_b64url",
    "ciphertext_b64url",
})

HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
B64U_STRICT_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _b64u_decode_strict(s: str, label: str) -> bytes:
    if not isinstance(s, str) or len(s) == 0 or (len(s) % 4) == 1 or not B64U_STRICT_RE.match(s):
        raise ValueError(f"Non-canonical base64url in {label}")
    decoded = b64u_decode(s)
    if b64u_encode(decoded) != s:
        raise ValueError(f"Non-canonical base64url encoding in {label}")
    return decoded


def derive_portable_keys(secret: bytes) -> dict[str, bytes]:
    """Derive domain-separated portable & mirror envelope keys independently from 16-byte capability `S`."""
    if not isinstance(secret, (bytes, bytearray)) or len(secret) != 16:
        raise ValueError("Capability secret S must be exactly 16 bytes")
    lookup_id, evidence_key = derive_capability_keys(bytes(secret))
    portable_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=CAPABILITY_SALT,
        info=b"proofcam-portable-bundle-v1",
    ).derive(bytes(secret))
    mirror_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=CAPABILITY_SALT,
        info=b"proofcam-mirror-bundle-v1",
    ).derive(bytes(secret))
    mirror_lookup_id = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=CAPABILITY_SALT,
        info=b"proofcam-mirror-lookup-v1",
    ).derive(bytes(secret))
    return {
        "lookup_id": lookup_id,
        "evidence_key": evidence_key,
        "portable_key": portable_key,
        "mirror_key": mirror_key,
        "mirror_lookup_id": mirror_lookup_id,
    }


def compute_portable_core_id(
    receipt_cose: bytes,
    acceptance_cose: bytes,
    creator_binding_cose: bytes,
) -> bytes:
    """Compute local stable core identifier (kept strictly inside encrypted context)."""
    return hashlib.sha256(
        cbor_canonical([
            "proofcam-portable-core-v1",
            bytes(receipt_cose),
            bytes(acceptance_cose),
            bytes(creator_binding_cose),
        ])
    ).digest()


def build_envelope_aad(purpose: str, object_id: bytes) -> bytes:
    if purpose == "portable":
        if len(object_id) != 16:
            raise ValueError("Portable object_id must be 16 bytes")
    elif purpose == "mirror":
        if len(object_id) != 32:
            raise ValueError("Mirror object_id must be 32 bytes")
    else:
        raise ValueError(f"Unsupported envelope purpose: {purpose}")
    return cbor_canonical(["proofcam-envelope-v1", 1, purpose, bytes(object_id), "A256GCM"])


def _normalize_transparency_attachment(att: dict[str, Any]) -> list[Any]:
    cp_cose = bytes(att["checkpoint_cose"])
    if len(cp_cose) == 0 or len(cp_cose) > MAX_CHECKPOINT_COSE_BYTES:
        raise ValueError("Invalid checkpoint_cose length in transparency attachment")
    raw_leaf = att["leaf_index"]
    if not isinstance(raw_leaf, int) or isinstance(raw_leaf, bool) or raw_leaf < 0 or raw_leaf > MAX_PORTABLE_LEAF_INDEX:
        raise ValueError("Invalid leaf_index in transparency attachment")
    leaf_index = raw_leaf
    audit_path = [bytes(h) for h in att.get("audit_path", [])]
    if len(audit_path) > MAX_AUDIT_PATH_SIBLINGS:
        raise ValueError("Audit path exceeds 64 siblings")
    for sib in audit_path:
        if len(sib) != 32:
            raise ValueError("Each audit_path sibling must be 32 bytes")
    cosigs = [bytes(c) for c in att.get("witness_cosignatures", [])]
    if len(cosigs) > MAX_WITNESS_COSIGS:
        raise ValueError("Too many witness cosignatures in attachment")
    for c in cosigs:
        if len(c) == 0 or len(c) > MAX_WITNESS_COSIG_BYTES:
            raise ValueError("Invalid witness cosignature length")
    ots_proof = bytes(att.get("ots_proof", b""))
    if len(ots_proof) > MAX_OTS_PROOF_BYTES:
        raise ValueError("OTS proof exceeds 64 KiB limit")
    return [
        TRANSPARENCY_ATTACHMENT_TYPE,
        1,
        cp_cose,
        leaf_index,
        audit_path,
        cosigs,
        ots_proof,
    ]


def _solve_canonical_padding_length(needed_total: int) -> int | None:
    if needed_total < 1:
        return None
    for hdr_bytes, min_len, max_len in (
        (1, 0, 23),
        (2, 24, 255),
        (3, 256, 65535),
        (5, 65536, 0xFFFFFFFF),
    ):
        candidate = needed_total - hdr_bytes
        if min_len <= candidate <= max_len:
            return candidate
    return None


def _build_padded_inner_payload(
    *,
    lookup_id: bytes,
    receipt_cose: bytes,
    acceptance_cose: bytes,
    creator_binding_cose: bytes,
    transparency_attachments: list[list[Any]],
    deterministic_padding_byte: int | None = None,
) -> bytes:
    """Encode inner canonical CBOR array padded to the smallest exact coarse bucket (8..256 KiB)."""
    base_tuple = [
        PORTABLE_PAYLOAD_TYPE,
        1,
        lookup_id,
        receipt_cose,
        acceptance_cose,
        creator_binding_cose,
        transparency_attachments,
        b"",
    ]
    base_len = len(cbor_canonical(base_tuple))
    # Empty byte string b"" occupies exactly 1 CBOR byte (0x40).
    prefix_len = base_len - 1
    target_bucket: int | None = None
    pad_len: int | None = None
    for bucket in PADDING_BUCKETS:
        solved = _solve_canonical_padding_length(bucket - prefix_len)
        if solved is not None:
            target_bucket = bucket
            pad_len = solved
            break
    if target_bucket is None or pad_len is None:
        raise ValueError(f"Inner payload ({base_len} bytes) exceeds 256 KiB bucket limit")

    pad = (
        bytes([deterministic_padding_byte & 0xFF]) * pad_len
        if deterministic_padding_byte is not None
        else os.urandom(pad_len)
    )
    encoded = cbor_canonical([
        PORTABLE_PAYLOAD_TYPE,
        1,
        lookup_id,
        receipt_cose,
        acceptance_cose,
        creator_binding_cose,
        transparency_attachments,
        pad,
    ])
    if len(encoded) != target_bucket:
        raise ValueError(f"Unable to satisfy exact Passport padding bucket ({len(encoded)} != {target_bucket})")
    return encoded


def encode_portable_bundle(
    *,
    secret: bytes,
    receipt_cose: bytes,
    acceptance_cose: bytes,
    creator_binding_cose: bytes,
    transparency_attachments: list[dict[str, Any]] | None = None,
    purpose: str = "portable",
    nonce: bytes | None = None,
    deterministic_padding_byte: int | None = None,
) -> dict[str, Any]:
    """Encrypt signed ProofCam evidence into a canonical ProofCam Passport or Encrypted Mirror envelope."""
    if len(receipt_cose) == 0 or len(receipt_cose) > MAX_RECEIPT_COSE_BYTES:
        raise ValueError("Invalid receipt_cose size")
    if len(acceptance_cose) == 0 or len(acceptance_cose) > MAX_ACCEPTANCE_COSE_BYTES:
        raise ValueError("Invalid acceptance_cose size")
    if len(creator_binding_cose) == 0 or len(creator_binding_cose) > MAX_BINDING_COSE_BYTES:
        raise ValueError("Invalid creator_binding_cose size")

    atts_in = list(transparency_attachments or [])
    if len(atts_in) > MAX_TRANSPARENCY_ATTACHMENTS:
        raise ValueError(f"At most {MAX_TRANSPARENCY_ATTACHMENTS} transparency attachments permitted")
    norm_atts = [_normalize_transparency_attachment(a) for a in atts_in]

    keys = derive_portable_keys(secret)
    if purpose == "portable":
        env_type = PORTABLE_ENVELOPE_TYPE
        object_id = keys["lookup_id"]
        enc_key = keys["portable_key"]
    elif purpose == "mirror":
        env_type = MIRROR_ENVELOPE_TYPE
        object_id = keys["mirror_lookup_id"]
        enc_key = keys["mirror_key"]
    else:
        raise ValueError(f"Unsupported purpose: {purpose}")

    inner_cbor = _build_padded_inner_payload(
        lookup_id=keys["lookup_id"],
        receipt_cose=bytes(receipt_cose),
        acceptance_cose=bytes(acceptance_cose),
        creator_binding_cose=bytes(creator_binding_cose),
        transparency_attachments=norm_atts,
        deterministic_padding_byte=deterministic_padding_byte,
    )
    if nonce is not None:
        if len(nonce) != 12:
            raise ValueError("AES-256-GCM nonce must be exactly 12 bytes")
        iv = bytes(nonce)
    else:
        iv = os.urandom(12)

    aad = build_envelope_aad(purpose, object_id)
    ct = AESGCM(enc_key).encrypt(iv, inner_cbor, aad)

    envelope = {
        "type": env_type,
        "v": 1,
        "purpose": purpose,
        "alg": "A256GCM",
        "kdf": "HKDF-SHA256",
        "object_id_hex": object_id.hex(),
        "nonce_b64url": b64u_encode(iv),
        "ciphertext_b64url": b64u_encode(ct),
    }
    serialized_len = len(json.dumps(envelope, separators=(",", ":")).encode("utf-8"))
    if serialized_len > MAX_OUTER_JSON_BYTES:
        raise ValueError("Serialized portable bundle exceeds 512 KiB outer JSON limit")
    return envelope


def _parse_json_no_duplicate_keys(raw_text: str) -> dict[str, Any]:
    if "\\" in raw_text:
        raise ValueError("Escaped characters are not permitted in PortableBundleV1 outer JSON")

    def _reject_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key in portable bundle: {k}")
            out[k] = v
        return out

    obj = json.loads(raw_text, object_pairs_hook=_reject_dups)
    if not isinstance(obj, dict):
        raise ValueError("Portable bundle must be a JSON object")
    return obj


def decode_portable_bundle(
    envelope_or_bytes: dict[str, Any] | bytes | str,
    *,
    secret: bytes,
    expected_purpose: str = "portable",
) -> dict[str, Any]:
    """Strictly validate, decrypt, and unpack a ProofCam Passport or Encrypted Mirror envelope."""
    if isinstance(envelope_or_bytes, (bytes, bytearray)):
        if len(envelope_or_bytes) > MAX_OUTER_JSON_BYTES:
            raise ValueError("Portable bundle JSON exceeds 512 KiB safety limit")
        envelope = _parse_json_no_duplicate_keys(bytes(envelope_or_bytes).decode("utf-8"))
    elif isinstance(envelope_or_bytes, str):
        raw_b = envelope_or_bytes.encode("utf-8")
        if len(raw_b) > MAX_OUTER_JSON_BYTES:
            raise ValueError("Portable bundle JSON exceeds 512 KiB safety limit")
        envelope = _parse_json_no_duplicate_keys(envelope_or_bytes)
    elif isinstance(envelope_or_bytes, dict):
        envelope = envelope_or_bytes
        if len(json.dumps(envelope, separators=(",", ":")).encode("utf-8")) > MAX_OUTER_JSON_BYTES:
            raise ValueError("Portable bundle object exceeds 512 KiB safety limit")
    else:
        raise ValueError("Unsupported portable bundle input type")

    if set(envelope.keys()) != ALLOWED_OUTER_KEYS:
        raise ValueError("Portable bundle outer JSON contains missing or unexpected fields")

    purpose = envelope["purpose"]
    if purpose != expected_purpose:
        raise ValueError(f"Envelope purpose mismatch: expected '{expected_purpose}', got '{purpose}'")

    expected_type = PORTABLE_ENVELOPE_TYPE if expected_purpose == "portable" else MIRROR_ENVELOPE_TYPE
    if envelope["type"] != expected_type:
        raise ValueError(f"Invalid envelope type: {envelope['type']}")
    if envelope["v"] != 1 or isinstance(envelope["v"], bool):
        raise ValueError(f"Unsupported portable bundle version: {envelope['v']}")
    if envelope["alg"] != "A256GCM" or envelope["kdf"] != "HKDF-SHA256":
        raise ValueError("Unsupported portable bundle cipher or KDF")

    obj_hex = envelope["object_id_hex"]
    if not isinstance(obj_hex, str):
        raise ValueError("Invalid object_id_hex type")
    if expected_purpose == "portable":
        if not HEX32_RE.match(obj_hex):
            raise ValueError("Invalid portable object_id_hex (expected 32 lowercase hex chars)")
    else:
        if not HEX64_RE.match(obj_hex):
            raise ValueError("Invalid mirror object_id_hex (expected 64 lowercase hex chars)")

    keys = derive_portable_keys(secret)
    expected_obj_id = keys["lookup_id"] if expected_purpose == "portable" else keys["mirror_lookup_id"]
    enc_key = keys["portable_key"] if expected_purpose == "portable" else keys["mirror_key"]
    if obj_hex != expected_obj_id.hex():
        raise ValueError("Portable bundle object_id_hex does not match capability secret S")

    nonce_b64 = envelope["nonce_b64url"]
    ct_b64 = envelope["ciphertext_b64url"]
    if not isinstance(nonce_b64, str) or len(nonce_b64) != 16:
        raise ValueError("Invalid nonce_b64url length")
    if not isinstance(ct_b64, str) or not (MIN_CIPHERTEXT_B64U_LEN <= len(ct_b64) <= MAX_CIPHERTEXT_B64U_LEN):
        raise ValueError("Invalid ciphertext_b64url length")

    iv = _b64u_decode_strict(nonce_b64, "nonce_b64url")
    if len(iv) != 12:
        raise ValueError("Invalid AES-256-GCM nonce length")
    ct = _b64u_decode_strict(ct_b64, "ciphertext_b64url")
    if len(ct) < 17 or len(ct) - 16 > MAX_DECODED_PAYLOAD_BYTES:
        raise ValueError("Invalid ciphertext length")

    aad = build_envelope_aad(expected_purpose, expected_obj_id)
    plaintext = AESGCM(enc_key).decrypt(iv, ct, aad)
    if len(plaintext) > MAX_DECODED_PAYLOAD_BYTES:
        raise ValueError("Decrypted payload exceeds 256 KiB limit")

    # Decode CBOR strictly ensuring ZERO trailing bytes AND canonical minimal CBOR encoding
    import io
    buf = io.BytesIO(plaintext)
    payload = cbor2.load(buf)
    if buf.tell() != len(plaintext):
        raise ValueError("Trailing bytes detected after portable payload CBOR")
    if cbor_canonical(payload) != plaintext:
        raise ValueError("Non-canonical CBOR encoding in portable payload")

    if not isinstance(payload, list) or len(payload) != 8:
        raise ValueError("Malformed portable payload tuple")
    if payload[0] != PORTABLE_PAYLOAD_TYPE or type(payload[1]) is not int or payload[1] != 1:
        raise ValueError("Unsupported portable payload header/version")

    inner_lookup_id = payload[2]
    receipt_cose = payload[3]
    acceptance_cose = payload[4]
    binding_cose = payload[5]
    raw_atts = payload[6]
    padding = payload[7]

    if not isinstance(inner_lookup_id, bytes) or inner_lookup_id != keys["lookup_id"]:
        raise ValueError("Inner lookup_id does not match capability secret S")
    if not isinstance(receipt_cose, bytes) or not (0 < len(receipt_cose) <= MAX_RECEIPT_COSE_BYTES):
        raise ValueError("Invalid inner receipt_cose")
    if not isinstance(acceptance_cose, bytes) or not (0 < len(acceptance_cose) <= MAX_ACCEPTANCE_COSE_BYTES):
        raise ValueError("Invalid inner acceptance_cose")
    if not isinstance(binding_cose, bytes) or not (0 < len(binding_cose) <= MAX_BINDING_COSE_BYTES):
        raise ValueError("Invalid inner creator_binding_cose")
    if not isinstance(padding, bytes):
        raise ValueError("Invalid inner padding field")
    if not isinstance(raw_atts, list) or len(raw_atts) > MAX_TRANSPARENCY_ATTACHMENTS:
        raise ValueError("Invalid transparency_attachments array")

    attachments: list[dict[str, Any]] = []
    for item in raw_atts:
        if not isinstance(item, list) or len(item) != 7:
            raise ValueError("Malformed transparency attachment tuple")
        if item[0] != TRANSPARENCY_ATTACHMENT_TYPE or type(item[1]) is not int or item[1] != 1:
            raise ValueError("Unsupported transparency attachment header/version")
        cp_cose, leaf_index, audit_path, cosigs, ots_proof = item[2], item[3], item[4], item[5], item[6]
        if not isinstance(cp_cose, bytes) or not (0 < len(cp_cose) <= MAX_CHECKPOINT_COSE_BYTES):
            raise ValueError("Invalid checkpoint_cose in attachment")
        if not isinstance(leaf_index, int) or isinstance(leaf_index, bool) or leaf_index < 0 or leaf_index > MAX_PORTABLE_LEAF_INDEX:
            raise ValueError("Invalid leaf_index in attachment")
        if not isinstance(audit_path, list) or len(audit_path) > MAX_AUDIT_PATH_SIBLINGS:
            raise ValueError("Invalid audit_path in attachment")
        for s in audit_path:
            if not isinstance(s, bytes) or len(s) != 32:
                raise ValueError("Invalid audit_path sibling")
        if not isinstance(cosigs, list) or len(cosigs) > MAX_WITNESS_COSIGS:
            raise ValueError("Invalid witness_cosignatures in attachment")
        for c in cosigs:
            if not isinstance(c, bytes) or not (0 < len(c) <= MAX_WITNESS_COSIG_BYTES):
                raise ValueError("Invalid witness cosignature")
        if not isinstance(ots_proof, bytes) or len(ots_proof) > MAX_OTS_PROOF_BYTES:
            raise ValueError("Invalid ots_proof in attachment")
        attachments.append({
            "checkpoint_cose": cp_cose,
            "leaf_index": leaf_index,
            "audit_path": audit_path,
            "witness_cosignatures": cosigs,
            "ots_proof": ots_proof,
        })

    return {
        "purpose": expected_purpose,
        "lookup_id": inner_lookup_id,
        "core_id": compute_portable_core_id(receipt_cose, acceptance_cose, binding_cose),
        "receipt_cose": receipt_cose,
        "acceptance_cose": acceptance_cose,
        "creator_binding_cose": binding_cose,
        "transparency_attachments": attachments,
        "padded_payload_bytes": len(plaintext),
    }
