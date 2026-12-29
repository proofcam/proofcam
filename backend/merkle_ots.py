#!/usr/bin/env python3
"""
ProofCam Sprint C+D — RFC 6962 Append-Only Merkle Transparency Log, Signed Checkpoints,
OpenTimestamps (.ots) Binary Proof Serializer, Hardened `.proofcam` Archive Exporter,
and Capture Provenance Report Generator.

Security & Honesty properties (Round 6 P0 Hardened):
- RFC 6962 domain-separated Merkle hashing:
    leaf(d)    = SHA256(0x00 || d)
    node(l, r) = SHA256(0x01 || l || r)
- Generates verifiable inclusion proofs AND append-only consistency proofs (including explicit
  empty-tree semantics).
- Signed `CheckpointV1` COSE_Sign1 under ProofCam's service signing key with stable `log_id`
  and monotonic `checkpoint_seq`.
- OpenTimestamps (.ots) binary parser strictly distinguishes proof parsing (`calendar_pending`,
  `proof_available`, `development_fixture`) from independent Bitcoin chain confirmation
  (`bitcoin_verified` is NEVER returned without independent Bitcoin header/chain verification).
- Exports hardened `.proofcam` ZIP archival bundles (`manifest.json`, signed COSE objects,
  `verification-policy.json`, `README.txt`, and HTML-escaped `CAPTURE_PROVENANCE_REPORT.html`
  generated directly from validated signed records — never trusting unsigned caller strings).
"""

from __future__ import annotations

import hashlib
import html
import json
import sys
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cbor2
from cryptography.hazmat.primitives.asymmetric import ec

from protocol.crypto_ref import cbor_canonical, cose_sign1_es256, cose_verify1_es256

OTS_HEADER_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
OTS_MAJOR_VERSION = b"\x01"
OTS_OP_SHA256 = b"\x08"
OTS_OP_SHA1_BYTE = 0x02
OTS_OP_RIPEMD160_BYTE = 0x03
OTS_OP_SHA256_BYTE = 0x08
OTS_OP_APPEND = 0xF0
OTS_OP_PREPEND = 0xF1
OTS_OP_REVERSE = 0xF2
OTS_OP_HEXLIFY = 0xF3
OTS_TAG_PENDING_ATTESTATION = bytes.fromhex("83dfe30d2ef90c8e")
OTS_TAG_BITCOIN_ATTESTATION = bytes.fromhex("0588960d73d71901")

# Separated OpenTimestamps parser resource budgets (Astra Round 96 §2.2)
MAX_OTS_PROOF_BYTES = 65536
MAX_OTS_AST_NODES = 512
MAX_OTS_AST_DEPTH = 128
MAX_OTS_OPERAND_BYTES = 1024
MAX_OTS_INTERMEDIATE_BYTES = 4096

TIMESTAMP_STATES = {
    "not_submitted",
    "submission_pending",
    "calendar_pending",
    "proof_available",
    "bitcoin_verified",
    "verification_unavailable",
    "invalid",
    "development_fixture",
}


def _leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


class AppendOnlyMerkleLog:
    """RFC 6962-compliant append-only Merkle transparency log with inclusion & consistency proofs."""

    def __init__(self, leaves: list[bytes] | None = None):
        # Each leaf is a 32-byte receipt_cose_sha256
        self.leaves: list[bytes] = list(leaves or [])

    def append(self, receipt_cose_sha256: bytes) -> int:
        if len(receipt_cose_sha256) != 32:
            raise ValueError("Leaf must be 32-byte SHA-256 digest")
        idx = len(self.leaves)
        self.leaves.append(receipt_cose_sha256)
        return idx

    @property
    def size(self) -> int:
        return len(self.leaves)

    def _mth(self, start: int, end: int) -> bytes:
        n = end - start
        if n == 0:
            return hashlib.sha256(b"").digest()
        if n == 1:
            return _leaf_hash(self.leaves[start])
        k = _largest_power_of_two_less_than(n)
        return _node_hash(self._mth(start, start + k), self._mth(start + k, end))

    def root(self, tree_size: int | None = None) -> bytes:
        n = self.size if tree_size is None else tree_size
        if n < 0 or n > self.size:
            raise ValueError("Invalid tree_size")
        return self._mth(0, n)

    def inclusion_proof(self, leaf_index: int, tree_size: int | None = None) -> list[bytes]:
        n = self.size if tree_size is None else tree_size
        if not (0 <= leaf_index < n <= self.size):
            raise ValueError("Invalid leaf_index / tree_size")
        return self._audit_path(leaf_index, 0, n)

    def _audit_path(self, m: int, start: int, end: int) -> list[bytes]:
        n = end - start
        if n <= 1:
            return []
        k = _largest_power_of_two_less_than(n)
        if m < k:
            return self._audit_path(m, start, start + k) + [self._mth(start + k, end)]
        return self._audit_path(m - k, start + k, end) + [self._mth(start, start + k)]

    def consistency_proof(self, first_size: int, second_size: int | None = None) -> list[bytes]:
        n = self.size if second_size is None else second_size
        if not (0 <= first_size <= n <= self.size):
            raise ValueError("Invalid consistency proof sizes")
        # Empty tree (size 0) is trivially consistent with any tree_size >= 0
        if first_size == 0 or first_size == n:
            return []
        return self._subproof(first_size, 0, n, True)

    def _subproof(self, m: int, start: int, end: int, b: bool) -> list[bytes]:
        n = end - start
        if m == n:
            return [] if b else [self._mth(start, end)]
        k = _largest_power_of_two_less_than(n)
        if m <= k:
            return self._subproof(m, start, start + k, b) + [self._mth(start + k, end)]
        return self._subproof(m - k, start + k, end, False) + [self._mth(start, start + k)]


def verify_inclusion_proof(
    leaf_data: bytes,
    leaf_index: int,
    tree_size: int,
    proof: list[bytes],
    expected_root: bytes,
) -> bool:
    """Independently verify an RFC 6962 Merkle inclusion proof."""
    if not (0 <= leaf_index < tree_size):
        return False
    fn = leaf_index
    sn = tree_size - 1
    r = _leaf_hash(leaf_data)
    for p in proof:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = _node_hash(p, r)
            while fn > 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == expected_root


def verify_consistency_proof(
    first_size: int,
    second_size: int,
    first_root: bytes,
    second_root: bytes,
    proof: list[bytes],
) -> bool:
    """Independently verify RFC 6962 append-only Merkle consistency proof (first_size -> second_size)."""
    if first_size < 0 or second_size < first_size:
        return False
    if first_size == 0:
        return first_root == hashlib.sha256(b"").digest() and len(proof) == 0
    if first_size == second_size:
        return first_root == second_root and len(proof) == 0
    if not proof:
        return False
    fn = first_size - 1
    sn = second_size - 1
    idx = 0
    if (first_size & (first_size - 1)) == 0:
        fr = first_root
        sr = first_root
    else:
        fr = proof[0]
        sr = proof[0]
        idx = 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1
    for p in proof[idx:]:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = _node_hash(p, fr)
            sr = _node_hash(p, sr)
            while fn > 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _node_hash(sr, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root


# --- OpenTimestamps (.ots) Binary Proof Format Helpers ---
def _encode_varuint(n: int) -> bytes:
    if n < 0:
        raise ValueError("varuint must be non-negative")
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _decode_varuint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("Truncated varuint in OTS proof")
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
        if shift > 63:
            raise ValueError("Oversized varuint in OTS proof")


def build_ots_pending_proof(root_sha256: bytes, calendar_url: str = "https://a.pool.opentimestamps.org") -> bytes:
    """Serialize a spec-compliant OpenTimestamps v1 pending calendar proof for a 32-byte Merkle root."""
    if len(root_sha256) != 32:
        raise ValueError("Expected 32-byte SHA-256 Merkle root")
    uri_bytes = calendar_url.encode("utf-8")
    payload = _encode_varuint(len(uri_bytes)) + uri_bytes
    return (
        OTS_HEADER_MAGIC
        + OTS_MAJOR_VERSION
        + OTS_OP_SHA256
        + root_sha256
        + b"\x00"
        + OTS_TAG_PENDING_ATTESTATION
        + _encode_varuint(len(payload))
        + payload
    )


def build_ots_simulated_bitcoin_fixture(root_sha256: bytes, simulated_block_height: int) -> bytes:
    """
    Serialize a DEVELOPMENT-ONLY OpenTimestamps-shaped fixture containing a synthetic Bitcoin
    block-height tag. This is NOT a real Bitcoin commitment and MUST NOT be presented as confirmed.
    """
    if len(root_sha256) != 32:
        raise ValueError("Expected 32-byte SHA-256 Merkle root")
    height_enc = _encode_varuint(simulated_block_height)
    return (
        OTS_HEADER_MAGIC
        + OTS_MAJOR_VERSION
        + OTS_OP_SHA256
        + root_sha256
        + b"\x00"
        + OTS_TAG_BITCOIN_ATTESTATION
        + _encode_varuint(len(height_enc))
        + height_enc
    )


@dataclass
class OTSAttestationNode:
    tag: bytes
    payload: bytes


@dataclass
class OTSOpNode:
    opcode: int
    arg: bytes
    children: list[Any]


@dataclass
class OTSProofTree:
    digest: bytes
    children: list[Any]


def _apply_ots_op(opcode: int, arg: bytes, msg: bytes) -> bytes:
    if opcode == OTS_OP_APPEND:
        nxt = msg + arg
    elif opcode == OTS_OP_PREPEND:
        nxt = arg + msg
    elif opcode == OTS_OP_REVERSE:
        nxt = msg[::-1]
    elif opcode == OTS_OP_HEXLIFY:
        nxt = msg.hex().encode("ascii")
    elif opcode == OTS_OP_SHA256_BYTE:
        nxt = hashlib.sha256(msg).digest()
    elif opcode == OTS_OP_SHA1_BYTE:
        nxt = hashlib.sha1(msg).digest()
    elif opcode == OTS_OP_RIPEMD160_BYTE:
        nxt = hashlib.new("ripemd160", msg).digest()
    else:
        raise ValueError(f"Unsupported opcode: 0x{opcode:02x}")
    if len(nxt) > MAX_OTS_INTERMEDIATE_BYTES:
        raise ValueError("OTS intermediate digest exceeded safety limit")
    return nxt


def _deserialize_ots_children(
    buf: bytes, pos: int, counter: list[int], depth: int = 0
) -> tuple[int, list[Any]]:
    """Deserialize an OpenTimestamps v1 branch list (`0xff` fork markers followed by final child)."""
    if depth > MAX_OTS_AST_DEPTH:
        raise ValueError("OTS proof nesting depth exceeded safety limit")
    children: list[Any] = []
    while True:
        if pos >= len(buf):
            raise ValueError("Truncated OpenTimestamps operation tree")
        tag = buf[pos]
        if tag == 0xFF:
            pos += 1
            pos, node = _deserialize_ots_single(buf, pos, counter, depth=depth)
            children.append(node)
            continue
        pos, node = _deserialize_ots_single(buf, pos, counter, depth=depth)
        children.append(node)
        return pos, children


def _deserialize_ots_single(
    buf: bytes, pos: int, counter: list[int], depth: int = 0
) -> tuple[int, Any]:
    if depth > MAX_OTS_AST_DEPTH:
        raise ValueError("OTS proof nesting depth exceeded safety limit")
    counter[0] += 1
    if counter[0] > MAX_OTS_AST_NODES:
        raise ValueError("OTS proof node count exceeded safety limit")
    if pos >= len(buf):
        raise ValueError("Truncated OpenTimestamps node")
    tag = buf[pos]
    pos += 1
    if tag == 0x00:
        if pos + 8 > len(buf):
            raise ValueError("Truncated OTS attestation tag")
        att_tag = buf[pos : pos + 8]
        pos += 8
        plen, pos = _decode_varuint(buf, pos)
        if plen > MAX_OTS_OPERAND_BYTES or pos + plen > len(buf):
            raise ValueError("Truncated or oversized OTS attestation payload")
        payload = buf[pos : pos + plen]
        pos += plen
        return pos, OTSAttestationNode(tag=att_tag, payload=payload)
    if tag in (OTS_OP_APPEND, OTS_OP_PREPEND):
        alen, pos = _decode_varuint(buf, pos)
        if alen > MAX_OTS_OPERAND_BYTES or pos + alen > len(buf):
            raise ValueError("Truncated or oversized OTS op operand")
        arg = buf[pos : pos + alen]
        pos += alen
        pos, children = _deserialize_ots_children(buf, pos, counter, depth=depth + 1)
        return pos, OTSOpNode(opcode=tag, arg=arg, children=children)
    if tag in (OTS_OP_SHA256_BYTE, OTS_OP_SHA1_BYTE, OTS_OP_RIPEMD160_BYTE, OTS_OP_REVERSE, OTS_OP_HEXLIFY):
        pos, children = _deserialize_ots_children(buf, pos, counter, depth=depth + 1)
        return pos, OTSOpNode(opcode=tag, arg=b"", children=children)
    raise ValueError(f"Unsupported OTS operation opcode: 0x{tag:02x}")


def _serialize_ots_children(children: list[Any]) -> bytes:
    if not children:
        raise ValueError("Cannot serialize empty OTS branch")
    out = bytearray()
    for i, ch in enumerate(children):
        if i < len(children) - 1:
            out.append(0xFF)
        if isinstance(ch, OTSAttestationNode):
            out.append(0x00)
            out.extend(ch.tag)
            out.extend(_encode_varuint(len(ch.payload)))
            out.extend(ch.payload)
        elif isinstance(ch, OTSOpNode):
            out.append(ch.opcode)
            if ch.opcode in (OTS_OP_APPEND, OTS_OP_PREPEND):
                out.extend(_encode_varuint(len(ch.arg)))
                out.extend(ch.arg)
            out.extend(_serialize_ots_children(ch.children))
        else:
            raise ValueError(f"Unknown OTS AST node: {type(ch)}")
    return bytes(out)


def deserialize_ots_proof(ots_bytes: bytes) -> OTSProofTree:
    """Strictly deserialize an OpenTimestamps v1 proof into a structured AST, rejecting trailing bytes."""
    if len(ots_bytes) > MAX_OTS_PROOF_BYTES:
        raise ValueError(f"OpenTimestamps proof exceeded {MAX_OTS_PROOF_BYTES}-byte safety limit")
    if not ots_bytes.startswith(OTS_HEADER_MAGIC + OTS_MAJOR_VERSION + OTS_OP_SHA256):
        raise ValueError("Invalid OpenTimestamps v1 SHA-256 header")
    off = len(OTS_HEADER_MAGIC) + 2
    if len(ots_bytes) < off + 32 + 1:
        raise ValueError("Truncated OpenTimestamps proof")
    digest = ots_bytes[off : off + 32]
    off += 32
    end_pos, children = _deserialize_ots_children(ots_bytes, off, [0], depth=0)
    if end_pos != len(ots_bytes):
        raise ValueError(f"Trailing garbage bytes in OpenTimestamps proof ({len(ots_bytes) - end_pos} extra bytes)")
    return OTSProofTree(digest=digest, children=children)


def serialize_ots_proof(tree: OTSProofTree) -> bytes:
    return OTS_HEADER_MAGIC + OTS_MAJOR_VERSION + OTS_OP_SHA256 + tree.digest + _serialize_ots_children(tree.children)


def _eval_ots_nodes(children: list[Any], msg: bytes, ops: int = 0) -> list[dict[str, Any]]:
    leaves: list[dict[str, Any]] = []
    for ch in children:
        if isinstance(ch, OTSAttestationNode):
            leaves.append({"tag": ch.tag, "payload": ch.payload, "commitment": msg, "ops_applied": ops})
        elif isinstance(ch, OTSOpNode):
            nxt = _apply_ots_op(ch.opcode, ch.arg, msg)
            leaves.extend(_eval_ots_nodes(ch.children, nxt, ops + 1))
    return leaves


def _decode_pending_calendar_url(payload: bytes) -> str | None:
    try:
        ulen, p2 = _decode_varuint(payload, 0)
        if p2 + ulen != len(payload):
            return None
        return payload[p2 : p2 + ulen].decode("utf-8")
    except Exception:
        return None


def upgrade_ots_proof_branch(
    ots_bytes: bytes,
    target_commitment: bytes,
    upgrade_suffix: bytes,
    *,
    target_calendar_url: str | None = None,
) -> tuple[bytes, bool]:
    """
    Branch-preserving structured OTS upgrade: replaces ONLY the specific pending calendar leaf
    matching `(target_commitment, target_calendar_url)`, keeping ALL sibling branches intact
    — even sibling pending calendars that share the exact same evaluated commitment!
    """
    if len(upgrade_suffix) > MAX_OTS_PROOF_BYTES:
        raise ValueError("OTS calendar upgrade response exceeded safety limit")
    tree = deserialize_ots_proof(ots_bytes)
    end_u, upgrade_children = _deserialize_ots_children(upgrade_suffix, 0, [0], depth=0)
    if end_u != len(upgrade_suffix):
        raise ValueError("Trailing bytes in OTS calendar upgrade response")

    norm_target_cal = target_calendar_url.rstrip("/") if target_calendar_url else None
    replaced = [False]

    def _rewrite(children: list[Any], msg: bytes) -> list[Any]:
        new_children: list[Any] = []
        for ch in children:
            if isinstance(ch, OTSAttestationNode):
                if ch.tag == OTS_TAG_PENDING_ATTESTATION and msg == target_commitment and not replaced[0]:
                    leaf_uri = _decode_pending_calendar_url(ch.payload)
                    uri_matches = (
                        norm_target_cal is None
                        or (leaf_uri is not None and leaf_uri.rstrip("/") == norm_target_cal)
                    )
                    if uri_matches:
                        new_children.extend(upgrade_children)
                        replaced[0] = True
                        continue
                new_children.append(ch)
            elif isinstance(ch, OTSOpNode):
                nxt = _apply_ots_op(ch.opcode, ch.arg, msg)
                new_children.append(OTSOpNode(opcode=ch.opcode, arg=ch.arg, children=_rewrite(ch.children, nxt)))
        return new_children

    upgraded_tree = OTSProofTree(digest=tree.digest, children=_rewrite(tree.children, tree.digest))
    serialized = serialize_ots_proof(upgraded_tree)
    if len(serialized) > MAX_OTS_PROOF_BYTES:
        raise ValueError(f"Combined OTS proof exceeded {MAX_OTS_PROOF_BYTES}-byte safety limit")
    # Re-parse to guarantee structural integrity before returning!
    deserialize_ots_proof(serialized)
    return serialized, replaced[0]


def parse_ots_proof(ots_bytes: bytes, *, is_development_fixture: bool = False) -> dict[str, Any]:
    """
    Strictly parse & evaluate an OpenTimestamps v1 binary proof AST (rejecting trailing bytes).
    Returns all pending and Bitcoin attestation leaves, preserving multi-branch forks.
    """
    tree = deserialize_ots_proof(ots_bytes)
    leaves = _eval_ots_nodes(tree.children, tree.digest, ops=0)
    if not leaves:
        raise ValueError("OpenTimestamps proof contained no attestations")

    btc_leaves = [lf for lf in leaves if lf["tag"] == OTS_TAG_BITCOIN_ATTESTATION]
    pend_leaves = [lf for lf in leaves if lf["tag"] == OTS_TAG_PENDING_ATTESTATION]

    pending_calendars: list[dict[str, Any]] = []
    for lf in pend_leaves:
        ulen, p2 = _decode_varuint(lf["payload"], 0)
        uri = lf["payload"][p2 : p2 + ulen].decode("utf-8", errors="replace")
        pending_calendars.append({"calendar_url": uri, "commitment_hex": lf["commitment"].hex(), "ops_applied": lf["ops_applied"]})

    if btc_leaves:
        lf = btc_leaves[0]
        height, end_h = _decode_varuint(lf["payload"], 0)
        if end_h != len(lf["payload"]) or height <= 0:
            raise ValueError("Malformed Bitcoin attestation block height payload")
        if len(lf["commitment"]) != 32:
            raise ValueError(
                f"Invalid Bitcoin attestation commitment length ({len(lf['commitment'])} bytes; expected 32)"
            )
        return {
            "status": "development_fixture" if is_development_fixture else "proof_available",
            "parsed_attestation_type": "simulated_bitcoin_attestation" if is_development_fixture else "unverified_bitcoin_attestation_claim",
            "verified_on_chain": False,
            "digest_hex": tree.digest.hex(),
            "evaluated_commitment_hex": lf["commitment"].hex(),
            "operations_evaluated": lf["ops_applied"],
            "claimed_bitcoin_block_height": height,
            "attestation_count": len(leaves),
            "pending_calendars": pending_calendars,
            "note": (
                "Simulated development fixture only — NOT anchored in Bitcoin."
                if is_development_fixture
                else "Multi-op OTS proof parsed & structurally validated; independent Bitcoin block-header verification required."
            ),
        }

    if pend_leaves:
        first = pending_calendars[0]
        return {
            "status": "development_fixture" if is_development_fixture else "calendar_pending",
            "parsed_attestation_type": "pending_calendar",
            "verified_on_chain": False,
            "digest_hex": tree.digest.hex(),
            "evaluated_commitment_hex": first["commitment_hex"],
            "operations_evaluated": first["ops_applied"],
            "calendar_url": first["calendar_url"],
            "attestation_count": len(leaves),
            "pending_calendars": pending_calendars,
            "note": "Pending OpenTimestamps calendar submission; not yet Bitcoin-verified.",
        }

    raise ValueError(f"Unknown OTS attestation tag: {leaves[0]['tag'].hex()}")


def sign_checkpoint_v1(
    tree_size: int,
    root_hash: bytes,
    service_priv: ec.EllipticCurvePrivateKey,
    service_kid: bytes,
    checkpoint_id: int = 1,
    log_id: str = "proofcam-log-dev-v1",
) -> bytes:
    if len(root_hash) != 32:
        raise ValueError("root_hash must be 32 bytes")
    if tree_size < 0:
        raise ValueError("tree_size must be non-negative")
    cp = {
        "v": 1,
        "log_id": log_id,
        "checkpoint_id": checkpoint_id,
        "checkpoint_seq": checkpoint_id,
        "tree_size": tree_size,
        "merkle_root_sha256": root_hash,
        "issued_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "service_signing_key_id": service_kid,
    }
    return cose_sign1_es256(cbor_canonical(cp), service_priv, service_kid)


def _extract_cose_payload(cose_bytes: bytes, pubkey: ec.EllipticCurvePublicKey | None = None) -> dict[str, Any]:
    if pubkey is not None:
        raw, _ = cose_verify1_es256(cose_bytes, pubkey)
        return cbor2.loads(raw)
    tag = cbor2.loads(cose_bytes)
    if not isinstance(tag, cbor2.CBORTag) or tag.tag != 18:
        raise ValueError("Expected COSE_Sign1 tag 18")
    return cbor2.loads(tag.value[2])


def export_proofcam_bundle(
    out_zip: Path,
    *,
    receipt_cose: bytes,
    acceptance_cose: bytes,
    creator_binding_cose: bytes,
    checkpoint_cose: bytes,
    leaf_index: int,
    tree_size: int,
    inclusion_proof: list[bytes],
    service_pub: ec.EllipticCurvePublicKey,
    ots_bytes: bytes | None = None,
    is_development_fixture: bool | None = None,
) -> Path:
    """
    Write a hardened self-contained `.proofcam` archival ZIP bundle + Capture Provenance Report.
    Always validates the signed COSE records against `service_pub` before generating the report.
    Supports `ots_bytes=None` so creators can archive registration evidence before OTS submission.
    """
    if service_pub is None:
        raise ValueError("service_pub is required to verify signed COSE records before archive export")
    binding = _extract_cose_payload(creator_binding_cose, service_pub)
    acceptance = _extract_cose_payload(acceptance_cose, service_pub)
    checkpoint = _extract_cose_payload(checkpoint_cose, service_pub)

    creator_handle = str(binding.get("verified_handle", "unknown"))
    display_name = str(binding.get("display_name", ""))
    registered_at = str(acceptance.get("registered_at", "unknown"))
    att_env = str(acceptance.get("attestation_environment", "unknown"))
    is_test = bool(binding.get("is_test_fixture", False))
    dev_fixture = is_test if is_development_fixture is None else bool(is_development_fixture)

    receipt_sha = hashlib.sha256(receipt_cose).digest()
    if acceptance.get("receipt_cose_sha256") != receipt_sha:
        raise ValueError("Refusing to export bundle: acceptance receipt_cose_sha256 mismatch")
    if acceptance.get("creator_binding_id") != binding.get("binding_id"):
        raise ValueError("Refusing to export bundle: acceptance creator_binding_id mismatch")
    if not verify_inclusion_proof(receipt_sha, leaf_index, tree_size, inclusion_proof, checkpoint["merkle_root_sha256"]):
        raise ValueError("Refusing to export bundle: Merkle inclusion proof does not match checkpoint root")

    inclusion_cbor = cbor_canonical({
        "v": 1,
        "log_id": checkpoint.get("log_id", "proofcam-log-dev-v1"),
        "leaf_index": leaf_index,
        "tree_size": tree_size,
        "receipt_cose_sha256": receipt_sha,
        "audit_path": inclusion_proof,
    })
    if ots_bytes is None:
        ots_info = {
            "status": "not_submitted",
            "parsed_attestation_type": "none",
            "verified_on_chain": False,
            "digest_hex": checkpoint["merkle_root_sha256"].hex(),
            "note": "No OpenTimestamps proof included yet (registration bundle downloaded prior to external timestamping).",
        }
    else:
        ots_info = parse_ots_proof(ots_bytes, is_development_fixture=dev_fixture)
        if ots_info["digest_hex"] != checkpoint["merkle_root_sha256"].hex():
            raise ValueError("Refusing to export bundle: OTS digest does not match checkpoint merkle_root_sha256")

    manifest = {
        "schema": "proofcam-archive-manifest-v1",
        "bundle_format": "proofcam-archive-v1",
        "is_development_fixture": dev_fixture,
        "required_entries": [
            "manifest.json",
            "receipt.cose",
            "acceptance.cose",
            "creator-binding.cose",
            "checkpoint.cose",
            "inclusion-proof.cbor",
            "verification-policy.json",
        ],
        "optional_entries": [
            "timestamp.ots",
        ],
        "informational_entries": [
            "CAPTURE_PROVENANCE_REPORT.html",
            "README.txt",
        ],
        "summary_non_authoritative": {
            "creator_handle": creator_handle,
            "registered_at": registered_at,
            "attestation_environment": att_env,
            "receipt_cose_sha256": receipt_sha.hex(),
            "log_id": checkpoint.get("log_id", "proofcam-log-dev-v1"),
            "checkpoint_seq": checkpoint.get("checkpoint_seq", checkpoint.get("checkpoint_id")),
            "merkle_leaf_index": leaf_index,
            "merkle_tree_size": tree_size,
            "timestamp": ots_info,
        },
    }

    policy = {
        "schema": "proofcam-verification-policy-v1",
        "trust_anchor_rule": "Verify creator-binding.cose, acceptance.cose, and checkpoint.cose against a pinned ProofCam service root key.",
        "informational_exclusion_rule": "manifest.json summaries, README.txt, and CAPTURE_PROVENANCE_REPORT.html are strictly non-authoritative and MUST NOT be used for trust decisions.",
        "bitcoin_verification_rule": "timestamp.ots establishes Bitcoin anchoring ONLY after independent verification against trusted Bitcoin block headers.",
    }

    banner_html = ""
    if dev_fixture:
        banner_html = (
            '<div class="warn"><strong>DEVELOPMENT / TEST FIXTURE:</strong> '
            "This bundle was generated with a development trust root and/or simulated timestamp fixture. "
            "It does NOT represent a production creator capture or confirmed Bitcoin timestamp.</div>"
        )

    esc = html.escape
    report_html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>ProofCam Capture Provenance Report</title>
<style>body{{font-family:system-ui,sans-serif;max-width:780px;margin:40px auto;padding:0 20px;color:#111;line-height:1.55}}
.box{{border:2px solid #111;padding:24px;border-radius:8px}}
.warn{{background:#fef3c7;border:1px solid #d97706;color:#78350f;padding:12px 14px;border-radius:6px;margin-bottom:16px}}
code{{background:#f3f4f6;padding:2px 6px;border-radius:4px;word-break:break-all}}
h1{{margin-top:0;font-size:22px}} table{{width:100%;border-collapse:collapse;margin-top:16px}}
td{{padding:8px;border-bottom:1px solid #ddd;vertical-align:top}} td:first-child{{font-weight:700;width:230px}}
.scope{{margin-top:18px;padding:12px 14px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:6px;font-size:13px;color:#374151}}</style></head>
<body><div class="box">
{banner_html}
<h1>ProofCam Capture Provenance Report</h1>
<p>This informational summary accompanies the cryptographically signed records inside this
<code>.proofcam</code> archive. Trust decisions MUST be made by independently verifying the signed
COSE, Merkle, and timestamp artifacts rather than relying on this HTML document.</p>
<table>
<tr><td>Creator Handle (from Binding)</td><td><code>{esc(creator_handle)}</code>{f" ({esc(display_name)})" if display_name else ""}</td></tr>
<tr><td>Service Registration Time</td><td><code>{esc(registered_at)}</code></td></tr>
<tr><td>Capture Attestation Mode</td><td><code>{esc(att_env)}</code></td></tr>
<tr><td>Receipt COSE SHA-256</td><td><code>{esc(receipt_sha.hex())}</code></td></tr>
<tr><td>Merkle Transparency Log</td><td><code>{esc(str(checkpoint.get('log_id', 'unknown')))}</code> · Leaf <code>#{leaf_index}</code> of Tree Size <code>{tree_size}</code></td></tr>
<tr><td>Merkle Root Committed</td><td><code>{esc(ots_info['digest_hex'])}</code></td></tr>
<tr><td>Timestamp Status</td><td><code>{esc(ots_info['status'])}</code> — {esc(ots_info['note'])}</td></tr>
</table>
<div class="scope">
<strong>Scope &amp; Legal Limits:</strong> A verified capture provenance bundle supports an account of
which registered device key signed a specific receipt and when the service logged that commitment.
It does <em>not</em> by itself establish copyright ownership, authorship of every depicted element,
exclusive licensing rights, lack of permission by another distributor, or consent of any person depicted.
</div>
<p style="margin-top:16px;font-size:13px;color:#444"><strong>Offline Verification:</strong> Pipe the
128-bit capability secret via stdin or <code>PROOFCAM_SECRET_HEX</code>:<br>
<code>python3 tools/verify_bundle.py &lt;bundle.proofcam&gt; &lt;photo.jpg&gt; --secret-stdin</code></p>
</div></body></html>
"""

    readme_txt = (
        "ProofCam Self-Contained Capture Archive (proofcam-archive-v1)\n"
        "=============================================================\n\n"
        "Authoritative signed artifacts:\n"
        "  - receipt.cose         : Creator device ES256 COSE_Sign1 capture receipt\n"
        "  - acceptance.cose      : Service registration & attestation acceptance record\n"
        "  - creator-binding.cose : Service binding from creator identity to device key\n"
        "  - checkpoint.cose      : Signed append-only Merkle transparency log checkpoint\n"
        "  - inclusion-proof.cbor : RFC 6962 inclusion proof linking receipt to checkpoint\n"
        "  - timestamp.ots        : OpenTimestamps v1 proof for the checkpoint Merkle root\n\n"
        "Non-authoritative informational files:\n"
        "  - manifest.json, verification-policy.json, CAPTURE_PROVENANCE_REPORT.html, README.txt\n\n"
        "Verify offline without contacting ProofCam servers:\n"
        "  printf '%s' \"$CAPABILITY_HEX\" | python3 tools/verify_bundle.py capture.proofcam photo.jpg --secret-stdin\n"
    )

    out_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2) + "\n")
        zf.writestr("receipt.cose", receipt_cose)
        zf.writestr("acceptance.cose", acceptance_cose)
        zf.writestr("creator-binding.cose", creator_binding_cose)
        zf.writestr("checkpoint.cose", checkpoint_cose)
        zf.writestr("inclusion-proof.cbor", inclusion_cbor)
        if ots_bytes is not None:
            zf.writestr("timestamp.ots", ots_bytes)
        zf.writestr("verification-policy.json", json.dumps(policy, indent=2) + "\n")
        zf.writestr("CAPTURE_PROVENANCE_REPORT.html", report_html)
        zf.writestr("README.txt", readme_txt)
    return out_zip
