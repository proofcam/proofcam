#!/usr/bin/env python3
"""
ProofCam Standalone Offline Bundle Verifier (`tools/verify_bundle.py`).

Independently verifies a self-contained `.proofcam` archival ZIP bundle + photograph
100% OFFLINE — without contacting ProofCam servers!

Round 6 P0 Hardening:
- Bounded ZIP archive validation (total uncompressed size, per-entry size, no duplicate names).
- Strict checkpoint & inclusion semantics validation (version, log_id, key_id, tree_size, timing).
- Honest timestamp status reporting (NEVER reports `bitcoin_verified` offline without trusted chain verification).
- Separate structured `evidence_verdicts` across every independent verification axis.
- Supports `--secret-stdin` and `PROOFCAM_SECRET_HEX` env var so secrets avoid shell history.
- Non-authoritative files (`manifest.json`, HTML report, README) are strictly excluded from trust decisions.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cbor2
from PIL import Image

from backend.merkle_ots import parse_ots_proof, verify_inclusion_proof
from backend.server import sec1_to_pubkey
from benchmarks.matching.multiscale_v2 import (
    MultiscaleDescriptorV2,
    evaluate_candidate_image_v2,
)
from benchmarks.watermark.tile_sync_wm import decode_tile_watermark_detailed
from protocol.crypto_ref import (
    cose_verify1_es256,
    decrypt_private_evidence,
    derive_capability_keys,
    validate_acceptance_v1,
    validate_creator_binding_v1,
    validate_receipt_schema,
)

MAX_BUNDLE_UNCOMPRESSED_BYTES = 4 * 1024 * 1024  # 4 MiB total cap
MAX_BUNDLE_COMPRESSED_BYTES = 2 * 1024 * 1024    # 2 MiB compressed archive cap
MAX_ENTRY_BYTES = 1 * 1024 * 1024                # 1 MiB per entry cap
MAX_ARCHIVE_ENTRIES = 32
REQUIRED_TRUST_ENTRIES = (
    "receipt.cose",
    "acceptance.cose",
    "creator-binding.cose",
    "checkpoint.cose",
    "inclusion-proof.cbor",
)
OPTIONAL_TRUST_ENTRIES = ("timestamp.ots",)

# Pinned Dev/Fixture Trust Root (matches verifier/trust.js)
PINNED_ROOTS = {
    "55555555666677778888999999999999": {
        "label": "ProofCam Dev/Fixture Root Key #1",
        "is_test_root": True,
        "pubkey_sec1": bytes.fromhex(
            "04e45054eb5b1abd976650f7f395bf51d0d8dd193e0174e7a14a1c8c127fbdf2dbaefe3293b0445f3f92bf8e108202e009415c899499620c71b7f6df9021132c9c"
        ),
    }
}


def _peek_kid(cose_bytes: bytes) -> str:
    obj = cbor2.loads(cose_bytes)
    prot = cbor2.loads(obj.value[0])
    return prot[4].hex()


def _read_bounded_archive(bundle_path: Path) -> dict[str, bytes | None]:
    if bundle_path.stat().st_size > MAX_BUNDLE_COMPRESSED_BYTES:
        raise ValueError("ZIP archive compressed size exceeds safety limit")
    with zipfile.ZipFile(bundle_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_ENTRIES:
            raise ValueError(f"ZIP archive entry count exceeds limit ({len(infos)} > {MAX_ARCHIVE_ENTRIES})")
        seen: set[str] = set()
        total_uncompressed = 0
        for info in infos:
            if info.filename in seen:
                raise ValueError(f"Duplicate ZIP entry rejected: {info.filename}")
            seen.add(info.filename)
            if info.file_size > MAX_ENTRY_BYTES:
                raise ValueError(f"ZIP entry exceeds safety limit: {info.filename} ({info.file_size} B)")
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_BUNDLE_UNCOMPRESSED_BYTES:
                raise ValueError("ZIP archive uncompressed size exceeds safety limit")

        for req in REQUIRED_TRUST_ENTRIES:
            if req not in seen:
                raise ValueError(f"Missing required archive entry: {req}")

        out: dict[str, bytes | None] = {}
        for req in REQUIRED_TRUST_ENTRIES:
            data = zf.read(req)
            if len(data) > MAX_ENTRY_BYTES:
                raise ValueError(f"Decompressed entry exceeded safety limit: {req}")
            out[req] = data
        for opt in OPTIONAL_TRUST_ENTRIES:
            if opt in seen:
                data = zf.read(opt)
                if len(data) > MAX_ENTRY_BYTES:
                    raise ValueError(f"Decompressed entry exceeded safety limit: {opt}")
                out[opt] = data
            else:
                out[opt] = None
        return out


def _validate_checkpoint_and_inclusion(
    cp: dict,
    cp_kid: bytes,
    inc: dict,
    receipt_sha: bytes,
    reg_dt: datetime,
) -> None:
    if cp.get("v") != 1:
        raise ValueError(f"Unsupported checkpoint version: {cp.get('v')}")
    if cp.get("service_signing_key_id") != cp_kid:
        raise ValueError("Checkpoint service_signing_key_id does not match COSE protected kid")
    if not isinstance(cp.get("log_id"), str) or not cp["log_id"]:
        raise ValueError("Checkpoint missing non-empty log_id")
    root_hash = cp.get("merkle_root_sha256")
    if not isinstance(root_hash, bytes) or len(root_hash) != 32:
        raise ValueError("Checkpoint merkle_root_sha256 must be 32 bytes")
    cp_tree_size = cp.get("tree_size")
    if type(cp_tree_size) is not int or cp_tree_size <= 0:
        raise ValueError("Checkpoint tree_size must be a positive integer")
    cp_issued = datetime.fromisoformat(str(cp["issued_at"]).replace("Z", "+00:00"))
    if cp_issued < (reg_dt - timedelta(seconds=5)):
        raise ValueError("Checkpoint issued_at predates receipt registration_at")

    if inc.get("v") != 1:
        raise ValueError(f"Unsupported inclusion proof version: {inc.get('v')}")
    if inc.get("log_id") is not None and inc.get("log_id") != cp["log_id"]:
        raise ValueError("Inclusion proof log_id does not match signed checkpoint log_id")
    if inc.get("tree_size") != cp_tree_size:
        raise ValueError("Inclusion proof tree_size does not match signed checkpoint tree_size")
    if inc.get("receipt_cose_sha256") != receipt_sha:
        raise ValueError("Inclusion proof leaf does not match receipt_cose_sha256")

    audit_path = inc.get("audit_path")
    if not isinstance(audit_path, list) or not all(isinstance(h, bytes) and len(h) == 32 for h in audit_path):
        raise ValueError("Inclusion proof audit_path must be a list of 32-byte digests")

    if not verify_inclusion_proof(
        receipt_sha,
        int(inc["leaf_index"]),
        cp_tree_size,
        audit_path,
        root_hash,
    ):
        raise ValueError("RFC 6962 Merkle inclusion proof verification FAILED")


def verify_bundle_offline(bundle_path: Path, photo_path: Path, secret_hex: str) -> dict:
    secret = bytes.fromhex(secret_hex.strip())
    lookup_id, enc_key = derive_capability_keys(secret)

    entries = _read_bounded_archive(bundle_path)
    receipt_cose = entries["receipt.cose"]
    acceptance_cose = entries["acceptance.cose"]
    binding_cose = entries["creator-binding.cose"]
    checkpoint_cose = entries["checkpoint.cose"]
    inclusion_cbor = entries["inclusion-proof.cbor"]
    ots_bytes = entries["timestamp.ots"]

    # 1. Verify CreatorBindingV1 against pinned service root
    bkid = _peek_kid(binding_cose)
    if bkid not in PINNED_ROOTS:
        raise ValueError(f"Untrusted service root key: {bkid}")
    root_entry = PINNED_ROOTS[bkid]
    root_pub = sec1_to_pubkey(root_entry["pubkey_sec1"])

    b_payload, b_kid_bytes = cose_verify1_es256(binding_cose, root_pub)
    binding = cbor2.loads(b_payload)
    validate_creator_binding_v1(binding, b_kid_bytes)

    # 2. Verify AcceptanceV1 against pinned service root
    a_payload, a_kid_bytes = cose_verify1_es256(acceptance_cose, root_pub)
    acceptance = cbor2.loads(a_payload)
    validate_acceptance_v1(acceptance, receipt_cose, a_kid_bytes)
    if acceptance["creator_binding_id"] != binding["binding_id"]:
        raise ValueError("AcceptanceV1 binding_id mismatch")

    reg_dt = datetime.fromisoformat(acceptance["registered_at"].replace("Z", "+00:00"))
    iss_dt = datetime.fromisoformat(binding["issued_at"].replace("Z", "+00:00"))
    val_dt = datetime.fromisoformat(binding["valid_until"].replace("Z", "+00:00"))
    if not (iss_dt <= reg_dt <= val_dt):
        raise ValueError("CreatorBindingV1 was not valid at registration time")

    # 3. Verify ReceiptV1 under bound device key
    dev_pub = sec1_to_pubkey(binding["device_pubkey_sec1"])
    r_payload, r_kid_bytes = cose_verify1_es256(receipt_cose, dev_pub)
    receipt = cbor2.loads(r_payload)
    validate_receipt_schema(receipt, lookup_id, r_kid_bytes, binding["creator_id"])

    # 4. Verify CheckpointV1 + RFC 6962 Merkle Inclusion Proof (strict semantic checks)
    cp_payload, cp_kid_bytes = cose_verify1_es256(checkpoint_cose, root_pub)
    cp = cbor2.loads(cp_payload)
    inc = cbor2.loads(inclusion_cbor)
    receipt_sha = hashlib.sha256(receipt_cose).digest()
    _validate_checkpoint_and_inclusion(cp, cp_kid_bytes, inc, receipt_sha, reg_dt)

    # 5. Parse OpenTimestamps proof if present (pre-timestamp archives are valid with `not_submitted`)
    is_dev_fixture = bool(root_entry["is_test_root"] or binding.get("is_test_fixture", False))
    if ots_bytes is None:
        ots_info = {
            "status": "not_submitted",
            "parsed_attestation_type": "none",
            "verified_on_chain": False,
            "digest_hex": cp["merkle_root_sha256"].hex(),
            "note": "No OpenTimestamps proof included yet (registration bundle downloaded prior to external timestamping).",
        }
    else:
        ots_info = parse_ots_proof(ots_bytes, is_development_fixture=is_dev_fixture)
        if ots_info["digest_hex"] != cp["merkle_root_sha256"].hex():
            raise ValueError("OpenTimestamps digest does not match signed Merkle checkpoint root")

    # 6. Decrypt PrivateEvidencePayload & compare against local photo (discovery-independent + crop/letterbox aware!)
    ev = decrypt_private_evidence(
        receipt["evidence"]["nonce"],
        receipt["evidence"]["ciphertext"],
        enc_key,
        lookup_id,
        binding["creator_id"],
        r_kid_bytes,
    )
    photo_bytes = photo_path.read_bytes()
    photo_sha = hashlib.sha256(photo_bytes).digest()
    if photo_sha == ev["final_sha256"]:
        verdict = "green_exact_file_verified"
        file_integrity_label = "Exact match"
        visual_detail = None
    else:
        vis_obj = ev.get("visual_descriptor", {})
        if vis_obj.get("alg") not in ("proofcam-msgrid-v2.2", "proofcam-msgrid-v2"):
            raise ValueError(f"Unsupported visual descriptor alg: {vis_obj.get('alg')}")
        ref_desc = MultiscaleDescriptorV2.from_bytes(vis_obj["bytes"])
        crop_refs_raw = ev.get("crop_refs") if isinstance(ev.get("crop_refs"), dict) else None
        Image.MAX_IMAGE_PIXELS = 24_000_000
        with Image.open(photo_path) as raw_img:
            if raw_img.width > 6000 or raw_img.height > 6000 or (raw_img.width * raw_img.height) > 24_000_000:
                raise ValueError(f"Photo dimensions ({raw_img.width}x{raw_img.height}) exceed 6000px / 24 MP safety limit")
            img = raw_img.convert("RGB")

        # Run local watermark geometry analysis for consistent verdicts with browser discovery
        wm_res = decode_tile_watermark_detailed(img)
        if wm_res.valid and wm_res.payload != secret:
            verdict = "amber_association_conflict"
            file_integrity_label = "Changed since signing (origin identifier conflict)"
            visual_detail = {
                "conflict": "Embedded watermark capability differs from supplied capability secret",
            }
        else:
            m_ev = evaluate_candidate_image_v2(
                img=img,
                ref=ref_desc,
                orig_width=ev.get("width"),
                orig_height=ev.get("height"),
                crop_refs=crop_refs_raw,
                wm_period_px=wm_res.matched_period_px if wm_res.valid else None,
            )
            verdict = m_ev.verdict
            file_integrity_label = "Changed since signing"
            visual_detail = {
                "tile_mean": m_ev.tile_mean,
                "top2_tile_mean": m_ev.top2_tile_mean,
                "divergent_tiles": m_ev.divergent_tiles,
                "framing_mode": m_ev.framing_mode,
                "content_fraction_of_candidate": m_ev.content_fraction_of_candidate,
                "estimated_source_coverage": m_ev.estimated_source_coverage,
                "registration_confidence": m_ev.registration_confidence,
            }

    att_env = str(acceptance.get("attestation_environment", "unknown"))
    evidence_verdicts = {
        "file_integrity": file_integrity_label,
        "creator_binding": (
            f"Verified at registration (DEV/TEST ROOT: {root_entry['label']})"
            if is_dev_fixture
            else f"Verified at registration ({root_entry['label']})"
        ),
        "capture_attestation": (
            "Development simulation" if att_env == "development_simulation" else att_env
        ),
        "merkle_inclusion": f"Verified (log={cp['log_id']}, leaf #{inc['leaf_index']} / size {cp['tree_size']})",
        "log_consistency": "Not independently checked offline",
        "bitcoin_timestamp": (
            "Development fixture (not anchored in Bitcoin)"
            if ots_info["status"] == "development_fixture"
            else f"{ots_info['status']} (independent Bitcoin verification required)"
        ),
        "current_key_status": "Offline / unavailable",
    }

    return {
        "verdict": verdict,
        "creator_handle": binding["verified_handle"],
        "registered_at": acceptance["registered_at"],
        "merkle_verified": True,
        "merkle_log_id": cp["log_id"],
        "merkle_leaf_index": inc["leaf_index"],
        "merkle_tree_size": inc["tree_size"],
        "opentimestamps": ots_info,
        "is_test_root": is_dev_fixture,
        "evidence_verdicts": evidence_verdicts,
        "visual_detail": visual_detail,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify a self-contained .proofcam archive offline")
    ap.add_argument("bundle", type=Path)
    ap.add_argument("photo", type=Path)
    ap.add_argument("--secret", default=None, help="128-bit capability hex (prefer --secret-stdin or PROOFCAM_SECRET_HEX)")
    ap.add_argument("--secret-stdin", action="store_true", help="Read 128-bit capability hex from stdin")
    args = ap.parse_args()

    secret_hex = args.secret
    if args.secret_stdin:
        secret_hex = sys.stdin.read().strip()
    elif not secret_hex:
        secret_hex = os.environ.get("PROOFCAM_SECRET_HEX", "").strip()
    if not secret_hex:
        ap.error("Provide capability secret via --secret-stdin, PROOFCAM_SECRET_HEX, or --secret")

    res = verify_bundle_offline(args.bundle, args.photo, secret_hex)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
