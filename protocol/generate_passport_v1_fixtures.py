#!/usr/bin/env python3
"""
Generate immutable signed ProofCam Passport V1 three-way **evidence-interoperability** fixtures
under `protocol/test-vectors/passport-v1/` (Milestones H29.2.6–H29.2.7).

- Generates ephemeral synthetic P-256 keys in memory (ZERO private keys ever written to disk!).
- Emits ONLY public fixture roots (`trust/fixture-public-roots.json`), signed Photo, Legacy-Photo
  (`proofcam-dct-norm512-v1` + `proofcam-msgrid-v2`), Video, and Exact-Expiration-Rejection
  `.proofcam.json` Passports, plus `expected-findings.json` so Python, WebCrypto, and Swift
  (Apple CryptoKit) independently verify identical historical cryptographic evidence offline!
  (Real rendered-media JPEG/MP4 pixel+digest interoperability is separately enforced end-to-end
  in `PublishingSetAndInteropTests.swift` + `scripts/verify_swift_interop_bundle.py`.)
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from backend.merkle_ots import (
    AppendOnlyMerkleLog,
    sign_checkpoint_v1,
    verify_inclusion_proof,
)
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
)
from protocol.portable_bundle_v1 import compute_portable_core_id, encode_portable_bundle
from protocol.video_v1 import VideoSegmentV1, compute_timeline_merkle_root

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "protocol" / "test-vectors" / "passport-v1"
LOG_ID = "proofcam-fixture-log-v1"


def _pub_sec1(priv: ec.EllipticCurvePrivateKey) -> bytes:
    return priv.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def _kid_from_pub(pub: bytes) -> bytes:
    return hashlib.sha256(pub).digest()[:16]


def _sign_witness_cosig(
    *,
    witness_priv: ec.EllipticCurvePrivateKey,
    checkpoint_cose: bytes,
    log_id: str,
    checkpoint_seq: int,
    tree_size: int,
    root_hash: bytes,
    log_key_id: bytes,
    cosigned_at: str,
) -> bytes:
    w_pub = _pub_sec1(witness_priv)
    w_kid = _kid_from_pub(w_pub)
    payload = cbor_canonical({
        "v": 1,
        "type": "proofcam.witness_cosignature.v1",
        "witness_key_id": w_kid,
        "witness_pubkey_sec1": w_pub,
        "log_id": log_id,
        "checkpoint_seq": checkpoint_seq,
        "tree_size": tree_size,
        "root_hash": root_hash,
        "log_key_id": log_key_id,
        "checkpoint_cose_sha256": hashlib.sha256(checkpoint_cose).digest(),
        "cosigned_at": cosigned_at,
    })
    return cose_sign1_es256(payload, witness_priv, w_kid)


def main() -> None:
    (OUT_DIR / "trust").mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "photo").mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "legacy-photo").mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "video").mkdir(parents=True, exist_ok=True)

    # Ephemeral synthetic keys (private keys discarded when script exits!)
    svc_priv_1 = ec.generate_private_key(ec.SECP256R1())
    svc_pub_1 = _pub_sec1(svc_priv_1)
    svc_kid_1 = _kid_from_pub(svc_pub_1)

    # Second rotated service key (tests root rotation: binding signed by key 1, acceptance/checkpoint signed by key 2!)
    svc_priv_2 = ec.generate_private_key(ec.SECP256R1())
    svc_pub_2 = _pub_sec1(svc_priv_2)
    svc_kid_2 = _kid_from_pub(svc_pub_2)

    dev_priv = ec.generate_private_key(ec.SECP256R1())
    dev_pub = _pub_sec1(dev_priv)
    dev_kid = _kid_from_pub(dev_pub)

    w1_priv = ec.generate_private_key(ec.SECP256R1())
    w1_pub = _pub_sec1(w1_priv)
    w1_kid = _kid_from_pub(w1_pub)

    w2_priv = ec.generate_private_key(ec.SECP256R1())
    w2_pub = _pub_sec1(w2_priv)
    w2_kid = _kid_from_pub(w2_pub)

    # Unrecognized third witness (valid signature, NOT in trustedWitnesses!)
    w3_priv = ec.generate_private_key(ec.SECP256R1())

    creator_id = bytes.fromhex("11223344556677889900aabbccddeeff")

    # ------------------------------------------------------------------
    # 1. Signed Photo Passport Fixture (TileWM v2.1 + crop_refs + visible_identity_v1 + 2 recognized + 1 unrecognized witness + OTS bytes)
    # ------------------------------------------------------------------
    photo_secret = bytes.fromhex("a1b2c3d4e5f60718293a4b5c6d7e8f90")
    photo_lookup_id, photo_enc_key = derive_capability_keys(photo_secret)
    photo_final_sha = hashlib.sha256(b"SYNTHETIC_PHOTO_EXPORT_JPEG_BYTES_H29").digest()
    photo_src_sha = hashlib.sha256(b"SYNTHETIC_PHOTO_SOURCE_CAPTURE_BYTES_H29").digest()
    photo_desc = bytes([(i * 13 + 7) & 0xFF for i in range(136)])
    crop_sq_desc = bytes([(i * 17 + 3) & 0xFF for i in range(136)])
    crop_ig_desc = bytes([(i * 19 + 5) & 0xFF for i in range(136)])

    photo_ev_map = {
        "media_type": "image/jpeg",
        "final_sha256": photo_final_sha,
        "source_capture_sha256": photo_src_sha,
        "width": 1200,
        "height": 1600,
        "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": photo_desc},
        "crop_refs": {
            "square_1x1": {
                "alg": "proofcam-msgrid-v2.2",
                "bytes": crop_sq_desc,
                "aspect": [1, 1],
                "visible_permille": 750,
            },
            "portrait_4x5": {
                "alg": "proofcam-msgrid-v2.2",
                "bytes": crop_ig_desc,
                "aspect": [4, 5],
                "visible_permille": 938,
            },
        },
        "visible_identity_v1": {
            "included_handle": True,
            "verified_handle": "@FixturePhotoCreator",
        },
    }
    p_nonce, p_ct = encrypt_private_evidence(
        photo_ev_map, photo_enc_key, photo_lookup_id, creator_id, dev_kid
    )
    photo_receipt_payload = cbor_canonical({
        "v": 1,
        "lookup_id": photo_lookup_id,
        "creator_id": creator_id,
        "device_key_id": dev_kid,
        "visibility": "private",
        "capture": {
            "source": "in_app_camera",
            "media_kind": "photo",
            "camera_mode": "rear_lidar",
            "depth_evidence": "consistentWith3DScene",
            "depth_policy_v": 2,
            "processing": {
                "policy": "basic_adjustments_v1",
                "operations": ["visible_watermark"],
                "generative_processing": False,
                "external_import": False,
            },
        },
        "watermark": {"scheme": "proofcam-tilewm-v2.1", "payload_bits": 128},
        "freshness": {
            "challenge_id": bytes.fromhex("00112233445566778899aabbccddeeff"),
            "captured_at_claimed": "2026-07-01T10:00:00Z",
        },
        "evidence": {"mode": "encrypted_v1", "nonce": p_nonce, "ciphertext": p_ct},
    })
    photo_receipt_cose = cose_sign1_es256(photo_receipt_payload, dev_priv, dev_kid)
    photo_receipt_sha = hashlib.sha256(photo_receipt_cose).digest()

    photo_binding_id = "binding-fixture-photo-001"
    photo_binding_cose = cose_sign1_es256(
        cbor_canonical({
            "v": 1,
            "binding_id": photo_binding_id,
            "creator_id": creator_id,
            "device_key_id": dev_kid,
            "device_pubkey_sec1": dev_pub,
            "verified_handle": "@FixturePhotoCreator",
            "display_name": "Fixture Photo Creator",
            "verified_official_links": ["https://proofcam.me/@fixturephotocreator"],
            "verification_method": "x_post_challenge",
            "issued_at": "2026-06-01T00:00:00Z",
            "valid_until": "2027-06-01T00:00:00Z",
            "is_test_fixture": True,
            "service_signing_key_id": svc_kid_1,
        }),
        svc_priv_1,
        svc_kid_1,
    )
    # Acceptance signed by rotated service key #2!
    photo_acceptance_cose = cose_sign1_es256(
        cbor_canonical({
            "v": 1,
            "receipt_cose_sha256": photo_receipt_sha,
            "registered_at": "2026-07-01T10:00:05Z",
            "creator_binding_id": photo_binding_id,
            "device_enrollment_id": "enroll-fixture-photo-001",
            "attestation_environment": "development_simulation",
            "attestation_policy_version": 1,
            "attestation_verified": True,
            "service_signing_key_id": svc_kid_2,
        }),
        svc_priv_2,
        svc_kid_2,
    )

    # 5-leaf RFC 6962 Merkle tree with photo_receipt_sha at leaf_index = 2
    leaves_photo = [
        hashlib.sha256(b"dummy-leaf-0").digest(),
        hashlib.sha256(b"dummy-leaf-1").digest(),
        photo_receipt_sha,
        hashlib.sha256(b"dummy-leaf-3").digest(),
        hashlib.sha256(b"dummy-leaf-4").digest(),
    ]
    photo_log = AppendOnlyMerkleLog(leaves_photo)
    photo_root = photo_log.root()
    photo_audit_path = photo_log.inclusion_proof(2)
    assert verify_inclusion_proof(photo_receipt_sha, 2, len(leaves_photo), photo_audit_path, photo_root)

    photo_cp_cose = sign_checkpoint_v1(
        tree_size=len(leaves_photo),
        root_hash=photo_root,
        service_priv=svc_priv_2,
        service_kid=svc_kid_2,
        checkpoint_id=42,
        log_id=LOG_ID,
    )
    photo_w1 = _sign_witness_cosig(
        witness_priv=w1_priv, checkpoint_cose=photo_cp_cose, log_id=LOG_ID,
        checkpoint_seq=42, tree_size=5, root_hash=photo_root, log_key_id=svc_kid_2,
        cosigned_at="2026-07-01T10:01:00Z",
    )
    photo_w2 = _sign_witness_cosig(
        witness_priv=w2_priv, checkpoint_cose=photo_cp_cose, log_id=LOG_ID,
        checkpoint_seq=42, tree_size=5, root_hash=photo_root, log_key_id=svc_kid_2,
        cosigned_at="2026-07-01T10:01:05Z",
    )
    photo_w3 = _sign_witness_cosig(
        witness_priv=w3_priv, checkpoint_cose=photo_cp_cose, log_id=LOG_ID,
        checkpoint_seq=42, tree_size=5, root_hash=photo_root, log_key_id=svc_kid_2,
        cosigned_at="2026-07-01T10:01:10Z",
    )

    photo_passport = encode_portable_bundle(
        secret=photo_secret,
        receipt_cose=photo_receipt_cose,
        acceptance_cose=photo_acceptance_cose,
        creator_binding_cose=photo_binding_cose,
        transparency_attachments=[{
            "checkpoint_cose": photo_cp_cose,
            "leaf_index": 2,
            "audit_path": photo_audit_path,
            # Deliberately include duplicate w1 to prove deduplication across all 3 languages!
            "witness_cosignatures": [photo_w1, photo_w1, photo_w2, photo_w3],
            "ots_proof": b"UNVERIFIED_OTS_BYTES_FOR_HONESTY_CHECK",
        }],
        purpose="portable",
    )
    photo_core_id = compute_portable_core_id(photo_receipt_cose, photo_acceptance_cose, photo_binding_cose)

    # ------------------------------------------------------------------
    # 2. Signed Video Passport Fixture (4s video + expired-today historical binding + 1 witness + no OTS)
    # ------------------------------------------------------------------
    video_secret = bytes.fromhex("102030405060708090a0b0c0d0e0f001")
    video_lookup_id, video_enc_key = derive_capability_keys(video_secret)
    video_final_sha = hashlib.sha256(b"SYNTHETIC_VIDEO_EXPORT_MP4_BYTES_H29").digest()
    video_seg_objs = [
        VideoSegmentV1(
            idx=idx,
            start_ms=idx * 1000,
            end_ms=(idx + 1) * 1000,
            anchor_ms=idx * 1000 + 500,
            visual_desc=bytes([(i * 11 + idx * 7) & 0xFF for i in range(136)]),
            depth_evidence="consistentWith3DScene",
        )
        for idx in range(4)
    ]
    video_segs = [s.to_cbor_map() for s in video_seg_objs]
    video_merkle_root = compute_timeline_merkle_root(video_seg_objs)

    video_ev_map = {
        "media_type": "video/mp4",
        "final_sha256": video_final_sha,
        "width": 1080,
        "height": 1920,
        "duration_ms": 4000,
        "nominal_fps": 30,
        "codec": "h264",
        "audio_present": True,
        "timeline_policy_v": 1,
        "segment_duration_ms": 1000,
        "segment_count": 4,
        "timeline_merkle_root": video_merkle_root,
        "depth_summary": {"policy_v": 2, "overall_depth_evidence": "consistentWith3DScene"},
        "segments": video_segs,
    }
    v_nonce, v_ct = encrypt_private_evidence(
        video_ev_map, video_enc_key, video_lookup_id, creator_id, dev_kid
    )
    video_receipt_payload = cbor_canonical({
        "v": 1,
        "lookup_id": video_lookup_id,
        "creator_id": creator_id,
        "device_key_id": dev_kid,
        "visibility": "private",
        "capture": {
            "source": "in_app_camera",
            "media_kind": "video",
            "video_policy_v": 1,
            "camera_mode": "rear_lidar",
            "depth_evidence": "consistentWith3DScene",
            "depth_policy_v": 2,
            "processing": {
                "policy": "camera_pipeline_only",
                "operations": [],
                "generative_processing": False,
                "external_import": False,
            },
        },
        "watermark": {"scheme": "proofcam-tilewm-v2.1-video", "payload_bits": 128},
        "freshness": {
            "challenge_id": bytes.fromhex("ffeeddccbbaa99887766554433221100"),
            "captured_at_claimed": "2026-05-15T12:00:00Z",
        },
        "evidence": {"mode": "encrypted_v1", "nonce": v_nonce, "ciphertext": v_ct},
    })
    video_receipt_cose = cose_sign1_es256(video_receipt_payload, dev_priv, dev_kid)
    video_receipt_sha = hashlib.sha256(video_receipt_cose).digest()

    # Historical binding that is ALREADY EXPIRED TODAY (valid_until 2026-06-01),
    # while registered_at (2026-05-15) was cleanly inside [issued_at, valid_until)!
    video_binding_id = "binding-fixture-video-historical-002"
    video_binding_cose = cose_sign1_es256(
        cbor_canonical({
            "v": 1,
            "binding_id": video_binding_id,
            "creator_id": creator_id,
            "device_key_id": dev_kid,
            "device_pubkey_sec1": dev_pub,
            "verified_handle": "@HistoricalVideoCreator",
            "display_name": "Historical Video Creator",
            "verified_official_links": ["https://proofcam.me/@historicalvideocreator"],
            "verification_method": "dns_txt",
            "issued_at": "2026-05-01T00:00:00Z",
            "valid_until": "2026-06-01T00:00:00Z",
            "is_test_fixture": True,
            "service_signing_key_id": svc_kid_1,
        }),
        svc_priv_1,
        svc_kid_1,
    )
    video_acceptance_cose = cose_sign1_es256(
        cbor_canonical({
            "v": 1,
            "receipt_cose_sha256": video_receipt_sha,
            "registered_at": "2026-05-15T12:00:04Z",
            "creator_binding_id": video_binding_id,
            "device_enrollment_id": "enroll-fixture-video-002",
            "attestation_environment": "development_simulation",
            "attestation_policy_version": 1,
            "attestation_verified": True,
            "service_signing_key_id": svc_kid_1,
        }),
        svc_priv_1,
        svc_kid_1,
    )

    leaves_video = [video_receipt_sha, hashlib.sha256(b"dummy-vid-1").digest(), hashlib.sha256(b"dummy-vid-2").digest()]
    video_log = AppendOnlyMerkleLog(leaves_video)
    video_root = video_log.root()
    video_audit_path = video_log.inclusion_proof(0)
    assert verify_inclusion_proof(video_receipt_sha, 0, len(leaves_video), video_audit_path, video_root)

    video_cp_cose = sign_checkpoint_v1(
        tree_size=len(leaves_video),
        root_hash=video_root,
        service_priv=svc_priv_1,
        service_kid=svc_kid_1,
        checkpoint_id=7,
        log_id=LOG_ID,
    )
    video_w1 = _sign_witness_cosig(
        witness_priv=w1_priv, checkpoint_cose=video_cp_cose, log_id=LOG_ID,
        checkpoint_seq=7, tree_size=3, root_hash=video_root, log_key_id=svc_kid_1,
        cosigned_at="2026-05-15T12:01:00Z",
    )

    video_passport = encode_portable_bundle(
        secret=video_secret,
        receipt_cose=video_receipt_cose,
        acceptance_cose=video_acceptance_cose,
        creator_binding_cose=video_binding_cose,
        transparency_attachments=[{
            "checkpoint_cose": video_cp_cose,
            "leaf_index": 0,
            "audit_path": video_audit_path,
            "witness_cosignatures": [video_w1],
            "ots_proof": b"",
        }],
        purpose="portable",
    )
    video_core_id = compute_portable_core_id(video_receipt_cose, video_acceptance_cose, video_binding_cose)

    # Write ONLY public fixture trust roots (ZERO private keys!)
    (OUT_DIR / "trust" / "fixture-public-roots.json").write_text(
        json.dumps(
            {
                "schema": "proofcam.fixture_trust_roots.v1",
                "environment": "development",
                "allowed_log_ids": [LOG_ID],
                "service_roots": {
                    svc_kid_1.hex(): {
                        "key_id_hex": svc_kid_1.hex(),
                        "label": "Synthetic Fixture Root #1",
                        "is_development_root": True,
                        "pubkey_sec1_hex": svc_pub_1.hex(),
                    },
                    svc_kid_2.hex(): {
                        "key_id_hex": svc_kid_2.hex(),
                        "label": "Synthetic Fixture Root #2 (Rotated)",
                        "is_development_root": True,
                        "pubkey_sec1_hex": svc_pub_2.hex(),
                    },
                },
                "trusted_witnesses": {
                    w1_kid.hex(): {
                        "witness_key_id_hex": w1_kid.hex(),
                        "label": "Synthetic Witness Alpha",
                        "pubkey_sec1_hex": w1_pub.hex(),
                    },
                    w2_kid.hex(): {
                        "witness_key_id_hex": w2_kid.hex(),
                        "label": "Synthetic Witness Beta",
                        "pubkey_sec1_hex": w2_pub.hex(),
                    },
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    (OUT_DIR / "photo" / "passport.proofcam.json").write_text(
        json.dumps(photo_passport, separators=(",", ":")) + "\n", encoding="utf-8"
    )
    (OUT_DIR / "photo" / "expected-findings.json").write_text(
        json.dumps(
            {
                "capability_secret_hex": photo_secret.hex(),
                "lookup_id_hex": photo_lookup_id.hex(),
                "core_id_hex": photo_core_id.hex(),
                "media_kind": "photo",
                "verified_handle": "@FixturePhotoCreator",
                "display_name": "Fixture Photo Creator",
                "final_sha256_hex": photo_final_sha.hex(),
                "width": 1200,
                "height": 1600,
                "crop_ref_count": 2,
                "device_trust": "historical_only",
                "timestamp": "unverified_attachment",
                "checkpoint_seq": 42,
                "tree_size": 5,
                "leaf_index": 2,
                "merkle_root_hex": photo_root.hex(),
                "valid_witness_signatures": 4,
                "distinct_witness_keys": 3,
                "recognized_witness_count": 2,
                "trusted_quorum_satisfied": True,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    (OUT_DIR / "video" / "passport.proofcam.json").write_text(
        json.dumps(video_passport, separators=(",", ":")) + "\n", encoding="utf-8"
    )
    (OUT_DIR / "video" / "expected-findings.json").write_text(
        json.dumps(
            {
                "capability_secret_hex": video_secret.hex(),
                "lookup_id_hex": video_lookup_id.hex(),
                "core_id_hex": video_core_id.hex(),
                "media_kind": "video",
                "verified_handle": "@HistoricalVideoCreator",
                "display_name": "Historical Video Creator",
                "final_sha256_hex": video_final_sha.hex(),
                "width": 1080,
                "height": 1920,
                "duration_ms": 4000,
                "segment_count": 4,
                "audio_present": True,
                "timeline_merkle_root_hex": video_merkle_root.hex(),
                "device_trust": "historical_only",
                "timestamp": "not_included",
                "checkpoint_seq": 7,
                "tree_size": 3,
                "leaf_index": 0,
                "merkle_root_hex": video_root.hex(),
                "valid_witness_signatures": 1,
                "distinct_witness_keys": 1,
                "recognized_witness_count": 1,
                "trusted_quorum_satisfied": False,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    # ------------------------------------------------------------------
    # 3. Signed Legacy Photo Passport Fixture (`proofcam-dct-norm512-v1` + `proofcam-msgrid-v2` + omitted `media_kind`)
    # ------------------------------------------------------------------
    legacy_secret = bytes.fromhex("5152535455565758595a5b5c5d5e5f60")
    legacy_lookup_id, legacy_enc_key = derive_capability_keys(legacy_secret)
    legacy_final_sha = hashlib.sha256(b"SYNTHETIC_LEGACY_PHOTO_JPEG_BYTES_H29").digest()
    legacy_ev_map = {
        "media_type": "image/jpeg",
        "final_sha256": legacy_final_sha,
        "width": 1024,
        "height": 768,
        "visual_descriptor": {"alg": "proofcam-msgrid-v2", "bytes": bytes([0x2A] * 136)},
    }
    l_nonce, l_ct = encrypt_private_evidence(
        legacy_ev_map, legacy_enc_key, legacy_lookup_id, creator_id, dev_kid
    )
    legacy_receipt_cose = cose_sign1_es256(
        cbor_canonical({
            "v": 1,
            "lookup_id": legacy_lookup_id,
            "creator_id": creator_id,
            "device_key_id": dev_kid,
            "visibility": "private",
            "capture": {
                "source": "in_app_camera",
                "camera_mode": "standard",
                "depth_evidence": "unavailable",
            },
            "watermark": {"scheme": "proofcam-dct-norm512-v1", "payload_bits": 128},
            "evidence": {"mode": "encrypted_v1", "nonce": l_nonce, "ciphertext": l_ct},
        }),
        dev_priv,
        dev_kid,
    )
    legacy_binding_id = "binding-fixture-legacy-photo-003"
    legacy_binding_cose = cose_sign1_es256(
        cbor_canonical({
            "v": 1,
            "binding_id": legacy_binding_id,
            "creator_id": creator_id,
            "device_key_id": dev_kid,
            "device_pubkey_sec1": dev_pub,
            "verified_handle": "@LegacyPhotoCreator",
            "display_name": "Legacy Photo Creator",
            "issued_at": "2025-01-01T00:00:00Z",
            "valid_until": "2026-01-01T00:00:00Z",
            "is_test_fixture": True,
            "service_signing_key_id": svc_kid_1,
        }),
        svc_priv_1,
        svc_kid_1,
    )
    legacy_acceptance_cose = cose_sign1_es256(
        cbor_canonical({
            "v": 1,
            "receipt_cose_sha256": hashlib.sha256(legacy_receipt_cose).digest(),
            "registered_at": "2025-06-01T00:00:00Z",
            "creator_binding_id": legacy_binding_id,
            "attestation_environment": "development_simulation",
            "attestation_policy_version": 1,
            "attestation_verified": True,
            "service_signing_key_id": svc_kid_1,
        }),
        svc_priv_1,
        svc_kid_1,
    )
    legacy_passport = encode_portable_bundle(
        secret=legacy_secret,
        receipt_cose=legacy_receipt_cose,
        acceptance_cose=legacy_acceptance_cose,
        creator_binding_cose=legacy_binding_cose,
        transparency_attachments=[],
        purpose="portable",
    )
    legacy_core_id = compute_portable_core_id(legacy_receipt_cose, legacy_acceptance_cose, legacy_binding_cose)

    # Exact-expiration negative fixture: registered_at == valid_until (MUST be rejected across Swift & WebCrypto!)
    exact_exp_acceptance_cose = cose_sign1_es256(
        cbor_canonical({
            "v": 1,
            "receipt_cose_sha256": hashlib.sha256(legacy_receipt_cose).digest(),
            "registered_at": "2026-01-01T00:00:00Z",
            "creator_binding_id": legacy_binding_id,
            "attestation_environment": "development_simulation",
            "attestation_policy_version": 1,
            "attestation_verified": True,
            "service_signing_key_id": svc_kid_1,
        }),
        svc_priv_1,
        svc_kid_1,
    )
    exact_exp_passport = encode_portable_bundle(
        secret=legacy_secret,
        receipt_cose=legacy_receipt_cose,
        acceptance_cose=exact_exp_acceptance_cose,
        creator_binding_cose=legacy_binding_cose,
        transparency_attachments=[],
        purpose="portable",
    )

    (OUT_DIR / "legacy-photo" / "passport.proofcam.json").write_text(
        json.dumps(legacy_passport, separators=(",", ":")) + "\n", encoding="utf-8"
    )
    (OUT_DIR / "legacy-photo" / "exact-expiration-rejected.proofcam.json").write_text(
        json.dumps(exact_exp_passport, separators=(",", ":")) + "\n", encoding="utf-8"
    )
    (OUT_DIR / "legacy-photo" / "expected-findings.json").write_text(
        json.dumps(
            {
                "capability_secret_hex": legacy_secret.hex(),
                "lookup_id_hex": legacy_lookup_id.hex(),
                "core_id_hex": legacy_core_id.hex(),
                "media_kind": "photo",
                "watermark_scheme": "proofcam-dct-norm512-v1",
                "descriptor_alg": "proofcam-msgrid-v2",
                "verified_handle": "@LegacyPhotoCreator",
                "display_name": "Legacy Photo Creator",
                "final_sha256_hex": legacy_final_sha.hex(),
                "width": 1024,
                "height": 768,
                "device_trust": "historical_only",
                "timestamp": "not_included",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    print(f"✅ Generated signed Passport V1 three-way evidence fixtures in {OUT_DIR}")


if __name__ == "__main__":
    main()
