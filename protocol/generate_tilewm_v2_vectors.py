#!/usr/bin/env python3
"""
Generate complete, immutable `protocol/test-vectors/tilewm-v2.1/` golden fixtures (Round 7 P0).

Every descriptor and integer-only `crop_refs` (`visible_permille`) is computed from the DECODED
final JPEG and serialized through the real canonical CBOR + AES-256-GCM + COSE_Sign1 pipeline!
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric import ec
from PIL import Image

from benchmarks.corpus.generate_corpus import generate_corpus
from benchmarks.matching.multiscale_v2 import (
    compute_crop_refs_v1,
    compute_multiscale_v2,
    evaluate_candidate_image_v2,
)
from benchmarks.transforms.pipeline import TRANSFORMS
from benchmarks.watermark.tile_sync_wm import (
    decode_tile_watermark_detailed,
    embed_tile_watermark,
    portable_tile_order,
)
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
    pubkey_to_sec1,
)

OUT_DIR = ROOT / "protocol" / "test-vectors" / "tilewm-v2.1"


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def save_jpeg(img: Image.Image, path: Path, quality: int = 95) -> bytes:
    buf = io.BytesIO()
    img.convert("RGB").save(buf, format="JPEG", quality=quality, subsampling=2)
    raw = buf.getvalue()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return raw


def main() -> int:
    # Deterministic dev/fixture keys (same pinned service root as verifier/trust.js)
    service_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
    service_kid = bytes.fromhex("55555555666677778888999999999999")
    device_priv = ec.derive_private_key(int("33" * 32, 16), ec.SECP256R1())
    device_kid = bytes.fromhex("bbbbbbbbccccccccddddddddeeeeeeee")
    creator_id = bytes.fromhex("10101010202020203030303040404040")

    secret = bytes.fromhex("11223344556677889900aabbccddeeff")
    other_secret = bytes.fromhex("ffeeddccbbaa00998877665544332211")
    challenge_id = bytes.fromhex("cafebabecafebabecafebabecafebabe")
    lookup_id, enc_key = derive_capability_keys(secret)

    # Pick rich 3:4 portrait scene from deterministic corpus
    scenes = dict(generate_corpus(width=900, height=1200)["positives"])
    base_img = scenes["mirror_architecture"]
    unmarked_img = scenes["daylight_horizon"]

    pe_dir = OUT_DIR / "private-exact"
    der_dir = OUT_DIR / "derivatives"
    can_dir = OUT_DIR / "canonical"
    pe_dir.mkdir(parents=True, exist_ok=True)
    der_dir.mkdir(parents=True, exist_ok=True)
    can_dir.mkdir(parents=True, exist_ok=True)

    # 1. Embed TileWM v2.1 -> encode final JPEG -> decode final JPEG -> compute descriptor + integer crop_refs!
    marked = embed_tile_watermark(base_img, secret)
    export_bytes = save_jpeg(marked, pe_dir / "export.jpg", quality=95)
    decoded_export = Image.open(io.BytesIO(export_bytes)).convert("RGB")

    final_sha = hashlib.sha256(export_bytes).digest()
    source_sha = hashlib.sha256(base_img.tobytes()).digest()
    full_desc = compute_multiscale_v2(decoded_export).to_bytes()
    crop_refs = compute_crop_refs_v1(decoded_export)

    priv_ev = {
        "media_type": "image/jpeg",
        "final_sha256": final_sha,
        "source_capture_sha256": source_sha,
        "width": decoded_export.width,
        "height": decoded_export.height,
        "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": full_desc},
        "crop_refs": crop_refs,
    }
    evidence_cbor = cbor_canonical(priv_ev)
    (pe_dir / "evidence.cbor").write_bytes(evidence_cbor)
    nonce, ciphertext = encrypt_private_evidence(priv_ev, enc_key, lookup_id, creator_id, device_kid)

    receipt_map = {
        "v": 1,
        "lookup_id": lookup_id,
        "creator_id": creator_id,
        "device_key_id": device_kid,
        "visibility": "private",
        "capture": {
            "source": "in_app_camera",
            "camera_mode": "rear_lidar",
            "depth_evidence": "consistentWith3DScene",
            "depth_policy_v": 1,
            "processing": {
                "policy": "camera_pipeline_only",
                "operations": [],
                "generative_processing": False,
                "external_import": False,
            },
        },
        "watermark": {"scheme": "proofcam-tilewm-v2.1", "payload_bits": 128},
        "freshness": {"challenge_id": challenge_id, "captured_at_claimed": "2026-12-27T04:00:00Z"},
        "evidence": {"mode": "encrypted_v1", "nonce": nonce, "ciphertext": ciphertext},
    }
    receipt_cose = cose_sign1_es256(cbor_canonical(receipt_map), device_priv, device_kid)
    (pe_dir / "receipt.cose").write_bytes(receipt_cose)

    binding_map = {
        "v": 1,
        "binding_id": "binding-tilewm-v21-dev-001",
        "creator_id": creator_id,
        "device_key_id": device_kid,
        "device_pubkey_sec1": pubkey_to_sec1(device_priv.public_key()),
        "verified_handle": "@DemoCreatorV2",
        "display_name": "Demo Creator (TileWM v2.1)",
        "verified_official_links": ["https://creator.example/official"],
        "verification_method": "dns_txt_v1",
        "issued_at": "2026-12-26T00:00:00Z",
        "valid_until": "2027-12-26T00:00:00Z",
        "is_test_fixture": True,
        "service_signing_key_id": service_kid,
    }
    binding_cose = cose_sign1_es256(cbor_canonical(binding_map), service_priv, service_kid)
    (pe_dir / "creator-binding.cose").write_bytes(binding_cose)

    acceptance_map = {
        "v": 1,
        "receipt_cose_sha256": hashlib.sha256(receipt_cose).digest(),
        "registered_at": "2026-12-27T04:00:02Z",
        "creator_binding_id": binding_map["binding_id"],
        "device_enrollment_id": "enroll-tilewm-v21-dev-001",
        "attestation_policy_version": 1,
        "attestation_environment": "development_simulation",
        "attestation_verified": True,
        "service_signing_key_id": service_kid,
    }
    acceptance_cose = cose_sign1_es256(cbor_canonical(acceptance_map), service_priv, service_kid)
    (pe_dir / "acceptance.cose").write_bytes(acceptance_cose)

    # 2. Generate canonical reference artifacts
    (can_dir / "tile-order.json").write_text(json.dumps(portable_tile_order()) + "\n", encoding="utf-8")
    (can_dir / "descriptor.bin").write_bytes(full_desc)
    (can_dir / "crop-refs.cbor").write_bytes(cbor_canonical(crop_refs))

    # 3. Generate full derivative fixture suite from `decoded_export`
    def center_square(im: Image.Image) -> Image.Image:
        side = min(im.width, im.height)
        x0 = (im.width - side) // 2
        y0 = (im.height - side) // 2
        return TRANSFORMS["jpeg_q75"][1](im.crop((x0, y0, x0 + side, y0 + side)))

    derivatives = {
        "instagram.jpg": TRANSFORMS["sim_instagram"][1](decoded_export),
        "screenshot-letterbox.jpg": TRANSFORMS["ios_letterbox_screenshot"][1](decoded_export),
        "square-centered.jpg": center_square(decoded_export),
        "square-off-center.jpg": TRANSFORMS["crop_square_1_1_ig"][1](decoded_export),
        "asymmetric.jpg": TRANSFORMS["crop_asym_20pct"][1](decoded_export),
        "center-replaced.jpg": TRANSFORMS["adversarial_center_tamper"][1](decoded_export),
        "unmarked.jpg": unmarked_img,
        "other-origin.jpg": embed_tile_watermark(unmarked_img, other_secret),
    }
    expected_verdicts: dict[str, dict] = {}
    ref_obj = compute_multiscale_v2(decoded_export)
    for fname, dimg in derivatives.items():
        save_jpeg(dimg, der_dir / fname, quality=85 if fname in ("unmarked.jpg", "other-origin.jpg") else 92)
        reloaded = Image.open(der_dir / fname).convert("RGB")
        wm = decode_tile_watermark_detailed(reloaded)
        ev = None
        if wm.valid and wm.payload == secret:
            ev = evaluate_candidate_image_v2(
                reloaded,
                ref_obj,
                orig_width=decoded_export.width,
                orig_height=decoded_export.height,
                crop_refs=crop_refs,
                wm_period_px=wm.matched_period_px,
            )
        expected_verdicts[fname] = {
            "wm_valid": wm.valid,
            "wm_matches_secret": wm.valid and (wm.payload == secret),
            "pilot_z": wm.pilot_z,
            "matched_period_px": wm.matched_period_px,
            "verdict": ev.verdict if ev else ("unverified" if fname == "unmarked.jpg" else "association_conflict"),
            "framing_mode": ev.framing_mode if ev else "n/a",
        }

    bundle_json = {
        "schema": "proofcam-golden-tilewm-v2.1",
        "hkdf": {
            "secret_hex": secret.hex(),
            "secret_b64url": b64url(secret),
            "lookup_id_hex": lookup_id.hex(),
            "receipt_enc_key_hex": enc_key.hex(),
        },
        "cose_sign1": {
            "receipt_cose_hex": receipt_cose.hex(),
            "acceptance_cose_hex": acceptance_cose.hex(),
            "creator_binding_cose_hex": binding_cose.hex(),
        },
        "export_sha256_hex": final_sha.hex(),
        "dimensions": [decoded_export.width, decoded_export.height],
        "crop_refs_presets": {k: {"aspect": v["aspect"], "visible_permille": v["visible_permille"]} for k, v in crop_refs.items()},
    }
    (OUT_DIR / "bundle.json").write_text(json.dumps(bundle_json, indent=2) + "\n", encoding="utf-8")
    (OUT_DIR / "expected-verdicts.json").write_text(json.dumps(expected_verdicts, indent=2) + "\n", encoding="utf-8")

    print("✅ Generated protocol/test-vectors/tilewm-v2.1/ golden fixtures:")
    for k, v in expected_verdicts.items():
        print(f"   - {k:26s} | wm_match={str(v['wm_matches_secret']):5s} | Z={v['pilot_z']:5.2f} | verdict={v['verdict']} ({v['framing_mode']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
