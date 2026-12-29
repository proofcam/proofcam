#!/usr/bin/env python3
"""
Deterministic generator for ProofCam H31 "First Check" Interactive Demo assets (`verifier/demo/`).

Creates:
- `verifier/demo/assets/original.jpg`       (900x1200 TileWM v2.1 signed portrait)
- `verifier/demo/assets/social-copy.jpg`    (720x960 JPEG Q=76 social recompression -> Blue Strong Visual Match)
- `verifier/demo/assets/altered-copy.jpg`   (900x1200 photorealistic composite edit -> Amber Visual Differences)
- `verifier/demo/demo-bundle.json`          (Self-contained COSE_Sign1 bundle signed by an ISOLATED synthetic demo root!)

Security boundary (Astra Round 70):
- Uses a dedicated synthetic demo root keypair (NEVER matches DEV_FIXTURE_KID, staging, or production roots!).
- NEVER touches `verifier/trust.js` or the H30 `/offline/` Service Worker cache inventory.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
from cryptography.hazmat.primitives.asymmetric import ec
from PIL import Image, ImageFilter

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from benchmarks.matching.multiscale_v2 import compute_multiscale_v2
from benchmarks.watermark.tile_sync_wm import TileWatermarkConfig, decode_tile_watermark_detailed, embed_tile_watermark
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
    pubkey_to_sec1,
)

DEMO_DIR = ROOT / "verifier" / "demo"
ASSETS_DIR = DEMO_DIR / "assets"
TARGET_SIZE = (900, 1200)


def fit_3_4(im: Image.Image, target: tuple[int, int] = TARGET_SIZE) -> Image.Image:
    im = im.convert("RGB")
    tw, th = target
    target_ar = tw / th
    w, h = im.size
    ar = w / h
    if ar > target_ar:
        new_w = int(round(h * target_ar))
        left = (w - new_w) // 2
        im = im.crop((left, 0, left + new_w, h))
    else:
        new_h = int(round(w / target_ar))
        top = (h - new_h) // 2
        im = im.crop((0, top, w, top + new_h))
    return im.resize(target, Image.Resampling.LANCZOS)


def build_altered_composite(orig_wm: Image.Image, edited_raw: Image.Image) -> Image.Image:
    """Blend the photorealistic edited center-lower torso/camera/table region cleanly onto the signed original
    so the Original/Edited slider aligns 100% seamlessly while outer TileWM tiles stay crisp & decodable!"""
    w, h = orig_wm.size
    ed = fit_3_4(edited_raw, (w, h))

    # Build a feathered mask covering her shirt/camera/hands/table (y: 44%..98%, x: 8%..92%)
    mask = Image.new("L", (w, h), 0)
    mask_arr = np.zeros((h, w), dtype=np.uint8)
    y0, y1 = int(h * 0.44), int(h * 0.98)
    x0, x1 = int(w * 0.08), int(w * 0.92)
    mask_arr[y0:y1, x0:x1] = 255
    mask = Image.fromarray(mask_arr, mode="L").filter(ImageFilter.GaussianBlur(radius=22))
    return Image.composite(ed, orig_wm, mask)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate H31 First Check interactive demo assets")
    parser.add_argument("--original", required=True, help="Path to source 3:4 portrait image")
    parser.add_argument("--edited", required=True, help="Path to edited 3:4 portrait image")
    args = parser.parse_args()

    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    orig_base = fit_3_4(Image.open(args.original))
    edited_base = Image.open(args.edited)

    # PUBLIC TEST FIXTURE — NEVER USE FOR DEPLOYMENT!
    # Dedicated ISOLATED synthetic demo keys (distinct from DEV_FIXTURE_KID `5555...` and all prod/staging roots!)
    demo_svc_priv = ec.derive_private_key(int("d3" * 32, 16), ec.SECP256R1())
    demo_svc_pub = pubkey_to_sec1(demo_svc_priv.public_key())
    demo_svc_kid = hashlib.sha256(b"proofcam-interactive-demo-root-v1:" + demo_svc_pub).digest()[:16]

    demo_dev_priv = ec.derive_private_key(int("d4" * 32, 16), ec.SECP256R1())
    demo_dev_pub = pubkey_to_sec1(demo_dev_priv.public_key())
    demo_dev_kid = hashlib.sha256(demo_dev_pub).digest()[:16]

    demo_creator_id = hashlib.sha256(b"proofcam-interactive-demo-creator-maya-v1").digest()[:16]
    demo_secret = hashlib.sha256(b"proofcam-interactive-demo-capture-secret-v1").digest()[:16]
    lookup_id, enc_key = derive_capability_keys(demo_secret)

    # 1. Embed real TileWM v2.1 watermark into original & save original.jpg
    orig_wm = embed_tile_watermark(orig_base, demo_secret, TileWatermarkConfig())
    orig_path = ASSETS_DIR / "original.jpg"
    orig_wm.save(orig_path, format="JPEG", quality=92, subsampling=0, optimize=True)

    # Re-open exact saved original.jpg to compute exact SHA-256 + visual descriptor (matching real iOS camera!)
    orig_bytes = orig_path.read_bytes()
    orig_sha256 = hashlib.sha256(orig_bytes).digest()
    orig_loaded = Image.open(orig_path).convert("RGB")
    orig_desc = compute_multiscale_v2(orig_loaded).to_bytes()

    # 2. Create real social media recompressed copy (resized + Q=76 + 4:2:0 subsampling)
    social_im = orig_loaded.resize((720, 960), Image.Resampling.LANCZOS)
    social_path = ASSETS_DIR / "social-copy.jpg"
    social_im.save(social_path, format="JPEG", quality=76, subsampling=2, optimize=True)

    # 3. Create real photorealistic altered copy (shirt/camera/table edited, outer watermark intact!)
    altered_im = build_altered_composite(orig_loaded, edited_base)
    altered_path = ASSETS_DIR / "altered-copy.jpg"
    altered_im.save(altered_path, format="JPEG", quality=88, subsampling=0, optimize=True)

    # Sanity-check watermark decoding on all 3 saved JPEGs right here!
    for label, p in [("original", orig_path), ("social", social_path), ("altered", altered_path)]:
        res = decode_tile_watermark_detailed(Image.open(p).convert("RGB"))
        assert res.valid and res.payload == demo_secret, f"TileWM decode failed on {label}: {res}"
        print(f"   ✓ {label}: {p.stat().st_size // 1024} KB | pilotZ={res.pilot_z:.2f}")

    # 4. Build real signed COSE_Sign1 bundle (Receipt + Acceptance + CreatorBinding) under ISOLATED demo root.
    # Honest physical evidence: AI-generated sample portrait has NO genuine physical camera depth readings!
    evidence_map = {
        "media_type": "image/jpeg",
        "final_sha256": orig_sha256,
        "width": TARGET_SIZE[0],
        "height": TARGET_SIZE[1],
        "visual_descriptor": {
            "alg": "proofcam-msgrid-v2.2",
            "bytes": orig_desc,
        },
    }
    nonce, ct = encrypt_private_evidence(evidence_map, enc_key, lookup_id, demo_creator_id, demo_dev_kid)
    receipt_cose = cose_sign1_es256(
        cbor_canonical({
            "v": 1,
            "lookup_id": lookup_id,
            "creator_id": demo_creator_id,
            "device_key_id": demo_dev_kid,
            "visibility": "private",
            "capture": {
                "source": "in_app_camera",
                "camera_mode": "rear_standard",
                "depth_evidence": "unavailable",
                "depth_policy_v": 1,
                "processing": {
                    "policy": "camera_pipeline_only",
                    "operations": [],
                    "generative_processing": False,
                    "external_import": False,
                },
            },
            "watermark": {"scheme": "proofcam-tilewm-v2.1", "payload_bits": 128},
            "freshness": {
                "challenge_id": hashlib.sha256(b"demo-challenge-v1").digest()[:16],
                "captured_at_claimed": "2026-12-27T18:30:00Z",
            },
            "evidence": {"mode": "encrypted_v1", "nonce": nonce, "ciphertext": ct},
        }),
        demo_dev_priv,
        demo_dev_kid,
    )
    binding_cose = cose_sign1_es256(
        cbor_canonical({
            "v": 1,
            "binding_id": "demo-binding-maya-v1",
            "creator_id": demo_creator_id,
            "device_key_id": demo_dev_kid,
            "device_pubkey_sec1": demo_dev_pub,
            "verified_handle": "@MayaLin.Demo",
            "display_name": "Maya Lin (Interactive Demo)",
            "verified_official_links": ["https://proofcam.me/demo/"],
            "verification_method": "interactive_demo_synthetic_v1",
            "issued_at": "2026-12-27T00:00:00Z",
            "valid_until": "2030-12-27T00:00:00Z",
            "is_test_fixture": True,
            "service_signing_key_id": demo_svc_kid,
        }),
        demo_svc_priv,
        demo_svc_kid,
    )
    acceptance_cose = cose_sign1_es256(
        cbor_canonical({
            "v": 1,
            "receipt_cose_sha256": hashlib.sha256(receipt_cose).digest(),
            "registered_at": "2026-12-27T18:30:02Z",
            "creator_binding_id": "demo-binding-maya-v1",
            "device_enrollment_id": "demo-enrollment-maya-v1",
            "attestation_environment": "development_simulation",
            "attestation_policy_version": 1,
            "attestation_verified": True,
            "service_signing_key_id": demo_svc_kid,
        }),
        demo_svc_priv,
        demo_svc_kid,
    )

    bundle = {
        "schema": "proofcam-interactive-demo-v1",
        "note": "Isolated synthetic demonstration bundle. NEVER trusted by the production ProofCam verifier.",
        "lookup_id_hex": lookup_id.hex(),
        "demo_service_root": {
            "kid_hex": demo_svc_kid.hex(),
            "pubkey_sec1_hex": demo_svc_pub.hex(),
            "label": "ProofCam Interactive Demo Root (Synthetic — Isolated)",
            "is_test_root": True,
        },
        "receipt_cose_hex": receipt_cose.hex(),
        "acceptance_cose_hex": acceptance_cose.hex(),
        "creator_binding_cose_hex": binding_cose.hex(),
    }
    (DEMO_DIR / "demo-bundle.json").write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    print(f"✅ Generated H31 First Check demo assets & isolated demo-bundle.json (kid={demo_svc_kid.hex()})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
