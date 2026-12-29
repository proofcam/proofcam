#!/usr/bin/env python3
"""Generates deterministic ProofCam Video V1 golden test vectors for Python/Swift/JS parity."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from protocol.crypto_ref import b64u_encode, pubkey_to_sec1
from protocol.video_v1 import (
    VideoSegmentV1,
    build_signed_video_receipt_v1,
    compute_timeline_merkle_root,
    precompute_video_luma_delta_field,
)


def main() -> int:
    # Deterministic P-256 test key (scalar = 7) — NEVER used in production, purely test vector!
    priv = ec.derive_private_key(7, ec.SECP256R1())
    pub_sec1 = pubkey_to_sec1(priv.public_key())
    dev_kid = hashlib.sha256(pub_sec1).digest()[:16]
    creator_id = bytes.fromhex("11223344556677889900aabbccddeeff")
    challenge_id = bytes.fromhex("aabbccddeeff00112233445566778899")
    secret = bytes.fromhex("0123456789abcdef0123456789abcdef")
    nonce = bytes.fromhex("102030405060708090a0b0c0")
    final_mp4_sha256 = hashlib.sha256(b"proofcam-video-v1-golden-mp4-bytes").digest()

    segments = [
        VideoSegmentV1(
            idx=i,
            start_ms=i * 1000,
            end_ms=(i + 1) * 1000,
            anchor_ms=i * 1000 + 500,
            visual_desc=bytes([(i * 31 + j * 7) & 0xFF for j in range(136)]),
            depth_evidence="consistentWith3DScene" if i % 2 == 0 else "inconclusive",
        )
        for i in range(5)
    ]

    merkle_root = compute_timeline_merkle_root(segments)
    receipt_cose, local_stmt_cose, cap_secret, lookup_id = build_signed_video_receipt_v1(
        creator_id=creator_id,
        device_key_id=dev_kid,
        device_privkey=priv,
        challenge_id=challenge_id,
        captured_at_iso="2026-12-27T18:00:00Z",
        camera_mode="front_truedepth",
        overall_depth_evidence="consistentWith3DScene",
        depth_policy_v=2,
        final_mp4_sha256=final_mp4_sha256,
        width=1080,
        height=1920,
        duration_ms=5000,
        nominal_fps=30,
        codec="h264",
        audio_present=True,
        segments=segments,
        secret=secret,
        nonce=nonce,
    )

    # Video-range NV12 luma delta field spot-check samples at real 1080p (short_edge=1080 >= 1024 -> pure 2x2 bilinear!)
    delta_vr = precompute_video_luma_delta_field(1080, 1920, secret, alpha=1.65, video_range=True)
    delta_i8 = [int(round(float(delta_vr[y, x]))) for (y, x) in [(0, 0), (17, 41), (512, 640), (1919, 1079)]]

    out_dir = ROOT / "protocol" / "test-vectors" / "video-v1"
    out_dir.mkdir(parents=True, exist_ok=True)
    vec = {
        "v": 1,
        "creator_id_hex": creator_id.hex(),
        "device_key_id_hex": dev_kid.hex(),
        "device_pubkey_sec1_hex": pub_sec1.hex(),
        "challenge_id_hex": challenge_id.hex(),
        "secret_hex": cap_secret.hex(),
        "lookup_id_hex": lookup_id.hex(),
        "nonce_hex": nonce.hex(),
        "final_mp4_sha256_hex": final_mp4_sha256.hex(),
        "captured_at_iso": "2026-12-27T18:00:00Z",
        "timeline_merkle_root_hex": merkle_root.hex(),
        "segments": [
            {
                "idx": s.idx,
                "start_ms": s.start_ms,
                "end_ms": s.end_ms,
                "anchor_ms": s.anchor_ms,
                "visual_desc_hex": s.visual_desc.hex(),
                "depth_evidence": s.depth_evidence,
            }
            for s in segments
        ],
        "local_statement_cose_b64u": b64u_encode(local_stmt_cose),
        "receipt_cose_b64u": b64u_encode(receipt_cose),
        "delta_1080x1920_video_range_samples": {
            "coords": [[0, 0], [17, 41], [512, 640], [1919, 1079]],
            "values_i8": delta_i8,
        },
    }
    out_path = out_dir / "video_v1_vectors.json"
    out_path.write_text(json.dumps(vec, indent=2) + "\n", encoding="utf-8")
    print(f"✅ Wrote {out_path} (merkle_root={merkle_root.hex()[:16]}..., receipt={len(receipt_cose)}B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
