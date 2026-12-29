"""
ProofCam Milestone H18.1 — Real FFmpeg Video Survival, Trimmed Clip & Splice Localization Benchmark.

Tests:
1. 30-second worst-case VideoReceiptV1 size stays strictly under 14 KiB (< 16 KiB protocol ceiling).
2. Real H.264 MP4 encoding (`ffmpeg -c:v libx264`) -> exact SHA-256 verification.
3. Real H.264 social re-encode (CRF 26 + 540p downscale + 24fps conversion) -> recovers 128-bit TileWM
   capability S and achieves 100% matched timeline (`blue_strong_match`).
4. Trimmed sub-clip (`seconds 0:02..0:05`) -> recovers capability S, aligns global offset (+2s), and
   reports `blue_partial_match` with exact source window `[2..5]`.
5. Mid-clip AI/Edit splice attack (replaces seconds `0:02..0:04` with foreign footage) -> recovers S
   from intact segments and pinpoints EXACT altered seconds `[2, 3]` (`amber_visual_differences`).
6. Unmarked negative control MP4 -> 0 false discoveries.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np
from cryptography.hazmat.primitives.asymmetric import ec
from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from benchmarks.matching.multiscale_v2 import compute_multiscale_v2
from protocol.crypto_ref import (
    cose_verify1_es256,
    decrypt_private_evidence,
    derive_capability_keys,
    pubkey_to_sec1,
)
from protocol.video_v1 import (
    VIDEO_MAX_RECEIPT_BYTES,
    VideoSegmentV1,
    align_and_evaluate_video_timeline,
    apply_video_luma_delta_rgb,
    build_signed_video_receipt_v1,
    compute_timeline_merkle_root,
    discover_video_capability_from_frames,
    plan_video_segments,
    precompute_video_luma_delta_field,
    validate_video_evidence_timeline,
)
import cbor2


def _synthesize_scene_frame(w: int, h: int, t_sec: float, foreign: bool = False) -> np.ndarray:
    """Synthesizes a rich, moving, distinct per-second photographic-like scene so every second has
    unique spatial layout (avoiding degenerate static-frame ambiguity!)."""
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
    phase = t_sec * 1.4
    if not foreign:
        # Moving diagonal color bands + high-texture scene geometry + moving focal circle per second
        r = 128.0 + 48.0 * np.sin(xx * 0.014 + phase) + 22.0 * np.cos(yy * 0.021 - phase * 0.7)
        g = 124.0 + 42.0 * np.cos(yy * 0.017 + phase * 1.1) + 20.0 * np.sin((xx + yy) * 0.013)
        b = 132.0 + 45.0 * np.sin((xx - yy) * 0.011 + phase * 0.9)
        # Distinct bright moving object across the frame so every second is uniquely identifiable
        cx = w * (0.18 + 0.12 * t_sec)
        cy = h * (0.28 + 0.08 * np.sin(t_sec * 1.2))
        mask = ((xx - cx) ** 2 + (yy - cy) ** 2) < (min(w, h) * 0.14) ** 2
        r = np.where(mask, 228.0, r)
        g = np.where(mask, 195.0, g)
        b = np.where(mask, 78.0, b)
    else:
        # Completely foreign checkerboard / inverted palette splice!
        r = 45.0 + 160.0 * (((xx // 64 + yy // 64) % 2) == 0)
        g = 210.0 - 150.0 * (((xx // 64) % 2) == 0)
        b = 205.0 - 140.0 * (((yy // 64) % 2) == 0)
    # Fine deterministic photographic grain
    tex = 12.0 * np.sin(xx * 0.091 + yy * 0.073) * np.cos(xx * 0.041 - yy * 0.059)
    rgb = np.stack([r + tex, g + tex, b + tex], axis=-1)
    return np.clip(np.rint(rgb), 0, 255).astype(np.uint8)


def _encode_frames_to_mp4(frames: list[np.ndarray], fps: int, out_path: Path, crf: int = 18) -> None:
    h, w, _ = frames[0].shape
    cmd = [
        "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
        "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{w}x{h}", "-r", str(fps), "-i", "-",
        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", str(crf), "-preset", "veryfast",
        "-movflags", "+faststart", str(out_path),
    ]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE)
    assert proc.stdin is not None
    for fr in frames:
        proc.stdin.write(fr.tobytes())
    proc.stdin.close()
    rc = proc.wait(timeout=60)
    if rc != 0:
        raise RuntimeError(f"ffmpeg encode failed with rc={rc}")


def _probe_duration_sec(mp4_path: Path) -> float:
    out = subprocess.check_output(
        [
            "ffprobe", "-v", "error", "-show_entries", "format=duration",
            "-of", "default=noprint_wrappers=1:nokey=1", str(mp4_path),
        ],
        text=True,
        timeout=30,
    ).strip()
    return float(out)


def _extract_1fps_anchor_frames(mp4_path: Path, max_seconds: int = 30) -> list[np.ndarray]:
    """Extracts 1 anchor frame per second at exact mid-second (0.5s, 1.5s, ..., N-0.5s), matching iOS & Browser."""
    dur = _probe_duration_sec(mp4_path)
    seg_count = min(max_seconds, max(1, int(np.floor(dur + 0.05))))
    frames: list[np.ndarray] = []
    with tempfile.TemporaryDirectory() as td:
        for i in range(seg_count):
            t_sec = min(max(0.0, dur - 0.05), i + 0.5)
            out_png = Path(td) / f"sec_{i:03d}.png"
            subprocess.run(
                [
                    "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
                    "-ss", f"{t_sec:.3f}", "-i", str(mp4_path),
                    "-frames:v", "1", str(out_png),
                ],
                check=True,
                timeout=30,
            )
            frames.append(np.asarray(Image.open(out_png).convert("RGB")))
    return frames


def main() -> int:
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_sec1 = pubkey_to_sec1(priv.public_key())
    dev_kid = hashlib.sha256(pub_sec1).digest()[:16]
    creator_id = bytes.fromhex("11223344556677889900aabbccddeeff")
    challenge_id = bytes.fromhex("aabbccddeeff00112233445566778899")

    # 1. Worst-case 30-second VideoReceiptV1 size budget check (MUST stay < 14 KiB!)
    dummy_30_segs = [
        VideoSegmentV1(
            idx=i,
            start_ms=i * 1000,
            end_ms=(i + 1) * 1000,
            anchor_ms=i * 1000 + 500,
            visual_desc=bytes([(i * 17 + j) & 0xFF for j in range(136)]),
            depth_evidence="consistentWith3DScene",
        )
        for i in range(30)
    ]
    rc30, _, _, _ = build_signed_video_receipt_v1(
        creator_id=creator_id,
        device_key_id=dev_kid,
        device_privkey=priv,
        challenge_id=challenge_id,
        captured_at_iso="2026-12-27T18:00:00Z",
        camera_mode="front_truedepth",
        overall_depth_evidence="consistentWith3DScene",
        depth_policy_v=2,
        final_mp4_sha256=b"\x33" * 32,
        width=1080,
        height=1920,
        duration_ms=30_000,
        nominal_fps=30,
        codec="h264",
        audio_present=True,
        segments=dummy_30_segs,
    )
    assert len(rc30) <= VIDEO_MAX_RECEIPT_BYTES, f"30s receipt {len(rc30)}B > {VIDEO_MAX_RECEIPT_BYTES}B"
    print(f"   ✓ 30-second worst-case VideoReceiptV1 size: {len(rc30)} bytes (limit {VIDEO_MAX_RECEIPT_BYTES}B)")

    # 2. Real 6-second 720p @ 30fps H.264 MP4 recording with temporal-coherent TileWM v2.1!
    w, h, fps, dur_sec = 960, 720, 30, 6
    secret = bytes.fromhex("0123456789abcdef0123456789abcdef")
    delta_field = precompute_video_luma_delta_field(w, h, secret, alpha=1.65, video_range=False)

    orig_frames = []
    unmarked_frames = []
    spliced_frames = []
    for f_idx in range(fps * dur_sec):
        t = f_idx / float(fps)
        base = _synthesize_scene_frame(w, h, t, foreign=False)
        marked = apply_video_luma_delta_rgb(base, delta_field)
        orig_frames.append(marked)
        unmarked_frames.append(base)
        if 2.0 <= t < 4.0:
            # Replace seconds 2..4 with foreign unmarked/AI-like footage!
            spliced_frames.append(_synthesize_scene_frame(w, h, t, foreign=True))
        else:
            spliced_frames.append(marked)

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        orig_mp4 = tmp / "orig.mp4"
        social_mp4 = tmp / "social_reencode.mp4"
        trimmed_mp4 = tmp / "trimmed_2_to_5.mp4"
        spliced_mp4 = tmp / "spliced_2_to_4.mp4"
        unmarked_mp4 = tmp / "unmarked.mp4"

        _encode_frames_to_mp4(orig_frames, fps, orig_mp4, crf=18)
        _encode_frames_to_mp4(spliced_frames, fps, spliced_mp4, crf=20)
        _encode_frames_to_mp4(unmarked_frames, fps, unmarked_mp4, crf=18)

        # Build authoritative per-second descriptors from the finalized encoded MP4!
        orig_anchors = _extract_1fps_anchor_frames(orig_mp4, max_seconds=dur_sec)
        assert len(orig_anchors) == dur_sec, f"Expected {dur_sec} anchor frames, got {len(orig_anchors)}"
        segments = [
            VideoSegmentV1(
                idx=i,
                start_ms=i * 1000,
                end_ms=(i + 1) * 1000,
                anchor_ms=i * 1000 + 500,
                visual_desc=compute_multiscale_v2(Image.fromarray(fr)).to_bytes(),
                depth_evidence="consistentWith3DScene",
            )
            for i, fr in enumerate(orig_anchors)
        ]

        orig_bytes = orig_mp4.read_bytes()
        orig_sha = hashlib.sha256(orig_bytes).digest()
        receipt_cose, _, cap_secret, lookup_id = build_signed_video_receipt_v1(
            creator_id=creator_id,
            device_key_id=dev_kid,
            device_privkey=priv,
            challenge_id=challenge_id,
            captured_at_iso="2026-12-27T18:01:00Z",
            camera_mode="front_truedepth",
            overall_depth_evidence="consistentWith3DScene",
            depth_policy_v=2,
            final_mp4_sha256=orig_sha,
            width=w,
            height=h,
            duration_ms=dur_sec * 1000,
            nominal_fps=fps,
            codec="h264",
            audio_present=False,
            segments=segments,
            secret=secret,
        )

        # Verify COSE signature + decrypt private video evidence + recompute Merkle root
        payload_bytes, _ = cose_verify1_es256(receipt_cose, priv.public_key())
        receipt_map = cbor2.loads(payload_bytes)
        assert receipt_map["capture"]["media_kind"] == "video"
        assert receipt_map["capture"]["video_policy_v"] == 1
        rec_lookup, enc_key = derive_capability_keys(cap_secret)
        assert rec_lookup == lookup_id
        ev = decrypt_private_evidence(
            receipt_map["evidence"]["nonce"],
            receipt_map["evidence"]["ciphertext"],
            enc_key,
            lookup_id,
            creator_id,
            dev_kid,
        )
        assert ev["final_sha256"] == orig_sha
        recomputed_root = compute_timeline_merkle_root(segments)
        assert ev["timeline_merkle_root"] == recomputed_root
        print(f"   ✓ Exact MP4 verified + Merkle timeline root matched ({len(receipt_cose)}B receipt)")

        # 3. Social media H.264 re-encode (CRF 26 + downscale 720x540 + 24fps conversion)
        subprocess.run(
            [
                "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
                "-i", str(orig_mp4),
                "-vf", "scale=720:540,fps=24",
                "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "26", "-preset", "veryfast",
                str(social_mp4),
            ],
            check=True,
            timeout=60,
        )
        social_anchors = _extract_1fps_anchor_frames(social_mp4, max_seconds=dur_sec)
        found_s, wm_meta = discover_video_capability_from_frames(social_anchors)
        assert found_s == secret, f"Failed to recover TileWM capability from CRF26/540p/24fps video! meta={wm_meta}"
        social_descs = [compute_multiscale_v2(Image.fromarray(fr)).to_bytes() for fr in social_anchors]
        social_eval = align_and_evaluate_video_timeline(social_descs, ev["segments"])
        assert social_eval["verdict"] == "blue_strong_match", f"Unexpected social verdict: {social_eval}"
        assert social_eval["matched_count"] == dur_sec
        print(f"   ✓ Social H.264 CRF26/540p/24fps recovered capability S (Z={wm_meta['pilot_z']}σ) -> {social_eval['verdict']} ({social_eval['matched_count']}/{dur_sec})")

        # 4. Trimmed clip (seconds 0:02..0:05)
        subprocess.run(
            [
                "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
                "-ss", "2", "-t", "3", "-i", str(orig_mp4),
                "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "23", "-preset", "veryfast",
                str(trimmed_mp4),
            ],
            check=True,
            timeout=60,
        )
        trim_anchors = _extract_1fps_anchor_frames(trimmed_mp4, max_seconds=dur_sec)
        trim_s, trim_wm = discover_video_capability_from_frames(trim_anchors)
        assert trim_s == secret, f"Failed to recover capability S from trimmed clip: {trim_wm}"
        trim_descs = [compute_multiscale_v2(Image.fromarray(fr)).to_bytes() for fr in trim_anchors]
        trim_eval = align_and_evaluate_video_timeline(trim_descs, ev["segments"])
        assert trim_eval["verdict"] == "blue_partial_match", f"Unexpected trimmed verdict: {trim_eval}"
        assert trim_eval["offset_seconds"] == 2, f"Expected offset +2s, got {trim_eval}"
        print(f"   ✓ Trimmed clip (0:02-0:05) recovered S (Z={trim_wm['pilot_z']}σ) -> {trim_eval['verdict']} (aligned offset=+{trim_eval['offset_seconds']}s)")

        # 5. Mid-clip splice / tamper attack (seconds 0:02..0:04 replaced with foreign footage)
        splice_anchors = _extract_1fps_anchor_frames(spliced_mp4, max_seconds=dur_sec)
        splice_s, splice_wm = discover_video_capability_from_frames(splice_anchors)
        assert splice_s == secret, f"Failed to recover S from spliced clip: {splice_wm}"
        splice_descs = [compute_multiscale_v2(Image.fromarray(fr)).to_bytes() for fr in splice_anchors]
        splice_eval = align_and_evaluate_video_timeline(splice_descs, ev["segments"])
        assert splice_eval["verdict"] == "amber_visual_differences", f"Expected amber_visual_differences, got {splice_eval}"
        assert splice_eval["altered_seconds"] == [2, 3], f"Expected altered seconds [2, 3], got {splice_eval['altered_seconds']}"
        print(f"   ✓ Mid-clip splice attack localized EXACT altered seconds {splice_eval['altered_seconds']} -> {splice_eval['verdict']}")

        # 6. Static-scene ambiguous trim regression (Astra Round 43 P0-2!)
        static_desc = compute_multiscale_v2(Image.fromarray(orig_anchors[0])).to_bytes()
        static_refs = [
            VideoSegmentV1(idx=i, start_ms=i*1000, end_ms=(i+1)*1000, anchor_ms=i*1000+500, visual_desc=static_desc).to_cbor_map()
            for i in range(6)
        ]
        ambig_eval = align_and_evaluate_video_timeline([static_desc, static_desc, static_desc], static_refs)
        assert ambig_eval["verdict"] == "blue_ambiguous_match", f"Static trim MUST be ambiguous, got {ambig_eval}"
        assert ambig_eval["alignment_ambiguous"] is True and ambig_eval["offset_seconds"] is None
        print(f"   ✓ Static-scene 3s trim rejected ambiguous timestamp claim -> {ambig_eval['verdict']}")

        # 7. Single-anchor derivative limited evidence + gapped-timeline rejection (H18.6 P0-2 & P1-3!)
        lim1 = align_and_evaluate_video_timeline([static_desc], [static_refs[0]])
        assert lim1["verdict"] == "gray_inconclusive" and lim1["limited_evidence"] is True, f"1s derivative must be gray_inconclusive, got {lim1}"
        gapped_segs = [
            VideoSegmentV1(idx=0, start_ms=0, end_ms=1000, anchor_ms=500, visual_desc=static_desc),
            VideoSegmentV1(idx=1, start_ms=2000, end_ms=3000, anchor_ms=2500, visual_desc=static_desc),
        ]
        gap_ev = {
            "duration_ms": 3000,
            "segments": [s.to_cbor_map() for s in gapped_segs],
            "timeline_merkle_root": compute_timeline_merkle_root(gapped_segs),
        }
        gap_rejected = False
        try:
            validate_video_evidence_timeline(gap_ev)
        except ValueError:
            gap_rejected = True
        assert gap_rejected, "Gapped video timeline must be rejected!"
        print("   ✓ H18.6 1s limited evidence gate (gray_inconclusive) + gapped timeline rejection -> PASS")

        # 8. Partial-segment midpoint boundary policy check (6.8s -> 7 segments, final midpoint = 6400ms)
        plan68 = plan_video_segments(6800)
        assert len(plan68) == 7 and plan68[-1] == (6, 6000, 6800, 6400), f"Unexpected 6.8s plan: {plan68}"
        print(f"   ✓ Partial-segment midpoint policy (6.8s) -> {len(plan68)} segments, final={plan68[-1]}")

        # 8. Negative control (unmarked MP4)
        unmarked_anchors = _extract_1fps_anchor_frames(unmarked_mp4, max_seconds=dur_sec)
        neg_s, _ = discover_video_capability_from_frames(unmarked_anchors)
        assert neg_s is None, "Unmarked negative control video MUST NOT produce false watermark discovery!"
        print("   ✓ Negative control unmarked MP4 -> 0 false positives")

    print("✅ MILESTONE H18.1 VERIFIED VIDEO V1 (FFMPEG H.264 SURVIVAL, TRIM ALIGNMENT & SPLICE LOCALIZATION) PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
