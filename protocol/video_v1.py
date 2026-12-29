"""
ProofCam Verified Video V1 Reference Protocol (`protocol/video_v1.py`, Milestone H18).

Single signed asset + per-second Merkle timeline + temporal-coherent TileWM v2.1 luma watermark:
- Reuses `ReceiptV1` (`v: 1`, `visibility: "private"`, `evidence.mode: "encrypted_v1"`),
  `AcceptanceV1`, `CreatorBindingV1`, single Secure Enclave ES256 signature, and single
  Apple App Attest assertion per recording (zero per-frame network or counter overhead!).
- Explicitly versions video semantics via `capture.media_kind = "video"` and
  `capture.video_policy_v = 1` so legacy photo verifiers never misparse video receipts.
- Keeps worst-case 30-second serialized `VideoReceiptV1` strictly below 14 KiB (within the
  existing 16 KiB protocol ceiling).
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Any

import cbor2
import numpy as np
from PIL import Image

from benchmarks.matching.multiscale_v2 import (
    MultiscaleDescriptorV2,
    compute_multiscale_v2,
    evaluate_multiscale_v2,
)
from benchmarks.watermark.tile_sync_wm import (
    CANON_SHORT_EDGE,
    TILE_SIZE,
    TileWatermarkConfig,
    _build_payload_tile,
    decode_tile_watermark_detailed,
)
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
    validate_receipt_schema,
)

VIDEO_POLICY_V = 1
VIDEO_WATERMARK_SCHEME = "proofcam-tilewm-v2.1-video"
VIDEO_MAX_DURATION_MS = 30_000
VIDEO_MAX_SEGMENTS = 30
VIDEO_MAX_RECEIPT_BYTES = 14_336  # Hard 14 KiB budget (< 16 KiB protocol cap)

LEAF_DOMAIN = b"proofcam-video-seg-v1"
NODE_DOMAIN = b"proofcam-video-node-v1"


@dataclass
class VideoSegmentV1:
    idx: int
    start_ms: int
    end_ms: int
    anchor_ms: int
    visual_desc: bytes  # 136-byte proofcam-msgrid-v2.2 descriptor
    depth_evidence: str = "unavailable"

    def to_cbor_map(self) -> dict[str, Any]:
        return {
            "i": int(self.idx),
            "s": int(self.start_ms),
            "e": int(self.end_ms),
            "a": int(self.anchor_ms),
            "vd": bytes(self.visual_desc),
            "de": str(self.depth_evidence),
        }


def compute_timeline_merkle_root(segments: list[VideoSegmentV1]) -> bytes:
    """Deterministic SHA-256 Merkle root over canonical CBOR segment records.
    Matches Swift `VideoTimelineV1.merkleRoot` and JS `computeVideoTimelineMerkleRoot` byte-for-byte!
    """
    if not segments:
        return hashlib.sha256(LEAF_DOMAIN + b"\x00").digest()
    level = [
        hashlib.sha256(LEAF_DOMAIN + cbor_canonical(seg.to_cbor_map())).digest()
        for seg in segments
    ]
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if (i + 1) < len(level) else left
            nxt.append(hashlib.sha256(NODE_DOMAIN + left + right).digest())
        level = nxt
    return level[0]


def precompute_video_luma_delta_field(
    width: int,
    height: int,
    secret: bytes,
    alpha: float = 1.65,
    video_range: bool = False,
) -> np.ndarray:
    """Precomputes ONE native-resolution temporal-coherent TileWM v2.1 luma delta field (`float32`, H x W).

    Preserves the exact canonical spatial-frequency period (`CANON_SHORT_EDGE = 1024`, e.g. 135px on 1080p,
    90px on 720p) so existing photo & browser `decodeTileWatermarkV2` decodes video frames directly!
    """
    cfg = TileWatermarkConfig()
    tile = _build_payload_tile(secret, cfg)  # 128 x 128 canonical zero-mean luma residual

    short_edge = min(width, height)
    scale_to_canon = CANON_SHORT_EDGE / float(max(1, short_edge))
    cw = max(TILE_SIZE, int(round(width * scale_to_canon)))
    ch = max(TILE_SIZE, int(round(height * scale_to_canon)))

    rep_y = (ch + TILE_SIZE - 1) // TILE_SIZE
    rep_x = (cw + TILE_SIZE - 1) // TILE_SIZE
    tiled_canon = np.tile(tile, (rep_y, rep_x))[:ch, :cw]

    # Bilinear resize to native video dimensions matching TileWM v2.1 interpolation convention
    if (cw, ch) != (width, height):
        # Resize float field via PIL Image mode 'F'
        pil_f = Image.fromarray(tiled_canon.astype(np.float32), mode="F")
        native = np.asarray(pil_f.resize((width, height), Image.Resampling.BILINEAR), dtype=np.float32)
    else:
        native = tiled_canon.astype(np.float32)

    gain = float(alpha) * ((219.0 / 255.0) if video_range else 1.0)
    delta = np.clip(native * gain, -7.0, 7.0)
    return delta


def apply_video_luma_delta_rgb(rgb: np.ndarray, delta_field: np.ndarray) -> np.ndarray:
    """Adds precomputed temporal-coherent luma delta directly to an RGB frame (BT.709 luma-equivalent)."""
    out = rgb.astype(np.float32) + delta_field[:, :, None]
    return np.clip(np.rint(out), 0, 255).astype(np.uint8)


def build_video_evidence_dict(
    *,
    final_mp4_sha256: bytes,
    local_statement_sha256: bytes,
    width: int,
    height: int,
    duration_ms: int,
    nominal_fps: int,
    codec: str,
    audio_present: bool,
    segments: list[VideoSegmentV1],
    overall_depth_evidence: str = "unavailable",
    depth_policy_v: int = 2,
) -> dict[str, Any]:
    if len(segments) > VIDEO_MAX_SEGMENTS:
        raise ValueError(f"Video exceeds max {VIDEO_MAX_SEGMENTS} segments")
    merkle_root = compute_timeline_merkle_root(segments)
    return {
        "media_type": "video/mp4",
        "final_sha256": bytes(final_mp4_sha256),
        "local_statement_cose_sha256": bytes(local_statement_sha256),
        "width": int(width),
        "height": int(height),
        "duration_ms": int(duration_ms),
        "nominal_fps": int(nominal_fps),
        "codec": str(codec),
        "audio_present": bool(audio_present),
        "timeline_policy_v": VIDEO_POLICY_V,
        "segment_duration_ms": 1000,
        "segment_count": len(segments),
        "timeline_merkle_root": merkle_root,
        "depth_summary": {
            "policy_v": int(depth_policy_v),
            "overall_depth_evidence": str(overall_depth_evidence),
        },
        "segments": [s.to_cbor_map() for s in segments],
    }


def build_signed_video_receipt_v1(
    *,
    creator_id: bytes,
    device_key_id: bytes,
    device_privkey: Any,
    challenge_id: bytes,
    captured_at_iso: str,
    camera_mode: str,
    overall_depth_evidence: str,
    depth_policy_v: int,
    final_mp4_sha256: bytes,
    width: int,
    height: int,
    duration_ms: int,
    nominal_fps: int,
    codec: str,
    audio_present: bool,
    segments: list[VideoSegmentV1],
    secret: bytes | None = None,
    nonce: bytes | None = None,
) -> tuple[bytes, bytes, bytes, bytes]:
    """Signs LocalVideoStatementV1 + encrypted PrivateVideoEvidenceV1 + VideoReceiptV1 COSE_Sign1."""
    cap_secret = secret if secret is not None else os.urandom(16)
    lookup_id, enc_key = derive_capability_keys(cap_secret)
    merkle_root = compute_timeline_merkle_root(segments)

    local_stmt_payload = cbor_canonical({
        "v": 1,
        "type": "local_video_capture_statement_v1",
        "creator_id": creator_id,
        "device_key_id": device_key_id,
        "lookup_id": lookup_id,
        "final_sha256": final_mp4_sha256,
        "timeline_merkle_root": merkle_root,
        "duration_ms": int(duration_ms),
        "camera_mode": camera_mode,
        "depth_evidence": overall_depth_evidence,
        "captured_at_claimed": captured_at_iso,
    })
    local_stmt_cose = cose_sign1_es256(local_stmt_payload, device_privkey, device_key_id)
    local_stmt_sha = hashlib.sha256(local_stmt_cose).digest()

    ev_dict = build_video_evidence_dict(
        final_mp4_sha256=final_mp4_sha256,
        local_statement_sha256=local_stmt_sha,
        width=width,
        height=height,
        duration_ms=duration_ms,
        nominal_fps=nominal_fps,
        codec=codec,
        audio_present=audio_present,
        segments=segments,
        overall_depth_evidence=overall_depth_evidence,
        depth_policy_v=depth_policy_v,
    )
    enc_nonce, ciphertext = encrypt_private_evidence(
        ev_dict,
        enc_key,
        lookup_id,
        creator_id,
        device_key_id,
        nonce=nonce,
    )

    receipt_map = {
        "v": 1,
        "lookup_id": lookup_id,
        "creator_id": creator_id,
        "device_key_id": device_key_id,
        "visibility": "private",
        "capture": {
            "source": "in_app_camera",
            "media_kind": "video",
            "video_policy_v": VIDEO_POLICY_V,
            "camera_mode": camera_mode,
            "depth_evidence": overall_depth_evidence,
            "depth_policy_v": int(depth_policy_v),
            "processing": {
                "policy": "camera_pipeline_only",
                "operations": [],
                "generative_processing": False,
                "external_import": False,
            },
        },
        "watermark": {
            "scheme": VIDEO_WATERMARK_SCHEME,
            "payload_bits": 128,
        },
        "freshness": {
            "challenge_id": challenge_id,
            "captured_at_claimed": captured_at_iso,
        },
        "evidence": {
            "mode": "encrypted_v1",
            "nonce": enc_nonce,
            "ciphertext": ciphertext,
        },
    }
    validate_receipt_schema(receipt_map, lookup_id, device_key_id, creator_id)
    receipt_payload = cbor_canonical(receipt_map)
    receipt_cose = cose_sign1_es256(receipt_payload, device_privkey, device_key_id)
    if len(receipt_cose) > VIDEO_MAX_RECEIPT_BYTES:
        raise ValueError(f"VideoReceiptV1 ({len(receipt_cose)}B) exceeds {VIDEO_MAX_RECEIPT_BYTES}B budget")
    return receipt_cose, local_stmt_cose, cap_secret, lookup_id


def plan_video_segments(duration_ms: int) -> list[tuple[int, int, int, int]]:
    """Shared segment boundary policy across Python, Swift, and JS (H18.5 P1-7):
    Includes the final partial segment when >= 100ms, sampling each segment at its true midpoint!
    Returns list of (idx, start_ms, end_ms, anchor_ms).
    """
    clamped = max(100, min(VIDEO_MAX_DURATION_MS, int(duration_ms)))
    full_secs = clamped // 1000
    rem_ms = clamped % 1000
    seg_count = full_secs + (1 if rem_ms >= 100 else 0)
    seg_count = max(1, min(VIDEO_MAX_SEGMENTS, seg_count))
    out: list[tuple[int, int, int, int]] = []
    for i in range(seg_count):
        s = i * 1000
        e = min(clamped, (i + 1) * 1000)
        if e <= s:
            break
        a = (s + e) // 2
        out.append((i, s, e, a))
    return out


def validate_video_evidence_timeline(ev: dict[str, Any]) -> list[dict[str, Any]]:
    """Enforces exact contiguous segment-plan validation (zero gaps!) and recomputed Merkle root (H18.6 P1-3)."""
    dur_ms = ev.get("duration_ms")
    if type(dur_ms) is not int or dur_ms < 100 or dur_ms > VIDEO_MAX_DURATION_MS:
        raise ValueError(f"Unsupported duration_ms: {dur_ms!r}")
    expected_plan = plan_video_segments(dur_ms)
    segs = ev.get("segments")
    if not isinstance(segs, list) or len(segs) != len(expected_plan):
        raise ValueError("Video segment count does not match signed duration_ms plan")
    rebuilt: list[VideoSegmentV1] = []
    for (exp_i, exp_s, exp_e, _), seg in zip(expected_plan, segs):
        if not isinstance(seg, dict):
            raise ValueError(f"Malformed segment at {exp_i}")
        if seg.get("i") != exp_i or seg.get("s") != exp_s or seg.get("e") != exp_e:
            raise ValueError(f"Video segment gap or boundary mismatch at {exp_i}")
        a = seg.get("a")
        vd = seg.get("vd")
        de = seg.get("de")
        if type(a) is not int or a < exp_s or a > exp_e or not isinstance(vd, bytes) or len(vd) != 136 or not isinstance(de, str):
            raise ValueError(f"Invalid anchor/descriptor in segment {exp_i}")
        rebuilt.append(VideoSegmentV1(idx=exp_i, start_ms=exp_s, end_ms=exp_e, anchor_ms=a, visual_desc=vd, depth_evidence=de))
    expected_root = ev.get("timeline_merkle_root")
    if compute_timeline_merkle_root(rebuilt) != expected_root:
        raise ValueError("Recomputed video timeline Merkle root mismatch")
    return segs


def align_and_evaluate_video_timeline(
    candidate_descs: list[bytes],
    ref_segments: list[dict[str, Any]],
) -> dict[str, Any]:
    """Two-stage global offset alignment + ambiguity uniqueness gate + per-second visual verification."""
    m = len(candidate_descs)
    n = len(ref_segments)
    if m == 0 or n == 0:
        return {
            "verdict": "gray_inconclusive",
            "alignment_ambiguous": True,
            "offset_seconds": 0,
            "matched_count": 0,
            "altered_seconds": [],
            "segments": [],
        }

    # Stage A: M x N pairwise tile_mean distance matrix (lower is better; <= 900 comparisons for 30s!)
    ref_descs = [MultiscaleDescriptorV2.from_bytes(bytes(seg["vd"])) for seg in ref_segments]
    cand_objs = [MultiscaleDescriptorV2.from_bytes(bytes(c)) for c in candidate_descs]
    dists = [[100.0] * n for _ in range(m)]
    div_counts = [[16] * n for _ in range(m)]
    top2_scores = [[100.0] * n for _ in range(m)]
    verdicts = [["amber_mismatch"] * n for _ in range(m)]
    for ci in range(m):
        for ri in range(n):
            ev = evaluate_multiscale_v2(ref_descs[ri], cand_objs[ci])
            dists[ci][ri] = float(ev.tile_mean)
            div_counts[ci][ri] = int(ev.divergent_tiles)
            top2_scores[ci][ri] = float(ev.top2_tile_mean)
            verdicts[ci][ri] = ev.verdict

    # Evaluate every plausible integer offset b in [-(m-1) .. (n-1)] where source_idx = cand_idx + b
    # Track BOTH best AND second-best offsets to detect static/repetitive ambiguous alignments!
    candidates_ranked: list[tuple[int, float, int]] = []  # (strong, -mean_dist, offset)
    for b in range(-(m - 1), n):
        overlap = 0
        strong = 0
        total_dist = 0.0
        for ci in range(m):
            ri = ci + b
            if 0 <= ri < n:
                overlap += 1
                d = dists[ci][ri]
                total_dist += d
                if verdicts[ci][ri] == "blue_strong_match" or (d <= 18.0 and div_counts[ci][ri] <= 2 and top2_scores[ci][ri] <= 25.0):
                    strong += 1
        if overlap == 0:
            continue
        mean_dist = total_dist / overlap
        candidates_ranked.append((strong, -mean_dist, b))

    candidates_ranked.sort(reverse=True)
    best_strong, best_neg_mean, best_offset = candidates_ranked[0]
    best_mean = -best_neg_mean
    if len(candidates_ranked) > 1:
        second_strong, second_neg_mean, _ = candidates_ranked[1]
        second_mean = -second_neg_mean
    else:
        second_strong, second_mean = 0, 100.0

    uniqueness_margin = round(second_mean - best_mean, 2)
    is_partial = (m < n or best_offset != 0)
    # Require >= 2 matched anchors AND clear uniqueness separation before claiming a precise trimmed interval!
    alignment_ambiguous = False
    if is_partial and best_strong > 0:
        if best_strong < 2:
            alignment_ambiguous = True
        elif second_strong >= best_strong and (second_mean - best_mean) < 3.5:
            alignment_ambiguous = True

    # Stage B: Build per-second alignment results at `best_offset`
    seg_results = []
    matched_count = 0
    altered_seconds = []
    out_of_range = 0
    for ci in range(m):
        ri = ci + best_offset
        if ri < 0 or ri >= n:
            out_of_range += 1
            seg_results.append({
                "cand_sec": ci,
                "source_sec": None,
                "status": "outside_source",
                "tile_mean": 100.0,
                "divergent_tiles": 16,
            })
            continue
        d = dists[ci][ri]
        div = div_counts[ci][ri]
        t2 = top2_scores[ci][ri]
        v = verdicts[ci][ri]
        if v == "blue_strong_match" or (d <= 18.0 and div <= 2 and t2 <= 25.0):
            matched_count += 1
            status = "matched"
        else:
            altered_seconds.append(ci)
            status = "altered"
        seg_results.append({
            "cand_sec": ci,
            "source_sec": None if alignment_ambiguous else ri,
            "status": status,
            "tile_mean": round(d, 2),
            "top2_tile_mean": round(t2, 2),
            "divergent_tiles": div,
        })

    limited_evidence = False
    if matched_count == 0:
        verdict = "amber_mismatch"
    elif altered_seconds or out_of_range > 0:
        verdict = "amber_visual_differences"
    elif matched_count < 2:
        # H18.6 P0-2: Minimum derivative evidence gate — 1 anchor is NEVER enough for Blue strong match!
        verdict = "gray_inconclusive"
        limited_evidence = True
        alignment_ambiguous = True
    elif is_partial:
        verdict = "blue_ambiguous_match" if alignment_ambiguous else "blue_partial_match"
    else:
        verdict = "blue_strong_match"

    return {
        "verdict": verdict,
        "limited_evidence": limited_evidence,
        "alignment_ambiguous": alignment_ambiguous,
        "uniqueness_margin": uniqueness_margin,
        "offset_seconds": None if alignment_ambiguous else best_offset,
        "source_start_sec": None if alignment_ambiguous else max(0, best_offset),
        "source_end_sec": None if alignment_ambiguous else min(n, best_offset + m),
        "source_duration_sec": n,
        "candidate_duration_sec": m,
        "matched_count": matched_count,
        "altered_seconds": altered_seconds,
        "segments": seg_results,
    }


def _mean_rgb_frame(frames: list[np.ndarray]) -> np.ndarray:
    acc = np.mean(np.stack([f.astype(np.float32) for f in frames], axis=0), axis=0)
    return np.clip(np.rint(acc), 0, 255).astype(np.uint8)


def discover_video_capability_from_frames(frames_rgb: list[np.ndarray]) -> tuple[bytes | None, dict[str, Any]]:
    """Attempts TileWM v2.1 recovery across sampled video keyframes:
    1. Fast single-keyframe pass (handles normal H.264, trimmed clips, and mid-clip splices).
    2. Coherent temporal-mean pass across keyframes (boosts SNR by sqrt(K) for heavy CRF26/540p
       social media re-encodes because our video watermark is temporally stationary!).
    """
    if not frames_rgb:
        return None, {"found": False}

    # Probe spread-out frames first (start, middle, end, then remaining)
    n = len(frames_rgb)
    probe_order: list[int] = []
    for idx in (0, n // 2, n - 1):
        if 0 <= idx < n and idx not in probe_order:
            probe_order.append(idx)
    for idx in range(n):
        if idx not in probe_order:
            probe_order.append(idx)

    for idx in probe_order:
        res = decode_tile_watermark_detailed(Image.fromarray(frames_rgb[idx]))
        if res.valid and res.payload and len(res.payload) == 16:
            return res.payload, {
                "found": True,
                "mode": "single_keyframe",
                "frame_index": idx,
                "pilot_z": round(float(res.pilot_z), 2),
                "matched_period_px": round(float(res.matched_period_px), 2),
                "scheme": VIDEO_WATERMARK_SCHEME,
            }

    # Temporal coherent averaging pass (only if all frames share identical dimensions)
    shapes = {f.shape for f in frames_rgb}
    if n >= 2 and len(shapes) == 1:
        subsets: list[tuple[str, list[np.ndarray]]] = [("temporal_mean_all", frames_rgb)]
        if n >= 4:
            mid = n // 2
            subsets.append(("temporal_mean_first_half", frames_rgb[:mid]))
            subsets.append(("temporal_mean_second_half", frames_rgb[mid:]))
        for mode_label, sub in subsets:
            mean_fr = _mean_rgb_frame(sub)
            res = decode_tile_watermark_detailed(Image.fromarray(mean_fr))
            if res.valid and res.payload and len(res.payload) == 16:
                return res.payload, {
                    "found": True,
                    "mode": mode_label,
                    "frame_count": len(sub),
                    "pilot_z": round(float(res.pilot_z), 2),
                    "matched_period_px": round(float(res.matched_period_px), 2),
                    "scheme": VIDEO_WATERMARK_SCHEME,
                }

    return None, {"found": False}
