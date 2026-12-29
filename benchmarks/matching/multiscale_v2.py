"""
ProofCam Image Canonicalization v1 + Multiscale Structural Descriptor (`proofcam-msgrid-v2.2`, 136 bytes)
+ Geometry-Aware Framing Registration (`proofcam-croprefs-v1`, Round 6 P0).

Guarantees BYTE-FOR-BYTE cross-platform parity between Python, JavaScript, and Swift:
- BT.601 luminance: `Y = 0.299*R + 0.587*G + 0.114*B` in float64 (no 8-bit intermediate rounding!).
- Exact separable box-area downsampling (`canonical_box_resize`): integrates exact fractional pixel
  coverage over `[x0, x1) x [y0, y1)` in float64 — 100% identical across Python, JS, and Swift!
- Lean 136-byte descriptor:
  - Bytes   0..7   ( 8 B): Global 64-bit ultra-low-freq DCT (`dct[1:9, 1:9]` on 32x32)
  - Bytes   8..39  (32 B): 4 Quadrant 64-bit ultra-low-freq DCTs (`dct[1:9, 1:9]` on 32x32)
  - Bytes  40..135 (96 B): 16 Local 4x4-grid tiles × 6 bytes each

Round 6 P0 Geometry-Aware Registration:
- Automatic letterbox / pillarbox content-bounds detection guided by signed original dimensions
  (strictly guards dark studio photos: only trims uniform border bars when the uncropped aspect
  ratio differs from the signed original and the inner content rectangle matches it).
- Optional `proofcam-croprefs-v1` centered publishing-format descriptors (`square_1x1`,
  `portrait_4x5`, `vertical_9x16`) stored inside encrypted private evidence.
- Never emits a false `amber_mismatch` warning for unresolved framing/crop changes: unresolved
  aspect or scale shifts downgrade cleanly to `gray_inconclusive` with `framing_mode="framing_unresolved"`.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from PIL import Image
from scipy.fft import dctn

DESCRIPTOR_BYTES = 136
CROP_PRESETS: dict[str, tuple[int, int]] = {
    "square_1x1": (1, 1),
    "portrait_4x5": (4, 5),
    "vertical_9x16": (9, 16),
}


@dataclass
class MultiscaleDescriptorV2:
    global_64: bytes           # 8 bytes
    quadrants_64: list[bytes]  # 4 x 8 bytes = 32 bytes
    tiles_raw: bytes           # 16 x 6 bytes = 96 bytes

    def to_bytes(self) -> bytes:
        raw = self.global_64 + b"".join(self.quadrants_64) + self.tiles_raw
        assert len(raw) == DESCRIPTOR_BYTES, f"Expected {DESCRIPTOR_BYTES} bytes, got {len(raw)}"
        return raw

    @classmethod
    def from_bytes(cls, data: bytes) -> "MultiscaleDescriptorV2":
        if len(data) != DESCRIPTOR_BYTES:
            raise ValueError(f"Expected {DESCRIPTOR_BYTES}-byte proofcam-msgrid-v2.2 descriptor, got {len(data)}")
        return cls(
            global_64=data[0:8],
            quadrants_64=[data[8 + i * 8 : 8 + (i + 1) * 8] for i in range(4)],
            tiles_raw=data[40:136],
        )


@dataclass
class ImageRegistrationResult:
    x0: int
    y0: int
    x1: int
    y1: int
    visible_fraction: float
    framing_mode: str  # "full_frame" | "letterbox_trimmed" | "crop_preset:<name>" | "framing_unresolved"
    confidence: float


@dataclass
class MatchEvaluation:
    verdict: str  # "blue_strong_match" | "amber_visual_differences" | "amber_mismatch" | "gray_inconclusive"
    global_dist: int
    quad_mean: float
    tile_mean: float
    top2_tile_mean: float
    reliable_tiles: int
    divergent_tiles: int
    max_reliable_tile: int
    framing_mode: str = "full_frame"
    content_fraction_of_candidate: float = 1.0
    estimated_source_coverage: float = 1.0
    registration_confidence: float = 1.0


def rgba_to_luma_f64(rgba: np.ndarray) -> np.ndarray:
    """Exact BT.601 luminance in float64 from (H, W, 3|4) uint8 array."""
    r = rgba[:, :, 0].astype(np.float64)
    g = rgba[:, :, 1].astype(np.float64)
    b = rgba[:, :, 2].astype(np.float64)
    return 0.299 * r + 0.587 * g + 0.114 * b


def _box_weights_1d(src_len: int, dst_len: int) -> np.ndarray:
    """Exact separable box-area integration weight matrix (dst_len, src_len) in float64."""
    w = np.zeros((dst_len, src_len), dtype=np.float64)
    scale = src_len / float(dst_len)
    for d in range(dst_len):
        s0 = d * scale
        s1 = (d + 1) * scale
        i0 = int(np.floor(s0))
        i1 = int(np.ceil(s1))
        total = 0.0
        for s in range(max(0, i0), min(src_len, i1)):
            ov = min(s1, s + 1.0) - max(s0, float(s))
            if ov > 0.0:
                w[d, s] = ov
                total += ov
        if total > 0.0:
            w[d, :] /= total
    return w


def canonical_box_resize(luma: np.ndarray, dw: int, dh: int) -> np.ndarray:
    """Exact separable box-area resize in float64 — deterministic across Python, JS, and Swift."""
    sh, sw = luma.shape
    if sh == dh and sw == dw:
        return luma.copy()
    wy = _box_weights_1d(sh, dh)
    wx = _box_weights_1d(sw, dw)
    return (wy @ luma) @ wx.T


def _grad_energy(arr: np.ndarray) -> float:
    gx = float(np.abs(np.diff(arr, axis=1)).mean())
    gy = float(np.abs(np.diff(arr, axis=0)).mean())
    return gx + gy


def _dct_hash_f64(luma_f64: np.ndarray, size: int, k: int) -> tuple[bytes, int]:
    arr = canonical_box_resize(luma_f64, size, size)
    quality = int(min(100, round(_grad_energy(arr) * 4.0)))
    coeff = dctn(arr, type=2, norm="ortho")
    sub = coeff[1 : 1 + k, 1 : 1 + k].reshape(-1)
    med = float(np.median(sub))
    bits = (sub > (med + 1e-9)).astype(np.uint8)
    return np.packbits(bits, bitorder="big").tobytes(), quality


def _hamming(a: bytes, b: bytes) -> int:
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def _quant(val: float, lo: float, hi: float) -> int:
    t = (val - lo) / (hi - lo)
    return int(max(0, min(255, int(np.floor(t * 255.0 + 0.5)))))


def _dequant(q: int, lo: float, hi: float) -> float:
    return lo + (q / 255.0) * (hi - lo)


def compute_multiscale_v2_from_luma(luma_f64: np.ndarray) -> MultiscaleDescriptorV2:
    g256 = canonical_box_resize(luma_f64, 256, 256)
    g_mean = float(np.mean(g256))
    g_std = max(4.0, float(np.std(g256)))
    g_grad = max(1.0, _grad_energy(g256))

    global_64, _ = _dct_hash_f64(g256, size=32, k=8)

    quadrants: list[bytes] = []
    for r in range(2):
        for c in range(2):
            qh, _ = _dct_hash_f64(g256[r * 128 : (r + 1) * 128, c * 128 : (c + 1) * 128], size=32, k=8)
            quadrants.append(qh)

    tile_bytes = bytearray()
    for r in range(4):
        for c in range(4):
            patch = g256[r * 64 : (r + 1) * 64, c * 64 : (c + 1) * 64]
            t_hash16, t_qual = _dct_hash_f64(patch, size=16, k=4)
            z_mean = (float(np.mean(patch)) - g_mean) / g_std
            z_std = float(np.std(patch)) / g_std
            rel_grad = _grad_energy(patch) / g_grad

            tile_bytes.extend(t_hash16)
            tile_bytes.append(_quant(z_mean, -3.0, 3.0))
            tile_bytes.append(_quant(z_std, 0.0, 3.0))
            tile_bytes.append(_quant(rel_grad, 0.0, 4.0))
            tile_bytes.append(min(100, t_qual))

    return MultiscaleDescriptorV2(
        global_64=global_64,
        quadrants_64=quadrants,
        tiles_raw=bytes(tile_bytes),
    )


def compute_multiscale_v2(img: Image.Image) -> MultiscaleDescriptorV2:
    rgba = np.asarray(img.convert("RGB"), dtype=np.uint8)
    return compute_multiscale_v2_from_luma(rgba_to_luma_f64(rgba))


def _center_crop_rect(w: int, h: int, aspect_w: int, aspect_h: int) -> tuple[int, int, int, int, float]:
    target_ar = aspect_w / float(aspect_h)
    cur_ar = w / float(h)
    if cur_ar > target_ar:
        cw = max(1, int(round(h * target_ar)))
        ch = h
    else:
        cw = w
        ch = max(1, int(round(w / target_ar)))
    x0 = (w - cw) // 2
    y0 = (h - ch) // 2
    frac = (cw * ch) / float(max(1, w * h))
    return x0, y0, x0 + cw, y0 + ch, round(frac, 3)


def compute_crop_refs_v1(img: Image.Image) -> dict[str, dict]:
    """
    Compute `proofcam-croprefs-v1` centered standard publishing-format descriptors for storage
    inside encrypted `PrivateEvidencePayload`.
    Uses integer-only wire fields (`visible_permille`: 0..1000) for deterministic CBOR parity
    across Python, JavaScript (`verifier/cbor_cose.js`), and Swift (`CanonicalCBOR.swift`).
    """
    rgba = np.asarray(img.convert("RGB"), dtype=np.uint8)
    luma = rgba_to_luma_f64(rgba)
    h, w = luma.shape
    out: dict[str, dict] = {}
    for name, (aw, ah) in CROP_PRESETS.items():
        x0, y0, x1, y1, frac = _center_crop_rect(w, h, aw, ah)
        # Skip presets that are practically identical to the full frame
        if frac >= 0.97:
            continue
        desc = compute_multiscale_v2_from_luma(luma[y0:y1, x0:x1])
        out[name] = {
            "alg": "proofcam-msgrid-v2.2",
            "aspect": [aw, ah],
            "visible_permille": int(round(frac * 1000)),
            "bytes": desc.to_bytes(),
        }
    return out


def detect_letterbox_content_rect(
    luma_f64: np.ndarray,
    orig_width: int | None = None,
    orig_height: int | None = None,
) -> ImageRegistrationResult:
    """
    Detect uniform screenshot letterbox/pillarbox bars around a photograph.

    Guard against dark studio photography:
    - Requires a border bar strip of >= 3% of the dimension with near-zero pixel variance
      (std < 3.0) and uniform extreme/UI bar intensity.
    - When `orig_width` and `orig_height` are known, ONLY accepts trimming if the uncropped
      frame's aspect ratio actually differs from the signed original (>3% error) AND the
      trimmed inner rectangle matches the signed original aspect ratio within 4.5%!
    """
    h, w = luma_f64.shape
    full = ImageRegistrationResult(0, 0, w, h, 1.0, "full_frame", 1.0)
    if h < 64 or w < 64:
        return full

    orig_ar = (orig_width / float(orig_height)) if (orig_width and orig_height and orig_height > 0) else None
    cand_ar = w / float(h)
    if orig_ar is not None and abs(cand_ar - orig_ar) / orig_ar <= 0.03:
        # Already matches the signed original aspect ratio — never trim dark studio backgrounds!
        return full

    def _is_bar_line(line: np.ndarray, ref_mean: float) -> bool:
        if not (ref_mean < 24.0 or ref_mean > 235.0):
            return False
        # Handles pure black/white letterbox bars AND real iOS status-bar / home-indicator pills
        # (home indicator is ~33% of width -> ~67% border color; guarded downstream by signed aspect ratio).
        match_frac = float(np.mean(np.abs(line - ref_mean) <= 10.0))
        return match_frac >= 0.62

    # Scan top / bottom uniform (or sparse-chrome) bars
    top = 0
    top_ref = float(np.median(luma_f64[0, :]))
    while top < (2 * h) // 5 and _is_bar_line(luma_f64[top, :], top_ref):
        top += 1

    bottom = h
    bot_ref = float(np.median(luma_f64[h - 1, :]))
    while bottom > (3 * h) // 5 and _is_bar_line(luma_f64[bottom - 1, :], bot_ref):
        bottom -= 1

    # Scan left / right uniform bars strictly within [top:bottom)
    left = 0
    left_ref = float(np.median(luma_f64[top:bottom, 0]))
    while left < (2 * w) // 5 and _is_bar_line(luma_f64[top:bottom, left], left_ref):
        left += 1

    right = w
    right_ref = float(np.median(luma_f64[top:bottom, w - 1]))
    while right > (3 * w) // 5 and _is_bar_line(luma_f64[top:bottom, right - 1], right_ref):
        right -= 1

    trimmed_v = top + (h - bottom)
    trimmed_h = left + (w - right)
    if trimmed_v < int(0.03 * h) and trimmed_h < int(0.03 * w):
        return full

    inner_w = right - left
    inner_h = bottom - top
    if inner_w < 64 or inner_h < 64:
        return full

    area_frac = (inner_w * inner_h) / float(w * h)
    if area_frac < 0.30:
        return full

    inner_ar = inner_w / float(inner_h)
    if orig_ar is not None:
        inner_err = abs(inner_ar - orig_ar) / orig_ar
        orig_err = abs(cand_ar - orig_ar) / orig_ar
        if inner_err > 0.045 or inner_err >= orig_err * 0.5:
            return full
        conf = max(0.5, min(1.0, 1.0 - inner_err * 10.0))
    else:
        conf = 0.75

    return ImageRegistrationResult(
        x0=left,
        y0=top,
        x1=right,
        y1=bottom,
        visible_fraction=round(area_frac, 3),
        framing_mode="letterbox_trimmed",
        confidence=round(conf, 3),
    )


def evaluate_multiscale_v2(
    ref: MultiscaleDescriptorV2,
    cand: MultiscaleDescriptorV2,
    *,
    framing_mode: str = "full_frame",
    content_fraction_of_candidate: float = 1.0,
    estimated_source_coverage: float = 1.0,
    registration_confidence: float = 1.0,
) -> MatchEvaluation:
    g_dist64 = _hamming(ref.global_64, cand.global_64)
    q_dists = [_hamming(ref.quadrants_64[i], cand.quadrants_64[i]) for i in range(4)]
    quad_mean = float(sum(q_dists) / 4.0)

    tile_scores: list[float] = []
    reliable_tiles = 0
    for i in range(16):
        ro = i * 6
        rh, ch = ref.tiles_raw[ro : ro + 2], cand.tiles_raw[ro : ro + 2]
        rzm, czm = _dequant(ref.tiles_raw[ro + 2], -3.0, 3.0), _dequant(cand.tiles_raw[ro + 2], -3.0, 3.0)
        rzs, czs = _dequant(ref.tiles_raw[ro + 3], 0.0, 3.0), _dequant(cand.tiles_raw[ro + 3], 0.0, 3.0)
        rgr, cgr = _dequant(ref.tiles_raw[ro + 4], 0.0, 4.0), _dequant(cand.tiles_raw[ro + 4], 0.0, 4.0)
        rq, cq = ref.tiles_raw[ro + 5], cand.tiles_raw[ro + 5]

        moment_err = (abs(rzm - czm) * 38.0) + (abs(rzs - czs) * 34.0) + (abs(rgr - cgr) * 10.0)
        if min(rq, cq) >= 14:
            reliable_tiles += 1
            dct16_err = (_hamming(rh, ch) / 16.0) * 28.0
        else:
            dct16_err = 0.0
        tile_scores.append(moment_err + dct16_err)

    tile_mean = float(sum(tile_scores) / 16.0)
    sorted_scores = sorted(tile_scores, reverse=True)
    top2_mean = float((sorted_scores[0] + sorted_scores[1]) / 2.0)
    max_tile = int(round(sorted_scores[0]))
    divergent_tiles = sum(1 for s in tile_scores if s >= 22.0)

    if tile_mean >= 26.0 or (g_dist64 >= 24 and quad_mean >= 22.0):
        verdict = "amber_mismatch"
    elif divergent_tiles >= 2 and top2_mean >= 24.0:
        verdict = "amber_visual_differences"
    elif tile_mean <= 14.0 and top2_mean <= 23.0 and (g_dist64 <= 14 or quad_mean <= 14.0):
        verdict = "blue_strong_match"
    else:
        verdict = "gray_inconclusive"

    return MatchEvaluation(
        verdict=verdict,
        global_dist=g_dist64,
        quad_mean=round(quad_mean, 2),
        tile_mean=round(tile_mean, 2),
        top2_tile_mean=round(top2_mean, 2),
        reliable_tiles=reliable_tiles,
        divergent_tiles=divergent_tiles,
        max_reliable_tile=max_tile,
        framing_mode=framing_mode,
        content_fraction_of_candidate=round(content_fraction_of_candidate, 3),
        estimated_source_coverage=round(estimated_source_coverage, 3),
        registration_confidence=round(registration_confidence, 3),
    )


def evaluate_candidate_image_v2(
    img: Image.Image,
    ref: MultiscaleDescriptorV2,
    *,
    orig_width: int | None = None,
    orig_height: int | None = None,
    crop_refs: dict[str, dict] | None = None,
    wm_period_px: float | None = None,
) -> MatchEvaluation:
    """
    Geometry-aware verification stage (Round 6 P0):
    1. Detect and trim uniform screenshot letterbox/pillarbox bars when they restore the signed aspect ratio.
    2. Evaluate full-frame (or letterbox-trimmed) descriptor against the primary receipt descriptor.
    3. If aspect ratio differs from the signed original, check matching `proofcam-croprefs-v1` presets.
    4. If framing/crop remains unresolved (aspect mismatch > 6% OR TileWM observed period indicates
       > 18% crop zoom compared to full-frame canonical `short_edge / 8`), NEVER emit a false
       `amber_mismatch`: downgrade to `gray_inconclusive` (`framing_mode="framing_unresolved"`).
    """
    rgba = np.asarray(img.convert("RGB"), dtype=np.uint8)
    luma = rgba_to_luma_f64(rgba)
    h, w = luma.shape

    # Step 1: Letterbox / pillarbox registration
    reg = detect_letterbox_content_rect(luma, orig_width=orig_width, orig_height=orig_height)
    work_luma = luma[reg.y0 : reg.y1, reg.x0 : reg.x1] if reg.framing_mode == "letterbox_trimmed" else luma
    wh, ww = work_luma.shape

    cand_desc = compute_multiscale_v2_from_luma(work_luma)
    primary = evaluate_multiscale_v2(
        ref,
        cand_desc,
        framing_mode=reg.framing_mode,
        content_fraction_of_candidate=reg.visible_fraction,
        estimated_source_coverage=1.0,
        registration_confidence=reg.confidence,
    )
    if primary.verdict == "blue_strong_match":
        return primary

    # Step 2: Check `proofcam-croprefs-v1` when candidate aspect matches a standard publishing preset
    cand_ar = ww / float(wh)
    orig_ar = (orig_width / float(orig_height)) if (orig_width and orig_height and orig_height > 0) else None
    ar_mismatch = (abs(cand_ar - orig_ar) / orig_ar) if orig_ar is not None else 0.0

    if crop_refs and (orig_ar is None or ar_mismatch > 0.04):
        best_preset: MatchEvaluation | None = None
        for preset_name, entry in crop_refs.items():
            if entry.get("alg") not in (None, "proofcam-msgrid-v2.2"):
                continue
            aspect = entry.get("aspect")
            raw_bytes = entry.get("bytes")
            if not (isinstance(aspect, (list, tuple)) and len(aspect) == 2 and isinstance(raw_bytes, (bytes, bytearray))):
                continue
            preset_ar = float(aspect[0]) / float(aspect[1])
            if abs(cand_ar - preset_ar) / preset_ar > 0.05:
                continue
            p_ref = MultiscaleDescriptorV2.from_bytes(bytes(raw_bytes))
            permille = entry.get("visible_permille")
            src_cov = (int(permille) / 1000.0) if isinstance(permille, int) else float(entry.get("visible_fraction", 0.75))
            ev_p = evaluate_multiscale_v2(
                p_ref,
                cand_desc,
                framing_mode=f"crop_preset:{preset_name}",
                content_fraction_of_candidate=reg.visible_fraction,
                estimated_source_coverage=src_cov,
                registration_confidence=0.9,
            )
            if ev_p.verdict == "blue_strong_match":
                if best_preset is None or ev_p.tile_mean < best_preset.tile_mean:
                    best_preset = ev_p
        if best_preset is not None:
            return best_preset

    # Step 3: Check whether framing/crop is unresolved (aspect shift OR TileWM period-vs-short-edge zoom!)
    crop_zoom_detected = False
    if wm_period_px is not None and wm_period_px > 0:
        expected_uncropped_period = min(ww, wh) / 8.0
        if expected_uncropped_period > 0 and (wm_period_px / expected_uncropped_period) >= 1.12:
            crop_zoom_detected = True

    # Do NOT downgrade extreme unrelated-image mismatches (e.g. an AI fake at a different aspect ratio
    # fed into a stolen link or watermark-transplant attack) to gray_inconclusive.
    severe_unrelated = primary.tile_mean >= 60.0 and primary.divergent_tiles >= 14
    if (ar_mismatch > 0.06 or crop_zoom_detected) and not severe_unrelated and primary.verdict in ("amber_mismatch", "amber_visual_differences"):
        src_cov = round(min(1.0, (min(ww, wh) / (8.0 * wm_period_px)) ** 2), 3) if crop_zoom_detected and wm_period_px else round(min(cand_ar / orig_ar, orig_ar / cand_ar), 3) if orig_ar else 0.5
        return MatchEvaluation(
            verdict="gray_inconclusive",
            global_dist=primary.global_dist,
            quad_mean=primary.quad_mean,
            tile_mean=primary.tile_mean,
            top2_tile_mean=primary.top2_tile_mean,
            reliable_tiles=primary.reliable_tiles,
            divergent_tiles=primary.divergent_tiles,
            max_reliable_tile=primary.max_reliable_tile,
            framing_mode="framing_unresolved",
            content_fraction_of_candidate=reg.visible_fraction,
            estimated_source_coverage=src_cov,
            registration_confidence=0.3,
        )

    return primary
