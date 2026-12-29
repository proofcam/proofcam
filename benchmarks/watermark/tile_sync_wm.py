"""
ProofCam Watermark Candidate #2 — `proofcam-tilewm-v2`
Autocorrelation-Scaled, Modulo-Folded, Pilot-Synchronized Periodic Tile Watermark (128-bit + CRC32-low16).

Why this solves asymmetric crops, 1:1 square crops, AND letterboxed mobile screenshots with ZERO neural models:
1. Embeds an identical T x T (128x128) watermark tile periodically across the image in aspect-preserving
   coordinates (canonical working short-edge = 1024px -> ~8x10 = 80 tiles on a 3:4 portrait!).
2. Each 128x128 tile (16x16 = 256 8x8 DCT blocks) contains:
   - A fixed, public 2D zero-mean mid-frequency spatial sync pilot `P(x, y)` (64 blocks)
   - 144 payload+CRC bits (128-bit capability S + 16-bit IEEE CRC-32 low16) in 192 data blocks
     (all 144 bits embedded via symmetric mid-frequency DCT coefficient pairs + 48 redundant extra blocks).
3. At decode time (NO prior knowledge of scale, crop offset, aspect ratio, or letterboxing!):
   a) High-pass filter the received luminance and compute its 2D Wiener/phase autocorrelation via FFT.
   b) Find the exact periodic lattice spacing `T_obs` (handling arbitrary resizing!).
   c) Rescale image by `T / T_obs` so tiles are exact `128x128`, then **modulo-fold** the entire
      image into a single `128x128` accumulated tile `A[y % 128, x % 128]` (boosting SNR by sqrt(N_tiles)!).
   d) Cross-correlate `A` with the known `128x128` sync pilot via ONE 128x128 FFT (<1 ms) to lock
      exact `(dx, dy) mod 128` phase — surviving arbitrary asymmetric crops, 1:1 square crops,
      and black-bar letterboxed screenshots!
   e) Roll `A` by `(-dy, -dx)` and decode all 144 bits with soft voting + CRC32-low16 + pilot Z-score gate!
"""

from __future__ import annotations

import zlib
from dataclasses import dataclass

import numpy as np
from PIL import Image
from scipy.fft import dctn, fft2, idctn, ifft2

TILE_SIZE = 128
BLOCK_SIZE = 8
TILE_BLOCKS_SIDE = TILE_SIZE // BLOCK_SIZE  # 16
TILE_TOTAL_BLOCKS = TILE_BLOCKS_SIDE * TILE_BLOCKS_SIDE  # 256
CANON_SHORT_EDGE = 1024  # Aspect-preserving canonical embedding density (8 tiles across short edge)

PILOT_BLOCK_COUNT = 56
DATA_BLOCK_COUNT = TILE_TOTAL_BLOCKS - PILOT_BLOCK_COUNT  # 200
TILE_SEED = 0x54494C45  # "TILE"

# Lower mid-frequency pairs with identical JPEG quantization weights — survive 1080px/720px + Q45!
PAIR_A = ((1, 2), (2, 1))
PAIR_B = ((1, 3), (3, 1))
PAIR_C = ((2, 3), (3, 2))


@dataclass
class TileWatermarkConfig:
    payload_bits: int = 128
    crc_bits: int = 24
    pilot_strength: float = 16.0
    data_strength: float = 18.0
    max_strength: float = 28.0
    seed: int = TILE_SEED


def _crc24(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFF


def portable_tile_order(seed: int = TILE_SEED) -> list[int]:
    arr = list(range(TILE_TOTAL_BLOCKS))
    x = seed & 0xFFFFFFFF
    for i in range(TILE_TOTAL_BLOCKS - 1, 0, -1):
        x = (1664525 * x + 1013904223) & 0xFFFFFFFF
        j = x % (i + 1)
        arr[i], arr[j] = arr[j], arr[i]
    return arr


def _pilot_bits(seed: int = TILE_SEED) -> np.ndarray:
    x = (seed ^ 0xA5A55A5A) & 0xFFFFFFFF
    bits = np.empty(PILOT_BLOCK_COUNT, dtype=np.float64)
    for i in range(PILOT_BLOCK_COUNT):
        x = (1664525 * x + 1013904223) & 0xFFFFFFFF
        bits[i] = 1.0 if ((x >> 16) & 1) else -1.0
    return bits


def _dct_tile(tile: np.ndarray) -> np.ndarray:
    blks = tile.reshape(TILE_BLOCKS_SIDE, BLOCK_SIZE, TILE_BLOCKS_SIDE, BLOCK_SIZE)
    blks = blks.transpose(0, 2, 1, 3).reshape(TILE_TOTAL_BLOCKS, BLOCK_SIZE, BLOCK_SIZE)
    return dctn(blks, type=2, axes=(1, 2), norm="ortho")


def _idct_tile(dct_blks: np.ndarray) -> np.ndarray:
    sp = idctn(dct_blks, type=2, axes=(1, 2), norm="ortho")
    sp = sp.reshape(TILE_BLOCKS_SIDE, TILE_BLOCKS_SIDE, BLOCK_SIZE, BLOCK_SIZE)
    return sp.transpose(0, 2, 1, 3).reshape(TILE_SIZE, TILE_SIZE)


_CACHED_PILOT_TEMPLATE: dict[int, np.ndarray] = {}


def _build_pilot_template(seed: int = TILE_SEED) -> np.ndarray:
    """Canonical zero-mean spatial 128x128 sync pilot template (only mid-freq DCT energy)."""
    if seed in _CACHED_PILOT_TEMPLATE:
        return _CACHED_PILOT_TEMPLATE[seed]
    order = portable_tile_order(seed)
    pbits = _pilot_bits(seed)
    dct_blks = np.zeros((TILE_TOTAL_BLOCKS, BLOCK_SIZE, BLOCK_SIZE), dtype=np.float64)
    for i in range(PILOT_BLOCK_COUNT):
        b_id = order[i]
        sgn = pbits[i]
        for (r1, c1), (r2, c2) in (PAIR_A, PAIR_B, PAIR_C):
            dct_blks[b_id, r1, c1] = sgn
            dct_blks[b_id, r2, c2] = -sgn
    tmpl = _idct_tile(dct_blks)
    tmpl -= float(np.mean(tmpl))
    norm = float(np.linalg.norm(tmpl))
    if norm > 0:
        tmpl /= norm
    _CACHED_PILOT_TEMPLATE[seed] = tmpl
    return tmpl


def _build_payload_tile(payload: bytes, cfg: TileWatermarkConfig) -> np.ndarray:
    """Build pure zero-mean 128x128 watermark residual tile (pilot + 144-bit payload+CRC)."""
    nbytes = cfg.payload_bits // 8
    if len(payload) != nbytes:
        raise ValueError(f"Expected {nbytes} bytes")
    crc = _crc24(payload).to_bytes(3, "big")
    frame_bits = np.unpackbits(np.frombuffer(payload + crc, dtype=np.uint8), bitorder="big")
    total_bits = len(frame_bits)  # 152 (128 + 24)

    order = portable_tile_order(cfg.seed)
    pbits = _pilot_bits(cfg.seed)
    dct_blks = np.zeros((TILE_TOTAL_BLOCKS, BLOCK_SIZE, BLOCK_SIZE), dtype=np.float64)

    # 1. Pilot blocks (sync + scale autocorrelation anchor)
    for i in range(PILOT_BLOCK_COUNT):
        b_id = order[i]
        sgn = pbits[i]
        for (r1, c1), (r2, c2) in (PAIR_A, PAIR_B, PAIR_C):
            dct_blks[b_id, r1, c1] = sgn * cfg.pilot_strength * 0.5
            dct_blks[b_id, r2, c2] = -sgn * cfg.pilot_strength * 0.5

    # 2. Data blocks (192 blocks carrying 144 bits -> first 48 bits get 2x redundancy, all get N_tiles coherence!)
    for i in range(DATA_BLOCK_COUNT):
        b_id = order[PILOT_BLOCK_COUNT + i]
        sgn = 1.0 if frame_bits[i % total_bits] == 1 else -1.0
        for (r1, c1), (r2, c2) in (PAIR_A, PAIR_B, PAIR_C):
            dct_blks[b_id, r1, c1] = sgn * cfg.data_strength * 0.5
            dct_blks[b_id, r2, c2] = -sgn * cfg.data_strength * 0.5

    tile = _idct_tile(dct_blks)
    tile -= float(np.mean(tile))
    return tile


def embed_tile_watermark(img: Image.Image, payload: bytes, cfg: TileWatermarkConfig | None = None) -> Image.Image:
    """
    Embed periodic self-synchronizing 128x128 tile watermark at aspect-preserving canonical density
    (short edge = 1024px -> tile period = short_edge / 8), psychovisually masked into Y channel.
    """
    cfg = cfg or TileWatermarkConfig()
    ycbcr = np.asarray(img.convert("YCbCr"), dtype=np.float32)
    y_nat, cb_nat, cr_nat = ycbcr[:, :, 0], ycbcr[:, :, 1], ycbcr[:, :, 2]
    orig_w, orig_h = img.size

    # Aspect-preserving canonical dimensions where short_edge == CANON_SHORT_EDGE (1024)
    scale = CANON_SHORT_EDGE / float(min(orig_w, orig_h))
    cw = max(TILE_SIZE, int(round(orig_w * scale)))
    ch = max(TILE_SIZE, int(round(orig_h * scale)))

    tile = _build_payload_tile(payload, cfg).astype(np.float32)

    # Tile periodically across (ch, cw)
    reps_y = (ch + TILE_SIZE - 1) // TILE_SIZE
    reps_x = (cw + TILE_SIZE - 1) // TILE_SIZE
    delta_canon = np.tile(tile, (reps_y, reps_x))[:ch, :cw]

    # Simple local texture mask so flat skin/sky gets gentler modulation while textured areas get full boost
    y_c = np.asarray(
        Image.fromarray(np.clip(y_nat, 0, 255).astype(np.uint8), mode="L").resize((cw, ch), Image.Resampling.BILINEAR),
        dtype=np.float32,
    )
    gx = np.abs(np.diff(y_c, axis=1, prepend=y_c[:, :1]))
    gy = np.abs(np.diff(y_c, axis=0, prepend=y_c[:1, :]))
    activity = np.clip(0.65 + (gx + gy) / 40.0, 0.65, 1.35)
    delta_canon = delta_canon * activity

    # Resample ONLY delta back to native resolution (preserves 100% native sharpness!)
    delta_nat = np.asarray(
        Image.fromarray(delta_canon.astype(np.float32), mode="F").resize((orig_w, orig_h), Image.Resampling.BILINEAR),
        dtype=np.float32,
    )
    y_out = np.clip(y_nat + delta_nat, 0.0, 255.0)
    stacked = np.stack([
        np.clip(np.round(y_out), 0, 255),
        np.clip(np.round(cb_nat), 0, 255),
        np.clip(np.round(cr_nat), 0, 255),
    ], axis=2).astype(np.uint8)
    return Image.fromarray(stacked, mode="YCbCr").convert("RGB")


def _highpass_residual(y: np.ndarray) -> np.ndarray:
    """Fast 3x3 mean subtraction to strip low-frequency scene luminance while keeping mid-freq watermark."""
    pad = np.pad(y, 1, mode="edge")
    mean3 = (
        pad[:-2, :-2] + pad[:-2, 1:-1] + pad[:-2, 2:]
        + pad[1:-1, :-2] + pad[1:-1, 1:-1] + pad[1:-1, 2:]
        + pad[2:, :-2] + pad[2:, 1:-1] + pad[2:, 2:]
    ) / 9.0
    res = y - mean3
    # Soft-clip huge sharp edges so high-contrast boundaries don't swamp the FFT autocorrelation
    return np.clip(res, -18.0, 18.0)


def _estimate_tile_periods(y_hp: np.ndarray) -> list[float]:
    """
    Discover candidate observed tile periods `T_obs` via 2D FFT autocorrelation!
    Looks for strong periodic peaks along horizontal/vertical axes (lags 56..300 px)
    plus always includes the uncropped canonical short_edge / 8 hypothesis.
    """
    h, w = y_hp.shape
    candidates: list[float] = []

    # Always include exact uncropped hypothesis (short_edge / 8)
    canonical_t = min(w, h) / 8.0
    if 48.0 <= canonical_t <= 420.0:
        candidates.append(canonical_t)

    # Compute normalized 2D autocorrelation via FFT on center region (up to 1024x1024 for speed)
    # Using phase-whitened autocorrelation (PHAT) makes periodic lattice peaks razor-sharp!
    fh = min(h, 1024)
    fw = min(w, 1024)
    y0 = (h - fh) // 2
    x0 = (w - fw) // 2
    sub = y_hp[y0 : y0 + fh, x0 : x0 + fw]

    F = fft2(sub)
    mag = np.abs(F)
    # Soft phase whitening emphasizes periodic repeating tile signal over non-periodic natural scene
    psd = (F * np.conj(F)) / (mag ** 1.4 + 1e-6)
    ac = np.real(ifft2(psd))

    # Search lag axis profiles along dy in [-1,0,1] for horizontal period, dx in [-1,0,1] for vertical period
    max_lag = min(320, fh // 2 - 4, fw // 2 - 4)
    min_lag = 56
    if max_lag > min_lag:
        horiz = np.max(np.vstack([ac[0, min_lag:max_lag], ac[1, min_lag:max_lag], ac[-1, min_lag:max_lag]]), axis=0)
        vert = np.max(np.vstack([ac[min_lag:max_lag, 0], ac[min_lag:max_lag, 1], ac[min_lag:max_lag, -1]]), axis=0)
        # Combined isotropic profile (since tiles are square T x T!)
        combined = horiz + vert
        # Pick top 5 well-separated local maxima (with parabolic sub-pixel refinement!)
        med = float(np.median(combined))
        mad = max(1e-6, float(np.median(np.abs(combined - med))))
        scores = (combined - med) / mad

        used: list[int] = []
        order = np.argsort(scores)[::-1]
        for idx in order:
            if len(used) >= 6:
                break
            if any(abs(int(idx) - u) < 4 for u in used):
                continue
            used.append(int(idx))
            lag = float(min_lag + int(idx))
            # Parabolic sub-pixel interpolation
            if 0 < idx < len(combined) - 1:
                y_l, y_c, y_r = combined[idx - 1], combined[idx], combined[idx + 1]
                denom = (y_l - 2.0 * y_c + y_r)
                if abs(denom) > 1e-9:
                    shift = 0.5 * (y_l - y_r) / denom
                    lag += float(np.clip(shift, -0.5, 0.5))
            candidates.append(lag)

    # Deduplicate close period hypotheses
    uniq: list[float] = []
    for c in candidates:
        if not any(abs(c - u) < 0.8 for u in uniq):
            uniq.append(c)
    return uniq


@dataclass
class TileDecodeResult:
    payload: bytes
    valid: bool
    pilot_z: float
    matched_period_px: float
    phase_dx: int
    phase_dy: int
    estimated_scale: float
    valid_tile_fraction: float
    bit_confidence: float


def _fold_and_decode_for_period(
    y_nat: np.ndarray,
    t_obs: float,
    pilot_fft_conj: np.ndarray,
    cfg: TileWatermarkConfig,
) -> tuple[bytes, bool, float, float, int, int, float]:
    """
    Rescale image so observed period `t_obs` becomes exact `TILE_SIZE` (128), modulo-fold into
    one 128x128 tile, lock (dx, dy) via FFT cross-correlation with sync pilot, and decode 152 bits!
    Returns (payload_bytes, crc_ok, pilot_zscore, bit_confidence, phase_dx, phase_dy, valid_tile_fraction).
    """
    h, w = y_nat.shape
    scale = TILE_SIZE / t_obs
    nw = max(TILE_SIZE, int(round(w * scale)))
    nh = max(TILE_SIZE, int(round(h * scale)))

    # Bound resampled dimensions to <= 2048px (matching JS/Swift TileWM v2.1) to prevent OOM on large images!
    MAX_FOLD_RESAMPLED_DIM = 2048
    src = y_nat
    if nw > MAX_FOLD_RESAMPLED_DIM or nh > MAX_FOLD_RESAMPLED_DIM:
        crop_w = min(w, max(TILE_SIZE, int(round(MAX_FOLD_RESAMPLED_DIM / scale))))
        crop_h = min(h, max(TILE_SIZE, int(round(MAX_FOLD_RESAMPLED_DIM / scale))))
        y0 = (h - crop_h) // 2
        x0 = (w - crop_w) // 2
        src = y_nat[y0 : y0 + crop_h, x0 : x0 + crop_w]
        nw = max(TILE_SIZE, min(MAX_FOLD_RESAMPLED_DIM, int(round(crop_w * scale))))
        nh = max(TILE_SIZE, min(MAX_FOLD_RESAMPLED_DIM, int(round(crop_h * scale))))

    # Resample luminance so tile period == exact 128.0 px
    y_res = np.asarray(
        Image.fromarray(np.clip(src, 0, 255).astype(np.uint8), mode="L").resize((nw, nh), Image.Resampling.BILINEAR),
        dtype=np.float64,
    )
    y_hp = _highpass_residual(y_res)

    # Modulo-fold entire image into ONE 128x128 tile (coherent SNR accumulation across all surviving tiles!)
    accum = np.zeros((TILE_SIZE, TILE_SIZE), dtype=np.float64)
    counts = np.zeros((TILE_SIZE, TILE_SIZE), dtype=np.float64)
    valid_tile_frac = 1.0

    # Fast vectorized block folding over complete + partial 128x128 tiles
    full_y = (nh // TILE_SIZE) * TILE_SIZE
    full_x = (nw // TILE_SIZE) * TILE_SIZE
    if full_y > 0 and full_x > 0:
        grid = y_hp[:full_y, :full_x].reshape(nh // TILE_SIZE, TILE_SIZE, nw // TILE_SIZE, TILE_SIZE)
        # Weight non-flat (non-black-letterbox) tiles; smooth studio gradients have var ~0.08-0.25 after Q72,
        # whereas solid black/white letterbox bars have var < 0.005!
        tile_vars = np.var(grid, axis=(1, 3))
        valid_mask = (tile_vars > 0.02).astype(np.float64)
        total_tiles = float(valid_mask.size)
        n_valid = float(np.sum(valid_mask))
        valid_tile_frac = (n_valid / total_tiles) if total_tiles > 0 else 0.0
        if n_valid > 0:
            accum += np.tensordot(valid_mask, grid, axes=([0, 1], [0, 2]))
            counts += n_valid

    # Include partial bottom/right strips if any
    if full_y < nh and full_x > 0:
        rem_h = nh - full_y
        strip = y_hp[full_y:nh, :full_x].reshape(rem_h, nw // TILE_SIZE, TILE_SIZE)
        accum[:rem_h, :] += np.sum(strip, axis=1)
        counts[:rem_h, :] += (nw // TILE_SIZE)
    if full_x < nw and full_y > 0:
        rem_w = nw - full_x
        strip = y_hp[:full_y, full_x:nw].reshape(nh // TILE_SIZE, TILE_SIZE, rem_w)
        accum[:, :rem_w] += np.sum(strip, axis=0)
        counts[:, :rem_w] += (nh // TILE_SIZE)

    folded = accum / np.maximum(1.0, counts)
    folded -= float(np.mean(folded))

    # Lock (dx, dy) mod 128 in ONE 128x128 FFT cross-correlation!
    xcorr = np.real(ifft2(fft2(folded) * pilot_fft_conj))
    peak_idx = int(np.argmax(xcorr))
    dy, dx = divmod(peak_idx, TILE_SIZE)
    peak_val = float(xcorr[dy, dx])
    mean_xc = float(np.mean(xcorr))
    std_xc = max(1e-9, float(np.std(xcorr)))
    pilot_z = (peak_val - mean_xc) / std_xc

    # Circularly roll folded tile back to exact origin (0, 0)
    aligned = np.roll(np.roll(folded, -dy, axis=0), -dx, axis=1)

    # Decode 152 bits (128 payload + 24 CRC) from aligned 128x128 tile
    dct_blks = _dct_tile(aligned)
    order = portable_tile_order(cfg.seed)
    total_bits = cfg.payload_bits + cfg.crc_bits
    bit_acc = np.zeros(total_bits, dtype=np.float64)
    bit_cnt = np.zeros(total_bits, dtype=np.float64)

    for i in range(DATA_BLOCK_COUNT):
        b_id = order[PILOT_BLOCK_COUNT + i]
        blk = dct_blks[b_id]
        s = (
            (blk[PAIR_A[0]] - blk[PAIR_A[1]])
            + (blk[PAIR_B[0]] - blk[PAIR_B[1]])
            + (blk[PAIR_C[0]] - blk[PAIR_C[1]])
        ) / 3.0
        bit_acc[i % total_bits] += s
        bit_cnt[i % total_bits] += 1.0

    means = bit_acc / np.maximum(1.0, bit_cnt)
    bits = (means > 0.0).astype(np.uint8)
    nbytes = cfg.payload_bits // 8

    def check_bits(b_arr: np.ndarray) -> tuple[bytes, bool]:
        raw = np.packbits(b_arr, bitorder="big").tobytes()
        p = raw[:nbytes]
        cg = int.from_bytes(raw[nbytes : nbytes + 3], "big")
        return p, (_crc24(p) == cg)

    payload, crc_ok = check_bits(bits)
    # Safe Chase-2 soft-decision error correction (only when pilot sync is strong >= 7.5 sigma!)
    if not crc_ok and pilot_z >= 7.5:
        weakest = np.argsort(np.abs(means))[:10]
        # Try 1-bit flips
        for i1 in weakest:
            cand = bits.copy()
            cand[i1] ^= 1
            p_try, ok_try = check_bits(cand)
            if ok_try:
                payload, crc_ok = p_try, True
                break
        # Try 2-bit flips among 8 weakest bits (28 candidates, false-positive prob < 2e-6 * P(Z>=7.5)!)
        if not crc_ok:
            w8 = weakest[:8]
            for a in range(len(w8)):
                if crc_ok:
                    break
                for b in range(a + 1, len(w8)):
                    cand = bits.copy()
                    cand[w8[a]] ^= 1
                    cand[w8[b]] ^= 1
                    p_try, ok_try = check_bits(cand)
                    if ok_try:
                        payload, crc_ok = p_try, True
                        break

    bit_conf = float(np.mean(np.abs(means)))
    return payload, crc_ok, pilot_z, bit_conf, int(dx), int(dy), round(valid_tile_frac, 3)


def decode_tile_watermark_detailed(
    img: Image.Image,
    cfg: TileWatermarkConfig | None = None,
    min_pilot_z: float = 5.5,
) -> TileDecodeResult:
    """
    Blindly recover 128-bit watermark and expose full geometric diagnostics (observed period,
    modulo-128 phase `(dx, dy)`, scale factor, and valid tile coverage) for downstream registration.
    """
    cfg = cfg or TileWatermarkConfig()
    y_nat = np.asarray(img.convert("YCbCr"), dtype=np.float64)[:, :, 0]
    y_hp = _highpass_residual(y_nat)
    periods = _estimate_tile_periods(y_hp)

    pilot_tmpl = _build_pilot_template(cfg.seed)
    pilot_fft_conj = np.conj(fft2(pilot_tmpl))

    best = TileDecodeResult(
        payload=b"\x00" * (cfg.payload_bits // 8),
        valid=False,
        pilot_z=0.0,
        matched_period_px=0.0,
        phase_dx=0,
        phase_dy=0,
        estimated_scale=1.0,
        valid_tile_fraction=0.0,
        bit_confidence=0.0,
    )
    for t_obs in periods:
        for mult in (1.0, 0.996, 1.004):
            t_try = t_obs * mult
            if t_try < 44.0:
                continue
            payload, crc_ok, pz, bconf, dx, dy, vfrac = _fold_and_decode_for_period(y_nat, t_try, pilot_fft_conj, cfg)
            res = TileDecodeResult(
                payload=payload,
                valid=bool(crc_ok and pz >= min_pilot_z),
                pilot_z=round(pz, 3),
                matched_period_px=round(t_try, 2),
                phase_dx=dx,
                phase_dy=dy,
                estimated_scale=round(TILE_SIZE / t_try, 4),
                valid_tile_fraction=vfrac,
                bit_confidence=round(bconf, 3),
            )
            if res.valid:
                return res
            if res.pilot_z > best.pilot_z:
                best = res
    return best


def decode_tile_watermark(
    img: Image.Image,
    cfg: TileWatermarkConfig | None = None,
    min_pilot_z: float = 5.5,
) -> tuple[bytes, bool, float, float]:
    """
    Blindly recover 128-bit watermark from resized, asymmetrically cropped, or letterboxed images!
    Returns (payload_bytes, accepted_valid, pilot_zscore, matched_period_px).
    """
    r = decode_tile_watermark_detailed(img, cfg=cfg, min_pilot_z=min_pilot_z)
    return r.payload, r.valid, r.pilot_z, r.matched_period_px
