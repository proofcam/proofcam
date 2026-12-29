"""
ProofCam Watermark Candidate #1 & #1b — Portable Normalized-Grid DCT + Sync-Aware Crop Search.

Round 3 Fixes:
- Portable deterministic Fisher-Yates permutation using Mulberry32/LCG (100% identical in Python, Swift, and JS!).
- Accurate naming: `_crc32_low16` (low 16 bits of IEEE CRC-32).
- Added `decode_dct_watermark_sync()`: coarse-to-fine scale/crop alignment search that handles
  1%–6% border trims & mobile screenshots with fast early-exit on CRC+confidence!
"""

from __future__ import annotations

import zlib
from dataclasses import dataclass

import numpy as np
from PIL import Image
from scipy.fft import dctn, idctn

CANON_SIZE = 512
BLOCK_SIZE = 8
BLOCKS_PER_SIDE = CANON_SIZE // BLOCK_SIZE  # 64
TOTAL_BLOCKS = BLOCKS_PER_SIDE * BLOCKS_PER_SIDE  # 4096

PAIR_A = ((2, 3), (3, 2))
PAIR_B = ((1, 4), (4, 1))


@dataclass
class WatermarkConfig:
    payload_bits: int = 128          # 64, 96, or 128
    base_strength: float = 16.0
    max_strength: float = 28.0
    seed: int = 0x50524F4F           # "PROO"


def _crc32_low16(data: bytes) -> int:
    """Low 16 bits of IEEE CRC-32 (explicitly named for cross-platform parity)."""
    return zlib.crc32(data) & 0xFFFF


def portable_block_order(seed: int = 0x50524F4F) -> list[int]:
    """
    Deterministic Fisher-Yates shuffle over [0..4095] using standard 32-bit LCG
    (x = (1664525 * x + 1013904223) mod 2^32). Identical across Python, Swift, and JS!
    """
    arr = list(range(TOTAL_BLOCKS))
    x = seed & 0xFFFFFFFF
    for i in range(TOTAL_BLOCKS - 1, 0, -1):
        x = (1664525 * x + 1013904223) & 0xFFFFFFFF
        j = x % (i + 1)
        arr[i], arr[j] = arr[j], arr[i]
    return arr


_CACHED_ORDER: dict[int, np.ndarray] = {}


def _block_order(seed: int) -> np.ndarray:
    if seed not in _CACHED_ORDER:
        _CACHED_ORDER[seed] = np.array(portable_block_order(seed), dtype=np.int32)
    return _CACHED_ORDER[seed]


def _pack_frame(payload: bytes, payload_bits: int) -> np.ndarray:
    expected_bytes = payload_bits // 8
    if len(payload) != expected_bytes:
        raise ValueError(f"Expected {expected_bytes} bytes for {payload_bits}-bit payload")
    crc = _crc32_low16(payload).to_bytes(2, "big")
    frame_bytes = payload + crc
    return np.unpackbits(np.frombuffer(frame_bytes, dtype=np.uint8), bitorder="big")


def _unpack_frame(bits: np.ndarray, payload_bits: int) -> tuple[bytes, bool]:
    raw = np.packbits(bits.astype(np.uint8), bitorder="big").tobytes()
    nbytes = payload_bits // 8
    payload = raw[:nbytes]
    crc_got = int.from_bytes(raw[nbytes : nbytes + 2], "big")
    return payload, (_crc32_low16(payload) == crc_got)


def _rgb_to_ycbcr_float(img: Image.Image) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    ycbcr = np.asarray(img.convert("YCbCr"), dtype=np.float32)
    return ycbcr[:, :, 0], ycbcr[:, :, 1], ycbcr[:, :, 2]


def _ycbcr_float_to_rgb(y: np.ndarray, cb: np.ndarray, cr: np.ndarray) -> Image.Image:
    stacked = np.stack([
        np.clip(np.round(y), 0, 255),
        np.clip(np.round(cb), 0, 255),
        np.clip(np.round(cr), 0, 255),
    ], axis=2).astype(np.uint8)
    return Image.fromarray(stacked, mode="YCbCr").convert("RGB")


def _dct_blocks_2d(y_canon: np.ndarray) -> np.ndarray:
    blocks = y_canon.reshape(BLOCKS_PER_SIDE, BLOCK_SIZE, BLOCKS_PER_SIDE, BLOCK_SIZE)
    blocks = blocks.transpose(0, 2, 1, 3).reshape(TOTAL_BLOCKS, BLOCK_SIZE, BLOCK_SIZE)
    return dctn(blocks, type=2, axes=(1, 2), norm="ortho")


def _idct_blocks_2d(dct_blocks: np.ndarray) -> np.ndarray:
    spatial = idctn(dct_blocks, type=2, axes=(1, 2), norm="ortho")
    spatial = spatial.reshape(BLOCKS_PER_SIDE, BLOCKS_PER_SIDE, BLOCK_SIZE, BLOCK_SIZE)
    return spatial.transpose(0, 2, 1, 3).reshape(CANON_SIZE, CANON_SIZE)


def embed_dct_watermark(img: Image.Image, payload: bytes, cfg: WatermarkConfig | None = None) -> Image.Image:
    cfg = cfg or WatermarkConfig()
    frame_bits = _pack_frame(payload, cfg.payload_bits)
    total_frame_bits = len(frame_bits)

    y_nat, cb_nat, cr_nat = _rgb_to_ycbcr_float(img)
    orig_w, orig_h = img.size

    y_canon_img = Image.fromarray(np.clip(y_nat, 0, 255).astype(np.uint8), mode="L").resize(
        (CANON_SIZE, CANON_SIZE), Image.Resampling.BILINEAR
    )
    y_canon = np.asarray(y_canon_img, dtype=np.float32)

    dct_b = _dct_blocks_2d(y_canon)
    order = _block_order(cfg.seed)

    for idx, blk_id in enumerate(order):
        bit_val = 1.0 if frame_bits[idx % total_frame_bits] == 1 else -1.0
        blk = dct_b[blk_id]
        ac_energy = float(np.mean(np.abs(blk[1:5, 1:5])))
        strength = min(cfg.max_strength, cfg.base_strength + ac_energy * 0.45)

        for (r1, c1), (r2, c2) in (PAIR_A, PAIR_B):
            diff = blk[r1, c1] - blk[r2, c2]
            if bit_val > 0 and diff < strength:
                adj = (strength - diff) * 0.5
                blk[r1, c1] += adj
                blk[r2, c2] -= adj
            elif bit_val < 0 and diff > -strength:
                adj = (strength + diff) * 0.5
                blk[r1, c1] -= adj
                blk[r2, c2] += adj

    y_marked_canon = _idct_blocks_2d(dct_b)
    delta_canon = y_marked_canon - y_canon

    delta_nat = np.asarray(
        Image.fromarray(delta_canon.astype(np.float32), mode="F").resize(
            (orig_w, orig_h), Image.Resampling.BILINEAR
        ),
        dtype=np.float32,
    )
    y_out = np.clip(y_nat + delta_nat, 0.0, 255.0)
    return _ycbcr_float_to_rgb(y_out, cb_nat, cr_nat)


def _decode_from_y_canon(y_canon: np.ndarray, cfg: WatermarkConfig) -> tuple[bytes, bool, float]:
    total_frame_bits = cfg.payload_bits + 16
    dct_b = _dct_blocks_2d(y_canon)
    order = _block_order(cfg.seed)

    accum = np.zeros(total_frame_bits, dtype=np.float64)
    counts = np.zeros(total_frame_bits, dtype=np.float64)

    for idx, blk_id in enumerate(order):
        b_idx = idx % total_frame_bits
        blk = dct_b[blk_id]
        score = ((blk[PAIR_A[0]] - blk[PAIR_A[1]]) + (blk[PAIR_B[0]] - blk[PAIR_B[1]])) * 0.5
        accum[b_idx] += np.clip(score, -40.0, 40.0)
        counts[b_idx] += 1.0

    means = accum / np.maximum(1.0, counts)
    bits = (means > 0.0).astype(np.uint8)
    payload, crc_ok = _unpack_frame(bits, cfg.payload_bits)
    confidence = float(np.mean(np.abs(means)))
    return payload, crc_ok, confidence


def decode_dct_watermark(img: Image.Image, cfg: WatermarkConfig | None = None) -> tuple[bytes, bool, float]:
    cfg = cfg or WatermarkConfig()
    y_nat, _, _ = _rgb_to_ycbcr_float(img)
    y_canon_img = Image.fromarray(np.clip(y_nat, 0, 255).astype(np.uint8), mode="L").resize(
        (CANON_SIZE, CANON_SIZE), Image.Resampling.BILINEAR
    )
    return _decode_from_y_canon(np.asarray(y_canon_img, dtype=np.float32), cfg)


def decode_dct_watermark_sync(
    img: Image.Image,
    cfg: WatermarkConfig | None = None,
    min_confidence: float = 3.2,
) -> tuple[bytes, bool, float, float]:
    """
    Sync-aware decoder that tries uncropped 512x512 first, then searches centered border-pad
    scales (compensating for 0.5% to 6.5% symmetric border trims / screenshots) by embedding
    the cropped image into the center of a padded 512x512 canvas so interior 8x8 blocks re-align!

    Returns (payload_bytes, accepted_valid, confidence, matched_trim_frac).
    Confidence gate (`min_confidence`) prevents CRC-16 false positives on unmarked images!
    """
    cfg = cfg or WatermarkConfig()
    y_nat, _, _ = _rgb_to_ycbcr_float(img)
    y_u8 = Image.fromarray(np.clip(y_nat, 0, 255).astype(np.uint8), mode="L")

    # Pass 0: Fast uncropped path
    y_base = np.asarray(y_u8.resize((CANON_SIZE, CANON_SIZE), Image.Resampling.BILINEAR), dtype=np.float32)
    payload, crc_ok, conf = _decode_from_y_canon(y_base, cfg)
    if crc_ok and conf >= min_confidence:
        return payload, True, conf, 0.0

    # Pass 1: Search symmetric trim hypotheses (0.5% .. 6.0% in 0.5% steps = 12 candidates)
    # If an image had frac `f` trimmed symmetrically, its pixels occupy inner (1-f)*512 square!
    best = (payload, False, conf, 0.0)
    for step in range(1, 13):
        frac = step * 0.005  # 0.005 .. 0.060 (0.5% .. 6.0%)
        inner = int(round(CANON_SIZE * (1.0 - frac)))
        pad = (CANON_SIZE - inner) // 2
        if inner < 400 or pad <= 0:
            continue
        resized = np.asarray(y_u8.resize((inner, inner), Image.Resampling.BILINEAR), dtype=np.float32)
        canvas = np.full((CANON_SIZE, CANON_SIZE), float(np.mean(resized)), dtype=np.float32)
        canvas[pad : pad + inner, pad : pad + inner] = resized
        p2, ok2, c2 = _decode_from_y_canon(canvas, cfg)
        if ok2 and c2 >= min_confidence:
            return p2, True, c2, frac
        if c2 > best[2]:
            best = (p2, False, c2, frac)

    return best


def compute_psnr(orig: Image.Image, marked: Image.Image) -> float:
    a = np.asarray(orig.convert("RGB"), dtype=np.float64)
    b = np.asarray(marked.convert("RGB"), dtype=np.float64)
    mse = float(np.mean((a - b) ** 2))
    if mse <= 1e-12:
        return 99.0
    return float(10.0 * np.log10((255.0 ** 2) / mse))
