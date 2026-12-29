"""
ProofCam Visual Matcher — PDQ-style 256-bit DCT Luminance Perceptual Hash.

Algorithm (compatible with straightforward Swift Accelerate & Browser JS ports):
1. Convert image to grayscale luminance Y in [0, 255].
2. Resize to 64x64 using bilinear/area resampling.
3. Compute 2D Type-II DCT (orthonormal) on the 64x64 luminance matrix.
4. Extract the top-left 16x16 low-frequency AC block: dct[1:17, 1:17] (256 floats).
5. Compute median of those 256 floats; bit i = 1 if val[i] > median else 0.
6. Pack into 32 bytes (big-endian bit order).
7. Estimate a 0..100 texture quality score from local luminance gradients.
"""

from __future__ import annotations

import numpy as np
from PIL import Image
from scipy.fft import dctn


def compute_pdq_256(img: Image.Image) -> tuple[bytes, int]:
    """Return (32-byte 256-bit PDQ digest, quality_score 0..100)."""
    gray = img.convert("L").resize((64, 64), Image.Resampling.BILINEAR)
    arr = np.asarray(gray, dtype=np.float64)

    # Quality metric: average gradient energy (normalized 0..100)
    gx = np.abs(np.diff(arr, axis=1)).mean()
    gy = np.abs(np.diff(arr, axis=0)).mean()
    quality = int(min(100, round((gx + gy) * 3.5)))

    coeff = dctn(arr, type=2, norm="ortho")
    low_freq = coeff[1:17, 1:17].reshape(-1)  # 256 AC coefficients
    med = float(np.median(low_freq))
    bits = (low_freq > med).astype(np.uint8)
    digest = np.packbits(bits, bitorder="big").tobytes()
    return digest, quality


def hamming_distance(a: bytes, b: bytes) -> int:
    if len(a) != len(b):
        raise ValueError("Digest lengths must match")
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def compute_pdq_quadrants(img: Image.Image) -> list[bytes]:
    """Compute 256-bit PDQ digests on center 75% + 4 quadrants for crop analysis."""
    w, h = img.size
    boxes = [
        (int(w * 0.125), int(h * 0.125), int(w * 0.875), int(h * 0.875)),  # center 75%
        (0, 0, w // 2, h // 2),
        (w // 2, 0, w, h // 2),
        (0, h // 2, w // 2, h),
        (w // 2, h // 2, w, h),
    ]
    return [compute_pdq_256(img.crop(b))[0] for b in boxes]
