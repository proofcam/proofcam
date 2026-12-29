"""
Simulated social-platform and adversarial image transformations for ProofCam Benchmark Suite.
Note: Simulated transforms must always be reported separately from real platform round-trips.
"""

from __future__ import annotations

import io
from typing import Callable

import numpy as np
from PIL import Image, ImageEnhance, ImageFilter


def _jpeg_roundtrip(img: Image.Image, quality: int, subsampling: int = 2) -> Image.Image:
    buf = io.BytesIO()
    img.convert("RGB").save(buf, format="JPEG", quality=quality, subsampling=subsampling)
    buf.seek(0)
    return Image.open(buf).convert("RGB")


def _resize_long_edge(img: Image.Image, max_edge: int) -> Image.Image:
    w, h = img.size
    if max(w, h) <= max_edge:
        return img
    scale = max_edge / float(max(w, h))
    return img.resize((max(1, int(round(w * scale))), max(1, int(round(h * scale)))), Image.Resampling.LANCZOS)


def _center_crop(img: Image.Image, frac_remove: float) -> Image.Image:
    w, h = img.size
    dx = int(round(w * frac_remove * 0.5))
    dy = int(round(h * frac_remove * 0.5))
    return img.crop((dx, dy, w - dx, h - dy))


def _asym_crop(img: Image.Image, left: float, top: float, right: float, bottom: float) -> Image.Image:
    w, h = img.size
    return img.crop((int(w * left), int(h * top), int(w * (1.0 - right)), int(h * (1.0 - bottom))))


def _square_crop_1_1(img: Image.Image) -> Image.Image:
    """Instagram 1:1 feed crop from a 3:4 portrait (removes 25% of vertical height asymmetrically!)."""
    w, h = img.size
    side = min(w, h)
    y0 = int((h - side) * 0.35)  # off-center upward framing like real portrait cropping
    x0 = int((w - side) * 0.5)
    return img.crop((x0, y0, x0 + side, y0 + side))


def _ios_letterbox_screenshot(img: Image.Image) -> Image.Image:
    """Simulate real iPhone screenshot: resize onto 1170x2532 black canvas + status bar + home bar."""
    canvas = Image.new("RGB", (1170, 2532), (0, 0, 0))
    scaled = _resize_long_edge(img, 1170)
    if scaled.width > 1170:
        s = 1170 / float(scaled.width)
        scaled = scaled.resize((1170, max(1, int(round(scaled.height * s)))), Image.Resampling.LANCZOS)
    y0 = (2532 - scaled.height) // 2
    x0 = (1170 - scaled.width) // 2
    canvas.paste(scaled, (x0, y0))
    # Draw simulated iOS status bar & home indicator bar
    arr = np.asarray(canvas, dtype=np.uint8).copy()
    arr[42:64, 90:240] = 240    # clock pill
    arr[42:64, 960:1090] = 240  # battery/wifi
    arr[2492:2504, 390:780] = 220  # home indicator bar
    return _jpeg_roundtrip(Image.fromarray(arr, mode="RGB"), quality=82)


def _tamper_center_patch(img: Image.Image) -> Image.Image:
    """Adversarial edit: replace a central 28%x28% region with a distinct synthetic texture/face block."""
    out = img.copy().convert("RGB")
    arr = np.asarray(out, dtype=np.uint8).copy()
    h, w, _ = arr.shape
    y0, y1 = int(h * 0.34), int(h * 0.66)
    x0, x1 = int(w * 0.34), int(w * 0.66)
    yy, xx = np.mgrid[0 : (y1 - y0), 0 : (x1 - x0)]
    patch = np.zeros((y1 - y0, x1 - x0, 3), dtype=np.uint8)
    patch[:, :, 0] = np.clip(210 - (yy * 140) // max(1, y1 - y0), 0, 255)
    patch[:, :, 1] = np.clip(45 + ((xx ^ yy) & 63) * 2, 0, 255)
    patch[:, :, 2] = np.clip(180 - (xx * 120) // max(1, x1 - x0), 0, 255)
    arr[y0:y1, x0:x1] = patch
    return _jpeg_roundtrip(Image.fromarray(arr, mode="RGB"), quality=82)


TRANSFORMS: dict[str, tuple[str, Callable[[Image.Image], Image.Image]]] = {
    "exact_export_q95": ("exact", lambda im: im),
    "jpeg_q85": ("recompress", lambda im: _jpeg_roundtrip(im, 85)),
    "jpeg_q75": ("recompress", lambda im: _jpeg_roundtrip(im, 75)),
    "jpeg_q60": ("recompress", lambda im: _jpeg_roundtrip(im, 60)),
    "jpeg_q45": ("recompress_harsh", lambda im: _jpeg_roundtrip(im, 45)),
    "double_jpeg_80_70": ("recompress", lambda im: _jpeg_roundtrip(_jpeg_roundtrip(im, 80), 70)),
    "sim_x_twitter": ("platform_sim", lambda im: _jpeg_roundtrip(_resize_long_edge(im, 2048), 82)),
    "sim_instagram": ("platform_sim", lambda im: _jpeg_roundtrip(_resize_long_edge(im, 1080), 72)),
    "sim_telegram": ("platform_sim", lambda im: _jpeg_roundtrip(_resize_long_edge(im, 1280), 75)),
    "sim_reddit_mobile": (
        "platform_sim",
        lambda im: _jpeg_roundtrip(_jpeg_roundtrip(_resize_long_edge(im, 1080), 78), 75),
    ),
    "sim_screenshot": (
        "screenshot_sim",
        lambda im: _jpeg_roundtrip(_center_crop(_resize_long_edge(im, 1170), 0.015), 80),
    ),
    "crop_5pct": ("crop", lambda im: _jpeg_roundtrip(_center_crop(im, 0.05), 82)),
    "crop_15pct": ("crop", lambda im: _jpeg_roundtrip(_center_crop(im, 0.15), 82)),
    "crop_asym_20pct": ("crop_asym", lambda im: _jpeg_roundtrip(_asym_crop(im, 0.04, 0.03, 0.16, 0.19), 80)),
    "crop_square_1_1_ig": ("crop_asym", lambda im: _jpeg_roundtrip(_resize_long_edge(_square_crop_1_1(im), 1080), 75)),
    "ios_letterbox_screenshot": ("screenshot_real", _ios_letterbox_screenshot),
    "exposure_plus12pct": (
        "edit",
        lambda im: _jpeg_roundtrip(ImageEnhance.Brightness(im).enhance(1.12), 82),
    ),
    "slight_blur_r1": ("edit", lambda im: _jpeg_roundtrip(im.filter(ImageFilter.GaussianBlur(1.0)), 80)),
    "adversarial_center_tamper": ("tamper", _tamper_center_patch),
}
