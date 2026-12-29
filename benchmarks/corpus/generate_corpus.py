"""
Synthetic consenting benchmark corpus covering difficult creator photographic conditions:
- Smooth skin-tone gradients (banding-sensitive)
- Low-light noisy interiors
- High-frequency fabric/lace textures
- Sharp architectural / mirror-like edges
- Portrait bokeh + dark backdrops
- Visually similar negative pairs (same lighting/backdrop, different subject geometry)
"""

from __future__ import annotations

import numpy as np
from PIL import Image, ImageDraw, ImageFilter


def _make_base_grid(w: int, h: int) -> tuple[np.ndarray, np.ndarray]:
    y, x = np.mgrid[0:h, 0:w]
    return x.astype(np.float32) / w, y.astype(np.float32) / h


def generate_corpus(width: int = 1200, height: int = 1600) -> dict[str, list[tuple[str, Image.Image]]]:
    rng = np.random.default_rng(20261226)
    nx, ny = _make_base_grid(width, height)

    positives: list[tuple[str, Image.Image]] = []
    similar_negatives: list[tuple[str, Image.Image]] = []

    # 1. Warm studio skin-tone portrait gradient + soft silhouette
    r = 215 - 60 * ny + 25 * np.sin(nx * 3.1)
    g = 158 - 52 * ny + 18 * np.cos(ny * 2.5)
    b = 132 - 48 * ny + 12 * np.sin((nx + ny) * 2.0)
    skin = np.stack([r, g, b], axis=2)
    mask = ((nx - 0.5) ** 2 / 0.09 + (ny - 0.45) ** 2 / 0.16) < 1.0
    skin[mask] *= np.array([1.08, 1.03, 0.98])
    im_skin = Image.fromarray(np.clip(skin, 0, 255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(2.0))
    positives.append(("studio_skin_gradient", im_skin))

    # Similar negative 1: same studio backdrop, shifted & different pose silhouette
    skin2 = skin.copy()
    mask2 = ((nx - 0.36) ** 2 / 0.06 + (ny - 0.58) ** 2 / 0.11) < 1.0
    skin2[mask2] = np.array([92, 68, 78])
    similar_negatives.append(
        ("studio_skin_gradient", Image.fromarray(np.clip(skin2, 0, 255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(2.0)))
    )

    # 2. Low-light noisy bedroom/neon scene
    dark = np.zeros((height, width, 3), dtype=np.float32)
    dark[:, :, 0] = 28 + 55 * np.exp(-((nx - 0.25) ** 2 + (ny - 0.3) ** 2) / 0.08)
    dark[:, :, 1] = 18 + 30 * np.exp(-((nx - 0.72) ** 2 + (ny - 0.65) ** 2) / 0.10)
    dark[:, :, 2] = 36 + 75 * np.exp(-((nx - 0.72) ** 2 + (ny - 0.65) ** 2) / 0.09)
    dark += rng.normal(0, 11.5, size=dark.shape)
    positives.append(("low_light_neon_noise", Image.fromarray(np.clip(dark, 0, 255).astype(np.uint8))))

    # Similar negative 2: same room lighting, opposite corner highlight
    dark2 = np.zeros((height, width, 3), dtype=np.float32)
    dark2[:, :, 0] = 28 + 60 * np.exp(-((nx - 0.78) ** 2 + (ny - 0.28) ** 2) / 0.07)
    dark2[:, :, 1] = 20 + 35 * np.exp(-((nx - 0.28) ** 2 + (ny - 0.70) ** 2) / 0.09)
    dark2[:, :, 2] = 38 + 80 * np.exp(-((nx - 0.28) ** 2 + (ny - 0.70) ** 2) / 0.08)
    dark2 += rng.normal(0, 11.5, size=dark2.shape)
    similar_negatives.append(("low_light_neon_noise", Image.fromarray(np.clip(dark2, 0, 255).astype(np.uint8))))

    # 3. High-frequency fabric / lace weave
    weave = (
        120
        + 45 * np.sin(nx * 240.0) * np.cos(ny * 240.0)
        + 25 * np.sin((nx + ny) * 90.0)
    )
    fab = np.stack([weave * 1.05, weave * 0.85, weave * 0.95], axis=2)
    positives.append(("high_freq_fabric", Image.fromarray(np.clip(fab, 0, 255).astype(np.uint8))))

    # 4. Crisp architectural / mirror frame geometry
    arch = Image.new("RGB", (width, height), (34, 42, 58))
    drw = ImageDraw.Draw(arch)
    for k in range(0, width, 120):
        drw.line([(k, 0), (k, height)], fill=(70, 95, 130), width=4)
    for k in range(0, height, 160):
        drw.line([(0, k), (width, k)], fill=(65, 85, 115), width=4)
    drw.rectangle([width // 5, height // 6, 4 * width // 5, 5 * height // 6], outline=(230, 200, 140), width=14)
    drw.ellipse([width // 3, height // 3, 2 * width // 3, 2 * height // 3], fill=(195, 145, 130))
    positives.append(("mirror_architecture", arch))

    # Similar negative 4: same frame, different interior subject
    arch2 = arch.copy()
    drw2 = ImageDraw.Draw(arch2)
    drw2.rectangle([width // 4, height // 4, 3 * width // 4, 3 * height // 4], fill=(48, 72, 110))
    drw2.polygon([(width // 2, height // 4), (3 * width // 4, 3 * height // 4), (width // 4, 3 * height // 4)], fill=(215, 175, 120))
    similar_negatives.append(("mirror_architecture", arch2))

    # 5. Soft bokeh lights on dark background
    bokeh = Image.new("RGB", (width, height), (14, 16, 26))
    drw_b = ImageDraw.Draw(bokeh)
    for _ in range(42):
        cx = int(rng.integers(0, width))
        cy = int(rng.integers(0, height))
        rad = int(rng.integers(25, 130))
        col = tuple(int(c) for c in rng.integers(80, 255, size=3))
        drw_b.ellipse([cx - rad, cy - rad, cx + rad, cy + rad], fill=col)
    bokeh = bokeh.filter(ImageFilter.GaussianBlur(14))
    positives.append(("soft_bokeh_night", bokeh))

    # 6. High-contrast outdoor daylight gradient + horizon
    day = np.zeros((height, width, 3), dtype=np.float32)
    sky = ny < 0.55
    day[sky, 0] = 110 + 90 * ny[sky]
    day[sky, 1] = 165 + 65 * ny[sky]
    day[sky, 2] = 240 - 25 * ny[sky]
    day[~sky, 0] = 60 + 90 * (1 - ny[~sky])
    day[~sky, 1] = 95 + 80 * (1 - ny[~sky])
    day[~sky, 2] = 55 + 45 * (1 - ny[~sky])
    # Foreground silhouette
    fg = ((nx - 0.52) ** 2 / 0.05 + (ny - 0.62) ** 2 / 0.14) < 1.0
    day[fg] = np.array([210, 145, 125])
    positives.append(("daylight_horizon", Image.fromarray(np.clip(day, 0, 255).astype(np.uint8))))

    # 7. Monochrome high-contrast editorial
    mono = 128 + 90 * np.sin(nx * 14.0 + np.cos(ny * 9.0)) + rng.normal(0, 8, size=(height, width))
    mono_rgb = np.stack([mono, mono, mono], axis=2)
    positives.append(("editorial_monochrome", Image.fromarray(np.clip(mono_rgb, 0, 255).astype(np.uint8))))

    # 8. Landscape 4:3 framing (aspect-ratio diversity)
    lw, lh = 1600, 1200
    lnx, lny = _make_base_grid(lw, lh)
    land = np.stack([
        180 * np.sin(lnx * 4.5 + 0.4) ** 2 + 50,
        140 * np.cos(lny * 3.8) ** 2 + 65,
        175 * (1 - lnx * 0.5) + 30,
    ], axis=2)
    positives.append(("landscape_aspect_4_3", Image.fromarray(np.clip(land, 0, 255).astype(np.uint8))))

    return {"positives": positives, "similar_negatives": similar_negatives}
