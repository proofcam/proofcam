#!/usr/bin/env python3
"""
ProofCam Browser Extension Deterministic Builder (`browser-extension/build_extension.py` — H90.0 / H90.4).

Packages the standalone Manifest V3 **ProofCam** browser extension for:
  - Chrome / Brave / Edge (`browser-extension/dist/chrome/`)
  - Firefox (`browser-extension/dist/firefox/`)
  - Optional local automated-testing dev build (`--dev`, outputting `dist/chrome-dev/` with dev root allowed ONLY in `--dev`!)

Security Invariants:
- Copies exact canonical Layer 1 SDK + Verifier ESM modules (zero remote CDNs, zero eval).
- Production builds STRICTLY FAIL CLOSED if development/fixture root keys appear in the trust manifest.
- Embeds canonical Production Root Key #1 + optional read-only Historical Beta domain directly at build time
  (never downloads executable code or silently swaps trust roots at runtime).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import zipfile
from pathlib import Path
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
EXT_DIR = ROOT / "browser-extension"
SRC_DIR = EXT_DIR / "src"
DIST_DIR = EXT_DIR / "dist"

EXT_VERSION = "1.0.0"

DEV_FIXTURE_KID = "55555555666677778888999999999999"
DEV_FIXTURE_PUBKEY_HEX = (
    "04e45054eb5b1abd976650f7f395bf51d0d8dd193e0174e7a14a1c8c127fbdf2"
    "dbaefe3293b0445f3f92bf8e108202e009415c899499620c71b7f6df9021132c9c"
)

# Exact L1 SDK & Verifier modules bundled into `vendor/` preserving relative import graph (`sdk/index.mjs` -> `../verifier/...`)
VENDOR_FILES = [
    "sdk/index.mjs",
    "sdk/js/proofcam-sdk.mjs",
    "sdk/js/verdict-presentation.mjs",
    "sdk/trust/production.mjs",
    "sdk/trust/staging.mjs",
    "sdk/trust/development.mjs",
    "verifier/cbor_cose.js",
    "verifier/dsp.js",
    "verifier/video_verify.js",
    "verifier/verification_policy.js",
    "verifier/portable_bundle.js",
    "verifier/embedded_passport.js",
    "verifier/trust.js",
]

# Default public production manifest (strictly public keys ONLY — zero secrets!)
DEFAULT_PRODUCTION_TRUST = {
    "schema": "proofcam-production-v1",
    "environment": "production",
    "log_id": "proofcam-log-prod-v1",
    "api_origin": "https://proofcam.me",
    "public_web_origin": "https://proofcam.me",
    "service_roots": [
        {
            "kid_hex": "7348baf2ece8aaafb6de5b0fb396e0c3",
            "label": "ProofCam Production Root Key #1 (proofcam.me)",
            "public_key_sec1_hex": (
                "04e34ef45822c8c1718d32b92ef0c0850f9ae3823089e445bce9780120b173db"
                "44876c4630ff83f7dee9813c4076221c4793497743d27afa87f24ca6feb9429b89"
            ),
            "status": "active",
        }
    ],
    "historical_beta_log_id": "proofcam-staging-v1",
    "historical_beta_roots": [
        {
            "kid_hex": "70c1eb92ae36b18dc464c2cdf3e380de",
            "label": "ProofCam Staging Beta Root Key #1 (historical read-only)",
            "public_key_sec1_hex": (
                "04336a0d30cc3495c57f534debc9c67ea1e3197404486eebf5dabebcc98bafb9"
                "a2442025670dd14a05786dbbd2de73133334f7432fbf63bbcec66be3c067eefbfd"
            ),
            "status": "historical_beta",
        }
    ],
}


def generate_icons(icons_dir: Path) -> None:
    """
    Generate pixel-fitted official Butter Camera extension icons at 16, 32, 48, 128px.
    Uses simplified crisp geometry at 16px & 32px so the Violet lens & Mint glint stay legible on toolbars!
    """
    icons_dir.mkdir(parents=True, exist_ok=True)
    src_512 = ROOT / "verifier" / "offline" / "icons" / "icon-512.png"

    # 48px and 128px: high-quality Lanczos downsample from canonical 512px Butter Camera icon
    if src_512.is_file():
        base = Image.open(src_512).convert("RGBA")
        for sz in (48, 128):
            base.resize((sz, sz), Image.Resampling.LANCZOS).save(icons_dir / f"icon-{sz}.png")
    else:
        for sz in (48, 128):
            _draw_butter_camera_icon(sz).save(icons_dir / f"icon-{sz}.png")

    # 16px and 32px: custom pixel-fitted toolbar marks (per Astra Round 117)
    _draw_butter_camera_icon(16, simplified=True).save(icons_dir / "icon-16.png")
    _draw_butter_camera_icon(32, simplified=False).save(icons_dir / "icon-32.png")


def _draw_butter_camera_icon(size: int, simplified: bool = False) -> Image.Image:
    # Oversample 4x for crisp antialiasing while keeping thick strokes visible at 16/32px
    s = size * 4
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    butter = (255, 216, 74, 255)
    aubergine = (32, 28, 50, 255)
    violet = (80, 55, 207, 255)
    mint = (141, 232, 202, 255)
    white = (255, 255, 255, 255)

    pad = int(s * 0.06)
    stroke = max(3, int(s * (0.075 if simplified else 0.06)))
    # Top shutter bump
    bump_x0, bump_x1 = int(s * 0.30), int(s * 0.56)
    bump_y0, bump_y1 = int(s * 0.14), int(s * 0.32)
    d.rounded_rectangle([bump_x0, bump_y0, bump_x1, bump_y1], radius=int(s * 0.08), fill=butter, outline=aubergine, width=stroke)

    # Camera body
    body_y0, body_y1 = int(s * 0.24), int(s * 0.88)
    d.rounded_rectangle([pad, body_y0, s - pad, body_y1], radius=int(s * 0.18), fill=butter, outline=aubergine, width=stroke)

    # Centered Violet lens
    cx, cy = s // 2, int(s * 0.57)
    r_outer = int(s * (0.21 if simplified else 0.22))
    d.ellipse([cx - r_outer, cy - r_outer, cx + r_outer, cy + r_outer], fill=violet, outline=aubergine, width=stroke)

    # Mint glint inside lens (32px+) or crisp white specular dot (16px)
    if not simplified:
        r_inner = int(s * 0.08)
        d.ellipse([cx - r_inner, cy - r_inner, cx + r_inner, cy + r_inner], fill=mint)
        # Tiny top-right flash indicator
        fx, fy, fr = int(s * 0.78), int(s * 0.36), int(s * 0.045)
        d.ellipse([fx - fr, fy - fr, fx + fr, fy + fr], fill=aubergine)
    else:
        gr = max(2, int(s * 0.065))
        gx, gy = cx - int(r_outer * 0.25), cy - int(r_outer * 0.25)
        d.ellipse([gx - gr, gy - gr, gx + gr, gy + gr], fill=white)

    return img.resize((size, size), Image.Resampling.LANCZOS)


def render_trust_config_mjs(manifest: dict, *, allow_dev: bool, dev_api_origin: str | None) -> str:
    env = "development" if allow_dev else "production"
    api_origin = (dev_api_origin or manifest.get("api_origin") or "https://proofcam.me").rstrip("/")
    public_web_origin = (dev_api_origin or manifest.get("public_web_origin") or "https://proofcam.me").rstrip("/")

    pinned_entries: list[str] = []
    for r in manifest.get("service_roots", []):
        kid = str(r["kid_hex"]).lower()
        pub = str(r["public_key_sec1_hex"]).lower()
        if not allow_dev and (kid == DEV_FIXTURE_KID or pub == DEV_FIXTURE_PUBKEY_HEX):
            raise RuntimeError("SECURITY FAIL-CLOSED: Development fixture key forbidden in production extension build!")
        expected_kid = hashlib.sha256(bytes.fromhex(pub)).hexdigest()[:32]
        if not (allow_dev and kid == DEV_FIXTURE_KID) and kid != expected_kid:
            raise RuntimeError(f"Root key ID mismatch: {kid} != {expected_kid}")
        pinned_entries.append(
            f"  {json.dumps(kid)}: Object.freeze({{\n"
            f"    kidHex: {json.dumps(kid)},\n"
            f"    label: {json.dumps(str(r.get('label') or f'ProofCam Root ({kid[:10]})'))},\n"
            f"    isTestRoot: {'true' if (allow_dev and kid == DEV_FIXTURE_KID) else 'false'},\n"
            f"    status: {json.dumps(str(r.get('status') or 'active'))},\n"
            f"    trustDomain: {json.dumps(env)},\n"
            f"    pubkeySec1: hexToBytes({json.dumps(pub)}),\n"
            f"  }}),"
        )

    if not pinned_entries and not allow_dev:
        raise RuntimeError("SECURITY FAIL-CLOSED: Production extension build requires at least one active root key!")

    hist_entries: list[str] = []
    for hr in manifest.get("historical_beta_roots", []):
        kid = str(hr["kid_hex"]).lower()
        pub = str(hr["public_key_sec1_hex"]).lower()
        if not allow_dev and (kid == DEV_FIXTURE_KID or pub == DEV_FIXTURE_PUBKEY_HEX):
            raise RuntimeError("SECURITY FAIL-CLOSED: Development fixture key forbidden in historical_beta_roots!")
        expected_kid = hashlib.sha256(bytes.fromhex(pub)).hexdigest()[:32]
        if kid != expected_kid:
            raise RuntimeError(f"Historical root key ID mismatch: {kid} != {expected_kid}")
        hist_entries.append(
            f"  {json.dumps(kid)}: Object.freeze({{\n"
            f"    kidHex: {json.dumps(kid)},\n"
            f"    label: {json.dumps(str(hr.get('label') or 'ProofCam Beta Archive Root'))},\n"
            f"    isTestRoot: false,\n"
            f"    isHistoricalBetaRoot: true,\n"
            f"    status: \"historical_beta\",\n"
            f"    trustDomain: \"historical_beta\",\n"
            f"    pubkeySec1: hexToBytes({json.dumps(pub)}),\n"
            f"  }}),"
        )

    policy = {
        "environment": env,
        "trustDomain": env,
        "expectedLogId": None if allow_dev else (manifest.get("log_id") or "proofcam-log-prod-v1"),
        "allowDevelopmentRoots": bool(allow_dev),
        "allowedAttestationEnvironments": None if allow_dev else ["production"],
    }
    hist_policy = (
        {
            "environment": "historical_beta",
            "trustDomain": "historical_beta",
            "expectedLogId": manifest.get("historical_beta_log_id") or "proofcam-staging-v1",
            "allowDevelopmentRoots": False,
            "allowedAttestationEnvironments": ["production"],
            "historicalOnly": True,
        }
        if hist_entries
        else None
    )

    pinned_block = "{\n" + "\n".join(pinned_entries) + "\n}" if pinned_entries else "{}"
    hist_block = "{\n" + "\n".join(hist_entries) + "\n}" if hist_entries else "{}"

    return (
        "// Auto-generated by browser-extension/build_extension.py — DO NOT EDIT BY HAND.\n"
        "import { hexToBytes } from \"./verifier/cbor_cose.js\";\n"
        f"export const EXTENSION_VERSION = {json.dumps(EXT_VERSION)};\n"
        f"export const EXTENSION_ENV = {json.dumps(env)};\n"
        f"export const API_ORIGIN = {json.dumps(api_origin)};\n"
        f"export const PUBLIC_WEB_ORIGIN = {json.dumps(public_web_origin)};\n"
        f"export const DEPLOYMENT_POLICY = Object.freeze({json.dumps(policy, indent=2)});\n"
        f"export const PINNED_SERVICE_KEYS = Object.freeze({pinned_block});\n"
        f"export const HISTORICAL_BETA_POLICY = {('Object.freeze(' + json.dumps(hist_policy, indent=2) + ')') if hist_policy else 'null'};\n"
        f"export const HISTORICAL_BETA_KEYS = Object.freeze({hist_block});\n"
    )


def build_manifest(target: str, manifest_data: dict, *, allow_dev: bool, dev_api_origin: str | None) -> dict:
    from urllib.parse import urlsplit

    api_origin = (dev_api_origin or manifest_data.get("api_origin") or "https://proofcam.me").rstrip("/")
    parsed_api = urlsplit(api_origin)
    # Chrome/Firefox MV3 match patterns forbid explicit ports; strip port for host_permissions!
    host_perm = f"{parsed_api.scheme}://{parsed_api.hostname}/*"
    connect_src = f"https: {api_origin}" if (allow_dev and api_origin.startswith("http://")) else "https:"
    csp = (
        "default-src 'none'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "font-src 'self'; "
        "img-src 'self' blob:; "
        "media-src 'self' blob:; "
        "worker-src 'self'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "form-action 'none'; "
        f"connect-src {connect_src};"
    )

    base = {
        "manifest_version": 3,
        "name": "ProofCam" if not allow_dev else "ProofCam (Dev Test)",
        "version": EXT_VERSION,
        "description": "Check who signed a photo or video. Verify ProofCam evidence locally without uploading your media.",
        "icons": {
            "16": "icons/icon-16.png",
            "32": "icons/icon-32.png",
            "48": "icons/icon-48.png",
            "128": "icons/icon-128.png",
        },
        "action": {
            "default_title": "ProofCam — Check photo or video provenance",
            "default_icon": {
                "16": "icons/icon-16.png",
                "32": "icons/icon-32.png",
                "48": "icons/icon-48.png",
            },
        },
        "host_permissions": [host_perm],
        "optional_host_permissions": ["https://*/*"],
        "content_security_policy": {
            "extension_pages": csp,
        },
    }

    if target == "firefox":
        base["permissions"] = ["contextMenus"]
        base["background"] = {"scripts": ["background.js"], "type": "module"}
        base["sidebar_action"] = {
            "default_title": "ProofCam",
            "default_panel": "panel/index.html",
            "default_icon": {
                "16": "icons/icon-16.png",
                "32": "icons/icon-32.png",
            },
        }
        base["browser_specific_settings"] = {
            "gecko": {
                "id": "proofcam@proofcam.me",
                "strict_min_version": "140.0",
                "data_collection_permissions": {
                    "required": ["none"],
                },
            }
        }
    else:
        base["minimum_chrome_version"] = "116"
        base["permissions"] = ["contextMenus", "sidePanel"]
        base["background"] = {"service_worker": "background.js", "type": "module"}
        base["side_panel"] = {"default_path": "panel/index.html"}

    return base


def build_target(target: str, out_dir: Path, manifest_data: dict, *, allow_dev: bool, dev_api_origin: str | None) -> Path:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Copy extension source files
    for src in sorted(SRC_DIR.rglob("*")):
        if not src.is_file():
            continue
        rel = src.relative_to(SRC_DIR)
        dst = out_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    # 2. Bundle canonical L1 SDK & Verifier modules into `vendor/`
    for rel in VENDOR_FILES:
        src = ROOT / rel
        if not src.is_file():
            raise FileNotFoundError(f"Missing required L1 module: {rel}")
        dst = out_dir / "vendor" / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    # 3. Generate pinned trust config module
    trust_js = render_trust_config_mjs(manifest_data, allow_dev=allow_dev, dev_api_origin=dev_api_origin)
    (out_dir / "vendor" / "trust-config.mjs").write_text(trust_js, encoding="utf-8")

    # 4. Generate official Butter Camera PNG icons
    generate_icons(out_dir / "icons")

    # 5. Write MV3 manifest.json
    mv3 = build_manifest(target, manifest_data, allow_dev=allow_dev, dev_api_origin=dev_api_origin)
    (out_dir / "manifest.json").write_text(json.dumps(mv3, indent=2) + "\n", encoding="utf-8")

    return out_dir


def zip_dir(src_dir: Path, zip_path: Path) -> Path:
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for f in sorted(src_dir.rglob("*")):
            if f.is_file():
                zf.write(f, f.relative_to(src_dir).as_posix())
    return zip_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Build ProofCam MV3 Browser Extension (Chrome/Brave/Edge & Firefox)")
    parser.add_argument("--manifest", type=Path, default=None, help="Optional production-manifest.json override")
    parser.add_argument("--dev", action="store_true", help="Build development test bundle (allows dev fixture root)")
    parser.add_argument("--dev-api-origin", default="http://127.0.0.1:7332", help="Local verifier/API origin for --dev builds")
    parser.add_argument("--no-zip", action="store_true", help="Skip creating .zip packages")
    args = parser.parse_args()

    if args.manifest and args.manifest.is_file():
        manifest_data = json.loads(args.manifest.read_text(encoding="utf-8"))
    else:
        manifest_data = json.loads(json.dumps(DEFAULT_PRODUCTION_TRUST))

    if args.dev:
        # Include development root key ONLY in explicit --dev test builds
        manifest_data["service_roots"] = [
            {
                "kid_hex": DEV_FIXTURE_KID,
                "label": "ProofCam Dev Test Root",
                "public_key_sec1_hex": (
                    "04e45054eb5b1abd976650f7f395bf51d0d8dd193e0174e7a14a1c8c127fbdf2"
                    "dbaefe3293b0445f3f92bf8e108202e009415c899499620c71b7f6df9021132c9c"
                ),
                "status": "active",
            }
        ]
        out = build_target("chrome", DIST_DIR / "chrome-dev", manifest_data, allow_dev=True, dev_api_origin=args.dev_api_origin)
        print(f"✅ Built DEV test extension: {out}")
        return 0

    chrome_dir = build_target("chrome", DIST_DIR / "chrome", manifest_data, allow_dev=False, dev_api_origin=None)
    firefox_dir = build_target("firefox", DIST_DIR / "firefox", manifest_data, allow_dev=False, dev_api_origin=None)
    print(f"✅ Built Chrome/Brave/Edge MV3 extension: {chrome_dir}")
    print(f"✅ Built Firefox MV3 extension: {firefox_dir}")

    if not args.no_zip:
        cz = zip_dir(chrome_dir, DIST_DIR / f"proofcam-chrome-v{EXT_VERSION}.zip")
        fz = zip_dir(firefox_dir, DIST_DIR / f"proofcam-firefox-v{EXT_VERSION}.zip")
        print(f"📦 Packaged: {cz} ({cz.stat().st_size:,} bytes)")
        print(f"📦 Packaged: {fz} ({fz.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
