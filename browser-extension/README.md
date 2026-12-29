# ProofCam Browser Extension (Chrome, Brave, Edge & Firefox — MV3)

**Right-click any photo on the web → `Check with ProofCam`.**

The official open-source **ProofCam** browser extension verifies photographic and video provenance locally inside your browser side panel — **zero media uploads, zero browsing history, zero content scripts**.

## Privacy & Security Architecture
- **Minimal Permissions:** `contextMenus`, `sidePanel` (Chrome/Brave/Edge), `host_permissions: ["https://proofcam.me/*"]`, and per-hostname `optional_host_permissions` only if you explicitly click **Allow `<hostname>`** when a site blocks direct anonymous reads.
- **Zero Telemetry:** No `<all_urls>` install permission, no content scripts, no browsing history, no page URLs or image URLs sent to ProofCam.
- **Local Zero-Upload Verification:** Bundles the canonical Apache-2.0 Layer 1 SDK (`sdk/index.mjs`) + `presentProofCamVerdict` presentation adapter with pinned production roots (`proofcam-log-prod-v1`) and read-only historical beta archive support.
- **Pre-Decode & SSRF Hardening:** Blocks non-HTTPS, IP literals, private/overlay/wildcard-loopback hosts (`*.ts.net`, `*.local`, `*.localtest.me`, etc.), credentialed URLs, redirects, SVG/HTML, and >48 MP / >12,000px decompression bombs before decoding.
- **Offline-Only Mode:** Toggle **Local verification only** in Settings to verify embedded `EmbeddedPassportV1` files with zero network requests.

## Build & Package

```bash
python3 browser-extension/build_extension.py
```

Outputs:
- `browser-extension/dist/chrome/` + `proofcam-chrome-v1.0.0.zip` (Chrome, Brave, Edge, Arc, Vivaldi)
- `browser-extension/dist/firefox/` + `proofcam-firefox-v1.0.0.zip` (Firefox 140+)

## Load Unpacked Locally
- **Brave / Chrome / Edge:** Open `chrome://extensions` (or `brave://extensions`), enable **Developer mode**, click **Load unpacked**, and select `browser-extension/dist/chrome/`.
- **Firefox:** Open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on…**, and select `browser-extension/dist/firefox/manifest.json`.

## Automated Verification Suites

```bash
# Unit, SSRF, bomb-guard & MV3 manifest audit
node browser-extension/test_acquisition_security.mjs

# Real headless Chromium/Brave unpacked MV3 E2E suite (10/10)
node browser-extension/test_h90_extension_cdp.mjs
```
