#!/usr/bin/env python3
"""
ProofCam Local Zero-Upload Fan Verifier Server (Port 7332) — Hardened Strict CSP (NO unsafe-inline!).

Supports BOTH:
- Live integration mode (`--backend-url http://127.0.0.1:7333`): proxies `GET /api/receipts/<lookup_id>`
  to the live ProofCam registration backend's `GET /v1/receipts/<lookup_id>` (zero image bytes!).
- Demo fixture mode (`--demo-fixtures`, default when `--backend-url` is not set): serves the immutable
  frozen v1 & v2.1 golden fixtures for local testing and CI audits.
- Serves `/r/<lookup_id>` share links directly with `index.html` so mobile links open cleanly!
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import urllib.error
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
VERIFIER_DIR = ROOT / "verifier"
VECTORS_FILE = ROOT / "protocol" / "test-vectors" / "v1_vectors.json"
V2_BUNDLE_FILE = ROOT / "protocol" / "test-vectors" / "tilewm-v2.1" / "bundle.json"
SAMPLES_DIR = ROOT / "protocol" / "test-vectors" / "private-exact"
V2_SAMPLES_DIR = ROOT / "protocol" / "test-vectors" / "tilewm-v2.1"

LOOKUP_ID_RE = re.compile(r"^[0-9a-f]{32}$")
PUBLIC_HANDLE_RE = re.compile(r"^@?[A-Za-z0-9._-]{2,32}$")
DEMO_HTML_BLOCK_RE = re.compile(r"<!--\s*DEMO_FIXTURES_START\s*-->.*?<!--\s*DEMO_FIXTURES_END\s*-->", re.DOTALL)

STRICT_CSP = (
    "default-src 'none'; "
    "base-uri 'none'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "frame-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "font-src 'self'; "
    "img-src 'self' blob: data:; "
    "media-src 'self' blob:; "
    "connect-src 'self'; "
    "worker-src 'self'; "
    "manifest-src 'self'; "
    "form-action 'self'"
)

RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$")

STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/styles/tokens.css": ("styles/tokens.css", "text/css; charset=utf-8"),
    "/styles/site-navigation.css": ("styles/site-navigation.css", "text/css; charset=utf-8"),
    "/styles/video-evidence.css": ("styles/video-evidence.css", "text/css; charset=utf-8"),
    "/video_evidence_view.js": ("video_evidence_view.js", "application/javascript; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/worker.js": ("worker.js", "application/javascript; charset=utf-8"),
    "/trust.js": ("trust.js", "application/javascript; charset=utf-8"),
    "/cbor_cose.js": ("cbor_cose.js", "application/javascript; charset=utf-8"),
    "/dsp.js": ("dsp.js", "application/javascript; charset=utf-8"),
    "/video_verify.js": ("video_verify.js", "application/javascript; charset=utf-8"),
    "/verification_policy.js": ("verification_policy.js", "application/javascript; charset=utf-8"),
    "/portable_bundle.js": ("portable_bundle.js", "application/javascript; charset=utf-8"),
    "/embedded_passport.js": ("embedded_passport.js", "application/javascript; charset=utf-8"),
    "/proof_stream.js": ("proof_stream.js", "application/javascript; charset=utf-8"),
    "/assets/brand/proofcam-mark.svg": ("assets/brand/proofcam-mark.svg", "image/svg+xml"),
    "/assets/brand/favicon.svg": ("assets/brand/favicon.svg", "image/svg+xml"),
    "/assets/illustrations/photo-booth-drop.svg": ("assets/illustrations/photo-booth-drop.svg", "image/svg+xml"),
    "/assets/illustrations/network-lenses.svg": ("assets/illustrations/network-lenses.svg", "image/svg+xml"),
    "/assets/videos/promo-brand.mp4": ("assets/videos/promo-brand.mp4", "video/mp4"),
    "/assets/videos/promo-brand.webm": ("assets/videos/promo-brand.webm", "video/webm"),
    "/assets/videos/promo-brand-poster.png": ("assets/videos/promo-brand-poster.png", "image/png"),
    "/assets/videos/promo-brand.en.vtt": ("assets/videos/promo-brand.en.vtt", "text/vtt; charset=utf-8"),
    "/assets/videos/demo-verify.mp4": ("assets/videos/demo-verify.mp4", "video/mp4"),
    "/assets/videos/demo-verify.webm": ("assets/videos/demo-verify.webm", "video/webm"),
    "/assets/videos/demo-verify-poster.png": ("assets/videos/demo-verify-poster.png", "image/png"),
    "/assets/videos/demo-verify.en.vtt": ("assets/videos/demo-verify.en.vtt", "text/vtt; charset=utf-8"),
    "/assets/videos/tutorial-creator.mp4": ("assets/videos/tutorial-creator.mp4", "video/mp4"),
    "/assets/videos/tutorial-creator.webm": ("assets/videos/tutorial-creator.webm", "video/webm"),
    "/assets/videos/tutorial-creator-poster.png": ("assets/videos/tutorial-creator-poster.png", "image/png"),
    "/assets/videos/tutorial-creator.en.vtt": ("assets/videos/tutorial-creator.en.vtt", "text/vtt; charset=utf-8"),
    "/assets/videos/offline-passport.mp4": ("assets/videos/offline-passport.mp4", "video/mp4"),
    "/assets/videos/offline-passport.webm": ("assets/videos/offline-passport.webm", "video/webm"),
    "/assets/videos/offline-passport-poster.png": ("assets/videos/offline-passport-poster.png", "image/png"),
    "/assets/videos/offline-passport.en.vtt": ("assets/videos/offline-passport.en.vtt", "text/vtt; charset=utf-8"),
    "/assets/videos/check-proofile.mp4": ("assets/videos/check-proofile.mp4", "video/mp4"),
    "/assets/videos/check-proofile.webm": ("assets/videos/check-proofile.webm", "video/webm"),
    "/assets/videos/check-proofile-poster.png": ("assets/videos/check-proofile-poster.png", "image/png"),
    "/assets/videos/check-proofile.en.vtt": ("assets/videos/check-proofile.en.vtt", "text/vtt; charset=utf-8"),
    "/assets/videos/launch-anthem.mp4": ("assets/videos/launch-anthem.mp4", "video/mp4"),
    "/assets/videos/launch-anthem.webm": ("assets/videos/launch-anthem.webm", "video/webm"),
    "/assets/videos/launch-anthem-poster.png": ("assets/videos/launch-anthem-poster.png", "image/png"),
    "/assets/videos/launch-anthem.en.vtt": ("assets/videos/launch-anthem.en.vtt", "text/vtt; charset=utf-8"),
    "/assets/videos/under-the-hood.mp4": ("assets/videos/under-the-hood.mp4", "video/mp4"),
    "/assets/videos/under-the-hood.webm": ("assets/videos/under-the-hood.webm", "video/webm"),
    "/assets/videos/under-the-hood-poster.png": ("assets/videos/under-the-hood-poster.png", "image/png"),
    "/assets/videos/under-the-hood.en.vtt": ("assets/videos/under-the-hood.en.vtt", "text/vtt; charset=utf-8"),
    "/assets/videos/telegram-howto.mp4": ("assets/videos/telegram-howto.mp4", "video/mp4"),
    "/assets/videos/telegram-howto.webm": ("assets/videos/telegram-howto.webm", "video/webm"),
    "/assets/videos/telegram-howto-poster.png": ("assets/videos/telegram-howto-poster.png", "image/png"),
    "/assets/videos/telegram-howto.en.vtt": ("assets/videos/telegram-howto.en.vtt", "text/vtt; charset=utf-8"),
    "/assets/extensions/proofcam-chrome-v1.0.0.zip": ("assets/extensions/proofcam-chrome-v1.0.0.zip", "application/zip"),
    "/assets/extensions/proofcam-firefox-v1.0.0.zip": ("assets/extensions/proofcam-firefox-v1.0.0.zip", "application/zip"),
    "/extension": ("extension/index.html", "text/html; charset=utf-8"),
    "/extension/": ("extension/index.html", "text/html; charset=utf-8"),
    "/extension/index.html": ("extension/index.html", "text/html; charset=utf-8"),
    "/how-it-works": ("how-it-works/index.html", "text/html; charset=utf-8"),
    "/how-it-works/": ("how-it-works/index.html", "text/html; charset=utf-8"),
    "/how-it-works/index.html": ("how-it-works/index.html", "text/html; charset=utf-8"),
    "/open-source": ("open-source/index.html", "text/html; charset=utf-8"),
    "/open-source/": ("open-source/index.html", "text/html; charset=utf-8"),
    "/open-source/index.html": ("open-source/index.html", "text/html; charset=utf-8"),
    "/open-source/open-source.css": ("open-source/open-source.css", "text/css; charset=utf-8"),
    "/open-source/open-source.js": ("open-source/open-source.js", "application/javascript; charset=utf-8"),
    "/open-source/treasury.js": ("open-source/treasury.js", "application/javascript; charset=utf-8"),
    "/network": ("network/index.html", "text/html; charset=utf-8"),
    "/network/": ("network/index.html", "text/html; charset=utf-8"),
    "/network/index.html": ("network/index.html", "text/html; charset=utf-8"),
    "/network/network.js": ("network/network.js", "application/javascript; charset=utf-8"),
    "/creator": ("creator/index.html", "text/html; charset=utf-8"),
    "/creator/": ("creator/index.html", "text/html; charset=utf-8"),
    "/creator/index.html": ("creator/index.html", "text/html; charset=utf-8"),
    "/creator/studio.js": ("creator/studio.js", "application/javascript; charset=utf-8"),
    "/creator/qr_local.js": ("creator/qr_local.js", "application/javascript; charset=utf-8"),
    "/creator/creator_card.js": ("creator/creator_card.js", "application/javascript; charset=utf-8"),
    "/profile/profile.js": ("profile/profile.js", "application/javascript; charset=utf-8"),
    "/offline/": ("offline/index.html", "text/html; charset=utf-8"),
    "/offline/index.html": ("offline/index.html", "text/html; charset=utf-8"),
    "/offline/bootstrap.js": ("offline/bootstrap.js", "application/javascript; charset=utf-8"),
    "/offline/offline-app.js": ("offline/offline-app.js", "application/javascript; charset=utf-8"),
    "/offline/offline.css": ("offline/offline.css", "text/css; charset=utf-8"),
    "/offline/manifest.webmanifest": ("offline/manifest.webmanifest", "application/manifest+json; charset=utf-8"),
    "/offline/icons/icon-192.png": ("offline/icons/icon-192.png", "image/png"),
    "/offline/icons/icon-512.png": ("offline/icons/icon-512.png", "image/png"),
    "/offline/icons/maskable-512.png": ("offline/icons/maskable-512.png", "image/png"),
    "/offline/icons/apple-touch-icon.png": ("offline/icons/apple-touch-icon.png", "image/png"),
    "/demo/": ("demo/index.html", "text/html; charset=utf-8"),
    "/demo/index.html": ("demo/index.html", "text/html; charset=utf-8"),
    "/demo/demo.css": ("demo/demo.css", "text/css; charset=utf-8"),
    "/demo/demo-app.js": ("demo/demo-app.js", "application/javascript; charset=utf-8"),
    "/demo/demo-bundle.json": ("demo/demo-bundle.json", "application/json; charset=utf-8"),
    "/demo/assets/original.jpg": ("demo/assets/original.jpg", "image/jpeg"),
    "/demo/assets/social-copy.jpg": ("demo/assets/social-copy.jpg", "image/jpeg"),
    "/demo/assets/altered-copy.jpg": ("demo/assets/altered-copy.jpg", "image/jpeg"),
    "/developers/": ("developers/index.html", "text/html; charset=utf-8"),
    "/developers/index.html": ("developers/index.html", "text/html; charset=utf-8"),
    "/developers/developers.css": ("developers/developers.css", "text/css; charset=utf-8"),
    "/developers/developers.js": ("developers/developers.js", "application/javascript; charset=utf-8"),
    "/developers/snippets.js": ("developers/snippets.js", "application/javascript; charset=utf-8"),
    "/privacy": ("privacy/index.html", "text/html; charset=utf-8"),
    "/privacy/": ("privacy/index.html", "text/html; charset=utf-8"),
    "/privacy/index.html": ("privacy/index.html", "text/html; charset=utf-8"),
    "/terms": ("terms/index.html", "text/html; charset=utf-8"),
    "/terms/": ("terms/index.html", "text/html; charset=utf-8"),
    "/terms/index.html": ("terms/index.html", "text/html; charset=utf-8"),
    "/support": ("support/index.html", "text/html; charset=utf-8"),
    "/support/": ("support/index.html", "text/html; charset=utf-8"),
    "/support/index.html": ("support/index.html", "text/html; charset=utf-8"),
    "/delete-account": ("delete-account/index.html", "text/html; charset=utf-8"),
    "/delete-account/": ("delete-account/index.html", "text/html; charset=utf-8"),
    "/delete-account/index.html": ("delete-account/index.html", "text/html; charset=utf-8"),
    "/report": ("report/index.html", "text/html; charset=utf-8"),
    "/report/": ("report/index.html", "text/html; charset=utf-8"),
    "/report/index.html": ("report/index.html", "text/html; charset=utf-8"),
    "/robots.txt": ("robots.txt", "text/plain; charset=utf-8"),
    "/live-request/live_request.css": ("live-request/live_request.css", "text/css; charset=utf-8"),
    "/live-request/live_request.js": ("live-request/live_request.js", "application/javascript; charset=utf-8"),
    # Explicitly allowlisted public L1 SDK ESM graph (never exposes the wider repository!)
    "/sdk/index.mjs": ("../sdk/index.mjs", "application/javascript; charset=utf-8"),
    "/sdk/js/proofcam-sdk.mjs": ("../sdk/js/proofcam-sdk.mjs", "application/javascript; charset=utf-8"),
    "/sdk/js/verdict-presentation.mjs": ("../sdk/js/verdict-presentation.mjs", "application/javascript; charset=utf-8"),
    "/sdk/trust/production.mjs": ("../sdk/trust/production.mjs", "application/javascript; charset=utf-8"),
    "/sdk/trust/staging.mjs": ("../sdk/trust/staging.mjs", "application/javascript; charset=utf-8"),
    "/sdk/trust/development.mjs": ("../sdk/trust/development.mjs", "application/javascript; charset=utf-8"),
    "/verifier/cbor_cose.js": ("cbor_cose.js", "application/javascript; charset=utf-8"),
    "/verifier/dsp.js": ("dsp.js", "application/javascript; charset=utf-8"),
    "/verifier/video_verify.js": ("video_verify.js", "application/javascript; charset=utf-8"),
    "/verifier/verification_policy.js": ("verification_policy.js", "application/javascript; charset=utf-8"),
    "/verifier/portable_bundle.js": ("portable_bundle.js", "application/javascript; charset=utf-8"),
    "/verifier/embedded_passport.js": ("embedded_passport.js", "application/javascript; charset=utf-8"),
    "/verifier/trust.js": ("trust.js", "application/javascript; charset=utf-8"),
}

# Explicit static asset allowlist hashed over the ACTUAL rendered deployment bytes for `/offline/sw.js` (H30.1.1 P0/P1).
OFFLINE_PWA_ASSET_PATHS = (
    "/offline/",
    "/offline/index.html",
    "/offline/bootstrap.js",
    "/offline/offline-app.js",
    "/offline/offline.css",
    "/offline/manifest.webmanifest",
    "/styles/tokens.css",
    "/styles/video-evidence.css",
    "/cbor_cose.js",
    "/dsp.js",
    "/video_verify.js",
    "/video_evidence_view.js",
    "/portable_bundle.js",
    "/embedded_passport.js",
    "/verification_policy.js",
    "/trust.js",
    "/assets/brand/proofcam-mark.svg",
    "/assets/brand/favicon.svg",
    "/assets/illustrations/photo-booth-drop.svg",
    "/offline/icons/icon-192.png",
    "/offline/icons/icon-512.png",
    "/offline/icons/maskable-512.png",
    "/offline/icons/apple-touch-icon.png",
)

OFFLINE_SW_VERIFIER_VERSION = "H30.1.1"
OFFLINE_ENV_RE = re.compile(r'environment\s*:\s*["\']([a-zA-Z0-9_-]+)["\']')
VALID_DEPLOYMENT_ENVS = ("development", "staging", "production")
DEV_FIXTURE_KID = "55555555666677778888999999999999"
DEV_FIXTURE_PUBKEY_PREFIX = "04e45054eb5b1abd976650f7f395bf51"


def validate_deployment_trust_js(trust_bytes: bytes, deployment_env: str) -> str:
    """Fail closed if staging/production deployment uses dev fixture key material or mismatched trust.js (H30.1.1 P0-2)."""
    env = (deployment_env or "").strip().lower()
    if env not in VALID_DEPLOYMENT_ENVS:
        raise ValueError(f"Unsupported deployment environment: {deployment_env!r}")
    text = trust_bytes.decode("utf-8", errors="replace")
    m = OFFLINE_ENV_RE.search(text)
    trust_env = m.group(1).lower() if m else ""
    if env in ("staging", "production"):
        if trust_env != env:
            raise ValueError(
                f"Refused to start verifier in {env!r}: trust.js declares environment={trust_env or 'missing'!r}"
            )
        lower = text.lower()
        if (
            re.search(r"allowDevelopmentRoots\s*:\s*true", text)
            or re.search(r"isTestRoot\s*:\s*true", text)
            or DEV_FIXTURE_KID in lower
            or DEV_FIXTURE_PUBKEY_PREFIX in lower
        ):
            raise ValueError(
                f"Refused to start verifier in {env!r}: trust.js contains development/fixture root key material!"
            )
        if not re.search(r'status\s*:\s*["\']active["\']', text):
            raise ValueError(f"Refused to start verifier in {env!r}: trust.js has no active service roots")
        return env
    return trust_env or env


def make_verifier_handler(
    backend_url: str | None = None,
    mirror_url: str | None = None,
    allow_demo_fixtures: bool = True,
    trust_js_path: Path | None = None,
    deployment_environment: str = "development",
):
    clean_backend = backend_url.rstrip("/") if backend_url else None
    clean_mirror = mirror_url.rstrip("/") if mirror_url else None
    override_trust_js = trust_js_path.resolve() if trust_js_path else None
    configured_env = (deployment_environment or "development").strip().lower()
    if configured_env not in VALID_DEPLOYMENT_ENVS:
        raise ValueError(f"Unsupported deployment_environment: {deployment_environment!r}")
    initial_trust_bytes = (
        override_trust_js.read_bytes() if override_trust_js is not None else (VERIFIER_DIR / "trust.js").read_bytes()
    )
    validate_deployment_trust_js(initial_trust_bytes, configured_env)

    # Round 95 P1-3: Shared 15s coalesced cache for `/api/log/blocks` so concurrent visitors
    # never amplify backend polling or trip the shared per-IP public log rate limiter!
    import threading as _threading
    import time as _time
    blocks_cache_lock = _threading.Lock()
    blocks_cache_state: dict[str, object] = {
        "fetched_at": 0.0,
        "upstream_etag": None,
        "body": None,
        "etag": None,
    }

    class VerifierHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send(
            self,
            body: bytes,
            content_type: str,
            status: int = 200,
            extra_headers: dict[str, str] | None = None,
            *,
            head_only: bool = False,
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", STRICT_CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
            has_custom_cc = bool(extra_headers and any(k.lower() == "cache-control" for k in extra_headers))
            if not has_custom_cc:
                self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def _send_static_bytes(
            self,
            body: bytes,
            content_type: str,
            *,
            extra_headers: dict[str, str] | None = None,
            head_only: bool = False,
        ) -> None:
            total = len(body)
            range_hdr = "" if head_only else (self.headers.get("Range") or "").strip()
            if range_hdr and total > 0:
                m = RANGE_RE.match(range_hdr)
                if not m or (m.group(1) == "" and m.group(2) == ""):
                    self._send(
                        b"",
                        content_type,
                        status=416,
                        extra_headers={"Accept-Ranges": "bytes", "Content-Range": f"bytes */{total}"},
                        head_only=head_only,
                    )
                    return
                raw_start, raw_end = m.group(1), m.group(2)
                if raw_start == "":
                    suffix_len = int(raw_end)
                    if suffix_len <= 0:
                        self._send(
                            b"",
                            content_type,
                            status=416,
                            extra_headers={"Accept-Ranges": "bytes", "Content-Range": f"bytes */{total}"},
                            head_only=head_only,
                        )
                        return
                    start = max(0, total - suffix_len)
                    end = total - 1
                else:
                    start = int(raw_start)
                    end = min(total - 1, int(raw_end)) if raw_end != "" else (total - 1)
                if start >= total or end < start:
                    self._send(
                        b"",
                        content_type,
                        status=416,
                        extra_headers={"Accept-Ranges": "bytes", "Content-Range": f"bytes */{total}"},
                        head_only=head_only,
                    )
                    return
                chunk = body[start : end + 1]
                self._send(
                    chunk,
                    content_type,
                    status=206,
                    extra_headers={
                        "Accept-Ranges": "bytes",
                        "Content-Range": f"bytes {start}-{end}/{total}",
                    },
                    head_only=head_only,
                )
                return
            headers = {"Accept-Ranges": "bytes"}
            if extra_headers:
                headers.update(extra_headers)
            self._send(
                body,
                content_type,
                status=200,
                extra_headers=headers,
                head_only=head_only,
            )

        def version_string(self) -> str:
            return "ProofCam"

        def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
            self._send(
                json.dumps({"error": "request_error", "status": int(code)}).encode("utf-8"),
                "application/json; charset=utf-8",
                status=int(code),
                extra_headers={"X-Robots-Tag": "noindex, nofollow"},
            )

        def _fetch_from_upstream(
            self,
            base_url: str,
            sub_path: str,
            *,
            forward_client_ip: bool,
            timeout_seconds: float,
        ) -> tuple[int, bytes]:
            import ipaddress as _ipmod
            url = f"{base_url}{sub_path}"
            headers = {"Accept": "application/json"}
            if forward_client_ip:
                peer = self.client_address[0] if self.client_address else ""
                if peer in ("127.0.0.1", "::1"):
                    for hdr in ("X-ProofCam-Client-IP", "CF-Connecting-IP"):
                        raw_ip = (self.headers.get(hdr) or "").strip()
                        if not raw_ip:
                            continue
                        try:
                            headers["X-ProofCam-Client-IP"] = str(_ipmod.ip_address(raw_ip))
                            break
                        except ValueError:
                            break
            opener = urllib.request.OpenerDirector()
            opener.add_handler(urllib.request.ProxyHandler({}))
            opener.add_handler(urllib.request.HTTPHandler())
            opener.add_handler(urllib.request.HTTPSHandler())
            opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
            opener.add_handler(urllib.request.HTTPErrorProcessor())
            req = urllib.request.Request(url, method="GET", headers=headers)
            try:
                with opener.open(req, timeout=timeout_seconds) as resp:
                    raw = resp.read(256 * 1024 + 1)
                    if len(raw) > 256 * 1024:
                        return 502, b'{"error":"backend_oversized"}'
                    return resp.status, raw
            except urllib.error.HTTPError as e:
                try:
                    if e.code == 404:
                        return 404, b'{"error":"not_found"}'
                    if e.code in (301, 302, 303, 307, 308):
                        return 502, b'{"error":"backend_redirect_rejected"}'
                    return e.code, json.dumps({"error": f"backend_http_{e.code}"}).encode("utf-8")
                finally:
                    try:
                        e.close()
                    except Exception:
                        pass
            except Exception:
                return 502, b'{"error":"backend_unreachable"}'

        def _fetch_from_backend(self, lookup_hex: str, suffix: str = "") -> tuple[int, bytes, str] | None:
            if not clean_backend and not clean_mirror:
                return None
            sub_path = f"/v1/receipts/{lookup_hex}{suffix}"
            if clean_backend:
                primary_timeout = 3.0 if clean_mirror else 8.0
                code, body = self._fetch_from_upstream(
                    clean_backend,
                    sub_path,
                    forward_client_ip=True,
                    timeout_seconds=primary_timeout,
                )
                # Primary-first, single-fallback policy (protocol/mirror-privacy-v1.md):
                # Fall back to the authorized mirror ONLY on genuine primary unavailability (502/503/504),
                # NEVER on a valid 404!
                if code not in (502, 503, 504) or not clean_mirror:
                    return code, body, "primary"
            if clean_mirror:
                # NEVER forward CF-Connecting-IP / client identity to an independent mirror!
                code, body = self._fetch_from_upstream(
                    clean_mirror,
                    sub_path,
                    forward_client_ip=False,
                    timeout_seconds=4.0,
                )
                return code, body, "mirror"
            return None

        def _render_index_html(self) -> bytes:
            html = (VERIFIER_DIR / "index.html").read_text(encoding="utf-8")
            if not allow_demo_fixtures:
                html = DEMO_HTML_BLOCK_RE.sub("", html)
            return html.encode("utf-8")

        def _read_static_asset_bytes(self, route_path: str) -> tuple[bytes, str]:
            fname, mime = STATIC_FILES[route_path]
            if fname == "index.html":
                return self._render_index_html(), mime
            if fname == "trust.js" and override_trust_js is not None:
                return override_trust_js.read_bytes(), mime
            if fname.startswith("../sdk/"):
                return (ROOT / fname[3:]).read_bytes(), mime
            return (VERIFIER_DIR / fname).read_bytes(), mime

        def _render_offline_sw_js(self) -> bytes:
            """Render `/offline/sw.js` with live SHA-256 asset inventory + isolated releaseId (H30.1.1 P0-2 & P1-1)."""
            assets = []
            env_name = configured_env
            for route_path in OFFLINE_PWA_ASSET_PATHS:
                body, mime = self._read_static_asset_bytes(route_path)
                if route_path == "/trust.js":
                    env_name = validate_deployment_trust_js(body, configured_env)
                mime_prefix = mime.split(";", 1)[0].strip().lower()
                assets.append({
                    "path": route_path,
                    "bytes": len(body),
                    "mimePrefix": mime_prefix,
                    "sha256": hashlib.sha256(body).hexdigest(),
                })
            sw_template_bytes = (VERIFIER_DIR / "offline" / "sw.js").read_bytes()
            release_inputs = {
                "verifierVersion": OFFLINE_SW_VERIFIER_VERSION,
                "environment": env_name,
                "cspSha256": hashlib.sha256(STRICT_CSP.encode("utf-8")).hexdigest(),
                "swTemplateSha256": hashlib.sha256(sw_template_bytes).hexdigest(),
                "assets": assets,
            }
            canonical_release = json.dumps(release_inputs, sort_keys=True, separators=(",", ":")).encode("utf-8")
            release_digest = hashlib.sha256(canonical_release).hexdigest()[:20]
            manifest_obj = {
                "verifierVersion": OFFLINE_SW_VERIFIER_VERSION,
                "environment": env_name,
                "releaseId": f"{env_name}-{release_digest}",
                "assets": assets,
            }
            sw_template = sw_template_bytes.decode("utf-8")
            injected = f"const PROOFCAM_OFFLINE_MANIFEST = {json.dumps(manifest_obj, separators=(',', ':'))};"
            return sw_template.replace("/*__PROOFCAM_OFFLINE_MANIFEST__*/", injected, 1).encode("utf-8")

        def do_HEAD(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path == "/offline":
                self._send(b"", "text/plain; charset=utf-8", status=301, extra_headers={"Location": "/offline/"}, head_only=True)
                return
            if path == "/demo":
                self._send(b"", "text/plain; charset=utf-8", status=301, extra_headers={"Location": "/demo/"}, head_only=True)
                return
            if path == "/developers":
                self._send(b"", "text/plain; charset=utf-8", status=301, extra_headers={"Location": "/developers/"}, head_only=True)
                return
            if path == "/offline/sw.js":
                self._send(
                    self._render_offline_sw_js(),
                    "application/javascript; charset=utf-8",
                    extra_headers={"Service-Worker-Allowed": "/offline/"},
                    head_only=True,
                )
                return
            if path in STATIC_FILES:
                body, mime = self._read_static_asset_bytes(path)
                extra = (
                    {"Content-Disposition": f'attachment; filename="{Path(path).name}"'}
                    if mime == "application/zip"
                    else None
                )
                self._send_static_bytes(body, mime, extra_headers=extra, head_only=True)
                return
            if path.startswith("/@"):
                cand_handle = path[2:].strip("/")
                if "/" not in cand_handle and PUBLIC_HANDLE_RE.match(cand_handle):
                    self._send(
                        (VERIFIER_DIR / "profile" / "index.html").read_bytes(),
                        "text/html; charset=utf-8",
                        extra_headers={"X-Robots-Tag": "noindex, nofollow"},
                        head_only=True,
                    )
                    return
            if path.startswith("/r/"):
                lookup_hex = path[len("/r/"):].strip("/").lower()
                if LOOKUP_ID_RE.match(lookup_hex):
                    body, mime = self._read_static_asset_bytes("/")
                    self._send(body, mime, head_only=True)
                    return
            if re.match(r"^/live-request/[0-9a-fA-F]{32}/?$", path):
                self._send(
                    (VERIFIER_DIR / "live-request" / "index.html").read_bytes(),
                    "text/html; charset=utf-8",
                    extra_headers={"X-Robots-Tag": "noindex, nofollow"},
                    head_only=True,
                )
                return
            self._send(b"Not found", "text/plain; charset=utf-8", status=404, head_only=True)

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path

            if path == "/offline":
                self._send(b"", "text/plain; charset=utf-8", status=301, extra_headers={"Location": "/offline/"})
                return

            if path == "/demo":
                self._send(b"", "text/plain; charset=utf-8", status=301, extra_headers={"Location": "/demo/"})
                return

            if path == "/developers":
                self._send(b"", "text/plain; charset=utf-8", status=301, extra_headers={"Location": "/developers/"})
                return

            if path == "/offline/sw.js":
                self._send(
                    self._render_offline_sw_js(),
                    "application/javascript; charset=utf-8",
                    extra_headers={"Service-Worker-Allowed": "/offline/"},
                )
                return

            if path in STATIC_FILES:
                body, mime = self._read_static_asset_bytes(path)
                extra = (
                    {"Content-Disposition": f'attachment; filename="{Path(path).name}"'}
                    if mime == "application/zip"
                    else None
                )
                self._send_static_bytes(body, mime, extra_headers=extra)
                return

            # Serve opt-in public creator profile pages `/@<handle>` (default noindex until profile opts into indexing)
            if path.startswith("/@"):
                cand_handle = path[2:].strip("/")
                if "/" not in cand_handle and PUBLIC_HANDLE_RE.match(cand_handle):
                    self._send(
                        (VERIFIER_DIR / "profile" / "index.html").read_bytes(),
                        "text/html; charset=utf-8",
                        extra_headers={"X-Robots-Tag": "noindex, nofollow"},
                    )
                    return
                self._send(b"Not found", "text/plain; charset=utf-8", status=404)
                return

            # Same-origin proxy for opt-in public creator profiles (`/api/creators/public/<handle>`)
            if path.startswith("/api/creators/public/"):
                cand_handle = path[len("/api/creators/public/"):].strip("/")
                if "/" in cand_handle or not PUBLIC_HANDLE_RE.match(cand_handle):
                    self._send(b'{"error":"not_found"}', "application/json; charset=utf-8", status=404)
                    return
                if clean_backend:
                    code, body = self._fetch_from_upstream(
                        clean_backend,
                        f"/v1/creators/public/{cand_handle}",
                        forward_client_ip=True,
                        timeout_seconds=5.0,
                    )
                    if code == 200 or not allow_demo_fixtures or code != 404:
                        self._send(body, "application/json; charset=utf-8", status=code)
                        return
                if allow_demo_fixtures and cand_handle.lstrip("@").lower() == "democreatorv2":
                    self._send(
                        json.dumps({
                            "v": 1,
                            "handle": "@DemoCreatorV2",
                            "display_name": "Demo Creator (TileWM v2.1)",
                            "public_profile_indexable": False,
                            "verification": {
                                "method": "dns_txt_v1",
                                "domain_control_verified": True,
                                "verified_domain": "democreator.example",
                            },
                            "links": [
                                {"url": "https://democreator.example", "assurance": "domain_verified"},
                                {"url": "https://social.example/democreator", "assurance": "creator_supplied"},
                            ],
                        }).encode("utf-8"),
                        "application/json; charset=utf-8",
                        status=200,
                        extra_headers={"X-Robots-Tag": "noindex, nofollow"},
                    )
                    return
                self._send(b'{"error":"not_found"}', "application/json; charset=utf-8", status=404)
                return

            # Serve shareable LiveProofRequestV1 landing page `/live-request/<32-hex>` + read-only JSON proxy
            if path.startswith("/live-request/"):
                if re.match(r"^/live-request/[0-9a-fA-F]{32}/?$", path):
                    self._send(
                        (VERIFIER_DIR / "live-request" / "index.html").read_bytes(),
                        "text/html; charset=utf-8",
                        extra_headers={"X-Robots-Tag": "noindex, nofollow"},
                    )
                    return
                self._send(
                    b"Not found",
                    "text/plain; charset=utf-8",
                    status=404,
                    extra_headers={"X-Robots-Tag": "noindex, nofollow"},
                )
                return

            if path.startswith("/api/live-requests/"):
                m_lr = re.match(r"^/api/live-requests/([0-9a-fA-F]{32})$", path)
                if not m_lr:
                    self._send(
                        b'{"error":"not_found"}',
                        "application/json; charset=utf-8",
                        status=404,
                        extra_headers={"X-Robots-Tag": "noindex, nofollow"},
                    )
                    return
                if not clean_backend:
                    self._send(
                        b'{"error":"backend_not_configured"}',
                        "application/json; charset=utf-8",
                        status=503,
                        extra_headers={"X-Robots-Tag": "noindex, nofollow"},
                    )
                    return
                cand = m_lr.group(1).lower()
                code, body = self._fetch_from_upstream(
                    clean_backend,
                    f"/v1/live-requests/{cand}",
                    forward_client_ip=True,
                    timeout_seconds=5.0,
                )
                self._send(
                    body,
                    "application/json; charset=utf-8",
                    status=code,
                    extra_headers={"X-Robots-Tag": "noindex, nofollow"},
                )
                return

            # Serve shareable receipt links `/r/<32-hex-lookup_id>` directly with verifier UI
            if path.startswith("/r/"):
                cand = path[len("/r/"):].strip("/").lower()
                if LOOKUP_ID_RE.match(cand):
                    self._send(self._render_index_html(), "text/html; charset=utf-8")
                    return
                self.send_error(HTTPStatus.NOT_FOUND)
                return

            if allow_demo_fixtures and path.startswith("/samples/v2/"):
                rel = path[len("/samples/v2/"):]
                candidate = (V2_SAMPLES_DIR / rel).resolve()
                if candidate.is_relative_to(V2_SAMPLES_DIR.resolve()) and candidate.exists() and candidate.suffix == ".jpg":
                    self._send(candidate.read_bytes(), "image/jpeg")
                    return
                self.send_error(HTTPStatus.NOT_FOUND)
                return

            if allow_demo_fixtures and path.startswith("/samples/"):
                fname = Path(path).name
                fp = SAMPLES_DIR / fname
                if fp.exists() and fp.suffix == ".jpg":
                    self._send(fp.read_bytes(), "image/jpeg")
                    return
                self.send_error(HTTPStatus.NOT_FOUND)
                return

            # Same-origin proxy for onboarding provider availability (avoids noisy 404 in standalone demo mode)
            if path == "/v1/onboarding/providers":
                if clean_backend:
                    code, body = self._fetch_from_upstream(
                        clean_backend,
                        "/v1/onboarding/providers",
                        forward_client_ip=False,
                        timeout_seconds=5.0,
                    )
                    self._send(body, "application/json; charset=utf-8", status=code)
                    return
                self._send(
                    json.dumps({
                        "providers": {
                            "x": {"available": False, "label": "X (Twitter)", "reason": "Demo mode"},
                            "bluesky": {"available": True, "label": "Bluesky", "reason": None},
                            "dns": {"available": True, "label": "Website (DNS TXT)", "reason": None},
                        }
                    }).encode("utf-8"),
                    "application/json; charset=utf-8",
                    status=200,
                )
                return

            # Same-origin proxy for Studio session status (avoids noisy 404 in standalone demo mode)
            if path == "/v1/studio/me":
                if clean_backend:
                    req_headers = {"Accept": "application/json"}
                    cookie = self.headers.get("Cookie")
                    if cookie:
                        req_headers["Cookie"] = cookie
                    req = urllib.request.Request(f"{clean_backend}/v1/studio/me", method="GET", headers=req_headers)
                    try:
                        with urllib.request.urlopen(req, timeout=5.0) as resp:
                            self._send(resp.read(), "application/json; charset=utf-8", status=resp.status)
                            return
                    except Exception:
                        pass
                self._send(b'{"authenticated":false}', "application/json; charset=utf-8", status=200)
                return

            # Same-origin proxy for H52 Proof Stream checkpoint feed (15s coalesced cache, authoritative env, weak ETag + 304)
            if path == "/api/log/blocks":
                if clean_backend:
                    now_m = _time.monotonic()
                    with blocks_cache_lock:
                        cached_body = blocks_cache_state["body"]
                        cached_etag = blocks_cache_state["etag"]
                        fetched_at = float(blocks_cache_state["fetched_at"] or 0.0)
                        if cached_body is not None and (now_m - fetched_at) < 15.0:
                            inm = (self.headers.get("If-None-Match") or "").strip()
                            extra = {"Cache-Control": "public, max-age=15", "ETag": str(cached_etag)}
                            if inm and inm == str(cached_etag):
                                self._send(b"", "application/json; charset=utf-8", status=304, extra_headers=extra, head_only=True)
                            else:
                                self._send(bytes(cached_body), "application/json; charset=utf-8", status=200, extra_headers=extra)
                            return

                        req_headers = {"Accept": "application/json"}
                        if blocks_cache_state["upstream_etag"] and cached_body is not None:
                            req_headers["If-None-Match"] = str(blocks_cache_state["upstream_etag"])
                        req = urllib.request.Request(f"{clean_backend}/v1/log/blocks", method="GET", headers=req_headers)
                        try:
                            with urllib.request.urlopen(req, timeout=5.0) as resp:
                                raw_up = resp.read()
                                obj = json.loads(raw_up.decode("utf-8"))
                                # P1-2: Stamp authoritative verifier deployment environment (distinguishes staging vs prod!)
                                if isinstance(obj, dict):
                                    obj["environment"] = configured_env
                                final_body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
                                basis = {k: v for k, v in obj.items() if k != "generated_at"} if isinstance(obj, dict) else obj
                                final_etag = 'W/"' + hashlib.sha256(json.dumps(basis, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()[:24] + '"'
                                blocks_cache_state["body"] = final_body
                                blocks_cache_state["etag"] = final_etag
                                blocks_cache_state["upstream_etag"] = resp.headers.get("ETag")
                                blocks_cache_state["fetched_at"] = _time.monotonic()
                        except urllib.error.HTTPError as e:
                            if e.code == 304 and cached_body is not None:
                                blocks_cache_state["fetched_at"] = _time.monotonic()
                            else:
                                body_err = e.read() if e.fp else b'{"error":"upstream_error"}'
                                self._send(body_err, "application/json; charset=utf-8", status=e.code)
                                return
                        except Exception:
                            # Never silently substitute sample data when a real backend is configured!
                            self._send(b'{"error":"backend_unavailable"}', "application/json; charset=utf-8", status=503)
                            return

                        out_body = bytes(blocks_cache_state["body"])
                        out_etag = str(blocks_cache_state["etag"])

                    inm = (self.headers.get("If-None-Match") or "").strip()
                    extra = {"Cache-Control": "public, max-age=15", "ETag": out_etag}
                    if inm and inm == out_etag:
                        self._send(b"", "application/json; charset=utf-8", status=304, extra_headers=extra, head_only=True)
                    else:
                        self._send(out_body, "application/json; charset=utf-8", status=200, extra_headers=extra)
                    return

                if allow_demo_fixtures and configured_env == "development":
                    sample = {
                        "schema": "proofcam.checkpoint_feed.v1",
                        "mode": "demo_sample",
                        "environment": "development",
                        "log_id": "proofcam-demo-local",
                        "generated_at": "2026-12-28T12:00:00Z",
                        "total_leaves": 255,
                        "committed_tree_size": 243,
                        "pending_leaf_count": 12,
                        "log_integrity_anomaly": False,
                        "checkpoint_policy": "when_new_records_are_available",
                        "checkpoints": [
                            {
                                "checkpoint_seq": 4,
                                "tree_size": 243,
                                "batch_leaf_count": 48,
                                "merkle_root_sha256_hex": "89f45b6e2d1a0c7f4b9e3a5c6d8e1f0a2b3c4d5e6f708192a3b4c5d6e7f8091a",
                                "issued_at": "2026-12-28T11:55:00Z",
                                "ots_status": "not_submitted",
                                "claimed_bitcoin_block_height": None,
                                "independently_verified_on_chain": False,
                                "integrity_anomaly": False,
                            },
                            {
                                "checkpoint_seq": 3,
                                "tree_size": 195,
                                "batch_leaf_count": 64,
                                "merkle_root_sha256_hex": "3a7c19e4b2f08d6c5a4e2b1d9f8c7a6b5e4d3c2b1a0f9e8d7c6b5a4f3e2d1c0b",
                                "issued_at": "2026-12-28T11:25:00Z",
                                "ots_status": "calendar_pending",
                                "claimed_bitcoin_block_height": None,
                                "independently_verified_on_chain": False,
                                "integrity_anomaly": False,
                            },
                            {
                                "checkpoint_seq": 2,
                                "tree_size": 131,
                                "batch_leaf_count": 72,
                                "merkle_root_sha256_hex": "f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff00",
                                "issued_at": "2026-12-28T10:10:00Z",
                                "ots_status": "proof_available",
                                "claimed_bitcoin_block_height": 912345,
                                "independently_verified_on_chain": False,
                                "integrity_anomaly": False,
                            },
                            {
                                "checkpoint_seq": 1,
                                "tree_size": 59,
                                "batch_leaf_count": 59,
                                "merkle_root_sha256_hex": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                                "issued_at": "2026-12-28T09:00:00Z",
                                "ots_status": "proof_available",
                                "claimed_bitcoin_block_height": 912341,
                                "independently_verified_on_chain": False,
                                "integrity_anomaly": False,
                            },
                        ],
                    }
                    self._send(json.dumps(sample).encode("utf-8"), "application/json; charset=utf-8", status=200)
                    return

                # P1-2: Never present missing staging/production infrastructure as an empty live log!
                self._send(
                    b'{"error":"backend_not_configured"}',
                    "application/json; charset=utf-8",
                    status=503,
                )
                return

            if path.startswith("/api/log/checkpoints/"):
                raw_seq = path[len("/api/log/checkpoints/"):].strip("/")
                if not raw_seq.isdigit():
                    self._send(b'{"error":"invalid_checkpoint_seq"}', "application/json; charset=utf-8", status=400)
                    return
                if clean_backend:
                    code, body = self._fetch_from_upstream(
                        clean_backend,
                        f"/v1/log/checkpoints/{raw_seq}",
                        forward_client_ip=True,
                        timeout_seconds=5.0,
                    )
                    self._send(body, "application/json; charset=utf-8", status=code)
                    return
                self._send(b'{"error":"not_found"}', "application/json; charset=utf-8", status=404)
                return

            # Same-origin proxy for Open Network live transparency checkpoint (zero creator metadata!)
            if path == "/api/log/checkpoint":
                if clean_backend:
                    code, body = self._fetch_from_upstream(
                        clean_backend,
                        "/v1/log/checkpoint",
                        forward_client_ip=True,
                        timeout_seconds=5.0,
                    )
                    self._send(body, "application/json; charset=utf-8", status=code)
                    return
                self._send(
                    json.dumps({
                        "log_id": "proofcam-demo-local",
                        "checkpoint_seq": 0,
                        "tree_size": 0,
                        "root_hash_hex": None,
                        "ots_status": "not_submitted",
                    }).encode("utf-8"),
                    "application/json; charset=utf-8",
                    status=200,
                )
                return

            if path.startswith("/api/receipts/"):
                raw_tail = path[len("/api/receipts/"):].strip("/")
                is_proof_req = raw_tail.endswith("/proof")
                lookup_hex = (raw_tail[:-len("/proof")] if is_proof_req else raw_tail).strip("/").lower()
                if not LOOKUP_ID_RE.match(lookup_hex):
                    self._send(b'{"error":"invalid_lookup_id"}', "application/json; charset=utf-8", status=400)
                    return

                # 1. Live registration backend (with optional single authorized blind-mirror fallback on 502/503/504)
                if clean_backend or clean_mirror:
                    suffix = "/inclusion" if is_proof_req else ""
                    res = self._fetch_from_backend(lookup_hex, suffix=suffix)
                    if res is not None:
                        code, body, src = res
                        if code == 200 or not allow_demo_fixtures or code != 404:
                            self._send(
                                body,
                                "application/json; charset=utf-8",
                                status=code,
                                extra_headers={"X-ProofCam-Evidence-Source": src},
                            )
                            return

                if is_proof_req:
                    self._send(b'{"error":"not_found"}', "application/json; charset=utf-8", status=404)
                    return

                # 2. Frozen golden fixtures (demo/CI mode only)
                if allow_demo_fixtures:
                    candidates = [json.loads(VECTORS_FILE.read_text(encoding="utf-8"))]
                    if V2_BUNDLE_FILE.exists():
                        candidates.append(json.loads(V2_BUNDLE_FILE.read_text(encoding="utf-8")))
                    for vec in candidates:
                        if lookup_hex == vec["hkdf"]["lookup_id_hex"].lower():
                            payload = {
                                "lookup_id_hex": lookup_hex,
                                "receipt_cose_hex": vec["cose_sign1"]["receipt_cose_hex"],
                                "acceptance_cose_hex": vec["cose_sign1"]["acceptance_cose_hex"],
                                "creator_binding_cose_hex": vec["cose_sign1"]["creator_binding_cose_hex"],
                            }
                            self._send(json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8")
                            return

                self._send(b'{"error":"not_found"}', "application/json; charset=utf-8", status=404)
                return

            self.send_error(HTTPStatus.NOT_FOUND)

    return VerifierHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="ProofCam Local Zero-Upload Fan Verifier")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=7332)
    parser.add_argument("--backend-url", default=None, help="Live registration backend base URL (e.g. http://127.0.0.1:7333)")
    parser.add_argument("--mirror-url", default=None, help="Optional single authorized blind availability mirror URL (fallback ONLY on primary outage)")
    parser.add_argument("--no-demo-fixtures", action="store_true", help="Disable frozen golden fixture fallback")
    parser.add_argument("--trust-js-path", default=None, help="Override path to generated staging/production trust.js")
    parser.add_argument(
        "--deployment-environment",
        default=os.environ.get("PROOFCAM_ENV", "development"),
        choices=VALID_DEPLOYMENT_ENVS,
        help="Explicit deployment environment (staging/production fail closed if trust.js contains dev roots!)",
    )
    args = parser.parse_args()

    allow_demo = not args.no_demo_fixtures
    trust_path = Path(args.trust_js_path) if args.trust_js_path else None
    if trust_path is not None and not trust_path.exists():
        raise FileNotFoundError(f"Configured --trust-js-path not found: {trust_path}")
    srv = ThreadingHTTPServer(
        (args.host, args.port),
        make_verifier_handler(
            args.backend_url,
            mirror_url=args.mirror_url,
            allow_demo_fixtures=allow_demo,
            trust_js_path=trust_path,
            deployment_environment=args.deployment_environment,
        ),
    )
    mode = f"live backend={args.backend_url}" if args.backend_url else "demo fixtures"
    print(f"🔒 ProofCam Hardened Fan Verifier live at http://{args.host}:{args.port} ({mode})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
