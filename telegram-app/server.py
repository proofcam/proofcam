#!/usr/bin/env python3
"""
ProofCam Isolated Telegram Mini App Server (`telegram-app/server.py` — Hardened H84.1).

Security & Isolation Invariants:
- Runs on an isolated origin (`https://tg.proofcam.me`) completely separate from `https://proofcam.me`
  so Proofile Studio cookies are NEVER shared and `proofcam.me` keeps `frame-ancestors 'none'`.
- Fail-closed startup validation: staging/production REQUIRE `--backend-url` and a validated
  `--trust-js` artifact (via `verifier.server.validate_deployment_trust_js`) containing zero dev/fixture keys.
  `--demo-fixtures` is strictly forbidden outside `--deployment-environment development`.
- Bounded concurrency (`BoundedThreadPoolHTTPServer`, max_workers=32, request_queue_size=64,
  10s socket timeout, `Connection: close`) defending against Slowloris & HTTP/1.1 keep-alive exhaustion.
- Dedicated no-redirect, no-env-proxy upstream HTTP client (`ProxyHandler({})` + `NoRedirectHandler`)
  that strips inbound cookies/auth, validates proxy client IP strictly via `ipaddress.ip_address()`,
  and sanitizes upstream error bodies (preserving `410 account_deleted`, `429 Retry-After`, and `X-Robots-Tag`).
- Strict CSP: HTML allows framing ONLY by Telegram Web (`web.telegram.org`, `webk.telegram.org`, `webz.telegram.org`);
  all API, JS, CSS, and error responses enforce `frame-ancestors 'none'` + `X-Frame-Options: DENY`.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from verifier.server import VALID_DEPLOYMENT_ENVS, validate_deployment_trust_js

TG_DIR = ROOT / "telegram-app"
VERIFIER_DIR = ROOT / "verifier"
SDK_DIR = ROOT / "sdk"
V2_BUNDLE_FILE = ROOT / "protocol" / "test-vectors" / "tilewm-v2.1" / "bundle.json"

LOOKUP_ID_RE = re.compile(r"^[0-9a-f]{32}$")
PUBLIC_HANDLE_CLEAN_RE = re.compile(r"^[A-Za-z0-9._-]{2,32}$")
LIVE_REQ_ID_RE = re.compile(r"^[0-9a-f]{32}$")
ALLOWED_LIVE_PROMPT_KEYS = frozenset({"fresh_scene", "item_side", "item_detail", "workspace_view"})

TELEGRAM_HTML_CSP = (
    "default-src 'none'; "
    "base-uri 'none'; "
    "object-src 'none'; "
    "frame-ancestors https://web.telegram.org https://webk.telegram.org https://webz.telegram.org; "
    "frame-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "font-src 'self'; "
    "img-src 'self' blob:; "
    "media-src 'self' blob:; "
    "connect-src 'self'; "
    "worker-src 'self'; "
    "form-action 'none'"
)

STRICT_NON_HTML_CSP = (
    "default-src 'none'; "
    "base-uri 'none'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'none'"
)

STATIC_ROUTES: dict[str, tuple[Path, str, bool]] = {
    # path -> (file_path, content_type, is_html)
    "/": (TG_DIR / "index.html", "text/html; charset=utf-8", True),
    "/index.html": (TG_DIR / "index.html", "text/html; charset=utf-8", True),
    "/app.css": (TG_DIR / "app.css", "text/css; charset=utf-8", False),
    "/app.js": (TG_DIR / "app.js", "application/javascript; charset=utf-8", False),
    "/tg_bridge.js": (TG_DIR / "tg_bridge.js", "application/javascript; charset=utf-8", False),
    "/styles/tokens.css": (VERIFIER_DIR / "styles" / "tokens.css", "text/css; charset=utf-8", False),
    "/assets/brand/proofcam-mark.svg": (VERIFIER_DIR / "assets" / "brand" / "proofcam-mark.svg", "image/svg+xml", False),
    "/assets/brand/favicon.svg": (VERIFIER_DIR / "assets" / "brand" / "favicon.svg", "image/svg+xml", False),
    # Public Apache-2.0 Layer 1 SDK + Shared L2 Verdict Presentation Adapter
    "/sdk/index.mjs": (SDK_DIR / "index.mjs", "application/javascript; charset=utf-8", False),
    "/sdk/js/proofcam-sdk.mjs": (SDK_DIR / "js" / "proofcam-sdk.mjs", "application/javascript; charset=utf-8", False),
    "/sdk/js/verdict-presentation.mjs": (SDK_DIR / "js" / "verdict-presentation.mjs", "application/javascript; charset=utf-8", False),
    "/sdk/trust/production.mjs": (SDK_DIR / "trust" / "production.mjs", "application/javascript; charset=utf-8", False),
    "/sdk/trust/staging.mjs": (SDK_DIR / "trust" / "staging.mjs", "application/javascript; charset=utf-8", False),
    "/sdk/trust/development.mjs": (SDK_DIR / "trust" / "development.mjs", "application/javascript; charset=utf-8", False),
    # Pure L1 verifier dependencies imported by `/sdk/js/proofcam-sdk.mjs`
    "/verifier/cbor_cose.js": (VERIFIER_DIR / "cbor_cose.js", "application/javascript; charset=utf-8", False),
    "/verifier/dsp.js": (VERIFIER_DIR / "dsp.js", "application/javascript; charset=utf-8", False),
    "/verifier/video_verify.js": (VERIFIER_DIR / "video_verify.js", "application/javascript; charset=utf-8", False),
    "/verifier/verification_policy.js": (VERIFIER_DIR / "verification_policy.js", "application/javascript; charset=utf-8", False),
    "/verifier/portable_bundle.js": (VERIFIER_DIR / "portable_bundle.js", "application/javascript; charset=utf-8", False),
    "/verifier/embedded_passport.js": (VERIFIER_DIR / "embedded_passport.js", "application/javascript; charset=utf-8", False),
    "/verifier/trust.js": (VERIFIER_DIR / "trust.js", "application/javascript; charset=utf-8", False),
}

MAX_PROXY_BODY = 2048
MAX_UPSTREAM_RESP = 256 * 1024
SOCKET_TIMEOUT_SECONDS = 10.0


def _build_safe_opener() -> urllib.request.OpenerDirector:
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.ProxyHandler({}))
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    return opener


def normalize_origin_tuple(raw_origin: str) -> tuple[str, str, int] | None:
    """Parse a strict browser Origin (`scheme://host[:port]`, no path/query/fragment/userinfo)."""
    s = (raw_origin or "").strip()
    if not s:
        return None
    u = urlparse(s)
    scheme = (u.scheme or "").lower()
    if scheme not in ("http", "https") or not u.hostname:
        return None
    if u.username is not None or u.password is not None or u.path or u.params or u.query or u.fragment:
        return None
    port = u.port or (443 if scheme == "https" else 80)
    return (scheme, u.hostname.lower(), int(port))


def normalize_host_tuple(raw_host: str, default_scheme: str) -> tuple[str, int] | None:
    s = (raw_host or "").strip()
    if not s or "/" in s or "@" in s or " " in s:
        return None
    u = urlparse(f"{default_scheme}://{s}")
    if not u.hostname:
        return None
    port = u.port or (443 if default_scheme == "https" else 80)
    return (u.hostname.lower(), int(port))


SAFE_OPENER = _build_safe_opener()


def validate_backend_url(raw_url: str) -> str:
    u = urlparse(raw_url.strip())
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError(f"Invalid --backend-url (must be http/https with host): {raw_url!r}")
    if u.username or u.password or u.query or u.fragment:
        raise ValueError("--backend-url must not contain credentials, query, or fragment")
    return raw_url.strip().rstrip("/")


def normalize_public_handle(raw_segment: str) -> str | None:
    """Strictly validate and normalize a public handle segment (rejecting `.`, `..`, and path escapes)."""
    decoded = unquote(raw_segment)
    if any(ch in decoded for ch in ("/", "\\", "\x00", "\r", "\n")):
        return None
    if decoded.startswith("@"):
        clean = decoded[1:]
    else:
        clean = decoded
    if not clean or clean in (".", "..") or ".." in clean:
        return None
    if not PUBLIC_HANDLE_CLEAN_RE.match(clean):
        return None
    return clean


def load_demo_fixtures() -> tuple[dict[str, dict], dict[str, dict]]:
    """Development-only golden fixture store matching live `backend/server.py` public schemas."""
    receipts: dict[str, dict] = {}
    profiles: dict[str, dict] = {}
    if V2_BUNDLE_FILE.is_file():
        b = json.loads(V2_BUNDLE_FILE.read_text(encoding="utf-8"))
        hkdf = b.get("hkdf") or {}
        cose = b.get("cose_sign1") or {}
        lid = str(hkdf.get("lookup_id_hex") or b.get("lookup_id_hex") or "").lower()
        if lid:
            receipts[lid] = {
                "lookup_id_hex": lid,
                "receipt_cose_hex": cose.get("receipt_cose_hex") or b.get("receipt_cose_hex"),
                "acceptance_cose_hex": cose.get("acceptance_cose_hex") or b.get("acceptance_cose_hex"),
                "creator_binding_cose_hex": cose.get("creator_binding_cose_hex") or b.get("creator_binding_cose_hex"),
                "device_key_status": "active",
                "transparency_proof": None,
            }
        profiles["democreatorv2"] = {
            "v": 1,
            "handle": "@DemoCreatorV2",
            "display_name": "Demo Creator (TileWM v2.1)",
            "public_profile_indexable": False,
            "links": [{"url": "https://x.com/democreatorv2", "assurance": "verified"}],
            "verification": {
                "method": "x_post_v1",
                "domain_control_verified": False,
                "social_accounts": [
                    {
                        "provider": "x",
                        "username": "democreatorv2",
                        "url": "https://x.com/democreatorv2",
                        "status": "confirmed",
                    }
                ],
            },
        }
    return receipts, profiles


class BoundedThreadPoolHTTPServer(HTTPServer):
    """Hardened bounded-concurrency HTTP server preventing thread/RAM exhaustion DoS."""

    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, server_address, RequestHandlerClass, max_workers: int = 32):
        super().__init__(server_address, RequestHandlerClass)
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="proofcam-tg")
        self._slots = threading.BoundedSemaphore(max_workers)

    def process_request(self, request, client_address) -> None:
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Type: application/json; charset=utf-8\r\n"
                    b"Content-Length: 23\r\n"
                    b"Connection: close\r\n"
                    b"Cache-Control: no-store\r\n"
                    b"X-Content-Type-Options: nosniff\r\n"
                    b"\r\n"
                    b'{"error":"server_busy"}'
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            self._executor.submit(self._run_worker, request, client_address)
        except RuntimeError:
            self._slots.release()
            self.shutdown_request(request)

    def _run_worker(self, request, client_address) -> None:
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)
            self._slots.release()

    def server_close(self) -> None:
        try:
            self._executor.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass
        super().server_close()


def make_handler(
    *,
    backend_url: str | None,
    trust_js_override: Path | None,
    deployment_environment: str,
    trust_proxy_headers: bool,
    enable_live_requests: bool,
    demo_receipts: dict[str, dict],
    demo_profiles: dict[str, dict],
    public_origin: str | None = None,
    public_web_origin: str | None = None,
):
    env_clean = (deployment_environment or "development").strip().lower()
    if env_clean not in VALID_DEPLOYMENT_ENVS:
        raise ValueError(f"Unsupported deployment environment: {deployment_environment!r}")

    effective_trust_path = trust_js_override.resolve() if trust_js_override is not None else (VERIFIER_DIR / "trust.js")
    if not effective_trust_path.is_file():
        raise FileNotFoundError(f"Trust configuration file not found: {effective_trust_path}")
    validate_deployment_trust_js(effective_trust_path.read_bytes(), env_clean)

    if env_clean in ("staging", "production"):
        if not backend_url:
            raise ValueError(f"Refused to start telegram-app in {env_clean!r} without --backend-url")
        if trust_js_override is None:
            raise ValueError(f"Refused to start telegram-app in {env_clean!r} without explicit --trust-js")

    expected_origin_tuple: tuple[str, str, int] | None = None
    if public_origin:
        expected_origin_tuple = normalize_origin_tuple(public_origin)
        if expected_origin_tuple is None:
            raise ValueError(f"Invalid --public-origin: {public_origin!r}")
        if env_clean in ("staging", "production") and expected_origin_tuple[0] != "https":
            raise ValueError(f"--public-origin must use https in {env_clean!r}")

    clean_web_origin = (
        public_web_origin.strip().rstrip("/")
        if public_web_origin
        else ("https://proofcam.me" if env_clean in ("staging", "production") else "")
    )
    if clean_web_origin and normalize_origin_tuple(clean_web_origin) is None:
        raise ValueError(f"Invalid --public-web-origin: {public_web_origin!r}")

    for route, (fpath, _, _) in STATIC_ROUTES.items():
        actual = effective_trust_path if route == "/verifier/trust.js" else fpath
        if not actual.is_file():
            raise FileNotFoundError(f"Missing required static asset for {route}: {actual}")

    clean_backend = validate_backend_url(backend_url) if backend_url else None

    class TelegramAppHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self) -> None:
            super().setup()
            self.close_connection = True
            try:
                self.request.settimeout(SOCKET_TIMEOUT_SECONDS)
            except OSError:
                pass

        def version_string(self) -> str:
            return "ProofCam"

        def log_message(self, fmt: str, *args) -> None:
            # Zero raw request path logging (privacy invariant: never log lookup_id or handles)
            return

        def _send_security_headers(
            self,
            content_type: str,
            length: int,
            *,
            is_html: bool = False,
            extra_headers: dict[str, str] | None = None,
            cache_control: str = "no-store",
        ) -> None:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(length))
            self.send_header("Connection", "close")
            self.send_header("Content-Security-Policy", TELEGRAM_HTML_CSP if is_html else STRICT_NON_HTML_CSP)
            if not is_html:
                self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Cache-Control", cache_control)
            self.send_header("X-Robots-Tag", "noindex, nofollow")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str,
            *,
            head_only: bool = False,
            is_html: bool = False,
            extra_headers: dict[str, str] | None = None,
            cache_control: str = "no-store",
        ) -> None:
            self.close_connection = True
            self.send_response(status)
            self._send_security_headers(
                content_type,
                len(body),
                is_html=is_html,
                extra_headers=extra_headers,
                cache_control=cache_control,
            )
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def _send_json(
            self,
            status: int,
            obj: dict,
            *,
            head_only: bool = False,
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            self._send_bytes(
                status,
                raw,
                "application/json; charset=utf-8",
                head_only=head_only,
                is_html=False,
                extra_headers=extra_headers,
            )

        def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
            # Override stdlib HTML error page so EVERY error response carries full CSP + nosniff + Connection: close!
            self._send_json(int(code), {"error": "request_error", "status": int(code)})

        def _parse_origin_form_path(self) -> str | None:
            # Inspect the raw request-target from `requestline` BEFORE stdlib gh-87389 `//` collapsing!
            parts = (getattr(self, "requestline", "") or "").split()
            raw_target = parts[1] if len(parts) >= 2 else (self.path or "")
            if not raw_target.startswith("/") or raw_target.startswith("//") or "\\" in raw_target or "\x00" in raw_target:
                return None
            return raw_target.split("?", 1)[0]

        def _extract_client_ip(self) -> str | None:
            peer = self.client_address[0] if self.client_address else ""
            if trust_proxy_headers and peer in ("127.0.0.1", "::1"):
                for hdr in ("X-ProofCam-Client-IP", "CF-Connecting-IP"):
                    val = self.headers.get(hdr)
                    if not val:
                        continue
                    try:
                        return str(ipaddress.ip_address(val.strip()))
                    except ValueError:
                        return None
            try:
                return str(ipaddress.ip_address(peer))
            except ValueError:
                return None

        def _proxy_backend(
            self,
            method: str,
            upstream_path: str,
            *,
            req_body: bytes | None = None,
            strip_response_fields: tuple[str, ...] = (),
        ) -> None:
            if not clean_backend:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                return
            url = clean_backend + upstream_path
            headers = {"Accept": "application/json"}
            client_ip = self._extract_client_ip()
            if client_ip:
                headers["X-ProofCam-Client-IP"] = client_ip
            if req_body is not None:
                headers["Content-Type"] = "application/json"
            req = urllib.request.Request(url, data=req_body, headers=headers, method=method)
            try:
                with SAFE_OPENER.open(req, timeout=8) as resp:
                    raw = resp.read(MAX_UPSTREAM_RESP + 1)
                    if len(raw) > MAX_UPSTREAM_RESP:
                        self._send_json(HTTPStatus.BAD_GATEWAY, {"error": "upstream_oversized"})
                        return
                    try:
                        parsed_resp = json.loads(raw.decode("utf-8"))
                    except Exception:
                        self._send_json(HTTPStatus.BAD_GATEWAY, {"error": "upstream_invalid_json"})
                        return
                    if strip_response_fields and isinstance(parsed_resp, dict):
                        for fld in strip_response_fields:
                            parsed_resp.pop(fld, None)
                        raw = json.dumps(parsed_resp, separators=(",", ":")).encode("utf-8")
                    self._send_bytes(resp.status, raw, "application/json; charset=utf-8")
            except urllib.error.HTTPError as exc:
                try:
                    code = int(exc.code)
                    extra: dict[str, str] = {}
                    if code == 429:
                        ra = (exc.headers.get("Retry-After") or "").strip() if exc.headers else ""
                        if ra.isdigit():
                            extra["Retry-After"] = ra
                        self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "rate_limited"}, extra_headers=extra)
                        return
                    if code == 404:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                        return
                    if code == 410 and upstream_path.startswith("/v1/receipts/"):
                        self._send_json(
                            HTTPStatus.GONE,
                            {
                                "error": {
                                    "code": "account_deleted",
                                    "message": "This ProofCam account was deleted.",
                                    "retryable": False,
                                }
                            },
                        )
                        return
                    if code == 410:
                        self._send_json(HTTPStatus.GONE, {"error": "gone"})
                        return
                    if code in (301, 302, 303, 307, 308):
                        self._send_json(HTTPStatus.BAD_GATEWAY, {"error": "upstream_redirect_rejected"})
                        return
                    if code in (400, 409, 422):
                        # Only forward clean small JSON validation errors from our own backend
                        raw_err = exc.read(4096) if exc.fp else b""
                        try:
                            parsed_err = json.loads(raw_err.decode("utf-8"))
                            if isinstance(parsed_err, dict):
                                self._send_json(code, parsed_err)
                                return
                        except Exception:
                            pass
                        self._send_json(code, {"error": "bad_request"})
                        return
                    self._send_json(
                        HTTPStatus.BAD_GATEWAY if code >= 500 else code,
                        {"error": "upstream_error"},
                    )
                finally:
                    try:
                        exc.close()
                    except Exception:
                        pass
            except Exception:
                self._send_json(HTTPStatus.BAD_GATEWAY, {"error": "backend_unavailable"})

        def do_HEAD(self) -> None:
            path = self._parse_origin_form_path()
            if path is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "bad_request"}, head_only=True)
                return
            if path.startswith("/api/"):
                self._send_json(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    {"error": "method_not_allowed"},
                    head_only=True,
                    extra_headers={"Allow": "GET, POST"},
                )
                return
            self._handle_get(head_only=True)

        def do_GET(self) -> None:
            self._handle_get(head_only=False)

        def _handle_method_not_allowed(self) -> None:
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"error": "method_not_allowed"},
                extra_headers={"Allow": "GET, HEAD, POST"},
            )

        def do_OPTIONS(self) -> None:
            self._handle_method_not_allowed()

        def do_PUT(self) -> None:
            self._handle_method_not_allowed()

        def do_DELETE(self) -> None:
            self._handle_method_not_allowed()

        def do_PATCH(self) -> None:
            self._handle_method_not_allowed()

        def do_TRACE(self) -> None:
            self._handle_method_not_allowed()

        def _handle_get(self, head_only: bool) -> None:
            path = self._parse_origin_form_path()
            if path is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "bad_request"}, head_only=head_only)
                return

            if path == "/robots.txt":
                self._send_bytes(
                    HTTPStatus.OK,
                    b"User-agent: *\nDisallow: /\n",
                    "text/plain; charset=utf-8",
                    head_only=head_only,
                    cache_control="public, max-age=300",
                )
                return

            # 1. Static files
            if path in STATIC_ROUTES:
                fpath, ctype, is_html = STATIC_ROUTES[path]
                if path == "/verifier/trust.js":
                    fpath = effective_trust_path
                if not fpath.is_file():
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"}, head_only=head_only)
                    return
                cache_ctl = "no-store" if (is_html or path == "/verifier/trust.js") else "public, max-age=300"
                self._send_bytes(
                    HTTPStatus.OK,
                    fpath.read_bytes(),
                    ctype,
                    head_only=head_only,
                    is_html=is_html,
                    cache_control=cache_ctl,
                )
                return

            # 2. Mini App runtime capability config (read-only)
            if path == "/api/config":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "deployment_environment": env_clean,
                        "live_requests_enabled": bool(enable_live_requests),
                        "public_web_origin": clean_web_origin,
                    },
                    head_only=head_only,
                )
                return

            # 3. Read-only receipt lookup (`/api/receipts/<32hex>` and `/api/receipts/<32hex>/proof`)
            m_rcpt = re.match(r"^/api/receipts/([0-9a-fA-F]{32})(/proof)?$", path)
            if m_rcpt:
                lid = m_rcpt.group(1).lower()
                is_proof = bool(m_rcpt.group(2))
                if clean_backend:
                    up = f"/v1/receipts/{lid}/inclusion" if is_proof else f"/v1/receipts/{lid}"
                    self._proxy_backend("GET", up)
                    return
                rec = demo_receipts.get(lid)
                if not rec or is_proof:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                    return
                self._send_json(HTTPStatus.OK, rec)
                return

            # 4. Read-only public Proofile lookup (`/api/creators/public/<handle>`)
            if path.startswith("/api/creators/public/"):
                raw_seg = path[len("/api/creators/public/"):]
                clean_h = normalize_public_handle(raw_seg)
                if not clean_h:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_handle"})
                    return
                if clean_backend:
                    encoded_h = urllib.parse.quote(f"@{clean_h}", safe="@")
                    self._proxy_backend("GET", f"/v1/creators/public/{encoded_h}")
                    return
                prof = demo_profiles.get(clean_h.lower())
                if not prof:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                    return
                self._send_json(HTTPStatus.OK, prof)
                return

            # 5. Read-only LiveProofRequestV1 status lookup (`/api/live-requests/<32hex>`)
            m_lr = re.match(r"^/api/live-requests/([0-9a-fA-F]{32})$", path)
            if m_lr:
                if not enable_live_requests:
                    self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "live_requests_disabled"})
                    return
                req_id = m_lr.group(1).lower()
                self._proxy_backend("GET", f"/v1/live-requests/{req_id}")
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"}, head_only=head_only)

        def do_POST(self) -> None:
            path = self._parse_origin_form_path()
            if path is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "bad_request"})
                return
            if path != "/api/live-requests":
                self._handle_method_not_allowed()
                return
            if not enable_live_requests:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "live_requests_disabled"})
                return

            # Anti-smuggling: reject Transfer-Encoding & duplicate Content-Length
            if self.headers.get("Transfer-Encoding") is not None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "transfer_encoding_unsupported"})
                return
            cl_headers = self.headers.get_all("Content-Length") or []
            if len(cl_headers) != 1:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_content_length"})
                return
            try:
                cl = int(cl_headers[0].strip())
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_content_length"})
                return
            if cl <= 0:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "empty_body"})
                return
            if cl > MAX_PROXY_BODY:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "payload_too_large"})
                return

            # Anti-CSRF & Content-Type laundering defense (rejects duplicate headers, HTTP downgrade, & paths in Origin)
            ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                self._send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "json_content_type_required"})
                return
            if (self.headers.get("X-ProofCam-Tg") or "").strip() != "1":
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "missing_csrf_header"})
                return
            sfs_all = self.headers.get_all("Sec-Fetch-Site") or []
            if len(sfs_all) > 1:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "duplicate_header"})
                return
            sfs = sfs_all[0].strip().lower() if sfs_all else ""
            if sfs and sfs not in ("same-origin", "none"):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "cross_site_forbidden"})
                return
            origin_all = self.headers.get_all("Origin") or []
            host_all = self.headers.get_all("Host") or []
            if len(origin_all) > 1 or len(host_all) > 1:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "duplicate_header"})
                return
            origin = origin_all[0].strip() if origin_all else ""
            host = host_all[0].strip() if host_all else ""
            if origin:
                ot = normalize_origin_tuple(origin)
                if ot is None:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "invalid_origin"})
                    return
                if env_clean in ("staging", "production") and ot[0] != "https":
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "https_origin_required"})
                    return
                if expected_origin_tuple is not None:
                    if ot != expected_origin_tuple:
                        self._send_json(HTTPStatus.FORBIDDEN, {"error": "origin_mismatch"})
                        return
                else:
                    ht = normalize_host_tuple(host, ot[0])
                    if ht is None or (ot[1], ot[2]) != ht:
                        self._send_json(HTTPStatus.FORBIDDEN, {"error": "origin_mismatch"})
                        return
            elif env_clean in ("staging", "production"):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "origin_required"})
                return

            raw = self.rfile.read(cl)
            if len(raw) != cl:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "truncated_body"})
                return
            try:
                parsed = json.loads(raw.decode("utf-8"))
                if not isinstance(parsed, dict):
                    raise ValueError("must be JSON object")
            except Exception:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
                return

            # Strict field allowlist & strict JSON types (no non-string coercion, no percent-unquoting!)
            allowed_keys = {"media_kind", "prompt_key", "expected_handle"}
            if not set(parsed.keys()).issubset(allowed_keys):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "unexpected_fields"})
                return
            raw_mk = parsed.get("media_kind", "photo")
            raw_pk = parsed.get("prompt_key")
            raw_expected = parsed.get("expected_handle")
            if not isinstance(raw_mk, str) or raw_mk.strip().lower() != "photo":
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "unsupported_media_kind"})
                return
            if not isinstance(raw_pk, str) or raw_pk.strip() not in ALLOWED_LIVE_PROMPT_KEYS:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_prompt_key"})
                return
            clean_expected = None
            if raw_expected is not None:
                if not isinstance(raw_expected, str):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_expected_handle"})
                    return
                trimmed_h = raw_expected.strip()
                if trimmed_h:
                    body_h = trimmed_h[1:] if trimmed_h.startswith("@") else trimmed_h
                    if body_h in (".", "..") or ".." in body_h or not PUBLIC_HANDLE_CLEAN_RE.match(body_h):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_expected_handle"})
                        return
                    clean_expected = f"@{body_h}"

            sanitized_payload = json.dumps(
                {
                    "media_kind": "photo",
                    "prompt_key": raw_pk.strip(),
                    "expected_handle": clean_expected,
                },
                separators=(",", ":"),
            ).encode("utf-8")
            # Strip `status_token` until authenticated status-polling UI is shipped (least privilege)
            self._proxy_backend(
                "POST",
                "/v1/live-requests",
                req_body=sanitized_payload,
                strip_response_fields=("status_token",),
            )

    return TelegramAppHandler


def main() -> int:
    parser = argparse.ArgumentParser(description="ProofCam Isolated Telegram Mini App Server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=7335)
    parser.add_argument(
        "--deployment-environment",
        default=os.environ.get("PROOFCAM_ENV", "development"),
        choices=VALID_DEPLOYMENT_ENVS,
        help="Deployment trust domain (staging/production fail closed without validated --trust-js & --backend-url)",
    )
    parser.add_argument("--backend-url", default=None, help="Live ProofCam backend URL (e.g. http://127.0.0.1:7333)")
    parser.add_argument("--trust-js", type=Path, default=None, help="Override path for /verifier/trust.js (required in staging/production)")
    parser.add_argument("--demo-fixtures", action="store_true", help="Serve golden dev fixtures (development environment ONLY)")
    parser.add_argument("--trust-proxy-headers", action="store_true", help="Trust X-ProofCam-Client-IP / CF-Connecting-IP from loopback reverse proxy")
    parser.add_argument("--enable-live-requests", action="store_true", help="Enable H85 LiveProofRequestV1 endpoints")
    parser.add_argument("--public-origin", default=None, help="Canonical public origin of the Telegram Mini App (e.g. https://tg.proofcam.me)")
    parser.add_argument("--public-web-origin", default=None, help="Canonical public web origin for share links (e.g. https://proofcam.me)")
    parser.add_argument("--max-workers", type=int, default=32)
    args = parser.parse_args()

    if args.demo_fixtures:
        if args.deployment_environment != "development":
            raise SystemExit("ERROR: --demo-fixtures is strictly forbidden outside development environment!")
        if args.backend_url:
            raise SystemExit("ERROR: --demo-fixtures cannot be combined with --backend-url!")
        demo_receipts, demo_profiles = load_demo_fixtures()
    elif not args.backend_url:
        if args.deployment_environment != "development":
            raise SystemExit(f"ERROR: --backend-url is required in {args.deployment_environment!r}")
        demo_receipts, demo_profiles = ({}, {})
    else:
        demo_receipts, demo_profiles = ({}, {})

    handler_cls = make_handler(
        backend_url=args.backend_url,
        trust_js_override=args.trust_js,
        deployment_environment=args.deployment_environment,
        trust_proxy_headers=args.trust_proxy_headers,
        enable_live_requests=args.enable_live_requests,
        demo_receipts=demo_receipts,
        demo_profiles=demo_profiles,
        public_origin=args.public_origin,
        public_web_origin=args.public_web_origin,
    )
    srv = BoundedThreadPoolHTTPServer((args.host, args.port), handler_cls, max_workers=args.max_workers)
    mode = (
        f"live -> {args.backend_url}"
        if args.backend_url
        else ("demo-fixtures" if args.demo_fixtures else "offline-only")
    )
    print(
        f"ProofCam Telegram Mini App listening on http://{args.host}:{args.port} "
        f"(env={args.deployment_environment}, {mode}, live_requests={args.enable_live_requests})",
        flush=True,
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
