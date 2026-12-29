"""
Shared provider-neutral primitives for ProofCam social account ownership verification (Milestone H15).

Security invariants:
- NEVER fetch user-supplied URLs directly; every adapter parses submitted URLs with strict component
  allowlists and talks ONLY to hardcoded official upstream API hosts with redirects disabled.
- Challenge tokens have 128 bits of unambiguous Base32 entropy and are bound server-side to an
  HttpOnly private browser session cookie so observers of public posts cannot hijack invites.
"""

from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone

MAX_UPSTREAM_JSON_BYTES = 65536
UPSTREAM_TIMEOUT_SECONDS = 8.0
CLOCK_SKEW_LEEWAY_SECONDS = 120.0


class SocialVerificationError(Exception):
    """Structured social verification error mapped cleanly onto APIError by backend/server.py."""

    def __init__(self, code: str, message: str, *, status: int = 400, retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.retryable = retryable


@dataclass(frozen=True)
class VerifiedSocialPost:
    provider: str                 # "x" | "bluesky"
    provider_subject_id: str      # immutable author_id (X) or did:plc:... (Bluesky)
    verified_username: str        # authoritative username/handle from provider API
    canonical_profile_url: str    # provider-derived canonical https:// profile URL
    post_id: str                  # immutable post ID / rkey
    canonical_post_url: str
    text: str
    created_at_iso: str
    verification_method: str      # "x_post_v1" | "bluesky_post_v1"


def generate_challenge_code(provider: str) -> str:
    """Generate an unambiguous 128-bit Base32 verification code (no padding)."""
    prefix = "PC-X" if provider == "x" else "PC-BSKY"
    token = base64.b32encode(os.urandom(16)).decode("ascii").rstrip("=")
    return f"{prefix}-{token}"


def build_expected_post_text(requested_handle: str, challenge_code: str, provider: str = "") -> str:
    clean_handle = requested_handle if requested_handle.startswith("@") else f"@{requested_handle}"
    # X auto-links domain-like strings containing '.' (e.g. @alice.photos -> t.co),
    # which trips our strict `entities.urls` zero-link guard. Defang dots with middle-dot for X!
    if provider == "x" and "." in clean_handle:
        clean_handle = clean_handle.replace(".", "·")
    return (
        f"I'm setting up my {clean_handle} Proofile on ProofCam.\n"
        f"ProofCam verification: {challenge_code}"
    )


def normalize_post_text(raw_text: str) -> str:
    """Normalize only line endings and outer/line-end whitespace; never strip substantive text."""
    unified = (raw_text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    lines = [line.strip() for line in unified.split("\n")]
    return "\n".join(lines)


def parse_iso8601_utc(ts: str) -> float:
    cleaned = (ts or "").strip()
    if not cleaned:
        raise SocialVerificationError("post_timestamp_missing", "Post timestamp is missing from provider response", status=400)
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError as e:
        raise SocialVerificationError("post_timestamp_invalid", f"Invalid post timestamp: {ts!r}", status=400) from e
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def verify_post_text_and_window(
    *,
    actual_text: str,
    expected_text: str,
    created_at_iso: str,
    challenge_created_ts: float,
    challenge_expires_ts: float,
) -> None:
    if normalize_post_text(actual_text) != normalize_post_text(expected_text):
        raise SocialVerificationError(
            "post_text_mismatch",
            "Post text does not exactly match the required ProofCam verification message.",
            status=400,
        )
    post_ts = parse_iso8601_utc(created_at_iso)
    if post_ts < (challenge_created_ts - CLOCK_SKEW_LEEWAY_SECONDS) or post_ts > (challenge_expires_ts + CLOCK_SKEW_LEEWAY_SECONDS):
        raise SocialVerificationError(
            "post_outside_challenge_window",
            "Verification post must be newly published during this active 10-minute challenge window.",
            status=400,
        )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise SocialVerificationError(
            "upstream_redirect_blocked",
            "Social provider returned an unexpected HTTP redirect.",
            status=502,
            retryable=True,
        )


_OPENER = urllib.request.build_opener(_NoRedirectHandler())
_TRUSTED_PROVIDER_HOSTS = frozenset({"api.x.com", "public.api.bsky.app"})


def fetch_trusted_json(url: str, *, headers: dict[str, str] | None = None, timeout: float = UPSTREAM_TIMEOUT_SECONDS) -> tuple[int, dict]:
    """Fetch bounded JSON strictly from a hardcoded trusted provider API URL with redirects disabled."""
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in _TRUSTED_PROVIDER_HOSTS or parsed.username is not None or parsed.password is not None:
        raise SocialVerificationError("untrusted_upstream", "Refused non-allowlisted upstream verification host.", status=502, retryable=False)
    req_headers = {"Accept": "application/json", "User-Agent": "ProofCam-Verifier/1.0"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, method="GET", headers=req_headers)
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_UPSTREAM_JSON_BYTES + 1)
            if len(raw) > MAX_UPSTREAM_JSON_BYTES:
                raise SocialVerificationError("upstream_response_too_large", "Provider response exceeded safety limit", status=502)
            return int(resp.status), json.loads(raw.decode("utf-8"))
    except SocialVerificationError:
        raise
    except urllib.error.HTTPError as e:
        raw = e.read(MAX_UPSTREAM_JSON_BYTES)
        try:
            body = json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:
            body = {}
        return int(e.code), body
    except Exception as e:
        raise SocialVerificationError(
            "upstream_unreachable",
            "Could not reach the social verification provider right now. Try again shortly.",
            status=502,
            retryable=True,
        ) from e
