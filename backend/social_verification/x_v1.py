"""
Authoritative X (Twitter) API v2 post ownership verifier (`backend/social_verification/x_v1.py`).

Security invariants (Astra Round 35):
- Uses ONLY official X API v2 (`https://api.x.com/2/tweets/{post_id}`) with server-held Bearer token.
- NEVER falls back to oEmbed or HTML scraping when `PROOFCAM_X_BEARER_TOKEN` is unset.
- Parses user-submitted URLs strictly into `(username, post_id)` and NEVER fetches user URLs directly.
- Enforces immutable `author_id`, matching `username`, standalone original post (no replies/quotes/reposts),
  un-edited post (`edit_history_tweet_ids`), no unrelated URLs/media, exact post text, and fresh timestamp!
"""

from __future__ import annotations

import os
import re
import threading
import time
from urllib.parse import quote, urlsplit

from backend.social_verification.base import (
    SocialVerificationError,
    VerifiedSocialPost,
    fetch_trusted_json,
    verify_post_text_and_window,
)

ALLOWED_X_HOSTS = {"x.com", "www.x.com", "twitter.com", "www.twitter.com", "mobile.twitter.com"}
X_USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{1,15}$")
X_POST_ID_RE = re.compile(r"^[0-9]{5,25}$")


def parse_x_post_url(raw_url: str) -> tuple[str, str]:
    """Strictly parse `https://x.com/<username>/status/<post_id>` (rejects non-HTTPS, userinfo, ports, path tricks; discards share query params)."""
    cleaned = (raw_url or "").strip()
    if not cleaned or len(cleaned) > 1024:
        raise SocialVerificationError("invalid_post_url", "Enter a clean https://x.com/<username>/status/<id> link.", status=400)
    u = urlsplit(cleaned)
    if u.scheme != "https" or u.username is not None or u.password is not None or u.port is not None:
        raise SocialVerificationError("invalid_post_url", "X post link must be a clean https://x.com/... URL.", status=400)
    if "%" in (u.netloc or "") or "%" in (u.path or ""):
        raise SocialVerificationError("invalid_post_url", "X post link path cannot contain percent-encoded characters.", status=400)
    host = (u.hostname or "").lower()
    if host not in ALLOWED_X_HOSTS:
        raise SocialVerificationError("invalid_post_url", "Link must be hosted on x.com or twitter.com.", status=400)
    parts = [p for p in u.path.split("/") if p]
    if len(parts) != 3 or parts[1].lower() != "status":
        raise SocialVerificationError("invalid_post_url", "Expected link format: https://x.com/<username>/status/<post_id>", status=400)
    username, _, post_id = parts
    if not X_USERNAME_RE.match(username) or not X_POST_ID_RE.match(post_id):
        raise SocialVerificationError("invalid_post_url", "Invalid X username or status ID in link.", status=400)
    return username, post_id


class XPostVerifier:
    def __init__(
        self,
        bearer_token: str | None = None,
        http_fetcher=None,
        *,
        enabled: bool | None = None,
        degraded_ttl_seconds: float = 900.0,
    ):
        self._bearer_token = (bearer_token or "").strip() or None
        self._fetch = http_fetcher or fetch_trusted_json
        if enabled is None:
            env_enabled = os.environ.get("PROOFCAM_X_ENABLED", "1").strip().lower()
            enabled = env_enabled not in ("0", "false", "no", "off")
        self._enabled = bool(enabled)
        self._degraded_ttl_seconds = max(30.0, float(degraded_ttl_seconds))
        self._health_lock = threading.Lock()
        self._degraded_until: float = 0.0
        self._degraded_status: str = "healthy"
        self._degraded_reason: str | None = None

    def _mark_degraded(self, status: str, reason: str, ttl_seconds: float | None = None) -> None:
        ttl = self._degraded_ttl_seconds if ttl_seconds is None else max(10.0, float(ttl_seconds))
        with self._health_lock:
            self._degraded_status = status
            self._degraded_reason = reason
            self._degraded_until = time.time() + ttl

    def reset_health(self) -> None:
        """Operator recovery hook to clear cached upstream degradation immediately."""
        with self._health_lock:
            self._degraded_until = 0.0
            self._degraded_status = "healthy"
            self._degraded_reason = None

    def health_status(self) -> dict:
        if not self._enabled:
            return {
                "available": False,
                "status": "disabled",
                "reason": "X verification is currently disabled. You can verify with Bluesky or your website instead.",
                "retry_after_seconds": None,
            }
        if not self._bearer_token:
            return {
                "available": False,
                "status": "not_configured",
                "reason": "X verification is temporarily unavailable. You can verify with Bluesky or your website instead.",
                "retry_after_seconds": None,
            }
        now_ts = time.time()
        with self._health_lock:
            if self._degraded_until > now_ts:
                return {
                    "available": False,
                    "status": self._degraded_status,
                    "reason": self._degraded_reason,
                    "retry_after_seconds": max(1, int(self._degraded_until - now_ts)),
                }
            self._degraded_until = 0.0
            self._degraded_status = "healthy"
            self._degraded_reason = None
        return {
            "available": True,
            "status": "healthy",
            "reason": None,
            "retry_after_seconds": None,
        }

    @property
    def is_available(self) -> bool:
        return bool(self.health_status()["available"])

    def normalize_username(self, raw_username: str, *, has_custom_handle: bool = False) -> tuple[str, str]:
        """Return `(clean_x_username, default_proofcam_handle)`."""
        clean = (raw_username or "").strip().lstrip("@")
        if not X_USERNAME_RE.match(clean):
            raise SocialVerificationError(
                "invalid_social_username",
                "X username must be 1–15 letters, numbers, or underscores.",
                status=400,
            )
        if not has_custom_handle and len(clean) < 2:
            raise SocialVerificationError(
                "invalid_social_username",
                "ProofCam handles require at least 2 characters — enter a custom ProofCam @handle to continue.",
                status=400,
            )
        return clean, (f"@{clean}" if len(clean) >= 2 else "")

    def build_post_intent_url(self, post_text: str) -> str:
        return f"https://x.com/intent/tweet?text={quote(post_text, safe='')}"

    def verify_post(
        self,
        *,
        expected_username: str,
        post_url: str,
        expected_text: str,
        challenge_created_ts: float,
        challenge_expires_ts: float,
        before_upstream_call=None,
    ) -> VerifiedSocialPost:
        if not self._bearer_token:
            raise SocialVerificationError(
                "x_provider_unavailable",
                "X verification is temporarily unavailable. You can verify with Bluesky or your website instead.",
                status=503,
                retryable=False,
            )
        url_username, post_id = parse_x_post_url(post_url)
        if url_username.lower() != expected_username.lower():
            raise SocialVerificationError(
                "social_username_mismatch",
                f"Submitted link belongs to @{url_username}, not @{expected_username}.",
                status=400,
            )

        if before_upstream_call is not None:
            before_upstream_call()

        api_url = (
            f"https://api.x.com/2/tweets/{post_id}"
            "?tweet.fields=author_id,created_at,referenced_tweets,edit_history_tweet_ids,entities,attachments"
            "&expansions=author_id"
            "&user.fields=username"
        )
        status, body = self._fetch(api_url, headers={"Authorization": f"Bearer {self._bearer_token}"})
        if status == 404:
            raise SocialVerificationError("post_not_found", "Could not find that public X post. Make sure the account is public and the post is published.", status=404, retryable=True)
        if status == 429:
            self._mark_degraded(
                "rate_limited",
                "X verification is temporarily rate-limited. Wait a minute or use Bluesky or your website instead.",
                ttl_seconds=60.0,
            )
            raise SocialVerificationError("provider_rate_limited", "X verification is temporarily rate-limited. Wait a minute and try again.", status=429, retryable=True)
        if status in (401, 402, 403):
            # Never expose internal upstream billing/credential diagnostics to creators (H41.0 / Astra Round 87)!
            # Cache degraded operational health so subsequent creators see X unavailable BEFORE posting publicly (H41.4 P1-2)!
            msg = "X verification is temporarily unavailable. There's a problem connecting to X on our end — your account is fine. Try again later, or continue with Bluesky or a website."
            self._mark_degraded("temporarily_unavailable", msg)
            raise SocialVerificationError(
                "x_verification_unavailable",
                msg,
                status=503,
                retryable=True,
            )
        if status != 200 or not isinstance(body, dict):
            raise SocialVerificationError("upstream_error", f"X API returned HTTP {status}.", status=502, retryable=True)

        data = body.get("data")
        if not isinstance(data, dict) or str(data.get("id") or "") != post_id:
            raise SocialVerificationError("post_not_found", "X post data was missing or deleted.", status=404, retryable=True)

        author_id = str(data.get("author_id") or "").strip()
        if not author_id or not author_id.isdigit():
            raise SocialVerificationError("author_missing", "X post response lacked an immutable author_id.", status=502)

        users = (body.get("includes") or {}).get("users") or []
        author_obj = next((u for u in users if isinstance(u, dict) and str(u.get("id") or "") == author_id), None)
        if not author_obj or not isinstance(author_obj.get("username"), str):
            raise SocialVerificationError("author_missing", "X author metadata was missing from response.", status=502)
        actual_username = author_obj["username"].strip()
        if actual_username.lower() != expected_username.lower():
            raise SocialVerificationError(
                "social_author_mismatch",
                f"That post was authored by @{actual_username}, not @{expected_username}.",
                status=403,
            )

        # Standalone original post only (reject replies, quotes, and reposts!)
        refs = data.get("referenced_tweets")
        if isinstance(refs, list) and len(refs) > 0:
            raise SocialVerificationError(
                "post_not_standalone",
                "Verification post must be a new standalone post — not a reply, quote post, or repost.",
                status=400,
            )

        # Reject edited posts
        edit_hist = data.get("edit_history_tweet_ids")
        if isinstance(edit_hist, list) and len(edit_hist) > 1:
            raise SocialVerificationError(
                "post_edited",
                "Verification post cannot be edited. Publish a fresh unmodified post.",
                status=400,
            )

        # Reject unrelated links or embedded media
        entities = data.get("entities") if isinstance(data.get("entities"), dict) else {}
        if entities.get("urls"):
            raise SocialVerificationError(
                "post_contains_links",
                "Verification post should contain only the exact verification text without extra links.",
                status=400,
            )
        attachments = data.get("attachments") if isinstance(data.get("attachments"), dict) else {}
        if attachments.get("media_keys"):
            raise SocialVerificationError(
                "post_contains_media",
                "Verification post should be text-only without attached media.",
                status=400,
            )

        actual_text = str(data.get("text") or "")
        created_at_iso = str(data.get("created_at") or "")
        verify_post_text_and_window(
            actual_text=actual_text,
            expected_text=expected_text,
            created_at_iso=created_at_iso,
            challenge_created_ts=challenge_created_ts,
            challenge_expires_ts=challenge_expires_ts,
        )

        return VerifiedSocialPost(
            provider="x",
            provider_subject_id=author_id,
            verified_username=actual_username,
            canonical_profile_url=f"https://x.com/{actual_username}",
            post_id=post_id,
            canonical_post_url=f"https://x.com/{actual_username}/status/{post_id}",
            text=actual_text,
            created_at_iso=created_at_iso,
            verification_method="x_post_v1",
        )
