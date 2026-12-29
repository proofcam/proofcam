"""
Authoritative Bluesky ATProto Public AppView post ownership verifier (`backend/social_verification/bluesky_v1.py`).

Security invariants (Astra Round 35):
- Uses Bluesky's official public ATProto AppView (`https://public.api.bsky.app/xrpc/...`) — zero API keys needed!
- Verifies immutable DID (`did:plc:...` / `did:web:...`), authoritative handle match, standalone original post
  (rejects replies, quotes, and embedded media/links), exact challenge text, and fresh timestamp window.
"""

from __future__ import annotations

import re
from urllib.parse import quote, urlsplit

from backend.social_verification.base import (
    SocialVerificationError,
    VerifiedSocialPost,
    fetch_trusted_json,
    verify_post_text_and_window,
)

BSKY_HANDLE_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
BSKY_DID_RE = re.compile(r"^did:(?:plc|web):[A-Za-z0-9._:%-]{6,128}$")
BSKY_RKEY_RE = re.compile(r"^[A-Za-z0-9]{10,24}$")
PROOFCAM_HANDLE_RE = re.compile(r"^@[A-Za-z0-9._-]{2,32}$")


def parse_bluesky_post_url(raw_url: str) -> tuple[str, str]:
    """Strictly parse `https://bsky.app/profile/<handle_or_did>/post/<rkey>` (discards ordinary share query params)."""
    cleaned = (raw_url or "").strip()
    if not cleaned or len(cleaned) > 1024:
        raise SocialVerificationError("invalid_post_url", "Enter a clean https://bsky.app/profile/<handle>/post/<id> link.", status=400)
    u = urlsplit(cleaned)
    if u.scheme != "https" or u.username is not None or u.password is not None or u.port is not None:
        raise SocialVerificationError("invalid_post_url", "Bluesky post link must be a clean https://bsky.app/... URL.", status=400)
    if "%" in (u.netloc or "") or "%" in (u.path or ""):
        raise SocialVerificationError("invalid_post_url", "Bluesky post link path cannot contain percent-encoded characters.", status=400)
    if (u.hostname or "").lower() not in {"bsky.app", "www.bsky.app"}:
        raise SocialVerificationError("invalid_post_url", "Link must be hosted on bsky.app.", status=400)
    parts = [p for p in u.path.split("/") if p]
    if len(parts) != 4 or parts[0].lower() != "profile" or parts[2].lower() != "post":
        raise SocialVerificationError("invalid_post_url", "Expected link format: https://bsky.app/profile/<handle>/post/<id>", status=400)
    actor = parts[1].strip().lower()
    rkey = parts[3].strip()
    if not (BSKY_HANDLE_RE.match(actor) or BSKY_DID_RE.match(actor)) or not BSKY_RKEY_RE.match(rkey):
        raise SocialVerificationError("invalid_post_url", "Invalid Bluesky handle/DID or post ID in link.", status=400)
    return actor, rkey


class BlueskyPostVerifier:
    def __init__(self, http_fetcher=None):
        self._fetch = http_fetcher or fetch_trusted_json

    def health_status(self) -> dict:
        return {"available": True, "status": "healthy", "reason": None, "retry_after_seconds": None}

    @property
    def is_available(self) -> bool:
        return True

    def normalize_username(self, raw_username: str, *, has_custom_handle: bool = False) -> tuple[str, str]:
        """Return `(clean_bsky_handle, default_proofcam_handle)` — fully decouples long custom domains when `has_custom_handle=True` (H41.4 P1-3)."""
        clean = (raw_username or "").strip().lstrip("@").lower()
        if "." not in clean and re.match(r"^[a-z0-9][a-z0-9-]{1,30}$", clean):
            clean = f"{clean}.bsky.social"
        if len(clean) > 253 or not BSKY_HANDLE_RE.match(clean):
            raise SocialVerificationError(
                "invalid_social_username",
                "Enter a valid Bluesky handle (e.g. yourname.bsky.social or yourdomain.com).",
                status=400,
            )
        # Derive default ProofCam handle WITHOUT ever silently truncating custom-domain labels!
        if clean.endswith(".bsky.social"):
            candidate = "@" + clean[: -len(".bsky.social")]
        elif len(clean) <= 32:
            candidate = "@" + clean
        elif has_custom_handle:
            # External Bluesky custom domain > 32 chars is completely valid when paired with an independent ProofCam @handle!
            return clean, ""
        else:
            raise SocialVerificationError(
                "social_handle_too_long",
                "Your Bluesky domain is longer than 32 characters. Choose a shorter ProofCam @handle in the ProofCam handle field to continue.",
                status=400,
            )
        if not PROOFCAM_HANDLE_RE.match(candidate):
            if has_custom_handle:
                return clean, ""
            raise SocialVerificationError(
                "invalid_social_username",
                "Could not derive a valid ProofCam handle from that Bluesky handle — choose a custom ProofCam @handle instead.",
                status=400,
            )
        return clean, candidate

    def build_post_intent_url(self, post_text: str) -> str:
        return f"https://bsky.app/intent/compose?text={quote(post_text, safe='')}"

    def verify_post(
        self,
        *,
        expected_username: str,
        post_url: str,
        expected_text: str,
        challenge_created_ts: float,
        challenge_expires_ts: float,
    ) -> VerifiedSocialPost:
        actor, rkey = parse_bluesky_post_url(post_url)
        expected_lower = expected_username.strip().lower()

        # Resolve expected Bluesky handle to its immutable DID first!
        res_url = f"https://public.api.bsky.app/xrpc/com.atproto.identity.resolveHandle?handle={quote(expected_lower, safe='')}"
        st_res, res_body = self._fetch(res_url)
        if st_res != 200 or not isinstance(res_body, dict) or not BSKY_DID_RE.match(str(res_body.get("did") or "")):
            raise SocialVerificationError(
                "social_account_not_found",
                f"Could not resolve Bluesky handle @{expected_lower}.",
                status=404,
                retryable=True,
            )
        resolved_did = str(res_body["did"]).strip()

        if actor.startswith("did:"):
            if actor != resolved_did:
                raise SocialVerificationError("social_author_mismatch", "Post link DID does not match the requested Bluesky handle.", status=403)
        elif actor != expected_lower:
            raise SocialVerificationError("social_username_mismatch", f"Submitted link belongs to @{actor}, not @{expected_lower}.", status=400)

        at_uri = f"at://{resolved_did}/app.bsky.feed.post/{rkey}"
        get_url = f"https://public.api.bsky.app/xrpc/app.bsky.feed.getPosts?uris={quote(at_uri, safe='')}"
        st_post, post_body = self._fetch(get_url)
        if st_post == 429:
            raise SocialVerificationError("provider_rate_limited", "Bluesky verification is temporarily rate-limited. Try again in a minute.", status=429, retryable=True)
        if st_post != 200 or not isinstance(post_body, dict):
            raise SocialVerificationError("upstream_error", f"Bluesky API returned HTTP {st_post}.", status=502, retryable=True)

        posts = post_body.get("posts")
        if not isinstance(posts, list) or len(posts) != 1 or not isinstance(posts[0], dict):
            raise SocialVerificationError("post_not_found", "Could not find that public Bluesky post yet. Wait a few seconds and try again.", status=404, retryable=True)
        post = posts[0]
        if str(post.get("uri") or "") != at_uri:
            raise SocialVerificationError("post_not_found", "Returned Bluesky post URI did not match requested post.", status=400)

        author = post.get("author") if isinstance(post.get("author"), dict) else {}
        if str(author.get("did") or "") != resolved_did:
            raise SocialVerificationError("social_author_mismatch", "Post author DID mismatch.", status=403)
        actual_handle = str(author.get("handle") or "").strip().lower()
        if actual_handle != expected_lower:
            raise SocialVerificationError("social_author_mismatch", f"Post author handle @{actual_handle} does not match @{expected_lower}.", status=403)

        record = post.get("record") if isinstance(post.get("record"), dict) else {}
        if record.get("reply"):
            raise SocialVerificationError("post_not_standalone", "Verification post must be a new standalone post, not a reply.", status=400)
        if record.get("embed"):
            raise SocialVerificationError("post_contains_media", "Verification post must be text-only without embeds, quotes, or media.", status=400)
        facets = record.get("facets")
        if isinstance(facets, list):
            for facet in facets:
                if not isinstance(facet, dict):
                    continue
                for feat in facet.get("features") or []:
                    if isinstance(feat, dict) and str(feat.get("$type") or "") == "app.bsky.richtext.facet#link":
                        raise SocialVerificationError("post_contains_links", "Verification post cannot contain hyperlinks.", status=400)

        actual_text = str(record.get("text") or "")
        # Require provider-assigned `indexedAt` (never trust client-forged `record.createdAt` alone!)
        indexed_at = str(post.get("indexedAt") or "").strip()
        if not indexed_at:
            raise SocialVerificationError(
                "post_timestamp_missing",
                "Bluesky post indexing timestamp is missing; wait a few seconds and retry.",
                status=400,
                retryable=True,
            )
        created_at_iso = indexed_at
        verify_post_text_and_window(
            actual_text=actual_text,
            expected_text=expected_text,
            created_at_iso=created_at_iso,
            challenge_created_ts=challenge_created_ts,
            challenge_expires_ts=challenge_expires_ts,
        )

        return VerifiedSocialPost(
            provider="bluesky",
            provider_subject_id=resolved_did,
            verified_username=actual_handle,
            canonical_profile_url=f"https://bsky.app/profile/{actual_handle}",
            post_id=at_uri,  # Full DID-scoped AT URI for canonical global uniqueness!
            canonical_post_url=f"https://bsky.app/profile/{actual_handle}/post/{rkey}",
            text=actual_text,
            created_at_iso=created_at_iso,
            verification_method="bluesky_post_v1",
        )
