#!/usr/bin/env python3
"""
ProofCam Zero-Media-Download Telegram Bot Responder (`telegram-app/bot_service.py` — Milestone H86.1).

Security & Privacy Invariants:
- NEVER calls Telegram `getFile` and NEVER downloads, inspects, or stores photos, videos, or documents.
- NEVER stores Telegram user IDs, usernames, chat IDs, or message text to disk or any database.
- Zero access to ProofCam signing keys or production SQLite database.
- Strictly uses long polling (`getUpdates` with explicit `allowed_updates=["message", "inline_query"]`)
  so no extra public webhook endpoint is needed.
- Per-chat bounded in-memory rate limiting + album (`media_group_id`) deduplication prevents reply spam.
- Supports Inline Mode (`@proofcamverifybot` and `@proofcamverifybot @handle`) using standard HTTPS
  Mini App deep links (`https://t.me/<bot_username>/verify?startapp=...`) compatible with group chats!
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import signal
import sys
import time
import urllib.error
import urllib.request
from collections import OrderedDict
from pathlib import Path

HANDLE_BODY_RE = re.compile(r"^[A-Za-z0-9._-]{2,32}$")
SAFE_BOT_USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")
DEFAULT_WEBAPP_URL = "https://tg.proofcam.me/"
DEFAULT_BOT_USERNAME = "proofcamverifybot"
DEFAULT_SHORT_NAME = "verify"


def encode_profile_start_param(handle_body: str) -> str | None:
    """
    Encode a validated ProofCam handle body into a Telegram-safe `startapp` parameter.
    Telegram `startapp` allows ONLY `[A-Za-z0-9_-]{1,64}` — so dotted handles (e.g. `maya.daily`)
    use versioned Base64URL `pb64_<b64url>` while clean handles use `p_<handle>`.
    """
    clean = (handle_body or "").strip().lstrip("@")
    if not clean or clean in (".", "..") or ".." in clean or not HANDLE_BODY_RE.match(clean):
        return None
    if "." in clean:
        b64 = base64.urlsafe_b64encode(clean.encode("ascii")).decode("ascii").rstrip("=")
        return f"pb64_{b64}"
    return f"p_{clean}"


def build_direct_miniapp_url(bot_username: str, short_name: str, start_param: str | None = None) -> str:
    base = f"https://t.me/{bot_username}/{short_name}"
    if start_param:
        return f"{base}?startapp={start_param}"
    return base


WELCOME_TEXT = (
    "📸 *Welcome to ProofCam!*\n\n"
    "Received a photo or video you're unsure about?\n"
    "Check which ProofCam account signed it and whether it matches the original capture.\n\n"
    "1️⃣ Save the photo or video to your device.\n"
    "2️⃣ Tap *Open ProofCam* below.\n"
    "3️⃣ Choose the saved file.\n\n"
    "🔒 Verification runs locally on your device. ProofCam never needs your media uploaded."
)

HOW_TEXT = (
    "🔍 *How ProofCam verification works*\n\n"
    "1️⃣ For the strongest exact match, ask the sender to choose *Send as File* in Telegram.\n"
    "2️⃣ Save the file to your phone (or Files).\n"
    "3️⃣ Tap *Open ProofCam* below and pick that file.\n\n"
    "ProofCam checks embedded proofs and invisible watermarks locally on your device—zero photo or video bytes ever leave your phone."
)

PRIVACY_TEXT = (
    "🔒 *ProofCam Telegram Privacy*\n\n"
    "• ProofCam never uploads your photos or videos.\n"
    "• This bot never calls `getFile` and never downloads attachments sent to chat.\n"
    "• No ProofCam account is needed to verify media.\n"
    "• Telegram user IDs and chat messages are never logged or stored.\n\n"
    "Open-source & auditable at https://proofcam.me/open-source/"
)

MEDIA_GUARD_TEXT = (
    "🔒 *Let's keep your media private.*\n\n"
    "I don't download or inspect photos or videos sent directly to this chat.\n\n"
    "Tap *Open ProofCam* below and choose the file directly from your device instead—everything is verified locally.\n\n"
    "_Tip: For the strongest exact proof, ask the sender to use *Send as File*._"
)


class BoundedRateGuard:
    """In-memory, privacy-preserving per-chat cooldown & album deduplicator (zero disk persistence)."""

    def __init__(self, cooldown_sec: float = 2.0, max_entries: int = 4096):
        self.cooldown_sec = cooldown_sec
        self.max_entries = max_entries
        self._last_reply: OrderedDict[int, float] = OrderedDict()
        self._seen_groups: OrderedDict[str, float] = OrderedDict()

    def allow_chat(self, chat_id: int, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        prev = self._last_reply.get(chat_id)
        if prev is not None and (ts - prev) < self.cooldown_sec:
            return False
        self._last_reply[chat_id] = ts
        self._last_reply.move_to_end(chat_id)
        while len(self._last_reply) > self.max_entries:
            self._last_reply.popitem(last=False)
        return True

    def mark_media_group_once(self, media_group_id: str | None, now: float | None = None) -> bool:
        if not media_group_id:
            return True
        ts = time.monotonic() if now is None else now
        if media_group_id in self._seen_groups and (ts - self._seen_groups[media_group_id]) < 60.0:
            return False
        self._seen_groups[media_group_id] = ts
        self._seen_groups.move_to_end(media_group_id)
        while len(self._seen_groups) > self.max_entries:
            self._seen_groups.popitem(last=False)
        return True


def build_private_keyboard(webapp_url: str) -> dict:
    clean = webapp_url.rstrip("/")
    return {
        "inline_keyboard": [
            [{"text": "Check a photo or video →", "web_app": {"url": f"{clean}/"}}],
            [
                {"text": "Check a Proofile", "web_app": {"url": f"{clean}/?tab=proofile"}},
                {"text": "Open source ↗", "url": "https://proofcam.me/open-source/"},
            ],
        ]
    }


def build_inline_results(query: str, *, bot_username: str, short_name: str) -> list[dict]:
    clean_q = (query or "").strip()
    results: list[dict] = []

    # 1. Always offer the primary zero-upload verification card (uses HTTPS Mini App deep link for group chats!)
    verify_url = build_direct_miniapp_url(bot_username, short_name)
    results.append(
        {
            "type": "article",
            "id": "proofcam_check_media",
            "title": "📸 Check a photo or video with ProofCam",
            "description": "See who signed it · Free · Verified locally on your device",
            "input_message_content": {
                "message_text": (
                    "📸 *Check this with ProofCam*\n\n"
                    "Save the photo or video to your device, then open ProofCam to check its signed provenance.\n\n"
                    "🔒 Verified locally—zero media uploaded to ProofCam."
                ),
                "parse_mode": "Markdown",
                "disable_web_page_preview": True,
            },
            "reply_markup": {
                "inline_keyboard": [[{"text": "Open ProofCam →", "url": verify_url}]]
            },
        }
    )

    # 2. If user typed a valid @handle (no unverified checkmarks!), offer a direct Proofile lookup card!
    cand = clean_q.lstrip("@")
    if cand and HANDLE_BODY_RE.match(cand) and cand not in (".", "..") and ".." not in cand:
        start_param = encode_profile_start_param(cand)
        if start_param:
            prof_url = build_direct_miniapp_url(bot_username, short_name, start_param)
            results.append(
                {
                    "type": "article",
                    "id": f"proofcam_proofile_{cand.lower()[:40]}",
                    "title": f"Inspect @{cand}'s Proofile",
                    "description": "Open this ProofCam Proofile and its confirmed social connections",
                    "input_message_content": {
                        "message_text": (
                            f"🔍 *Check @{cand} on ProofCam*\n\n"
                            "Inspect this ProofCam Proofile and its confirmed social connections directly in Telegram."
                        ),
                        "parse_mode": "Markdown",
                        "disable_web_page_preview": True,
                    },
                    "reply_markup": {
                        "inline_keyboard": [[{"text": f"View @{cand}'s Proofile →", "url": prof_url}]]
                    },
                }
            )
    return results


def plan_update_action(
    update: dict,
    *,
    webapp_url: str,
    bot_username: str,
    short_name: str,
    guard: BoundedRateGuard,
) -> tuple[str, dict] | None:
    """
    Pure decision function converting a Telegram Update into a single zero-media Bot API call.
    NEVER emits `getFile` or any media download call!
    """
    if not isinstance(update, dict):
        return None

    # 1. Inline mode (`@proofcamverifybot ...`)
    iq = update.get("inline_query")
    if isinstance(iq, dict) and iq.get("id"):
        results = build_inline_results(
            str(iq.get("query") or ""),
            bot_username=bot_username,
            short_name=short_name,
        )
        return (
            "answerInlineQuery",
            {
                "inline_query_id": str(iq["id"]),
                "results": results,
                "cache_time": 60,
                "is_personal": False,
            },
        )

    # 2. Direct private chat messages ONLY (ignore group noise)
    msg = update.get("message")
    if not isinstance(msg, dict):
        return None
    chat = msg.get("chat")
    if not isinstance(chat, dict) or chat.get("type") != "private":
        return None
    chat_id = chat.get("id")
    if not isinstance(chat_id, int):
        return None

    # Media attachment guard: NEVER download; suppress duplicate replies across multi-photo albums
    has_media = any(
        msg.get(k) is not None
        for k in ("photo", "video", "document", "animation", "video_note", "sticker")
    )
    if has_media:
        if not guard.mark_media_group_once(msg.get("media_group_id")):
            return None
        if not guard.allow_chat(chat_id):
            return None
        return (
            "sendMessage",
            {
                "chat_id": chat_id,
                "text": MEDIA_GUARD_TEXT,
                "parse_mode": "Markdown",
                "disable_web_page_preview": True,
                "reply_markup": build_private_keyboard(webapp_url),
            },
        )

    if not guard.allow_chat(chat_id):
        return None

    raw_text = str(msg.get("text") or "").strip()
    cmd = raw_text.split()[0].lower().split("@", 1)[0] if raw_text.startswith("/") else ""

    if cmd in ("/start", "/verify", "/help", ""):
        text = WELCOME_TEXT
    elif cmd == "/how":
        text = HOW_TEXT
    elif cmd == "/privacy":
        text = PRIVACY_TEXT
    elif cmd == "/proofile":
        text = "🔍 Tap *Check a Proofile* below to inspect a ProofCam account and its confirmed social connections."
    else:
        text = WELCOME_TEXT

    return (
        "sendMessage",
        {
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "Markdown",
            "disable_web_page_preview": True,
            "reply_markup": build_private_keyboard(webapp_url),
        },
    )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect blocked ({code})", headers, fp)


SAFE_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)


def call_telegram_api(token: str, method: str, payload: dict, timeout: float = 35.0) -> dict:
    # Hard architectural invariant: this service is structurally incapable of calling `getFile`!
    if method.lower() == "getfile":
        raise RuntimeError("SECURITY INVARIANT VIOLATION: getFile is strictly forbidden in ProofCam bot_service!")
    url = f"https://api.telegram.org/bot{token}/{method}"
    data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with SAFE_OPENER.open(req, timeout=timeout) as resp:
        return json.loads(resp.read(256 * 1024).decode("utf-8"))


def run_polling_loop(
    *,
    token: str,
    webapp_url: str,
    bot_username: str,
    short_name: str,
) -> int:
    stop = False

    def _handle_sig(_sig, _frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    guard = BoundedRateGuard()
    offset = 0
    backoff = 1.0
    print(f"ProofCam zero-media bot responder running for @{bot_username} -> {webapp_url}", flush=True)

    while not stop:
        try:
            res = call_telegram_api(
                token,
                "getUpdates",
                {
                    "offset": offset,
                    "timeout": 25,
                    "allowed_updates": ["message", "inline_query"],
                },
                timeout=35.0,
            )
            backoff = 1.0
            updates = res.get("result") if isinstance(res, dict) else []
            if not isinstance(updates, list):
                continue
            for upd in updates:
                uid = upd.get("update_id")
                if isinstance(uid, int) and uid >= offset:
                    offset = uid + 1
                action = plan_update_action(
                    upd,
                    webapp_url=webapp_url,
                    bot_username=bot_username,
                    short_name=short_name,
                    guard=guard,
                )
                if action is None:
                    continue
                method, payload = action
                try:
                    call_telegram_api(token, method, payload, timeout=10.0)
                except urllib.error.HTTPError as he:
                    if he.code == 429:
                        time.sleep(2.0)
                except Exception:
                    pass
        except urllib.error.HTTPError as he:
            time.sleep(min(30.0, backoff * (3.0 if he.code == 429 else 1.5)))
            backoff = min(30.0, backoff * 1.5)
        except Exception:
            if not stop:
                time.sleep(backoff)
                backoff = min(30.0, backoff * 2.0)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="ProofCam Zero-Media Telegram Bot Responder (H86.1)")
    parser.add_argument("--token-file", type=Path, default=Path("/etc/proofcam/bot-credentials/telegram-bot-token"))
    parser.add_argument("--webapp-url", default=DEFAULT_WEBAPP_URL)
    parser.add_argument("--bot-username", default=DEFAULT_BOT_USERNAME)
    parser.add_argument("--short-name", default=DEFAULT_SHORT_NAME)
    args = parser.parse_args()

    if not SAFE_BOT_USERNAME_RE.match(args.bot_username):
        raise SystemExit("Invalid --bot-username")
    token = os.environ.get("PROOFCAM_TG_BOT_TOKEN", "").strip()
    if not token:
        if not args.token_file.is_file():
            raise SystemExit(f"Bot token file not found: {args.token_file}")
        token = args.token_file.read_text(encoding="utf-8").strip()
    if not token or ":" not in token:
        raise SystemExit("Invalid Telegram bot token format")

    return run_polling_loop(
        token=token,
        webapp_url=args.webapp_url,
        bot_username=args.bot_username,
        short_name=args.short_name,
    )


if __name__ == "__main__":
    raise SystemExit(main())
