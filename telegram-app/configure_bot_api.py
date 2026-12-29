#!/usr/bin/env python3
"""
ProofCam Telegram Bot API One-Shot Configurator (`telegram-app/configure_bot_api.py` — Milestone H86.0).

Automatically configures `@proofcamverifybot` via Telegram's official Bot API so ZERO manual
copy-pasting into @BotFather is needed for name, description, about text, commands, and
the persistent bottom-left "Open ProofCam" Web App Menu Button!

Security Invariants:
- Reads token strictly from `--token-file` or `PROOFCAM_TG_BOT_TOKEN` (never prints or logs token!).
- Verifies `getMe` matches expected `--bot-username` before applying any mutation.
- Never calls `getFile` or touches any chat history.
"""

from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

BOT_DISPLAY_NAME = "ProofCam"
BOT_SHORT_DESCRIPTION = (
    "Check who signed a photo or video. Verify ProofCam evidence locally "
    "without uploading your media to ProofCam."
)
BOT_DESCRIPTION = (
    "📸 Can you trust that photo?\n\n"
    "ProofCam helps you check which account signed a photo or video and whether "
    "it matches the original capture.\n\n"
    "🔍 Check photos and videos\n"
    "✓ Inspect confirmed social accounts\n"
    "🔒 Verify locally on your device\n"
    "💜 Free. Open source. No account required.\n\n"
    "Tap Open ProofCam below to get started.\n"
    "Please don't send photos directly to this chat."
)
BOT_COMMANDS = [
    {"command": "start", "description": "Open ProofCam"},
    {"command": "verify", "description": "Check a photo or video"},
    {"command": "proofile", "description": "Look up a Proofile"},
    {"command": "how", "description": "Learn how verification works"},
    {"command": "privacy", "description": "Understand your privacy"},
    {"command": "help", "description": "Get help"},
]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect blocked ({code})", headers, fp)


SAFE_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)


def _scrub_token(text: str, token: str) -> str:
    return text.replace(token, "[REDACTED]") if token else text


def call_api(token: str, method: str, payload: dict | None = None) -> dict:
    if method.lower() == "getfile":
        raise RuntimeError("getFile is strictly forbidden")
    url = f"https://api.telegram.org/bot{token}/{method}"
    data = json.dumps(payload or {}, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with SAFE_OPENER.open(req, timeout=15.0) as resp:
            out = json.loads(resp.read(256 * 1024).decode("utf-8"))
            if not out.get("ok"):
                raise RuntimeError(
                    _scrub_token(f"Telegram API {method} returned ok=false: {out.get('description')}", token)
                )
            return out
    except urllib.error.HTTPError as exc:
        body = exc.read(4096).decode("utf-8", errors="replace") if exc.fp else ""
        raise RuntimeError(_scrub_token(f"Telegram API {method} HTTP {exc.code}: {body}", token)) from None
    except urllib.error.URLError as exc:
        raise RuntimeError(_scrub_token(f"Telegram API {method} network error: {exc.reason}", token)) from None


def configure_bot(token: str, *, expected_username: str, webapp_url: str, api_fn=call_api) -> dict:
    me = api_fn(token, "getMe", {}).get("result") or {}
    actual_user = str(me.get("username") or "").lstrip("@")
    if expected_username and actual_user.lower() != expected_username.lower():
        raise RuntimeError(
            f"Token belongs to @{actual_user}, expected @{expected_username} — refusing to mutate wrong bot!"
        )

    api_fn(token, "setMyName", {"name": BOT_DISPLAY_NAME})
    api_fn(token, "setMyShortDescription", {"short_description": BOT_SHORT_DESCRIPTION})
    api_fn(token, "setMyDescription", {"description": BOT_DESCRIPTION})
    api_fn(token, "setMyCommands", {"commands": BOT_COMMANDS})
    api_fn(
        token,
        "setChatMenuButton",
        {
            "menu_button": {
                "type": "web_app",
                "text": "Open ProofCam",
                "web_app": {"url": webapp_url.rstrip("/") + "/"},
            }
        },
    )
    # Clear any stale webhook so long-polling bot_service.py receives updates cleanly
    api_fn(token, "deleteWebhook", {"drop_pending_updates": False})

    return {
        "username": f"@{actual_user}",
        "bot_id": me.get("id"),
        "supports_inline_queries": bool(me.get("supports_inline_queries")),
        "can_join_groups": bool(me.get("can_join_groups")),
        "menu_button_url": webapp_url.rstrip("/") + "/",
        "commands_set": len(BOT_COMMANDS),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Configure ProofCam Telegram Bot via official Bot API")
    parser.add_argument("--token-file", type=Path, default=Path("/etc/proofcam/bot-credentials/telegram-bot-token"))
    parser.add_argument("--bot-username", default="proofcamverifybot")
    parser.add_argument("--webapp-url", default="https://tg.proofcam.me/")
    args = parser.parse_args()

    token = os.environ.get("PROOFCAM_TG_BOT_TOKEN", "").strip()
    if not token:
        if not args.token_file.is_file():
            raise SystemExit(f"Token file not found: {args.token_file}")
        token = args.token_file.read_text(encoding="utf-8").strip()
    if not token or ":" not in token:
        raise SystemExit("Invalid Telegram bot token format")

    summary = configure_bot(
        token,
        expected_username=args.bot_username,
        webapp_url=args.webapp_url,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
