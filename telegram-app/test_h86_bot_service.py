#!/usr/bin/env python3
"""
Unit & Security Invariant Tests for ProofCam Zero-Media Telegram Bot Responder (`telegram-app/bot_service.py` — H86.1).
"""

from __future__ import annotations

import base64
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    bot = load_module("proofcam_tg_bot", "telegram-app/bot_service.py")
    cfg = load_module("proofcam_tg_cfg", "telegram-app/configure_bot_api.py")

    # 1. Dotted-handle pb64_ encoding & clean p_ encoding
    assert bot.encode_profile_start_param("@devzaneai") == "p_devzaneai"
    enc_dot = bot.encode_profile_start_param("@maya.daily")
    assert enc_dot and enc_dot.startswith("pb64_")
    b64_part = enc_dot[len("pb64_"):]
    padded = b64_part + "=" * ((4 - len(b64_part) % 4) % 4)
    assert base64.urlsafe_b64decode(padded).decode("ascii") == "maya.daily"
    assert bot.encode_profile_start_param("..") is None
    assert bot.encode_profile_start_param("<script>") is None

    # 2. Structural refusal of getFile!
    try:
        bot.call_telegram_api("000:fake", "getFile", {"file_id": "abc"})
        raise AssertionError("getFile MUST be structurally forbidden!")
    except RuntimeError as e:
        assert "forbidden" in str(e).lower()

    # 3. Private /start returns welcome + native web_app launch button
    guard = bot.BoundedRateGuard(cooldown_sec=2.0)
    act = bot.plan_update_action(
        {"update_id": 1, "message": {"chat": {"id": 42, "type": "private"}, "text": "/start"}},
        webapp_url="https://tg.proofcam.me/",
        bot_username="proofcamverifybot",
        short_name="verify",
        guard=guard,
    )
    assert act is not None and act[0] == "sendMessage"
    assert "Welcome to ProofCam" in act[1]["text"]
    kb = act[1]["reply_markup"]["inline_keyboard"]
    assert kb[0][0]["web_app"]["url"] == "https://tg.proofcam.me/"
    assert kb[1][0]["web_app"]["url"] == "https://tg.proofcam.me/?tab=proofile"

    # 4. Forwarded photo triggers zero-download privacy reply & deduplicates multi-photo albums
    guard2 = bot.BoundedRateGuard(cooldown_sec=0.0)
    p1 = bot.plan_update_action(
        {"update_id": 2, "message": {"chat": {"id": 99, "type": "private"}, "photo": [{"file_id": "x"}], "media_group_id": "alb1"}},
        webapp_url="https://tg.proofcam.me/",
        bot_username="proofcamverifybot",
        short_name="verify",
        guard=guard2,
    )
    assert p1 is not None and p1[0] == "sendMessage"
    assert "don't download" in p1[1]["text"]
    p2 = bot.plan_update_action(
        {"update_id": 3, "message": {"chat": {"id": 99, "type": "private"}, "photo": [{"file_id": "y"}], "media_group_id": "alb1"}},
        webapp_url="https://tg.proofcam.me/",
        bot_username="proofcamverifybot",
        short_name="verify",
        guard=guard2,
    )
    assert p2 is None, "Duplicate album photo MUST be suppressed"

    # 5. Group chat messages are strictly ignored (privacy!)
    grp = bot.plan_update_action(
        {"update_id": 4, "message": {"chat": {"id": -1001, "type": "supergroup"}, "text": "/start"}},
        webapp_url="https://tg.proofcam.me/",
        bot_username="proofcamverifybot",
        short_name="verify",
        guard=guard2,
    )
    assert grp is None

    # 6. Inline mode `@proofcamverifybot @maya.daily` returns clean HTTPS Mini App links (group-compatible, zero fake checkmarks!)
    iq = bot.plan_update_action(
        {"update_id": 5, "inline_query": {"id": "iq99", "query": "@maya.daily"}},
        webapp_url="https://tg.proofcam.me/",
        bot_username="proofcamverifybot",
        short_name="verify",
        guard=guard2,
    )
    assert iq is not None and iq[0] == "answerInlineQuery"
    results = iq[1]["results"]
    assert len(results) == 2
    assert results[0]["reply_markup"]["inline_keyboard"][0][0]["url"] == "https://t.me/proofcamverifybot/verify"
    assert results[1]["reply_markup"]["inline_keyboard"][0][0]["url"] == f"https://t.me/proofcamverifybot/verify?startapp={enc_dot}"
    assert "✓" not in results[1]["title"], "Inline suggestion MUST NOT put unverified checkmarks beside typed handles!"

    # 7. configure_bot_api.py refuses getFile & refuses mismatched bot usernames before mutating anything
    try:
        cfg.call_api("123:secret", "getFile", {})
        raise AssertionError("configure_bot_api MUST forbid getFile")
    except RuntimeError as e:
        assert "forbidden" in str(e).lower()

    assert "123:secret" not in cfg._scrub_token("error at https://api.telegram.org/bot123:secret/getMe", "123:secret")

    wrong_calls = []
    def mock_wrong_me(_tok, method, payload):
        wrong_calls.append(method)
        if method == "getMe":
            return {"ok": True, "result": {"id": 1, "username": "someotherbot"}}
        return {"ok": True}

    try:
        cfg.configure_bot("123:tok", expected_username="proofcamverifybot", webapp_url="https://tg.proofcam.me/", api_fn=mock_wrong_me)
        raise AssertionError("configure_bot MUST refuse wrong bot username")
    except RuntimeError as e:
        assert "refusing to mutate wrong bot" in str(e).lower()
    assert wrong_calls == ["getMe"], "No mutation calls may happen after getMe mismatch!"

    # 8. configure_bot_api.py happy path applies Name, ShortDescription, Description, Commands, MenuButton, deleteWebhook
    ok_calls = []
    def mock_ok(_tok, method, payload):
        ok_calls.append((method, payload))
        if method == "getMe":
            return {"ok": True, "result": {"id": 777, "username": "proofcamverifybot", "supports_inline_queries": True}}
        return {"ok": True}

    summary = cfg.configure_bot("123:tok", expected_username="proofcamverifybot", webapp_url="https://tg.proofcam.me", api_fn=mock_ok)
    assert [m for m, _ in ok_calls] == [
        "getMe",
        "setMyName",
        "setMyShortDescription",
        "setMyDescription",
        "setMyCommands",
        "setChatMenuButton",
        "deleteWebhook",
    ]
    menu_call = dict(ok_calls)["setChatMenuButton"]["menu_button"]
    assert menu_call["type"] == "web_app" and menu_call["web_app"]["url"] == "https://tg.proofcam.me/"
    assert summary["username"] == "@proofcamverifybot" and summary["commands_set"] == 6

    print("ALL H86 ZERO-MEDIA TELEGRAM BOT + CONFIGURATOR TESTS PASSED (8/8)!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
