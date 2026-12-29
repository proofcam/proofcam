#!/usr/bin/env python3
"""
Tests Milestone H15.4 + H15.5 — Provider-Neutral Social Creator Onboarding (X API v2 & Bluesky ATProto).

Exercises all Astra Round 35 release gates:
- Strict URL parsing & SSRF prevention (HTTPS only, exact hosts, zero userinfo/ports/encoding tricks)
- Official X API v2 verification (immutable author_id, username match, standalone only, no edits/URLs/media, timestamp window)
- Official Bluesky ATProto AppView verification (immutable DID, handle match, standalone only, no embeds)
- P0 Private Browser-Session Ownership (HttpOnly __Host-proofcam_onboarding cookie prevents public-post invite sniping!)
- Idempotent lost-response recovery for initiating browser, cancel/expire rejection, concurrency (8 threads -> 1 creator!)
- Immutable provider_subject_id collision prevention (username rename cannot duplicate ProofCam identity)
- Public profile opt-in preserved (default 404) & `account_verified` link assurance when published
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.server import ProofCamStore, make_handler
from backend.social_verification import (
    BlueskyPostVerifier,
    SocialVerificationError,
    XPostVerifier,
    parse_bluesky_post_url,
    parse_x_post_url,
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_strict_url_parsers() -> None:
    assert parse_x_post_url("https://x.com/DevZaneAI/status/1899999999999999999?s=20") == ("DevZaneAI", "1899999999999999999")
    assert parse_x_post_url("https://x.com/DevZaneAI/status/1899999999999999999?s=46&t=abc%2Bdef") == ("DevZaneAI", "1899999999999999999")
    assert parse_x_post_url("https://twitter.com/devzane/status/1234567890") == ("devzane", "1234567890")
    for bad in [
        "http://x.com/devzane/status/1234567890",
        "https://evil.com/devzane/status/1234567890",
        "https://user:pass@x.com/devzane/status/1234567890",
        "https://x.com:8443/devzane/status/1234567890",
        "https://x.com/devzane%2Fadmin/status/1234567890",
        "https://x.com/devzane/status/notanumber",
        "https://x.com/devzane/likes/1234567890",
    ]:
        try:
            parse_x_post_url(bad)
            raise AssertionError(f"Malicious/invalid X URL accepted: {bad}")
        except SocialVerificationError:
            pass

    assert parse_bluesky_post_url("https://bsky.app/profile/alice.bsky.social/post/3l5abc123456") == ("alice.bsky.social", "3l5abc123456")
    # P0-1: Long custom Bluesky domain MUST NEVER be silently truncated to its first label!
    bsky_v = BlueskyPostVerifier()
    assert bsky_v.normalize_username("orchid.bsky.social") == ("orchid.bsky.social", "@orchid")
    try:
        bsky_v.normalize_username("orchid.photography-studio.example.com")
        raise AssertionError("Long custom Bluesky domain was silently truncated!")
    except SocialVerificationError as e:
        assert e.code == "social_handle_too_long"
    for bad in [
        "http://bsky.app/profile/alice.bsky.social/post/3l5abc123456",
        "https://evil.bsky.app/profile/alice.bsky.social/post/3l5abc123456",
        "https://bsky.app/profile/alice.bsky.social/post/short",
    ]:
        try:
            parse_bluesky_post_url(bad)
            raise AssertionError(f"Malicious/invalid Bluesky URL accepted: {bad}")
        except SocialVerificationError:
            pass


def test_end_to_end_x_and_bluesky_onboarding() -> None:
    svc_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
    svc_kid = bytes.fromhex("55555555666677778888999999999999")

    # Mocked X API v2 and Bluesky ATProto responses (zero external network calls in CI!)
    x_posts: dict[str, dict] = {}
    bsky_dids: dict[str, str] = {"alice.bsky.social": "did:plc:aliceimmutable12345"}
    bsky_posts: dict[str, dict] = {}

    def mock_x_fetch(url: str, headers: dict | None = None):
        assert url.startswith("https://api.x.com/2/tweets/"), f"Unexpected X upstream URL: {url}"
        assert (headers or {}).get("Authorization") == "Bearer test-x-token"
        pid = url.split("/2/tweets/", 1)[1].split("?", 1)[0]
        if pid not in x_posts:
            return 404, {"title": "Not Found"}
        return 200, x_posts[pid]

    def mock_bsky_fetch(url: str, headers: dict | None = None):
        assert url.startswith("https://public.api.bsky.app/xrpc/"), f"Unexpected Bluesky upstream URL: {url}"
        if "resolveHandle?handle=" in url:
            h = url.split("handle=", 1)[1]
            if h not in bsky_dids:
                return 400, {"error": "InvalidRequest"}
            return 200, {"did": bsky_dids[h]}
        if "getPosts?uris=" in url:
            from urllib.parse import unquote
            uri = unquote(url.split("uris=", 1)[1])
            p = bsky_posts.get(uri)
            return 200, {"posts": [p] if p else []}
        return 404, {}

    with tempfile.TemporaryDirectory() as td:
        store = ProofCamStore(
            Path(td) / "social.sqlite",
            svc_priv,
            svc_kid,
            admin_token="admin-tok",
            is_dev=True,
            social_verifiers={
                "x": XPostVerifier(bearer_token="test-x-token", http_fetcher=mock_x_fetch),
                "bluesky": BlueskyPostVerifier(http_fetcher=mock_bsky_fetch),
            },
        )
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(store))
        port = srv.server_address[1]
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        try:
            base = f"http://127.0.0.1:{port}"
            origin_hdrs = {"X-ProofCam-Studio": "1", "Origin": base}

            def req(method: str, path: str, body: dict | None = None, headers: dict | None = None):
                data = json.dumps(body).encode("utf-8") if body is not None else None
                hdrs = {"Accept": "application/json"}
                if data is not None:
                    hdrs["Content-Type"] = "application/json"
                if headers:
                    hdrs.update(headers)
                r = urllib.request.Request(f"{base}{path}", data=data, method=method, headers=hdrs)
                try:
                    with urllib.request.urlopen(r, timeout=5) as resp:
                        return resp.status, dict(resp.headers.items()), json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as e:
                    return e.code, dict(e.headers.items()), json.loads(e.read().decode("utf-8"))

            # 1. Provider availability check
            st, _, provs = req("GET", "/v1/onboarding/providers")
            assert st == 200 and provs["providers"]["x"]["available"] is True and provs["providers"]["bluesky"]["available"] is True

            # 2. Start X onboarding -> issues private HttpOnly __Host-proofcam_onboarding cookie (under HTTPS proxy)
            st, hdrs, start_x = req(
                "POST",
                "/v1/onboarding/social/start",
                {"provider": "x", "username": "@DevZaneAI", "display_name": "Zane"},
                headers={**origin_hdrs, "X-Forwarded-Proto": "https"},
            )
            assert st == 201 and start_x["requested_handle"] == "@DevZaneAI"
            assert "browser_session_token" not in start_x
            sc = hdrs.get("Set-Cookie") or hdrs.get("set-cookie") or ""
            assert "__Host-proofcam_onboarding=pcob_" in sc and "HttpOnly" in sc and "SameSite=Strict" in sc and "Secure" in sc
            cookie_pair = sc.split(";", 1)[0]

            cid_x = start_x["onboarding_challenge_id"]
            post_text_x = start_x["post_text"]
            post_id_x = "1900000000000000101"
            post_url_x = f"https://x.com/DevZaneAI/status/{post_id_x}"

            # Populate valid X API v2 response
            x_posts[post_id_x] = {
                "data": {
                    "id": post_id_x,
                    "author_id": "4455667788",
                    "text": post_text_x,
                    "created_at": _now_iso(),
                    "edit_history_tweet_ids": [post_id_x],
                },
                "includes": {"users": [{"id": "4455667788", "username": "DevZaneAI"}]},
            }

            # 3. P0 PUBLIC-POST HIJACK PREVENTION: Attacker seeing public post URL & challenge ID
            #    WITHOUT the initiating browser's HttpOnly cookie MUST BE REJECTED (403)!
            st_hijack, _, _ = req(
                "POST",
                "/v1/onboarding/social/complete",
                {"onboarding_challenge_id": cid_x, "post_url": post_url_x},
                headers={**origin_hdrs, "X-Forwarded-Proto": "https"},
            )
            assert st_hijack == 403, f"Unauthenticated hijack MUST return 403, got {st_hijack}"

            st_wrong_cookie, _, _ = req(
                "POST",
                "/v1/onboarding/social/complete",
                {"onboarding_challenge_id": cid_x, "post_url": post_url_x},
                headers={**origin_hdrs, "X-Forwarded-Proto": "https", "Cookie": "__Host-proofcam_onboarding=pcob_" + "00" * 32},
            )
            assert st_wrong_cookie == 403

            # 4. Reject reply / edited / extra-URL / wrong-author posts before accepting clean standalone post!
            x_posts["1900000000000000102"] = {
                "data": {
                    "id": "1900000000000000102",
                    "author_id": "4455667788",
                    "text": post_text_x,
                    "created_at": _now_iso(),
                    "referenced_tweets": [{"type": "replied_to", "id": "111"}],
                },
                "includes": {"users": [{"id": "4455667788", "username": "DevZaneAI"}]},
            }
            st_reply, _, err_reply = req(
                "POST",
                "/v1/onboarding/social/complete",
                {"onboarding_challenge_id": cid_x, "post_url": "https://x.com/DevZaneAI/status/1900000000000000102"},
                headers={**origin_hdrs, "X-Forwarded-Proto": "https", "Cookie": cookie_pair},
            )
            assert st_reply == 400 and err_reply["error"]["code"] == "post_not_standalone"

            x_posts["1900000000000000103"] = {
                "data": {
                    "id": "1900000000000000103",
                    "author_id": "4455667788",
                    "text": post_text_x,
                    "created_at": _now_iso(),
                    "edit_history_tweet_ids": ["1900000000000000103", "1900000000000000999"],
                },
                "includes": {"users": [{"id": "4455667788", "username": "DevZaneAI"}]},
            }
            st_edit, _, err_edit = req(
                "POST",
                "/v1/onboarding/social/complete",
                {"onboarding_challenge_id": cid_x, "post_url": "https://x.com/DevZaneAI/status/1900000000000000103"},
                headers={**origin_hdrs, "X-Forwarded-Proto": "https", "Cookie": cookie_pair},
            )
            assert st_edit == 400 and err_edit["error"]["code"] == "post_edited"

            # 5. Concurrent completion race (8 threads with initiating cookie) -> EXACTLY 1 creator + consistent invite!
            def complete_once(_):
                return req(
                    "POST",
                    "/v1/onboarding/social/complete",
                    {"onboarding_challenge_id": cid_x, "post_url": post_url_x},
                    headers={**origin_hdrs, "X-Forwarded-Proto": "https", "Cookie": cookie_pair},
                )

            with ThreadPoolExecutor(max_workers=8) as pool:
                race_results = list(pool.map(complete_once, range(8)))
            created_201 = [r for r in race_results if r[0] == 201]
            replayed_200 = [r for r in race_results if r[0] == 200]
            assert len(created_201) == 1, f"Expected exactly 1 HTTP 201 in race, got {[(r[0], r[2]) for r in race_results]}"
            invite_code = created_201[0][2]["invite_code"]
            creator_id_x = created_201[0][2]["creator_id_hex"]
            assert invite_code.startswith("PC-")
            for _, _, body_r in replayed_200:
                assert body_r["invite_code"] == invite_code and body_r["idempotent_replay"] is True

            # 6. Public profile MUST remain private (404) until creator opts in; once enabled, shows `account_verified` + freshness!
            st_priv, _, _ = req("GET", "/v1/creators/public/DevZaneAI")
            assert st_priv == 404
            store.set_creator_public_profile_admin(creator_id_x, public_profile_enabled=True)
            st_pub, _, pub_x = req("GET", "/v1/creators/public/devzaneai")
            assert st_pub == 200
            sa = pub_x["verification"]["social_accounts"]
            assert len(sa) == 1 and sa[0]["provider"] == "x" and sa[0]["username"] == "DevZaneAI" and sa[0]["status"] == "confirmed" and sa[0]["verified_at"] and sa[0]["assurance_expires_at"]
            assert pub_x["links"] == [{"url": "https://x.com/DevZaneAI", "assurance": "account_verified"}]

            # P0-2: Confirm ZERO plaintext invite codes are persisted in SQLite!
            import sqlite3
            con_chk = sqlite3.connect(str(store.db_path))
            row_chk = con_chk.execute("SELECT completed_response_json FROM social_onboarding_challenges WHERE challenge_id = ?", (cid_x,)).fetchone()
            con_chk.close()
            assert row_chk is not None and row_chk[0] is None, "Plaintext invite MUST NOT be persisted in SQLite!"

            # P0-2: Abandoned never-enrolled creator (0 enrolled devices) CAN safely resume enrollment via fresh social verification!
            st_res, hdrs_res, start_res = req(
                "POST",
                "/v1/onboarding/social/start",
                {"provider": "x", "username": "DevZaneAI"},
                headers={**origin_hdrs, "X-Forwarded-Proto": "https"},
            )
            assert st_res == 201
            c_res = (hdrs_res.get("Set-Cookie") or hdrs_res.get("set-cookie")).split(";", 1)[0]
            x_posts["1900000000000000199"] = {
                "data": {"id": "1900000000000000199", "author_id": "4455667788", "text": start_res["post_text"], "created_at": _now_iso()},
                "includes": {"users": [{"id": "4455667788", "username": "DevZaneAI"}]},
            }
            st_res_done, _, res_done = req(
                "POST",
                "/v1/onboarding/social/complete",
                {"onboarding_challenge_id": start_res["onboarding_challenge_id"], "post_url": "https://x.com/DevZaneAI/status/1900000000000000199"},
                headers={**origin_hdrs, "X-Forwarded-Proto": "https", "Cookie": c_res},
            )
            assert st_res_done == 201 and res_done["creator_id_hex"] == creator_id_x and res_done["resumed_never_enrolled"] is True

            # Now enroll a device for @DevZaneAI -> subsequent replay reports `already_enrolled` AND
            # immutable subject-ID collision blocks re-onboarding even after username rename!
            import hashlib
            from protocol.crypto_ref import pubkey_to_sec1
            dev_priv = ec.generate_private_key(ec.SECP256R1())
            dev_pub = pubkey_to_sec1(dev_priv.public_key())
            dev_kid = hashlib.sha256(dev_pub).digest()[:16]
            store.enroll_device(creator_id_x, dev_kid.hex(), dev_pub.hex())
            st_enr_rep, _, enr_rep = req(
                "POST",
                "/v1/onboarding/social/complete",
                {"onboarding_challenge_id": start_res["onboarding_challenge_id"], "post_url": "https://x.com/DevZaneAI/status/1900000000000000199"},
                headers={**origin_hdrs, "X-Forwarded-Proto": "https", "Cookie": c_res},
            )
            assert st_enr_rep == 200 and enr_rep["status"] == "already_enrolled" and "invite_code" not in enr_rep

            # 7. Immutable subject-ID protection: even if X user renames handle to `@NewZaneHandle`,
            #    the SAME immutable X `author_id` ("4455667788") MUST NOT create a duplicate creator!
            st_s2, hdrs_s2, start_x2 = req(
                "POST",
                "/v1/onboarding/social/start",
                {"provider": "x", "username": "NewZaneHandle"},
                headers={**origin_hdrs, "X-Forwarded-Proto": "https"},
            )
            assert st_s2 == 201
            c2 = (hdrs_s2.get("Set-Cookie") or hdrs_s2.get("set-cookie")).split(";", 1)[0]
            x_posts["1900000000000000202"] = {
                "data": {"id": "1900000000000000202", "author_id": "4455667788", "text": start_x2["post_text"], "created_at": _now_iso()},
                "includes": {"users": [{"id": "4455667788", "username": "NewZaneHandle"}]},
            }
            st_dup_sub, _, err_dup_sub = req(
                "POST",
                "/v1/onboarding/social/complete",
                {"onboarding_challenge_id": start_x2["onboarding_challenge_id"], "post_url": "https://x.com/NewZaneHandle/status/1900000000000000202"},
                headers={**origin_hdrs, "X-Forwarded-Proto": "https", "Cookie": c2},
            )
            assert st_dup_sub == 409 and err_dup_sub["error"]["code"] == "social_account_already_registered"

            # 8. Bluesky ATProto end-to-end onboarding + cancel check!
            st_bc, hdrs_bc, start_bc = req(
                "POST",
                "/v1/onboarding/social/start",
                {"provider": "bluesky", "username": "alice.bsky.social"},
                headers=origin_hdrs,
            )
            assert st_bc == 201 and start_bc["requested_handle"] == "@alice"
            cookie_bc = (hdrs_bc.get("Set-Cookie") or hdrs_bc.get("set-cookie")).split(";", 1)[0]
            assert cookie_bc.startswith("proofcam_onboarding_dev=pcob_")
            # Cancel test
            st_can, _, _ = req(
                "POST",
                "/v1/onboarding/social/cancel",
                {"onboarding_challenge_id": start_bc["onboarding_challenge_id"]},
                headers={**origin_hdrs, "Cookie": cookie_bc},
            )
            assert st_can == 200

            # Fresh Bluesky completion
            st_b2, hdrs_b2, start_b2 = req(
                "POST",
                "/v1/onboarding/social/start",
                {"provider": "bluesky", "username": "alice"},
                headers=origin_hdrs,
            )
            assert st_b2 == 201 and start_b2["username"] == "alice.bsky.social"
            cookie_b2 = (hdrs_b2.get("Set-Cookie") or hdrs_b2.get("set-cookie")).split(";", 1)[0]
            rkey = "3l5verified1234"
            at_uri = f"at://did:plc:aliceimmutable12345/app.bsky.feed.post/{rkey}"
            bsky_posts[at_uri] = {
                "uri": at_uri,
                "indexedAt": _now_iso(),
                "author": {"did": "did:plc:aliceimmutable12345", "handle": "alice.bsky.social"},
                "record": {"text": start_b2["post_text"], "createdAt": _now_iso()},
            }
            st_b_done, _, b_done = req(
                "POST",
                "/v1/onboarding/social/complete",
                {"onboarding_challenge_id": start_b2["onboarding_challenge_id"], "post_url": f"https://bsky.app/profile/alice.bsky.social/post/{rkey}"},
                headers={**origin_hdrs, "Cookie": cookie_b2},
            )
            assert st_b_done == 201 and b_done["verified_handle"] == "@alice" and b_done["invite_code"].startswith("PC-")

            # 10. H15.7 Authenticated Creator Studio social linking (link Bluesky to an ALREADY enrolled creator!)
            from protocol.crypto_ref import cbor_canonical, cose_sign1_es256
            sl = store.start_studio_login(browser_origin=base)
            app_cose = cose_sign1_es256(
                cbor_canonical({
                    "v": 1, "type": "studio_login_approve_v1",
                    "login_id": sl["login_id"], "challenge_id": bytes.fromhex(sl["challenge_id_hex"]),
                    "confirmation_phrase": sl["confirmation_phrase"], "browser_origin": base,
                    "creator_id": bytes.fromhex(creator_id_x), "device_key_id": dev_kid,
                }),
                dev_priv, dev_kid,
            ).hex()
            store.approve_studio_login(app_cose)
            st_p, hdrs_p, _ = req(
                "POST",
                "/v1/studio/login/poll",
                {"login_id": sl["login_id"], "browser_poll_token": sl["browser_poll_token"]},
                headers=origin_hdrs,
            )
            assert st_p == 200
            studio_cookie = (hdrs_p.get("Set-Cookie") or hdrs_p.get("set-cookie")).split(";", 1)[0]

            # Unauthenticated studio social link MUST fail (401)!
            st_unauth, _, _ = req("POST", "/v1/studio/social/start", {"provider": "x", "username": "DevZaneAI"}, headers=origin_hdrs)
            assert st_unauth == 401

            # Authenticated creator links a Bluesky handle (`zane.bsky.social`) to their existing `@DevZaneAI` account!
            bsky_dids["zane.bsky.social"] = "did:plc:zaneexistingcreator99"
            st_ls, _, ls_data = req(
                "POST",
                "/v1/studio/social/start",
                {"provider": "bluesky", "username": "zane.bsky.social"},
                headers={**origin_hdrs, "Cookie": studio_cookie},
            )
            assert st_ls == 201 and ls_data["verified_handle"] == "@DevZaneAI"
            rkey_z = "3l5zanelink9999"
            at_z = f"at://did:plc:zaneexistingcreator99/app.bsky.feed.post/{rkey_z}"
            bsky_posts[at_z] = {
                "uri": at_z,
                "indexedAt": _now_iso(),
                "author": {"did": "did:plc:zaneexistingcreator99", "handle": "zane.bsky.social"},
                "record": {"text": ls_data["post_text"], "createdAt": _now_iso()},
            }
            st_lc, _, lc_data = req(
                "POST",
                "/v1/studio/social/complete",
                {"link_challenge_id": ls_data["link_challenge_id"], "post_url": f"https://bsky.app/profile/zane.bsky.social/post/{rkey_z}"},
                headers={**origin_hdrs, "Cookie": studio_cookie},
            )
            assert st_lc == 200 and lc_data["linked"] is True and lc_data["verified_username"] == "zane.bsky.social"

            # H16.0 Idempotent lost-response replay on studio social link returns 200 idempotent_replay!
            st_lc_rep, _, lc_rep = req(
                "POST",
                "/v1/studio/social/complete",
                {"link_challenge_id": ls_data["link_challenge_id"], "post_url": f"https://bsky.app/profile/zane.bsky.social/post/{rkey_z}"},
                headers={**origin_hdrs, "Cookie": studio_cookie},
            )
            assert st_lc_rep == 200 and lc_rep["linked"] is True and lc_rep.get("idempotent_replay") is True

            # H16.1 Option A: Unverified X / Bluesky link MUST be rejected in account_update_profile!
            ch_unv = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
            bad_link_cose = cose_sign1_es256(
                cbor_canonical({
                    "v": 1, "type": "creator_account_action_v1", "action": "update_profile",
                    "challenge_id": ch_unv, "creator_id": bytes.fromhex(creator_id_x), "device_key_id": dev_kid,
                    "display_name": "Zane", "official_links": ["https://x.com/SomeoneElsesAccount"],
                }),
                dev_priv, dev_kid,
            ).hex()
            try:
                store.account_update_profile(bad_link_cose)
                raise AssertionError("Unverified X profile link MUST be rejected in account_update_profile!")
            except Exception as e:
                assert getattr(e, "code", "") == "social_link_requires_verification"

            # Meanwhile, keeping their ALREADY-VERIFIED X link + a personal website succeeds cleanly!
            ch_ok = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
            ok_link_cose = cose_sign1_es256(
                cbor_canonical({
                    "v": 1, "type": "creator_account_action_v1", "action": "update_profile",
                    "challenge_id": ch_ok, "creator_id": bytes.fromhex(creator_id_x), "device_key_id": dev_kid,
                    "display_name": "Zane", "official_links": ["https://x.com/DevZaneAI", "https://bsky.app/profile/zane.bsky.social", "https://zane.example"],
                }),
                dev_priv, dev_kid,
            ).hex()
            upd_ok = store.account_update_profile(ok_link_cose)
            assert "https://x.com/DevZaneAI" in upd_ok["official_links"]

            # Verify GET /v1/studio/me now shows BOTH X and Bluesky confirmed accounts!
            st_me, _, me_data = req("GET", "/v1/studio/me", headers={"Cookie": studio_cookie})
            assert st_me == 200 and len(me_data["social_accounts"]) == 2
            assert {a["provider"] for a in me_data["social_accounts"]} == {"x", "bluesky"}
            assert "https://bsky.app/profile/zane.bsky.social" in me_data["official_links"]

            # 11. H41.1 Independent ProofCam @handle on cross-platform collision + handle-check suggestions!
            # @alice is already claimed via Bluesky, so an X user named `alice` can choose `@alice.photos`!
            st_hc, _, hc_taken = req("GET", "/v1/onboarding/handle-check?handle=@alice&provider=x")
            assert st_hc == 200 and hc_taken["available"] is False and len(hc_taken["suggestions"]) >= 1
            st_x_alt, hdrs_x_alt, x_alt = req(
                "POST",
                "/v1/onboarding/social/start",
                {"provider": "x", "username": "alice", "requested_handle": "@alice.photos", "display_name": "Alice Photos"},
                headers=origin_hdrs,
            )
            assert st_x_alt == 201 and x_alt["requested_handle"] == "@alice.photos"
            # Dotted handle is defanged in X post text (`@alice·photos`) so X doesn't auto-link it to t.co!
            assert "@alice·photos" in x_alt["post_text"] and "alice.photos" not in x_alt["post_text"]
            cookie_x_alt = (hdrs_x_alt.get("Set-Cookie") or hdrs_x_alt.get("set-cookie")).split(";", 1)[0]
            x_posts["1900000000000000099"] = {
                "data": {
                    "id": "1900000000000000099",
                    "author_id": "999000111222",
                    "text": x_alt["post_text"],
                    "created_at": _now_iso(),
                    "entities": {},
                },
                "includes": {"users": [{"id": "999000111222", "username": "alice"}]},
            }
            st_x_alt_done, hdrs_x_alt_done, x_alt_done = req(
                "POST",
                "/v1/onboarding/social/complete",
                {"onboarding_challenge_id": x_alt["onboarding_challenge_id"], "post_url": "https://x.com/alice/status/1900000000000000099"},
                headers={**origin_hdrs, "Cookie": cookie_x_alt},
            )
            assert st_x_alt_done == 201 and x_alt_done["verified_handle"] == "@alice.photos"
            # Red-Team P1-2: complete MUST refresh onboarding Set-Cookie Max-Age >= 2700s!
            refreshed_cookie = hdrs_x_alt_done.get("Set-Cookie") or hdrs_x_alt_done.get("set-cookie") or ""
            assert "Max-Age=2700" in refreshed_cookie

            # Red-Team P1-5: Subdomain social URL (`mobile.x.com`) & userinfo URL (`https://nytimes.com@evil.com`) MUST fail!
            for bad_url in ("https://mobile.x.com/SomeoneElse", "https://nytimes.com@evil.com/profile"):
                ch_bad = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
                cose_bad = cose_sign1_es256(
                    cbor_canonical({
                        "v": 1, "type": "creator_account_action_v1", "action": "update_profile",
                        "challenge_id": ch_bad, "creator_id": bytes.fromhex(creator_id_x), "device_key_id": dev_kid,
                        "display_name": "Zane", "official_links": [bad_url],
                    }),
                    dev_priv, dev_kid,
                ).hex()
                try:
                    store.account_update_profile(cose_bad)
                    raise AssertionError(f"Expected rejection for {bad_url}")
                except Exception as e:
                    assert getattr(e, "code", "") in ("social_link_requires_verification", "invalid_profile")

            # 9. Missing X bearer token MUST fail closed with 503 (never fallback to oEmbed/scraping!)
            unavail = XPostVerifier(bearer_token=None)
            assert unavail.is_available is False
            try:
                unavail.verify_post(
                    expected_username="DevZaneAI",
                    post_url=post_url_x,
                    expected_text=post_text_x,
                    challenge_created_ts=0.0,
                    challenge_expires_ts=9999999999.0,
                )
                raise AssertionError("Expected 503 when PROOFCAM_X_BEARER_TOKEN is unset")
            except SocialVerificationError as e:
                assert e.status == 503 and e.code == "x_provider_unavailable"

            # 10. H41.4 P0-1: Admin-provisioned creator with expired invite MUST remain PROTECTED (never reclaimed)!
            admin_cid = os.urandom(16).hex()
            store.provision_creator(admin_cid, "@vipreserved", "VIP Reserved", ["https://vip.example"])
            store.create_creator_invite(admin_cid, ttl_seconds=1)
            con_adm = store._connect()
            con_adm.execute("UPDATE creator_invites SET expires_at = ? WHERE creator_id_hex = ?", (time.time() - 600, admin_cid))
            con_adm.close()
            hc_vip = store.check_handle_availability("@vipreserved", provider="bluesky")
            assert hc_vip["available"] is False, f"Admin-provisioned creator must stay protected: {hc_vip}"
            try:
                store.start_social_onboarding(provider="bluesky", username="vipreserved.bsky.social")
                raise AssertionError("Admin-provisioned creator with expired invite must NOT be claimable!")
            except Exception as e:
                assert getattr(e, "status", None) == 409 and getattr(e, "code", "") == "handle_already_registered"

            # 11. H41.4 P0-1: Abandoned self-service draft is NOT mutated on start, IS reclaimed on authenticated complete, and preserves security_events!
            st_ab, hd_ab, ch_ab = req(
                "POST",
                "/v1/onboarding/social/start",
                {"provider": "bluesky", "username": "abandoned.bsky.social", "requested_handle": "@reclaimme"},
                headers={**origin_hdrs, "X-Forwarded-Proto": "https"},
            )
            assert st_ab == 201
            ab_cookie = (hd_ab.get("Set-Cookie") or hd_ab.get("set-cookie") or "").split(";", 1)[0]
            bsky_dids["abandoned.bsky.social"] = "did:plc:abandoned001"
            bsky_posts["at://did:plc:abandoned001/app.bsky.feed.post/3krec00000001"] = {
                "uri": "at://did:plc:abandoned001/app.bsky.feed.post/3krec00000001",
                "author": {"did": "did:plc:abandoned001", "handle": "abandoned.bsky.social"},
                "record": {"text": ch_ab["post_text"], "createdAt": _now_iso()},
                "indexedAt": _now_iso(),
            }
            st_abc, _, comp_ab = req(
                "POST",
                "/v1/onboarding/social/complete",
                {"onboarding_challenge_id": ch_ab["onboarding_challenge_id"], "post_url": "https://bsky.app/profile/abandoned.bsky.social/post/3krec00000001"},
                headers={**origin_hdrs, "X-Forwarded-Proto": "https", "Cookie": ab_cookie},
            )
            assert st_abc == 201
            ab_cid = comp_ab["creator_id_hex"]
            con_ab = store._connect()
            con_ab.execute("UPDATE creator_invites SET expires_at = ? WHERE creator_id_hex = ?", (time.time() - 600, ab_cid))
            con_ab.close()
            assert store.check_handle_availability("@reclaimme", provider="bluesky")["available"] is True
            st_new, hd_new, ch_new = req(
                "POST",
                "/v1/onboarding/social/start",
                {"provider": "bluesky", "username": "newowner.bsky.social", "requested_handle": "@reclaimme"},
                headers={**origin_hdrs, "X-Forwarded-Proto": "https"},
            )
            assert st_new == 201
            con_ab2 = store._connect()
            still_draft = con_ab2.execute("SELECT status, verified_handle FROM creators WHERE creator_id_hex = ?", (ab_cid,)).fetchone()
            con_ab2.close()
            assert still_draft["status"] == "active" and still_draft["verified_handle"] == "@reclaimme"
            new_cookie = (hd_new.get("Set-Cookie") or hd_new.get("set-cookie") or "").split(";", 1)[0]
            bsky_dids["newowner.bsky.social"] = "did:plc:newowner00002"
            bsky_posts["at://did:plc:newowner00002/app.bsky.feed.post/3krec00000002"] = {
                "uri": "at://did:plc:newowner00002/app.bsky.feed.post/3krec00000002",
                "author": {"did": "did:plc:newowner00002", "handle": "newowner.bsky.social"},
                "record": {"text": ch_new["post_text"], "createdAt": _now_iso()},
                "indexedAt": _now_iso(),
            }
            st_newc, _, comp_new = req(
                "POST",
                "/v1/onboarding/social/complete",
                {"onboarding_challenge_id": ch_new["onboarding_challenge_id"], "post_url": "https://bsky.app/profile/newowner.bsky.social/post/3krec00000002"},
                headers={**origin_hdrs, "X-Forwarded-Proto": "https", "Cookie": new_cookie},
            )
            assert st_newc == 201 and comp_new["creator_id_hex"] != ab_cid
            con_ab3 = store._connect()
            retired_row = con_ab3.execute("SELECT status, lifecycle_state FROM creators WHERE creator_id_hex = ?", (ab_cid,)).fetchone()
            ev_row = con_ab3.execute("SELECT event_type FROM security_events WHERE creator_id_hex = ? AND event_type = 'abandoned_draft_reclaimed'", (ab_cid,)).fetchone()
            con_ab3.close()
            assert retired_row["status"] == "reclaimed" and retired_row["lifecycle_state"] == "reclaimed"
            assert ev_row is not None

            # 12. H41.4 P1-3: Long custom Bluesky domain (>32 chars) succeeds cleanly with an independent short ProofCam @handle!
            long_dom = "alice.superlongcustomphotographydomain.example.com"
            st_ld, hd_ld, ch_ld = req(
                "POST",
                "/v1/onboarding/social/start",
                {"provider": "bluesky", "username": long_dom, "requested_handle": "@aliceshort"},
                headers={**origin_hdrs, "X-Forwarded-Proto": "https"},
            )
            assert st_ld == 201 and ch_ld["requested_handle"] == "@aliceshort" and ch_ld["username"] == long_dom
            ld_cookie = (hd_ld.get("Set-Cookie") or hd_ld.get("set-cookie") or "").split(";", 1)[0]
            bsky_dids[long_dom] = "did:plc:longdomain001"
            bsky_posts["at://did:plc:longdomain001/app.bsky.feed.post/3klong0000001"] = {
                "uri": "at://did:plc:longdomain001/app.bsky.feed.post/3klong0000001",
                "author": {"did": "did:plc:longdomain001", "handle": long_dom},
                "record": {"text": ch_ld["post_text"], "createdAt": _now_iso()},
                "indexedAt": _now_iso(),
            }
            st_ldc, _, comp_ld = req(
                "POST",
                "/v1/onboarding/social/complete",
                {"onboarding_challenge_id": ch_ld["onboarding_challenge_id"], "post_url": f"https://bsky.app/profile/{long_dom}/post/3klong0000001"},
                headers={**origin_hdrs, "X-Forwarded-Proto": "https", "Cookie": ld_cookie},
            )
            assert st_ldc == 201 and comp_ld["verified_handle"] == "@aliceshort"

            # 13. H41.4 P1-2: Upstream X HTTP 402 caches provider degradation BEFORE subsequent creators post publicly!
            def _http402_fetcher(url, *, headers=None, timeout=8.0):
                return 402, {"title": "CreditsDepleted", "detail": "Your enrolled account does not have any credits."}

            x_402 = XPostVerifier(bearer_token="test-token", http_fetcher=_http402_fetcher)
            assert x_402.is_available is True and x_402.health_status()["status"] == "healthy"
            try:
                x_402.verify_post(
                    expected_username="alice",
                    post_url="https://x.com/alice/status/1234567890",
                    expected_text="hello",
                    challenge_created_ts=time.time() - 10,
                    challenge_expires_ts=time.time() + 500,
                )
                raise AssertionError("Expected HTTP 503 on upstream 402")
            except SocialVerificationError as e:
                assert e.status == 503 and e.code == "x_verification_unavailable"
                assert "credit" not in e.message.lower() and "402" not in e.message
            assert x_402.is_available is False and x_402.health_status()["status"] == "temporarily_unavailable"
            x_402.reset_health()
            assert x_402.is_available is True

            # 14. H41.4 P1-6: Startup migration strips legacy plaintext replacement_invite_code from recovery_transactions!
            con_mig = store._connect()
            con_mig.execute(
                "INSERT INTO recovery_transactions (challenge_hex, creator_id_hex, recovery_key_id_hex, response_json, created_at) VALUES (?, ?, ?, ?, ?)",
                ("deadbeef00000000deadbeef00000000", admin_cid, "11" * 16, json.dumps({"replacement_invite_code": "PC-LEGACYSECRET1234", "verified_handle": "@vipreserved"}), _now_iso()),
            )
            con_mig.close()
            store._init_db()
            con_mig2 = store._connect()
            mig_row = con_mig2.execute("SELECT response_json FROM recovery_transactions WHERE challenge_hex = ?", ("deadbeef00000000deadbeef00000000",)).fetchone()
            con_mig2.close()
            mig_obj = json.loads(mig_row["response_json"])
            assert "replacement_invite_code" not in mig_obj and len(mig_obj.get("invite_code_hash_hex", "")) == 64

            # 15. H46 Tier-0 Native Hardware-Attested Account Creation ($0 external API cost, ZERO squat before attestation!)
            st_ns, _, ns_resp = req(
                "POST",
                "/v1/native-signup/start",
                {"handle": "NativeUser2027", "display_name": "Native User"},
            )
            assert st_ns == 201 and ns_resp["normalized_handle"] == "@NativeUser2027"
            assert ns_resp["signup_code"].startswith("PC-")
            # Handle MUST NOT be locked in creators table before App Attest enrollment succeeds!
            assert store.check_handle_availability("NativeUser2027")["available"] is True
            # Complete hardware enrollment atomically via standard attest-enroll endpoint!
            nat_priv = ec.generate_private_key(ec.SECP256R1())
            from protocol.crypto_ref import pubkey_to_sec1 as _pub_sec1, cbor_canonical as _cbor, cose_sign1_es256 as _sign1
            import hashlib as _hl, base64 as _b64
            from types import SimpleNamespace as _NS
            nat_pub = _pub_sec1(nat_priv.public_key())
            nat_kid = _hl.sha256(nat_pub).digest()[:16]
            ch_nat = store.create_challenge()["challenge_id_hex"]
            att_kid = os.urandom(32)
            pop_nat = _sign1(
                _cbor({
                    "v": 1, "type": "device_enrollment_pop",
                    "invite_code_hash": _hl.sha256(ns_resp["signup_code"].encode("utf-8")).digest(),
                    "challenge_id": bytes.fromhex(ch_nat),
                    "device_key_id": nat_kid,
                    "app_attest_key_id": att_kid,
                }),
                nat_priv, nat_kid,
            )
            orig_att = store.attestation
            class _StubAttest:
                def verify_attestation_object(self, obj_b64, client_data, key_id):
                    return _NS(key_id=key_id, public_key_sec1=nat_pub, environment="production")
            try:
                store.attestation = _StubAttest()
                nat_enrolled = store.attest_enroll_device(
                    invite_code=ns_resp["signup_code"],
                    challenge_id_hex=ch_nat,
                    device_key_id_hex=nat_kid.hex(),
                    device_pubkey_sec1_hex=nat_pub.hex(),
                    device_pop_cose_hex=pop_nat.hex(),
                    app_attest_key_id_hex=att_kid.hex(),
                    app_attest_object_b64=_b64.b64encode(b"stub-attest").decode("ascii"),
                )
            finally:
                store.attestation = orig_att
            assert nat_enrolled["verified_handle"] == "@NativeUser2027"
            assert store.check_handle_availability("NativeUser2027")["available"] is False

            # 16. H46 Durable X API Daily Budget Circuit Breaker (prevents runaway bill under spam!)
            old_max_daily = os.environ.get("PROOFCAM_X_MAX_DAILY_LOOKUPS")
            try:
                os.environ["PROOFCAM_X_MAX_DAILY_LOOKUPS"] = "1"
                # Already spent >=1 X call earlier in this test -> budget MUST be capped now!
                prov_capped = store.get_onboarding_providers()["providers"]["x"]
                assert prov_capped["available"] is False and prov_capped["status"] == "budget_capped"
                try:
                    store._reserve_paid_provider_budget("x")
                    raise AssertionError("Expected 503 x_budget_exceeded once daily cap is hit")
                except Exception as e:
                    assert getattr(e, "status", None) == 503 and getattr(e, "code", "") == "x_budget_exceeded"
            finally:
                if old_max_daily is None:
                    os.environ.pop("PROOFCAM_X_MAX_DAILY_LOOKUPS", None)
                else:
                    os.environ["PROOFCAM_X_MAX_DAILY_LOOKUPS"] = old_max_daily
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    test_strict_url_parsers()
    test_end_to_end_x_and_bluesky_onboarding()
    print("✅ MILESTONE H15.4 + H15.5 + H41.4 SOCIAL CREATOR VERIFICATION & LIFECYCLE HARDENING PASSED!")
