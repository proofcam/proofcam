#!/usr/bin/env python3
"""
ProofCam Sprint H9 Creator Lifecycle & Continuity Acceptance Test (`backend/test_creator_lifecycle.py`).

Tests the complete creator journey end-to-end:
1. Self-service DNS TXT onboarding for a new creator + rejection of domain takeover on existing handles
2. Device A enrollment + capture registration
3. Device-signed profile update (`creator_profile_revisions` + deterministic `binding_revision` #2)
4. Binding renewal (`binding_revision` #3) + subsequent capture bound to latest revision
5. Multi-device pairing (`account_issue_pair_invite`) -> Device B enrollment + capture
6. Offline P-256 Recovery Key registration (public key only on server)
7. Lost-phone account recovery via Recovery Key -> revokes lost devices, invalidates stale invites,
   enrolls replacement Device C under the SAME `creator_id`, blocks new captures from lost devices,
   while preserving historical verification of every prior receipt!
"""
from __future__ import annotations

import hashlib
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric import ec

from backend.server import APIError, ProofCamStore
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
    pubkey_to_sec1,
)


def _sign_device_action(
    store: ProofCamStore,
    dev_priv: ec.EllipticCurvePrivateKey,
    dev_kid: bytes,
    creator_id: bytes,
    action: str,
    extra: dict | None = None,
) -> str:
    ch = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
    payload = {
        "v": 1,
        "type": "creator_account_action_v1",
        "action": action,
        "challenge_id": ch,
        "creator_id": creator_id,
        "device_key_id": dev_kid,
    }
    if extra:
        payload.update(extra)
    return cose_sign1_es256(cbor_canonical(payload), dev_priv, dev_kid).hex()


def _register_sample_receipt(
    store: ProofCamStore,
    dev_priv: ec.EllipticCurvePrivateKey,
    dev_kid: bytes,
    creator_id: bytes,
    tag: bytes,
) -> str:
    ch = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
    sec = os.urandom(16)
    lid, ek = derive_capability_keys(sec)
    nonce, ct = encrypt_private_evidence(
        {
            "media_type": "image/jpeg",
            "final_sha256": hashlib.sha256(tag).digest(),
            "width": 1200,
            "height": 1600,
            "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": b"\x11" * 136},
        },
        ek,
        lid,
        creator_id,
        dev_kid,
    )
    rcpt = cose_sign1_es256(
        cbor_canonical({
            "v": 1,
            "lookup_id": lid,
            "creator_id": creator_id,
            "device_key_id": dev_kid,
            "visibility": "private",
            "capture": {
                "source": "in_app_camera",
                "camera_mode": "rear_lidar",
                "depth_evidence": "consistentWith3DScene",
                "depth_policy_v": 1,
                "processing": {
                    "policy": "camera_pipeline_only",
                    "operations": [],
                    "generative_processing": False,
                    "external_import": False,
                },
            },
            "watermark": {"scheme": "proofcam-tilewm-v2.1", "payload_bits": 128},
            "freshness": {"challenge_id": ch, "captured_at_claimed": "2026-12-27T08:30:00Z"},
            "evidence": {"mode": "encrypted_v1", "nonce": nonce, "ciphertext": ct},
        }),
        dev_priv,
        dev_kid,
    )
    res = store.register_receipt(rcpt.hex())
    assert res["lookup_id_hex"] == lid.hex()
    return lid.hex()


def main() -> int:
    svc_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
    svc_kid = bytes.fromhex("55555555666677778888999999999999")
    dns_records: dict[str, list[str]] = {}

    with tempfile.TemporaryDirectory() as td:
        store = ProofCamStore(
            Path(td) / "lifecycle.sqlite",
            svc_priv,
            svc_kid,
            admin_token="admin-tok",
            is_dev=True,
            dns_txt_resolver=lambda name: dns_records.get(name, []),
        )

        # 1. Self-service DNS TXT onboarding for a brand-new creator
        dns_start = store.start_dns_onboarding("@CreatorZane", "Zane Studio", "zane.example")
        assert dns_start["txt_record_name"] == "_proofcam.zane.example"

        # Missing TXT record fails cleanly (retryable)
        try:
            store.complete_dns_onboarding(dns_start["onboarding_challenge_id"])
            raise AssertionError("Expected dns_txt_not_found")
        except APIError as e:
            assert e.code == "dns_txt_not_found" and e.retryable

        # Publish TXT record -> onboarding succeeds and mints single-use invite!
        dns_records[dns_start["txt_record_name"]] = [dns_start["expected_txt_value"]]
        onboarded = store.complete_dns_onboarding(dns_start["onboarding_challenge_id"])
        creator_id_hex = onboarded["creator_id_hex"]
        creator_id = bytes.fromhex(creator_id_hex)
        assert onboarded["verified_handle"] == "@CreatorZane"
        assert onboarded["invite_code"].startswith("PC-")

        # Domain takeover prevention: existing handle MUST NOT be re-onboarded via DNS!
        try:
            store.start_dns_onboarding("@CreatorZane", "Attacker", "zane.example")
            raise AssertionError("Expected handle_already_registered")
        except APIError as e:
            assert e.code == "handle_already_registered" and e.status == 409

        # 2. Enroll Device A and register Photo 1
        dev_a_priv = ec.generate_private_key(ec.SECP256R1())
        dev_a_pub = pubkey_to_sec1(dev_a_priv.public_key())
        dev_a_kid = hashlib.sha256(dev_a_pub).digest()[:16]
        store.enroll_device(creator_id_hex, dev_a_kid.hex(), dev_a_pub.hex())
        photo1 = _register_sample_receipt(store, dev_a_priv, dev_a_kid, creator_id, b"photo-1-dev-a")

        # H10.3 Last-device lockout guard: retiring the ONLY active device with 0 recovery keys MUST FAIL!
        retire_only = _sign_device_action(
            store, dev_a_priv, dev_a_kid, creator_id, "set_device_status",
            {"target_device_key_id": dev_a_kid, "new_status": "retired"},
        )
        try:
            store.account_set_device_status(retire_only)
            raise AssertionError("Expected last_device_lockout_blocked")
        except APIError as e:
            assert e.code == "last_device_lockout_blocked" and e.status == 409

        # 3. Profile update via Device A signed PoP -> deterministic binding_revision == 2!
        upd_cose = _sign_device_action(
            store, dev_a_priv, dev_a_kid, creator_id, "update_profile",
            {"display_name": "Zane Photography", "official_links": ["https://zane.example", "https://instagram.com/zane"]},
        )
        prof_res = store.account_update_profile(upd_cose)
        assert prof_res["display_name"] == "Zane Photography"
        assert prof_res["binding_revision"] == 2
        assert len(prof_res["official_links"]) == 2

        # Replay of same signed action MUST fail (challenge already consumed)!
        try:
            store.account_update_profile(upd_cose)
            raise AssertionError("Expected challenge_replayed")
        except APIError as e:
            assert e.code == "challenge_replayed"

        # 4. Binding renewal -> binding_revision == 3!
        renew_cose = _sign_device_action(store, dev_a_priv, dev_a_kid, creator_id, "renew_binding")
        renew_res = store.account_renew_binding(renew_cose)
        assert renew_res["binding_revision"] == 3
        photo2 = _register_sample_receipt(store, dev_a_priv, dev_a_kid, creator_id, b"photo-2-dev-a-renewed")

        # Verify photo2's bundle uses the renewed binding (revision 3) while photo1 keeps its original binding!
        b1 = store.get_receipt_bundle(photo1)
        b2 = store.get_receipt_bundle(photo2)
        assert b1 and b2 and b1["creator_binding_cose_hex"] != b2["creator_binding_cose_hex"]

        # 5. Pair Device B via Device A signed pair-invite
        pair_cose = _sign_device_action(store, dev_a_priv, dev_a_kid, creator_id, "pair_device_invite")
        pair_res = store.account_issue_pair_invite(pair_cose)
        assert pair_res["invite_code"].startswith("PC-")
        dev_b_priv = ec.generate_private_key(ec.SECP256R1())
        dev_b_pub = pubkey_to_sec1(dev_b_priv.public_key())
        dev_b_kid = hashlib.sha256(dev_b_pub).digest()[:16]
        store.enroll_device(creator_id_hex, dev_b_kid.hex(), dev_b_pub.hex())
        photo3 = _register_sample_receipt(store, dev_b_priv, dev_b_kid, creator_id, b"photo-3-dev-b")

        # 6. Register Offline P-256 Recovery Key (only public key sent!)
        rk_priv = ec.generate_private_key(ec.SECP256R1())
        rk_pub = pubkey_to_sec1(rk_priv.public_key())
        rk_kid = hashlib.sha256(rk_pub).digest()[:16]
        reg_rk_cose = _sign_device_action(
            store, dev_a_priv, dev_a_kid, creator_id, "register_recovery_key",
            {"recovery_pubkey_sec1": rk_pub, "label": "Safe Printable Kit #1"},
        )
        rk_res = store.account_register_recovery_key(reg_rk_cose)
        assert rk_res["recovery_key_id_hex"] == rk_kid.hex()

        # Verify account status view shows 2 active devices + 1 recovery key
        st_cose = _sign_device_action(store, dev_a_priv, dev_a_kid, creator_id, "account_status")
        st = store.account_get_status(st_cose)
        assert len(st["devices"]) == 2
        assert st["active_recovery_key_count"] == 1
        assert st["active_binding"]["binding_revision"] == 3

        # 7. LOST-PHONE RECOVERY: Both Device A and B lost! Recover using ONLY Offline Recovery Key!
        rec_ch = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
        rec_payload = {
            "v": 1,
            "type": "creator_recovery_action_v1",
            "action": "recover_lost_device",
            "challenge_id": rec_ch,
            "verified_handle": "@CreatorZane",
            "lost_device_status": "lost",
        }
        rec_cose = cose_sign1_es256(cbor_canonical(rec_payload), rk_priv, rk_kid).hex()
        rec_out = store.account_recover_with_key(rec_cose)
        assert set(rec_out["revoked_device_key_ids"]) == {dev_a_kid.hex(), dev_b_kid.hex()}
        assert rec_out["replacement_invite_code"].startswith("PC-")
        assert rec_out["recovery_key_rotated"] is True

        # H10.3 Resumable recovery: replaying exact same recovery transaction recovers replacement invite idempotently!
        rec_replay = store.account_recover_with_key(rec_cose)
        assert rec_replay["idempotent_replay"] is True
        assert rec_replay["replacement_invite_code"] == rec_out["replacement_invite_code"]

        # H10.3 Rotated recovery key MUST NOT be usable with a brand-new challenge!
        rec_ch2 = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
        rec_payload2 = dict(rec_payload, challenge_id=rec_ch2)
        rec_cose2 = cose_sign1_es256(cbor_canonical(rec_payload2), rk_priv, rk_kid).hex()
        try:
            store.account_recover_with_key(rec_cose2)
            raise AssertionError("Rotated recovery key MUST fail on new challenge!")
        except APIError as e:
            assert e.code == "recovery_key_invalid" and e.status == 403

        # Lost Device A is IMMEDIATELY blocked from registering new photos or managing the account!
        try:
            _register_sample_receipt(store, dev_a_priv, dev_a_kid, creator_id, b"blocked-after-loss")
            raise AssertionError("Lost device A MUST NOT register new captures!")
        except PermissionError:
            pass

        # Public key status transparently discloses `lost` + effective timestamp!
        ks_a = store.get_key_status(dev_a_kid.hex())
        assert ks_a and ks_a["status"] == "lost" and ks_a["status_effective_at"]

        # Replacement Device C enrolls under the SAME permanent creator_id and registers Photo 4!
        dev_c_priv = ec.generate_private_key(ec.SECP256R1())
        dev_c_pub = pubkey_to_sec1(dev_c_priv.public_key())
        dev_c_kid = hashlib.sha256(dev_c_pub).digest()[:16]
        store.enroll_device(creator_id_hex, dev_c_kid.hex(), dev_c_pub.hex())
        photo4 = _register_sample_receipt(store, dev_c_priv, dev_c_kid, creator_id, b"photo-4-dev-c")

        # ALL FOUR historical & new receipts remain intact and retrievable!
        for p in (photo1, photo2, photo3, photo4):
            assert store.get_receipt_bundle(p) is not None

        # Device C retires Device A cleanly? Already lost; test explicit compromise marking on Device B via Device C!
        comp_cose = _sign_device_action(
            store, dev_c_priv, dev_c_kid, creator_id, "set_device_status",
            {
                "target_device_key_id": dev_b_kid,
                "new_status": "compromised",
                "reason": "Stolen unlocked phone",
                "suspected_compromise_from": "2026-12-27T08:00:00Z",
            },
        )
        comp_res = store.account_set_device_status(comp_cose)
        assert comp_res["status"] == "compromised"
        assert comp_res["suspected_compromise_from"] == "2026-12-27T08:00:00Z"

        # H10.3 Compromise history immutability: cannot silently downgrade compromised device to retired!
        downgrade_cose = _sign_device_action(
            store, dev_c_priv, dev_c_kid, creator_id, "set_device_status",
            {"target_device_key_id": dev_b_kid, "new_status": "retired"},
        )
        try:
            store.account_set_device_status(downgrade_cose)
            raise AssertionError("Expected compromise_history_immutable")
        except APIError as e:
            assert e.code == "compromise_history_immutable" and e.status == 409

        # H11.3 Expired recovery replacement invite safe refresh:
        # Register a second recovery kit on Device C, trigger recovery, expire its unused replacement invite,
        # and verify replaying the EXACT recovery transaction safely mints a fresh replacement invite!
        rk2_priv = ec.generate_private_key(ec.SECP256R1())
        rk2_pub = pubkey_to_sec1(rk2_priv.public_key())
        rk2_kid = hashlib.sha256(rk2_pub).digest()[:16]
        reg_rk2 = _sign_device_action(
            store, dev_c_priv, dev_c_kid, creator_id, "register_recovery_key",
            {"recovery_pubkey_sec1": rk2_pub, "label": "Second Recovery Kit"},
        )
        store.account_register_recovery_key(reg_rk2)

        ch_exp = store.create_challenge()
        rec2_cose = cose_sign1_es256(
            cbor_canonical({
                "v": 1,
                "type": "creator_recovery_action_v1",
                "action": "recover_lost_device",
                "verified_handle": "@CreatorZane",
                "lost_device_status": "lost",
                "challenge_id": bytes.fromhex(ch_exp["challenge_id_hex"]),
            }),
            rk2_priv,
            rk2_kid,
        ).hex()
        rec2_first = store.account_recover_with_key(rec2_cose)
        first_code = rec2_first["replacement_invite_code"]
        assert first_code.startswith("PC-")
        # Force-expire the unused replacement invite (simulating new phone offline >30 min)
        import sqlite3
        con = sqlite3.connect(str(store.db_path))
        con.execute(
            "UPDATE creator_invites SET expires_at = 1.0 WHERE invite_code_hash_hex = ?",
            (hashlib.sha256(first_code.encode("utf-8")).hexdigest(),),
        )
        con.commit()
        con.close()
        rec2_replay = store.account_recover_with_key(rec2_cose)
        assert rec2_replay["idempotent_replay"] is True
        assert rec2_replay.get("invite_refreshed") is True
        assert rec2_replay["replacement_invite_code"] != first_code

        # ----------------------------------------------------------------------
        # Milestones H14.1 + H14.2: Passwordless Creator Studio Auth & Opt-In Public Profile (`/@handle`)
        # ----------------------------------------------------------------------
        from http.server import ThreadingHTTPServer
        import json
        import threading
        import urllib.error
        import urllib.request
        from backend.server import make_handler

        # Enroll fresh Device D for @CreatorZane to test full HTTP Studio login + Cookie + Public Profile!
        dev_d_priv = ec.generate_private_key(ec.SECP256R1())
        dev_d_pub = pubkey_to_sec1(dev_d_priv.public_key())
        dev_d_kid = hashlib.sha256(dev_d_pub).digest()[:16]
        store.enroll_device(creator_id_hex, dev_d_kid.hex(), dev_d_pub.hex())
        # Add both domain-verified link AND a second creator-supplied social link to verify assurance split!
        upd_links = _sign_device_action(
            store, dev_d_priv, dev_d_kid, creator_id, "update_profile",
            {
                "display_name": "Creator Zane Studio",
                "official_links": ["https://zane.example/gallery", "https://social.example/creatorzane"],
            },
        )
        store.account_update_profile(upd_links)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(store))
        port = srv.server_address[1]
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        try:
            base = f"http://127.0.0.1:{port}"

            def http_req(method: str, path: str, body: dict | None = None, headers: dict | None = None):
                data = json.dumps(body).encode("utf-8") if body is not None else None
                hdrs = {"Accept": "application/json"}
                if data is not None:
                    hdrs["Content-Type"] = "application/json"
                if headers:
                    hdrs.update(headers)
                req = urllib.request.Request(f"{base}{path}", data=data, method=method, headers=hdrs)
                try:
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        return resp.status, dict(resp.headers.items()), json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as err:
                    return err.code, dict(err.headers.items()), json.loads(err.read().decode("utf-8"))

            # 1. Opt-in privacy: public profile MUST return uniform 404 BEFORE creator enables it!
            st_404, _, _ = http_req("GET", "/v1/creators/public/CreatorZane")
            assert st_404 == 404, f"Expected 404 before opt-in, got {st_404}"
            st_404_missing, _, _ = http_req("GET", "/v1/creators/public/DoesNotExistXYZ")
            assert st_404_missing == 404

            # 2. Unauthenticated GET /v1/studio/me returns 200 {"authenticated": False} (zero console errors)
            st_me0, _, me0 = http_req("GET", "/v1/studio/me")
            assert st_me0 == 200 and me0["authenticated"] is False

            # 3. Start browser passwordless Studio login (enforces X-ProofCam-Studio header + Origin guard!)
            st_no_hdr, _, _ = http_req("POST", "/v1/studio/login/start", {})
            assert st_no_hdr == 403, f"Expected 403 without X-ProofCam-Studio header, got {st_no_hdr}"
            st_bad_org, _, _ = http_req(
                "POST",
                "/v1/studio/login/start",
                {},
                headers={"X-ProofCam-Studio": "1", "Origin": "https://evil.example"},
            )
            assert st_bad_org == 403, f"Expected 403 on cross-origin Origin header, got {st_bad_org}"

            studio_hdrs = {"X-ProofCam-Studio": "1", "Origin": f"http://127.0.0.1:{port}"}
            st_start, _, start_data = http_req("POST", "/v1/studio/login/start", {}, headers=studio_hdrs)
            assert st_start == 201
            login_id = start_data["login_id"]
            poll_token = start_data["browser_poll_token"]
            ch_hex = start_data["challenge_id_hex"]
            phrase = start_data["confirmation_phrase"]
            expected_origin = start_data["browser_origin"]
            assert expected_origin == f"http://127.0.0.1:{port}"
            assert start_data["pairing_code"] == f"PCS1.{login_id}.{ch_hex}"

            # 3b. iPhone previews pending login BEFORE Face ID / approval (requires matching challenge!)
            st_prev_bad, _, _ = http_req("POST", "/v1/studio/login/preview", {"login_id": login_id, "challenge_id_hex": "00" * 16})
            assert st_prev_bad == 404
            st_prev_ok, _, prev_data = http_req("POST", "/v1/studio/login/preview", {"login_id": login_id, "challenge_id_hex": ch_hex})
            assert st_prev_ok == 200 and prev_data["confirmation_phrase"] == phrase and prev_data["browser_origin"] == expected_origin and prev_data["status"] == "pending"

            # 4. Poll with WRONG browser_poll_token MUST be rejected (403)!
            st_bad_poll, _, _ = http_req("POST", "/v1/studio/login/poll", {"login_id": login_id, "browser_poll_token": "00" * 32}, headers=studio_hdrs)
            assert st_bad_poll == 403

            # 5. Poll before iPhone approves -> pending
            st_pend, _, pend = http_req("POST", "/v1/studio/login/poll", {"login_id": login_id, "browser_poll_token": poll_token}, headers=studio_hdrs)
            assert st_pend == 200 and pend["status"] == "pending"

            # 6. iPhone approval with WRONG confirmation_phrase OR WRONG browser_origin MUST be rejected (403)!
            bad_phrase_cose = cose_sign1_es256(
                cbor_canonical({
                    "v": 1,
                    "type": "studio_login_approve_v1",
                    "login_id": login_id,
                    "challenge_id": bytes.fromhex(ch_hex),
                    "confirmation_phrase": "wrong-phrase-9999",
                    "browser_origin": expected_origin,
                    "creator_id": creator_id,
                    "device_key_id": dev_d_kid,
                }),
                dev_d_priv,
                dev_d_kid,
            ).hex()
            st_bad_ph, _, _ = http_req("POST", "/v1/studio/login/approve", {"action_cose_hex": bad_phrase_cose})
            assert st_bad_ph == 403

            bad_origin_cose = cose_sign1_es256(
                cbor_canonical({
                    "v": 1,
                    "type": "studio_login_approve_v1",
                    "login_id": login_id,
                    "challenge_id": bytes.fromhex(ch_hex),
                    "confirmation_phrase": phrase,
                    "browser_origin": "https://other.example",
                    "creator_id": creator_id,
                    "device_key_id": dev_d_kid,
                }),
                dev_d_priv,
                dev_d_kid,
            ).hex()
            st_bad_orig, _, _ = http_req("POST", "/v1/studio/login/approve", {"action_cose_hex": bad_origin_cose})
            assert st_bad_orig == 403

            # Valid iPhone approval with matching signed confirmation_phrase + browser_origin -> approved!
            approve_cose = cose_sign1_es256(
                cbor_canonical({
                    "v": 1,
                    "type": "studio_login_approve_v1",
                    "login_id": login_id,
                    "challenge_id": bytes.fromhex(ch_hex),
                    "confirmation_phrase": phrase,
                    "browser_origin": expected_origin,
                    "creator_id": creator_id,
                    "device_key_id": dev_d_kid,
                }),
                dev_d_priv,
                dev_d_kid,
            ).hex()
            st_app, _, app_res = http_req("POST", "/v1/studio/login/approve", {"action_cose_hex": approve_cose})
            assert st_app == 200 and app_res["status"] == "approved" and app_res["confirmation_phrase"] == phrase

            # Replay approval MUST fail (409)!
            st_app_rep, _, _ = http_req("POST", "/v1/studio/login/approve", {"action_cose_hex": approve_cose})
            assert st_app_rep == 409

            # 7. Browser polls with valid `browser_poll_token` -> authenticated + HttpOnly SameSite=Strict cookie!
            #    Also test HTTPS proxy context emits host-bound `__Host-proofcam_studio; ...; Secure`!
            st_auth, hdrs_auth, auth_res = http_req(
                "POST",
                "/v1/studio/login/poll",
                {"login_id": login_id, "browser_poll_token": poll_token},
                headers={**studio_hdrs, "X-Forwarded-Proto": "https"},
            )
            assert st_auth == 200 and auth_res["status"] == "authenticated"
            assert "session_token" not in auth_res, "Raw session token MUST ONLY be sent via HttpOnly Set-Cookie!"
            set_cookie = hdrs_auth.get("Set-Cookie") or hdrs_auth.get("set-cookie") or ""
            assert "__Host-proofcam_studio=pcst_" in set_cookie and "HttpOnly" in set_cookie and "SameSite=Strict" in set_cookie and "Secure" in set_cookie
            cookie_pair = set_cookie.split(";", 1)[0]

            # Replay poll MUST fail (409 single consumption)!
            st_poll_rep, _, _ = http_req("POST", "/v1/studio/login/poll", {"login_id": login_id, "browser_poll_token": poll_token}, headers=studio_hdrs)
            assert st_poll_rep == 409

            # 8. Authenticated GET /v1/studio/me returns Creator Studio dashboard state!
            st_me1, _, me1 = http_req("GET", "/v1/studio/me", headers={"Cookie": cookie_pair, "X-Forwarded-Proto": "https"})
            assert st_me1 == 200 and me1["authenticated"] is True and me1["verified_handle"] == "@CreatorZane"
            assert me1["public_profile_enabled"] is False

            # 9. Toggle opt-in public profile WITHOUT CSRF header MUST fail (403), and string "false" MUST fail (400)!
            st_csrf, _, _ = http_req("POST", "/v1/studio/profile-visibility", {"public_profile_enabled": True}, headers={"Cookie": cookie_pair, "X-Forwarded-Proto": "https"})
            assert st_csrf == 403
            st_str_bool, _, _ = http_req(
                "POST",
                "/v1/studio/profile-visibility",
                {"public_profile_enabled": "false"},
                headers={"Cookie": cookie_pair, "X-ProofCam-Studio": "1", "X-Forwarded-Proto": "https"},
            )
            assert st_str_bool == 400, f"String boolean MUST be rejected with 400, got {st_str_bool}"

            # Toggle WITH explicit boolean & CSRF header -> enables public profile (still non-indexable in beta)!
            st_vis, _, vis_res = http_req(
                "POST",
                "/v1/studio/profile-visibility",
                {"public_profile_enabled": True, "public_profile_indexable": False},
                headers={"Cookie": cookie_pair, "X-ProofCam-Studio": "1", "X-Forwarded-Proto": "https"},
            )
            assert st_vis == 200 and vis_res["public_profile_enabled"] is True and vis_res["public_profile_indexable"] is False

            # 10. Public profile GET (case-insensitive!) returns minimal public payload + verified_domain + assurance distinction + ZERO private metadata!
            st_pub, hdrs_pub, pub = http_req("GET", "/v1/creators/public/creatorzane")
            assert st_pub == 200
            assert (hdrs_pub.get("X-Robots-Tag") or hdrs_pub.get("x-robots-tag") or "") == "noindex, nofollow"
            assert pub["handle"] == "@CreatorZane"
            assert pub["verification"]["domain_control_verified"] is True
            assert pub["verification"]["verified_domain"] == "zane.example"
            assert len(pub["links"]) == 2
            assert pub["links"][0] == {"url": "https://zane.example/gallery", "assurance": "domain_verified"}
            assert pub["links"][1] == {"url": "https://social.example/creatorzane", "assurance": "creator_supplied"}
            forbidden_keys = {"creator_id_hex", "devices", "device_key_id_hex", "capture_count", "recent_security_events"}
            assert not (set(pub.keys()) & forbidden_keys), f"Public profile leaked private fields: {pub.keys()}"

            # 11. Logout revokes session & clears cookie!
            st_lo, hdrs_lo, _ = http_req(
                "POST",
                "/v1/studio/logout",
                {},
                headers={"Cookie": cookie_pair, "X-ProofCam-Studio": "1", "X-Forwarded-Proto": "https"},
            )
            assert st_lo == 200
            assert "Max-Age=0" in (hdrs_lo.get("Set-Cookie") or hdrs_lo.get("set-cookie") or "")
            st_me2, _, me2 = http_req("GET", "/v1/studio/me", headers={"Cookie": cookie_pair, "X-Forwarded-Proto": "https"})
            assert st_me2 == 200 and me2["authenticated"] is False

            # 12. Revoking approving device IMMEDIATELY invalidates any live Studio session!
            s2 = store.start_studio_login()
            app2 = cose_sign1_es256(
                cbor_canonical({
                    "v": 1, "type": "studio_login_approve_v1",
                    "login_id": s2["login_id"], "challenge_id": bytes.fromhex(s2["challenge_id_hex"]),
                    "confirmation_phrase": s2["confirmation_phrase"],
                    "creator_id": creator_id, "device_key_id": dev_d_kid,
                }),
                dev_d_priv, dev_d_kid,
            ).hex()
            store.approve_studio_login(app2)
            p2 = store.poll_studio_login(s2["login_id"], s2["browser_poll_token"])
            sess_tok2 = p2["session_token"]
            assert store.get_studio_me(sess_tok2)["authenticated"] is True
            store.set_device_status(dev_d_kid.hex(), "lost", reason="Lost phone test")
            try:
                store.get_studio_me(sess_tok2)
                raise AssertionError("Revoked approving device MUST invalidate live Studio session immediately!")
            except APIError as e:
                assert e.status == 401
        finally:
            srv.shutdown()
            srv.server_close()

    print("✅ SPRINT H9/H11.3/H14.1/H14.2 CREATOR LIFECYCLE, STUDIO AUTH & OPT-IN PUBLIC PROFILES PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
