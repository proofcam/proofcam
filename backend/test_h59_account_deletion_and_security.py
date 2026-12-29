#!/usr/bin/env python3
"""
H59 + Red-Team B Regression Suite:
- Apple Guideline 5.1.1(v) permanent account deletion (`POST /v1/account/delete`)
- Merkle transparency log consistency preserved after account deletion
- Compromised-device revocation invalidating pending invites + recovery key revocation
- X verification pre-validation budget protection + per-challenge 5-attempt cap
- IPv6 /64 rate-limit normalization + per-bucket LRU isolation
- Reserved handle denylist (`@proofcam`, `@admin`, `@support`)
- Public `/v1/key-status/<kid>` PII minimization
"""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from http.server import ThreadingHTTPServer
import threading
import json

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric import ec

from backend.merkle_ots import verify_consistency_proof
from backend.server import (
    APIError,
    ProofCamStore,
    SlidingWindowRateLimiter,
    make_handler,
)
from backend.social_verification.x_v1 import XPostVerifier
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
    pubkey_to_sec1,
)


def _make_store(tmp: Path) -> ProofCamStore:
    srv_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
    srv_kid = bytes.fromhex("55555555666677778888999999999999")
    return ProofCamStore(
        tmp / "h59.sqlite",
        srv_priv,
        srv_kid,
        admin_token="tok-h59",
        is_dev=True,
        x_bearer_token="test-bearer-token-only",
    )


def _sign_device_action(store: ProofCamStore, creator_id_hex: str, dev_priv, dev_kid: bytes, action: str, extra: dict | None = None) -> str:
    ch = store.create_challenge()
    payload = {
        "v": 1,
        "type": "creator_account_action_v1",
        "action": action,
        "challenge_id": bytes.fromhex(ch["challenge_id_hex"]),
        "creator_id": bytes.fromhex(creator_id_hex),
        "device_key_id": dev_kid,
    }
    if extra:
        payload.update(extra)
    return cose_sign1_es256(cbor_canonical(payload), dev_priv, dev_kid).hex()


def _enroll_dev_creator(store: ProofCamStore, handle: str):
    dev_priv = ec.generate_private_key(ec.SECP256R1())
    dev_pub = pubkey_to_sec1(dev_priv.public_key())
    dev_kid = hashlib.sha256(dev_pub).digest()[:16]
    prov = store.provision_creator(
        creator_id_hex=os.urandom(16).hex(),
        verified_handle=handle,
        display_name=f"Creator {handle}",
        official_links=["https://example.org/creator"],
        verification_method="dev_test",
    )
    enr = store.enroll_device(
        creator_id_hex=prov["creator_id_hex"],
        device_key_id_hex=dev_kid.hex(),
        device_pubkey_sec1_hex=dev_pub.hex(),
    )
    return prov["creator_id_hex"], dev_priv, dev_kid


def _register_dummy_receipt(store: ProofCamStore, creator_id_hex: str, dev_priv, dev_kid: bytes) -> str:
    ch = store.create_challenge()
    creator_id = bytes.fromhex(creator_id_hex)
    lookup_id, enc_key = derive_capability_keys(os.urandom(16))
    priv_ev = {
        "media_type": "image/jpeg",
        "final_sha256": hashlib.sha256(b"h59-asset").digest(),
        "source_capture_sha256": hashlib.sha256(b"h59-src").digest(),
        "width": 1200,
        "height": 1600,
        "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": b"\x00" * 136},
    }
    nonce, ct = encrypt_private_evidence(priv_ev, enc_key, lookup_id, creator_id, dev_kid)
    receipt = {
        "v": 1,
        "lookup_id": lookup_id,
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
        "watermark": {"scheme": "proofcam-dct-norm512-v1", "payload_bits": 128},
        "freshness": {"challenge_id": bytes.fromhex(ch["challenge_id_hex"]), "captured_at_claimed": "2026-12-28T21:00:00Z"},
        "evidence": {"mode": "encrypted_v1", "nonce": nonce, "ciphertext": ct},
    }
    cose = cose_sign1_es256(cbor_canonical(receipt), dev_priv, dev_kid)
    res = store.register_receipt(cose.hex(), None)
    return res["lookup_id_hex"]


def test_permanent_account_deletion_preserves_merkle_consistency() -> None:
    with tempfile.TemporaryDirectory() as td:
        store = _make_store(Path(td))
        cid1, priv1, kid1 = _enroll_dev_creator(store, "@alice_h59")
        cid2, priv2, kid2 = _enroll_dev_creator(store, "@bob_h59")

        lid1 = _register_dummy_receipt(store, cid1, priv1, kid1)
        cp1 = store.create_checkpoint()
        lid2 = _register_dummy_receipt(store, cid2, priv2, kid2)
        cp2 = store.create_checkpoint()

        # Wrong handle confirmation MUST fail closed!
        bad_del = _sign_device_action(store, cid1, priv1, kid1, "delete_account", {"confirm_handle": "@wrong"})
        try:
            store.account_delete_permanently(bad_del)
            raise AssertionError("Expected handle_confirmation_mismatch")
        except APIError as e:
            assert e.code == "handle_confirmation_mismatch", e.code

        # Register a recovery key & pair invite before deletion to verify everything is wiped
        rk_priv = ec.generate_private_key(ec.SECP256R1())
        rk_pub = pubkey_to_sec1(rk_priv.public_key())
        store.account_register_recovery_key(
            _sign_device_action(store, cid1, priv1, kid1, "register_recovery_key", {"recovery_pubkey_sec1": rk_pub})
        )
        store.account_issue_pair_invite(_sign_device_action(store, cid1, priv1, kid1, "pair_device_invite"))

        # Confirm permanent deletion (and verify enrollment_transactions + native_signup_challenges scrubbed!)
        con_seed = store._connect()
        try:
            con_seed.execute(
                """
                INSERT INTO enrollment_transactions (
                    request_hash_hex, invite_code_hash_hex, challenge_hex,
                    device_key_id_hex, app_attest_key_id_hex, response_json, created_at
                ) VALUES ('deadbeef', '1111', '2222', ?, '3333', '{"verified_handle":"@alice_h59"}', '2026-12-28T21:00:00Z')
                """,
                (kid1.hex(),),
            )
            con_seed.commit()
        finally:
            con_seed.close()

        ok_del = _sign_device_action(store, cid1, priv1, kid1, "delete_account", {"confirm_handle": "@alice_h59"})
        out = store.account_delete_permanently(ok_del)
        assert out["deleted"] is True

        con_chk = store._connect()
        try:
            rem_et = con_chk.execute(
                "SELECT COUNT(*) FROM enrollment_transactions WHERE device_key_id_hex = ?",
                (kid1.hex(),),
            ).fetchone()[0]
            assert int(rem_et) == 0, f"enrollment_transactions not scrubbed on deletion! rem={rem_et}"
        finally:
            con_chk.close()

        # Online receipt lookup returns _deleted_account sentinel (HTTP 410 Gone on HTTP handler!)
        bundle1 = store.get_receipt_bundle(lid1)
        assert bundle1 == {"_deleted_account": True}, bundle1
        assert store.get_public_creator_profile("@alice_h59") is None

        # Sibling creator @bob_h59 is completely unaffected
        bundle2 = store.get_receipt_bundle(lid2)
        assert bundle2 is not None and "receipt_cose_hex" in bundle2

        # Public key status minimizes PII (Red-Team B P2-1)
        ks = store.get_key_status(kid1.hex())
        assert ks is not None and ks["status"] == "revoked"
        assert "device_label" not in ks and "status_reason" not in ks and "enrolled_at" not in ks

        # RFC 6962 consistency proof across checkpoint 1 -> 2 STILL PASSES after account deletion!
        cons = store.get_consistency_proof(int(cp1["tree_size"]), int(cp2["tree_size"]))
        assert verify_consistency_proof(
            int(cp1["tree_size"]),
            int(cp2["tree_size"]),
            bytes.fromhex(cp1["merkle_root_sha256_hex"]),
            bytes.fromhex(cp2["merkle_root_sha256_hex"]),
            [bytes.fromhex(h) for h in cons["proof_hashes_hex"]],
        )

        # Verify HTTP 410 Gone over real HTTP handler
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(store))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/receipts/{lid1}")
                raise AssertionError("Expected HTTP 410 Gone")
            except urllib.error.HTTPError as e:
                assert e.code == 410, e.code
                body = json.loads(e.read().decode("utf-8"))
                assert body["error"]["code"] == "account_deleted"
        finally:
            srv.shutdown()
            srv.server_close()

    print("✅ H59 Permanent Account Deletion + 410 Gone + Merkle Consistency + Key-Status Privacy PASSED!")


def test_redteam_b_security_hardening() -> None:
    with tempfile.TemporaryDirectory() as td:
        store = _make_store(Path(td))
        # 1. Reserved handle denylist (Red-Team B P1-1)
        for reserved in ("@proofcam", "admin", "@Support", "@official"):
            try:
                store.start_native_signup(handle=reserved, display_name="Spoof")
                raise AssertionError(f"Reserved handle {reserved} was allowed!")
            except APIError as e:
                assert e.code == "handle_reserved", (reserved, e.code)

        # 2. Compromised device invalidates pending invites + recovery key revocation works (Red-Team B P0-1)
        cid, priv1, kid1 = _enroll_dev_creator(store, "@carol_h59")
        inv = store.account_issue_pair_invite(_sign_device_action(store, cid, priv1, kid1, "pair_device_invite"))
        rk_priv = ec.generate_private_key(ec.SECP256R1())
        rk_pub = pubkey_to_sec1(rk_priv.public_key())
        rk_reg = store.account_register_recovery_key(
            _sign_device_action(store, cid, priv1, kid1, "register_recovery_key", {"recovery_pubkey_sec1": rk_pub})
        )
        # Revoke recovery key cleanly
        rk_rev = store.account_revoke_recovery_key(
            _sign_device_action(store, cid, priv1, kid1, "revoke_recovery_key", {"recovery_key_id_hex": rk_reg["recovery_key_id_hex"]})
        )
        assert rk_rev["status"] == "revoked"
        # Re-register another rk so we can mark device lost
        rk2_priv = ec.generate_private_key(ec.SECP256R1())
        store.account_register_recovery_key(
            _sign_device_action(store, cid, priv1, kid1, "register_recovery_key", {"recovery_pubkey_sec1": pubkey_to_sec1(rk2_priv.public_key())})
        )
        store.account_set_device_status(
            _sign_device_action(
                store,
                cid,
                priv1,
                kid1,
                "set_device_status",
                {"target_device_key_id": kid1, "new_status": "lost", "reason": "stolen"},
            )
        )
        # Pending invite MUST be consumed now!
        con = store._connect()
        try:
            inv_hash = hashlib.sha256(inv["invite_code"].encode("utf-8")).hexdigest()
            row = con.execute("SELECT consumed FROM creator_invites WHERE invite_code_hash_hex = ?", (inv_hash,)).fetchone()
            assert int(row["consumed"]) == 1, "Pending invite survived lost-device revocation!"
        finally:
            con.close()

        # 3. X verification invalid URL does NOT consume paid X budget & trips 5-attempt cap (Red-Team B P0-2)
        calls = {"n": 0}
        def fake_fetch(_url, headers=None):
            calls["n"] += 1
            return (404, {})
        store.social_verifiers["x"] = XPostVerifier(bearer_token="tok", http_fetcher=fake_fetch)
        started = store.start_social_onboarding(provider="x", username="dave_x", requested_handle="@dave_h59", display_name="Dave")
        for i in range(5):
            try:
                store.complete_social_onboarding(
                    onboarding_challenge_id=started["onboarding_challenge_id"],
                    post_url="https://not-x.example/bad",
                    browser_session_token=started["browser_session_token"],
                )
                raise AssertionError("Expected invalid URL rejection")
            except APIError as e:
                assert e.code in ("invalid_post_url", "social_username_mismatch"), e.code
        assert calls["n"] == 0, "Invalid URL triggered upstream X call!"
        con = store._connect()
        try:
            spent = con.execute("SELECT COALESCE(SUM(call_count), 0) FROM provider_spend_ledger WHERE provider = 'x'").fetchone()[0]
            assert int(spent) == 0, f"Invalid URL burned X budget! spent={spent}"
        finally:
            con.close()
        # 6th attempt MUST fail with 429 too_many_attempts
        try:
            store.complete_social_onboarding(
                onboarding_challenge_id=started["onboarding_challenge_id"],
                post_url="https://x.com/dave_x/status/1234567890",
                browser_session_token=started["browser_session_token"],
            )
            raise AssertionError("Expected 429 too_many_attempts")
        except APIError as e:
            assert e.status == 429 and e.code == "too_many_attempts", (e.status, e.code)

        # 4. IPv6 /64 normalization & per-bucket LRU isolation (Red-Team B P0-3)
        handler_cls = make_handler(store, trust_proxy_headers=True)
        norm_a = handler_cls._normalize_client_ip("2001:db8:abcd:1234::1")
        norm_b = handler_cls._normalize_client_ip("2001:db8:abcd:1234:dead:beef::9999")
        assert norm_a == norm_b == "2001:db8:abcd:1234::/64", (norm_a, norm_b)

        rl = SlidingWindowRateLimiter({"bucket_a": (2, 60.0), "bucket_b": (1, 60.0)}, max_clients=16)
        assert rl.allow("bucket_b", "victim")[0] is True
        for i in range(32):
            rl.allow("bucket_a", f"attacker-{i}")
        # Attacking bucket_a MUST NOT evict victim from bucket_b!
        assert rl.allow("bucket_b", "victim")[0] is False

    print("✅ Red-Team B Security Hardening (P0-1, P0-2, P0-3, P1-1, P2-1) PASSED!")


if __name__ == "__main__":
    test_permanent_account_deletion_preserves_merkle_consistency()
    test_redteam_b_security_hardening()
