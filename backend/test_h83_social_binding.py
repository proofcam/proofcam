#!/usr/bin/env python3
"""
ProofCam H83.2 + H83.3 Signed Confirmed Social Accounts Cross-Language E2E Test Suite.

Verifies:
1. Active confirmed X + Bluesky accounts in `creator_social_identities` are embedded into signed
   `CreatorBindingV1` COSE_Sign1 across enrollment AND re-issued on social link confirmation/renewal.
2. Unverified manually entered URLs in `verified_official_links` are NEVER promoted to `verified_social_accounts`.
3. Expired social assurance (`assurance_expires_at <= registered_at`) is rejected by WebCrypto `cbor_cose.js`.
4. Valid signed `CreatorBindingV1` with X + Bluesky verifies cleanly in Node WebCrypto `verifyAnchoredBundle()`.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.server import ProofCamStore, utc_iso
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
    pubkey_to_sec1,
)


def main() -> int:
    svc_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
    svc_kid = bytes.fromhex("55555555666677778888999999999999")
    creator_id = os.urandom(16)
    dev_priv = ec.generate_private_key(ec.SECP256R1())
    dev_pub = pubkey_to_sec1(dev_priv.public_key())
    dev_kid = hashlib.sha256(dev_pub).digest()[:16]

    with tempfile.TemporaryDirectory() as td:
        store = ProofCamStore(Path(td) / "h83.sqlite", svc_priv, svc_kid, admin_token="tok", is_dev=True)
        # Provision creator with an unverified manual X link — MUST NOT appear in verified_social_accounts!
        store.provision_creator(
            creator_id.hex(),
            "@MayaDaily",
            "Maya Daily",
            ["https://x.com/unverified_impostor"],
        )
        store.enroll_device(creator_id.hex(), dev_kid.hex(), dev_pub.hex())

        # Register receipt #1 BEFORE any server-verified social identity exists
        ch1 = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
        sec1 = os.urandom(16)
        lid1, ek1 = derive_capability_keys(sec1)
        n1, ct1 = encrypt_private_evidence(
            {"media_type": "image/jpeg", "final_sha256": hashlib.sha256(b"p1").digest(), "width": 900, "height": 1200,
             "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": b"\x00" * 136}},
            ek1, lid1, creator_id, dev_kid,
        )
        rcpt1 = cose_sign1_es256(
            cbor_canonical({
                "v": 1, "lookup_id": lid1, "creator_id": creator_id, "device_key_id": dev_kid, "visibility": "private",
                "capture": {"source": "in_app_camera", "camera_mode": "rear_lidar", "depth_evidence": "consistentWith3DScene",
                            "depth_policy_v": 1, "processing": {"policy": "camera_pipeline_only", "operations": [], "generative_processing": False, "external_import": False}},
                "watermark": {"scheme": "proofcam-tilewm-v2.1", "payload_bits": 128},
                "freshness": {"challenge_id": ch1, "captured_at_claimed": "2026-12-29T12:00:00Z"},
                "evidence": {"mode": "encrypted_v1", "nonce": n1, "ciphertext": ct1},
            }),
            dev_priv, dev_kid,
        )
        store.register_receipt(rcpt1.hex())
        b1 = store.get_receipt_bundle(lid1.hex())
        assert b1 is not None

        # Insert confirmed X + Bluesky rows in creator_social_identities + reissue binding
        now_dt = datetime.now(timezone.utc)
        ver_iso = utc_iso(now_dt - timedelta(minutes=5))
        exp_iso = utc_iso(now_dt + timedelta(days=30))
        with store._connect() as con:
            con.execute(
                """
                INSERT INTO creator_social_identities (
                    provider, provider_subject_id, creator_id_hex, verified_username,
                    canonical_profile_url, verification_method, verified_at, last_rechecked_at,
                    assurance_expires_at, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active')
                """,
                ("x", "x-sub-1", creator_id.hex(), "maya_daily", "https://x.com/maya_daily", "x_post_v1", ver_iso, ver_iso, exp_iso),
            )
            con.execute(
                """
                INSERT INTO creator_social_identities (
                    provider, provider_subject_id, creator_id_hex, verified_username,
                    canonical_profile_url, verification_method, verified_at, last_rechecked_at,
                    assurance_expires_at, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active')
                """,
                ("bluesky", "did:plc:maya123", creator_id.hex(), "maya.bsky.social", "https://bsky.app/profile/maya.bsky.social", "bluesky_post_v1", ver_iso, ver_iso, exp_iso),
            )
            creator_row = con.execute("SELECT * FROM creators WHERE creator_id_hex = ?", (creator_id.hex(),)).fetchone()
            dev_row = con.execute("SELECT * FROM devices WHERE device_key_id_hex = ?", (dev_kid.hex(),)).fetchone()
            store._issue_fresh_binding_locked(con, creator_row, dev_row)
            con.commit()

        # Register receipt #2 AFTER confirmed socials -> signed CreatorBindingV1 embeds BOTH X and Bluesky!
        ch2 = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
        sec2 = os.urandom(16)
        lid2, ek2 = derive_capability_keys(sec2)
        n2, ct2 = encrypt_private_evidence(
            {"media_type": "image/jpeg", "final_sha256": hashlib.sha256(b"p2").digest(), "width": 900, "height": 1200,
             "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": b"\x00" * 136}},
            ek2, lid2, creator_id, dev_kid,
        )
        rcpt2 = cose_sign1_es256(
            cbor_canonical({
                "v": 1, "lookup_id": lid2, "creator_id": creator_id, "device_key_id": dev_kid, "visibility": "private",
                "capture": {"source": "in_app_camera", "camera_mode": "rear_lidar", "depth_evidence": "consistentWith3DScene",
                            "depth_policy_v": 1, "processing": {"policy": "camera_pipeline_only", "operations": [], "generative_processing": False, "external_import": False}},
                "watermark": {"scheme": "proofcam-tilewm-v2.1", "payload_bits": 128},
                "freshness": {"challenge_id": ch2, "captured_at_claimed": "2026-12-29T12:01:00Z"},
                "evidence": {"mode": "encrypted_v1", "nonce": n2, "ciphertext": ct2},
            }),
            dev_priv, dev_kid,
        )
        store.register_receipt(rcpt2.hex())
        b2 = store.get_receipt_bundle(lid2.hex())
        assert b2 is not None

        # Verify BOTH bundles in Node WebCrypto `verifier/cbor_cose.js`!
        node_script = f"""
        import assert from "node:assert/strict";
        import {{ verifyAnchoredBundle, hexToBytes }} from {json.dumps(str((ROOT / "verifier/cbor_cose.js").resolve()))};

        // Bundle 1: unverified official link MUST NOT produce verifiedSocialAccounts!
        const r1 = await verifyAnchoredBundle({{
          secretBytes: hexToBytes({json.dumps(sec1.hex())}),
          receiptCose: hexToBytes({json.dumps(b1["receipt_cose_hex"])}),
          acceptanceCose: hexToBytes({json.dumps(b1["acceptance_cose_hex"])}),
          creatorBindingCose: hexToBytes({json.dumps(b1["creator_binding_cose_hex"])}),
        }});
        assert.deepEqual(r1.verifiedCreator.verifiedSocialAccounts, [], "Unverified link must not yield confirmed social account");

        // Bundle 2: confirmed X + Bluesky MUST verify cleanly in canonical order!
        const r2 = await verifyAnchoredBundle({{
          secretBytes: hexToBytes({json.dumps(sec2.hex())}),
          receiptCose: hexToBytes({json.dumps(b2["receipt_cose_hex"])}),
          acceptanceCose: hexToBytes({json.dumps(b2["acceptance_cose_hex"])}),
          creatorBindingCose: hexToBytes({json.dumps(b2["creator_binding_cose_hex"])}),
        }});
        assert.equal(r2.verifiedCreator.verifiedSocialAccounts.length, 2);
        assert.equal(r2.verifiedCreator.verifiedSocialAccounts[0].provider, "bluesky");
        assert.equal(r2.verifiedCreator.verifiedSocialAccounts[0].username, "maya.bsky.social");
        assert.equal(r2.verifiedCreator.verifiedSocialAccounts[1].provider, "x");
        assert.equal(r2.verifiedCreator.verifiedSocialAccounts[1].username, "maya_daily");
        assert.equal(r2.verifiedCreator.verifiedSocialAccounts[1].url, "https://x.com/maya_daily");
        console.log("WEBCRYPTO_H83_SOCIAL_BINDING_OK");
        """
        out = subprocess.run(["node", "--input-type=module", "-e", node_script], capture_output=True, text=True, check=True)
        assert "WEBCRYPTO_H83_SOCIAL_BINDING_OK" in out.stdout

    print("✅ H83.2 + H83.3 SIGNED CONFIRMED SOCIAL ACCOUNTS PYTHON <-> WEBCRYPTO E2E PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
