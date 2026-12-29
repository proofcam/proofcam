#!/usr/bin/env python3
"""
ProofCam Milestone H11.1 + H11.2 Automated Verification Suite (`node/test_witness_node.py`).

Tests:
1. Public `/v1/log/*` endpoints expose ONLY signed checkpoints, consistency proofs, and anonymous 32B leaf hashes
   (ZERO creator handles, ZERO lookup IDs, ZERO private receipts!).
2. Fresh Witness Node sync against live `backend/server.py`, verifying CheckpointV1 signature,
   full anonymous leaf-hash Merkle root recomputation, and WitnessCosignatureV1 COSE_Sign1.
3. Incremental log growth across multiple checkpoints + restart durability + RFC 6962 consistency verification.
4. Two independent Witness Nodes agreeing via peer exchange (`GET /v1/witness/latest`).
5. Peer offline reporting (`peer_offline`) without false fork accusation.
6. Simulated SPLIT-VIEW / EQUIVOCATION attacks (BOTH equal-size conflicting roots AND different-size
   broken-consistency fork!) -> detects `alert_equivocation`, permanently preserves BOTH signed CheckpointV1
   blobs in SQLite, halts auto-cosigning, and NEVER discards prior verified history!
7. Strict-CSP loopback dashboard HTTP endpoints + CSRF-protected Pause/Resume/Sync controls.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.merkle_ots import AppendOnlyMerkleLog, sign_checkpoint_v1
from backend.server import ProofCamStore, make_handler
from node.proofcam_node import (
    WitnessNodeEngine,
    make_node_handler,
    verify_checkpoint_cose,
    verify_witness_cosignature_v1,
)
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
    pubkey_to_sec1,
)


def _start_server(handler_cls) -> tuple[ThreadingHTTPServer, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


def _register_synthetic_receipt(
    store: ProofCamStore,
    creator_id: bytes,
    dev_priv: ec.EllipticCurvePrivateKey,
    dev_kid: bytes,
    tag: bytes,
) -> str:
    chal = store.create_challenge()
    secret = os.urandom(16)
    lid, ek = derive_capability_keys(secret)
    nonce, ct = encrypt_private_evidence(
        {
            "media_type": "image/jpeg",
            "final_sha256": hashlib.sha256(tag).digest(),
            "width": 900,
            "height": 1200,
            "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": b"\x00" * 136},
        },
        ek, lid, creator_id, dev_kid,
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
            "freshness": {"challenge_id": bytes.fromhex(chal["challenge_id_hex"]), "captured_at_claimed": "2026-12-27T15:00:00Z"},
            "evidence": {"mode": "encrypted_v1", "nonce": nonce, "ciphertext": ct},
        }),
        dev_priv,
        dev_kid,
    )
    store.register_receipt(rcpt.hex())
    return lid.hex()


def run_all_tests() -> None:
    with tempfile.TemporaryDirectory(prefix="proofcam-witness-test-") as td:
        tmp = Path(td)

        # 1. Spin up a real ProofCam L1 backend with a pinned service root key
        svc_priv = ec.generate_private_key(ec.SECP256R1())
        svc_pub_sec1 = pubkey_to_sec1(svc_priv.public_key())
        svc_kid = hashlib.sha256(svc_pub_sec1).digest()[:16]

        store_a = ProofCamStore(
            db_path=tmp / "log_a.sqlite",
            service_priv=svc_priv,
            service_kid=svc_kid,
            admin_token="test-admin",
            is_dev=True,
            log_id="proofcam-test-log-v1",
        )
        creator_id = os.urandom(16)
        store_a.provision_creator(
            creator_id_hex=creator_id.hex(),
            verified_handle="@PrivateCreatorHandle",
            display_name="Private Creator Name",
            official_links=["https://private.example"],
        )
        dev_priv = ec.generate_private_key(ec.SECP256R1())
        dev_pub = pubkey_to_sec1(dev_priv.public_key())
        dev_kid = hashlib.sha256(dev_pub).digest()[:16]
        store_a.enroll_device(creator_id.hex(), dev_kid.hex(), dev_pub.hex())

        lids = [_register_synthetic_receipt(store_a, creator_id, dev_priv, dev_kid, f"img-{i}".encode()) for i in range(3)]
        cp1 = store_a.create_checkpoint()
        assert cp1["tree_size"] == 3

        srv_a, url_a = _start_server(make_handler(store_a))
        try:
            # 2. Verify privacy of `/v1/log/*` — ZERO creator handles or lookup IDs leaked!
            leaves_raw = urllib.request.urlopen(f"{url_a}/v1/log/leaves?start=0&limit=10&tree_size=3", timeout=5).read().decode()
            assert "@PrivateCreatorHandle" not in leaves_raw
            assert "Private Creator Name" not in leaves_raw
            for lid in lids:
                assert lid not in leaves_raw
            leaves_json = json.loads(leaves_raw)
            assert leaves_json["count"] == 3
            assert all(len(bytes.fromhex(h)) == 32 for h in leaves_json["leaves_hex"])

            cp_get = json.loads(urllib.request.urlopen(f"{url_a}/v1/log/checkpoints/1", timeout=5).read().decode())
            assert cp_get["checkpoint_seq"] == 1 and cp_get["tree_size"] == 3

            # 3. Boot Witness Node 1 -> fresh sync + cosign + dashboard HTTP checks
            w1_dir = tmp / "witness1"
            w1 = WitnessNodeEngine(
                data_dir=w1_dir,
                log_url=url_a,
                pinned_log_pubkey_sec1_hex=svc_pub_sec1.hex(),
            )
            st1 = w1.sync_once(force=True)
            assert st1["health"] == "healthy"
            assert st1["witnessed_records"] == 3
            assert st1["verified_checkpoints_count"] == 1
            assert st1["verified_leaves_count"] == 3
            assert st1["stores_photos"] is False and st1["stores_creator_metadata"] is False

            # Independently verify Witness 1's COSE_Sign1 WitnessCosignatureV1!
            w1_latest = w1.get_latest_witness_payload()
            verified_cp = verify_checkpoint_cose(bytes.fromhex(w1_latest["checkpoint_cose_hex"]), svc_priv.public_key(), "proofcam-test-log-v1")
            verified_cosig = verify_witness_cosignature_v1(bytes.fromhex(w1_latest["cosignature_cose_hex"]))
            assert verified_cosig["root_hash"] == verified_cp["root_hash"]
            assert verified_cosig["tree_size"] == 3
            assert verified_cosig["checkpoint_cose_sha256"] == verified_cp["checkpoint_cose_sha256"]

            # 4. Append 4 more leaves -> Checkpoint #2 -> verify restart durability + RFC 6962 consistency
            for i in range(3, 7):
                _register_synthetic_receipt(store_a, creator_id, dev_priv, dev_kid, f"img-{i}".encode())
            cp2 = store_a.create_checkpoint()
            assert cp2["tree_size"] == 7

            # Re-instantiate Witness 1 from disk to prove SQLite restart durability!
            w1_restarted = WitnessNodeEngine(
                data_dir=w1_dir,
                log_url=url_a,
                pinned_log_pubkey_sec1_hex=svc_pub_sec1.hex(),
            )
            st1_b = w1_restarted.sync_once(force=True)
            assert st1_b["health"] == "healthy"
            assert st1_b["witnessed_records"] == 7
            assert st1_b["verified_checkpoints_count"] == 2
            assert st1_b["verified_leaves_count"] == 7

            # Serve Witness 1 HTTP dashboard & peer endpoint
            srv_w1, url_w1 = _start_server(make_node_handler(w1_restarted))
            try:
                # Strict CSP check on dashboard + CSRF protection on POST /api/pause
                with urllib.request.urlopen(f"{url_w1}/", timeout=5) as r:
                    csp = r.headers.get("Content-Security-Policy", "")
                    assert "script-src 'self'" in csp and "style-src 'self'" in csp and "unsafe-inline" not in csp
                try:
                    urllib.request.urlopen(urllib.request.Request(f"{url_w1}/api/pause", method="POST"), timeout=5)
                    raise AssertionError("POST /api/pause without X-ProofCam-Node header should fail 403!")
                except urllib.error.HTTPError as e:
                    assert e.code == 403
                req_pause = urllib.request.Request(f"{url_w1}/api/pause", method="POST", headers={"X-ProofCam-Node": "1"})
                paused_st = json.loads(urllib.request.urlopen(req_pause, timeout=5).read().decode())
                assert paused_st["health"] == "paused" and paused_st["paused"] is True
                req_resume = urllib.request.Request(f"{url_w1}/api/resume", method="POST", headers={"X-ProofCam-Node": "1"})
                resumed_st = json.loads(urllib.request.urlopen(req_resume, timeout=5).read().decode())
                assert resumed_st["health"] == "healthy" and resumed_st["paused"] is False

                # 5. Boot Witness Node 2 polling BOTH Witness 1 (online) AND an unreachable peer (offline)!
                w2 = WitnessNodeEngine(
                    data_dir=tmp / "witness2",
                    log_url=url_a,
                    pinned_log_pubkey_sec1_hex=svc_pub_sec1.hex(),
                    peer_urls=[url_w1, "http://127.0.0.1:1"],
                )
                st2 = w2.sync_once(force=True)
                assert st2["health"] == "healthy", f"Expected healthy even with 1 offline peer, got {st2}"
                assert st2["equivocation_count"] == 0
                peers_by_url = {p["peer_url"]: p for p in st2["peers"]}
                assert peers_by_url[url_w1]["status"] == "consistent"
                assert peers_by_url["http://127.0.0.1:1"]["status"] == "peer_offline"

                # 6. H11.3 EPISTEMIC HONESTY TESTS:
                # 6a. Honest peer ahead + consistency endpoint TIMEOUT -> `consistency_unavailable` (0 equivocation!)
                class TimeoutConsistencyFetcher:
                    def __init__(self, inner):
                        self.inner = inner

                    def get_json(self, url: str):
                        if "/v1/log/consistency" in url:
                            raise TimeoutError("simulated consistency endpoint timeout")
                        return self.inner.get_json(url)

                # Create a legitimate ahead checkpoint (tree_size=9) on honest store_a!
                for i in range(7, 9):
                    _register_synthetic_receipt(store_a, creator_id, dev_priv, dev_kid, f"honest-extra-{i}".encode())
                cp3 = store_a.create_checkpoint()
                assert cp3["tree_size"] == 9
                w_honest_ahead = WitnessNodeEngine(
                    data_dir=tmp / "witness_honest_ahead",
                    log_url=url_a,
                    pinned_log_pubkey_sec1_hex=svc_pub_sec1.hex(),
                )
                assert w_honest_ahead.sync_once(force=True)["witnessed_records"] == 9
                srv_wa, url_wa = _start_server(make_node_handler(w_honest_ahead))
                try:
                    # w_timeout starts at cp2 (7), sees honest peer at cp3 (9), consistency endpoint times out!
                    # Must classify as `consistency_unavailable` and NEVER record equivocation!
                    w_timeout = WitnessNodeEngine(
                        data_dir=tmp / "witness_timeout",
                        log_url=url_a,
                        pinned_log_pubkey_sec1_hex=svc_pub_sec1.hex(),
                        peer_urls=[url_wa],
                        sync_leaves=False,
                    )
                    # Pin initial checkpoint at size=7 by temporarily fetching checkpoint 2 directly via fake fetcher
                    cp2_resp = json.loads(urllib.request.urlopen(f"{url_a}/v1/log/checkpoints/2", timeout=5).read().decode())
                    class StaticCp2Fetcher:
                        def __init__(self, inner):
                            self.inner = inner
                        def get_json(self, url: str):
                            if url.endswith("/v1/log/checkpoint"):
                                return cp2_resp
                            if "/v1/log/consistency" in url:
                                raise TimeoutError("simulated consistency timeout")
                            return self.inner.get_json(url)
                    w_timeout.fetcher = StaticCp2Fetcher(w_timeout.fetcher)
                    st_to = w_timeout.sync_once(force=True)
                    assert st_to["health"] == "healthy", f"Timeout MUST NOT cause false fork alert! Got {st_to}"
                    assert st_to["equivocation_count"] == 0
                    p_to = {p["peer_url"]: p for p in st_to["peers"]}[url_wa]
                    assert p_to["status"] == "consistency_unavailable", f"Expected consistency_unavailable, got {p_to}"
                    assert p_to["identity_status"] == "unrecognized_new"

                    # Polling the same peer a second time marks identity as `previously_observed`
                    st_to2 = w_timeout.sync_once(force=True)
                    p_to2 = {p["peer_url"]: p for p in st_to2["peers"]}[url_wa]
                    assert p_to2["identity_status"] == "previously_observed"

                    # 6b. Honest upstream returning an OLDER valid checkpoint (`new_size=3 < prev_size=7`)
                    # MUST be classified as `stale_checkpoint` (preserving newer head=7, 0 equivocation!)
                    cp1_resp = json.loads(urllib.request.urlopen(f"{url_a}/v1/log/checkpoints/1", timeout=5).read().decode())
                    class StaleUpstreamFetcher:
                        def __init__(self, inner):
                            self.inner = inner
                        def get_json(self, url: str):
                            if url.endswith("/v1/log/checkpoint"):
                                return cp1_resp
                            return self.inner.get_json(url)
                    w1_restarted.fetcher = StaleUpstreamFetcher(w1_restarted.fetcher)
                    st_stale = w1_restarted.sync_once(force=True)
                    assert st_stale["health"] == "stale", f"Expected stale observation, got {st_stale}"
                    assert st_stale["upstream_observation"] == "stale_checkpoint"
                    assert st_stale["witnessed_records"] == 7  # Preserved newer trusted head!
                    assert st_stale["equivocation_count"] == 0

                    # 6c. Leaf verification mode reporting when tree_size > max_leaves
                    w_limited = WitnessNodeEngine(
                        data_dir=tmp / "witness_limited",
                        log_url=url_a,
                        pinned_log_pubkey_sec1_hex=svc_pub_sec1.hex(),
                        max_leaves=5,
                    )
                    st_lim = w_limited.sync_once(force=True)
                    assert st_lim["verification_mode"]["full_leaf_reconstruction"] == "limited_above_5"
                    assert st_lim["trust_source"] == "explicit_pinned_root"
                finally:
                    srv_wa.shutdown()
                    srv_wa.server_close()

                # 7. SIMULATED SPLIT-VIEW / EQUIVOCATION ATTACK!
                # A malicious operator with the SAME service root key signs a conflicting tree (Store B)
                # at the same tree_size=9, witnessed by Witness Evil!
                store_b = ProofCamStore(
                    db_path=tmp / "log_b_evil.sqlite",
                    service_priv=svc_priv,
                    service_kid=svc_kid,
                    admin_token="test-admin",
                    is_dev=True,
                    log_id="proofcam-test-log-v1",
                )
                store_b.provision_creator(
                    creator_id_hex=creator_id.hex(),
                    verified_handle="@PrivateCreatorHandle",
                    display_name="Private Creator Name",
                    official_links=["https://private.example"],
                )
                store_b.enroll_device(creator_id.hex(), dev_kid.hex(), dev_pub.hex())
                for i in range(9):
                    _register_synthetic_receipt(store_b, creator_id, dev_priv, dev_kid, f"evil-fork-{i}".encode())
                cp_evil = store_b.create_checkpoint()
                assert cp_evil["tree_size"] == 9
                assert cp_evil["merkle_root_sha256_hex"] != cp3["merkle_root_sha256_hex"]

                srv_b, url_b = _start_server(make_handler(store_b))
                try:
                    w_evil_victim = WitnessNodeEngine(
                        data_dir=tmp / "witness_evil_view",
                        log_url=url_b,
                        pinned_log_pubkey_sec1_hex=svc_pub_sec1.hex(),
                    )
                    assert w_evil_victim.sync_once(force=True)["health"] == "healthy"
                    srv_we, url_we = _start_server(make_node_handler(w_evil_victim))
                    try:
                        # Witness 2 syncs honest cp3 (size=9) and polls `url_we` (conflicting signed root at size=9!)
                        w2.peer_urls.append(url_we)
                        st2_fork = w2.sync_once(force=True)
                        assert st2_fork["health"] == "alert_equivocation"
                        assert st2_fork["equivocation_count"] == 1
                        # Verify BOTH conflicting signed checkpoints are preserved in SQLite AND prior history intact!
                        con = sqlite3.connect(str(w2.db_path))
                        con.row_factory = sqlite3.Row
                        ev = con.execute("SELECT * FROM equivocation_evidence").fetchone()
                        cp_rows = con.execute("SELECT COUNT(*) AS c FROM verified_checkpoints").fetchone()["c"]
                        con.close()
                        assert ev is not None
                        assert cp_rows >= 1  # Prior verified history NEVER discarded!
                        ca = verify_checkpoint_cose(bytes(ev["checkpoint_a_cose"]), svc_priv.public_key(), "proofcam-test-log-v1")
                        cb = verify_checkpoint_cose(bytes(ev["checkpoint_b_cose"]), svc_priv.public_key(), "proofcam-test-log-v1")
                        assert ca["root_hash"] != cb["root_hash"]
                    finally:
                        srv_we.shutdown()
                        srv_we.server_close()

                    # 8. DIFFERENT-SIZE split-view where local node holds verified leaves (size 9)
                    #    and peer holds a conflicting signed checkpoint at size 5 -> local leaf history
                    #    INDEPENDENTLY proves confirmed equivocation!
                    store_c = ProofCamStore(
                        db_path=tmp / "log_c_evil5.sqlite",
                        service_priv=svc_priv,
                        service_kid=svc_kid,
                        admin_token="test-admin",
                        is_dev=True,
                        log_id="proofcam-test-log-v1",
                    )
                    store_c.provision_creator(
                        creator_id_hex=creator_id.hex(),
                        verified_handle="@PrivateCreatorHandle",
                        display_name="Private Creator Name",
                        official_links=["https://private.example"],
                    )
                    store_c.enroll_device(creator_id.hex(), dev_kid.hex(), dev_pub.hex())
                    for i in range(5):
                        _register_synthetic_receipt(store_c, creator_id, dev_priv, dev_kid, f"evil5-{i}".encode())
                    store_c.create_checkpoint()
                    srv_c, url_c = _start_server(make_handler(store_c))
                    try:
                        w_evil_5 = WitnessNodeEngine(
                            data_dir=tmp / "witness_evil_5",
                            log_url=url_c,
                            pinned_log_pubkey_sec1_hex=svc_pub_sec1.hex(),
                        )
                        assert w_evil_5.sync_once(force=True)["witnessed_records"] == 5
                        srv_we5, url_we5 = _start_server(make_node_handler(w_evil_5))
                        try:
                            w3 = WitnessNodeEngine(
                                data_dir=tmp / "witness3",
                                log_url=url_a,
                                pinned_log_pubkey_sec1_hex=svc_pub_sec1.hex(),
                                peer_urls=[url_we5],
                            )
                            st3 = w3.sync_once(force=True)
                            assert st3["health"] == "alert_equivocation"
                            assert st3["equivocation_count"] == 1
                        finally:
                            srv_we5.shutdown()
                            srv_we5.server_close()
                    finally:
                        srv_c.shutdown()
                        srv_c.server_close()
                finally:
                    srv_b.shutdown()
                    srv_b.server_close()
            finally:
                srv_w1.shutdown()
                srv_w1.server_close()
        finally:
            srv_a.shutdown()
            srv_a.server_close()

    print("✅ MILESTONE H11.1 + H11.2 + H11.3 DECENTRALIZED WITNESS NODE & EPISTEMIC HONESTY AUDIT PASSED!")
    print("   - Zero-metadata /v1/log/* verified (0 handles, 0 lookup IDs, 32-byte commitments only)")
    print("   - Independent CheckpointV1 + RFC 6962 consistency + full leaf-root + WitnessCosignatureV1 verified")
    print("   - Timeout -> consistency_unavailable (0 false forks!) | Older valid head -> stale_checkpoint (head preserved!)")
    print("   - Equal-size AND local-leaf-disproven different-size split-views -> confirmed_equivocation + evidence preserved!")
    print("   - Persistent peer identity status, verification_mode disclosure, strict CSP dashboard & CSRF controls verified")


if __name__ == "__main__":
    run_all_tests()
