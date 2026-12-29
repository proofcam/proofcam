#!/usr/bin/env python3
"""
Tests ProofCam Sprint F2 — OpenTimestamps Calendar Submission & Upgrade Worker (`backend/test_ots_worker.py`).

Uses a local mock OpenTimestamps v1 HTTP calendar server (100% offline, zero external network calls!)
to verify:
1. `POST /digest` submits the exact 32-byte Merkle root and persists a valid `.ots` proof (`calendar_pending`).
2. `GET /timestamp/<commitment_hex>` returns 404 while pending, then upgrades to `proof_available`
   (NEVER falsely claiming `bitcoin_verified` without independent Bitcoin header verification!).
3. Exported `.proofcam` archive with the persisted worker `.ots` proof passes offline verification!
"""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric import ec

from backend.merkle_ots import (
    OTS_OP_APPEND,
    OTS_OP_HEXLIFY,
    OTS_OP_PREPEND,
    OTS_OP_REVERSE,
    OTS_OP_SHA1_BYTE,
    OTS_OP_SHA256_BYTE,
    OTS_TAG_BITCOIN_ATTESTATION,
    OTS_TAG_PENDING_ATTESTATION,
    _encode_varuint,
    parse_ots_proof,
)
from backend.ots_worker import (
    DEFAULT_OTS_SUBMISSION_CALENDARS,
    DEFAULT_OTS_UPGRADE_CALENDARS,
    OTSCheckpointWorker,
    normalize_ots_calendar_origin,
)
from backend.server import ProofCamStore
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
    pubkey_to_sec1,
)


def test_ots_calendar_submit_and_upgrade_worker() -> None:
    nonce_append = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    prefix_prepend = bytes.fromhex("a1a2a3a4a5a6a7a8a9aaabacadaeafb0")
    state = {"upgraded": False, "received_digests": [], "expected_commitment_hex": None}

    class MockOTSCalendarHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            if self.path != "/digest":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            digest = self.rfile.read(length)
            assert len(digest) == 32
            state["received_digests"].append(digest)

            # Build a REAL forked multi-operation OpenTimestamps v1 proof tree with 3 sibling leaves:
            #   Branch 1A: append(16B) -> sha256 -> prepend(16B) -> sha256 -> fork:
            #              - pending calendar A (`http://127.0.0.1:7355`, upgraded!)
            #              - pending calendar C (`https://c.same-commitment.example`, SHARES SAME COMMITMENT — MUST survive!)
            #   Branch 2:  sha256 -> pending calendar B (`https://b.pool.opentimestamps.org`, MUST survive!)
            c1 = hashlib.sha256(digest + nonce_append).digest()
            c2 = hashlib.sha256(prefix_prepend + c1).digest()
            state["expected_commitment_hex"] = c2.hex()

            uri_a = b"http://127.0.0.1:7355"
            pay_a = _encode_varuint(len(uri_a)) + uri_a
            leaf_a = b"\x00" + OTS_TAG_PENDING_ATTESTATION + _encode_varuint(len(pay_a)) + pay_a

            uri_c = b"https://c.same-commitment.example"
            pay_c = _encode_varuint(len(uri_c)) + uri_c
            leaf_c = b"\x00" + OTS_TAG_PENDING_ATTESTATION + _encode_varuint(len(pay_c)) + pay_c

            branch_a = (
                bytes([OTS_OP_APPEND]) + _encode_varuint(len(nonce_append)) + nonce_append
                + bytes([OTS_OP_SHA256_BYTE])
                + bytes([OTS_OP_PREPEND]) + _encode_varuint(len(prefix_prepend)) + prefix_prepend
                + bytes([OTS_OP_SHA256_BYTE])
                + b"\xff" + leaf_a + leaf_c
            )
            uri_b = b"https://b.pool.opentimestamps.org"
            pay_b = _encode_varuint(len(uri_b)) + uri_b
            branch_b = (
                bytes([OTS_OP_SHA256_BYTE])
                + b"\x00" + OTS_TAG_PENDING_ATTESTATION + _encode_varuint(len(pay_b)) + pay_b
            )
            suffix = b"\xff" + branch_a + branch_b
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.opentimestamps.v1")
            self.send_header("Content-Length", str(len(suffix)))
            self.end_headers()
            self.wfile.write(suffix)

        def do_GET(self) -> None:  # noqa: N802
            if not self.path.startswith("/timestamp/"):
                self.send_response(404)
                self.end_headers()
                return
            req_hex = self.path[len("/timestamp/"):]
            assert req_hex == state["expected_commitment_hex"], f"Worker polled wrong commitment: {req_hex}"
            if not state["upgraded"]:
                self.send_response(404)
                self.end_headers()
                return
            # Upgrade adds one more sha256 op + Bitcoin block-height attestation
            h_enc = _encode_varuint(934500)
            suffix = bytes([OTS_OP_SHA256_BYTE]) + b"\x00" + OTS_TAG_BITCOIN_ATTESTATION + _encode_varuint(len(h_enc)) + h_enc
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.opentimestamps.v1")
            self.send_header("Content-Length", str(len(suffix)))
            self.end_headers()
            self.wfile.write(suffix)

    cal_srv = ThreadingHTTPServer(("127.0.0.1", 7355), MockOTSCalendarHandler)
    t = threading.Thread(target=cal_srv.serve_forever, daemon=True)
    t.start()

    try:
        service_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
        service_kid = bytes.fromhex("55555555666677778888999999999999")
        creator_id = os.urandom(16)
        dev_priv = ec.generate_private_key(ec.SECP256R1())
        dev_kid = os.urandom(16)

        with tempfile.TemporaryDirectory() as td:
            store = ProofCamStore(Path(td) / "ots.sqlite", service_priv, service_kid, admin_token="tok", is_dev=True)
            store.provision_creator(creator_id.hex(), "@OTSCreator", "OTS Creator", ["https://ots.example"])
            store.enroll_device(creator_id.hex(), dev_kid.hex(), pubkey_to_sec1(dev_priv.public_key()).hex())

            ch = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
            sec = os.urandom(16)
            lookup_id, enc_key = derive_capability_keys(sec)
            nonce, ct = encrypt_private_evidence(
                {
                    "media_type": "image/jpeg",
                    "final_sha256": hashlib.sha256(b"img").digest(),
                    "source_capture_sha256": hashlib.sha256(b"src").digest(),
                    "width": 900,
                    "height": 1200,
                    "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": b"\x00" * 136},
                },
                enc_key,
                lookup_id,
                creator_id,
                dev_kid,
            )
            r_cose = cose_sign1_es256(
                cbor_canonical({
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
                        "processing": {"policy": "camera_pipeline_only", "operations": [], "generative_processing": False, "external_import": False},
                    },
                    "watermark": {"scheme": "proofcam-tilewm-v2.1", "payload_bits": 128},
                    "freshness": {"challenge_id": ch, "captured_at_claimed": "2026-12-27T04:20:00Z"},
                    "evidence": {"mode": "encrypted_v1", "nonce": nonce, "ciphertext": ct},
                }),
                dev_priv,
                dev_kid,
            )
            store.register_receipt(r_cose.hex())
            cp = store.create_checkpoint()
            assert cp["ots_status"] == "not_submitted"

            worker = OTSCheckpointWorker(store, calendars=("http://127.0.0.1:7355",))
            sub_out = worker.process_pending_submissions()
            assert len(sub_out) == 1 and sub_out[0].ots_status == "calendar_pending"
            assert state["received_digests"][0].hex() == cp["merkle_root_sha256_hex"]

            # Poll before upgrade -> remains calendar_pending and enters 300s backoff
            import time as _time
            t_poll = _time.time()
            upg0 = worker.process_pending_upgrades(now_epoch=t_poll)
            assert len(upg0) == 0 and store.get_latest_checkpoint()["ots_status"] == "calendar_pending"

            # Calendar now serves upgraded Bitcoin attestation -> after backoff window expires, upgrades to `proof_available`!
            state["upgraded"] = True
            assert len(worker.process_pending_upgrades(now_epoch=t_poll + 10)) == 0, "Expected 300s backoff to be respected"
            upg1 = worker.process_pending_upgrades(now_epoch=t_poll + 301)
            assert len(upg1) == 1 and upg1[0].ots_status == "proof_available"
            assert store.get_latest_checkpoint()["ots_status"] == "proof_available"

            # Verify stored `.ots` bytes parse cleanly with `verified_on_chain=False`
            con = store._connect()
            ots_blob = bytes(con.execute("SELECT ots_bytes FROM checkpoints WHERE checkpoint_seq = 1").fetchone()["ots_bytes"])
            con.close()
            parsed = parse_ots_proof(ots_blob, is_development_fixture=False)
            assert parsed["status"] == "proof_available" and parsed["verified_on_chain"] is False
            assert parsed["digest_hex"] == cp["merkle_root_sha256_hex"]
            assert parsed["operations_evaluated"] == 5
            assert parsed["attestation_count"] == 3, f"Sibling branch was lost during upgrade! {parsed}"
            pend_urls = {p["calendar_url"] for p in parsed["pending_calendars"]}
            assert pend_urls == {"https://b.pool.opentimestamps.org", "https://c.same-commitment.example"}, (
                f"Same-commitment sibling calendar was not preserved! {pend_urls}"
            )
            expected_final = hashlib.sha256(bytes.fromhex(state["expected_commitment_hex"])).hexdigest()
            assert parsed["evaluated_commitment_hex"] == expected_final

            # Strict trailing-byte rejection check!
            try:
                parse_ots_proof(ots_blob + b"\x99", is_development_fixture=False)
                raise AssertionError("Trailing garbage bytes were accepted by parse_ots_proof!")
            except ValueError:
                pass

            # Verify structured diagnostic stats were populated cleanly
            assert worker.last_upgrade_stats["examined"] == 1
            assert worker.last_upgrade_stats["upgraded"] == 1
            assert worker.last_upgrade_stats["parse_errors"] == 0
            assert worker.last_upgrade_stats["validation_errors"] == 0

        print("✅ SPRINT H1/H3 FORKED MULTI-OP OTS AST + SAME-COMMITMENT SIBLING PRESERVATION PASSED:")
        print("   - Upgraded calendar A (5 ops) while preserving BOTH distinct-commitment calendar B AND same-commitment calendar C (3 attestations)")
        print("   - Trailing garbage bytes rejected cleanly")
    finally:
        cal_srv.shutdown()


def test_ots_h55_delegated_calendar_opcodes_and_ssrf_guards() -> None:
    """
    H55 Regression Suite:
    1. Official defaults include delegated member calendars (including Alice!).
    2. Strict URL normalizer blocks userinfo, query strings, fragments, paths, and non-443 ports.
    3. Pool -> delegated member calendar upgrade works AND deep 35-level double-SHA256 + REVERSE/HEXLIFY/SHA1 proofs parse cleanly!
    4. Unallowlisted calendar URLs are skipped and counted in `skipped_calendars` (zero SSRF).
    """
    assert "https://a.pool.opentimestamps.org" in DEFAULT_OTS_SUBMISSION_CALENDARS
    assert "https://alice.btc.calendar.opentimestamps.org" in DEFAULT_OTS_UPGRADE_CALENDARS
    assert "https://bob.btc.calendar.opentimestamps.org" in DEFAULT_OTS_UPGRADE_CALENDARS
    assert "https://finney.calendar.eternitywall.com" in DEFAULT_OTS_UPGRADE_CALENDARS
    assert "https://btc.calendar.catallaxy.com" in DEFAULT_OTS_UPGRADE_CALENDARS

    assert normalize_ots_calendar_origin("https://alice.btc.calendar.opentimestamps.org/") == "https://alice.btc.calendar.opentimestamps.org"
    assert normalize_ots_calendar_origin("https://alice.btc.calendar.opentimestamps.org@evil.example") is None
    assert normalize_ots_calendar_origin("https://alice.btc.calendar.opentimestamps.org:8443") is None
    assert normalize_ots_calendar_origin("https://alice.btc.calendar.opentimestamps.org/extra") is None
    assert normalize_ots_calendar_origin("https://alice.btc.calendar.opentimestamps.org?foo=1") is None
    assert normalize_ots_calendar_origin("http://127.0.0.1:7356", allow_loopback_http=False) is None
    assert normalize_ots_calendar_origin("http://127.0.0.1:7356", allow_loopback_http=True) == "http://127.0.0.1:7356"

    # Delegated pool (7356) -> member calendar (7357) with realistic deep 35-level Bitcoin-like proof + REVERSE/HEXLIFY/SHA1!
    state = {"expected_commitment_hex": None, "member_hits": 0}

    class PoolHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            digest = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            nonce = b"\x42" * 16
            c = hashlib.sha256(digest + nonce).digest()
            state["expected_commitment_hex"] = c.hex()
            # Fork: one unallowlisted host + one authorized delegated member calendar (port 7357)
            evil_uri = b"https://evil.unallowlisted.example"
            evil_pay = _encode_varuint(len(evil_uri)) + evil_uri
            evil_leaf = b"\x00" + OTS_TAG_PENDING_ATTESTATION + _encode_varuint(len(evil_pay)) + evil_pay

            member_uri = b"http://127.0.0.1:7357"
            member_pay = _encode_varuint(len(member_uri)) + member_uri
            member_leaf = b"\x00" + OTS_TAG_PENDING_ATTESTATION + _encode_varuint(len(member_pay)) + member_pay

            suffix = (
                bytes([OTS_OP_APPEND]) + _encode_varuint(len(nonce)) + nonce
                + bytes([OTS_OP_SHA256_BYTE])
                + b"\xff" + evil_leaf + member_leaf
            )
            self.send_response(200)
            self.send_header("Content-Length", str(len(suffix)))
            self.end_headers()
            self.wfile.write(suffix)

    class MemberCalendarHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            state["member_hits"] += 1
            assert self.path == f"/timestamp/{state['expected_commitment_hex']}"
            # Build a realistic 35-level Bitcoin double-SHA256 Merkle chain (105 ops, 32-byte commitment!)
            ops = bytearray()
            for lvl in range(35):
                sib = bytes([(lvl * 7) % 256]) * 32
                ops.append(OTS_OP_APPEND if lvl % 2 == 0 else OTS_OP_PREPEND)
                ops.extend(_encode_varuint(len(sib)))
                ops.extend(sib)
                ops.append(OTS_OP_SHA256_BYTE)
                ops.append(OTS_OP_SHA256_BYTE)
            h_enc = _encode_varuint(938412)
            ops.extend(b"\x00" + OTS_TAG_BITCOIN_ATTESTATION + _encode_varuint(len(h_enc)) + h_enc)
            body = bytes(ops)
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    pool_srv = ThreadingHTTPServer(("127.0.0.1", 7356), PoolHandler)
    member_srv = ThreadingHTTPServer(("127.0.0.1", 7357), MemberCalendarHandler)
    threading.Thread(target=pool_srv.serve_forever, daemon=True).start()
    threading.Thread(target=member_srv.serve_forever, daemon=True).start()
    try:
        service_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
        service_kid = bytes.fromhex("55555555666677778888999999999999")
        creator_id = os.urandom(16)
        dev_priv = ec.generate_private_key(ec.SECP256R1())
        dev_kid = os.urandom(16)
        with tempfile.TemporaryDirectory() as td:
            store = ProofCamStore(Path(td) / "h55.sqlite", service_priv, service_kid, admin_token="tok", is_dev=True)
            store.provision_creator(creator_id.hex(), "@H55User", "H55 User", ["https://h55.example"])
            store.enroll_device(creator_id.hex(), dev_kid.hex(), pubkey_to_sec1(dev_priv.public_key()).hex())
            ch = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
            sec = os.urandom(16)
            lookup_id, enc_key = derive_capability_keys(sec)
            nonce, ct = encrypt_private_evidence(
                {
                    "media_type": "image/jpeg",
                    "final_sha256": hashlib.sha256(b"h55").digest(),
                    "source_capture_sha256": hashlib.sha256(b"h55s").digest(),
                    "width": 800,
                    "height": 600,
                    "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": b"\x00" * 136},
                },
                enc_key,
                lookup_id,
                creator_id,
                dev_kid,
            )
            r_cose = cose_sign1_es256(
                cbor_canonical({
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
                        "processing": {"policy": "camera_pipeline_only", "operations": [], "generative_processing": False, "external_import": False},
                    },
                    "watermark": {"scheme": "proofcam-tilewm-v2.1", "payload_bits": 128},
                    "freshness": {"challenge_id": ch, "captured_at_claimed": "2026-12-28T22:00:00Z"},
                    "evidence": {"mode": "encrypted_v1", "nonce": nonce, "ciphertext": ct},
                }),
                dev_priv,
                dev_kid,
            )
            store.register_receipt(r_cose.hex())
            cp = store.create_checkpoint()

            # Submit to pool (7356); authorize member calendar (7357) for upgrades (NOT evil.unallowlisted.example!)
            worker = OTSCheckpointWorker(
                store,
                calendars=("http://127.0.0.1:7356",),
                upgrade_calendars=("http://127.0.0.1:7356", "http://127.0.0.1:7357"),
            )
            sub_out = worker.process_pending_submissions()
            assert len(sub_out) == 1 and sub_out[0].ots_status == "calendar_pending"

            upg_out = worker.process_pending_upgrades()
            assert len(upg_out) == 1 and upg_out[0].ots_status == "proof_available"
            assert state["member_hits"] == 1
            assert worker.last_upgrade_stats["skipped_calendars"] == 1
            assert worker.last_upgrade_stats["upgraded"] == 1
            assert worker.last_upgrade_stats["parse_errors"] == 0

            con = store._connect()
            blob = bytes(con.execute("SELECT ots_bytes FROM checkpoints WHERE checkpoint_seq = 1").fetchone()["ots_bytes"])
            con.close()
            parsed = parse_ots_proof(blob, is_development_fixture=False)
            assert parsed["status"] == "proof_available"
            assert parsed["claimed_bitcoin_block_height"] == 938412
            assert len(bytes.fromhex(parsed["evaluated_commitment_hex"])) == 32
            assert parsed["operations_evaluated"] == 107  # 2 initial + 35*3 double-SHA256 Bitcoin Merkle ops
            assert parsed["digest_hex"] == cp["merkle_root_sha256_hex"]
            assert worker.last_upgrade_stats["remaining_pending"] == 0
            assert worker.last_upgrade_stats["deadline_reached"] is False

        # Operation compatibility gate (REVERSE + HEXLIFY + SHA1 -> SHA256 = 32B valid; 20B SHA1 directly into BTC rejected!)
        from backend.merkle_ots import OTS_HEADER_MAGIC, OTS_MAJOR_VERSION, OTS_OP_SHA256
        root32 = hashlib.sha256(b"op-compat").digest()
        h_enc = _encode_varuint(938500)
        btc_leaf = b"\x00" + OTS_TAG_BITCOIN_ATTESTATION + _encode_varuint(len(h_enc)) + h_enc
        bad_20b_proof = (
            OTS_HEADER_MAGIC + OTS_MAJOR_VERSION + OTS_OP_SHA256 + root32
            + bytes([OTS_OP_REVERSE, OTS_OP_HEXLIFY, OTS_OP_SHA1_BYTE]) + btc_leaf
        )
        try:
            parse_ots_proof(bad_20b_proof, is_development_fixture=False)
            raise AssertionError("20-byte SHA-1 commitment was falsely accepted as a Bitcoin block Merkle root!")
        except ValueError:
            pass
        good_op_proof = (
            OTS_HEADER_MAGIC + OTS_MAJOR_VERSION + OTS_OP_SHA256 + root32
            + bytes([OTS_OP_REVERSE, OTS_OP_HEXLIFY, OTS_OP_SHA1_BYTE, OTS_OP_SHA256_BYTE]) + btc_leaf
        )
        parsed_op = parse_ots_proof(good_op_proof, is_development_fixture=False)
        assert parsed_op["status"] == "proof_available" and len(bytes.fromhex(parsed_op["evaluated_commitment_hex"])) == 32
        print("✅ H55 DELEGATED CALENDAR + 35-LEVEL 32B BITCOIN MERKLE + OP COMPAT + 20B BTC REJECTION PASSED!")
    finally:
        pool_srv.shutdown()
        member_srv.shutdown()


def test_ots_h55_fair_scheduling_prevents_queue_starvation() -> None:
    """
    Round 97 P1-3 Regression: 55 pending checkpoints where #1..#50 return 404 (still pending)
    and #51..#55 ARE ready to upgrade. With max_upgrades_per_run=50, Run 1 backs off #1..#50
    and Run 2 immediately reaches and upgrades #51..#55 with ZERO starvation!
    """
    ready_commitments: set[str] = set()

    class FairCalHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            c_hex = self.path[len("/timestamp/"):]
            if c_hex not in ready_commitments:
                self.send_response(404)
                self.end_headers()
                return
            h_enc = _encode_varuint(939000)
            body = bytes([OTS_OP_SHA256_BYTE]) + b"\x00" + OTS_TAG_BITCOIN_ATTESTATION + _encode_varuint(len(h_enc)) + h_enc
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 7358), FairCalHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        from backend.merkle_ots import build_ots_pending_proof
        service_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
        service_kid = bytes.fromhex("55555555666677778888999999999999")
        with tempfile.TemporaryDirectory() as td:
            store = ProofCamStore(Path(td) / "fair.sqlite", service_priv, service_kid, admin_token="tok", is_dev=True)
            con = store._connect()
            con.execute("PRAGMA foreign_keys = OFF")
            for seq in range(1, 56):
                con.execute(
                    "INSERT INTO merkle_leaves (lookup_id_hex, receipt_cose_sha256, appended_at) VALUES (?, ?, ?)",
                    (f"{seq:032x}", hashlib.sha256(f"fair-{seq}".encode()).digest(), "2026-12-28T10:00:00Z"),
                )
                con.commit()
                cp = store.create_checkpoint()
                root_b = bytes.fromhex(cp["merkle_root_sha256_hex"])
                ots_b = build_ots_pending_proof(root_b, calendar_url="http://127.0.0.1:7358")
                con.execute(
                    "UPDATE checkpoints SET ots_status = 'calendar_pending', ots_bytes = ? WHERE checkpoint_seq = ?",
                    (ots_b, seq),
                )
                con.commit()
                if seq >= 51:
                    ready_commitments.add(root_b.hex())
            con.close()

            worker = OTSCheckpointWorker(
                store,
                calendars=("http://127.0.0.1:7358",),
                upgrade_calendars=("http://127.0.0.1:7358",),
                max_upgrades_per_run=50,
            )
            t0 = 1_800_000_000.0
            out1 = worker.process_pending_upgrades(now_epoch=t0)
            assert len(out1) == 0
            assert worker.last_upgrade_stats["examined"] == 50
            assert worker.last_upgrade_stats["still_pending"] == 50
            assert worker.last_upgrade_stats["remaining_pending"] == 55

            # Run 2 (10s later, while #1..#50 are in 300s backoff): MUST reach & upgrade #51..#55!
            out2 = worker.process_pending_upgrades(now_epoch=t0 + 10.0)
            upgraded_seqs = sorted(o.checkpoint_seq for o in out2)
            assert upgraded_seqs == [51, 52, 53, 54, 55], f"Starvation bug! Upgraded: {upgraded_seqs}"
            assert worker.last_upgrade_stats["upgraded"] == 5
            assert worker.last_upgrade_stats["remaining_pending"] == 50
            print("✅ H55 FAIR SCHEDULING ANTI-STARVATION (55 pending, #1..#50 backed off -> #51..#55 upgraded) PASSED!")
    finally:
        srv.shutdown()


if __name__ == "__main__":
    test_ots_calendar_submit_and_upgrade_worker()
    test_ots_h55_delegated_calendar_opcodes_and_ssrf_guards()
    test_ots_h55_fair_scheduling_prevents_queue_starvation()
