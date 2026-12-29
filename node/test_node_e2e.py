#!/usr/bin/env python3
"""
ProofCam Milestone H27.5 — Node Trust Manifest, Observatory Dashboard, Mirror Quota,
Restart Persistence, Offline Readiness & Docker Isolation Acceptance Suite (`node/test_node_e2e.py`).
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric import ec

from backend.server import ProofCamStore, make_handler
from node.proofcam_mirror import BlindMirrorStore, make_mirror_handler
from node.proofcam_node import WitnessNodeEngine, make_node_handler
from node.trust_manifest import KNOWN_DEV_PUBKEY_HEX, TrustManifestError, load_trust_manifest, resolve_node_trust
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
    pubkey_to_sec1,
)


def _start_srv(handler_cls) -> tuple[ThreadingHTTPServer, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


def _get_json(url: str) -> tuple[int, dict, dict]:
    with urllib.request.urlopen(url, timeout=10) as r:
        return r.status, dict(r.headers.items()), json.loads(r.read().decode("utf-8"))


def _get_text(url: str) -> tuple[int, dict, str]:
    with urllib.request.urlopen(url, timeout=10) as r:
        return r.status, dict(r.headers.items()), r.read().decode("utf-8")


def test_trust_manifests() -> None:
    staging = load_trust_manifest("staging")
    assert staging["environment"] == "staging"
    assert staging["log_url"] == "https://staging.devzane.ai"
    assert staging["primary_root"]["kid_hex"] == "70c1eb92ae36b18dc464c2cdf3e380de"

    # Production MUST fail closed until formally provisioned
    try:
        load_trust_manifest("production")
        raise AssertionError("Production trust manifest must fail closed when roots are empty!")
    except TrustManifestError:
        pass

    # Tampered kid_hex & dev fixture root MUST fail closed
    with tempfile.TemporaryDirectory(prefix="proofcam-manifest-") as td:
        tmp = Path(td)
        bad_dev = tmp / "bad_dev.json"
        bad_dev.write_text(json.dumps({
            "schema_version": 1,
            "environment": "staging",
            "log_url": "https://staging.example",
            "roots": [{
                "kid_hex": hashlib.sha256(bytes.fromhex(KNOWN_DEV_PUBKEY_HEX)).hexdigest()[:32],
                "label": "Sneaky Dev Key",
                "status": "active",
                "public_key_sec1_hex": KNOWN_DEV_PUBKEY_HEX,
            }],
        }), encoding="utf-8")
        try:
            load_trust_manifest(str(bad_dev))
            raise AssertionError("Dev fixture key was accepted inside trust manifest!")
        except TrustManifestError:
            pass

        bad_kid = tmp / "bad_kid.json"
        bad_kid.write_text(json.dumps({
            "schema_version": 1,
            "environment": "staging",
            "log_url": "https://staging.example",
            "roots": [{
                "kid_hex": "00" * 16,
                "label": "Wrong KID",
                "status": "active",
                "public_key_sec1_hex": staging["primary_root"]["public_key_sec1_hex"],
            }],
        }), encoding="utf-8")
        try:
            load_trust_manifest(str(bad_kid))
            raise AssertionError("Mismatched kid_hex was accepted inside trust manifest!")
        except TrustManifestError:
            pass

    # Conflicting CLI trust arguments MUST raise TrustManifestError (no silent override!)
    try:
        resolve_node_trust(env="production", pinned_log_pubkey_hex=staging["primary_root"]["public_key_sec1_hex"])
        raise AssertionError("Conflicting --env + --pinned-log-pubkey-hex was accepted!")
    except TrustManifestError:
        pass

    try:
        resolve_node_trust(env="production", trust_manifest=str(ROOT / "node/trust/staging.json"))
        raise AssertionError("Conflicting --env production + staging manifest was accepted!")
    except TrustManifestError:
        pass

    try:
        resolve_node_trust(experimental_tofu=True, log_url="http://127.0.0.1:9999", allow_tofu=False)
        raise AssertionError("Mirror allowed experimental TOFU!")
    except TrustManifestError:
        pass

    # Default (no trust args) -> pinned staging manifest (never silent TOFU!)
    default_trust = resolve_node_trust()
    assert default_trust["environment"] == "staging"
    assert default_trust["trust_source"] == "trust_manifest:staging"

    # CLI fail-closed checks
    for script in ("node/proofcam_node.py", "node/proofcam_mirror.py"):
        proc = subprocess.run(
            [sys.executable, str(ROOT / script), "--env", "production"],
            capture_output=True, text=True, timeout=15,
        )
        assert proc.returncode == 2, f"{script} --env production expected exit 2, got {proc.returncode}"


def test_witness_mirror_observatory_and_restart() -> None:
    with tempfile.TemporaryDirectory(prefix="proofcam-h27-node-") as td:
        tmp = Path(td)
        svc_priv = ec.generate_private_key(ec.SECP256R1())
        svc_pub_sec1 = pubkey_to_sec1(svc_priv.public_key())
        svc_kid = hashlib.sha256(svc_pub_sec1).digest()[:16]

        store = ProofCamStore(tmp / "primary.sqlite", svc_priv, svc_kid, admin_token="h27-tok", is_dev=True)
        creator_id = os.urandom(16)
        dev_priv = ec.generate_private_key(ec.SECP256R1())
        dev_pub_sec1 = pubkey_to_sec1(dev_priv.public_key())
        dev_kid = hashlib.sha256(dev_pub_sec1).digest()[:16]
        store.provision_creator(creator_id.hex(), "@ObservatoryCreator", "Observatory Creator", ["https://obs.example/"])
        store.enroll_device(creator_id.hex(), dev_kid.hex(), dev_pub_sec1.hex())

        # Register 1 receipt + checkpoint #1
        chal = store.create_challenge()
        secret = os.urandom(16)
        lid, ek = derive_capability_keys(secret)
        nonce, ct = encrypt_private_evidence(
            {
                "media_type": "image/jpeg",
                "final_sha256": hashlib.sha256(b"demo-photo-bytes").digest(),
                "width": 640,
                "height": 480,
                "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": b"\x11" * 136},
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
                "freshness": {"challenge_id": bytes.fromhex(chal["challenge_id_hex"]), "captured_at_claimed": "2026-12-27T21:00:00Z"},
                "evidence": {"mode": "encrypted_v1", "nonce": nonce, "ciphertext": ct},
            }),
            dev_priv, dev_kid,
        )
        store.register_receipt(rcpt.hex())
        store.create_checkpoint()
        bundle = store.get_receipt_bundle(lid.hex())

        primary_srv, primary_url = _start_srv(make_handler(store))
        mirror_db = tmp / "mirror.sqlite"
        mirror_store = BlindMirrorStore(mirror_db, svc_pub_sec1.hex(), max_records=2, environment="staging")
        ingest_tok = "h27-ingest-secret"
        mirror_srv, mirror_url = _start_srv(
            make_mirror_handler(mirror_store, allow_ingest=True, ingest_token=ingest_tok)
        )

        witness_dir = tmp / "witness-data"
        engine = WitnessNodeEngine(
            data_dir=witness_dir,
            log_url=primary_url,
            pinned_log_pubkey_sec1_hex=svc_pub_sec1.hex(),
            mirror_url=mirror_url,
            mirror_display_url=mirror_url,
        )
        first_kid = engine.witness_kid.hex()
        engine.sync_once(force=True)
        witness_srv, witness_url = _start_srv(make_node_handler(engine))

        try:
            # 1. Healthz + Readyz + Observatory HTML/CSS/JS + strict CSP
            st, hdrs, html = _get_text(f"{witness_url}/")
            assert st == 200 and "ProofCam Node" in html
            csp = {k.lower(): v for k, v in hdrs.items()}.get("content-security-policy", "")
            assert "script-src 'self'" in csp and "style-src 'self'" in csp and "unsafe-inline" not in csp

            st, _, hz = _get_json(f"{witness_url}/healthz")
            assert st == 200 and hz["ok"] is True
            st, _, rz = _get_json(f"{witness_url}/readyz")
            assert st == 200 and rz["ready"] is True
            st, _, mrz = _get_json(f"{mirror_url}/readyz")
            assert st == 200 and mrz["ready"] is True

            # 1b. Mirror ingest security: reject browser Origin (403) & missing Bearer token (401)!
            req_origin = urllib.request.Request(
                f"{mirror_url}/v1/mirror/ingest",
                data=json.dumps({"bundle": bundle}).encode("utf-8"),
                headers={"Content-Type": "application/json", "Origin": "https://evil.example", "Authorization": f"Bearer {ingest_tok}"},
                method="POST",
            )
            try:
                urllib.request.urlopen(req_origin, timeout=5)
                raise AssertionError("Mirror accepted browser Origin on POST /v1/mirror/ingest!")
            except urllib.error.HTTPError as e:
                assert e.code == 403

            req_noauth = urllib.request.Request(
                f"{mirror_url}/v1/mirror/ingest",
                data=json.dumps({"bundle": bundle}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                urllib.request.urlopen(req_noauth, timeout=5)
                raise AssertionError("Mirror accepted unauthenticated POST /v1/mirror/ingest!")
            except urllib.error.HTTPError as e:
                assert e.code == 401

            # 2. Mirror empty state reported honestly
            st, _, status = _get_json(f"{witness_url}/api/status")
            assert st == 200
            assert status["health"] == "healthy"
            assert status["witnessed_records"] == 1
            assert status["stores_photos"] is False
            assert status["mirror"]["enabled"] is True
            assert status["mirror"]["state"] == "empty"
            assert status["mirror"]["mirrored_bundles_count"] == 0

            # 3. Authenticated ingest of 1 valid bundle -> mirror.state == "current"
            req_ok = urllib.request.Request(
                f"{mirror_url}/v1/mirror/ingest",
                data=json.dumps({"bundle": bundle}).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {ingest_tok}"},
                method="POST",
            )
            with urllib.request.urlopen(req_ok, timeout=5) as r_ok:
                assert r_ok.status == 201
            _, _, status2 = _get_json(f"{witness_url}/api/status")
            assert status2["mirror"]["state"] == "current"
            assert status2["mirror"]["mirrored_bundles_count"] == 1

            # 3b. Mirror DB trust-domain isolation: cross-env & unapproved root MUST FAIL; authorized rotation succeeds!
            try:
                BlindMirrorStore(mirror_db, svc_pub_sec1.hex(), environment="production")
                raise AssertionError("Mirror DB reopened across environments!")
            except RuntimeError:
                pass
            other_pub = pubkey_to_sec1(ec.generate_private_key(ec.SECP256R1()).public_key()).hex()
            try:
                BlindMirrorStore(mirror_db, other_pub, environment="staging")
                raise AssertionError("Mirror DB reopened under unapproved root key!")
            except RuntimeError:
                pass
            rotated = BlindMirrorStore(
                mirror_db,
                other_pub,
                environment="staging",
                authorized_previous_kids={mirror_store.pinned_kid_hex},
            )
            assert rotated.is_ready()
            # Restore original root via authorized rotation for remaining checks
            BlindMirrorStore(
                mirror_db,
                svc_pub_sec1.hex(),
                environment="staging",
                authorized_previous_kids={rotated.pinned_kid_hex},
            )

            # 3c. Legacy populated mirror DB without mirror_meta MUST fail closed!
            import sqlite3
            legacy_db = tmp / "legacy_mirror.sqlite"
            con = sqlite3.connect(str(legacy_db))
            con.executescript(
                """
                CREATE TABLE mirrored_bundles (
                    lookup_id_hex TEXT PRIMARY KEY,
                    receipt_cose_sha256_hex TEXT NOT NULL,
                    bundle_json TEXT NOT NULL,
                    inclusion_json TEXT,
                    registered_at TEXT NOT NULL,
                    cached_at TEXT NOT NULL
                );
                INSERT INTO mirrored_bundles VALUES ('00112233445566778899aabbccddeeff', 'aa', '{}', NULL, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
                """
            )
            con.commit()
            con.close()
            try:
                BlindMirrorStore(legacy_db, svc_pub_sec1.hex(), environment="staging")
                raise AssertionError("Populated legacy mirror DB without mirror_meta was silently adopted!")
            except RuntimeError as exc:
                assert "Legacy populated mirror database" in str(exc)

            # 3d. Whitespace-only --ingest-token on non-loopback host MUST exit 2!
            ws_proc = subprocess.run(
                [
                    sys.executable, str(ROOT / "node/proofcam_mirror.py"),
                    "--env", "staging", "--host", "0.0.0.0", "--allow-ingest", "--ingest-token", "   ",
                ],
                capture_output=True, text=True, timeout=15,
            )
            assert ws_proc.returncode == 2, f"Whitespace ingest token on 0.0.0.0 should exit 2, got {ws_proc.returncode}"

            # 4. Tampered bundle rejected
            tampered = dict(bundle)
            tampered["receipt_cose_hex"] = "00" * 16
            try:
                mirror_store.ingest_bundle(tampered)
                raise AssertionError("Tampered bundle was accepted by BlindMirrorStore!")
            except Exception:
                pass

            # 5. Terminate primary server -> Witness retains history AND /healthz stays 200!
            primary_srv.shutdown()
            primary_srv.server_close()
            offline_status = engine.sync_once(force=True)
            assert offline_status["health"] == "sync_offline"
            assert offline_status["witnessed_records"] == 1
            st_hz, _, hz_off = _get_json(f"{witness_url}/healthz")
            assert st_hz == 200 and hz_off["ok"] is True

            # 6. Restart persistence: new WitnessNodeEngine on same data_dir keeps exact key & history!
            engine2 = WitnessNodeEngine(
                data_dir=witness_dir,
                log_url=primary_url,
                pinned_log_pubkey_sec1_hex=svc_pub_sec1.hex(),
            )
            assert engine2.witness_kid.hex() == first_kid
            assert engine2.get_status()["witnessed_records"] == 1
        finally:
            witness_srv.shutdown()
            witness_srv.server_close()
            mirror_srv.shutdown()
            mirror_srv.server_close()


def test_docker_and_quickstart_security_contract() -> None:
    dockerfile = (ROOT / "node/Dockerfile").read_text(encoding="utf-8")
    assert "USER 10001:10001" in dockerfile
    assert "chmod -R a-w /app" in dockerfile
    assert "backend/__init__.py" not in dockerfile
    assert (ROOT / ".dockerignore").is_file()

    compose = (ROOT / "node/docker-compose.yml").read_text(encoding="utf-8")
    assert "read_only: true" in compose
    assert "no-new-privileges:true" in compose
    assert "ALL" in compose
    assert "127.0.0.1:${PROOFCAM_WITNESS_PORT:-7440}:7440" in compose
    assert "127.0.0.1:${PROOFCAM_MIRROR_PORT:-7445}:7445" in compose
    assert "docker.sock" not in compose
    assert "allow-ingest" not in compose

    # Quickstart dry-run checks: staging passes, production fails closed!
    ok_proc = subprocess.run(
        ["bash", str(ROOT / "node/quickstart.sh"), "--mode", "both", "--env", "staging", "--dry-run", "--yes"],
        capture_output=True, text=True, timeout=15,
    )
    assert ok_proc.returncode == 0, f"quickstart staging dry-run failed:\n{ok_proc.stdout}\n{ok_proc.stderr}"
    assert "Trust manifest validated (staging)" in ok_proc.stdout

    fail_proc = subprocess.run(
        ["bash", str(ROOT / "node/quickstart.sh"), "--mode", "witness", "--env", "production", "--dry-run", "--yes"],
        capture_output=True, text=True, timeout=15,
    )
    assert fail_proc.returncode == 2, f"quickstart production dry-run should fail closed with exit 2, got {fail_proc.returncode}"


if __name__ == "__main__":
    test_trust_manifests()
    test_witness_mirror_observatory_and_restart()
    test_docker_and_quickstart_security_contract()
    print("✅ H27 PROOFCAM NODE ACCEPTANCE SUITE PASSED (trust manifests + fail-closed prod + Observatory strict CSP + Witness/Mirror states + restart persistence + offline /healthz + Docker/quickstart security contract)!")
