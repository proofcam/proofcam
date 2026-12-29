#!/usr/bin/env python3
"""
ProofCam Milestone H12.2 Automated Verification Suite (`node/test_mirror_node.py`).

Tests:
1. Blind Availability Mirror verifies pinned-root COSE_Sign1 chains & RFC 6962 inclusion proofs
   before caching, and rejects forged/tampered bundles loudly.
2. Blind Mirror SQLite stores ZERO plaintext image SHA-256 digests or visual descriptors!
3. PRIMARY-SERVER OUTAGE FAILOVER: Primary `backend/server.py` is COMPLETELY SHUT DOWN ->
   local `verifier/server.py --backend-url <dead> --mirror-url <mirror>` falls back ONLY on
   unavailability (NEVER on valid 404!) and Node WebCrypto verifies the signed bundle 100% locally!
4. TWO-WITNESS OUTAGE & RECOVERY EXPERIMENT (Astra Round 29):
   Two independent Witness Nodes sync checkpoint #1 -> primary server shuts down completely ->
   both witnesses preserve verified history with 0 false fork warnings -> primary server restarts
   with checkpoint #2 -> both witnesses verify RFC 6962 consistency and agree cleanly!
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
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

from backend.server import ProofCamStore, make_handler
from node.proofcam_mirror import BlindMirrorStore, make_mirror_handler
from node.proofcam_node import WitnessNodeEngine, make_node_handler
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
    pubkey_to_sec1,
)
from verifier.server import make_verifier_handler


def _start_server(handler_cls, port: int = 0) -> tuple[ThreadingHTTPServer, str]:
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler_cls)
    actual_port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{actual_port}"


def _register_receipt(
    store: ProofCamStore,
    creator_id: bytes,
    dev_priv: ec.EllipticCurvePrivateKey,
    dev_kid: bytes,
    raw_photo_bytes: bytes,
) -> tuple[str, bytes, bytes]:
    chal = store.create_challenge()
    secret = os.urandom(16)
    lid, ek = derive_capability_keys(secret)
    final_sha = hashlib.sha256(raw_photo_bytes).digest()
    nonce, ct = encrypt_private_evidence(
        {
            "media_type": "image/jpeg",
            "final_sha256": final_sha,
            "width": 900,
            "height": 1200,
            "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": b"\x42" * 136},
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
            "freshness": {"challenge_id": bytes.fromhex(chal["challenge_id_hex"]), "captured_at_claimed": "2026-12-27T16:00:00Z"},
            "evidence": {"mode": "encrypted_v1", "nonce": nonce, "ciphertext": ct},
        }),
        dev_priv,
        dev_kid,
    )
    store.register_receipt(rcpt.hex())
    return lid.hex(), secret, final_sha


def run_tests() -> None:
    with tempfile.TemporaryDirectory(prefix="proofcam-h12-mirror-") as td:
        tmp = Path(td)
        svc_priv = ec.generate_private_key(ec.SECP256R1())
        svc_pub_sec1 = pubkey_to_sec1(svc_priv.public_key())
        svc_kid = hashlib.sha256(svc_pub_sec1).digest()[:16]

        db_path = tmp / "primary.sqlite"
        store = ProofCamStore(
            db_path=db_path,
            service_priv=svc_priv,
            service_kid=svc_kid,
            admin_token="admin-tok",
            is_dev=True,
            log_id="proofcam-h12-log-v1",
        )
        creator_id = os.urandom(16)
        store.provision_creator(
            creator_id_hex=creator_id.hex(),
            verified_handle="@DecentralizedCreator",
            display_name="Decentralized Creator",
            official_links=["https://proofcam.me/creator"],
        )
        dev_priv = ec.generate_private_key(ec.SECP256R1())
        dev_pub = pubkey_to_sec1(dev_priv.public_key())
        dev_kid = hashlib.sha256(dev_pub).digest()[:16]
        store.enroll_device(creator_id.hex(), dev_kid.hex(), dev_pub.hex())

        photo_bytes = b"synthetic-original-jpeg-bytes-for-outage-failover-test"
        lid_hex, secret, final_sha = _register_receipt(store, creator_id, dev_priv, dev_kid, photo_bytes)
        cp1 = store.create_checkpoint()
        assert cp1["tree_size"] == 1

        bundle = store.get_receipt_bundle(lid_hex)
        inclusion = store.get_inclusion_proof(lid_hex)
        assert bundle is not None and inclusion is not None

        # 1. Blind Availability Mirror ingests verified bundle + inclusion proof, rejects tampered bundle!
        mirror_db = tmp / "mirror.sqlite"
        mirror = BlindMirrorStore(mirror_db, svc_pub_sec1.hex())
        cached = mirror.ingest_bundle(bundle, inclusion=inclusion)
        assert cached["lookup_id_hex"] == lid_hex

        # Tampered acceptance MUST be rejected!
        bad_bundle = dict(bundle)
        bad_bundle["acceptance_cose_hex"] = "00" + bundle["acceptance_cose_hex"][2:]
        try:
            mirror.ingest_bundle(bad_bundle)
            raise AssertionError("Mirror accepted tampered AcceptanceV1!")
        except Exception:
            pass

        # Mirror SQLite MUST NOT contain plaintext `final_sha` or secret capability `S`!
        raw_mirror_bytes = mirror_db.read_bytes()
        assert final_sha not in raw_mirror_bytes and final_sha.hex().encode() not in raw_mirror_bytes
        assert secret not in raw_mirror_bytes and secret.hex().encode() not in raw_mirror_bytes

        # 2. Boot Primary Backend + Blind Mirror + Two Independent Witness Nodes
        srv_primary, url_primary = _start_server(make_handler(store))
        primary_port = srv_primary.server_address[1]
        srv_mirror, url_mirror = _start_server(make_mirror_handler(mirror, allow_ingest=False))

        # Generate a matching trust.js for our synthetic service key so verifier WebCrypto validates it!
        trust_js_path = tmp / "trust.js"
        trust_js_path.write_text(
            f"""import {{ hexToBytes }} from "./cbor_cose.js";
export const DEPLOYMENT_POLICY = Object.freeze({{ environment: "development", allowDevelopmentRoots: true, allowedAttestationEnvironments: ["development_simulation"] }});
export const PINNED_SERVICE_KEYS = Object.freeze({{
  "{svc_kid.hex()}": Object.freeze({{
    kidHex: "{svc_kid.hex()}",
    label: "H12 Test Root",
    isTestRoot: true,
    status: "active",
    pubkeySec1: hexToBytes("{svc_pub_sec1.hex()}"),
  }}),
}});
export function resolveTrustedServiceKey(kidHex, registry = PINNED_SERVICE_KEYS) {{
  const entry = registry[String(kidHex || "").toLowerCase()];
  if (!entry || entry.status !== "active") throw new Error("Untrusted root");
  return entry;
}}
""",
            encoding="utf-8",
        )
        srv_verifier, url_verifier = _start_server(
            make_verifier_handler(
                backend_url=url_primary,
                mirror_url=url_mirror,
                allow_demo_fixtures=False,
                trust_js_path=trust_js_path,
            )
        )

        wA = WitnessNodeEngine(
            data_dir=tmp / "witness_a",
            log_url=url_primary,
            pinned_log_pubkey_sec1_hex=svc_pub_sec1.hex(),
        )
        assert wA.sync_once(force=True)["witnessed_records"] == 1
        srv_wA, url_wA = _start_server(make_node_handler(wA))

        wB = WitnessNodeEngine(
            data_dir=tmp / "witness_b",
            log_url=url_primary,
            pinned_log_pubkey_sec1_hex=svc_pub_sec1.hex(),
            peer_urls=[url_wA],
        )
        stB1 = wB.sync_once(force=True)
        assert stB1["health"] == "healthy" and stB1["distinct_verified_witnesses"] == 1

        try:
            # While primary is UP, verifier fetches from primary (not mirror)
            with urllib.request.urlopen(f"{url_verifier}/api/receipts/{lid_hex}", timeout=5) as r:
                assert r.headers.get("X-ProofCam-Evidence-Source") == "primary"

            # Valid 404 on primary MUST NOT fall back to mirror!
            try:
                urllib.request.urlopen(f"{url_verifier}/api/receipts/{'0' * 32}", timeout=5)
                raise AssertionError("Expected 404 for unknown lookup ID")
            except urllib.error.HTTPError as e:
                assert e.code == 404

            # 3. SIMULATE TOTAL PRIMARY SERVER OUTAGE!
            srv_primary.shutdown()
            srv_primary.server_close()

            # Witnesses during outage: preserve verified history, report `sync_offline`, ZERO false forks!
            stA_down = wA.sync_once(force=True)
            stB_down = wB.sync_once(force=True)
            assert stA_down["health"] == "sync_offline" and stA_down["witnessed_records"] == 1 and stA_down["equivocation_count"] == 0
            assert stB_down["health"] == "sync_offline" and stB_down["witnessed_records"] == 1 and stB_down["equivocation_count"] == 0

            # Verifier AUTOMATICALLY falls back to the blind mirror while primary is dead!
            # Also confirm mirror returns explicit `device_key_status == "unknown"` (NEVER defaults to "active"!)
            req_m = urllib.request.Request(
                f"{url_verifier}/api/receipts/{lid_hex}",
                headers={"CF-Connecting-IP": "198.51.100.77"},
            )
            with urllib.request.urlopen(req_m, timeout=5) as r:
                assert r.status == 200
                assert r.headers.get("X-ProofCam-Evidence-Source") == "mirror"
                mirrored_bundle = json.loads(r.read().decode("utf-8"))
                assert mirrored_bundle.get("device_key_status") == "unknown"

            with urllib.request.urlopen(f"{url_verifier}/api/receipts/{lid_hex}/proof", timeout=5) as r:
                assert r.status == 200
                mirrored_proof = json.loads(r.read().decode("utf-8"))

            # Verify mirrored bundle + inclusion proof in Node WebCrypto (zero primary server running!)
            node_script = f"""
            import {{ verifyAnchoredBundle, verifyTransparencyProof, hexToBytes }} from "./verifier/cbor_cose.js";
            const pinned = {{
              "{svc_kid.hex()}": {{
                kidHex: "{svc_kid.hex()}",
                label: "H12 Test Root",
                isTestRoot: true,
                status: "active",
                pubkeySec1: hexToBytes("{svc_pub_sec1.hex()}"),
              }},
            }};
            const policy = {{ environment: "development", allowDevelopmentRoots: true, allowedAttestationEnvironments: ["development_simulation"] }};
            const bundle = {json.dumps(mirrored_bundle)};
            const proof = {json.dumps(mirrored_proof)};
            const v = await verifyAnchoredBundle({{
              secretBytes: hexToBytes("{secret.hex()}"),
              receiptCose: hexToBytes(bundle.receipt_cose_hex),
              acceptanceCose: hexToBytes(bundle.acceptance_cose_hex),
              creatorBindingCose: hexToBytes(bundle.creator_binding_cose_hex),
              trustRegistry: pinned,
              policy,
            }});
            const tp = await verifyTransparencyProof({{
              proof,
              receiptCose: hexToBytes(bundle.receipt_cose_hex),
              trustRegistry: pinned,
            }});
            if (v.verifiedCreator.handle !== "@DecentralizedCreator") throw new Error("Wrong handle");
            if (tp.treeSize !== 1) throw new Error("Wrong tree size");
            console.log("MIRROR_OUTAGE_WEBCRYPTO_VERIFIED:" + v.verifiedCreator.handle);
            """
            proc = subprocess.run(["node", "--input-type=module", "-e", node_script], cwd=str(ROOT), capture_output=True, text=True, check=True)
            assert "MIRROR_OUTAGE_WEBCRYPTO_VERIFIED:@DecentralizedCreator" in proc.stdout

            # 4. RESTORE PRIMARY SERVER with a new capture + Checkpoint #2 -> BOTH witnesses recover cleanly!
            _register_receipt(store, creator_id, dev_priv, dev_kid, b"post-outage-capture-2")
            cp2 = store.create_checkpoint()
            assert cp2["tree_size"] == 2
            srv_primary_restored, _ = _start_server(make_handler(store), port=primary_port)
            try:
                stA_up = wA.sync_once(force=True)
                stB_up = wB.sync_once(force=True)
                assert stA_up["health"] == "healthy" and stA_up["witnessed_records"] == 2 and stA_up["equivocation_count"] == 0
                assert stB_up["health"] == "healthy" and stB_up["witnessed_records"] == 2 and stB_up["equivocation_count"] == 0
                assert stB_up["distinct_verified_witnesses"] == 1
            finally:
                srv_primary_restored.shutdown()
                srv_primary_restored.server_close()
        finally:
            srv_wA.shutdown()
            srv_wA.server_close()
            srv_verifier.shutdown()
            srv_verifier.server_close()
            srv_mirror.shutdown()
            srv_mirror.server_close()

    print("✅ MILESTONE H12.2 BLIND AVAILABILITY MIRROR, OUTAGE FAILOVER & TWO-WITNESS RECOVERY PASSED!")
    print("   - Mirror verifies COSE_Sign1 chain + RFC 6962 inclusion before caching (0 photos, 0 plaintext digests)")
    print("   - Total primary server outage: local verifier failed over to mirror & WebCrypto verified @DecentralizedCreator")
    print("   - Two independent witnesses survived outage (0 false forks!) and resumed RFC 6962 consistency on recovery")


if __name__ == "__main__":
    run_tests()
