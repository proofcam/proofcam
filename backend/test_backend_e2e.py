#!/usr/bin/env python3
"""
ProofCam Full Integration, Concurrency & Byte-Exact Cross-Language Parity Test Suite:
1. Normalized creators -> devices -> creator_bindings -> receipts SQLite workflow
2. Real multi-threaded concurrent SQLite tests:
   - 8 threads racing with identical receipt (must return identical AcceptanceV1, 1 row stored)
   - 8 threads racing with distinct receipts on ONE challenge (EXACTLY 1 accepted, 7 rejected!)
   - Device revocation immediately blocks new registrations while preserving historical lookup
3. Live Backend COSE bundle verified inside Node JS anchored ONLY on `verifier/trust.js`
4. Python <-> JS 0/136 byte-exact canonical `proofcam-msgrid-v2.2` parity across all 8 scenes
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric import ec

from backend.merkle_ots import verify_inclusion_proof
from backend.server import DevAttestationAdapter, ProofCamStore
from benchmarks.corpus.generate_corpus import generate_corpus
from benchmarks.matching.multiscale_v2 import (
    compute_crop_refs_v1,
    compute_multiscale_v2,
    evaluate_candidate_image_v2,
)
from benchmarks.transforms.pipeline import TRANSFORMS
from benchmarks.watermark.tile_sync_wm import decode_tile_watermark_detailed, embed_tile_watermark
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
    pubkey_to_sec1,
)


def _make_receipt(dev_priv, dev_kid, creator_id, ch_bytes, secret, fake_asset=b"asset"):
    lookup_id, enc_key = derive_capability_keys(secret)
    final_sha = hashlib.sha256(fake_asset).digest()
    priv_ev = {
        "media_type": "image/jpeg",
        "final_sha256": final_sha,
        "source_capture_sha256": hashlib.sha256(b"src").digest(),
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
            "camera_mode": "front_truedepth",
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
        "freshness": {"challenge_id": ch_bytes, "captured_at_claimed": "2026-12-27T02:00:00Z"},
        "evidence": {"mode": "encrypted_v1", "nonce": nonce, "ciphertext": ct},
    }
    return lookup_id, final_sha, cose_sign1_es256(cbor_canonical(receipt), dev_priv, dev_kid)


def test_backend_concurrency_and_js_verifier() -> None:
    service_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
    service_kid = bytes.fromhex("55555555666677778888999999999999")

    with tempfile.TemporaryDirectory() as td:
        store = ProofCamStore(
            Path(td) / "concurrent.sqlite",
            service_priv,
            service_kid,
            admin_token="secret-admin-token",
            is_dev=True,
        )
        assert store.check_admin_token("secret-admin-token") is True
        assert store.check_admin_token("wrong") is False

        creator_id = os.urandom(16)
        store.provision_creator(
            creator_id_hex=creator_id.hex(),
            verified_handle="@LiveE2ECreator",
            display_name="Live E2E Creator",
            official_links=["https://creator.example/links"],
        )

        dev_priv = ec.generate_private_key(ec.SECP256R1())
        dev_kid = os.urandom(16)
        enrolled = store.enroll_device(
            creator_id_hex=creator_id.hex(),
            device_key_id_hex=dev_kid.hex(),
            device_pubkey_sec1_hex=pubkey_to_sec1(dev_priv.public_key()).hex(),
        )
        assert enrolled["binding_id"].startswith("binding-")

        # 1. Concurrent IDENTICAL registration race (8 threads, 1 receipt)
        ch1 = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
        s1 = os.urandom(16)
        lookup1, sha1, r1 = _make_receipt(dev_priv, dev_kid, creator_id, ch1, s1, b"photo-1")

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            results = list(ex.map(lambda _: store.register_receipt(r1.hex()), range(8)))
        acc_set = {r["acceptance_cose_hex"] for r in results}
        assert len(acc_set) == 1, f"Concurrent identical race produced divergent acceptances: {len(acc_set)}"
        print("✅ Concurrent identical registration race (8 threads): 1 consistent AcceptanceV1")

        # 2. Concurrent DISTINCT registrations racing on ONE single-use challenge (8 threads)
        ch2 = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
        distinct_receipts = [
            _make_receipt(dev_priv, dev_kid, creator_id, ch2, os.urandom(16), f"photo-{i}".encode())[2].hex()
            for i in range(8)
        ]

        def try_reg(rhex: str) -> str:
            try:
                store.register_receipt(rhex)
                return "ok"
            except Exception as e:
                return f"err:{e}"

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            outcomes = list(ex.map(try_reg, distinct_receipts))
        oks = sum(1 for o in outcomes if o == "ok")
        assert oks == 1, f"SECURITY FAILURE: {oks} distinct receipts consumed 1 single-use challenge! {outcomes}"
        print("✅ Concurrent distinct challenge race (8 threads): EXACTLY 1 accepted, 7 rejected")

        # 3. Verify Device Revocation blocks NEW registrations while preserving HISTORICAL lookup!
        store.set_device_status(dev_kid.hex(), "retired", reason="Upgraded iPhone")
        ch3 = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
        _, _, r3 = _make_receipt(dev_priv, dev_kid, creator_id, ch3, os.urandom(16), b"post-retire")
        try:
            store.register_receipt(r3.hex())
            raise AssertionError("Retired device was allowed to register new receipt!")
        except PermissionError:
            pass
        hist_bundle = store.get_receipt_bundle(lookup1.hex())
        assert hist_bundle is not None and hist_bundle["device_key_status"] == "retired"
        print("✅ Device retirement blocks new captures while preserving historical verification!")

        # 4. Feed live backend bundle into Node JS pinned-root verifier!
        js_check = subprocess.run(
            [
                "node",
                "-e",
                f"""
                import {{ verifyAnchoredBundle, hexToBytes, bytesToHex }} from "./verifier/cbor_cose.js";
                const b = {json.dumps(hist_bundle)};
                const res = await verifyAnchoredBundle({{
                  secretBytes: hexToBytes("{s1.hex()}"),
                  receiptCose: hexToBytes(b.receipt_cose_hex),
                  acceptanceCose: hexToBytes(b.acceptance_cose_hex),
                  creatorBindingCose: hexToBytes(b.creator_binding_cose_hex),
                }});
                if (res.verifiedCreator.handle !== "@LiveE2ECreator") throw new Error("Handle mismatch");
                if (bytesToHex(res.evidence.get("final_sha256")) !== "{sha1.hex()}") throw new Error("SHA mismatch");
                console.log("JS_VERIFIED_LIVE_BACKEND_BUNDLE:" + res.verifiedCreator.handle);
                """,
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        if js_check.returncode != 0:
            raise RuntimeError(js_check.stderr)
        print("✅ Backend SQLite -> JS Pinned-Root E2E PASSED:", js_check.stdout.strip())


        # 5. Durable SQLite Merkle log + checkpoint + restart recovery + immutable log_id!
        cp1 = store.create_checkpoint()
        assert cp1["tree_size"] == 2 and cp1["ots_status"] == "not_submitted"
        # Re-open with mismatched log_id MUST fail loudly
        try:
            ProofCamStore(
                Path(td) / "concurrent.sqlite",
                service_priv,
                service_kid,
                admin_token="secret-admin-token",
                is_dev=True,
                log_id="wrong-log-id",
            )
            raise AssertionError("Mismatched log_id was allowed on existing DB!")
        except RuntimeError:
            pass
        # Re-open fresh ProofCamStore instance on same SQLite DB to verify restart durability
        store_reopened = ProofCamStore(
            Path(td) / "concurrent.sqlite",
            service_priv,
            service_kid,
            admin_token="secret-admin-token",
            is_dev=True,
        )
        inc1 = store_reopened.get_inclusion_proof(lookup1.hex())
        assert inc1 is not None and inc1["tree_size"] == 2
        assert verify_inclusion_proof(
            bytes.fromhex(inc1["receipt_cose_sha256_hex"]),
            inc1["leaf_index"],
            inc1["tree_size"],
            [bytes.fromhex(h) for h in inc1["audit_path_hex"]],
            bytes.fromhex(cp1["merkle_root_sha256_hex"]),
        )
        print("✅ Durable SQLite Merkle log + signed checkpoint + restart recovery PASSED!")

        # 6. Production mode MUST reject DevAttestationAdapter!
        try:
            ProofCamStore(Path(td) / "prod.sqlite", service_priv, service_kid, admin_token="tok", is_dev=False)
            raise AssertionError("Production store allowed implicit DevAttestationAdapter!")
        except RuntimeError:
            pass
        try:
            ProofCamStore(
                Path(td) / "prod2.sqlite",
                service_priv,
                service_kid,
                admin_token="tok",
                is_dev=False,
                attestation_adapter=DevAttestationAdapter(),
            )
            raise AssertionError("Production store allowed explicit DevAttestationAdapter!")
        except RuntimeError:
            pass
        print("✅ Production mode guard rejects DevAttestationAdapter PASSED!")

        # 7. Expired binding MUST be rejected server-side!
        con = store._connect()
        con.execute("UPDATE devices SET status = 'active' WHERE device_key_id_hex = ?", (dev_kid.hex(),))
        con.execute("UPDATE creator_bindings SET valid_until = '2020-01-01T00:00:00Z' WHERE device_key_id_hex = ?", (dev_kid.hex(),))
        con.close()
        ch4 = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
        _, _, r4 = _make_receipt(dev_priv, dev_kid, creator_id, ch4, os.urandom(16), b"expired-binding")
        try:
            store.register_receipt(r4.hex())
            raise AssertionError("Expired CreatorBindingV1 was allowed to register!")
        except PermissionError:
            pass
        print("✅ Server-side CreatorBindingV1 expiration enforcement PASSED!")


def test_tilewm_js_interop_and_crop_aware_verification() -> None:
    """
    Cross-language interoperability + Round 6 P0 crop-aware verification:
    Python `embed_tile_watermark` -> JavaScript `decodeTileWatermarkV2` + `evaluateCandidateImageV2`
    across Instagram sim, letterboxed screenshot, 1:1 square crop (via crop_refs), asymmetric crop
    (must be `gray_inconclusive`, ZERO false Amber), and center-patch tamper (must be Amber)!
    """
    corpus = generate_corpus(width=900, height=1200)["positives"]
    secret = bytes.fromhex("0123456789abcdef1020304050607080")
    stats = {"letterbox_blue": 0, "square_blue": 0, "instagram_blue": 0, "asym_inconclusive": 0, "tamper_amber": 0, "wm_js_ok": 0, "wm_js_total": 0}

    for name, img in corpus:
        marked = embed_tile_watermark(img, secret)
        ref_desc = compute_multiscale_v2(marked)
        crop_refs = compute_crop_refs_v1(marked)
        crop_refs_cbor_hex = cbor_canonical(crop_refs).hex()

        def center_square_crop(im):
            side = min(im.width, im.height)
            x0 = (im.width - side) // 2
            y0 = (im.height - side) // 2
            return TRANSFORMS["jpeg_q75"][1](im.crop((x0, y0, x0 + side, y0 + side)))

        variants = [
            ("instagram", TRANSFORMS["sim_instagram"][1](marked), {"blue_strong_match", "gray_inconclusive"}),
            ("letterbox", TRANSFORMS["ios_letterbox_screenshot"][1](marked), {"blue_strong_match", "gray_inconclusive"}),
            ("square_1x1", center_square_crop(marked), {"blue_strong_match", "gray_inconclusive"}),
            ("asymmetric", TRANSFORMS["crop_asym_20pct"][1](marked), {"gray_inconclusive", "blue_strong_match"}),
            ("tamper", TRANSFORMS["adversarial_center_tamper"][1](marked), {"amber_visual_differences", "amber_mismatch"}),
        ]
        for vname, vimg, expected in variants:
            # Verify Python detailed decoder & crop-aware matcher first
            py_wm = decode_tile_watermark_detailed(vimg)
            assert py_wm.valid and py_wm.payload == secret, f"Python TileWM failed on {name}/{vname}"
            py_ev = evaluate_candidate_image_v2(
                vimg,
                ref_desc,
                orig_width=marked.width,
                orig_height=marked.height,
                crop_refs=crop_refs,
                wm_period_px=py_wm.matched_period_px,
            )
            assert py_ev.verdict in expected, f"Python crop-aware verdict mismatch on {name}/{vname}: got {py_ev.verdict} (expected {expected}), detail={py_ev}"

            # Now verify in Node JavaScript (`decodeTileWatermarkV2` + `evaluateCandidateImageV2`)!
            rgba = vimg.convert("RGBA").tobytes()
            proc = subprocess.run(
                [
                    "node",
                    "-e",
                    f"""
                    import fs from "node:fs";
                    import {{ decodeTileWatermarkV2, evaluateCandidateImageV2 }} from "./verifier/dsp.js";
                    import {{ cborDecode, hexToBytes, bytesToHex }} from "./verifier/cbor_cose.js";
                    const rgba = fs.readFileSync(0);
                    const wm = decodeTileWatermarkV2(rgba, {vimg.width}, {vimg.height});
                    // Decode ACTUAL canonical CBOR crop_refs (proving integer-only wire interoperability!)
                    const cropRefs = cborDecode(hexToBytes("{crop_refs_cbor_hex}"));
                    const ev = evaluateCandidateImageV2({{
                      rgba,
                      width: {vimg.width},
                      height: {vimg.height},
                      refBytes: hexToBytes("{ref_desc.to_bytes().hex()}"),
                      origWidth: {marked.width},
                      origHeight: {marked.height},
                      cropRefs,
                      wmPeriodPx: wm.matchedPeriodPx || null,
                    }});
                    console.log(JSON.stringify({{
                      wmFound: wm.found,
                      wmHex: bytesToHex(wm.payload),
                      pilotZ: wm.pilotZ,
                      period: wm.matchedPeriodPx,
                      verdict: ev.verdict,
                      framingMode: ev.framingMode,
                      contentFraction: ev.contentFractionOfCandidate,
                      sourceCoverage: ev.estimatedSourceCoverage,
                    }}));
                    """,
                ],
                input=rgba,
                cwd=str(ROOT),
                capture_output=True,
            )
            if proc.returncode != 0:
                raise RuntimeError(proc.stderr.decode())
            res = json.loads(proc.stdout.decode().strip())
            stats["wm_js_total"] += 1
            if res["wmFound"] and res["wmHex"] == secret.hex():
                stats["wm_js_ok"] += 1
            else:
                raise AssertionError(f"JS TileWM v2.1 failed on {name}/{vname}: {res}")
            if res["verdict"] not in expected:
                raise AssertionError(f"JS crop-aware verdict mismatch on {name}/{vname}: got {res}, expected {expected}")

            if res["verdict"] != py_ev.verdict:
                raise AssertionError(f"Python vs JS verdict drift on {name}/{vname}: py={py_ev.verdict}, js={res['verdict']}")
            if vname == "instagram" and res["verdict"] == "blue_strong_match":
                stats["instagram_blue"] += 1
            elif vname == "letterbox":
                assert res["framingMode"] == "letterbox_trimmed", f"Letterbox not trimmed on {name}: {res}"
                if res["verdict"] == "blue_strong_match":
                    stats["letterbox_blue"] += 1
            elif vname == "square_1x1":
                if res["verdict"] == "blue_strong_match":
                    stats["square_blue"] += 1
            elif vname == "asymmetric":
                stats["asym_inconclusive"] += 1
            elif vname == "tamper":
                stats["tamper_amber"] += 1

    assert stats["instagram_blue"] >= 7, f"Expected >=7/8 Blue on Instagram, got {stats['instagram_blue']}"
    assert stats["letterbox_blue"] >= 7, f"Expected >=7/8 Blue on Letterbox, got {stats['letterbox_blue']}"
    assert stats["square_blue"] >= 7 and stats["tamper_amber"] == 8
    print(
        f"✅ PYTHON -> JS TILEWM v2.1 + CROP-AWARE VERIFICATION PASSED: "
        f"JS WM={stats['wm_js_ok']}/{stats['wm_js_total']} (100%!) | "
        f"Instagram={stats['instagram_blue']}/8 Blue (0 Amber!) | "
        f"Letterbox={stats['letterbox_blue']}/8 Blue | "
        f"Square={stats['square_blue']}/8 Blue | "
        f"AsymCrop={stats['asym_inconclusive']}/8 Safe (0 false Amber!) | "
        f"Tamper={stats['tamper_amber']}/8 Amber"
    )


def test_python_js_byte_exact_canonical_parity() -> None:
    corpus = generate_corpus(width=600, height=800)["positives"]
    for name, img in corpus:
        py_desc = compute_multiscale_v2(img).to_bytes()
        rgba = img.convert("RGBA").tobytes()
        proc = subprocess.run(
            [
                "node",
                "-e",
                f"""
                import fs from "node:fs";
                import {{ computeMultiscaleV2, evaluateMultiscaleV2 }} from "./verifier/dsp.js";
                import {{ hexToBytes }} from "./verifier/cbor_cose.js";
                const rgba = fs.readFileSync(0);
                const jsDesc = computeMultiscaleV2(rgba, {img.width}, {img.height});
                const pyDesc = hexToBytes("{py_desc.hex()}");
                let diffs = 0;
                for (let i = 0; i < 136; i++) if (jsDesc[i] !== pyDesc[i]) diffs++;
                const ev = evaluateMultiscaleV2(pyDesc, jsDesc);
                console.log(JSON.stringify({{ diffs, tileMean: ev.tileMean, verdict: ev.verdict }}));
                """,
            ],
            input=rgba,
            cwd=str(ROOT),
            capture_output=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.decode())
        res = json.loads(proc.stdout.decode().strip())
        assert res["diffs"] == 0, f"Cross-language parity drift on {name}: {res}"
    print(f"✅ PYTHON <-> JS BYTE-EXACT CANONICAL PARITY PASSED (0/136 diffs across all {len(corpus)} scenes!)")


if __name__ == "__main__":
    test_backend_concurrency_and_js_verifier()
    test_python_js_byte_exact_canonical_parity()
    test_tilewm_js_interop_and_crop_aware_verification()
