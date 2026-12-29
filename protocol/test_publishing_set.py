#!/usr/bin/env python3
"""
Tests ProofCam Sprint F1 — Signed Publishing Sets v1:
1. Generates 4 independent exports (Original Private, Portrait 4:5, Square 1:1, Story 9:16)
   from a single capture with basic whitelisted adjustments.
2. Proves ZERO private-sibling leakage or cross-export correlation fields in decrypted receipts.
3. Registers all 4 against SQLite ProofCamStore and verifies EVERY export independently in
   Node Web Crypto (`verifyAnchoredBundle`) + JS TileWM v2.1 (`decodeTileWatermarkV2`)!
4. Verifies optional `DerivationDisclosureV1` COSE_Sign1 signature + tamper rejection.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cbor2
from cryptography.hazmat.primitives.asymmetric import ec

from backend.server import ProofCamStore
from benchmarks.corpus.generate_corpus import generate_corpus
from protocol.crypto_ref import (
    cose_verify1_es256,
    decrypt_private_evidence,
    derive_capability_keys,
    pubkey_to_sec1,
)
from protocol.publishing_set import (
    AdjustmentRecipe,
    PublishingPreset,
    generate_publishing_set,
    sign_derivation_disclosure_v1,
    verify_derivation_disclosure_v1,
)

FORBIDDEN_SIBLING_KEYS = {
    "publishing_set_id",
    "set_id",
    "parent_receipt_id",
    "parent_receipt_cose_sha256",
    "sibling_count",
    "private_exists",
    "visibility_note",
    "source_capture_sha256",
}


def _assert_no_forbidden_keys_recursive(obj, path: str = "root") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k)
            assert ks not in FORBIDDEN_SIBLING_KEYS, f"Forbidden sibling key leaked at {path}.{ks}"
            _assert_no_forbidden_keys_recursive(v, f"{path}.{ks}")
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            _assert_no_forbidden_keys_recursive(item, f"{path}[{i}]")


def test_publishing_sets_unlinkability_and_js_verification() -> None:
    service_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
    service_kid = bytes.fromhex("55555555666677778888999999999999")
    creator_id = os.urandom(16)
    dev_priv = ec.generate_private_key(ec.SECP256R1())
    dev_kid = os.urandom(16)

    scenes = dict(generate_corpus(width=900, height=1200)["positives"])
    source = scenes["mirror_architecture"]

    presets = [
        PublishingPreset(label="original_private", aspect=None, visibility_note="private"),
        PublishingPreset(label="portrait_4x5", aspect=(4, 5), pan_y=0.4, visibility_note="public_teaser", adjustments=AdjustmentRecipe(exposure=1.05)),
        PublishingPreset(label="square_1x1", aspect=(1, 1), pan_y=0.35, visibility_note="public_teaser", adjustments=AdjustmentRecipe(contrast=1.06, warmth=0.05)),
        PublishingPreset(label="story_9x16", aspect=(9, 16), pan_y=0.45, visibility_note="public_teaser"),
    ]

    with tempfile.TemporaryDirectory() as td:
        store = ProofCamStore(Path(td) / "pset.sqlite", service_priv, service_kid, admin_token="tok", is_dev=True)
        store.provision_creator(creator_id.hex(), "@PublishingSetCreator", "Publishing Set Creator", ["https://creator.example"])
        store.enroll_device(creator_id.hex(), dev_kid.hex(), pubkey_to_sec1(dev_priv.public_key()).hex())

        artifacts, manifest = generate_publishing_set(
            source,
            presets=presets,
            creator_id=creator_id,
            device_priv=dev_priv,
            device_kid=dev_kid,
            challenge_provider=lambda: bytes.fromhex(store.create_challenge()["challenge_id_hex"]),
        )
        assert len(artifacts) == 4 and manifest["local_only"] is True

        # 1. Zero cross-sibling correlation check across all 4 decrypted receipts!
        seen_lookups: set[bytes] = set()
        seen_secrets: set[bytes] = set()
        seen_source_shas: set[bytes] = set()
        seen_final_shas: set[bytes] = set()

        for art in artifacts:
            store.register_receipt(art.receipt_cose.hex())
            raw_r, r_kid = cose_verify1_es256(art.receipt_cose, dev_priv.public_key())
            rmap = cbor2.loads(raw_r)
            _assert_no_forbidden_keys_recursive(rmap, f"receipt({art.label})")

            lookup_id, enc_key = derive_capability_keys(art.secret)
            ev = decrypt_private_evidence(
                rmap["evidence"]["nonce"], rmap["evidence"]["ciphertext"], enc_key, lookup_id, creator_id, r_kid
            )
            _assert_no_forbidden_keys_recursive(ev, f"evidence({art.label})")
            seen_lookups.add(art.lookup_id)
            seen_secrets.add(art.secret)
            seen_source_shas.add(ev["rendered_asset_commitment"])
            seen_final_shas.add(ev["final_sha256"])

            # Verify every export's TileWM v2.1 + receipt bundle independently in Node JS!
            bundle = store.get_receipt_bundle(art.lookup_id.hex())
            assert bundle is not None
            from PIL import Image
            import io
            im = Image.open(io.BytesIO(art.export_jpeg)).convert("RGBA")
            proc = subprocess.run(
                [
                    "node",
                    "-e",
                    f"""
                    import fs from "node:fs";
                    import {{ decodeTileWatermarkV2 }} from "./verifier/dsp.js";
                    import {{ verifyAnchoredBundle, hexToBytes, bytesToHex }} from "./verifier/cbor_cose.js";
                    const rgba = fs.readFileSync(0);
                    const wm = decodeTileWatermarkV2(rgba, {im.width}, {im.height});
                    if (!wm.found) throw new Error("JS TileWM failed on {art.label}");
                    const b = {json.dumps(bundle)};
                    const res = await verifyAnchoredBundle({{
                      secretBytes: wm.payload,
                      receiptCose: hexToBytes(b.receipt_cose_hex),
                      acceptanceCose: hexToBytes(b.acceptance_cose_hex),
                      creatorBindingCose: hexToBytes(b.creator_binding_cose_hex),
                    }});
                    if (res.verifiedCreator.handle !== "@PublishingSetCreator") throw new Error("Handle mismatch");
                    if (bytesToHex(res.evidence.get("final_sha256")) !== "{art.final_sha256.hex()}") throw new Error("SHA mismatch");
                    console.log("OK:{art.label}:Z=" + wm.pilotZ);
                    """,
                ],
                input=im.tobytes(),
                cwd=str(ROOT),
                capture_output=True,
            )
            if proc.returncode != 0:
                raise RuntimeError(proc.stderr.decode())

        assert len(seen_lookups) == 4 and len(seen_secrets) == 4
        assert len(seen_source_shas) == 4 and len(seen_final_shas) == 4

        # 2. Optional DerivationDisclosureV1 verification + tamper rejection
        disclosure = sign_derivation_disclosure_v1(
            parent_receipt_cose=artifacts[0].receipt_cose,
            child_receipt_cose=artifacts[2].receipt_cose,
            operations=artifacts[2].operations,
            device_priv=dev_priv,
            device_kid=dev_kid,
        )
        doc = verify_derivation_disclosure_v1(
            disclosure,
            parent_receipt_cose=artifacts[0].receipt_cose,
            child_receipt_cose=artifacts[2].receipt_cose,
            device_pub=dev_priv.public_key(),
        )
        assert doc["type"] == "authorized_derivative" and "crop" in doc["operations"]
        try:
            verify_derivation_disclosure_v1(
                disclosure,
                parent_receipt_cose=artifacts[0].receipt_cose,
                child_receipt_cose=artifacts[3].receipt_cose,  # wrong child!
                device_pub=dev_priv.public_key(),
            )
            raise AssertionError("Wrong child accepted in derivation disclosure!")
        except ValueError:
            pass

    print("✅ SPRINT F1 SIGNED PUBLISHING SETS v1 PASSED:")
    print("   - 4/4 independent exports (Original, 4:5, 1:1, 9:16) verified in Node WebCrypto + JS TileWM v2.1")
    print("   - ZERO shared sibling identifiers, digests, or private-existence metadata leaked")
    print("   - Optional DerivationDisclosureV1 COSE_Sign1 verified & wrong-child tamper rejected")


if __name__ == "__main__":
    test_publishing_sets_unlinkability_and_js_verification()
