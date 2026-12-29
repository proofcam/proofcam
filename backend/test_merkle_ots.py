#!/usr/bin/env python3
"""
Tests RFC 6962 Append-Only Merkle Log (empty-tree semantics + inclusion + consistency proofs),
honest OpenTimestamps (.ots) parsing (ZERO false Bitcoin-confirmed claims), hardened `.proofcam`
ZIP archive export (`CAPTURE_PROVENANCE_REPORT.html`, bounded extraction, derived signed metadata),
and 100% offline bundle verification against exact, Instagram-derivative, and tampered JPEGs!
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric import ec

from backend.merkle_ots import (
    AppendOnlyMerkleLog,
    build_ots_pending_proof,
    build_ots_simulated_bitcoin_fixture,
    export_proofcam_bundle,
    parse_ots_proof,
    sign_checkpoint_v1,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from tools.verify_bundle import verify_bundle_offline


def test_merkle_inclusion_and_consistency_exhaustive() -> None:
    log = AppendOnlyMerkleLog()
    empty_root = log.root(0)
    assert verify_consistency_proof(0, 0, empty_root, empty_root, [])

    leaves = [hashlib.sha256(f"receipt-{i}".encode()).digest() for i in range(17)]
    roots = {0: empty_root}
    for i, leaf in enumerate(leaves, start=1):
        log.append(leaf)
        roots[i] = log.root()
        assert verify_consistency_proof(0, i, empty_root, roots[i], log.consistency_proof(0, i))

    for size in range(1, 18):
        for idx in range(size):
            proof = log.inclusion_proof(idx, tree_size=size)
            assert verify_inclusion_proof(leaves[idx], idx, size, proof, roots[size]), f"Inclusion failed {idx}/{size}"
            bad_leaf = bytes([leaves[idx][0] ^ 1]) + leaves[idx][1:]
            assert not verify_inclusion_proof(bad_leaf, idx, size, proof, roots[size]), "Tampered leaf accepted!"

    for m in range(1, 18):
        for n in range(m, 18):
            cproof = log.consistency_proof(m, n)
            assert verify_consistency_proof(m, n, roots[m], roots[n], cproof), f"Consistency failed {m}->{n}"
            if m < n:
                forged = bytes([roots[m][0] ^ 0xFF]) + roots[m][1:]
                assert not verify_consistency_proof(m, n, forged, roots[n], cproof), "Forged history accepted!"
    print("✅ RFC 6962 Merkle Empty-Tree + Inclusion (153 proofs) + Consistency (153 proofs) + Tamper Rejection PASSED!")


def test_ots_and_hardened_offline_bundle() -> None:
    tv_dir = ROOT / "protocol" / "test-vectors"
    vec = json.loads((tv_dir / "v1_vectors.json").read_text(encoding="utf-8"))
    pe_dir = tv_dir / "private-exact"

    receipt_cose = (pe_dir / "receipt.cose").read_bytes()
    acceptance_cose = (pe_dir / "acceptance.cose").read_bytes()
    binding_cose = (pe_dir / "creator_binding.cose").read_bytes()

    log = AppendOnlyMerkleLog()
    for i in range(5):
        log.append(hashlib.sha256(f"prior-receipt-{i}".encode()).digest())
    leaf_idx = log.append(hashlib.sha256(receipt_cose).digest())
    for i in range(3):
        log.append(hashlib.sha256(f"later-receipt-{i}".encode()).digest())

    root_hash = log.root()
    inc_proof = log.inclusion_proof(leaf_idx)

    # Honest OTS parsing — NEVER returns `bitcoin_verified` or `confirmed_bitcoin` without chain verification!
    pending_ots = build_ots_pending_proof(root_hash)
    parsed_pending = parse_ots_proof(pending_ots, is_development_fixture=False)
    assert parsed_pending["status"] == "calendar_pending" and parsed_pending["verified_on_chain"] is False

    sim_btc_ots = build_ots_simulated_bitcoin_fixture(root_hash, simulated_block_height=934120)
    parsed_non_dev = parse_ots_proof(sim_btc_ots, is_development_fixture=False)
    assert parsed_non_dev["status"] == "proof_available" and parsed_non_dev["verified_on_chain"] is False
    parsed_dev = parse_ots_proof(sim_btc_ots, is_development_fixture=True)
    assert parsed_dev["status"] == "development_fixture" and parsed_dev["verified_on_chain"] is False
    assert parsed_dev["parsed_attestation_type"] == "simulated_bitcoin_attestation"

    service_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
    service_kid = bytes.fromhex("55555555666677778888999999999999")
    checkpoint_cose = sign_checkpoint_v1(
        log.size, root_hash, service_priv, service_kid, checkpoint_id=42, log_id="proofcam-log-dev-v1"
    )

    with tempfile.TemporaryDirectory() as td:
        bundle_zip = Path(td) / "demo_capture.proofcam"
        export_proofcam_bundle(
            bundle_zip,
            receipt_cose=receipt_cose,
            acceptance_cose=acceptance_cose,
            creator_binding_cose=binding_cose,
            checkpoint_cose=checkpoint_cose,
            leaf_index=leaf_idx,
            tree_size=log.size,
            inclusion_proof=inc_proof,
            ots_bytes=sim_btc_ots,
            service_pub=service_priv.public_key(),
            is_development_fixture=True,
        )

        # Verify hardened archive layout (renamed HTML report, manifest, policy, README)
        with zipfile.ZipFile(bundle_zip, "r") as zf:
            names = set(zf.namelist())
            assert "CAPTURE_PROVENANCE_REPORT.html" in names
            assert "DMCA_PRIOR_ART_CERTIFICATE.html" not in names
            assert {"manifest.json", "verification-policy.json", "README.txt"}.issubset(names)
            report = zf.read("CAPTURE_PROVENANCE_REPORT.html").decode("utf-8")
            assert "DEVELOPMENT / TEST FIXTURE" in report
            assert "confirmed_bitcoin" not in report
            assert "@DemoCreator" in report

        secret_hex = vec["hkdf"]["secret_hex"]
        r_exact = verify_bundle_offline(bundle_zip, pe_dir / "export.jpg", secret_hex)
        assert r_exact["verdict"] == "green_exact_file_verified" and r_exact["merkle_verified"]
        assert r_exact["opentimestamps"]["status"] == "development_fixture"
        assert r_exact["opentimestamps"]["verified_on_chain"] is False
        assert r_exact["evidence_verdicts"]["file_integrity"] == "Exact match"
        assert "Development fixture" in r_exact["evidence_verdicts"]["bitcoin_timestamp"]

        r_ig = verify_bundle_offline(bundle_zip, pe_dir / "derivative_instagram_sim.jpg", secret_hex)
        assert r_ig["verdict"] == "blue_strong_match"

        r_tamper = verify_bundle_offline(bundle_zip, pe_dir / "tampered_center_patch.jpg", secret_hex)
        assert r_tamper["verdict"] == "amber_visual_differences"

        # Test pre-timestamp archive export (`ots_bytes=None` -> `not_submitted`)
        pre_ots_zip = Path(td) / "pre_timestamp.proofcam"
        export_proofcam_bundle(
            pre_ots_zip,
            receipt_cose=receipt_cose,
            acceptance_cose=acceptance_cose,
            creator_binding_cose=binding_cose,
            checkpoint_cose=checkpoint_cose,
            leaf_index=leaf_idx,
            tree_size=log.size,
            inclusion_proof=inc_proof,
            service_pub=service_priv.public_key(),
            ots_bytes=None,
            is_development_fixture=True,
        )
        r_pre = verify_bundle_offline(pre_ots_zip, pe_dir / "export.jpg", secret_hex)
        assert r_pre["verdict"] == "green_exact_file_verified"
        assert r_pre["opentimestamps"]["status"] == "not_submitted"

        print("✅ Hardened .proofcam Archive + Honest OTS + Pre-OTS Support + Structured Evidence Verdicts PASSED:")
        print(f"   - export.jpg -> {r_exact['verdict']} | ots={r_exact['opentimestamps']['status']} (verified_on_chain=False)")
        print(f"   - pre_timestamp.proofcam -> {r_pre['verdict']} | ots={r_pre['opentimestamps']['status']}")
        print(f"   - derivative_instagram_sim.jpg -> {r_ig['verdict']}")
        print(f"   - tampered_center_patch.jpg -> {r_tamper['verdict']}")


if __name__ == "__main__":
    test_merkle_inclusion_and_consistency_exhaustive()
    test_ots_and_hardened_offline_bundle()
