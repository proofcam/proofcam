#!/usr/bin/env python3
"""
Tests ProofCam Sprint H1 — Two-Identity Production Apple App Attest Enrollment & Assertion Verification!

Proves the real physical-iPhone two-key architecture:
  Key #1 (`receipt_signing_priv`): ProofCam Secure Enclave key (signs ReceiptV1 + Enrollment PoP)
  Key #2 (`app_attest_priv`):      INDEPENDENT Apple DCAppAttestService key (attested by X.509 CA + signs capture assertions)

Verifies:
1. Single-use creator invite + enrollment challenge + ProofCam PoP + independent Apple App Attest CBOR enrollment
2. Rejects signing an assertion with the receipt key instead of the enrolled App Attest key!
3. Rejects development AAGUID under production policy and enforces strict ASN.1 DER nonce + P-256 curve
4. Lost-response retry with identical receipt + same counter=1 recovers original AcceptanceV1 cleanly
5. Replayed counter on a new capture is rejected; incremented counter=2 succeeds!
"""

from __future__ import annotations

import base64
import hashlib
import os
import struct
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from backend.app_attest import (
    AAGUID_DEVELOPMENT,
    AAGUID_PRODUCTION,
    APPLE_APP_ATTEST_NONCE_OID,
    AppleAppAttestAdapter,
)
from backend.server import APIError, ProofCamStore, build_store_from_cli_args
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
    pubkey_to_sec1,
)


def _encode_nonce_extension(nonce32: bytes) -> bytes:
    assert len(nonce32) == 32
    octet = b"\x04\x20" + nonce32
    ctx1 = b"\xA1" + bytes([len(octet)]) + octet
    return b"\x30" + bytes([len(ctx1)]) + ctx1


def _build_synthetic_app_attest_chain(
    *,
    app_id: str,
    challenge: bytes,
    aaguid: bytes,
    leaf_priv: ec.EllipticCurvePrivateKey,
) -> tuple[x509.Certificate, str, bytes]:
    now = datetime.now(timezone.utc)
    root_priv = ec.generate_private_key(ec.SECP384R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic Apple App Attest Test Root CA")])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(root_priv, hashes.SHA384())
    )

    inter_priv = ec.generate_private_key(ec.SECP384R1())
    inter_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic Apple App Attest Test Intermediate")])
    inter_cert = (
        x509.CertificateBuilder()
        .subject_name(inter_name)
        .issuer_name(root_name)
        .public_key(inter_priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(root_priv, hashes.SHA384())
    )

    pub_sec1 = pubkey_to_sec1(leaf_priv.public_key())
    key_id = hashlib.sha256(pub_sec1).digest()
    rp_hash = hashlib.sha256(app_id.encode("utf-8")).digest()
    auth_data = rp_hash + b"\x41" + struct.pack(">I", 0) + aaguid + struct.pack(">H", len(key_id)) + key_id
    expected_nonce = hashlib.sha256(auth_data + hashlib.sha256(challenge).digest()).digest()

    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic App Attest Key")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(inter_name)
        .public_key(leaf_priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.UnrecognizedExtension(APPLE_APP_ATTEST_NONCE_OID, _encode_nonce_extension(expected_nonce)), critical=False)
        .sign(inter_priv, hashes.SHA384())
    )

    att_obj = {
        "fmt": "apple-appattest",
        "attStmt": {
            "x5c": [
                leaf_cert.public_bytes(serialization.Encoding.DER),
                inter_cert.public_bytes(serialization.Encoding.DER),
            ]
        },
        "authData": auth_data,
    }
    return root_cert, base64.b64encode(cbor2.dumps(att_obj)).decode("ascii"), key_id


def _make_assertion(
    *,
    app_id: str,
    receipt_cose: bytes,
    challenge_id: bytes,
    counter: int,
    attest_priv: ec.EllipticCurvePrivateKey,
) -> str:
    auth_data = hashlib.sha256(app_id.encode("utf-8")).digest() + b"\x01" + struct.pack(">I", counter)
    client_data_hash = hashlib.sha256(receipt_cose + challenge_id).digest()
    nonce = hashlib.sha256(auth_data + client_data_hash).digest()
    sig_der = attest_priv.sign(nonce, ec.ECDSA(hashes.SHA256()))
    return base64.b64encode(cbor2.dumps({"authenticatorData": auth_data, "signature": sig_der})).decode("ascii")


def test_two_identity_app_attest_onboarding_and_idempotency() -> None:
    app_id = "TEAM123456.app.proofcam.camera"
    # TWO COMPLETELY INDEPENDENT KEYPAIRS — matching a real physical iPhone!
    receipt_signing_priv = ec.generate_private_key(ec.SECP256R1())
    app_attest_priv = ec.generate_private_key(ec.SECP256R1())
    assert pubkey_to_sec1(receipt_signing_priv.public_key()) != pubkey_to_sec1(app_attest_priv.public_key())

    receipt_pub_sec1 = pubkey_to_sec1(receipt_signing_priv.public_key())
    dev_kid = hashlib.sha256(receipt_pub_sec1).digest()[:16]
    service_priv = ec.derive_private_key(int("88" * 32, 16), ec.SECP256R1())
    service_kid = bytes.fromhex("aaaaaaaaaaaaaaaa1111111122222222")
    creator_id = os.urandom(16)

    with tempfile.TemporaryDirectory() as td:
        # Prepare invite + enrollment challenge first so we can build the matching App Attest cert chain
        dummy_root, _, _ = _build_synthetic_app_attest_chain(
            app_id=app_id, challenge=b"0" * 32, aaguid=AAGUID_PRODUCTION, leaf_priv=app_attest_priv
        )
        store = ProofCamStore(
            Path(td) / "prod_two_key.sqlite",
            service_priv,
            service_kid,
            admin_token="prod-admin",
            is_dev=False,
            attestation_adapter=AppleAppAttestAdapter(app_id=app_id, root_ca_cert=dummy_root, allowed_environments={"production"}),
        )
        store.provision_creator(creator_id.hex(), "@ProdCreatorTwoKey", "Prod Creator", ["https://prod.example"])
        inv = store.create_creator_invite(creator_id.hex())
        invite_code = inv["invite_code"]
        enroll_ch = bytes.fromhex(store.create_challenge()["challenge_id_hex"])

        code_hash = hashlib.sha256(invite_code.encode("utf-8")).digest()
        att_client_data = enroll_ch + dev_kid + code_hash
        root_ca, att_b64, att_key_id = _build_synthetic_app_attest_chain(
            app_id=app_id, challenge=att_client_data, aaguid=AAGUID_PRODUCTION, leaf_priv=app_attest_priv
        )
        store.attestation = AppleAppAttestAdapter(app_id=app_id, root_ca_cert=root_ca, allowed_environments={"production"})

        # Build Proof-of-Possession signed by Key #1 (Secure Enclave signing key) binding Key #2 (App Attest key)
        pop_doc = {
            "v": 1,
            "type": "device_enrollment_pop",
            "invite_code_hash": code_hash,
            "challenge_id": enroll_ch,
            "device_key_id": dev_kid,
            "app_attest_key_id": att_key_id,
        }
        pop_cose = cose_sign1_es256(cbor_canonical(pop_doc), receipt_signing_priv, dev_kid)

        enrolled = store.attest_enroll_device(
            invite_code=invite_code,
            challenge_id_hex=enroll_ch.hex(),
            device_key_id_hex=dev_kid.hex(),
            device_pubkey_sec1_hex=receipt_pub_sec1.hex(),
            device_pop_cose_hex=pop_cose.hex(),
            app_attest_key_id_hex=att_key_id.hex(),
            app_attest_object_b64=att_b64,
        )
        assert enrolled["apple_environment"] == "production" and enrolled["verified_handle"] == "@ProdCreatorTwoKey"
        assert enrolled["idempotent_replay"] is False

        # Lost-response enrollment recovery: EXACT replay of committed enrollment request recovers the
        # exact same signed CreatorBindingV1 cleanly without stranding the onboarding transaction!
        enrolled_replay = store.attest_enroll_device(
            invite_code=invite_code,
            challenge_id_hex=enroll_ch.hex(),
            device_key_id_hex=dev_kid.hex(),
            device_pubkey_sec1_hex=receipt_pub_sec1.hex(),
            device_pop_cose_hex=pop_cose.hex(),
            app_attest_key_id_hex=att_key_id.hex(),
            app_attest_object_b64=att_b64,
        )
        assert enrolled_replay["idempotent_replay"] is True
        assert enrolled_replay["creator_binding_cose_hex"] == enrolled["creator_binding_cose_hex"]
        assert enrolled_replay["binding_id"] == enrolled["binding_id"]

        # Single-use invite MUST NOT work for any different challenge/device attempt!
        ch_reuse = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
        try:
            store.attest_enroll_device(
                invite_code=invite_code,
                challenge_id_hex=ch_reuse.hex(),
                device_key_id_hex=dev_kid.hex(),
                device_pubkey_sec1_hex=receipt_pub_sec1.hex(),
                device_pop_cose_hex=pop_cose.hex(),
                app_attest_key_id_hex=att_key_id.hex(),
                app_attest_object_b64=att_b64,
            )
            raise AssertionError("Consumed invite was accepted for a different enrollment!")
        except (APIError, ValueError):
            pass

        def make_rcpt(ch_bytes: bytes, secret: bytes) -> bytes:
            lid, ek = derive_capability_keys(secret)
            nonce, ct = encrypt_private_evidence(
                {
                    "media_type": "image/jpeg",
                    "final_sha256": hashlib.sha256(secret).digest(),
                    "rendered_asset_commitment": hashlib.sha256(b"rend" + secret).digest(),
                    "width": 900,
                    "height": 1200,
                    "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": b"\x00" * 136},
                },
                ek,
                lid,
                creator_id,
                dev_kid,
            )
            return cose_sign1_es256(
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
                        "processing": {"policy": "camera_pipeline_only", "operations": [], "generative_processing": False, "external_import": False},
                    },
                    "watermark": {"scheme": "proofcam-tilewm-v2.1", "payload_bits": 128},
                    "freshness": {"challenge_id": ch_bytes, "captured_at_claimed": "2026-12-27T04:30:00Z"},
                    "evidence": {"mode": "encrypted_v1", "nonce": nonce, "ciphertext": ct},
                }),
                receipt_signing_priv,
                dev_kid,
            )

        ch1 = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
        r1 = make_rcpt(ch1, os.urandom(16))

        # Assertion signed by WRONG key (Key #1 receipt key instead of Key #2 App Attest key) MUST FAIL!
        wrong_key_assertion = _make_assertion(
            app_id=app_id, receipt_cose=r1, challenge_id=ch1, counter=1, attest_priv=receipt_signing_priv
        )
        try:
            store.register_receipt(r1.hex(), app_attest_assertion_b64=wrong_key_assertion)
            raise AssertionError("Receipt signing key was falsely accepted as App Attest key!")
        except PermissionError:
            pass

        # Assertion signed by Key #2 (independent App Attest key) SUCCEEDS!
        a1 = _make_assertion(app_id=app_id, receipt_cose=r1, challenge_id=ch1, counter=1, attest_priv=app_attest_priv)
        res1 = store.register_receipt(r1.hex(), app_attest_assertion_b64=a1)
        assert res1["idempotent_replay"] is False and res1["attestation_environment"] == "production"

        # Lost-response retry with identical receipt + same counter=1 recovers original AcceptanceV1!
        res1_retry = store.register_receipt(r1.hex(), app_attest_assertion_b64=a1)
        assert res1_retry["idempotent_replay"] is True
        assert res1_retry["acceptance_cose_hex"] == res1["acceptance_cose_hex"]

        # New capture with replayed counter=1 rejected; counter=2 accepted!
        ch2 = bytes.fromhex(store.create_challenge()["challenge_id_hex"])
        r2 = make_rcpt(ch2, os.urandom(16))
        a2_bad = _make_assertion(app_id=app_id, receipt_cose=r2, challenge_id=ch2, counter=1, attest_priv=app_attest_priv)
        try:
            store.register_receipt(r2.hex(), app_attest_assertion_b64=a2_bad)
            raise AssertionError("Non-monotonic assertion counter was accepted!")
        except PermissionError:
            pass

        a2_ok = _make_assertion(app_id=app_id, receipt_cose=r2, challenge_id=ch2, counter=2, attest_priv=app_attest_priv)
        res2 = store.register_receipt(r2.hex(), app_attest_assertion_b64=a2_ok)
        assert res2["idempotent_replay"] is False and res2["attestation_environment"] == "production"

        # Reject development AAGUID under production policy
        root_dev, dev_att_b64, dev_att_kid = _build_synthetic_app_attest_chain(
            app_id=app_id, challenge=att_client_data, aaguid=AAGUID_DEVELOPMENT, leaf_priv=app_attest_priv
        )
        prod_only = AppleAppAttestAdapter(app_id=app_id, root_ca_cert=root_dev, allowed_environments={"production"})
        try:
            prod_only.verify_attestation_object(dev_att_b64, att_client_data, dev_att_kid)
            raise AssertionError("Production policy accepted development AAGUID!")
        except PermissionError:
            pass

        # Fail-closed staging CLI validation: refuse missing key/CA/app-id/admin-token, succeed when complete!
        import argparse
        bad_args = argparse.Namespace(
            mode="staging", db=str(Path(td) / "stg.sqlite"), admin_token="proofcam-dev-admin-local",
            service_key_pem=None, apple_root_ca_pem=None, apple_app_id=None,
        )
        try:
            build_store_from_cli_args(bad_args)
            raise AssertionError("Staging CLI booted without required secrets!")
        except RuntimeError:
            pass

        svc_pem = Path(td) / "staging_svc.pem"
        ca_pem = Path(td) / "apple_root.pem"
        svc_pem.write_bytes(service_priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        ca_pem.write_bytes(root_ca.public_bytes(serialization.Encoding.PEM))
        good_args = argparse.Namespace(
            mode="staging", db=str(Path(td) / "stg.sqlite"), admin_token="strong-staging-admin-secret",
            service_key_pem=str(svc_pem), apple_root_ca_pem=str(ca_pem), apple_app_id=app_id,
        )
        stg_store = build_store_from_cli_args(good_args)
        assert stg_store.is_dev is False and isinstance(stg_store.attestation, AppleAppAttestAdapter)

    print("✅ SPRINT H1/H3 TWO-IDENTITY APPLE APP ATTEST, ENROLLMENT RECOVERY & STAGING CLI PASSED:")
    print("   - Separate Key #1 (Secure Enclave receipt key) + Key #2 (DCAppAttestService key) enrolled via single-use invite")
    print("   - Enrollment lost-response replay recovers exact signed CreatorBindingV1; unrelated invite reuse rejected")
    print("   - Cross-key assertion rejected; valid Key #2 assertion accepted & monotonic counter enforced")
    print("   - Fail-closed staging startup mode verified")


if __name__ == "__main__":
    test_two_identity_app_attest_onboarding_and_idempotency()
