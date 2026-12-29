#!/usr/bin/env python3
"""
ProofCam Protocol v1.1 — Strict Reference Cryptography, AcceptanceV1 & Golden Fixture Generator.

Addresses Round 3 Council Review:
- Strict COSE_Sign1 profile: protected header = {1: -7 (ES256), 4: kid}, mandatory CBOR tag 18.
- Full `AcceptanceV1` server signature schema & verification.
- Strict application-level schema & visibility validator (rejects private+plaintext, lookup_id mismatch, etc.).
- Real decodable JPEG golden test bundle under `protocol/test-vectors/private-exact/`.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
from pathlib import Path
from typing import Any

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CAPABILITY_SALT = b"ProofCam-v1-Capability-Salt"
INFO_LOOKUP = b"proofcam-lookup-v1"
INFO_ENC = b"proofcam-enc-v1"
AAD_DOMAIN = "proofcam-private-evidence-v1"

MAX_RECEIPT_BYTES = 16384
SUPPORTED_VERSIONS = {1}


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def cbor_canonical(obj: Any) -> bytes:
    return cbor2.dumps(obj, canonical=True)


def derive_capability_keys(secret: bytes) -> tuple[bytes, bytes]:
    if len(secret) != 16:
        raise ValueError(f"Expected 16-byte (128-bit) capability secret, got {len(secret)} bytes")
    lookup_id = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=CAPABILITY_SALT,
        info=INFO_LOOKUP,
    ).derive(secret)
    enc_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=CAPABILITY_SALT,
        info=INFO_ENC,
    ).derive(secret)
    return lookup_id, enc_key


def build_private_aad(lookup_id: bytes, creator_id: bytes, device_key_id: bytes) -> bytes:
    return cbor_canonical([AAD_DOMAIN, lookup_id, creator_id, device_key_id])


def encrypt_private_evidence(
    evidence: dict[str, Any],
    enc_key: bytes,
    lookup_id: bytes,
    creator_id: bytes,
    device_key_id: bytes,
    nonce: bytes | None = None,
) -> tuple[bytes, bytes]:
    if nonce is None:
        nonce = os.urandom(12)
    plaintext = cbor_canonical(evidence)
    aad = build_private_aad(lookup_id, creator_id, device_key_id)
    ct = AESGCM(enc_key).encrypt(nonce, plaintext, aad)
    return nonce, ct


def decrypt_private_evidence(
    nonce: bytes,
    ciphertext: bytes,
    enc_key: bytes,
    lookup_id: bytes,
    creator_id: bytes,
    device_key_id: bytes,
) -> dict[str, Any]:
    aad = build_private_aad(lookup_id, creator_id, device_key_id)
    pt = AESGCM(enc_key).decrypt(nonce, ciphertext, aad)
    return cbor2.loads(pt)


def _der_to_raw_p256(der_sig: bytes) -> bytes:
    r, s = decode_dss_signature(der_sig)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _raw_p256_to_der(raw_sig: bytes) -> bytes:
    if len(raw_sig) != 64:
        raise ValueError("Expected 64-byte raw P-256 signature")
    r = int.from_bytes(raw_sig[:32], "big")
    s = int.from_bytes(raw_sig[32:], "big")
    return encode_dss_signature(r, s)


def cose_sign1_es256(payload: bytes, private_key: ec.EllipticCurvePrivateKey, kid: bytes) -> bytes:
    """
    Strict ProofCam COSE_Sign1 profile:
    - Mandatory CBOR tag 18
    - Protected header: {1: -7 (ES256), 4: kid}
    - Unprotected header: {} (empty map)
    """
    protected = cbor_canonical({1: -7, 4: kid})
    unprotected: dict[int, Any] = {}
    sig_structure = cbor_canonical(["Signature1", protected, b"", payload])
    der_sig = private_key.sign(sig_structure, ec.ECDSA(hashes.SHA256()))
    raw_sig = _der_to_raw_p256(der_sig)
    return cbor_canonical(cbor2.CBORTag(18, [protected, unprotected, payload, raw_sig]))


def cose_verify1_es256(cose_bytes: bytes, public_key: ec.EllipticCurvePublicKey) -> tuple[bytes, bytes]:
    if len(cose_bytes) > MAX_RECEIPT_BYTES:
        raise ValueError(f"COSE object exceeds {MAX_RECEIPT_BYTES} byte limit")
    obj = cbor2.loads(cose_bytes)
    if not isinstance(obj, cbor2.CBORTag) or obj.tag != 18:
        raise ValueError("Strict ProofCam COSE profile requires CBOR tag 18 (COSE_Sign1)")
    arr = obj.value
    if not isinstance(arr, (list, tuple)) or len(arr) != 4:
        raise ValueError("Malformed COSE_Sign1 array")
    protected, unprotected, payload, raw_sig = arr
    if not isinstance(protected, bytes) or not isinstance(payload, bytes) or not isinstance(raw_sig, bytes):
        raise ValueError("Invalid COSE_Sign1 element types")
    if unprotected != {}:
        raise ValueError("Strict ProofCam COSE profile requires empty unprotected header")
    prot_map = cbor2.loads(protected)
    if set(prot_map.keys()) != {1, 4}:
        raise ValueError(f"Unexpected COSE protected headers: {list(prot_map.keys())}")
    if prot_map[1] != -7:
        raise ValueError(f"Unsupported COSE alg: {prot_map[1]}")
    kid = prot_map[4]
    if not isinstance(kid, bytes) or len(kid) != 16:
        raise ValueError("COSE protected kid must be 16 bytes")
    sig_structure = cbor_canonical(["Signature1", protected, b"", payload])
    public_key.verify(_raw_p256_to_der(raw_sig), sig_structure, ec.ECDSA(hashes.SHA256()))
    return payload, kid


def validate_receipt_schema(
    receipt: dict[str, Any],
    expected_lookup_id: bytes,
    protected_kid: bytes,
    expected_creator_id: bytes,
) -> None:
    """Strict application-level schema & security-invariant validator."""
    if not isinstance(receipt, dict):
        raise ValueError("Receipt payload must be a map")
    if receipt.get("v") not in SUPPORTED_VERSIONS:
        raise ValueError(f"Unsupported receipt version: {receipt.get('v')}")
    if receipt.get("lookup_id") != expected_lookup_id:
        raise ValueError("Receipt lookup_id does not match requested lookup_id")
    if receipt.get("device_key_id") != protected_kid:
        raise ValueError("Protected COSE kid disagrees with receipt device_key_id")
    if receipt.get("creator_id") != expected_creator_id:
        raise ValueError("Receipt creator_id does not match bound creator")

    vis = receipt.get("visibility")
    ev = receipt.get("evidence")
    if not isinstance(ev, dict):
        raise ValueError("Missing evidence object")
    ev_mode = ev.get("mode")

    if vis == "private":
        if ev_mode != "encrypted_v1":
            raise ValueError(f"Private receipt MUST use encrypted_v1 evidence, got {ev_mode!r}")
        if not isinstance(ev.get("nonce"), bytes) or len(ev["nonce"]) != 12:
            raise ValueError("Encrypted evidence requires 12-byte nonce")
        if not isinstance(ev.get("ciphertext"), bytes) or len(ev["ciphertext"]) < 16:
            raise ValueError("Encrypted evidence requires valid ciphertext")
        # Ensure no plaintext sensitive hashes leaked into outer capture map
        cap = receipt.get("capture", {})
        if "source_capture_sha256" in cap or "final_sha256" in cap:
            raise ValueError("Private receipt leaked plaintext hash outside encrypted blob")
    elif vis == "public_promo":
        if ev_mode != "plaintext_v1":
            raise ValueError(f"Public promo receipt expects plaintext_v1, got {ev_mode!r}")
    else:
        raise ValueError(f"Unknown receipt visibility: {vis!r}")


def validate_acceptance_v1(
    acceptance: dict[str, Any],
    receipt_cose: bytes,
    protected_service_kid: bytes,
) -> None:
    if acceptance.get("v") != 1:
        raise ValueError(f"Unsupported AcceptanceV1 version: {acceptance.get('v')}")
    if acceptance.get("receipt_cose_sha256") != hashlib.sha256(receipt_cose).digest():
        raise ValueError("AcceptanceV1 receipt_cose_sha256 mismatch")
    if acceptance.get("service_signing_key_id") != protected_service_kid:
        raise ValueError("AcceptanceV1 protected kid mismatch")
    if acceptance.get("attestation_verified") is not True:
        raise ValueError("AcceptanceV1 indicates attestation was not verified")


def validate_creator_binding_v1(
    binding: dict[str, Any],
    protected_service_kid: bytes,
    expected_binding_id: str | None = None,
) -> None:
    if binding.get("v") != 1:
        raise ValueError(f"Unsupported CreatorBindingV1 version: {binding.get('v')}")
    if binding.get("service_signing_key_id") != protected_service_kid:
        raise ValueError("CreatorBindingV1 protected service kid mismatch")
    if expected_binding_id is not None and binding.get("binding_id") != expected_binding_id:
        raise ValueError("CreatorBindingV1 binding_id mismatch")
    if not isinstance(binding.get("creator_id"), bytes) or len(binding["creator_id"]) != 16:
        raise ValueError("CreatorBindingV1 requires 16-byte creator_id")
    if not isinstance(binding.get("device_key_id"), bytes) or len(binding["device_key_id"]) != 16:
        raise ValueError("CreatorBindingV1 requires 16-byte device_key_id")
    pub = binding.get("device_pubkey_sec1")
    if not isinstance(pub, bytes) or len(pub) != 65 or pub[0] != 0x04:
        raise ValueError("CreatorBindingV1 requires 65-byte uncompressed P-256 device_pubkey_sec1")
    links = binding.get("verified_official_links")
    if not isinstance(links, list) or not all(isinstance(u, str) and u.startswith("https://") for u in links):
        raise ValueError("CreatorBindingV1 official links must be https:// strings")


def pubkey_to_sec1(pub: ec.EllipticCurvePublicKey) -> bytes:
    nums = pub.public_numbers()
    return b"\x04" + nums.x.to_bytes(32, "big") + nums.y.to_bytes(32, "big")


def generate_golden_fixtures(root: Path) -> dict[str, Any]:
    """Generate both v1_vectors.json and real decodable JPEG golden fixture bundle."""
    import sys
    sys.path.insert(0, str(root.parent))
    from PIL import Image
    from benchmarks.corpus.generate_corpus import generate_corpus
    from benchmarks.matching.multiscale_v2 import compute_multiscale_v2
    from benchmarks.watermark.dct_wm import WatermarkConfig, embed_dct_watermark

    secret = bytes.fromhex("00112233445566778899aabbccddeeff")
    creator_id = bytes.fromhex("11111111222233334444555555555555")
    device_key_id = bytes.fromhex("aaaaaaaabbbbccccddddeeeeeeeeeeee")
    service_key_id = bytes.fromhex("55555555666677778888999999999999")
    challenge_id = bytes.fromhex("99887766554433221100ffeeddccbbaa")
    nonce = bytes.fromhex("0102030405060708090a0b0c")

    # Build a real watermarked JPEG fixture from our deterministic corpus
    corpus = generate_corpus(width=900, height=1200)
    src_img = corpus["positives"][3][1]  # mirror_architecture (rich edges & portrait subject)
    buf_src = io.BytesIO()
    src_img.save(buf_src, format="JPEG", quality=98)
    source_sha256 = hashlib.sha256(buf_src.getvalue()).digest()

    wm_cfg = WatermarkConfig(payload_bits=128)
    marked_img = embed_dct_watermark(src_img, secret, wm_cfg)
    buf_exp = io.BytesIO()
    marked_img.save(buf_exp, format="JPEG", quality=95)
    export_bytes = buf_exp.getvalue()
    export_img = Image.open(io.BytesIO(export_bytes)).convert("RGB")
    final_sha256 = hashlib.sha256(export_bytes).digest()

    ms_desc = compute_multiscale_v2(export_img)

    lookup_id, enc_key = derive_capability_keys(secret)

    private_evidence = {
        "media_type": "image/jpeg",
        "final_sha256": final_sha256,
        "source_capture_sha256": source_sha256,
        "width": export_img.width,
        "height": export_img.height,
        "visual_descriptor": {
            "alg": "proofcam-msgrid-v2",
            "bytes": ms_desc.to_bytes(),
        },
    }
    nonce_out, ciphertext = encrypt_private_evidence(
        private_evidence, enc_key, lookup_id, creator_id, device_key_id, nonce=nonce
    )

    device_priv = ec.derive_private_key(int("42" * 32, 16), ec.SECP256R1())
    device_pub = device_priv.public_key()
    service_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
    service_pub = service_priv.public_key()

    receipt = {
        "v": 1,
        "lookup_id": lookup_id,
        "creator_id": creator_id,
        "device_key_id": device_key_id,
        "visibility": "private",
        "capture": {
            "source": "in_app_camera",
            "camera_mode": "rear_lidar",
            "depth_evidence": "consistentWith3DScene",
            "depth_policy_v": 1,
            "processing": {
                "policy": "basic_adjustments_v1",
                "operations": ["crop", "exposure"],
                "generative_processing": False,
                "external_import": False,
            },
        },
        "watermark": {
            "scheme": "proofcam-dct-norm512-v1",
            "payload_bits": 128,
        },
        "freshness": {
            "challenge_id": challenge_id,
            "captured_at_claimed": "2026-12-27T01:00:00Z",
        },
        "evidence": {
            "mode": "encrypted_v1",
            "nonce": nonce_out,
            "ciphertext": ciphertext,
        },
    }
    receipt_cbor = cbor_canonical(receipt)
    receipt_cose = cose_sign1_es256(receipt_cbor, device_priv, device_key_id)

    acceptance = {
        "v": 1,
        "receipt_cose_sha256": hashlib.sha256(receipt_cose).digest(),
        "registered_at": "2026-12-27T01:00:02Z",
        "creator_binding_id": "binding-founder-001",
        "device_enrollment_id": "enroll-iphone16pro-001",
        "attestation_policy_version": 1,
        "attestation_verified": True,
        "service_signing_key_id": service_key_id,
    }
    acceptance_cbor = cbor_canonical(acceptance)
    acceptance_cose = cose_sign1_es256(acceptance_cbor, service_priv, service_key_id)

    creator_binding = {
        "v": 1,
        "binding_id": "binding-founder-001",
        "creator_id": creator_id,
        "device_key_id": device_key_id,
        "device_pubkey_sec1": pubkey_to_sec1(device_pub),
        "verified_handle": "@DemoCreator",
        "display_name": "Demo Verified Creator",
        "verified_official_links": ["https://example.com/official"],
        "verification_method": "dns_txt_v1",
        "issued_at": "2026-12-26T00:00:00Z",
        "valid_until": "2027-12-26T00:00:00Z",
        "is_test_fixture": True,
        "service_signing_key_id": service_key_id,
    }
    creator_binding_cbor = cbor_canonical(creator_binding)
    creator_binding_cose = cose_sign1_es256(creator_binding_cbor, service_priv, service_key_id)

    # Full end-to-end strict validation check (anchored ONLY on service_pub trust root!)
    b_payload, b_kid = cose_verify1_es256(creator_binding_cose, service_pub)
    v_binding = cbor2.loads(b_payload)
    validate_creator_binding_v1(v_binding, b_kid, expected_binding_id="binding-founder-001")

    a_payload, a_kid = cose_verify1_es256(acceptance_cose, service_pub)
    v_acceptance = cbor2.loads(a_payload)
    validate_acceptance_v1(v_acceptance, receipt_cose, a_kid)
    assert v_acceptance["creator_binding_id"] == v_binding["binding_id"]

    v_payload, v_kid = cose_verify1_es256(receipt_cose, device_pub)
    v_receipt = cbor2.loads(v_payload)
    validate_receipt_schema(v_receipt, lookup_id, v_kid, v_binding["creator_id"])

    dec = decrypt_private_evidence(
        v_receipt["evidence"]["nonce"],
        v_receipt["evidence"]["ciphertext"],
        enc_key,
        lookup_id,
        creator_id,
        device_key_id,
    )
    assert dec["final_sha256"] == final_sha256

    # Save golden bundle under protocol/test-vectors/private-exact/
    tv_dir = root / "test-vectors"
    pe_dir = tv_dir / "private-exact"
    pe_dir.mkdir(parents=True, exist_ok=True)
    (pe_dir / "export.jpg").write_bytes(export_bytes)
    (pe_dir / "receipt.cose").write_bytes(receipt_cose)
    (pe_dir / "acceptance.cose").write_bytes(acceptance_cose)
    (pe_dir / "creator_binding.cose").write_bytes(creator_binding_cose)

    # Save also a simulated Instagram derivative & a tampered image for live browser testing!
    from benchmarks.transforms.pipeline import TRANSFORMS
    ig_img = TRANSFORMS["sim_instagram"][1](export_img)
    ig_buf = io.BytesIO()
    ig_img.save(ig_buf, format="JPEG", quality=75)
    (pe_dir / "derivative_instagram_sim.jpg").write_bytes(ig_buf.getvalue())

    tamper_img = TRANSFORMS["adversarial_center_tamper"][1](export_img)
    tp_buf = io.BytesIO()
    tamper_img.save(tp_buf, format="JPEG", quality=82)
    (pe_dir / "tampered_center_patch.jpg").write_bytes(tp_buf.getvalue())

    # Precompute exact COSE Sig_structure bytes for simple Web Crypto parity testing too
    prot_r = cbor_canonical({1: -7, 4: device_key_id})
    sig_struct_r = cbor_canonical(["Signature1", prot_r, b"", receipt_cbor])
    prot_a = cbor_canonical({1: -7, 4: service_key_id})
    sig_struct_a = cbor_canonical(["Signature1", prot_a, b"", acceptance_cbor])

    vectors = {
        "spec_version": "proofcam-protocol-v1.1",
        "creator_profile": {
            "creator_id_hex": creator_id.hex(),
            "handle": "@DemoCreator",
            "display_name": "Demo Verified Creator",
            "official_links": ["https://example.com/official"],
            "verified_binding": True,
        },
        "hkdf": {
            "salt_utf8": CAPABILITY_SALT.decode("utf-8"),
            "secret_hex": secret.hex(),
            "secret_b64url": b64u_encode(secret),
            "lookup_id_hex": lookup_id.hex(),
            "lookup_id_b64url": b64u_encode(lookup_id),
            "receipt_enc_key_hex": enc_key.hex(),
        },
        "aead": {
            "aad_hex": build_private_aad(lookup_id, creator_id, device_key_id).hex(),
            "nonce_hex": nonce_out.hex(),
            "plaintext_cbor_hex": cbor_canonical(private_evidence).hex(),
            "ciphertext_hex": ciphertext.hex(),
        },
        "cose_sign1": {
            "device_key_id_hex": device_key_id.hex(),
            "device_pubkey_sec1_hex": pubkey_to_sec1(device_pub).hex(),
            "receipt_cbor_hex": receipt_cbor.hex(),
            "receipt_cose_hex": receipt_cose.hex(),
            "receipt_sig_structure_hex": sig_struct_r.hex(),
            "service_key_id_hex": service_key_id.hex(),
            "service_pubkey_sec1_hex": pubkey_to_sec1(service_pub).hex(),
            "acceptance_cbor_hex": acceptance_cbor.hex(),
            "acceptance_cose_hex": acceptance_cose.hex(),
            "acceptance_sig_structure_hex": sig_struct_a.hex(),
            "creator_binding_cbor_hex": creator_binding_cbor.hex(),
            "creator_binding_cose_hex": creator_binding_cose.hex(),
        },
        "asset": {
            "final_sha256_hex": final_sha256.hex(),
            "msgrid_v2_hex": ms_desc.to_bytes().hex(),
            "width": export_img.width,
            "height": export_img.height,
        },
        "share_url_example": f"https://verify.proofcam.app/r/{b64u_encode(lookup_id)}#s={b64u_encode(secret)}",
    }
    (tv_dir / "v1_vectors.json").write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")
    (pe_dir / "expected.json").write_text(
        json.dumps(
            {
                "export.jpg": "green_exact",
                "derivative_instagram_sim.jpg": "blue_strong_visual_match",
                "tampered_center_patch.jpg": "amber_visual_differences",
            },
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )
    return vectors


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    vec = generate_golden_fixtures(root)
    print("✅ Generated & strictly validated ProofCam v1.1 golden fixtures (with real decodable JPEGs):")
    print(f"   lookup_id:  {vec['hkdf']['lookup_id_hex']}")
    print(f"   final_sha:  {vec['asset']['final_sha256_hex'][:24]}...")
    print(f"   msgrid_v2:  {len(bytes.fromhex(vec['asset']['msgrid_v2_hex']))} bytes")
    print(f"   share_url:  {vec['share_url_example']}")
