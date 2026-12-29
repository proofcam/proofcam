#!/usr/bin/env python3
"""
ProofCam Sprint G — Production Apple App Attest Verifier (`backend/app_attest.py`).

Implements Apple's documented App Attest server-side verification:
1. Initial key enrollment (`verify_attestation_object`):
   - Decodes CBOR attestation object (`fmt == "apple-appattest"`, `attStmt.x5c`, `authData`).
   - Validates leaf -> intermediate -> pinned Apple App Attest Root CA X.509 certificate chain
     (validity window, signatures, and basicConstraints).
   - Verifies leaf certificate nonce extension OID `1.2.840.113635.100.8.2` equals
     `SHA256(authData || clientDataHash)`.
   - Verifies `rpIdHash == SHA256(f"{team_id}.{bundle_id}")`, `signCount == 0`,
     `AAGUID` matches Apple development (`appattestdevelop`) or production (`appattest\\x00...`),
     and extracts the attested P-256 public key (65-byte uncompressed SEC1) + credential ID
     (`key_id == SHA256(public_key_sec1)`).
2. Per-capture assertion (`verify_capture_assertion`):
   - Decodes CBOR assertion (`authenticatorData`, `signature`).
   - Verifies `rpIdHash`, strictly monotonic `signCount > prev_counter`, and ECDSA-SHA256
     signature over `authenticatorData || SHA256(clientData)` using the enrolled device key!
"""

from __future__ import annotations

import base64
import hashlib
import struct
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import cbor2
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID, ObjectIdentifier

APPLE_APP_ATTEST_NONCE_OID = ObjectIdentifier("1.2.840.113635.100.8.2")
AAGUID_DEVELOPMENT = b"appattestdevelop"           # 16 bytes
AAGUID_PRODUCTION = b"appattest\x00\x00\x00\x00\x00\x00\x00"  # 16 bytes


@dataclass
class VerifiedAttestationEnrollment:
    environment: str  # "apple_development" | "production"
    key_id: bytes
    public_key_sec1: bytes
    aaguid: bytes


@dataclass
class VerifiedAssertion:
    environment: str
    policy_version: int
    attestation_verified: bool
    new_counter: int
    verified_at: str


def _parse_asn1_nonce_extension(ext_value_der: bytes) -> bytes:
    """
    Apple App Attest extension (1.2.840.113635.100.8.2) value is DER:
      SEQUENCE { [1] EXPLICIT OCTET STRING (32-byte SHA-256 nonce) }
    Enforces exact DER length and complete consumption with zero trailing bytes.
    """
    b = ext_value_der
    if len(b) < 38 or b[0] != 0x30:
        raise ValueError("Invalid Apple App Attest nonce extension outer SEQUENCE")
    if b[1] < 0x80:
        seq_len, off = b[1], 2
    else:
        nbytes = b[1] & 0x7F
        if nbytes == 0 or 2 + nbytes > len(b):
            raise ValueError("Invalid outer SEQUENCE length")
        seq_len = int.from_bytes(b[2 : 2 + nbytes], "big")
        off = 2 + nbytes
    if off + seq_len != len(b):
        raise ValueError("Trailing bytes in Apple App Attest nonce extension")

    if off + 2 >= len(b) or b[off] != 0xA1:
        raise ValueError("Expected context-specific [1] tag in App Attest nonce extension")
    if b[off + 1] < 0x80:
        ctx_len, off = b[off + 1], off + 2
    else:
        nbytes = b[off + 1] & 0x7F
        if nbytes == 0 or off + 2 + nbytes > len(b):
            raise ValueError("Invalid context [1] length in App Attest nonce extension")
        ctx_len = int.from_bytes(b[off + 2 : off + 2 + nbytes], "big")
        off = off + 2 + nbytes
    if off + ctx_len != len(b):
        raise ValueError("Context [1] length mismatch in App Attest nonce extension")

    if off + 2 > len(b) or b[off] != 0x04:
        raise ValueError("Expected OCTET STRING inside App Attest nonce extension")
    nlen = b[off + 1]
    if nlen != 32 or off + 2 + nlen != len(b):
        raise ValueError(f"Expected exact 32-byte nonce with no trailing bytes, got len={nlen}")
    return b[off + 2 : off + 2 + nlen]


def _pubkey_to_sec1(pub: ec.EllipticCurvePublicKey) -> bytes:
    return pub.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )


def _verify_cert_chain(x5c: list[bytes], pinned_root_ca: x509.Certificate, now: datetime | None = None) -> x509.Certificate:
    if len(x5c) < 2 or len(x5c) > 4:
        raise ValueError("App Attest x5c must contain between 2 and 4 certificates")
    certs = [x509.load_der_x509_certificate(der) for der in x5c]
    check_time = now or datetime.now(timezone.utc)
    if not (pinned_root_ca.not_valid_before_utc <= check_time <= pinned_root_ca.not_valid_after_utc):
        raise ValueError("Pinned App Attest Root CA certificate is expired or not yet valid")

    allowed_hashes = (hashes.SHA256, hashes.SHA384, hashes.SHA512)
    chain = certs + [pinned_root_ca]
    for i in range(len(certs)):
        child = chain[i]
        issuer = chain[i + 1]
        if not (child.not_valid_before_utc <= check_time <= child.not_valid_after_utc):
            raise ValueError(f"Certificate {i} expired or not yet valid")
        if child.issuer != issuer.subject:
            raise ValueError(f"Certificate {i} issuer mismatch")
        if i == 0:
            try:
                leaf_bc = child.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
                if leaf_bc.ca:
                    raise ValueError("Leaf App Attest certificate must not be a CA")
            except x509.ExtensionNotFound:
                pass
        else:
            bc = child.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
            if not bc.ca:
                raise ValueError(f"Intermediate certificate {i} missing CA basicConstraint")
            if bc.path_length is not None and bc.path_length < (i - 1):
                raise ValueError(f"Intermediate certificate {i} violates path_length constraint")
        sig_hash = child.signature_hash_algorithm
        if sig_hash is None or not isinstance(sig_hash, allowed_hashes):
            raise ValueError(f"Certificate {i} uses weak or unsupported signature hash algorithm")
        issuer_pub = issuer.public_key()
        if isinstance(issuer_pub, ec.EllipticCurvePublicKey):
            issuer_pub.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(sig_hash))
        else:
            raise ValueError("Unsupported CA key type (expected ECDSA)")
    return certs[0]


class AppleAppAttestAdapter:
    """
    Production/Staging Apple App Attest verifier.
    Strictly enforces App ID (`<team_id>.<bundle_id>`), X.509 cert chain to pinned Root CA,
    AAGUID environment policy, and monotonic assertion signCount!
    """

    def __init__(
        self,
        *,
        app_id: str,
        root_ca_cert: x509.Certificate,
        allowed_environments: set[str] | None = None,
        policy_version: int = 1,
    ):
        if "." not in app_id:
            raise ValueError("app_id must be '<TEAM_ID>.<BUNDLE_ID>'")
        self.app_id = app_id
        self.expected_rp_id_hash = hashlib.sha256(app_id.encode("utf-8")).digest()
        self.root_ca_cert = root_ca_cert
        self.allowed_environments = allowed_environments or {"production"}
        self.policy_version = policy_version

    def verify_attestation_object(
        self,
        attestation_b64: str,
        challenge_bytes: bytes,
        expected_key_id: bytes,
        *,
        now: datetime | None = None,
    ) -> VerifiedAttestationEnrollment:
        if not isinstance(attestation_b64, str) or len(attestation_b64) > 87_500:
            raise ValueError("App Attest object exceeds maximum allowed size")
        raw = base64.b64decode(attestation_b64, validate=True)
        if len(raw) > 65_536:
            raise ValueError("Decoded App Attest object exceeds 64 KiB limit")
        obj = cbor2.loads(raw)
        if not isinstance(obj, dict) or obj.get("fmt") != "apple-appattest":
            raise ValueError(f"Unsupported attestation fmt: {obj.get('fmt') if isinstance(obj, dict) else type(obj).__name__}")

        att_stmt = obj.get("attStmt") or {}
        x5c = att_stmt.get("x5c")
        auth_data = obj.get("authData")
        if not isinstance(x5c, list) or not isinstance(auth_data, bytes):
            raise ValueError("Missing x5c or authData in App Attest object")
        if len(auth_data) < 37 + 16 + 2 + 32:
            raise ValueError("Truncated authData in App Attest object")

        # 1. Verify X.509 certificate chain up to pinned Root CA & enforce P-256 leaf key
        leaf_cert = _verify_cert_chain(x5c, self.root_ca_cert, now=now)
        leaf_pub = leaf_cert.public_key()
        if not isinstance(leaf_pub, ec.EllipticCurvePublicKey) or not isinstance(leaf_pub.curve, ec.SECP256R1):
            raise ValueError("Leaf App Attest certificate must contain an EC P-256 (SECP256R1) public key")
        pub_sec1 = _pubkey_to_sec1(leaf_pub)

        # 2. Verify nonce extension == SHA256(authData || SHA256(challenge))
        client_data_hash = hashlib.sha256(challenge_bytes).digest()
        expected_nonce = hashlib.sha256(auth_data + client_data_hash).digest()
        ext = leaf_cert.extensions.get_extension_for_oid(APPLE_APP_ATTEST_NONCE_OID)
        cert_nonce = _parse_asn1_nonce_extension(ext.value.value)
        if cert_nonce != expected_nonce:
            raise ValueError("App Attest certificate nonce mismatch")

        # 3. Parse & validate authenticatorData
        rp_id_hash = auth_data[0:32]
        if rp_id_hash != self.expected_rp_id_hash:
            raise ValueError("App Attest rpIdHash does not match configured App ID")
        sign_count = struct.unpack(">I", auth_data[33:37])[0]
        if sign_count != 0:
            raise ValueError(f"Initial App Attest signCount must be 0, got {sign_count}")

        aaguid = auth_data[37:53]
        if aaguid == AAGUID_PRODUCTION:
            env = "production"
        elif aaguid == AAGUID_DEVELOPMENT:
            env = "apple_development"
        else:
            raise ValueError(f"Unknown App Attest AAGUID: {aaguid.hex()}")

        if env not in self.allowed_environments:
            raise PermissionError(f"App Attest environment '{env}' is not permitted by server policy {self.allowed_environments}")

        cred_id_len = struct.unpack(">H", auth_data[53:55])[0]
        if cred_id_len != 32 or len(auth_data) < 55 + cred_id_len:
            raise ValueError(f"Expected 32-byte App Attest credential ID, got len={cred_id_len}")
        cred_id = auth_data[55 : 55 + cred_id_len]
        if len(expected_key_id) != 32 or cred_id != expected_key_id:
            raise ValueError("App Attest credential ID does not match expected 32-byte key_id")
        if hashlib.sha256(pub_sec1).digest() != cred_id:
            raise ValueError("App Attest key_id does not equal SHA256(leaf_public_key)")

        return VerifiedAttestationEnrollment(
            environment=env,
            key_id=cred_id,
            public_key_sec1=pub_sec1,
            aaguid=aaguid,
        )

    def verify_capture_assertion(
        self,
        receipt_cose: bytes,
        challenge_id: bytes,
        assertion_b64: str | None,
        *,
        attested_pubkey: ec.EllipticCurvePublicKey | None = None,
        previous_counter: int = 0,
        enrolled_environment: str | None = None,
    ) -> VerifiedAssertion:
        if not assertion_b64:
            raise PermissionError("Missing required Apple App Attest capture assertion")
        if attested_pubkey is None:
            raise ValueError("attested_pubkey (independent App Attest key) is required for assertion verification")
        if not enrolled_environment or enrolled_environment not in self.allowed_environments:
            raise PermissionError(f"Enrolled attestation environment '{enrolled_environment}' is not permitted by server policy")

        raw = base64.b64decode(assertion_b64)
        if len(raw) > 8192:
            raise ValueError("Oversized Apple App Attest assertion CBOR")
        obj = cbor2.loads(raw)
        auth_data = obj.get("authenticatorData")
        sig_der = obj.get("signature")
        if not isinstance(auth_data, bytes) or len(auth_data) < 37 or not isinstance(sig_der, bytes):
            raise ValueError("Malformed Apple App Attest assertion CBOR")

        rp_id_hash = auth_data[0:32]
        if rp_id_hash != self.expected_rp_id_hash:
            raise ValueError("Assertion rpIdHash does not match configured App ID")

        sign_count = struct.unpack(">I", auth_data[33:37])[0]
        if sign_count <= previous_counter:
            raise PermissionError(f"Non-monotonic App Attest assertion counter ({sign_count} <= {previous_counter})")

        # Bind assertion directly to the exact receipt COSE bytes + single-use challenge
        client_data_hash = hashlib.sha256(receipt_cose + challenge_id).digest()
        nonce = hashlib.sha256(auth_data + client_data_hash).digest()
        try:
            attested_pubkey.verify(sig_der, nonce, ec.ECDSA(hashes.SHA256()))
        except Exception as e:
            raise PermissionError(f"App Attest assertion signature invalid: {e}") from e

        return VerifiedAssertion(
            environment=enrolled_environment,
            policy_version=self.policy_version,
            attestation_verified=True,
            new_counter=sign_count,
            verified_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
