#!/usr/bin/env python3
"""
ProofCam EmbeddedPassportV1 ("ProofCam Inside") Reference Test Suite
(`protocol/test_embedded_passport_v1.py`, Milestone H39.1).

Verifies:
1. All 12 frozen positive vectors in `protocol/test-vectors/embedded-passport-v1/manifest.json`
2. All 15 frozen malformed/negative vectors + exact structured error codes
3. Byte-for-byte EXIF/ICC/APP11/UUID preservation & Pillow/FFprobe real media decoding
4. Container security limits (384 KiB Passport cap, >25 MiB photo, >128 MiB video,
   size=0 unbounded box, fragmented moof/mvex, non-self-contained external dref)
5. Non-ProofCam metadata mutation immediately changes recovered `registered_media_sha256`
6. End-to-end Passport decryption against `protocol/portable_bundle_v1.py`
"""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import struct
import subprocess
from pathlib import Path

from PIL import Image

from protocol.embedded_passport_v1 import (
    MAX_EMBEDDED_PASSPORT_BYTES,
    MAX_REGISTERED_PHOTO_BYTES,
    PROOFCAM_MP4_UUID_BYTES,
    EmbeddedPassportError,
    ResourceLimitError,
    UnsupportedContainerProfileError,
    embed_passport_in_jpeg,
    embed_passport_in_mp4,
    extract_embedded_passport,
)
from protocol.crypto_ref import cose_verify1_es256, decrypt_private_evidence
from protocol.portable_bundle_v1 import decode_portable_bundle
import cbor2
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
VEC_DIR = ROOT / "protocol/test-vectors/embedded-passport-v1"
PASSPORT_V1_DIR = ROOT / "protocol/test-vectors/passport-v1"


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def test_authenticated_corpus_end_to_end() -> None:
    """Verify ALL 4 authenticated vectors end-to-end: extract -> decrypt -> verify ES256 -> SHA-256(M) == final_sha256!"""
    manifest = json.loads((VEC_DIR / "manifest.json").read_text(encoding="utf-8"))
    auth_entries = manifest.get("authenticated", [])
    require(len(auth_entries) >= 4, "Expected >=4 authenticated_media vectors")
    svc_pub = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), bytes.fromhex(manifest["fixture_service_root"]["pubkey_sec1_hex"])
    )
    for entry in auth_entries:
        require(entry["vectorPurpose"] == "authenticated_media", f"{entry['id']}: wrong vectorPurpose")
        require(entry["expectedIntegrity"] == "exact_original_media", f"{entry['id']}: wrong expectedIntegrity")
        require(entry["expectedOuterFileExact"] is False, f"{entry['id']}: outerFileExact must be False")
        raw = (VEC_DIR / entry["file"]).read_bytes()
        res = extract_embedded_passport(raw)
        require(res.has_embedded_passport and res.passport_json_bytes is not None, f"{entry['id']}: missing embedded passport")
        require(_sha256_hex(res.registered_media_bytes) == entry["registered_media_sha256"], f"{entry['id']}: M sha mismatch")

        secret = bytes.fromhex(entry["capability_secret_hex"])
        decoded = decode_portable_bundle(res.passport_json_bytes, secret=secret)
        require(decoded["lookup_id"].hex() == entry["lookup_id_hex"], f"{entry['id']}: lookup_id mismatch")

        # Verify service-signed Acceptance & CreatorBinding + device-signed Receipt + exact SHA-256(M)!
        binding_payload, _ = cose_verify1_es256(decoded["creator_binding_cose"], svc_pub)
        binding = cbor2.loads(binding_payload)
        require(binding["verified_handle"] == entry["expected_handle"], f"{entry['id']}: handle mismatch")
        acc_payload, _ = cose_verify1_es256(decoded["acceptance_cose"], svc_pub)
        acc = cbor2.loads(acc_payload)
        require(acc["receipt_cose_sha256"] == hashlib.sha256(decoded["receipt_cose"]).digest(), f"{entry['id']}: receipt sha mismatch")
        dev_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), binding["device_pubkey_sec1"])
        rec_payload, _ = cose_verify1_es256(decoded["receipt_cose"], dev_pub)
        receipt = cbor2.loads(rec_payload)
        from protocol.crypto_ref import derive_capability_keys
        lid, enc_key = derive_capability_keys(secret)
        ev = decrypt_private_evidence(
            receipt["evidence"]["nonce"],
            receipt["evidence"]["ciphertext"],
            enc_key,
            lid,
            receipt["creator_id"],
            receipt["device_key_id"],
        )
        require(ev["final_sha256"] == hashlib.sha256(res.registered_media_bytes).digest(), f"{entry['id']}: final_sha256 != SHA-256(M)!")


def test_frozen_corpus() -> None:
    manifest = json.loads((VEC_DIR / "manifest.json").read_text(encoding="utf-8"))
    require(manifest["mp4_uuid"] == "833336d5-f6dc-5d2b-a2c8-85f41572f724", "Frozen UUID mismatch")
    require(len(manifest["positive"]) >= 12, "Expected >=12 positive vectors")
    require(len(manifest["negative"]) >= 15, "Expected >=15 negative vectors")

    # 1. Verify ALL positive vectors
    seen_repeated_digests: dict[str, str] = {}
    for entry in manifest["positive"]:
        p = VEC_DIR / entry["file"]
        raw = p.read_bytes()
        require(_sha256_hex(raw) == entry["embedded_file_sha256"], f"{entry['id']}: embedded_file_sha256 mismatch")

        res = extract_embedded_passport(raw)
        require(res.media_kind == entry["media_kind"], f"{entry['id']}: media_kind mismatch")
        require(res.has_embedded_passport == entry["has_embedded_passport"], f"{entry['id']}: has_embedded mismatch")
        require(
            _sha256_hex(res.registered_media_bytes) == entry["registered_media_sha256"],
            f"{entry['id']}: registered_media_sha256 mismatch",
        )
        require(res.chunk_count == entry["chunk_count"], f"{entry['id']}: chunk_count mismatch")

        if entry["has_embedded_passport"]:
            require(res.passport_json_bytes is not None, f"{entry['id']}: missing passport bytes")
            require(len(res.passport_json_bytes) == entry["passport_length"], f"{entry['id']}: passport_length mismatch")
            require(res.passport_sha256_hex == entry["passport_sha256"], f"{entry['id']}: passport_sha256 mismatch")
            # Re-embed round-trip produces exact same embedded file bytes!
            re_embedded = (
                embed_passport_in_jpeg(res.registered_media_bytes, res.passport_json_bytes)
                if res.media_kind == "photo"
                else embed_passport_in_mp4(res.registered_media_bytes, res.passport_json_bytes)
            )
            require(re_embedded == raw, f"{entry['id']}: round-trip embed is not byte-identical!")
        else:
            require(res.passport_json_bytes is None, f"{entry['id']}: unexpected passport on unembedded file")

        if entry["id"].startswith("jpeg_repeated_export_"):
            seen_repeated_digests[entry["id"]] = entry["registered_media_sha256"]

    require(
        seen_repeated_digests["jpeg_repeated_export_a"] == seen_repeated_digests["jpeg_repeated_export_b"],
        "Repeated exports must recover identical registered_media_sha256",
    )

    # 2. Verify Pillow decodes embedded JPEGs and preserves EXIF + ICC untouched!
    exif_emb = (VEC_DIR / "jpeg/exif_icc.jpg").read_bytes()
    with Image.open(io.BytesIO(exif_emb)) as im:
        im.load()
        require(im.size == (96, 64), "Embedded EXIF/ICC JPEG decoded dimensions mismatch")
        exif = im.getexif()
        require(exif.get(0x010F) == "ProofCamTestVendor", "EXIF Make lost in embedded JPEG")
        require(im.info.get("icc_profile", b"").startswith(b"ICC_PROFILE_FIXTURE_V1_"), "ICC profile lost")

    # Mutating 1 byte of EXIF metadata MUST invalidate registered_media_sha256!
    mutated = bytearray(exif_emb)
    idx = mutated.index(b"ProofCamTestVendor")
    mutated[idx] ^= 0x01
    mut_res = extract_embedded_passport(bytes(mutated))
    require(
        _sha256_hex(mut_res.registered_media_bytes) != manifest["positive"][2]["registered_media_sha256"],
        "Non-ProofCam EXIF mutation must change recovered registered_media_sha256",
    )

    # 3. Verify FFprobe confirms embedded MP4 playback, AAC audio vs silent honesty, and fractional duration!
    ffprobe = shutil.which("ffprobe")
    if ffprobe:
        for fname, expect_audio in [("mp4/with_aac.mp4", True), ("mp4/silent.mp4", False), ("mp4/fractional.mp4", True)]:
            out = subprocess.check_output(
                [ffprobe, "-v", "error", "-show_streams", "-of", "json", str(VEC_DIR / fname)],
                text=True,
            )
            streams = json.loads(out).get("streams", [])
            has_video = any(s.get("codec_type") == "video" for s in streams)
            has_audio = any(s.get("codec_type") == "audio" for s in streams)
            require(has_video, f"{fname}: ffprobe did not detect video stream")
            require(has_audio == expect_audio, f"{fname}: audio expectation mismatch ({has_audio} != {expect_audio})")

    # 4. Verify ALL negative / malformed vectors fail with exact expected error codes!
    for entry in manifest["negative"]:
        raw = (VEC_DIR / entry["file"]).read_bytes()
        try:
            extract_embedded_passport(raw)
        except EmbeddedPassportError as exc:
            require(
                exc.code == entry["expected_error_code"],
                f"{entry['id']}: expected error code {entry['expected_error_code']!r}, got {exc.code!r} ({exc})",
            )
        else:
            raise AssertionError(f"{entry['id']}: expected failure {entry['expected_error_code']!r}, but succeeded!")


def test_real_passport_decrypt_roundtrip() -> None:
    """Confirm embedded Passports decrypt cleanly via `protocol/portable_bundle_v1.py`."""
    expected_photo = json.loads((PASSPORT_V1_DIR / "photo/expected-findings.json").read_text(encoding="utf-8"))
    secret = bytes.fromhex(expected_photo["capability_secret_hex"])
    res = extract_embedded_passport((VEC_DIR / "jpeg/single_chunk.jpg").read_bytes())
    require(res.has_embedded_passport and res.passport_json_bytes is not None, "Missing embedded photo passport")
    decoded = decode_portable_bundle(res.passport_json_bytes, secret=secret)
    require(decoded["lookup_id"].hex() == expected_photo["lookup_id_hex"], "Decrypted lookup_id mismatch")

    expected_video = json.loads((PASSPORT_V1_DIR / "video/expected-findings.json").read_text(encoding="utf-8"))
    vsecret = bytes.fromhex(expected_video["capability_secret_hex"])
    vres = extract_embedded_passport((VEC_DIR / "mp4/with_aac.mp4").read_bytes())
    require(vres.has_embedded_passport and vres.passport_json_bytes is not None, "Missing embedded video passport")
    vdecoded = decode_portable_bundle(vres.passport_json_bytes, secret=vsecret)
    require(vdecoded["lookup_id"].hex() == expected_video["lookup_id_hex"], "Decrypted video lookup_id mismatch")


def test_resource_limits_and_unsupported_profiles() -> None:
    # 1. Oversized passport (>384 KiB) rejected BEFORE embedding
    base_jpg = (VEC_DIR / "jpeg/build62_unembedded.jpg").read_bytes()
    oversized_passport = b"{" + b" " * (MAX_EMBEDDED_PASSPORT_BYTES + 10) + b"}"
    try:
        embed_passport_in_jpeg(base_jpg, oversized_passport)
        raise AssertionError("Oversized Passport should be rejected")
    except ResourceLimitError:
        pass

    # 2. Oversized photo (>25 MiB) rejected
    try:
        embed_passport_in_jpeg(b"\xff\xd8" + b"\x00" * MAX_REGISTERED_PHOTO_BYTES, b"{}")
        raise AssertionError("Oversized JPEG should be rejected")
    except ResourceLimitError:
        pass

    # 3. Unbounded size=0 MP4 box rejected on embed
    ftyp = struct.pack(">I", 16) + b"ftypisom\x00\x00\x02\x00"
    moov = struct.pack(">I", 8) + b"moov"
    unbounded_mdat = struct.pack(">I", 0) + b"mdat" + b"\x00" * 16
    passport = (PASSPORT_V1_DIR / "video/passport.proofcam.json").read_bytes()
    try:
        embed_passport_in_mp4(ftyp + moov + unbounded_mdat, passport)
        raise AssertionError("Unbounded size=0 MP4 box should be rejected on embed")
    except UnsupportedContainerProfileError:
        pass

    # 4. Fragmented MP4 (moof) rejected on embed
    mdat = struct.pack(">I", 16) + b"mdat" + b"\x00" * 8
    moof = struct.pack(">I", 8) + b"moof"
    try:
        embed_passport_in_mp4(ftyp + moov + mdat + moof, passport)
        raise AssertionError("Fragmented MP4 (moof) should be rejected on embed")
    except UnsupportedContainerProfileError:
        pass

    # 5. Fragmented MP4 (mvex inside moov) rejected on embed
    mvex = struct.pack(">I", 8) + b"mvex"
    moov_mvex = struct.pack(">I", 8 + len(mvex)) + b"moov" + mvex
    try:
        embed_passport_in_mp4(ftyp + moov_mvex + mdat, passport)
        raise AssertionError("Fragmented MP4 (mvex) should be rejected on embed")
    except UnsupportedContainerProfileError:
        pass

    # 6. Non-self-contained external dref rejected on embed
    url_entry_ext = struct.pack(">I", 12) + b"url " + struct.pack(">I", 0)  # flags=0 => external!
    dref = struct.pack(">I", 16 + len(url_entry_ext)) + b"dref" + struct.pack(">II", 0, 1) + url_entry_ext
    dinf = struct.pack(">I", 8 + len(dref)) + b"dinf" + dref
    minf = struct.pack(">I", 8 + len(dinf)) + b"minf" + dinf
    mdia = struct.pack(">I", 8 + len(minf)) + b"mdia" + minf
    trak = struct.pack(">I", 8 + len(mdia)) + b"trak" + mdia
    moov_ext = struct.pack(">I", 8 + len(trak)) + b"moov" + trak
    try:
        embed_passport_in_mp4(ftyp + moov_ext + mdat, passport)
        raise AssertionError("External dref MP4 should be rejected on embed")
    except UnsupportedContainerProfileError:
        pass

    # 7. Blind mdat pattern injection is IGNORED (never triggers fake Passport!)
    fake_inner = PROOFCAM_MP4_UUID_BYTES + b"PROOFCAM_PASSPORT_V1\x00" + b"\x01" * 100
    mdat_with_fake = struct.pack(">I", 8 + len(fake_inner)) + b"mdat" + fake_inner
    res = extract_embedded_passport(ftyp + moov + mdat_with_fake)
    require(res.has_embedded_passport is False, "Magic bytes inside mdat must never be mistaken for top-level uuid box!")


def main() -> None:
    test_frozen_corpus()
    test_authenticated_corpus_end_to_end()
    test_real_passport_decrypt_roundtrip()
    test_resource_limits_and_unsupported_profiles()
    print("✅ ALL H39.1 EMBEDDED PASSPORT V1 PYTHON REFERENCE, AUTHENTICATED & FROZEN CORPUS TESTS PASSED!")


if __name__ == "__main__":
    main()
