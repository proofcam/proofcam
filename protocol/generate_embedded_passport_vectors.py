#!/usr/bin/env python3
"""
Deterministic Cross-Language Test Vector Generator for `EmbeddedPassportV1` ("ProofCam Inside")
(`protocol/generate_embedded_passport_vectors.py`, Milestone H39.0/H39.1).

Generates the frozen interoperability corpus under `protocol/test-vectors/embedded-passport-v1/`
consumed identically by Python, JavaScript/WebCrypto, and Swift `ProofCamCore`.
"""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from PIL import Image
import numpy as np
from cryptography.hazmat.primitives.asymmetric import ec

from benchmarks.matching.multiscale_v2 import compute_multiscale_v2
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
    pubkey_to_sec1,
)
from protocol.embedded_passport_v1 import (
    COMMON_HEADER_BYTES,
    FRAMING_VERSION_V1,
    JPEG_CHUNK_DATA_BYTES,
    MP4_FRAMING_OVERHEAD_BYTES,
    PROOFCAM_MP4_UUID_BYTES,
    PROOFCAM_PASSPORT_MAGIC,
    canonicalize_passport_json,
    embed_passport_in_jpeg,
    embed_passport_in_mp4,
    extract_embedded_passport,
)
from protocol.portable_bundle_v1 import encode_portable_bundle
from protocol.video_v1 import VideoSegmentV1, build_signed_video_receipt_v1, precompute_video_luma_delta_field

ROOT = Path(__file__).resolve().parents[1]
PASSPORT_V1_DIR = ROOT / "protocol/test-vectors/passport-v1"
OUT_DIR = ROOT / "protocol/test-vectors/embedded-passport-v1"


def _sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _make_base_jpeg(*, with_exif_icc: bool = False, with_unrelated_app11: bool = False) -> bytes:
    img = Image.new("RGB", (96, 64), color=(255, 216, 74))
    for y in range(64):
        for x in range(96):
            img.putpixel((x, y), ((x * 2 + 40) % 256, (y * 3 + 90) % 256, 186))
    buf = io.BytesIO()
    save_kwargs: dict[str, object] = {"format": "JPEG", "quality": 92, "subsampling": 0}
    if with_exif_icc:
        exif = img.getexif()
        exif[0x010F] = "ProofCamTestVendor"
        exif[0x0110] = "ProofCamFixtureCam1"
        save_kwargs["exif"] = exif.tobytes()
        # Synthetic minimal ICC profile payload inside APP2
        save_kwargs["icc_profile"] = b"ICC_PROFILE_FIXTURE_V1_" + bytes(range(64))
    img.save(buf, **save_kwargs)
    raw = buf.getvalue()
    if with_unrelated_app11:
        # Insert a valid unrelated APP11 segment (e.g., C2PA/JUMBF-like) right after SOI
        unrelated_payload = b"JP\x00\x01UNRELATED_JUMBF_FIXTURE_PAYLOAD"
        app11 = b"\xff\xeb" + struct.pack(">H", 2 + len(unrelated_payload)) + unrelated_payload
        raw = raw[:2] + app11 + raw[2:]
    return raw


def _make_mp4(*, duration_s: float, with_audio: bool, with_unrelated_uuid: bool = False) -> bytes:
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise RuntimeError("ffmpeg is required to generate embedded-passport-v1 MP4 vectors")
    with tempfile.TemporaryDirectory(prefix="proofcam-ep-vec-") as td:
        out_path = Path(td) / "clip.mp4"
        cmd = [
            ffmpeg, "-y", "-hide_banner", "-loglevel", "error",
            "-f", "lavfi", "-i", f"testsrc2=size=160x120:rate=10:duration={duration_s:.2f}",
        ]
        if with_audio:
            cmd += [
                "-f", "lavfi", "-i", f"sine=frequency=440:sample_rate=48000:duration={duration_s:.2f}",
                "-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p", "-crf", "32",
                "-c:a", "aac", "-b:a", "48k", "-ac", "1",
            ]
        else:
            cmd += [
                "-an",
                "-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p", "-crf", "32",
            ]
        cmd += ["-movflags", "+faststart", "-fflags", "+bitexact", "-flags:v", "+bitexact", str(out_path)]
        subprocess.run(cmd, check=True)
        raw = out_path.read_bytes()

    if with_unrelated_uuid:
        other_uuid = bytes.fromhex("112233445566778899aabbccddeeff00")
        other_body = b"UNRELATED_VENDOR_UUID_METADATA_V1"
        other_box = struct.pack(">I", 8 + 16 + len(other_body)) + b"uuid" + other_uuid + other_body
        raw = raw + other_box
    return raw


def _make_large_multi_chunk_passport() -> bytes:
    """Create a deterministic ~88 KiB PortableBundleV1 JSON envelope (> 60 KiB -> 2 JPEG chunks)."""
    secret = bytes.fromhex("42" * 16)
    # 64 KiB padded inner payload -> ~87,400-byte canonical base64url JSON -> 2 JPEG chunks!
    big_ots = bytes((i * 37 + 13) % 256 for i in range(52 * 1024))
    env = encode_portable_bundle(
        secret=secret,
        receipt_cose=b"\xd2\x84\x43\xa1\x01\x26\xa0\x50" + b"RECEIPT_MULTICHUNK" + b"\x58\x40" + (b"\x11" * 64),
        acceptance_cose=b"\xd2\x84\x43\xa1\x01\x26\xa0\x50" + b"ACCEPT_MULTICHUNK!" + b"\x58\x40" + (b"\x22" * 64),
        creator_binding_cose=b"\xd2\x84\x43\xa1\x01\x26\xa0\x50" + b"BIND_MULTICHUNK!!!" + b"\x58\x40" + (b"\x33" * 64),
        transparency_attachments=[{
            "checkpoint_cose": b"\xd2\x84\x43\xa1\x01\x26\xa0\x48CP_CHUNK\x58\x40" + (b"\x44" * 64),
            "leaf_index": 42,
            "audit_path": [bytes([i] * 32) for i in range(4)],
            "witness_cosignatures": [],
            "ots_proof": big_ots,
        }],
        purpose="portable",
        nonce=bytes.fromhex("a1b2c3d4e5f60718293a4b5c"),
        deterministic_padding_byte=0x5A,
    )
    return canonicalize_passport_json(json.dumps(env).encode("utf-8"))


def _make_second_export_passport(nonce_hex: str, pad_byte: int) -> bytes:
    secret = bytes.fromhex("77" * 16)
    env = encode_portable_bundle(
        secret=secret,
        receipt_cose=b"\xd2\x84\x43\xa1\x01\x26\xa0\x4bREPEAT_REC1\x58\x40" + (b"\xaa" * 64),
        acceptance_cose=b"\xd2\x84\x43\xa1\x01\x26\xa0\x4bREPEAT_ACC1\x58\x40" + (b"\xbb" * 64),
        creator_binding_cose=b"\xd2\x84\x43\xa1\x01\x26\xa0\x4bREPEAT_BND1\x58\x40" + (b"\xcc" * 64),
        transparency_attachments=[],
        purpose="portable",
        nonce=bytes.fromhex(nonce_hex),
        deterministic_padding_byte=pad_byte,
    )
    return canonicalize_passport_json(json.dumps(env).encode("utf-8"))


def _find_first_sos(jpeg: bytes) -> int:
    pos = 2
    while pos < len(jpeg):
        seg_start = pos
        while jpeg[pos] == 0xFF:
            pos += 1
        marker = jpeg[pos]
        pos += 1
        if marker == 0xDA:
            return seg_start
        if marker == 0x01 or (0xD0 <= marker <= 0xD7) or marker == 0xD9:
            continue
        seg_len = struct.unpack(">H", jpeg[pos : pos + 2])[0]
        pos += seg_len
    raise RuntimeError("No SOS marker found")


def main() -> None:
    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    for sub in ("jpeg", "mp4", "auth", "malformed"):
        (OUT_DIR / sub).mkdir(parents=True, exist_ok=True)

    photo_passport_raw = (PASSPORT_V1_DIR / "photo/passport.proofcam.json").read_bytes()
    video_passport_raw = (PASSPORT_V1_DIR / "video/passport.proofcam.json").read_bytes()
    photo_passport = canonicalize_passport_json(photo_passport_raw)
    video_passport = canonicalize_passport_json(video_passport_raw)
    multi_chunk_passport = _make_large_multi_chunk_passport()
    assert len(multi_chunk_passport) > JPEG_CHUNK_DATA_BYTES, "Expected multi-chunk passport > 60 KiB"

    positive_vectors: list[dict[str, object]] = []
    authenticated_vectors: list[dict[str, object]] = []
    negative_vectors: list[dict[str, object]] = []

    def record_positive(
        vid: str,
        rel_path: str,
        media_kind: str,
        reg_bytes: bytes,
        emb_bytes: bytes,
        passport: bytes | None,
        chunk_count: int,
        expected_integrity: str | None,
        notes: str,
    ) -> None:
        (OUT_DIR / rel_path).write_bytes(emb_bytes)
        res = extract_embedded_passport(emb_bytes)
        assert res.media_kind == media_kind
        assert res.registered_media_bytes == reg_bytes
        assert res.chunk_count == chunk_count
        if passport is not None:
            assert res.has_embedded_passport is True
            assert res.passport_json_bytes == passport
        else:
            assert res.has_embedded_passport is False
        positive_vectors.append({
            "id": vid,
            "vectorPurpose": "container_interoperability",
            "file": rel_path,
            "media_kind": media_kind,
            "has_embedded_passport": passport is not None,
            "registered_media_sha256": _sha256_hex(reg_bytes),
            "embedded_file_sha256": _sha256_hex(emb_bytes),
            "passport_sha256": _sha256_hex(passport) if passport is not None else None,
            "passport_length": len(passport) if passport is not None else 0,
            "chunk_count": chunk_count,
            "expectedExtraction": "success",
            "expected_integrity": expected_integrity,
            "notes": notes,
        })

    # --- Positive Container Interoperability JPEG Vectors (framing-only, expected_integrity=null!) ---
    base_jpg = _make_base_jpeg()
    emb_single = embed_passport_in_jpeg(base_jpg, photo_passport)
    record_positive(
        "jpeg_single_chunk", "jpeg/single_chunk.jpg", "photo",
        base_jpg, emb_single, photo_passport, 1, None,
        "Container framing vector: single-chunk JPEG APP11 export",
    )

    emb_multi = embed_passport_in_jpeg(base_jpg, multi_chunk_passport)
    record_positive(
        "jpeg_multi_chunk", "jpeg/multi_chunk.jpg", "photo",
        base_jpg, emb_multi, multi_chunk_passport, 2, None,
        "Container framing vector: multi-chunk JPEG APP11 export (>60 KiB Passport)",
    )

    exif_icc_jpg = _make_base_jpeg(with_exif_icc=True)
    emb_exif_icc = embed_passport_in_jpeg(exif_icc_jpg, photo_passport)
    record_positive(
        "jpeg_exif_icc", "jpeg/exif_icc.jpg", "photo",
        exif_icc_jpg, emb_exif_icc, photo_passport, 1, None,
        "Container framing vector: JPEG with EXIF APP1 + ICC APP2 preserved verbatim",
    )

    unrelated_app11_jpg = _make_base_jpeg(with_unrelated_app11=True)
    emb_unrelated_app11 = embed_passport_in_jpeg(unrelated_app11_jpg, photo_passport)
    record_positive(
        "jpeg_unrelated_app11", "jpeg/unrelated_app11.jpg", "photo",
        unrelated_app11_jpg, emb_unrelated_app11, photo_passport, 1, None,
        "Container framing vector: JPEG with unrelated APP11 namespace coexisting cleanly",
    )

    record_positive(
        "jpeg_build62_unembedded", "jpeg/build62_unembedded.jpg", "photo",
        base_jpg, base_jpg, None, 0, None,
        "Existing Build 62 JPEG without embedded Passport (backward compatibility)",
    )

    p_rep_a = _make_second_export_passport("0102030405060708090a0b0c", 0x11)
    p_rep_b = _make_second_export_passport("f1e2d3c4b5a69788796a5b4c", 0x22)
    emb_rep_a = embed_passport_in_jpeg(base_jpg, p_rep_a)
    emb_rep_b = embed_passport_in_jpeg(base_jpg, p_rep_b)
    assert emb_rep_a != emb_rep_b
    record_positive(
        "jpeg_repeated_export_a", "jpeg/repeated_export_a.jpg", "photo",
        base_jpg, emb_rep_a, p_rep_a, 1, None,
        "Repeated export A: fresh encryption, identical registered_media_sha256",
    )
    record_positive(
        "jpeg_repeated_export_b", "jpeg/repeated_export_b.jpg", "photo",
        base_jpg, emb_rep_b, p_rep_b, 1, None,
        "Repeated export B: fresh encryption, identical registered_media_sha256",
    )

    # --- Positive Container Interoperability MP4 Vectors ---
    mp4_aac = _make_mp4(duration_s=1.2, with_audio=True)
    emb_mp4_aac = embed_passport_in_mp4(mp4_aac, video_passport)
    record_positive(
        "mp4_with_aac", "mp4/with_aac.mp4", "video",
        mp4_aac, emb_mp4_aac, video_passport, 1, None,
        "Container framing vector: MP4 with real AAC audio track preserved verbatim",
    )

    mp4_silent = _make_mp4(duration_s=1.0, with_audio=False)
    emb_mp4_silent = embed_passport_in_mp4(mp4_silent, video_passport)
    record_positive(
        "mp4_silent", "mp4/silent.mp4", "video",
        mp4_silent, emb_mp4_silent, video_passport, 1, None,
        "Container framing vector: silent MP4 (0 audio tracks)",
    )

    mp4_frac = _make_mp4(duration_s=1.4, with_audio=True)
    emb_mp4_frac = embed_passport_in_mp4(mp4_frac, video_passport)
    record_positive(
        "mp4_fractional", "mp4/fractional.mp4", "video",
        mp4_frac, emb_mp4_frac, video_passport, 1, None,
        "Container framing vector: fractional-duration MP4 (1.40s)",
    )

    mp4_other_uuid = _make_mp4(duration_s=1.0, with_audio=False, with_unrelated_uuid=True)
    emb_mp4_other_uuid = embed_passport_in_mp4(mp4_other_uuid, video_passport)
    record_positive(
        "mp4_unrelated_uuid", "mp4/unrelated_uuid.mp4", "video",
        mp4_other_uuid, emb_mp4_other_uuid, video_passport, 1, None,
        "Container framing vector: MP4 with unrelated top-level uuid box preserved untouched",
    )

    record_positive(
        "mp4_build62_unembedded", "mp4/build62_unembedded.mp4", "video",
        mp4_silent, mp4_silent, None, 0, None,
        "Existing Build 62 MP4 without embedded Passport (backward compatibility)",
    )

    # --- Authenticated End-to-End Verification Vectors (Astra Round 84 P1-2!) ---
    svc_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
    svc_kid = bytes.fromhex("55555555666677778888999999999999")
    svc_pub_hex = pubkey_to_sec1(svc_priv.public_key()).hex()
    dev_priv = ec.derive_private_key(int("41" * 32, 16), ec.SECP256R1())
    dev_pub = pubkey_to_sec1(dev_priv.public_key())
    dev_kid = hashlib.sha256(dev_pub).digest()[:16]
    creator_id = bytes([0xD1] * 16)

    auth_binding = cose_sign1_es256(cbor_canonical({
        "v": 1,
        "binding_id": "binding-h39-auth-corpus-1",
        "creator_id": creator_id,
        "verified_handle": "@ProofInsideAuth",
        "display_name": "Proof Inside Auth",
        "official_links": ["https://proofcam.me"],
        "verification_method": "dns_txt_v1",
        "device_key_id": dev_kid,
        "device_pubkey_sec1": dev_pub,
        "issued_at": "2026-12-27T00:00:00Z",
        "valid_until": "2027-12-27T00:00:00Z",
        "service_signing_key_id": svc_kid,
    }), svc_priv, svc_kid)

    def make_auth_photo(vid: str, rel_path: str, secret: bytes, nonce_hex: str, multi_chunk: bool) -> None:
        w, h = 256, 256
        wm_grid = precompute_video_luma_delta_field(w, h, secret, alpha=3.2, video_range=False)
        yy, xx = np.mgrid[0:h, 0:w].astype(np.float64)
        r = 128.0 + 48.0 * np.sin(xx / 31.0) + 34.0 * np.cos(yy / 27.0) + wm_grid
        g = 122.0 + 42.0 * np.cos(xx / 37.0 + 0.4) + 38.0 * np.sin(yy / 23.0) + wm_grid
        b = 132.0 + 40.0 * np.sin((xx + yy) / 41.0) + wm_grid
        im = Image.fromarray(np.clip(np.round(np.stack([r, g, b], axis=-1)), 16, 235).astype(np.uint8), mode="RGB")
        buf = io.BytesIO()
        im.save(buf, format="JPEG", quality=92, subsampling=0)
        reg_jpg = buf.getvalue()
        reg_sha = hashlib.sha256(reg_jpg).digest()
        desc = compute_multiscale_v2(Image.open(io.BytesIO(reg_jpg)).convert("RGB")).to_bytes()
        lookup_id, enc_key = derive_capability_keys(secret)
        ev_dict = {
            "v": 1,
            "media_kind": "photo",
            "final_sha256": reg_sha,
            "width": w,
            "height": h,
            "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": desc},
            "depth_evidence": "consistentWith3DScene",
            "depth_policy_v": 2,
            "camera_mode": "rearLiDAR",
        }
        ev_nonce, ev_ct = encrypt_private_evidence(
            ev_dict, enc_key, lookup_id, creator_id, dev_kid, nonce=bytes.fromhex(nonce_hex)
        )
        rec_cose = cose_sign1_es256(cbor_canonical({
            "v": 1,
            "visibility": "private",
            "creator_id": creator_id,
            "device_key_id": dev_kid,
            "lookup_id": lookup_id,
            "capture": {
                "source": "in_app_camera",
                "camera_mode": "rear_lidar",
                "depth_evidence": "consistentWith3DScene",
                "depth_policy_v": 2,
                "processing": {
                    "policy": "basic_adjustments_v1",
                    "operations": ["exposure"],
                    "generative_processing": False,
                    "external_import": False,
                },
            },
            "watermark": {"scheme": "proofcam-tilewm-v2.1", "payload_bits": 128},
            "freshness": {"challenge_id": bytes([0x19] * 16), "captured_at_claimed": "2026-12-28T10:00:00Z"},
            "evidence": {"mode": "encrypted_v1", "nonce": ev_nonce, "ciphertext": ev_ct},
        }), dev_priv, dev_kid)
        acc_cose = cose_sign1_es256(cbor_canonical({
            "v": 1,
            "receipt_cose_sha256": hashlib.sha256(rec_cose).digest(),
            "registered_at": "2026-12-28T10:00:01Z",
            "creator_binding_id": "binding-h39-auth-corpus-1",
            "device_enrollment_id": "enroll-h39-auth-1",
            "attestation_verified": True,
            "attestation_environment": "production",
            "attestation_policy_version": 1,
            "service_signing_key_id": svc_kid,
        }), svc_priv, svc_kid)
        atts = []
        if multi_chunk:
            # Valid signed checkpoint + 52 KiB unverified OTS attachment -> forces 2 JPEG APP11 chunks!
            leaf_hash = hashlib.sha256(b"\x00" + hashlib.sha256(rec_cose).digest()).digest()
            cp_cose = cose_sign1_es256(cbor_canonical({
                "v": 1,
                "log_id": "proofcam-log-dev-v1",
                "checkpoint_seq": 1,
                "tree_size": 1,
                "merkle_root_sha256": leaf_hash,
                "issued_at": "2026-12-28T10:00:02Z",
                "service_signing_key_id": svc_kid,
            }), svc_priv, svc_kid)
            atts = [{
                "checkpoint_cose": cp_cose,
                "leaf_index": 0,
                "audit_path": [],
                "witness_cosignatures": [],
                "ots_proof": bytes((i * 19 + 7) % 256 for i in range(52 * 1024)),
            }]
        p_env = encode_portable_bundle(
            secret=secret,
            receipt_cose=rec_cose,
            acceptance_cose=acc_cose,
            creator_binding_cose=auth_binding,
            transparency_attachments=atts,
            purpose="portable",
            nonce=bytes.fromhex(nonce_hex),
            deterministic_padding_byte=0x3C,
        )
        p_canon = canonicalize_passport_json(json.dumps(p_env).encode("utf-8"))
        emb = embed_passport_in_jpeg(reg_jpg, p_canon)
        (OUT_DIR / rel_path).write_bytes(emb)
        res = extract_embedded_passport(emb)
        assert res.registered_media_bytes == reg_jpg
        authenticated_vectors.append({
            "id": vid,
            "vectorPurpose": "authenticated_media",
            "file": rel_path,
            "media_kind": "photo",
            "has_embedded_passport": True,
            "capability_secret_hex": secret.hex(),
            "lookup_id_hex": lookup_id.hex(),
            "expected_handle": "@ProofInsideAuth",
            "registered_media_sha256": reg_sha.hex(),
            "embedded_file_sha256": _sha256_hex(emb),
            "passport_sha256": _sha256_hex(p_canon),
            "passport_length": len(p_canon),
            "chunk_count": res.chunk_count,
            "expectedExtraction": "success",
            "expectedIntegrity": "exact_original_media",
            "expectedEvidenceSource": "embedded_passport",
            "expectedOuterFileExact": False,
        })

    def make_auth_video(vid: str, rel_path: str, secret: bytes, nonce_hex: str, duration_s: float, with_audio: bool) -> None:
        ffmpeg = shutil.which("ffmpeg")
        assert ffmpeg is not None
        vw, vh, fps = 256, 256, 10
        wm_grid = precompute_video_luma_delta_field(vw, vh, secret, alpha=3.2, video_range=False)
        n_frames = int(round(duration_s * fps))
        with tempfile.TemporaryDirectory(prefix="proofcam-auth-vid-") as td:
            fdir = Path(td)
            for fi in range(n_frames):
                sec = fi // fps
                y2, x2 = np.mgrid[0:vh, 0:vw].astype(np.float64)
                img = 116.0 + 44.0 * np.sin((x2 / vw) * 4 * np.pi + sec * 1.2) + 38.0 * np.cos((y2 / vh) * 3 * np.pi - sec) + wm_grid
                arr = np.clip(np.round(img), 16, 235).astype(np.uint8)
                Image.fromarray(np.stack([arr, arr, arr], axis=-1), mode="RGB").save(fdir / f"f_{fi:04d}.png")
            out_mp4 = fdir / "orig.mp4"
            cmd = [ffmpeg, "-y", "-loglevel", "error", "-framerate", str(fps), "-i", str(fdir / "f_%04d.png")]
            if with_audio:
                cmd += [
                    "-f", "lavfi", "-i", f"sine=frequency=440:sample_rate=48000:duration={duration_s:.2f}",
                    "-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p", "-crf", "24", "-g", str(fps),
                    "-c:a", "aac", "-b:a", "48k", "-ac", "1",
                ]
            else:
                cmd += ["-an", "-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p", "-crf", "24", "-g", str(fps)]
            cmd += ["-movflags", "+faststart", "-fflags", "+bitexact", "-flags:v", "+bitexact", str(out_mp4)]
            subprocess.run(cmd, check=True)
            reg_mp4 = out_mp4.read_bytes()
            dur_ms = int(round(duration_s * 1000))
            segments = []
            seg_count = (dur_ms + 999) // 1000
            for idx in range(seg_count):
                s_ms = idx * 1000
                e_ms = min(dur_ms, (idx + 1) * 1000)
                a_ms = (s_ms + e_ms) // 2
                ap = fdir / f"a_{idx}.png"
                subprocess.run([ffmpeg, "-y", "-loglevel", "error", "-ss", f"{a_ms / 1000.0:.3f}", "-i", str(out_mp4), "-frames:v", "1", str(ap)], check=True)
                desc = compute_multiscale_v2(Image.open(ap).convert("RGB")).to_bytes()
                segments.append(VideoSegmentV1(idx=idx, start_ms=s_ms, end_ms=e_ms, anchor_ms=a_ms, visual_desc=desc, depth_evidence="consistentWith3DScene"))

        reg_sha = hashlib.sha256(reg_mp4).digest()
        lookup_id, _ = derive_capability_keys(secret)
        v_rec, _, _, _ = build_signed_video_receipt_v1(
            creator_id=creator_id,
            device_key_id=dev_kid,
            device_privkey=dev_priv,
            challenge_id=bytes([0x29] * 16),
            captured_at_iso="2026-12-28T10:05:00Z",
            camera_mode="rearLiDAR",
            overall_depth_evidence="consistentWith3DScene",
            depth_policy_v=2,
            final_mp4_sha256=reg_sha,
            width=vw, height=vh, duration_ms=dur_ms, nominal_fps=fps, codec="h264", audio_present=with_audio,
            segments=segments, secret=secret,
        )
        v_acc = cose_sign1_es256(cbor_canonical({
            "v": 1,
            "receipt_cose_sha256": hashlib.sha256(v_rec).digest(),
            "registered_at": "2026-12-28T10:05:01Z",
            "creator_binding_id": "binding-h39-auth-corpus-1",
            "device_enrollment_id": "enroll-h39-auth-1",
            "attestation_verified": True,
            "attestation_environment": "production",
            "attestation_policy_version": 1,
            "service_signing_key_id": svc_kid,
        }), svc_priv, svc_kid)
        p_env = encode_portable_bundle(
            secret=secret,
            receipt_cose=v_rec,
            acceptance_cose=v_acc,
            creator_binding_cose=auth_binding,
            transparency_attachments=[],
            purpose="portable",
            nonce=bytes.fromhex(nonce_hex),
            deterministic_padding_byte=0x4D,
        )
        p_canon = canonicalize_passport_json(json.dumps(p_env).encode("utf-8"))
        emb = embed_passport_in_mp4(reg_mp4, p_canon)
        (OUT_DIR / rel_path).write_bytes(emb)
        res = extract_embedded_passport(emb)
        assert res.registered_media_bytes == reg_mp4
        authenticated_vectors.append({
            "id": vid,
            "vectorPurpose": "authenticated_media",
            "file": rel_path,
            "media_kind": "video",
            "has_embedded_passport": True,
            "audio_present": with_audio,
            "duration_ms": dur_ms,
            "capability_secret_hex": secret.hex(),
            "lookup_id_hex": lookup_id.hex(),
            "expected_handle": "@ProofInsideAuth",
            "registered_media_sha256": reg_sha.hex(),
            "embedded_file_sha256": _sha256_hex(emb),
            "passport_sha256": _sha256_hex(p_canon),
            "passport_length": len(p_canon),
            "chunk_count": 1,
            "expectedExtraction": "success",
            "expectedIntegrity": "exact_original_media",
            "expectedEvidenceSource": "embedded_passport",
            "expectedOuterFileExact": False,
        })

    make_auth_photo("auth_jpeg_single_chunk", "auth/jpeg_single_chunk.jpg", bytes.fromhex("6162636465666768696a6b6c6d6e6f70"), "112233445566778899aabbcc", False)
    make_auth_photo("auth_jpeg_multi_chunk", "auth/jpeg_multi_chunk.jpg", bytes.fromhex("7172737475767778797a7b7c7d7e7f80"), "2233445566778899aabbccdd", True)
    make_auth_video("auth_mp4_with_aac", "auth/mp4_with_aac.mp4", bytes.fromhex("8182838485868788898a8b8c8d8e8f90"), "33445566778899aabbccddee", 1.2, True)
    make_auth_video("auth_mp4_fractional_silent", "auth/mp4_fractional_silent.mp4", bytes.fromhex("9192939495969798999a9b9c9d9e9fa0"), "445566778899aabbccddeeff", 1.4, False)

    # --- Malformed / Negative Corpus ---
    def record_negative(vid: str, rel_path: str, media_kind: str, bad_bytes: bytes, expected_code: str, notes: str) -> None:
        (OUT_DIR / rel_path).write_bytes(bad_bytes)
        negative_vectors.append({
            "id": vid,
            "file": rel_path,
            "media_kind": media_kind,
            "expected_error_code": expected_code,
            "notes": notes,
        })

    # Helper to find the single APP11 ProofCam segment in emb_single
    sos_off = _find_first_sos(base_jpg)
    app11_single_len = len(emb_single) - len(base_jpg)
    app11_single_seg = emb_single[sos_off : sos_off + app11_single_len]

    # 1. Duplicate chunk index (repeat single segment twice)
    record_negative(
        "jpeg_duplicate_chunk", "malformed/jpeg_duplicate_chunk.jpg", "photo",
        base_jpg[:sos_off] + app11_single_seg + app11_single_seg + base_jpg[sos_off:],
        "malformed_embedded_passport",
        "Duplicate ProofCam APP11 chunk",
    )

    # 2. Reordered chunks from emb_multi
    multi_len = len(emb_multi) - len(base_jpg)
    multi_segs_raw = emb_multi[sos_off : sos_off + multi_len]
    seg0_len = 2 + struct.unpack(">H", multi_segs_raw[2:4])[0]
    seg0, seg1 = multi_segs_raw[:seg0_len], multi_segs_raw[seg0_len:]
    record_negative(
        "jpeg_reordered_chunks", "malformed/jpeg_reordered_chunks.jpg", "photo",
        base_jpg[:sos_off] + seg1 + seg0 + base_jpg[sos_off:],
        "malformed_embedded_passport",
        "Out-of-order JPEG APP11 chunks (1 before 0)",
    )

    # 3. Non-contiguous chunks (unrelated COM segment inserted between chunk 0 and chunk 1)
    com_seg = b"\xff\xfe\x00\x06TEST"
    record_negative(
        "jpeg_non_contiguous_chunks", "malformed/jpeg_non_contiguous_chunks.jpg", "photo",
        base_jpg[:sos_off] + seg0 + com_seg + seg1 + base_jpg[sos_off:],
        "malformed_embedded_passport",
        "Non-contiguous ProofCam APP11 chunk group",
    )

    # 4. Missing chunk 1 (truncated multi-chunk group)
    record_negative(
        "jpeg_missing_chunk", "malformed/jpeg_missing_chunk.jpg", "photo",
        base_jpg[:sos_off] + seg0 + base_jpg[sos_off:],
        "truncated_embedded_proof",
        "Incomplete multi-chunk JPEG APP11 group (1 of 2 chunks)",
    )

    # 5. Unknown framing version (0x02)
    bad_ver_seg = bytearray(app11_single_seg)
    bad_ver_seg[4 + 21] = 0x02
    record_negative(
        "jpeg_unknown_version", "malformed/jpeg_unknown_version.jpg", "photo",
        base_jpg[:sos_off] + bytes(bad_ver_seg) + base_jpg[sos_off:],
        "unsupported_proof_version",
        "Unknown EmbeddedPassport framing version 0x02",
    )

    # 6. Non-zero flags
    bad_flags_seg = bytearray(app11_single_seg)
    bad_flags_seg[4 + 22] = 0x01
    record_negative(
        "jpeg_nonzero_flags", "malformed/jpeg_nonzero_flags.jpg", "photo",
        base_jpg[:sos_off] + bytes(bad_flags_seg) + base_jpg[sos_off:],
        "malformed_embedded_passport",
        "Non-zero reserved flags byte",
    )

    # 7. SHA-256 digest mismatch inside header
    bad_sha_seg = bytearray(app11_single_seg)
    bad_sha_seg[4 + 33] ^= 0xFF
    record_negative(
        "jpeg_sha256_mismatch", "malformed/jpeg_sha256_mismatch.jpg", "photo",
        base_jpg[:sos_off] + bytes(bad_sha_seg) + base_jpg[sos_off:],
        "malformed_embedded_passport",
        "Corrupted passport_sha256 header digest",
    )

    # 8. Trailing data after EOI
    record_negative(
        "jpeg_trailing_after_eoi", "malformed/jpeg_trailing_after_eoi.jpg", "photo",
        emb_single + b"TRAILING_GARBAGE",
        "malformed_embedded_passport",
        "Trailing bytes after JPEG EOI marker",
    )

    # 9. Non-canonical JSON (pretty-printed with space) framed cleanly
    non_canon = photo_passport.replace(b'":', b'": ')
    non_canon_hdr = (
        PROOFCAM_PASSPORT_MAGIC
        + struct.pack(">BBBBII", FRAMING_VERSION_V1, 0, 0, 1, len(non_canon), 0)
        + hashlib.sha256(non_canon).digest()
    )
    non_canon_seg = b"\xff\xeb" + struct.pack(">H", 2 + len(non_canon_hdr) + len(non_canon)) + non_canon_hdr + non_canon
    record_negative(
        "jpeg_non_canonical_json", "malformed/jpeg_non_canonical_json.jpg", "photo",
        base_jpg[:sos_off] + non_canon_seg + base_jpg[sos_off:],
        "malformed_embedded_passport",
        "Embedded Passport JSON with non-canonical whitespace",
    )

    # MP4 malformed cases
    uuid_box = emb_mp4_silent[len(mp4_silent):]

    # 10. Duplicate ProofCam uuid box
    record_negative(
        "mp4_duplicate_uuid", "malformed/mp4_duplicate_uuid.mp4", "video",
        mp4_silent + uuid_box + uuid_box,
        "malformed_embedded_passport",
        "Duplicate ProofCam Passport uuid boxes",
    )

    # 11. ProofCam uuid box NOT at EOF (followed by a free box)
    free_box = struct.pack(">I", 12) + b"free" + b"\x00\x00\x00\x00"
    record_negative(
        "mp4_uuid_not_at_eof", "malformed/mp4_uuid_not_at_eof.mp4", "video",
        emb_mp4_silent + free_box,
        "malformed_embedded_passport",
        "ProofCam uuid box followed by another top-level box",
    )

    # 12. Truncated ProofCam uuid box
    record_negative(
        "mp4_truncated_uuid", "malformed/mp4_truncated_uuid.mp4", "video",
        emb_mp4_silent[:-10],
        "truncated_embedded_proof",
        "Truncated ProofCam uuid box at EOF",
    )

    # 13. Unknown version in MP4 uuid box
    bad_mp4_ver = bytearray(uuid_box)
    bad_mp4_ver[24 + 21] = 0x09
    record_negative(
        "mp4_unknown_version", "malformed/mp4_unknown_version.mp4", "video",
        mp4_silent + bytes(bad_mp4_ver),
        "unsupported_proof_version",
        "Unknown EmbeddedPassport framing version 0x09 in MP4",
    )

    # 14. SHA-256 mismatch in MP4 uuid box
    bad_mp4_sha = bytearray(uuid_box)
    bad_mp4_sha[24 + 33] ^= 0xAA
    record_negative(
        "mp4_sha256_mismatch", "malformed/mp4_sha256_mismatch.mp4", "video",
        mp4_silent + bytes(bad_mp4_sha),
        "malformed_embedded_passport",
        "Corrupted passport_sha256 in MP4 uuid box",
    )

    # 15. Non-canonical 64-bit box size on ProofCam uuid box
    body_only = uuid_box[8:]
    box64 = struct.pack(">I", 1) + b"uuid" + struct.pack(">Q", 16 + len(body_only)) + body_only
    record_negative(
        "mp4_64bit_proofcam_uuid", "malformed/mp4_64bit_proofcam_uuid.mp4", "video",
        mp4_silent + box64,
        "malformed_embedded_passport",
        "Non-canonical 64-bit largesize box header on ProofCam uuid box",
    )

    # 16. Non-canonical zero-sized ProofCam uuid box (Astra Round 84 P1-1!)
    zero_uuid = b"\x00\x00\x00\x00" + uuid_box[4:]
    record_negative(
        "mp4_noncanonical_zero_size_uuid", "malformed/mp4_noncanonical_zero_size_uuid.mp4", "video",
        mp4_silent + zero_uuid,
        "malformed_embedded_passport",
        "Non-canonical size32=0 on dedicated ProofCam Passport uuid box",
    )

    # 17. Excessive MP4 container nesting depth > 12 (Astra Round 84 P0!)
    nested = struct.pack(">I", 8) + b"free"
    for _ in range(16):
        nested = struct.pack(">I", 8 + len(nested)) + b"trak" + nested
    deep_moov = struct.pack(">I", 8 + len(nested)) + b"moov" + nested
    ftyp_min = struct.pack(">I", 16) + b"ftypisom\x00\x00\x02\x00"
    mdat_min = struct.pack(">I", 16) + b"mdat" + b"\x00" * 8
    record_negative(
        "mp4_excessive_nesting", "malformed/mp4_excessive_nesting.mp4", "video",
        ftyp_min + deep_moov + mdat_min,
        "resource_limit_exceeded",
        "Deeply nested MP4 moov container exceeding MAX_MP4_CONTAINER_DEPTH=12",
    )

    # 18. Excessive JPEG marker count > 4096 (Astra Round 84 P0!)
    many_coms = (b"\xff\xfe\x00\x02") * 4120
    record_negative(
        "jpeg_excessive_markers", "malformed/jpeg_excessive_markers.jpg", "photo",
        base_jpg[:2] + many_coms + base_jpg[2:],
        "resource_limit_exceeded",
        "JPEG exceeding MAX_JPEG_MARKERS=4096",
    )

    manifest = {
        "schema": "proofcam.embedded_passport_vectors.v1",
        "framing_version": FRAMING_VERSION_V1,
        "mp4_uuid": "833336d5-f6dc-5d2b-a2c8-85f41572f724",
        "common_header_bytes": COMMON_HEADER_BYTES,
        "jpeg_chunk_data_bytes": JPEG_CHUNK_DATA_BYTES,
        "mp4_framing_overhead_bytes": MP4_FRAMING_OVERHEAD_BYTES,
        "fixture_service_root": {
            "kid_hex": svc_kid.hex(),
            "pubkey_sec1_hex": svc_pub_hex,
            "is_development_root": True,
        },
        "positive": positive_vectors,
        "authenticated": authenticated_vectors,
        "negative": negative_vectors,
    }
    (OUT_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(
        f"✅ Generated frozen EmbeddedPassportV1 corpus in {OUT_DIR.relative_to(ROOT)}: "
        f"{len(positive_vectors)} framing + {len(authenticated_vectors)} authenticated + {len(negative_vectors)} negative vectors!"
    )


if __name__ == "__main__":
    main()
