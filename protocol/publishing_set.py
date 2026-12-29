#!/usr/bin/env python3
"""
ProofCam Sprint F1 — Signed Publishing Sets v1 Engine (`protocol/publishing_set.py`).

Generates multiple independent, unlinkable, capability-encrypted exports from a single capture
(e.g., Original Private + Portrait 4:5 + Square 1:1 + Story 9:16), while keeping the sibling
relationship graph strictly private on the creator's device with optional on-demand
`DerivationDisclosureV1` COSE_Sign1 proofs.
"""

from __future__ import annotations

import hashlib
import io
import os
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cbor2
import numpy as np
from cryptography.hazmat.primitives.asymmetric import ec
from PIL import Image, ImageEnhance

from benchmarks.matching.multiscale_v2 import compute_crop_refs_v1, compute_multiscale_v2
from benchmarks.watermark.tile_sync_wm import embed_tile_watermark
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    cose_verify1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
)

ALLOWED_ADJUSTMENT_OPS = {"crop", "straighten", "rotate", "exposure", "contrast", "warmth", "vignette", "visible_watermark"}


@dataclass
class AdjustmentRecipe:
    exposure: float = 1.0      # 0.7..1.3 (1.0 = neutral)
    contrast: float = 1.0      # 0.7..1.3 (1.0 = neutral)
    warmth: float = 0.0        # -0.25..+0.25 (0.0 = neutral)

    def active_operations(self, cropped: bool) -> list[str]:
        ops: list[str] = []
        if cropped:
            ops.append("crop")
        if abs(self.exposure - 1.0) > 1e-3:
            ops.append("exposure")
        if abs(self.contrast - 1.0) > 1e-3:
            ops.append("contrast")
        if abs(self.warmth) > 1e-3:
            ops.append("warmth")
        return ops


@dataclass
class PublishingPreset:
    label: str
    aspect: tuple[int, int] | None  # None = original aspect
    pan_x: float = 0.5              # 0.0 (left) .. 1.0 (right), 0.5 = centered
    pan_y: float = 0.5              # 0.0 (top) .. 1.0 (bottom), 0.5 = centered
    visibility_note: str = "private"  # Creator-local UI note ONLY (never placed in receipt!)
    adjustments: AdjustmentRecipe = field(default_factory=AdjustmentRecipe)


DEFAULT_CREATOR_PRESETS = [
    PublishingPreset(label="original_private", aspect=None, visibility_note="private"),
    PublishingPreset(label="portrait_4x5", aspect=(4, 5), pan_y=0.4, visibility_note="public_teaser"),
    PublishingPreset(label="square_1x1", aspect=(1, 1), pan_y=0.35, visibility_note="public_teaser"),
    PublishingPreset(label="story_9x16", aspect=(9, 16), pan_y=0.45, visibility_note="public_teaser"),
]


@dataclass
class SignedExportArtifact:
    label: str
    visibility_note: str
    export_jpeg: bytes
    secret: bytes
    lookup_id: bytes
    receipt_cose: bytes
    receipt_cose_sha256: bytes
    final_sha256: bytes
    width: int
    height: int
    operations: list[str]


def _apply_crop_and_adjustments(img: Image.Image, preset: PublishingPreset) -> tuple[Image.Image, bool]:
    w, h = img.size
    cropped = False
    work = img.convert("RGB")

    if preset.aspect is not None:
        aw, ah = preset.aspect
        target_ar = aw / float(ah)
        cur_ar = w / float(h)
        if abs(cur_ar - target_ar) / target_ar > 0.01:
            if cur_ar > target_ar:
                cw = max(1, int(round(h * target_ar)))
                ch = h
            else:
                cw = w
                ch = max(1, int(round(w / target_ar)))
            px = max(0.0, min(1.0, preset.pan_x))
            py = max(0.0, min(1.0, preset.pan_y))
            x0 = int(round((w - cw) * px))
            y0 = int(round((h - ch) * py))
            work = work.crop((x0, y0, x0 + cw, y0 + ch))
            cropped = True

    adj = preset.adjustments
    if abs(adj.exposure - 1.0) > 1e-3:
        work = ImageEnhance.Brightness(work).enhance(max(0.7, min(1.3, adj.exposure)))
    if abs(adj.contrast - 1.0) > 1e-3:
        work = ImageEnhance.Contrast(work).enhance(max(0.7, min(1.3, adj.contrast)))
    if abs(adj.warmth) > 1e-3:
        w_clamped = max(-0.25, min(0.25, adj.warmth))
        arr = np.asarray(work, dtype=np.float32)
        arr[:, :, 0] = np.clip(arr[:, :, 0] * (1.0 + 0.18 * w_clamped), 0, 255)
        arr[:, :, 2] = np.clip(arr[:, :, 2] * (1.0 - 0.18 * w_clamped), 0, 255)
        work = Image.fromarray(arr.astype(np.uint8), mode="RGB")

    return work, cropped


def generate_publishing_set(
    source_img: Image.Image,
    *,
    presets: list[PublishingPreset],
    creator_id: bytes,
    device_priv: ec.EllipticCurvePrivateKey,
    device_kid: bytes,
    challenge_provider,
    camera_mode: str = "rear_lidar",
    depth_evidence: str = "consistentWith3DScene",
    captured_at_iso: str | None = None,
) -> tuple[list[SignedExportArtifact], dict[str, Any]]:
    """
    Produce N completely independent, unlinkable signed exports from one source capture.
    Returns (artifacts, private_local_manifest).
    """
    cap_iso = captured_at_iso or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    artifacts: list[SignedExportArtifact] = []

    for preset in presets:
        rendered, cropped = _apply_crop_and_adjustments(source_img, preset)
        ops = preset.adjustments.active_operations(cropped=cropped)
        policy = "basic_adjustments_v1" if ops else "camera_pipeline_only"

        # Independent per-export capability & rendered commitment (does NOT overload shared source_capture_sha256)
        secret = os.urandom(16)
        lookup_id, enc_key = derive_capability_keys(secret)

        marked = embed_tile_watermark(rendered, secret)
        buf = io.BytesIO()
        marked.save(buf, format="JPEG", quality=95, subsampling=2)
        export_jpeg = buf.getvalue()
        decoded = Image.open(io.BytesIO(export_jpeg)).convert("RGB")

        final_sha = hashlib.sha256(export_jpeg).digest()
        # Unified cross-language rendered commitment (matches Swift PublishingSetCoordinator byte-for-byte!)
        rendered_commitment = hashlib.sha256(b"proofcam-rendered-asset-v1" + final_sha + secret[:4]).digest()
        desc_bytes = compute_multiscale_v2(decoded).to_bytes()
        crop_refs = compute_crop_refs_v1(decoded)

        priv_ev = {
            "media_type": "image/jpeg",
            "final_sha256": final_sha,
            "rendered_asset_commitment": rendered_commitment,
            "width": decoded.width,
            "height": decoded.height,
            "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": desc_bytes},
            "crop_refs": crop_refs,
        }
        nonce, ct = encrypt_private_evidence(priv_ev, enc_key, lookup_id, creator_id, device_kid)
        challenge_id = challenge_provider()

        # Always capability-encrypted (`visibility: "private"`) by default per Round 9 decision;
        # ZERO publishing_set_id, parent_receipt_id, sibling_count, or private_exists fields!
        receipt_map = {
            "v": 1,
            "lookup_id": lookup_id,
            "creator_id": creator_id,
            "device_key_id": device_kid,
            "visibility": "private",
            "capture": {
                "source": "in_app_camera",
                "camera_mode": camera_mode,
                "depth_evidence": depth_evidence,
                "depth_policy_v": 1,
                "processing": {
                    "policy": policy,
                    "operations": ops,
                    "generative_processing": False,
                    "external_import": False,
                },
            },
            "watermark": {"scheme": "proofcam-tilewm-v2.1", "payload_bits": 128},
            "freshness": {"challenge_id": challenge_id, "captured_at_claimed": cap_iso},
            "evidence": {"mode": "encrypted_v1", "nonce": nonce, "ciphertext": ct},
        }
        receipt_cose = cose_sign1_es256(cbor_canonical(receipt_map), device_priv, device_kid)
        artifacts.append(
            SignedExportArtifact(
                label=preset.label,
                visibility_note=preset.visibility_note,
                export_jpeg=export_jpeg,
                secret=secret,
                lookup_id=lookup_id,
                receipt_cose=receipt_cose,
                receipt_cose_sha256=hashlib.sha256(receipt_cose).digest(),
                final_sha256=final_sha,
                width=decoded.width,
                height=decoded.height,
                operations=ops,
            )
        )

    private_manifest = {
        "schema": "proofcam-publishing-set-manifest-v1",
        "local_only": True,
        "set_id": f"pset-{uuid.uuid4().hex[:12]}",
        "source_capture_sha256_hex": hashlib.sha256(source_img.convert("RGB").tobytes()).hexdigest(),
        "captured_at_claimed": cap_iso,
        "exports": [
            {
                "label": a.label,
                "visibility_note": a.visibility_note,
                "lookup_id_hex": a.lookup_id.hex(),
                "receipt_cose_sha256_hex": a.receipt_cose_sha256.hex(),
                "final_sha256_hex": a.final_sha256.hex(),
                "dimensions": [a.width, a.height],
                "operations": a.operations,
            }
            for a in artifacts
        ],
    }
    return artifacts, private_manifest


def sign_derivation_disclosure_v1(
    *,
    parent_receipt_cose: bytes,
    child_receipt_cose: bytes,
    operations: list[str],
    device_priv: ec.EllipticCurvePrivateKey,
    device_kid: bytes,
) -> bytes:
    """Optional on-demand creator-signed disclosure linking a child export to a parent capture."""
    if not set(operations).issubset(ALLOWED_ADJUSTMENT_OPS):
        raise ValueError(f"Disallowed processing operations in disclosure: {operations}")
    payload = {
        "v": 1,
        "type": "authorized_derivative",
        "parent_receipt_cose_sha256": hashlib.sha256(parent_receipt_cose).digest(),
        "child_receipt_cose_sha256": hashlib.sha256(child_receipt_cose).digest(),
        "processing_policy": "basic_adjustments_v1" if operations else "camera_pipeline_only",
        "operations": list(operations),
        "issued_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return cose_sign1_es256(cbor_canonical(payload), device_priv, device_kid)


def verify_derivation_disclosure_v1(
    disclosure_cose: bytes,
    *,
    parent_receipt_cose: bytes,
    child_receipt_cose: bytes,
    device_pub: ec.EllipticCurvePublicKey,
) -> dict[str, Any]:
    raw, _kid = cose_verify1_es256(disclosure_cose, device_pub)
    doc = cbor2.loads(raw)
    if doc.get("v") != 1 or doc.get("type") != "authorized_derivative":
        raise ValueError("Invalid DerivationDisclosureV1 schema")
    if doc.get("parent_receipt_cose_sha256") != hashlib.sha256(parent_receipt_cose).digest():
        raise ValueError("parent_receipt_cose_sha256 mismatch")
    if doc.get("child_receipt_cose_sha256") != hashlib.sha256(child_receipt_cose).digest():
        raise ValueError("child_receipt_cose_sha256 mismatch")
    return doc
