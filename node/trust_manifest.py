#!/usr/bin/env python3
"""
ProofCam Node Versioned Public Trust Manifest Loader & Unambiguous Trust Resolver (`node/trust_manifest.py`).

Enforces mandatory root trust for Witness and Blind Mirror nodes:
- Staging ships with explicitly pinned public staging root keys (`node/trust/staging.json`).
- Production fails CLOSED until ProofCam Production Root Key #1 is provisioned (`node/trust/production.json`).
- Verifies that every root's `kid_hex` strictly equals `SHA-256(public_key_sec1)[:16]`.
- Rejects conflicting trust CLI flags loudly (never silently ignores `--env` or falls back to TOFU).
- Experimental TOFU requires explicit `--experimental-tofu` opt-in.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

TRUST_DIR = Path(__file__).resolve().parent / "trust"
KNOWN_DEV_PUBKEY_HEX = (
    "04e45054eb5b1abd976650f7f395bf51d0d8dd193e0174e7a14a1c8c127fbdf2db"
    "aefe3293b0445f3f92bf8e108202e009415c899499620c71b7f6df9021132c9c"
)


class TrustManifestError(RuntimeError):
    """Raised when a trust manifest or trust CLI combination is invalid, conflicting, or unprovisioned."""


def resolve_manifest_path(env_or_path: str) -> Path:
    raw = str(env_or_path or "").strip()
    if not raw:
        raise TrustManifestError("Trust environment or manifest path is required")
    if raw in ("staging", "production"):
        return TRUST_DIR / f"{raw}.json"
    p = Path(raw).expanduser().resolve()
    if not p.is_file():
        raise TrustManifestError(f"Trust manifest file not found: {p}")
    return p


def load_trust_manifest(env_or_path: str) -> dict[str, Any]:
    path = resolve_manifest_path(env_or_path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise TrustManifestError(f"Failed to parse trust manifest {path}: {exc}") from exc

    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise TrustManifestError(f"Unsupported trust manifest schema in {path}")

    env = str(data.get("environment") or "").lower()
    if env not in ("staging", "production"):
        raise TrustManifestError(f"Invalid trust manifest environment '{env}' in {path}")

    log_url = str(data.get("log_url") or "").strip().rstrip("/")
    if not log_url.startswith("https://"):
        raise TrustManifestError(f"Trust manifest log_url must use https:// (got '{log_url}')")

    roots = data.get("roots")
    if not isinstance(roots, list):
        raise TrustManifestError(f"Trust manifest 'roots' must be a list in {path}")

    active_roots: list[dict[str, str]] = []
    seen_kids: set[str] = set()
    for root in roots:
        if not isinstance(root, dict):
            raise TrustManifestError("Malformed root entry in trust manifest")
        if str(root.get("status") or "").lower() != "active":
            continue
        pub_hex = str(root.get("public_key_sec1_hex") or "").strip().lower()
        kid_hex = str(root.get("kid_hex") or "").strip().lower()
        if len(pub_hex) != 130 or not pub_hex.startswith("04"):
            raise TrustManifestError("Root public_key_sec1_hex must be 130-hex uncompressed P-256 SEC1")
        try:
            pub_bytes = bytes.fromhex(pub_hex)
        except ValueError as exc:
            raise TrustManifestError("Root public_key_sec1_hex is not valid hex") from exc
        if pub_hex == KNOWN_DEV_PUBKEY_HEX:
            raise TrustManifestError("Development fixture root key is forbidden in staging/production trust manifests")
        expected_kid = hashlib.sha256(pub_bytes).hexdigest()[:32]
        if kid_hex != expected_kid:
            raise TrustManifestError(
                f"Root kid_hex mismatch: manifest has {kid_hex}, derived SHA-256[:16] is {expected_kid}"
            )
        if kid_hex in seen_kids:
            raise TrustManifestError(f"Duplicate root kid_hex {kid_hex} in trust manifest")
        seen_kids.add(kid_hex)
        active_roots.append({
            "kid_hex": kid_hex,
            "label": str(root.get("label") or kid_hex),
            "public_key_sec1_hex": pub_hex,
        })

    if not active_roots:
        raise TrustManifestError(
            f"No active root keys are provisioned in {env} trust manifest ({path}). "
            f"Refusing to start unpinned (fail-closed)."
        )

    log_id = str(data.get("log_id") or "").strip() or None
    if log_id is not None and env == "production" and log_id not in ("proofcam-log-prod-v1", "proofcam-production-v1"):
        raise TrustManifestError(f"Invalid production log_id '{log_id}' in {path}")
    if log_id is not None and env == "staging" and log_id not in ("proofcam-staging-v1", "proofcam-log-staging-v1"):
        raise TrustManifestError(f"Invalid staging log_id '{log_id}' in {path}")

    return {
        "environment": env,
        "log_url": log_url,
        "log_id": log_id,
        "manifest_path": str(path),
        "primary_root": active_roots[0],
        "roots": active_roots,
    }


def resolve_node_trust(
    *,
    env: str | None = None,
    trust_manifest: str | None = None,
    pinned_log_pubkey_hex: str | None = None,
    log_url: str | None = None,
    experimental_tofu: bool = False,
    allow_tofu: bool = True,
) -> dict[str, Any]:
    """
    Single authoritative trust-resolution policy shared by `proofcam_node.py` and `proofcam_mirror.py`.

    Rules:
    - Conflicting flags (`--env` + `--pinned-log-pubkey-hex`, `--trust-manifest` + `--pinned-log-pubkey-hex`,
      `--experimental-tofu` with any pinned root/manifest, or `--env` disagreeing with manifest environment)
      raise `TrustManifestError` immediately.
    - No trust flags -> loads pinned `staging` manifest (NEVER silent TOFU!).
    - `--experimental-tofu` -> allowed ONLY for Witness nodes with explicit `--log-url`.
    """
    clean_env = (env or "").strip().lower() or None
    clean_manifest = (trust_manifest or "").strip() or None
    clean_pub = (pinned_log_pubkey_hex or "").strip().lower() or None
    clean_log = (log_url or "").strip().rstrip("/") or None

    if experimental_tofu:
        if not allow_tofu:
            raise TrustManifestError("Experimental TOFU is not permitted for Blind Availability Mirrors; pin a root key or manifest.")
        if clean_env or clean_manifest or clean_pub:
            raise TrustManifestError("Conflicting trust arguments: --experimental-tofu cannot be combined with --env, --trust-manifest, or --pinned-log-pubkey-hex.")
        if not clean_log:
            raise TrustManifestError("--experimental-tofu requires an explicit --log-url.")
        return {
            "environment": "experimental_tofu",
            "trust_source": "experimental_tofu",
            "pinned_log_pubkey_hex": None,
            "log_url": clean_log,
            "label": "Experimental Trust-on-First-Use",
        }

    if clean_pub:
        if clean_env or clean_manifest:
            raise TrustManifestError(
                "Conflicting trust arguments: --pinned-log-pubkey-hex cannot be combined with --env or --trust-manifest."
            )
        if len(clean_pub) != 130 or not clean_pub.startswith("04"):
            raise TrustManifestError("--pinned-log-pubkey-hex must be 130-hex uncompressed P-256 SEC1")
        try:
            bytes.fromhex(clean_pub)
        except ValueError as exc:
            raise TrustManifestError("--pinned-log-pubkey-hex is not valid hex") from exc
        return {
            "environment": "custom_pinned",
            "trust_source": "explicit_pinned_root",
            "pinned_log_pubkey_hex": clean_pub,
            "log_url": clean_log or "https://staging.devzane.ai",
            "label": f"Explicit pinned root ({hashlib.sha256(bytes.fromhex(clean_pub)).hexdigest()[:12]}...)",
        }

    if clean_manifest:
        m = load_trust_manifest(clean_manifest)
        if clean_env and m["environment"] != clean_env:
            raise TrustManifestError(
                f"Conflicting trust arguments: --env {clean_env} disagrees with manifest environment '{m['environment']}' ({clean_manifest})."
            )
        return {
            "environment": m["environment"],
            "trust_source": f"trust_manifest:{m['environment']}",
            "pinned_log_pubkey_hex": m["primary_root"]["public_key_sec1_hex"],
            "log_url": clean_log or m["log_url"],
            "expected_log_id": m.get("log_id"),
            "label": m["primary_root"]["label"],
        }

    # Default (no trust flags) -> pinned staging manifest (never silent TOFU!)
    target_env = clean_env or "staging"
    m = load_trust_manifest(target_env)
    return {
        "environment": m["environment"],
        "trust_source": f"trust_manifest:{m['environment']}",
        "pinned_log_pubkey_hex": m["primary_root"]["public_key_sec1_hex"],
        "log_url": clean_log or m["log_url"],
        "expected_log_id": m.get("log_id"),
        "label": m["primary_root"]["label"],
    }
