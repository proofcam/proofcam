#!/usr/bin/env python3
"""
ProofCam Staging Root Key Provisioning Helper (`backend/provision_staging.py`).

Generates an independent P-256 Staging Service Root Keypair OUTSIDE the repository by default
(`~/.config/proofcam/staging_root_key.pem`) using atomic mode-0600 creation (`os.open(..., 0o600)`)
so unencrypted private key material is never created world-readable or tracked in git.

Prints ONLY the public key ID + uncompressed SEC1 hex ready to paste into:
  - `ios/ProofCamApp/DeploymentConfiguration.swift` (`appTargetStagingRoots`)
  - `verifier/trust.js` (when enabling staging verification)
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from protocol.crypto_ref import pubkey_to_sec1


def _write_private_file_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except Exception:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description="Provision an independent ProofCam Staging P-256 Root Key")
    parser.add_argument(
        "--out",
        default=str(Path.home() / ".config" / "proofcam" / "staging_root_key.pem"),
        help="Path outside the git repo to store the staging private key (mode 0600).",
    )
    args = parser.parse_args()
    out_pem = Path(args.out).expanduser().resolve()

    if out_pem.exists():
        priv = serialization.load_pem_private_key(out_pem.read_bytes(), password=None)
    else:
        priv = ec.generate_private_key(ec.SECP256R1())
        pem = priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        _write_private_file_atomic(out_pem, pem)

    pub_sec1 = pubkey_to_sec1(priv.public_key())
    kid_hex = hashlib.sha256(pub_sec1).hexdigest()[:32]
    print(f"ProofCam Staging Root Provisioned (private key stored mode 0600 at {out_pem}):")
    print(f"  staging_service_kid_hex  = {kid_hex}")
    print(f"  staging_pubkey_sec1_hex  = {pub_sec1.hex()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
