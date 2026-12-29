#!/usr/bin/env python3
"""
ProofCam Experimental Privacy-Preserving Blind Availability Mirror (`node/proofcam_mirror.py`).

Survives total primary registration server outages while storing ZERO photographs and remaining
cryptographically blind to encrypted `private_evidence_aead` payloads (requires secret `S`):
- Verifies EVERY ingested bundle's full COSE_Sign1 chain (`AcceptanceV1`, `CreatorBindingV1`,
  `ReceiptV1`) strictly against the pinned L1 log root public key BEFORE persisting!
- Verifies optional RFC 6962 Merkle inclusion proof against a signed `CheckpointV1` when supplied!
- Serves verified bundles at `GET /v1/receipts/<32hex>` (and `/inclusion` when cached) even when
  the primary L1 registration server is completely offline!
- ZERO public enumeration endpoint: bundles are addressed strictly by 32-hex `lookup_id`.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import sqlite3
import sys
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cbor2
from cryptography.hazmat.primitives.asymmetric import ec

from backend.merkle_ots import verify_inclusion_proof
from node.proofcam_node import sec1_to_pubkey, verify_checkpoint_cose
from node.trust_manifest import TrustManifestError, resolve_node_trust
from protocol.crypto_ref import cose_verify1_es256, pubkey_to_sec1

LOOKUP_ID_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_MIRROR_BODY_BYTES = 131072


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def verify_opaque_bundle(
    bundle: dict[str, Any],
    pinned_log_pub: ec.EllipticCurvePublicKey,
) -> dict[str, Any]:
    """
    Strictly verify a signed ProofCam bundle against the pinned L1 service root public key
    WITHOUT ever seeing the capability secret `S`, photograph, or decrypted visual descriptor!
    """
    expected_svc_kid = hashlib.sha256(pubkey_to_sec1(pinned_log_pub)).digest()[:16]

    receipt_cose = bytes.fromhex(str(bundle["receipt_cose_hex"]))
    acceptance_cose = bytes.fromhex(str(bundle["acceptance_cose_hex"]))
    binding_cose = bytes.fromhex(str(bundle["creator_binding_cose_hex"]))

    # 1. Verify AcceptanceV1 under pinned service root
    acc_bytes, acc_kid = cose_verify1_es256(acceptance_cose, pinned_log_pub)
    if acc_kid != expected_svc_kid:
        raise ValueError("AcceptanceV1 kid does not match pinned root")
    acc = cbor2.loads(acc_bytes)
    if acc.get("v") != 1 or bytes(acc.get("service_signing_key_id", b"")) != expected_svc_kid:
        raise ValueError("Invalid AcceptanceV1 schema/root")
    receipt_sha = hashlib.sha256(receipt_cose).digest()
    if bytes(acc.get("receipt_cose_sha256", b"")) != receipt_sha:
        raise ValueError("AcceptanceV1 receipt_cose_sha256 mismatch")

    # 2. Verify CreatorBindingV1 under pinned service root
    bind_bytes, bind_kid = cose_verify1_es256(binding_cose, pinned_log_pub)
    if bind_kid != expected_svc_kid:
        raise ValueError("CreatorBindingV1 kid does not match pinned root")
    bind = cbor2.loads(bind_bytes)
    if bind.get("v") != 1 or bytes(bind.get("service_signing_key_id", b"")) != expected_svc_kid:
        raise ValueError("Invalid CreatorBindingV1 schema/root")
    if str(bind.get("binding_id")) != str(acc.get("creator_binding_id")):
        raise ValueError("AcceptanceV1 creator_binding_id != CreatorBindingV1 binding_id")

    # 3. Verify ReceiptV1 under the bound device public key
    dev_pub_sec1 = bytes(bind["device_pubkey_sec1"])
    dev_kid = bytes(bind["device_key_id"])
    if hashlib.sha256(dev_pub_sec1).digest()[:16] != dev_kid:
        raise ValueError("CreatorBindingV1 device_key_id does not match device_pubkey_sec1")
    rcpt_bytes, rcpt_kid = cose_verify1_es256(receipt_cose, sec1_to_pubkey(dev_pub_sec1))
    if rcpt_kid != dev_kid:
        raise ValueError("ReceiptV1 protected kid mismatch")
    rcpt = cbor2.loads(rcpt_bytes)
    if rcpt.get("v") != 1 or bytes(rcpt.get("device_key_id", b"")) != dev_kid:
        raise ValueError("ReceiptV1 device_key_id mismatch")
    if bytes(rcpt.get("creator_id", b"")) != bytes(bind.get("creator_id", b"")):
        raise ValueError("ReceiptV1 creator_id mismatch")
    lookup_id = bytes(rcpt["lookup_id"])
    if len(lookup_id) != 16:
        raise ValueError("ReceiptV1 lookup_id must be 16 bytes")
    lookup_hex = lookup_id.hex()
    if bundle.get("lookup_id_hex") and str(bundle["lookup_id_hex"]).lower() != lookup_hex:
        raise ValueError("Bundle lookup_id_hex disagrees with signed ReceiptV1")

    # Ensure private evidence remains opaque encrypted ciphertext (mirror refuses plaintext photo leaks)
    ev = rcpt.get("evidence", {})
    if rcpt.get("visibility") == "private" and ev.get("mode") != "encrypted_v1":
        raise ValueError("Private receipt must contain encrypted_v1 evidence")

    # 4. Verify optional RFC 6962 inclusion proof if supplied and normalize verified fields!
    inclusion = bundle.get("inclusion_proof")
    normalized_inclusion: dict[str, Any] | None = None
    if inclusion is not None:
        cp_cose_hex = str(inclusion["checkpoint_cose_hex"]).strip().lower()
        cp_cose = bytes.fromhex(cp_cose_hex)
        cp = verify_checkpoint_cose(cp_cose, pinned_log_pub)
        leaf_index = int(inclusion["leaf_index"])
        audit_path_hex = [str(h).strip().lower() for h in inclusion["audit_path_hex"]]
        audit_path = [bytes.fromhex(h) for h in audit_path_hex]
        if not verify_inclusion_proof(
            leaf_data=receipt_sha,
            leaf_index=leaf_index,
            tree_size=int(cp["tree_size"]),
            proof=audit_path,
            expected_root=cp["root_hash"],
        ):
            raise ValueError("RFC 6962 inclusion proof verification failed")
        normalized_inclusion = {
            "checkpoint_cose_hex": cp_cose_hex,
            "checkpoint_seq": int(cp["checkpoint_seq"]),
            "leaf_index": leaf_index,
            "tree_size": int(cp["tree_size"]),
            "receipt_cose_sha256_hex": receipt_sha.hex(),
            "audit_path_hex": audit_path_hex,
        }
        raw_ots = str(inclusion.get("ots_status") or "").lower()
        if raw_ots in ("not_submitted", "calendar_pending", "proof_available", "bitcoin_confirmed"):
            normalized_inclusion["ots_status"] = raw_ots

    return {
        "lookup_id_hex": lookup_hex,
        "receipt_cose_sha256_hex": receipt_sha.hex(),
        "registered_at": str(acc.get("registered_at") or ""),
        "binding_id": str(bind["binding_id"]),
        "normalized_inclusion": normalized_inclusion,
    }


class BlindMirrorStore:
    """SQLite storage for cryptographically verified opaque receipt bundles bound to one trust domain."""

    def __init__(
        self,
        db_path: Path,
        pinned_log_pubkey_sec1_hex: str,
        max_records: int = 100_000,
        *,
        environment: str = "custom_pinned",
        authorized_previous_kids: set[str] | None = None,
    ):
        self.db_path = db_path.resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.pinned_pub_sec1 = bytes.fromhex(pinned_log_pubkey_sec1_hex.strip().lower())
        self.pinned_pub = sec1_to_pubkey(self.pinned_pub_sec1)
        self.pinned_kid_hex = hashlib.sha256(self.pinned_pub_sec1).hexdigest()[:32]
        self.environment = str(environment or "custom_pinned").lower()
        self.authorized_previous_kids = {k.lower() for k in (authorized_previous_kids or set())}
        self.max_records = max(1, int(max_records))
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode = WAL;")
        return con

    def _init_db(self) -> None:
        con = self._connect()
        try:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS mirror_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS mirrored_bundles (
                    lookup_id_hex TEXT PRIMARY KEY,
                    receipt_cose_sha256_hex TEXT NOT NULL,
                    bundle_json TEXT NOT NULL,
                    inclusion_json TEXT,
                    registered_at TEXT NOT NULL,
                    cached_at TEXT NOT NULL
                );
                """
            )
            meta = {r["key"]: r["value"] for r in con.execute("SELECT key, value FROM mirror_meta").fetchall()}
            if not meta:
                existing_cnt = int(con.execute("SELECT COUNT(*) AS c FROM mirrored_bundles").fetchone()["c"])
                if existing_cnt > 0:
                    raise RuntimeError(
                        f"Legacy populated mirror database ({existing_cnt} bundles) lacks trust-domain metadata; "
                        "explicit migration and bundle revalidation is required before opening."
                    )
                con.execute("BEGIN IMMEDIATE")
                now = utc_iso()
                con.executemany(
                    "INSERT INTO mirror_meta (key, value) VALUES (?, ?)",
                    [
                        ("mirror_schema_version", "1"),
                        ("environment", self.environment),
                        ("trust_domain_kid_hex", self.pinned_kid_hex),
                        ("initialized_at", now),
                    ],
                )
                con.execute("COMMIT")
            else:
                schema_v = meta.get("mirror_schema_version")
                if schema_v != "1":
                    raise RuntimeError(f"Unsupported mirror_schema_version '{schema_v}'; refusing to open (fail-closed)")
                stored_env = meta.get("environment")
                stored_kid = meta.get("trust_domain_kid_hex")
                if stored_env != self.environment:
                    raise RuntimeError(
                        f"Mirror DB trust-domain mismatch: database belongs to environment '{stored_env}', "
                        f"refusing to open under '{self.environment}'"
                    )
                if stored_kid != self.pinned_kid_hex:
                    if stored_kid in self.authorized_previous_kids:
                        con.execute("BEGIN IMMEDIATE")
                        con.execute(
                            "UPDATE mirror_meta SET value = ? WHERE key = 'trust_domain_kid_hex'",
                            (self.pinned_kid_hex,),
                        )
                        con.execute("COMMIT")
                    else:
                        raise RuntimeError(
                            f"Mirror DB root mismatch: database is bound to root {stored_kid}, "
                            f"refusing to open under unapproved root {self.pinned_kid_hex}"
                        )
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def is_ready(self) -> bool:
        con = self._connect()
        try:
            row = con.execute("SELECT value FROM mirror_meta WHERE key = 'trust_domain_kid_hex'").fetchone()
            return bool(row and row["value"] == self.pinned_kid_hex)
        finally:
            con.close()

    def ingest_bundle(self, bundle: dict[str, Any], inclusion: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = dict(bundle)
        if inclusion is not None:
            payload["inclusion_proof"] = inclusion
        verified = verify_opaque_bundle(payload, self.pinned_pub)
        clean_bundle = {
            "lookup_id_hex": verified["lookup_id_hex"],
            "receipt_cose_hex": str(bundle["receipt_cose_hex"]),
            "acceptance_cose_hex": str(bundle["acceptance_cose_hex"]),
            "creator_binding_cose_hex": str(bundle["creator_binding_cose_hex"]),
            "registered_at": verified["registered_at"],
            "device_key_status": "unknown",
            "evidence_source": "blind_availability_mirror",
        }
        norm_inc = verified["normalized_inclusion"]
        inc_json = json.dumps(norm_inc) if norm_inc is not None else None
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            cnt = int(con.execute("SELECT COUNT(*) AS c FROM mirrored_bundles").fetchone()["c"])
            existing = con.execute(
                "SELECT receipt_cose_sha256_hex FROM mirrored_bundles WHERE lookup_id_hex = ?",
                (verified["lookup_id_hex"],),
            ).fetchone()
            if existing:
                if existing["receipt_cose_sha256_hex"] != verified["receipt_cose_sha256_hex"]:
                    con.execute("ROLLBACK")
                    raise ValueError("Conflicting receipt digest for existing lookup_id; refusing to overwrite")
            elif cnt >= self.max_records:
                con.execute("ROLLBACK")
                raise RuntimeError("Mirror storage capacity reached")
            con.execute(
                """
                INSERT INTO mirrored_bundles (
                    lookup_id_hex, receipt_cose_sha256_hex, bundle_json, inclusion_json, registered_at, cached_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(lookup_id_hex) DO UPDATE SET
                    inclusion_json = COALESCE(excluded.inclusion_json, mirrored_bundles.inclusion_json),
                    cached_at = excluded.cached_at
                """,
                (
                    verified["lookup_id_hex"],
                    verified["receipt_cose_sha256_hex"],
                    json.dumps(clean_bundle),
                    inc_json,
                    verified["registered_at"],
                    utc_iso(),
                ),
            )
            con.execute("COMMIT")
            return {
                "status": "cached",
                "lookup_id_hex": verified["lookup_id_hex"],
                "receipt_cose_sha256_hex": verified["receipt_cose_sha256_hex"],
                "registered_at": verified["registered_at"],
                "binding_id": verified["binding_id"],
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def get_bundle(self, lookup_id_hex: str) -> dict[str, Any] | None:
        lid = lookup_id_hex.lower()
        if not LOOKUP_ID_RE.match(lid):
            return None
        con = self._connect()
        try:
            row = con.execute("SELECT bundle_json FROM mirrored_bundles WHERE lookup_id_hex = ?", (lid,)).fetchone()
            return json.loads(row["bundle_json"]) if row else None
        finally:
            con.close()

    def get_inclusion(self, lookup_id_hex: str) -> dict[str, Any] | None:
        lid = lookup_id_hex.lower()
        if not LOOKUP_ID_RE.match(lid):
            return None
        con = self._connect()
        try:
            row = con.execute("SELECT inclusion_json FROM mirrored_bundles WHERE lookup_id_hex = ?", (lid,)).fetchone()
            return json.loads(row["inclusion_json"]) if (row and row["inclusion_json"]) else None
        finally:
            con.close()

    def get_status(self) -> dict[str, Any]:
        con = self._connect()
        try:
            cnt = int(con.execute("SELECT COUNT(*) AS c FROM mirrored_bundles").fetchone()["c"])
        finally:
            con.close()
        return {
            "role": "experimental_blind_availability_mirror",
            "stores_photos": False,
            "decrypts_evidence": False,
            "pinned_log_kid_hex": self.pinned_kid_hex,
            "mirrored_bundles_count": cnt,
            "max_records": self.max_records,
            "capacity_reached": cnt >= self.max_records,
            "disk_bytes": self.db_path.stat().st_size if self.db_path.exists() else 0,
        }


def make_mirror_handler(
    store: BlindMirrorStore,
    *,
    allow_ingest: bool = False,
    cors_origin: str | None = None,
    ingest_token: str | None = None,
):
    clean_cors = (cors_origin or "").strip() or None
    clean_ingest_token = (ingest_token or "").strip() or None

    class MirrorHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _is_public_read_path(self, path: str) -> bool:
            if path in ("/v1/mirror/status", "/healthz", "/readyz"):
                return True
            if path.startswith("/v1/receipts/"):
                return True
            return False

        def _json(self, obj: dict[str, Any], status: int = 200, *, allow_cors: bool = False) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-ProofCam-Evidence-Source", "blind_mirror")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if allow_cors and clean_cors:
                self.send_header("Access-Control-Allow-Origin", clean_cors)
                self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Accept")
                if clean_cors != "*":
                    self.send_header("Vary", "Origin")
            self.end_headers()
            self.wfile.write(raw)

        def do_OPTIONS(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if clean_cors and self._is_public_read_path(path):
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", clean_cors)
                self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Accept")
                self.send_header("Access-Control-Max-Age", "600")
                if clean_cors != "*":
                    self.send_header("Vary", "Origin")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._json({"error": "not_found"}, 404, allow_cors=False)

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path == "/healthz":
                return self._json({"ok": True, "role": "blind_availability_mirror"}, 200, allow_cors=True)
            if path == "/readyz":
                ready = store.is_ready()
                return self._json(
                    {"ready": ready, "role": "blind_availability_mirror", "environment": store.environment},
                    200 if ready else 503,
                    allow_cors=True,
                )
            if path == "/v1/mirror/status":
                return self._json(store.get_status(), 200, allow_cors=True)
            if path.startswith("/v1/receipts/") and path.endswith("/inclusion"):
                parts = path.strip("/").split("/")
                if len(parts) == 4 and LOOKUP_ID_RE.match(parts[2].lower()):
                    res = store.get_inclusion(parts[2])
                    return (
                        self._json(res, 200, allow_cors=True)
                        if res
                        else self._json({"error": "not_found"}, 404, allow_cors=True)
                    )
            if path.startswith("/v1/receipts/"):
                lid = path[len("/v1/receipts/"):].strip("/").lower()
                if LOOKUP_ID_RE.match(lid):
                    res = store.get_bundle(lid)
                    return (
                        self._json(res, 200, allow_cors=True)
                        if res
                        else self._json({"error": "not_found"}, 404, allow_cors=True)
                    )
            self._json({"error": "not_found"}, 404, allow_cors=False)

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            # Never emit permissive CORS headers on ingestion endpoints!
            if not allow_ingest or path != "/v1/mirror/ingest":
                return self._json({"error": "not_found"}, 404, allow_cors=False)
            # Reject cross-origin browser requests attempting CSRF against local ingestion!
            if self.headers.get("Origin"):
                return self._json({"error": "browser_origin_forbidden"}, 403, allow_cors=False)
            ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                return self._json({"error": "json_content_type_required"}, 415, allow_cors=False)
            if clean_ingest_token:
                auth = self.headers.get("Authorization") or ""
                if not auth.startswith("Bearer ") or not hmac.compare_digest(auth[7:].strip(), clean_ingest_token):
                    return self._json({"error": "unauthorized_ingest"}, 401, allow_cors=False)
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > MAX_MIRROR_BODY_BYTES:
                    return self._json({"error": "invalid_body_size"}, 400, allow_cors=False)
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                out = store.ingest_bundle(body["bundle"], inclusion=body.get("inclusion_proof"))
                return self._json(out, 201, allow_cors=False)
            except Exception as e:
                return self._json({"error": str(e)}, 400, allow_cors=False)

    return MirrorHandler


def main() -> None:
    parser = argparse.ArgumentParser(description="ProofCam Blind Availability Mirror")
    parser.add_argument(
        "--env",
        choices=["staging", "production"],
        default=None,
        help="Load pinned root public key from versioned node/trust/<env>.json manifest",
    )
    parser.add_argument(
        "--trust-manifest",
        default=None,
        help="Path to a custom versioned trust manifest JSON file",
    )
    parser.add_argument(
        "--pinned-log-pubkey-hex",
        default="",
        help="Explicit 130-hex uncompressed P-256 log root public key (mutually exclusive with --env/--trust-manifest)",
    )
    parser.add_argument("--data-dir", default=str(Path.home() / ".proofcam-mirror"), help="Local SQLite directory")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (127.0.0.1 default)")
    parser.add_argument("--port", type=int, default=7445, help="HTTP port")
    parser.add_argument("--max-records", type=int, default=100_000, help="Maximum mirrored records capacity")
    parser.add_argument("--allow-ingest", action="store_true", help="Enable POST /v1/mirror/ingest for verified bundles")
    parser.add_argument(
        "--ingest-token",
        default=None,
        help="Optional Bearer token required for POST /v1/mirror/ingest (mandatory when --allow-ingest is used on non-loopback host)",
    )
    parser.add_argument(
        "--cors-origin",
        default=None,
        help="Optional Access-Control-Allow-Origin for read-only GET /v1/receipts/* & /v1/mirror/status (never POST ingest)",
    )
    args = parser.parse_args()

    try:
        trust = resolve_node_trust(
            env=args.env,
            trust_manifest=args.trust_manifest,
            pinned_log_pubkey_hex=args.pinned_log_pubkey_hex,
            allow_tofu=False,
        )
    except TrustManifestError as exc:
        print(f"ERROR (trust configuration): {exc}", file=sys.stderr)
        sys.exit(2)

    clean_ingest_token = (args.ingest_token or "").strip() or None
    if args.allow_ingest and args.host not in ("127.0.0.1", "::1", "localhost") and not clean_ingest_token:
        print("ERROR: --allow-ingest on non-loopback host requires a non-empty --ingest-token", file=sys.stderr)
        sys.exit(2)

    store = BlindMirrorStore(
        Path(args.data_dir) / "mirror.sqlite",
        trust["pinned_log_pubkey_hex"],
        max_records=args.max_records,
        environment=trust["environment"],
    )
    srv = ThreadingHTTPServer(
        (args.host, args.port),
        make_mirror_handler(
            store,
            allow_ingest=args.allow_ingest,
            cors_origin=args.cors_origin,
            ingest_token=clean_ingest_token,
        ),
    )
    print(f"🪞 ProofCam Blind Availability Mirror listening on http://{args.host}:{args.port} ({trust['environment']} | 0 photos stored)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
