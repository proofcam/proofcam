#!/usr/bin/env python3
"""
ProofCam Lightweight Decentralized Witness Node (`node/proofcam_node.py`).

Anyone can run this single lightweight node to independently audit a ProofCam L1
transparency log without storing a single photograph or creator handle:
- Outbound-only sync to a ProofCam L1 log (`/v1/log/checkpoint`, `/v1/log/consistency`, `/v1/log/leaves`)
- Independent COSE_Sign1 (ES256) verification against pinned log root public key
- Independent RFC 6962 Merkle consistency verification + optional anonymous leaf-hash root recomputation
- Auto-generated local ES256 witness key issuing `WitnessCosignatureV1` COSE_Sign1 attestations
- Peer checkpoint exchange (`GET /v1/witness/latest`) detecting split-view / equivocation attacks
  while distinguishing offline peers (`peer_offline`) from cryptographic forks
- Preserves ALL historical verified checkpoints and conflicting signed fork evidence permanently in SQLite
- Strict-CSP loopback web dashboard (`http://127.0.0.1:7440`) for everyday operators
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from backend.merkle_ots import AppendOnlyMerkleLog, verify_consistency_proof
from node.trust_manifest import TrustManifestError, resolve_node_trust
from protocol.crypto_ref import cbor_canonical, cose_sign1_es256, cose_verify1_es256, pubkey_to_sec1

NODE_DIR = Path(__file__).resolve().parent
WITNESS_COSIG_TYPE = "proofcam.witness_cosignature.v1"

DASHBOARD_CSP = (
    "default-src 'self'; "
    "connect-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)


def utc_iso(dt: datetime | None = None) -> str:
    return (dt or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def sec1_to_pubkey(sec1: bytes) -> ec.EllipticCurvePublicKey:
    if len(sec1) != 65 or sec1[0] != 0x04:
        raise ValueError("Expected 65-byte uncompressed P-256 SEC1 public key")
    x = int.from_bytes(sec1[1:33], "big")
    y = int.from_bytes(sec1[33:65], "big")
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


def load_or_create_witness_key(key_path: Path) -> tuple[ec.EllipticCurvePrivateKey, bytes, bytes]:
    """Load or generate the node's local ES256 witness signing key (0600 permissions)."""
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        priv = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        if not isinstance(priv, ec.EllipticCurvePrivateKey):
            raise ValueError("Witness key must be an EC P-256 private key")
    else:
        priv = ec.generate_private_key(ec.SECP256R1())
        pem = priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, pem)
        finally:
            os.close(fd)
    pub_sec1 = pubkey_to_sec1(priv.public_key())
    kid = hashlib.sha256(pub_sec1).digest()[:16]
    return priv, kid, pub_sec1


def verify_checkpoint_cose(
    checkpoint_cose: bytes,
    pinned_log_pub: ec.EllipticCurvePublicKey,
    expected_log_id: str | None = None,
) -> dict[str, Any]:
    """Verify a CheckpointV1 COSE_Sign1 strictly against a pinned log root public key."""
    payload_bytes, protected_kid = cose_verify1_es256(checkpoint_cose, pinned_log_pub)
    cp = cbor2.loads(payload_bytes)
    if not isinstance(cp, dict) or cp.get("v") != 1:
        raise ValueError("Invalid CheckpointV1 schema")
    log_id = str(cp.get("log_id") or "")
    if not log_id:
        raise ValueError("CheckpointV1 missing log_id")
    if expected_log_id and log_id != expected_log_id:
        raise ValueError(f"CheckpointV1 log_id mismatch: {log_id!r} != {expected_log_id!r}")
    tree_size = int(cp["tree_size"])
    root_hash = bytes(cp["merkle_root_sha256"])
    seq = int(cp.get("checkpoint_seq", cp.get("checkpoint_id", 0)))
    if tree_size < 0 or len(root_hash) != 32 or seq < 1:
        raise ValueError("Invalid CheckpointV1 tree_size / root_hash / checkpoint_seq")
    expected_kid = hashlib.sha256(pubkey_to_sec1(pinned_log_pub)).digest()[:16]
    if bytes(cp.get("service_signing_key_id", b"")) != expected_kid:
        raise ValueError("CheckpointV1 service_signing_key_id does not match pinned log root")
    if protected_kid != expected_kid:
        raise ValueError("CheckpointV1 protected kid header mismatch")
    return {
        "log_id": log_id,
        "checkpoint_seq": seq,
        "tree_size": tree_size,
        "root_hash": root_hash,
        "issued_at": str(cp.get("issued_at") or ""),
        "service_signing_key_id": expected_kid,
        "checkpoint_cose_sha256": hashlib.sha256(checkpoint_cose).digest(),
    }


def sign_witness_cosignature_v1(
    *,
    log_id: str,
    log_kid: bytes,
    checkpoint_seq: int,
    tree_size: int,
    root_hash: bytes,
    checkpoint_cose_sha256: bytes,
    witness_priv: ec.EllipticCurvePrivateKey,
    witness_kid: bytes,
    witness_pub_sec1: bytes,
    cosigned_at: str | None = None,
) -> bytes:
    """Create a canonical COSE_Sign1 WitnessCosignatureV1 attestation (protocol/witness-v1.md)."""
    payload = {
        "v": 1,
        "type": WITNESS_COSIG_TYPE,
        "log_id": log_id,
        "log_key_id": log_kid,
        "checkpoint_seq": int(checkpoint_seq),
        "tree_size": int(tree_size),
        "root_hash": root_hash,
        "checkpoint_cose_sha256": checkpoint_cose_sha256,
        "witness_key_id": witness_kid,
        "witness_pubkey_sec1": witness_pub_sec1,
        "cosigned_at": cosigned_at or utc_iso(),
    }
    return cose_sign1_es256(cbor_canonical(payload), witness_priv, witness_kid)


def verify_witness_cosignature_v1(
    cosig_cose: bytes,
    expected_witness_pub_sec1: bytes | None = None,
) -> dict[str, Any]:
    """Verify a WitnessCosignatureV1 COSE_Sign1 and confirm key-id self-consistency."""
    tag = cbor2.loads(cosig_cose)
    if not isinstance(tag, cbor2.CBORTag) or tag.tag != 18:
        raise ValueError("Expected COSE_Sign1 tag 18")
    raw_unverified = cbor2.loads(tag.value[2])
    pub_sec1 = expected_witness_pub_sec1 or bytes(raw_unverified["witness_pubkey_sec1"])
    witness_pub = sec1_to_pubkey(pub_sec1)
    payload_bytes, protected_kid = cose_verify1_es256(cosig_cose, witness_pub)
    obj = cbor2.loads(payload_bytes)
    if not isinstance(obj, dict) or obj.get("v") != 1 or obj.get("type") != WITNESS_COSIG_TYPE:
        raise ValueError("Invalid WitnessCosignatureV1 schema")
    expected_kid = hashlib.sha256(pub_sec1).digest()[:16]
    if bytes(obj["witness_pubkey_sec1"]) != pub_sec1 or bytes(obj["witness_key_id"]) != expected_kid:
        raise ValueError("WitnessCosignatureV1 witness key identity mismatch")
    if protected_kid != expected_kid:
        raise ValueError("WitnessCosignatureV1 protected kid header mismatch")
    return {
        "log_id": str(obj["log_id"]),
        "log_key_id": bytes(obj["log_key_id"]),
        "checkpoint_seq": int(obj["checkpoint_seq"]),
        "tree_size": int(obj["tree_size"]),
        "root_hash": bytes(obj["root_hash"]),
        "checkpoint_cose_sha256": bytes(obj["checkpoint_cose_sha256"]),
        "witness_key_id": expected_kid,
        "witness_pubkey_sec1": pub_sec1,
        "cosigned_at": str(obj["cosigned_at"]),
    }


class HttpJsonFetcher:
    """Minimal outbound-only HTTP JSON client with conservative timeout & size bounds."""

    def __init__(self, timeout_seconds: float = 8.0, max_response_bytes: int = 2 * 1024 * 1024):
        self.timeout_seconds = timeout_seconds
        self.max_response_bytes = max_response_bytes

    def get_json(self, url: str) -> dict[str, Any]:
        req = urllib.request.Request(
            url,
            method="GET",
            headers={"Accept": "application/json", "User-Agent": "ProofCam-WitnessNode/1.0"},
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
            raw = resp.read(self.max_response_bytes + 1)
            if len(raw) > self.max_response_bytes:
                raise ValueError("Remote response exceeded witness safety limit")
            return json.loads(raw.decode("utf-8"))


class WitnessNodeEngine:
    """Durable, zero-photo, zero-metadata ProofCam Witness Node engine."""

    def __init__(
        self,
        *,
        data_dir: Path,
        log_url: str,
        pinned_log_pubkey_sec1_hex: str | None = None,
        expected_log_id: str | None = None,
        peer_urls: list[str] | None = None,
        sync_leaves: bool = True,
        max_leaves: int = 250_000,
        page_size: int = 500,
        fetcher: HttpJsonFetcher | None = None,
        mirror_url: str | None = None,
        mirror_display_url: str | None = None,
    ):
        self.data_dir = data_dir.resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "witness.sqlite"
        self.key_path = self.data_dir / "witness_key.pem"
        self.log_url = log_url.rstrip("/")
        self.peer_urls = [p.rstrip("/") for p in (peer_urls or []) if p.strip()]
        self.mirror_url = mirror_url.rstrip("/") if mirror_url and mirror_url.strip() else None
        self.mirror_display_url = (
            mirror_display_url.rstrip("/")
            if mirror_display_url and mirror_display_url.strip()
            else self.mirror_url
        )
        self.sync_leaves = sync_leaves
        self.max_leaves = max(1, int(max_leaves))
        self.page_size = max(1, min(1000, int(page_size)))
        self.fetcher = fetcher or HttpJsonFetcher()
        self._lock = threading.Lock()
        self._paused = False
        self._last_sync_at: str | None = None
        self._last_sync_error: str | None = None
        self._last_upstream_observation: str = "idle"
        self._trust_source = "explicit_pinned_root" if pinned_log_pubkey_sec1_hex else "experimental_tofu"

        self.witness_priv, self.witness_kid, self.witness_pub_sec1 = load_or_create_witness_key(self.key_path)
        self._init_db()
        if pinned_log_pubkey_sec1_hex:
            self._pin_log_pubkey(
                pinned_log_pubkey_sec1_hex.strip().lower(),
                log_id=expected_log_id,
                trust_source="explicit_pinned_root",
            )

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA busy_timeout = 10000;")
        con.execute("PRAGMA journal_mode = WAL;")
        return con

    def _init_db(self) -> None:
        con = self._connect()
        try:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS node_config (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS verified_checkpoints (
                    checkpoint_seq INTEGER PRIMARY KEY,
                    log_id TEXT NOT NULL,
                    tree_size INTEGER NOT NULL,
                    root_hash_hex TEXT NOT NULL,
                    checkpoint_cose BLOB NOT NULL,
                    checkpoint_cose_sha256_hex TEXT NOT NULL,
                    cosignature_cose BLOB NOT NULL,
                    ots_status TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    verified_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS leaf_commitments (
                    leaf_index INTEGER PRIMARY KEY,
                    leaf_hash_hex TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS peer_observations (
                    peer_url TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    witness_key_id_hex TEXT,
                    first_seen_pubkey_sec1_hex TEXT,
                    identity_status TEXT NOT NULL DEFAULT 'unobserved',
                    checkpoint_seq INTEGER,
                    tree_size INTEGER,
                    root_hash_hex TEXT,
                    last_checked_at TEXT NOT NULL,
                    detail TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS equivocation_evidence (
                    evidence_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    detected_at TEXT NOT NULL,
                    source TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    tree_size_a INTEGER NOT NULL,
                    root_a_hex TEXT NOT NULL,
                    checkpoint_a_cose BLOB NOT NULL,
                    tree_size_b INTEGER NOT NULL,
                    root_b_hex TEXT NOT NULL,
                    checkpoint_b_cose BLOB NOT NULL
                );
                """
            )
            # Safe idempotent migration for pre-H11.3 witness DBs
            pcols = {r["name"] for r in con.execute("PRAGMA table_info(peer_observations)").fetchall()}
            if "first_seen_pubkey_sec1_hex" not in pcols:
                con.execute("ALTER TABLE peer_observations ADD COLUMN first_seen_pubkey_sec1_hex TEXT")
            if "identity_status" not in pcols:
                con.execute("ALTER TABLE peer_observations ADD COLUMN identity_status TEXT NOT NULL DEFAULT 'unobserved'")
        finally:
            con.close()

    def _get_config(self, con: sqlite3.Connection, key: str) -> str | None:
        row = con.execute("SELECT value FROM node_config WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else None

    def _pin_log_pubkey(
        self,
        pubkey_sec1_hex: str,
        log_id: str | None = None,
        trust_source: str = "experimental_tofu",
    ) -> tuple[bytes, ec.EllipticCurvePublicKey]:
        raw = bytes.fromhex(pubkey_sec1_hex)
        pub = sec1_to_pubkey(raw)
        kid_hex = hashlib.sha256(raw).hexdigest()[:32]
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            existing_pub = self._get_config(con, "pinned_log_pubkey_sec1_hex")
            if existing_pub is not None and existing_pub != pubkey_sec1_hex:
                con.execute("ROLLBACK")
                raise RuntimeError("Pinned log public key mismatch — refusing silent key change!")
            if existing_pub is None:
                con.execute("INSERT INTO node_config (key, value) VALUES ('pinned_log_pubkey_sec1_hex', ?)", (pubkey_sec1_hex,))
                con.execute("INSERT OR REPLACE INTO node_config (key, value) VALUES ('pinned_log_kid_hex', ?)", (kid_hex,))
                con.execute("INSERT OR REPLACE INTO node_config (key, value) VALUES ('trust_source', ?)", (trust_source,))
            if log_id:
                existing_log_id = self._get_config(con, "pinned_log_id")
                if existing_log_id is not None and existing_log_id != log_id:
                    con.execute("ROLLBACK")
                    raise RuntimeError(f"Pinned log_id mismatch: {log_id!r} != {existing_log_id!r}")
                if existing_log_id is None:
                    con.execute("INSERT INTO node_config (key, value) VALUES ('pinned_log_id', ?)", (log_id,))
            con.execute("COMMIT")
            return raw, pub
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def _get_pinned_log_identity(self) -> tuple[str | None, ec.EllipticCurvePublicKey | None]:
        con = self._connect()
        try:
            pub_hex = self._get_config(con, "pinned_log_pubkey_sec1_hex")
            log_id = self._get_config(con, "pinned_log_id")
            return log_id, (sec1_to_pubkey(bytes.fromhex(pub_hex)) if pub_hex else None)
        finally:
            con.close()

    def _record_equivocation(
        self,
        *,
        source: str,
        reason: str,
        tree_size_a: int,
        root_a_hex: str,
        checkpoint_a_cose: bytes,
        tree_size_b: int,
        root_b_hex: str,
        checkpoint_b_cose: bytes,
    ) -> None:
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            # Avoid duplicating the exact same pair of conflicting signed checkpoints
            dup = con.execute(
                """
                SELECT 1 FROM equivocation_evidence
                WHERE (tree_size_a = ? AND root_a_hex = ? AND tree_size_b = ? AND root_b_hex = ?)
                   OR (tree_size_a = ? AND root_a_hex = ? AND tree_size_b = ? AND root_b_hex = ?)
                LIMIT 1
                """,
                (tree_size_a, root_a_hex, tree_size_b, root_b_hex, tree_size_b, root_b_hex, tree_size_a, root_a_hex),
            ).fetchone()
            if not dup:
                con.execute(
                    """
                    INSERT INTO equivocation_evidence (
                        detected_at, source, reason,
                        tree_size_a, root_a_hex, checkpoint_a_cose,
                        tree_size_b, root_b_hex, checkpoint_b_cose
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        utc_iso(), source, reason,
                        tree_size_a, root_a_hex, checkpoint_a_cose,
                        tree_size_b, root_b_hex, checkpoint_b_cose,
                    ),
                )
            con.execute("COMMIT")
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def _latest_verified_row(self, con: sqlite3.Connection) -> sqlite3.Row | None:
        return con.execute(
            "SELECT * FROM verified_checkpoints ORDER BY checkpoint_seq DESC LIMIT 1"
        ).fetchone()

    def has_equivocation(self) -> bool:
        con = self._connect()
        try:
            row = con.execute("SELECT COUNT(*) AS c FROM equivocation_evidence").fetchone()
            return int(row["c"]) > 0
        finally:
            con.close()

    def pause(self) -> None:
        with self._lock:
            self._paused = True

    def resume(self) -> None:
        with self._lock:
            self._paused = False

    def is_paused(self) -> bool:
        with self._lock:
            return self._paused

    def sync_once(self, *, force: bool = False) -> dict[str, Any]:
        """Run one full verification cycle: sync log checkpoint, verify consistency/leaves, poll peers."""
        with self._lock:
            if self._paused and not force:
                return self.get_status()
            if self.has_equivocation():
                # Halt auto-cosigning while unresolved equivocation evidence exists; still report status honestly.
                self._last_sync_at = utc_iso()
                return self.get_status()

            try:
                self._sync_log_checkpoint()
                self._last_sync_error = None
            except Exception as e:
                self._last_sync_error = str(e)

            # Always poll peers (even if primary log is temporarily offline) so split views or peer health stay fresh
            for peer in self.peer_urls:
                self._poll_peer(peer)

            self._last_sync_at = utc_iso()
            return self.get_status()

    def _check_local_prefix_consistency(self, m: int, n: int, root_m: bytes, root_n: bytes) -> bool | None:
        """
        If we locally hold all verified leaf commitments up to `n` and they match `root_n`,
        we can independently prove or disprove whether `root_m` is an append-only prefix of `root_n`
        without trusting any external consistency endpoint!
        Returns True (proven consistent), False (independently proven fork!), or None (insufficient local leaves).
        """
        con = self._connect()
        try:
            cnt = int(con.execute("SELECT COUNT(*) AS c FROM leaf_commitments").fetchone()["c"])
            if cnt < n:
                return None
            rows = con.execute(
                "SELECT leaf_hash_hex FROM leaf_commitments ORDER BY leaf_index ASC LIMIT ?",
                (n,),
            ).fetchall()
        finally:
            con.close()
        leaves = [bytes.fromhex(r["leaf_hash_hex"]) for r in rows]
        if len(leaves) < n:
            return None
        log = AppendOnlyMerkleLog(leaves)
        if log.root(n) != root_n:
            return None
        return log.root(m) == root_m

    def _sync_log_checkpoint(self) -> None:
        resp = self.fetcher.get_json(f"{self.log_url}/v1/log/checkpoint")
        cp_hex = resp.get("checkpoint_cose_hex")
        if not cp_hex:
            if resp.get("service_pubkey_sec1_hex") and resp.get("log_id"):
                self._pin_log_pubkey(
                    str(resp["service_pubkey_sec1_hex"]).lower(),
                    str(resp["log_id"]),
                    trust_source="experimental_tofu",
                )
            self._last_upstream_observation = "verified"
            return

        cp_cose = bytes.fromhex(str(cp_hex))
        pinned_log_id, pinned_pub = self._get_pinned_log_identity()
        if pinned_pub is None:
            pub_hex = str(resp.get("service_pubkey_sec1_hex") or "").lower()
            if not pub_hex:
                raise ValueError("Log checkpoint response missing service_pubkey_sec1_hex for initial pin")
            _, pinned_pub = self._pin_log_pubkey(pub_hex, str(resp.get("log_id") or ""), trust_source="experimental_tofu")
            pinned_log_id = str(resp.get("log_id") or "")

        verified = verify_checkpoint_cose(cp_cose, pinned_pub, expected_log_id=pinned_log_id)
        if pinned_log_id is None:
            self._pin_log_pubkey(pubkey_to_sec1(pinned_pub).hex(), verified["log_id"], trust_source=self._trust_source)

        con = self._connect()
        try:
            prev = self._latest_verified_row(con)
        finally:
            con.close()

        new_size = verified["tree_size"]
        new_root = verified["root_hash"]
        new_root_hex = new_root.hex()

        if prev is not None:
            prev_size = int(prev["tree_size"])
            prev_root = bytes.fromhex(prev["root_hash_hex"])
            prev_cose = bytes(prev["checkpoint_cose"])

            # Case 1: Upstream returned an older valid signed checkpoint (`new_size < prev_size`).
            # Do NOT automatically treat stale upstream caches as confirmed forks!
            # Preserve our newer trusted head and check whether the older checkpoint is a valid prefix.
            if new_size < prev_size:
                local_check = self._check_local_prefix_consistency(new_size, prev_size, new_root, prev_root)
                if local_check is True:
                    self._last_upstream_observation = "stale_checkpoint"
                    return
                if local_check is False:
                    self._record_equivocation(
                        source=self.log_url,
                        reason=f"CONFIRMED EQUIVOCATION: signed checkpoint at size={new_size} is NOT a prefix of verified history size={prev_size}",
                        tree_size_a=prev_size,
                        root_a_hex=prev["root_hash_hex"],
                        checkpoint_a_cose=prev_cose,
                        tree_size_b=new_size,
                        root_b_hex=new_root_hex,
                        checkpoint_b_cose=cp_cose,
                    )
                    self._last_upstream_observation = "confirmed_equivocation"
                    raise RuntimeError(f"CONFIRMED EQUIVOCATION: incompatible older checkpoint {new_size} vs {prev_size}")
                try:
                    cons = self.fetcher.get_json(f"{self.log_url}/v1/log/consistency?first={new_size}&second={prev_size}")
                    proof = [bytes.fromhex(h) for h in cons.get("proof_hashes_hex", [])]
                except Exception as e:
                    self._last_upstream_observation = "consistency_unavailable"
                    raise RuntimeError(f"stale_checkpoint (consistency unavailable: {type(e).__name__})")
                if verify_consistency_proof(new_size, prev_size, new_root, prev_root, proof):
                    self._last_upstream_observation = "stale_checkpoint"
                    return
                self._last_upstream_observation = "consistency_failed"
                raise RuntimeError(f"consistency_failed for older checkpoint {new_size} -> {prev_size}")

            # Case 2: Same size -> conflicting validly signed roots IS independently confirmed equivocation!
            if new_size == prev_size:
                if new_root != prev_root:
                    self._record_equivocation(
                        source=self.log_url,
                        reason=f"CONFIRMED EQUIVOCATION at tree_size={new_size}: conflicting signed roots under pinned log key",
                        tree_size_a=prev_size,
                        root_a_hex=prev["root_hash_hex"],
                        checkpoint_a_cose=prev_cose,
                        tree_size_b=new_size,
                        root_b_hex=new_root_hex,
                        checkpoint_b_cose=cp_cose,
                    )
                    self._last_upstream_observation = "confirmed_equivocation"
                    raise RuntimeError(f"CONFIRMED EQUIVOCATION: conflicting roots at tree_size={new_size}")
                if verified["checkpoint_seq"] == int(prev["checkpoint_seq"]):
                    con = self._connect()
                    try:
                        con.execute(
                            "UPDATE verified_checkpoints SET ots_status = ? WHERE checkpoint_seq = ?",
                            (str(resp.get("ots_status") or prev["ots_status"]), verified["checkpoint_seq"]),
                        )
                    finally:
                        con.close()
                    self._last_upstream_observation = "verified"
                    return
            else:
                # Case 3: Growth (prev_size < new_size) -> verify RFC 6962 consistency proof!
                try:
                    cons = self.fetcher.get_json(f"{self.log_url}/v1/log/consistency?first={prev_size}&second={new_size}")
                    proof = [bytes.fromhex(h) for h in cons.get("proof_hashes_hex", [])]
                except Exception as e:
                    self._last_upstream_observation = "consistency_unavailable"
                    raise RuntimeError(f"consistency_unavailable ({type(e).__name__}) for {prev_size}->{new_size}")
                if not verify_consistency_proof(prev_size, new_size, prev_root, new_root, proof):
                    self._last_upstream_observation = "consistency_failed"
                    raise RuntimeError(f"consistency_failed: RFC 6962 proof invalid for {prev_size}->{new_size}")

        if self.sync_leaves and new_size <= self.max_leaves:
            self._sync_and_verify_leaves(new_size, new_root)

        self._last_upstream_observation = "verified"

        # Sign WitnessCosignatureV1 ONLY AFTER every cryptographic check has succeeded!
        cosig = sign_witness_cosignature_v1(
            log_id=verified["log_id"],
            log_kid=verified["service_signing_key_id"],
            checkpoint_seq=verified["checkpoint_seq"],
            tree_size=new_size,
            root_hash=new_root,
            checkpoint_cose_sha256=verified["checkpoint_cose_sha256"],
            witness_priv=self.witness_priv,
            witness_kid=self.witness_kid,
            witness_pub_sec1=self.witness_pub_sec1,
        )

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            existing = con.execute(
                "SELECT root_hash_hex, tree_size, checkpoint_cose FROM verified_checkpoints WHERE checkpoint_seq = ?",
                (verified["checkpoint_seq"],),
            ).fetchone()
            if existing is not None:
                if existing["root_hash_hex"] != new_root_hex or int(existing["tree_size"]) != new_size:
                    con.execute("ROLLBACK")
                    self._record_equivocation(
                        source=self.log_url,
                        reason=f"Conflicting checkpoint for existing checkpoint_seq={verified['checkpoint_seq']}",
                        tree_size_a=int(existing["tree_size"]),
                        root_a_hex=existing["root_hash_hex"],
                        checkpoint_a_cose=bytes(existing["checkpoint_cose"]),
                        tree_size_b=new_size,
                        root_b_hex=new_root_hex,
                        checkpoint_b_cose=cp_cose,
                    )
                    raise RuntimeError("EQUIVOCATION: conflicting checkpoint_seq reuse")
                con.execute("COMMIT")
                return
            con.execute(
                """
                INSERT INTO verified_checkpoints (
                    checkpoint_seq, log_id, tree_size, root_hash_hex,
                    checkpoint_cose, checkpoint_cose_sha256_hex, cosignature_cose,
                    ots_status, issued_at, verified_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    verified["checkpoint_seq"],
                    verified["log_id"],
                    new_size,
                    new_root_hex,
                    cp_cose,
                    verified["checkpoint_cose_sha256"].hex(),
                    cosig,
                    str(resp.get("ots_status") or "not_submitted"),
                    verified["issued_at"],
                    utc_iso(),
                ),
            )
            con.execute("COMMIT")
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def _sync_and_verify_leaves(self, target_tree_size: int, expected_root: bytes) -> None:
        con = self._connect()
        try:
            row = con.execute("SELECT COUNT(*) AS c FROM leaf_commitments").fetchone()
            local_count = int(row["c"])
        finally:
            con.close()

        fetched_new: list[tuple[int, str]] = []
        cursor = local_count
        while cursor < target_tree_size:
            limit = min(self.page_size, target_tree_size - cursor)
            page = self.fetcher.get_json(
                f"{self.log_url}/v1/log/leaves?start={cursor}&limit={limit}&tree_size={target_tree_size}"
            )
            leaves_hex = page.get("leaves_hex") or []
            if not leaves_hex:
                raise RuntimeError(f"Log returned 0 leaves at start={cursor} for tree_size={target_tree_size}")
            for offset, h in enumerate(leaves_hex):
                raw = bytes.fromhex(str(h))
                if len(raw) != 32:
                    raise ValueError("Invalid leaf commitment length (expected 32 bytes)")
                fetched_new.append((cursor + offset, raw.hex()))
            cursor += len(leaves_hex)

        con = self._connect()
        try:
            existing_rows = con.execute(
                "SELECT leaf_hash_hex FROM leaf_commitments ORDER BY leaf_index ASC"
            ).fetchall()
            all_leaves = [bytes.fromhex(r["leaf_hash_hex"]) for r in existing_rows]
            all_leaves.extend(bytes.fromhex(h) for _, h in fetched_new)
            if len(all_leaves) < target_tree_size:
                raise RuntimeError("Incomplete leaf set for Merkle root verification")
            computed = AppendOnlyMerkleLog(all_leaves[:target_tree_size]).root()
            if computed != expected_root:
                raise RuntimeError(
                    f"Recomputed Merkle root {computed.hex()[:16]}... != signed CheckpointV1 root {expected_root.hex()[:16]}..."
                )
            if fetched_new:
                con.execute("BEGIN IMMEDIATE")
                con.executemany(
                    "INSERT OR IGNORE INTO leaf_commitments (leaf_index, leaf_hash_hex) VALUES (?, ?)",
                    fetched_new,
                )
                con.execute("COMMIT")
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def _save_peer_observation(
        self,
        *,
        peer_url: str,
        status: str,
        detail: str,
        witness_key_id_hex: str | None = None,
        witness_pubkey_sec1_hex: str | None = None,
        checkpoint_seq: int | None = None,
        tree_size: int | None = None,
        root_hash_hex: str | None = None,
    ) -> None:
        con = self._connect()
        try:
            prev = con.execute(
                "SELECT first_seen_pubkey_sec1_hex, identity_status FROM peer_observations WHERE peer_url = ?",
                (peer_url,),
            ).fetchone()
            first_seen = prev["first_seen_pubkey_sec1_hex"] if prev else None
            if witness_pubkey_sec1_hex:
                if first_seen is None:
                    first_seen = witness_pubkey_sec1_hex
                    identity_status = "unrecognized_new"
                elif first_seen == witness_pubkey_sec1_hex:
                    identity_status = "previously_observed"
                else:
                    identity_status = "identity_changed"
            else:
                identity_status = prev["identity_status"] if prev else "unobserved"

            con.execute(
                """
                INSERT INTO peer_observations (
                    peer_url, status, witness_key_id_hex, first_seen_pubkey_sec1_hex, identity_status,
                    checkpoint_seq, tree_size, root_hash_hex, last_checked_at, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(peer_url) DO UPDATE SET
                    status = excluded.status,
                    witness_key_id_hex = COALESCE(excluded.witness_key_id_hex, peer_observations.witness_key_id_hex),
                    first_seen_pubkey_sec1_hex = COALESCE(peer_observations.first_seen_pubkey_sec1_hex, excluded.first_seen_pubkey_sec1_hex),
                    identity_status = excluded.identity_status,
                    checkpoint_seq = excluded.checkpoint_seq,
                    tree_size = excluded.tree_size,
                    root_hash_hex = excluded.root_hash_hex,
                    last_checked_at = excluded.last_checked_at,
                    detail = excluded.detail
                """,
                (
                    peer_url, status, witness_key_id_hex, first_seen, identity_status,
                    checkpoint_seq, tree_size, root_hash_hex, utc_iso(), detail,
                ),
            )
        finally:
            con.close()

    def _poll_peer(self, peer_url: str) -> None:
        try:
            data = self.fetcher.get_json(f"{peer_url}/v1/witness/latest")
        except Exception as e:
            self._save_peer_observation(
                peer_url=peer_url,
                status="peer_offline",
                detail=f"Peer unreachable ({type(e).__name__})",
            )
            return

        if not data.get("checkpoint_cose_hex") or not data.get("cosignature_cose_hex"):
            self._save_peer_observation(
                peer_url=peer_url,
                status="peer_idle",
                detail="Peer has no verified checkpoints yet",
            )
            return

        pinned_log_id, pinned_pub = self._get_pinned_log_identity()
        if pinned_pub is None:
            self._save_peer_observation(
                peer_url=peer_url,
                status="peer_waiting_local_pin",
                detail="Local node has not pinned a log key yet",
            )
            return

        try:
            peer_cp_cose = bytes.fromhex(str(data["checkpoint_cose_hex"]))
            peer_cosig_cose = bytes.fromhex(str(data["cosignature_cose_hex"]))
            peer_cp = verify_checkpoint_cose(peer_cp_cose, pinned_pub, expected_log_id=pinned_log_id)
            peer_cosig = verify_witness_cosignature_v1(peer_cosig_cose)
            if (
                peer_cosig["checkpoint_cose_sha256"] != peer_cp["checkpoint_cose_sha256"]
                or peer_cosig["tree_size"] != peer_cp["tree_size"]
                or peer_cosig["root_hash"] != peer_cp["root_hash"]
                or peer_cosig["log_id"] != peer_cp["log_id"]
            ):
                raise ValueError("Peer WitnessCosignatureV1 does not match peer CheckpointV1")
        except Exception as e:
            self._save_peer_observation(
                peer_url=peer_url,
                status="peer_invalid",
                detail=f"Invalid peer checkpoint/cosignature: {e}",
            )
            return

        con = self._connect()
        try:
            local = self._latest_verified_row(con)
        finally:
            con.close()

        peer_kid_hex = peer_cosig["witness_key_id"].hex()
        peer_pub_hex = peer_cosig["witness_pubkey_sec1"].hex()
        peer_size = peer_cp["tree_size"]
        peer_root = peer_cp["root_hash"]
        peer_root_hex = peer_root.hex()

        if local is None:
            self._save_peer_observation(
                peer_url=peer_url,
                status="peer_ahead_uncompared",
                detail="Local node has no checkpoint yet",
                witness_key_id_hex=peer_kid_hex,
                witness_pubkey_sec1_hex=peer_pub_hex,
                checkpoint_seq=peer_cp["checkpoint_seq"],
                tree_size=peer_size,
                root_hash_hex=peer_root_hex,
            )
            return

        local_size = int(local["tree_size"])
        local_root = bytes.fromhex(local["root_hash_hex"])
        local_cose = bytes(local["checkpoint_cose"])

        if peer_size == local_size:
            if peer_root == local_root:
                self._save_peer_observation(
                    peer_url=peer_url,
                    status="consistent",
                    detail=f"Exact agreement at tree_size={local_size}",
                    witness_key_id_hex=peer_kid_hex,
                    witness_pubkey_sec1_hex=peer_pub_hex,
                    checkpoint_seq=peer_cp["checkpoint_seq"],
                    tree_size=peer_size,
                    root_hash_hex=peer_root_hex,
                )
            else:
                self._record_equivocation(
                    source=f"peer:{peer_url}",
                    reason=f"CONFIRMED EQUIVOCATION via peer {peer_url}: conflicting signed roots at tree_size={local_size}",
                    tree_size_a=local_size,
                    root_a_hex=local["root_hash_hex"],
                    checkpoint_a_cose=local_cose,
                    tree_size_b=peer_size,
                    root_b_hex=peer_root_hex,
                    checkpoint_b_cose=peer_cp_cose,
                )
                self._save_peer_observation(
                    peer_url=peer_url,
                    status="confirmed_equivocation",
                    detail=f"CONFIRMED SPLIT-VIEW at tree_size={local_size}: local root != peer root!",
                    witness_key_id_hex=peer_kid_hex,
                    witness_pubkey_sec1_hex=peer_pub_hex,
                    checkpoint_seq=peer_cp["checkpoint_seq"],
                    tree_size=peer_size,
                    root_hash_hex=peer_root_hex,
                )
            return

        # Different sizes (m < n):
        # 1) First check locally verified leaves (if we hold leaves 0..n-1 matching root_n):
        if peer_size < local_size:
            m, n, root_m, root_n = peer_size, local_size, peer_root, local_root
        else:
            m, n, root_m, root_n = local_size, peer_size, local_root, peer_root

        local_prefix_ok = self._check_local_prefix_consistency(m, n, root_m, root_n)
        if local_prefix_ok is True:
            self._save_peer_observation(
                peer_url=peer_url,
                status="consistent",
                detail=f"Local Merkle prefix consistency verified ({m} -> {n})",
                witness_key_id_hex=peer_kid_hex,
                witness_pubkey_sec1_hex=peer_pub_hex,
                checkpoint_seq=peer_cp["checkpoint_seq"],
                tree_size=peer_size,
                root_hash_hex=peer_root_hex,
            )
            return
        if local_prefix_ok is False:
            self._record_equivocation(
                source=f"peer:{peer_url}",
                reason=f"CONFIRMED EQUIVOCATION via peer {peer_url}: locally verified leaf history proves signed checkpoint size={m} is NOT a prefix of size={n}",
                tree_size_a=local_size,
                root_a_hex=local["root_hash_hex"],
                checkpoint_a_cose=local_cose,
                tree_size_b=peer_size,
                root_b_hex=peer_root_hex,
                checkpoint_b_cose=peer_cp_cose,
            )
            self._save_peer_observation(
                peer_url=peer_url,
                status="confirmed_equivocation",
                detail=f"CONFIRMED SPLIT-VIEW: signed size={m} contradicts verified history size={n}!",
                witness_key_id_hex=peer_kid_hex,
                witness_pubkey_sec1_hex=peer_pub_hex,
                checkpoint_seq=peer_cp["checkpoint_seq"],
                tree_size=peer_size,
                root_hash_hex=peer_root_hex,
            )
            return

        # 2) Otherwise query `/v1/log/consistency?first=m&second=n`, STRICTLY separating
        #    network/timeout unavailability (`consistency_unavailable`) from invalid proofs (`consistency_failed`)!
        try:
            cons = self.fetcher.get_json(f"{self.log_url}/v1/log/consistency?first={m}&second={n}")
            proof_hex_list = cons.get("proof_hashes_hex")
            if not isinstance(proof_hex_list, list):
                raise ValueError("Missing proof_hashes_hex list")
            proof = [bytes.fromhex(h) for h in proof_hex_list]
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            self._save_peer_observation(
                peer_url=peer_url,
                status="consistency_unavailable",
                detail=f"Consistency proof temporarily unavailable ({type(e).__name__}) for {m}->{n}; will retry",
                witness_key_id_hex=peer_kid_hex,
                witness_pubkey_sec1_hex=peer_pub_hex,
                checkpoint_seq=peer_cp["checkpoint_seq"],
                tree_size=peer_size,
                root_hash_hex=peer_root_hex,
            )
            return
        except Exception as e:
            self._save_peer_observation(
                peer_url=peer_url,
                status="consistency_failed",
                detail=f"Malformed consistency response ({type(e).__name__}) for {m}->{n}",
                witness_key_id_hex=peer_kid_hex,
                witness_pubkey_sec1_hex=peer_pub_hex,
                checkpoint_seq=peer_cp["checkpoint_seq"],
                tree_size=peer_size,
                root_hash_hex=peer_root_hex,
            )
            return

        if verify_consistency_proof(m, n, root_m, root_n, proof):
            self._save_peer_observation(
                peer_url=peer_url,
                status="consistent",
                detail=f"RFC 6962 prefix consistency verified ({m} -> {n})",
                witness_key_id_hex=peer_kid_hex,
                witness_pubkey_sec1_hex=peer_pub_hex,
                checkpoint_seq=peer_cp["checkpoint_seq"],
                tree_size=peer_size,
                root_hash_hex=peer_root_hex,
            )
        else:
            self._save_peer_observation(
                peer_url=peer_url,
                status="consistency_failed",
                detail=f"RFC 6962 consistency proof FAILED between tree_size={local_size} and peer tree_size={peer_size} (investigate!)",
                witness_key_id_hex=peer_kid_hex,
                witness_pubkey_sec1_hex=peer_pub_hex,
                checkpoint_seq=peer_cp["checkpoint_seq"],
                tree_size=peer_size,
                root_hash_hex=peer_root_hex,
            )

    def get_latest_witness_payload(self) -> dict[str, Any]:
        """Payload for `GET /v1/witness/latest` peer checkpoint exchange."""
        con = self._connect()
        try:
            row = self._latest_verified_row(con)
            if row is None:
                return {
                    "witness_key_id_hex": self.witness_kid.hex(),
                    "witness_pubkey_sec1_hex": self.witness_pub_sec1.hex(),
                    "log_id": self._get_config(con, "pinned_log_id"),
                    "checkpoint_seq": 0,
                    "tree_size": 0,
                    "root_hash_hex": None,
                    "checkpoint_cose_hex": None,
                    "cosignature_cose_hex": None,
                    "cosigned_at": None,
                }
            return {
                "witness_key_id_hex": self.witness_kid.hex(),
                "witness_pubkey_sec1_hex": self.witness_pub_sec1.hex(),
                "log_id": row["log_id"],
                "checkpoint_seq": int(row["checkpoint_seq"]),
                "tree_size": int(row["tree_size"]),
                "root_hash_hex": row["root_hash_hex"],
                "checkpoint_cose_hex": bytes(row["checkpoint_cose"]).hex(),
                "cosignature_cose_hex": bytes(row["cosignature_cose"]).hex(),
                "cosigned_at": row["verified_at"],
            }
        finally:
            con.close()

    def get_status(self) -> dict[str, Any]:
        """Plain-English + structured node status for the loopback normie dashboard."""
        con = self._connect()
        try:
            latest = self._latest_verified_row(con)
            cp_count = int(con.execute("SELECT COUNT(*) AS c FROM verified_checkpoints").fetchone()["c"])
            leaf_count = int(con.execute("SELECT COUNT(*) AS c FROM leaf_commitments").fetchone()["c"])
            eq_rows = con.execute(
                "SELECT evidence_id, detected_at, source, reason, tree_size_a, root_a_hex, tree_size_b, root_b_hex FROM equivocation_evidence ORDER BY evidence_id DESC LIMIT 10"
            ).fetchall()
            peers = [dict(r) for r in con.execute("SELECT * FROM peer_observations ORDER BY peer_url ASC").fetchall()]
            pinned_log_id = self._get_config(con, "pinned_log_id")
            pinned_log_kid = self._get_config(con, "pinned_log_kid_hex")
            trust_source = self._get_config(con, "trust_source") or self._trust_source
        finally:
            con.close()

        disk_bytes = self.db_path.stat().st_size if self.db_path.exists() else 0
        latest_size = int(latest["tree_size"]) if latest else 0
        has_peer_inconsistency = any(p.get("status") == "consistency_failed" for p in peers)
        distinct_verified_witnesses = len({
            p["witness_key_id_hex"]
            for p in peers
            if p.get("status") == "consistent" and p.get("witness_key_id_hex")
        })
        if not self.sync_leaves:
            leaf_verification_mode = "disabled"
        elif latest_size > self.max_leaves:
            leaf_verification_mode = f"limited_above_{self.max_leaves}"
        else:
            leaf_verification_mode = "full_leaf_reconstruction"

        if eq_rows:
            health = "alert_equivocation"
            headline = "CRITICAL: Confirmed Log Fork / Equivocation!"
        elif has_peer_inconsistency or self._last_upstream_observation == "consistency_failed":
            health = "warning_inconsistent"
            headline = "Warning: Consistency Proof Failed (Investigate)"
        elif self._paused:
            health = "paused"
            headline = "Paused by Operator"
        elif self._last_upstream_observation == "stale_checkpoint":
            health = "stale"
            headline = "Upstream Returned Older Checkpoint (Preserving Newer Head)"
        elif self._last_sync_error:
            health = "sync_offline"
            headline = "Log or Consistency Endpoint Temporarily Unavailable"
        else:
            health = "healthy"
            headline = "Healthy & Independently Verifying"

        mirror_summary: dict[str, Any] = {
            "enabled": False,
            "state": "not_enabled",
            "status_copy": "Witness-only mode (enable mirror to preserve authorized evidence)",
            "mirrored_bundles_count": 0,
            "max_records": 0,
            "capacity_reached": False,
            "disk_bytes": 0,
            "display_url": None,
            "replication_mode": "disabled",
        }
        if self.mirror_url:
            try:
                m = HttpJsonFetcher(timeout_seconds=2.5).get_json(f"{self.mirror_url}/v1/mirror/status")
                cnt = int(m.get("mirrored_bundles_count", 0))
                max_rec = int(m.get("max_records", 100_000))
                cap_reached = bool(m.get("capacity_reached", cnt >= max_rec))
                if cap_reached:
                    m_state = "capacity_reached"
                    m_copy = "Storage quota reached — existing evidence preserved"
                elif cnt == 0:
                    m_state = "empty"
                    m_copy = "Ready to receive authorized records"
                else:
                    m_state = "current"
                    m_copy = "Cached evidence available"
                mirror_summary = {
                    "enabled": True,
                    "state": m_state,
                    "status_copy": m_copy,
                    "mirrored_bundles_count": cnt,
                    "max_records": max_rec,
                    "capacity_reached": cap_reached,
                    "disk_bytes": int(m.get("disk_bytes", 0)),
                    "display_url": self.mirror_display_url,
                    "replication_mode": "opt_in_only",
                }
            except Exception:
                mirror_summary = {
                    "enabled": True,
                    "state": "offline",
                    "status_copy": "Mirror service currently unreachable",
                    "mirrored_bundles_count": 0,
                    "max_records": 0,
                    "capacity_reached": False,
                    "disk_bytes": 0,
                    "display_url": self.mirror_display_url,
                    "replication_mode": "opt_in_only",
                }

        return {
            "health": health,
            "headline": headline,
            "paused": self._paused,
            "stores_photos": False,
            "stores_creator_metadata": False,
            "privacy_statement": "No photos or videos stored — Witness checks signed checkpoints and receipt commitments only.",
            "trust_source": trust_source,
            "upstream_observation": self._last_upstream_observation,
            "verification_mode": {
                "checkpoint_signatures": "verified",
                "append_only_consistency": "verified",
                "full_leaf_reconstruction": leaf_verification_mode,
            },
            "distinct_verified_witnesses": distinct_verified_witnesses,
            "log_url": self.log_url,
            "pinned_log_id": pinned_log_id,
            "pinned_log_kid_hex": pinned_log_kid,
            "witness_key_id_hex": self.witness_kid.hex(),
            "latest_checkpoint_seq": int(latest["checkpoint_seq"]) if latest else 0,
            "witnessed_records": latest_size,
            "latest_root_hash_hex": latest["root_hash_hex"] if latest else None,
            "latest_ots_status": latest["ots_status"] if latest else "not_submitted",
            "verified_checkpoints_count": cp_count,
            "verified_leaves_count": leaf_count,
            "disk_bytes": disk_bytes,
            "last_sync_at": self._last_sync_at,
            "last_sync_error": self._last_sync_error,
            "peers": peers,
            "mirror": mirror_summary,
            "equivocation_count": len(eq_rows),
            "equivocation_events": [dict(r) for r in eq_rows],
        }


def make_node_handler(engine: WitnessNodeEngine):
    class WitnessNodeHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send(self, body: bytes, content_type: str, status: int = 200) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", DASHBOARD_CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj: dict[str, Any], status: int = 200) -> None:
            self._send(json.dumps(obj).encode("utf-8"), "application/json; charset=utf-8", status=status)

        def _require_control_header(self) -> bool:
            if self.headers.get("X-ProofCam-Node") != "1":
                self._json({"error": "missing_csrf_header"}, 403)
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path == "/healthz":
                # Process liveness endpoint: returns 200 even during temporary upstream outages
                # so container orchestrators never restart-loop or drop verified history.
                return self._json({"ok": True, "role": "witness_node", "paused": engine._paused}, 200)
            if path == "/readyz":
                # Local readiness: confirms SQLite database & witness key are initialized.
                try:
                    con = engine._connect()
                    try:
                        con.execute("SELECT 1").fetchone()
                    finally:
                        con.close()
                    return self._json(
                        {"ready": True, "role": "witness_node", "witness_key_id_hex": engine.witness_kid.hex()},
                        200,
                    )
                except Exception as exc:
                    return self._json({"ready": False, "error": str(exc)}, 503)
            if path in ("/", "/index.html"):
                return self._send((NODE_DIR / "dashboard.html").read_bytes(), "text/html; charset=utf-8")
            if path == "/dashboard.css":
                return self._send((NODE_DIR / "dashboard.css").read_bytes(), "text/css; charset=utf-8")
            if path == "/dashboard.js":
                return self._send((NODE_DIR / "dashboard.js").read_bytes(), "application/javascript; charset=utf-8")
            if path == "/api/status":
                return self._json(engine.get_status(), 200)
            if path == "/v1/witness/latest":
                return self._json(engine.get_latest_witness_payload(), 200)
            self._json({"error": "not_found"}, 404)

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if not self._require_control_header():
                return
            if path == "/api/pause":
                engine.pause()
                return self._json(engine.get_status(), 200)
            if path == "/api/resume":
                engine.resume()
                return self._json(engine.sync_once(force=True), 200)
            if path == "/api/sync":
                return self._json(engine.sync_once(force=True), 200)
            self._json({"error": "not_found"}, 404)

    return WitnessNodeHandler


def main() -> None:
    parser = argparse.ArgumentParser(description="ProofCam 1-Click Lightweight Witness Node")
    parser.add_argument(
        "--env",
        choices=["staging", "production"],
        default=None,
        help="Load pinned log URL & root key from versioned node/trust/<env>.json manifest",
    )
    parser.add_argument(
        "--trust-manifest",
        default=None,
        help="Path to a custom versioned trust manifest JSON file",
    )
    parser.add_argument("--log-url", default="", help="ProofCam L1 transparency log base URL (overrides manifest log_url)")
    parser.add_argument("--pinned-log-pubkey-hex", default="", help="Explicit 130-hex uncompressed P-256 log root public key (mutually exclusive with --env/--trust-manifest)")
    parser.add_argument(
        "--experimental-tofu",
        action="store_true",
        help="Explicit opt-in for experimental Trust-on-First-Use against a custom --log-url (never default)",
    )
    parser.add_argument("--peer", action="append", default=[], help="Optional peer witness URL (repeatable)")
    parser.add_argument("--mirror-url", default="", help="Optional paired local Blind Mirror URL for Observatory dashboard status")
    parser.add_argument("--mirror-display-url", default="", help="Optional host-visible mirror address shown in dashboard copy button")
    parser.add_argument("--data-dir", default=str(Path.home() / ".proofcam-witness"), help="Local SQLite + witness key directory")
    parser.add_argument("--host", default="127.0.0.1", help="Dashboard bind host (loopback 127.0.0.1 recommended)")
    parser.add_argument("--port", type=int, default=7440, help="Local dashboard & witness HTTP port")
    parser.add_argument("--interval", type=float, default=60.0, help="Background sync interval in seconds")
    parser.add_argument("--no-leaf-sync", action="store_true", help="Verify checkpoints & consistency proofs only (skip leaf hashes)")
    parser.add_argument("--once", action="store_true", help="Run a single sync cycle, print JSON status, and exit")
    args = parser.parse_args()

    try:
        trust = resolve_node_trust(
            env=args.env,
            trust_manifest=args.trust_manifest,
            pinned_log_pubkey_hex=args.pinned_log_pubkey_hex,
            log_url=args.log_url,
            experimental_tofu=args.experimental_tofu,
            allow_tofu=True,
        )
    except TrustManifestError as exc:
        print(f"ERROR (trust configuration): {exc}", file=sys.stderr)
        sys.exit(2)

    engine = WitnessNodeEngine(
        data_dir=Path(args.data_dir),
        log_url=trust["log_url"],
        pinned_log_pubkey_sec1_hex=trust["pinned_log_pubkey_hex"],
        expected_log_id=trust.get("expected_log_id"),
        peer_urls=args.peer,
        sync_leaves=not args.no_leaf_sync,
        mirror_url=args.mirror_url or None,
        mirror_display_url=args.mirror_display_url or None,
    )
    status = engine.sync_once(force=True)
    if args.once:
        print(json.dumps(status, indent=2))
        sys.exit(2 if status["health"] == "alert_equivocation" else 0)

    stop_event = threading.Event()

    def _bg_loop() -> None:
        while not stop_event.wait(max(5.0, args.interval)):
            engine.sync_once()

    t = threading.Thread(target=_bg_loop, daemon=True)
    t.start()

    server = ThreadingHTTPServer((args.host, args.port), make_node_handler(engine))
    print(f"🛡️  ProofCam Witness Node running at http://{args.host}:{args.port} (auditing {engine.log_url})")
    print(f"    Witness Key ID: {engine.witness_kid.hex()} | Data dir: {engine.data_dir}")
    print("    Zero photographs stored. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        server.server_close()


if __name__ == "__main__":
    main()
