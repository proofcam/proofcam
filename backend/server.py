#!/usr/bin/env python3
"""
ProofCam MVP Registration & Receipt Backend v2 (Hardened SQLite, Zero External Dependencies).

Fixes all Round 5 P0 Backend Findings:
- P0-1: Removed client-supplied `app_attest_verified` boolean completely; attestation status is
        computed exclusively server-side via `AttestationAdapter` with explicit environment separation.
- P0-2: Normalized schema (`creators` -> `devices` -> `creator_bindings` -> `receipts`) with
        `DeviceStatus` (`active`, `retired`, `lost`, `compromised`, `revoked`) and Bearer admin
        enrollment token so arbitrary clients cannot hijack creator handles.
- P0-3: Explicit `BEGIN IMMEDIATE` short write transaction with atomic conditional challenge update
        (`UPDATE challenges SET consumed = 1 WHERE ... AND consumed = 0 AND expires_at > ?`)
        verified under concurrent multi-threaded file-backed SQLite load tests!
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import inspect
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import uuid
from collections import OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path
import threading
from urllib.parse import parse_qs, unquote, urlparse, urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cbor2
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from backend.app_attest import AppleAppAttestAdapter
from backend.merkle_ots import (
    AppendOnlyMerkleLog,
    parse_ots_proof,
    sign_checkpoint_v1,
)
from backend.social_verification import (
    BlueskyPostVerifier,
    SocialVerificationError,
    XPostVerifier,
    build_expected_post_text,
    generate_challenge_code,
)
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    cose_verify1_es256,
    pubkey_to_sec1,
    validate_receipt_schema,
)

MAX_REQUEST_BYTES = 65536
CHALLENGE_REQUEST_MAX_BYTES = 1024
LIVE_REQUEST_MAX_BYTES = 2048
CHALLENGE_TTL_SECONDS = 300
LIVE_REQUEST_TTL_SECONDS = 300
MAX_ACTIVE_LIVE_REQUESTS = 5000
LIVE_REQUEST_ID_RE = re.compile(r"^[0-9a-f]{32}$")
LIVE_PROOF_PROMPTS: dict[str, str] = {
    "fresh_scene": "Take a fresh live photo right now",
    "item_side": "Show the item from the side",
    "item_detail": "Show a close-up detail of the item",
    "workspace_view": "Show the scene from a fresh angle",
}
VALID_DEVICE_STATUSES = {"active", "retired", "lost", "suspended", "compromised", "revoked"}
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
HANDLE_RE = re.compile(r"^@[A-Za-z0-9._-]{2,32}$")
VERIFICATION_REQUIRED_SOCIAL_SUFFIXES = ("x.com", "twitter.com", "bsky.app")
RESERVED_PROOFCAM_HANDLES = frozenset({
    "proofcam", "proofcam.me", "proofcamapp", "proofile", "proofiles",
    "admin", "administrator", "support", "help", "security", "official",
    "staff", "moderator", "mod", "system", "root", "privacy", "terms",
    "abuse", "report", "legal", "billing", "verify", "verifier", "studio",
    "network", "developers", "docs", "api", "www", "mail", "postmaster",
    "webmaster", "hostmaster", "noreply", "deleted", "reclaimed",
})


def _validate_https_url(raw_url: str, *, max_len: int = 256) -> tuple[str, str]:
    """Strictly validate an https:// profile URL (rejects userinfo, ports, IP literals, private hosts, whitespace)."""
    if not isinstance(raw_url, str):
        raise APIError("invalid_profile", "Official link must be a string", status=400)
    cleaned = raw_url.strip()
    if not cleaned or len(cleaned) > max_len or any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise APIError("invalid_profile", f"Invalid official link: {raw_url!r}", status=400)
    u = urlsplit(cleaned)
    host = (u.hostname or "").lower().rstrip(".")
    if u.scheme != "https" or not host or u.username is not None or u.password is not None or u.port is not None:
        raise APIError("invalid_profile", f"Official link must be a clean https:// URL without credentials or port: {raw_url!r}", status=400)
    if "." not in host or host.startswith(".") or host.endswith(".") or host in ("localhost",) or host.endswith((".local", ".internal", ".localhost")):
        raise APIError("invalid_profile", f"Official link host is invalid: {raw_url!r}", status=400)
    try:
        ipaddress.ip_address(host)
        raise APIError("invalid_profile", "Official link cannot be a raw IP address", status=400)
    except ValueError:
        pass
    return cleaned, host


def _is_verification_required_social_host(host: str) -> bool:
    h = (host or "").lower().rstrip(".")
    return any(h == sfx or h.endswith("." + sfx) for sfx in VERIFICATION_REQUIRED_SOCIAL_SUFFIXES)


def _canonicalize_social_profile_url(cleaned_url: str, host: str) -> str:
    u = urlsplit(cleaned_url)
    path = (u.path or "").rstrip("/")
    h = host.lower().rstrip(".")
    if h == "x.com" or h.endswith(".x.com") or h == "twitter.com" or h.endswith(".twitter.com"):
        return f"https://x.com{path}".lower()
    if h == "bsky.app" or h.endswith(".bsky.app"):
        return f"https://bsky.app{path}".lower()
    return cleaned_url.rstrip("/").lower()


def default_dns_txt_resolver(record_name: str) -> list[str]:
    """Resolve DNS TXT records via system `dig` (zero outbound HTTP fetching / SSRF surface)."""
    clean = record_name.strip().lower().rstrip(".")
    if not clean or len(clean) > 253 or clean[0] in "-+@" or not re.match(r"^[a-z0-9._-]+$", clean):
        raise ValueError("Invalid DNS TXT record name")
    proc = subprocess.run(
        ["dig", "+short", "+time=5", "+tries=1", "TXT", clean],
        capture_output=True,
        text=True,
        timeout=8,
        check=False,
    )
    if proc.returncode != 0:
        return []
    out: list[str] = []
    for line in proc.stdout.splitlines():
        txt = line.strip()
        if not txt:
            continue
        parts = re.findall(r'"([^"]*)"', txt)
        out.append("".join(parts) if parts else txt.strip('"'))
    return out


def utc_iso(dt: datetime | None = None) -> str:
    return (dt or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")


def sec1_to_pubkey(sec1: bytes) -> ec.EllipticCurvePublicKey:
    if len(sec1) != 65 or sec1[0] != 0x04:
        raise ValueError("Expected 65-byte uncompressed P-256 SEC1 public key")
    x = int.from_bytes(sec1[1:33], "big")
    y = int.from_bytes(sec1[33:65], "big")
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


class APIError(Exception):
    """Structured machine-readable API error for deterministic client retry classification."""

    def __init__(self, code: str, message: str, *, status: int = 400, retryable: bool = False):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.retryable = retryable


@dataclass
class AttestationResult:
    environment: str           # "development_simulation" | "apple_development" | "production"
    policy_version: int
    attestation_verified: bool
    verified_at: str
    new_counter: int | None = None


class DevAttestationAdapter:
    """
    Explicit development-only attestation adapter.
    NEVER claims production Apple App Attest verification; clearly marks environment.
    """

    def verify_capture_assertion(self, receipt_cose: bytes, challenge_id: bytes, assertion_b64: str | None) -> AttestationResult:
        _ = (receipt_cose, challenge_id, assertion_b64)
        return AttestationResult(
            environment="development_simulation",
            policy_version=1,
            attestation_verified=True,  # Explicitly scoped to is_dev=True root only!
            verified_at=utc_iso(),
        )


class ProofCamStore:
    def __init__(
        self,
        db_path: Path,
        service_priv: ec.EllipticCurvePrivateKey,
        service_kid: bytes,
        admin_token: str,
        is_dev: bool = True,
        attestation_adapter: object | None = None,
        log_id: str | None = None,
        dns_txt_resolver=None,
        social_verifiers: dict[str, object] | None = None,
        x_bearer_token: str | None = None,
    ):
        self.db_path = db_path
        self.service_priv = service_priv
        self.service_kid = service_kid
        self.admin_token = admin_token
        self.is_dev = is_dev
        self.log_id = log_id or ("proofcam-log-dev-v1" if is_dev else "proofcam-log-prod-v1")
        self.dns_txt_resolver = dns_txt_resolver or default_dns_txt_resolver
        self.social_verifiers: dict[str, object] = social_verifiers if social_verifiers is not None else {
            "x": XPostVerifier(bearer_token=x_bearer_token),
            "bluesky": BlueskyPostVerifier(),
        }
        # Volatile memory-only cache for short-lived resumable onboarding/recovery invites (NEVER persisted in plaintext to SQLite!)
        self._ephemeral_invite_lock = threading.Lock()
        self._ephemeral_invites: dict[str, tuple[str, float]] = {}
        # Thread-safe incremental Merkle leaf cache to prevent O(N) SQLite scans on public GET routes
        self._merkle_lock = threading.Lock()
        self._merkle_leaves_cache: list[bytes] = []
        self._merkle_last_id: int = 0
        # Bounded OTS parse cache keyed by (checkpoint_seq, sha256(ots_bytes)) for H52 Proof Stream
        self._ots_parse_cache: dict[tuple[int, str], dict] = {}
        if attestation_adapter is None:
            if not is_dev:
                raise RuntimeError("Production ProofCamStore requires an explicit Apple App Attest adapter (DevAttestationAdapter is forbidden)")
            attestation_adapter = DevAttestationAdapter()
        elif not is_dev and isinstance(attestation_adapter, DevAttestationAdapter):
            raise RuntimeError("DevAttestationAdapter cannot be used when is_dev=False")
        self.attestation = attestation_adapter
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA busy_timeout = 10000;")
        con.execute("PRAGMA journal_mode = WAL;")
        con.execute("PRAGMA foreign_keys = ON;")
        return con

    def _init_db(self) -> None:
        con = self._connect()
        try:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS challenges (
                    challenge_hex TEXT PRIMARY KEY,
                    expires_at REAL NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS creators (
                    creator_id_hex TEXT PRIMARY KEY,
                    verified_handle TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL,
                    official_links_json TEXT NOT NULL,
                    verification_method TEXT NOT NULL,
                    verified_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active'
                );
                CREATE TABLE IF NOT EXISTS creator_invites (
                    invite_code_hash_hex TEXT PRIMARY KEY,
                    creator_id_hex TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (creator_id_hex) REFERENCES creators(creator_id_hex)
                );
                CREATE TABLE IF NOT EXISTS devices (
                    device_key_id_hex TEXT PRIMARY KEY,
                    creator_id_hex TEXT NOT NULL,
                    enrollment_id TEXT NOT NULL UNIQUE,
                    device_pubkey_sec1 BLOB NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    status_updated_at TEXT NOT NULL,
                    status_reason TEXT DEFAULT '',
                    enrolled_at TEXT NOT NULL,
                    FOREIGN KEY (creator_id_hex) REFERENCES creators(creator_id_hex)
                );
                CREATE TABLE IF NOT EXISTS app_attest_credentials (
                    credential_id_hex TEXT PRIMARY KEY,
                    device_enrollment_id TEXT NOT NULL UNIQUE,
                    device_key_id_hex TEXT NOT NULL UNIQUE,
                    attested_pubkey_sec1 BLOB NOT NULL,
                    apple_environment TEXT NOT NULL,
                    assertion_counter INTEGER NOT NULL DEFAULT 0,
                    attested_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    FOREIGN KEY (device_key_id_hex) REFERENCES devices(device_key_id_hex)
                );
                CREATE TABLE IF NOT EXISTS creator_bindings (
                    binding_id TEXT PRIMARY KEY,
                    creator_id_hex TEXT NOT NULL,
                    device_key_id_hex TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    valid_until TEXT NOT NULL,
                    signed_binding_cose BLOB NOT NULL,
                    FOREIGN KEY (creator_id_hex) REFERENCES creators(creator_id_hex),
                    FOREIGN KEY (device_key_id_hex) REFERENCES devices(device_key_id_hex)
                );
                CREATE TABLE IF NOT EXISTS enrollment_transactions (
                    request_hash_hex TEXT PRIMARY KEY,
                    invite_code_hash_hex TEXT NOT NULL,
                    challenge_hex TEXT NOT NULL,
                    device_key_id_hex TEXT NOT NULL,
                    app_attest_key_id_hex TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS receipts (
                    lookup_id_hex TEXT PRIMARY KEY,
                    device_key_id_hex TEXT NOT NULL,
                    binding_id TEXT NOT NULL,
                    receipt_cose BLOB NOT NULL,
                    receipt_cose_sha256_hex TEXT NOT NULL,
                    acceptance_cose BLOB NOT NULL,
                    registered_at TEXT NOT NULL,
                    FOREIGN KEY (device_key_id_hex) REFERENCES devices(device_key_id_hex),
                    FOREIGN KEY (binding_id) REFERENCES creator_bindings(binding_id)
                );
                CREATE TABLE IF NOT EXISTS native_signup_challenges (
                    signup_code_hash_hex TEXT PRIMARY KEY,
                    requested_handle TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS provider_spend_ledger (
                    provider TEXT NOT NULL,
                    period_key TEXT NOT NULL,
                    call_count INTEGER NOT NULL DEFAULT 0,
                    estimated_cents INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (provider, period_key)
                );
                CREATE TABLE IF NOT EXISTS log_metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS merkle_leaves (
                    leaf_index INTEGER PRIMARY KEY AUTOINCREMENT,
                    lookup_id_hex TEXT NOT NULL UNIQUE,
                    receipt_cose_sha256 BLOB NOT NULL,
                    appended_at TEXT NOT NULL,
                    FOREIGN KEY (lookup_id_hex) REFERENCES receipts(lookup_id_hex)
                );
                CREATE TABLE IF NOT EXISTS checkpoints (
                    checkpoint_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    log_id TEXT NOT NULL,
                    tree_size INTEGER NOT NULL,
                    merkle_root_sha256 BLOB NOT NULL,
                    checkpoint_cose BLOB NOT NULL,
                    ots_status TEXT NOT NULL DEFAULT 'not_submitted',
                    ots_bytes BLOB,
                    issued_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS creator_profile_revisions (
                    revision_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    creator_id_hex TEXT NOT NULL,
                    verified_handle TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    official_links_json TEXT NOT NULL,
                    verification_method TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (creator_id_hex) REFERENCES creators(creator_id_hex)
                );
                CREATE TABLE IF NOT EXISTS creator_recovery_keys (
                    recovery_key_id_hex TEXT PRIMARY KEY,
                    creator_id_hex TEXT NOT NULL,
                    recovery_pubkey_sec1 BLOB NOT NULL,
                    label TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at TEXT NOT NULL,
                    revoked_at TEXT,
                    FOREIGN KEY (creator_id_hex) REFERENCES creators(creator_id_hex)
                );
                CREATE TABLE IF NOT EXISTS domain_onboarding_challenges (
                    challenge_id TEXT PRIMARY KEY,
                    verified_handle TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    txt_record_name TEXT NOT NULL,
                    expected_txt_value TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS security_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    creator_id_hex TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor_device_key_id_hex TEXT,
                    target_device_key_id_hex TEXT,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (creator_id_hex) REFERENCES creators(creator_id_hex)
                );
                CREATE TABLE IF NOT EXISTS recovery_transactions (
                    challenge_hex TEXT PRIMARY KEY,
                    creator_id_hex TEXT NOT NULL,
                    recovery_key_id_hex TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (creator_id_hex) REFERENCES creators(creator_id_hex)
                );
                CREATE TABLE IF NOT EXISTS studio_login_sessions (
                    login_id TEXT PRIMARY KEY,
                    challenge_hex TEXT NOT NULL UNIQUE,
                    confirmation_phrase TEXT NOT NULL,
                    browser_origin TEXT NOT NULL DEFAULT '',
                    browser_poll_token_hash_hex TEXT,
                    status TEXT NOT NULL DEFAULT 'pending',
                    consumed INTEGER NOT NULL DEFAULT 0,
                    creator_id_hex TEXT,
                    approved_device_key_id_hex TEXT,
                    expires_at REAL NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS studio_sessions (
                    session_token_hash_hex TEXT PRIMARY KEY,
                    creator_id_hex TEXT NOT NULL,
                    device_key_id_hex TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (creator_id_hex) REFERENCES creators(creator_id_hex),
                    FOREIGN KEY (device_key_id_hex) REFERENCES devices(device_key_id_hex)
                );
                CREATE TABLE IF NOT EXISTS creator_social_identities (
                    provider TEXT NOT NULL,
                    provider_subject_id TEXT NOT NULL,
                    creator_id_hex TEXT NOT NULL,
                    verified_username TEXT NOT NULL,
                    canonical_profile_url TEXT NOT NULL,
                    verification_method TEXT NOT NULL,
                    verified_at TEXT NOT NULL,
                    last_rechecked_at TEXT,
                    assurance_expires_at TEXT,
                    status TEXT NOT NULL DEFAULT 'active',
                    PRIMARY KEY (provider, provider_subject_id),
                    FOREIGN KEY (creator_id_hex) REFERENCES creators(creator_id_hex)
                );
                CREATE TABLE IF NOT EXISTS live_proof_requests (
                    request_id TEXT PRIMARY KEY,
                    request_nonce_hex TEXT NOT NULL UNIQUE,
                    media_kind TEXT NOT NULL,
                    prompt_key TEXT NOT NULL,
                    prompt_text TEXT NOT NULL,
                    prompt_digest_hex TEXT NOT NULL,
                    expected_handle TEXT,
                    issued_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    expires_ts REAL NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    status_token_hash_hex TEXT NOT NULL,
                    signed_request_cose BLOB NOT NULL,
                    fulfilled_lookup_id_hex TEXT UNIQUE,
                    fulfilled_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_live_proof_requests_status_exp ON live_proof_requests(status, expires_ts);
                CREATE TABLE IF NOT EXISTS social_onboarding_challenges (
                    challenge_id TEXT PRIMARY KEY,
                    provider TEXT NOT NULL,
                    username TEXT NOT NULL,
                    requested_handle TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    challenge_code TEXT NOT NULL UNIQUE,
                    expected_post_text TEXT NOT NULL,
                    browser_session_hash_hex TEXT NOT NULL,
                    created_ts REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0,
                    cancelled INTEGER NOT NULL DEFAULT 0,
                    created_creator_id_hex TEXT,
                    invite_code_hash_hex TEXT,
                    invite_expires_at REAL,
                    completed_response_json TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS studio_social_link_challenges (
                    challenge_id TEXT PRIMARY KEY,
                    creator_id_hex TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    username TEXT NOT NULL,
                    challenge_code TEXT NOT NULL UNIQUE,
                    expected_post_text TEXT NOT NULL,
                    created_ts REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0,
                    cancelled INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (creator_id_hex) REFERENCES creators(creator_id_hex)
                );
                CREATE TABLE IF NOT EXISTS used_social_posts (
                    provider TEXT NOT NULL,
                    post_id TEXT NOT NULL,
                    creator_id_hex TEXT NOT NULL,
                    used_at TEXT NOT NULL,
                    PRIMARY KEY (provider, post_id),
                    FOREIGN KEY (creator_id_hex) REFERENCES creators(creator_id_hex)
                );
                """
            )
            # H10.3: Validate immutable log_id ownership FIRST inside a write transaction BEFORE applying migrations!
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT value FROM log_metadata WHERE key = 'log_id'").fetchone()
            if row is None:
                con.execute("INSERT INTO log_metadata (key, value) VALUES ('log_id', ?)", (self.log_id,))
            elif row["value"] != self.log_id:
                con.execute("ROLLBACK")
                raise RuntimeError(
                    f"Database log_id mismatch: persisted '{row['value']}' != configured '{self.log_id}'"
                )

            # Safe idempotent H9/H10/H14 schema migrations inside the ownership-verified transaction
            creator_cols = {r["name"] for r in con.execute("PRAGMA table_info(creators)").fetchall()}
            if "public_profile_enabled" not in creator_cols:
                con.execute("ALTER TABLE creators ADD COLUMN public_profile_enabled INTEGER NOT NULL DEFAULT 0")
            if "public_profile_indexable" not in creator_cols:
                con.execute("ALTER TABLE creators ADD COLUMN public_profile_indexable INTEGER NOT NULL DEFAULT 0")
            if "verified_domain" not in creator_cols:
                con.execute("ALTER TABLE creators ADD COLUMN verified_domain TEXT")
            if "deleted_at" not in creator_cols:
                con.execute("ALTER TABLE creators ADD COLUMN deleted_at TEXT")

            stl_cols = {r["name"] for r in con.execute("PRAGMA table_info(studio_login_sessions)").fetchall()}
            if "browser_origin" not in stl_cols:
                con.execute("ALTER TABLE studio_login_sessions ADD COLUMN browser_origin TEXT NOT NULL DEFAULT ''")
            if "browser_poll_token_hash_hex" not in stl_cols:
                con.execute("ALTER TABLE studio_login_sessions ADD COLUMN browser_poll_token_hash_hex TEXT")
            if "consumed" not in stl_cols:
                con.execute("ALTER TABLE studio_login_sessions ADD COLUMN consumed INTEGER NOT NULL DEFAULT 0")

            # H15.6 schema hardening: case-insensitive handle uniqueness + social assurance freshness + zero-plaintext invite tracking
            csi_cols = {r["name"] for r in con.execute("PRAGMA table_info(creator_social_identities)").fetchall()}
            if "last_rechecked_at" not in csi_cols:
                con.execute("ALTER TABLE creator_social_identities ADD COLUMN last_rechecked_at TEXT")
            if "assurance_expires_at" not in csi_cols:
                con.execute("ALTER TABLE creator_social_identities ADD COLUMN assurance_expires_at TEXT")
            soc_cols = {r["name"] for r in con.execute("PRAGMA table_info(social_onboarding_challenges)").fetchall()}
            if "created_creator_id_hex" not in soc_cols:
                con.execute("ALTER TABLE social_onboarding_challenges ADD COLUMN created_creator_id_hex TEXT")
            if "invite_code_hash_hex" not in soc_cols:
                con.execute("ALTER TABLE social_onboarding_challenges ADD COLUMN invite_code_hash_hex TEXT")
            if "invite_expires_at" not in soc_cols:
                con.execute("ALTER TABLE social_onboarding_challenges ADD COLUMN invite_expires_at REAL")
            if "attempt_count" not in soc_cols:
                con.execute("ALTER TABLE social_onboarding_challenges ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0")
            ssl_cols = {r["name"] for r in con.execute("PRAGMA table_info(studio_social_link_challenges)").fetchall()}
            if "attempt_count" not in ssl_cols:
                con.execute("ALTER TABLE studio_social_link_challenges ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0")
            # Scrub any legacy plaintext completed_response_json on startup
            con.execute("UPDATE social_onboarding_challenges SET completed_response_json = NULL WHERE completed_response_json IS NOT NULL")
            # H41.4 P0-1: Explicit account lifecycle & provisioning origin (historical rows default to protected 'legacy'/'active'!)
            cr_cols = {r["name"] for r in con.execute("PRAGMA table_info(creators)").fetchall()}
            if "provisioning_origin" not in cr_cols:
                con.execute("ALTER TABLE creators ADD COLUMN provisioning_origin TEXT NOT NULL DEFAULT 'legacy'")
            if "lifecycle_state" not in cr_cols:
                con.execute("ALTER TABLE creators ADD COLUMN lifecycle_state TEXT NOT NULL DEFAULT 'active'")
            # H41.4 P1-6: Transactional startup migration scrubbing legacy plaintext replacement_invite_code from recovery_transactions!
            for rec_row in con.execute("SELECT challenge_hex, response_json FROM recovery_transactions").fetchall():
                try:
                    rec_obj = json.loads(rec_row["response_json"])
                except Exception:
                    continue
                if isinstance(rec_obj, dict) and "replacement_invite_code" in rec_obj:
                    legacy_plain = str(rec_obj.pop("replacement_invite_code") or "")
                    if legacy_plain and not rec_obj.get("invite_code_hash_hex"):
                        rec_obj["invite_code_hash_hex"] = hashlib.sha256(legacy_plain.encode("utf-8")).hexdigest()
                    con.execute(
                        "UPDATE recovery_transactions SET response_json = ? WHERE challenge_hex = ?",
                        (json.dumps(rec_obj), rec_row["challenge_hex"]),
                    )
            con.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS creators_verified_handle_ci ON creators(lower(verified_handle))"
            )

            dev_cols = {r["name"] for r in con.execute("PRAGMA table_info(devices)").fetchall()}
            if "device_label" not in dev_cols:
                con.execute("ALTER TABLE devices ADD COLUMN device_label TEXT NOT NULL DEFAULT 'iPhone'")
            if "active_binding_id" not in dev_cols:
                con.execute("ALTER TABLE devices ADD COLUMN active_binding_id TEXT")
            if "status_effective_at" not in dev_cols:
                con.execute("ALTER TABLE devices ADD COLUMN status_effective_at TEXT")
            if "status_recorded_at" not in dev_cols:
                con.execute("ALTER TABLE devices ADD COLUMN status_recorded_at TEXT")
            if "suspected_compromise_from" not in dev_cols:
                con.execute("ALTER TABLE devices ADD COLUMN suspected_compromise_from TEXT")

            cb_cols = {r["name"] for r in con.execute("PRAGMA table_info(creator_bindings)").fetchall()}
            if "binding_revision" not in cb_cols:
                con.execute("ALTER TABLE creator_bindings ADD COLUMN binding_revision INTEGER NOT NULL DEFAULT 1")

            con.execute(
                """
                UPDATE devices
                SET active_binding_id = (
                    SELECT cb.binding_id FROM creator_bindings cb
                    WHERE cb.device_key_id_hex = devices.device_key_id_hex
                    ORDER BY cb.binding_revision DESC, cb.rowid DESC LIMIT 1
                )
                WHERE active_binding_id IS NULL
                """
            )
            con.execute(
                "INSERT OR REPLACE INTO log_metadata (key, value) VALUES ('schema_version', '2')"
            )
            con.execute("COMMIT")
        finally:
            con.close()

    def check_admin_token(self, token: str | None) -> bool:
        return bool(token) and hmac.compare_digest(token, self.admin_token)

    def create_challenge(self) -> dict:
        ch = os.urandom(16).hex()
        exp = time.time() + CHALLENGE_TTL_SECONDS
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            con.execute("INSERT INTO challenges (challenge_hex, expires_at, consumed) VALUES (?, ?, 0)", (ch, exp))
            con.execute("COMMIT")
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()
        return {"challenge_id_hex": ch, "expires_in_seconds": CHALLENGE_TTL_SECONDS}

    def provision_creator(
        self,
        creator_id_hex: str,
        verified_handle: str,
        display_name: str,
        official_links: list[str],
        verification_method: str = "dns_txt_v1",
    ) -> dict:
        if len(bytes.fromhex(creator_id_hex)) != 16:
            raise ValueError("creator_id must be 16 bytes")
        if not official_links or not all(isinstance(u, str) and u.startswith("https://") for u in official_links):
            raise ValueError("official_links must be non-empty https:// URLs")
        now = utc_iso()
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            con.execute(
                """
                INSERT INTO creators (
                    creator_id_hex, verified_handle, display_name, official_links_json,
                    verification_method, verified_at, status, provisioning_origin, lifecycle_state
                ) VALUES (?, ?, ?, ?, ?, ?, 'active', 'admin', 'reserved')
                ON CONFLICT(creator_id_hex) DO UPDATE SET
                    verified_handle = excluded.verified_handle,
                    display_name = excluded.display_name,
                    official_links_json = excluded.official_links_json
                """,
                (creator_id_hex.lower(), verified_handle, display_name, json.dumps(official_links), verification_method, now),
            )
            con.execute("COMMIT")
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()
        return {"creator_id_hex": creator_id_hex.lower(), "verified_handle": verified_handle}

    def create_creator_invite(self, creator_id_hex: str, ttl_seconds: int = 3600) -> dict:
        """Issue a single-use, expiring creator onboarding invite code (hashed at rest)."""
        raw_code = f"PC-{os.urandom(12).hex()}"
        code_hash = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
        now_iso = utc_iso()
        exp = time.time() + ttl_seconds
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            creator = con.execute(
                "SELECT creator_id_hex FROM creators WHERE creator_id_hex = ? AND status = 'active'",
                (creator_id_hex.lower(),),
            ).fetchone()
            if not creator:
                raise LookupError(f"Active provisioned creator not found: {creator_id_hex}")
            con.execute(
                """
                INSERT INTO creator_invites (invite_code_hash_hex, creator_id_hex, expires_at, consumed, created_at)
                VALUES (?, ?, ?, 0, ?)
                """,
                (code_hash, creator_id_hex.lower(), exp, now_iso),
            )
            con.execute("COMMIT")
            return {"invite_code": raw_code, "creator_id_hex": creator_id_hex.lower(), "expires_in_seconds": ttl_seconds}
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def attest_enroll_device(
        self,
        *,
        invite_code: str,
        challenge_id_hex: str,
        device_key_id_hex: str,
        device_pubkey_sec1_hex: str,
        device_pop_cose_hex: str,
        app_attest_key_id_hex: str,
        app_attest_object_b64: str,
    ) -> dict:
        """
        Two-identity self-service onboarding endpoint (Round 11 P0):
        1. Consumes single-use creator invite + single-use enrollment challenge.
        2. Verifies proof-of-possession COSE_Sign1 signed by the ProofCam Secure Enclave key
           binding `(invite_code_hash, challenge_id, device_key_id, app_attest_key_id)`.
        3. Independently verifies Apple App Attest CBOR attestation object for the SEPARATE
           `DCAppAttestService` key (`app_attest_key_id`).
        4. Atomically persists `devices`, `app_attest_credentials`, and `creator_bindings`.
        """
        code_hash = hashlib.sha256(invite_code.encode("utf-8")).digest()
        ch_bytes = bytes.fromhex(challenge_id_hex)
        device_key_id = bytes.fromhex(device_key_id_hex)
        pub_sec1 = bytes.fromhex(device_pubkey_sec1_hex)
        att_key_id = bytes.fromhex(app_attest_key_id_hex)
        if len(ch_bytes) != 16 or len(device_key_id) != 16 or len(att_key_id) != 32:
            raise APIError("invalid_enrollment_params", "Invalid challenge/device/app-attest key lengths", status=400)
        dev_pub = sec1_to_pubkey(pub_sec1)
        expected_dev_kid = hashlib.sha256(pub_sec1).digest()[:16]
        if device_key_id != expected_dev_kid:
            raise APIError("device_key_id_mismatch", "device_key_id must equal SHA256(device_pubkey_sec1)[:16]", status=400)

        # Verify Proof-of-Possession COSE_Sign1 from the ProofCam Secure Enclave key
        pop_bytes = bytes.fromhex(device_pop_cose_hex)
        pop_payload, pop_kid = cose_verify1_es256(pop_bytes, dev_pub)
        if pop_kid != device_key_id:
            raise APIError("pop_key_mismatch", "Proof-of-possession kid does not match device_key_id", status=400)
        pop_doc = cbor2.loads(pop_payload)
        if (
            pop_doc.get("v") != 1
            or pop_doc.get("type") != "device_enrollment_pop"
            or pop_doc.get("invite_code_hash") != code_hash
            or pop_doc.get("challenge_id") != ch_bytes
            or pop_doc.get("device_key_id") != device_key_id
            or pop_doc.get("app_attest_key_id") != att_key_id
        ):
            raise APIError("pop_statement_invalid", "Enrollment proof-of-possession statement mismatch", status=400)

        # Deterministic transaction digest for lost-response idempotent recovery
        req_hash_hex = hashlib.sha256(
            cbor_canonical({
                "invite_code_hash": code_hash,
                "challenge_id": ch_bytes,
                "device_key_id": device_key_id,
                "device_pubkey_sec1": pub_sec1,
                "device_pop_cose": pop_bytes,
                "app_attest_key_id": att_key_id,
                "app_attest_object_b64": app_attest_object_b64,
            })
        ).hexdigest()

        # Authenticated lost-response recovery BEFORE re-verifying original Apple cert validity:
        # Caller has already proved possession of `device_key_id` via `device_pop_cose`!
        con_rec = self._connect()
        try:
            prev_tx = con_rec.execute(
                "SELECT response_json FROM enrollment_transactions WHERE request_hash_hex = ?",
                (req_hash_hex,),
            ).fetchone()
            if prev_tx is not None:
                dev_row = con_rec.execute(
                    "SELECT status FROM devices WHERE device_key_id_hex = ?",
                    (device_key_id_hex.lower(),),
                ).fetchone()
                if not dev_row or dev_row["status"] != "active":
                    raise APIError("device_revoked", "Enrolled device is no longer active", status=403, retryable=False)
                recovered = json.loads(prev_tx["response_json"])
                recovered["idempotent_replay"] = True
                return recovered
        finally:
            con_rec.close()

        # Verify independent Apple App Attest enrollment attestation object
        if isinstance(self.attestation, DevAttestationAdapter):
            raise APIError("attestation_adapter_required", "AppleAppAttestAdapter required for attest-enroll", status=400)
        # Bind Apple attestation clientDataHash = SHA256(challenge || device_key_id || sha256(invite))
        # (single SHA-256 inside `verify_attestation_object`, matching `DCAppAttestService.attestKey(clientDataHash:)`)
        att_client_data = ch_bytes + device_key_id + code_hash
        verified_att = self.attestation.verify_attestation_object(app_attest_object_b64, att_client_data, att_key_id)

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            # Re-check inside write transaction in case two identical requests raced concurrently
            prev_tx = con.execute(
                "SELECT response_json FROM enrollment_transactions WHERE request_hash_hex = ?",
                (req_hash_hex,),
            ).fetchone()
            if prev_tx is not None:
                dev_row = con.execute(
                    "SELECT status FROM devices WHERE device_key_id_hex = ?",
                    (device_key_id_hex.lower(),),
                ).fetchone()
                if not dev_row or dev_row["status"] != "active":
                    con.execute("COMMIT")
                    raise APIError("device_revoked", "Enrolled device is no longer active", status=403, retryable=False)
                con.execute("COMMIT")
                recovered = json.loads(prev_tx["response_json"])
                recovered["idempotent_replay"] = True
                return recovered

            now_ts = time.time()
            # Consume single-use challenge
            cur_ch = con.execute(
                "UPDATE challenges SET consumed = 1 WHERE challenge_hex = ? AND consumed = 0 AND expires_at > ?",
                (challenge_id_hex.lower(), now_ts),
            )
            if cur_ch.rowcount != 1:
                raise APIError("challenge_expired", "Enrollment challenge expired or already consumed", status=400, retryable=True)

            # Consume single-use creator invite OR short-lived H46 native hardware-attested signup code!
            inv_row = con.execute(
                "SELECT creator_id_hex, expires_at, consumed FROM creator_invites WHERE invite_code_hash_hex = ?",
                (code_hash.hex(),),
            ).fetchone()
            if inv_row is not None:
                if inv_row["consumed"] or inv_row["expires_at"] <= now_ts:
                    raise APIError("invite_invalid", "Creator invite is invalid, expired, or already used", status=403, retryable=False)
                con.execute("UPDATE creator_invites SET consumed = 1 WHERE invite_code_hash_hex = ?", (code_hash.hex(),))
                creator_id_hex = inv_row["creator_id_hex"]
                creator = con.execute(
                    "SELECT * FROM creators WHERE creator_id_hex = ? AND status = 'active'",
                    (creator_id_hex,),
                ).fetchone()
                if not creator:
                    raise LookupError("Active creator not found for invite")
            else:
                nat_row = con.execute(
                    "SELECT requested_handle, display_name, expires_at, consumed FROM native_signup_challenges WHERE signup_code_hash_hex = ?",
                    (code_hash.hex(),),
                ).fetchone()
                if not nat_row or nat_row["consumed"] or float(nat_row["expires_at"]) <= now_ts:
                    raise APIError("invite_invalid", "Setup code is invalid, expired, or already used", status=403, retryable=False)
                con.execute(
                    "UPDATE native_signup_challenges SET consumed = 1 WHERE signup_code_hash_hex = ?",
                    (code_hash.hex(),),
                )
                req_handle = str(nat_row["requested_handle"])
                req_display = str(nat_row["display_name"])
                existing_h = con.execute(
                    "SELECT creator_id_hex FROM creators WHERE lower(verified_handle) = lower(?)",
                    (req_handle,),
                ).fetchone()
                if existing_h and not self._reclaim_abandoned_zero_device_creator_locked(con, existing_h["creator_id_hex"], now_ts):
                    raise APIError("handle_already_registered", f"{req_handle} was just claimed. Choose another handle.", status=409, retryable=False)
                creator_id_hex = os.urandom(16).hex()
                now_nat_iso = utc_iso()
                con.execute(
                    """
                    INSERT INTO creators (
                        creator_id_hex, verified_handle, display_name, official_links_json,
                        verification_method, verified_at, status, public_profile_enabled, public_profile_indexable,
                        provisioning_origin, lifecycle_state
                    ) VALUES (?, ?, ?, '[]', 'apple_app_attest_native_v1', ?, 'active', 0, 0, 'self_service', 'active')
                    """,
                    (creator_id_hex, req_handle, req_display, now_nat_iso),
                )
                con.execute(
                    """
                    INSERT INTO creator_profile_revisions (
                        creator_id_hex, verified_handle, display_name, official_links_json, verification_method, created_at
                    ) VALUES (?, ?, ?, '[]', 'apple_app_attest_native_v1', ?)
                    """,
                    (creator_id_hex, req_handle, req_display, now_nat_iso),
                )
                self._log_security_event(
                    con,
                    creator_id_hex,
                    "creator_onboarded_via_native_app_attest",
                    details={"verified_handle": req_handle, "apple_environment": verified_att.environment},
                )
                creator = con.execute(
                    "SELECT * FROM creators WHERE creator_id_hex = ?",
                    (creator_id_hex,),
                ).fetchone()

            binding_id = f"binding-{uuid.uuid4().hex[:12]}"
            enrollment_id = f"enroll-{uuid.uuid4().hex[:12]}"
            now_dt = datetime.now(timezone.utc)
            issued_iso = utc_iso(now_dt)
            valid_iso = utc_iso(now_dt + timedelta(days=365))

            binding_map = self._build_creator_binding_map_locked(
                con=con,
                creator_row=creator,
                creator_id_bytes=bytes.fromhex(creator_id_hex),
                device_key_id=device_key_id,
                pub_sec1=pub_sec1,
                binding_id=binding_id,
                issued_iso=issued_iso,
                valid_iso=valid_iso,
            )
            binding_cose = cose_sign1_es256(cbor_canonical(binding_map), self.service_priv, self.service_kid)

            con.execute(
                """
                INSERT INTO devices (
                    device_key_id_hex, creator_id_hex, enrollment_id, device_pubkey_sec1,
                    status, status_updated_at, enrolled_at, active_binding_id,
                    status_effective_at, status_recorded_at
                ) VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)
                """,
                (device_key_id_hex.lower(), creator_id_hex, enrollment_id, pub_sec1, issued_iso, issued_iso, binding_id, issued_iso, issued_iso),
            )
            con.execute(
                """
                INSERT INTO app_attest_credentials (
                    credential_id_hex, device_enrollment_id, device_key_id_hex,
                    attested_pubkey_sec1, apple_environment, assertion_counter, attested_at, status
                ) VALUES (?, ?, ?, ?, ?, 0, ?, 'active')
                """,
                (
                    verified_att.key_id.hex(),
                    enrollment_id,
                    device_key_id_hex.lower(),
                    verified_att.public_key_sec1,
                    verified_att.environment,
                    issued_iso,
                ),
            )
            con.execute(
                """
                INSERT INTO creator_bindings (
                    binding_id, creator_id_hex, device_key_id_hex, issued_at, valid_until, signed_binding_cose, binding_revision
                ) VALUES (?, ?, ?, ?, ?, ?, 1)
                """,
                (binding_id, creator_id_hex, device_key_id_hex.lower(), issued_iso, valid_iso, binding_cose),
            )
            response_payload = {
                "creator_id_hex": creator_id_hex,
                "verified_handle": creator["verified_handle"],
                "binding_id": binding_id,
                "enrollment_id": enrollment_id,
                "apple_environment": verified_att.environment,
                "creator_binding_cose_hex": binding_cose.hex(),
                "service_key_id_hex": self.service_kid.hex(),
                "idempotent_replay": False,
            }
            con.execute(
                """
                INSERT INTO enrollment_transactions (
                    request_hash_hex, invite_code_hash_hex, challenge_hex,
                    device_key_id_hex, app_attest_key_id_hex, response_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    req_hash_hex,
                    code_hash.hex(),
                    challenge_id_hex.lower(),
                    device_key_id_hex.lower(),
                    verified_att.key_id.hex(),
                    json.dumps(response_payload),
                    issued_iso,
                ),
            )
            # Mark creator active once a real hardware device has enrolled & clear stale recovery transactions
            con.execute(
                "UPDATE creators SET lifecycle_state = 'active' WHERE creator_id_hex = ? AND lifecycle_state != 'active'",
                (creator_id_hex,),
            )
            con.execute("DELETE FROM recovery_transactions WHERE creator_id_hex = ?", (creator_id_hex,))
            con.execute("COMMIT")
            return response_payload
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def enroll_device(
        self,
        creator_id_hex: str,
        device_key_id_hex: str,
        device_pubkey_sec1_hex: str,
    ) -> dict:
        creator_id = bytes.fromhex(creator_id_hex)
        device_key_id = bytes.fromhex(device_key_id_hex)
        pub_sec1 = bytes.fromhex(device_pubkey_sec1_hex)
        if len(creator_id) != 16 or len(device_key_id) != 16:
            raise ValueError("creator_id and device_key_id must be 16 bytes")
        sec1_to_pubkey(pub_sec1)

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            creator = con.execute(
                "SELECT * FROM creators WHERE creator_id_hex = ? AND status = 'active'",
                (creator_id_hex.lower(),),
            ).fetchone()
            if not creator:
                raise LookupError(f"Active provisioned creator not found: {creator_id_hex}")

            binding_id = f"binding-{uuid.uuid4().hex[:12]}"
            enrollment_id = f"enroll-{uuid.uuid4().hex[:12]}"
            now_dt = datetime.now(timezone.utc)
            issued_iso = utc_iso(now_dt)
            valid_iso = utc_iso(now_dt + timedelta(days=365))

            binding_map = self._build_creator_binding_map_locked(
                con=con,
                creator_row=creator,
                creator_id_bytes=creator_id,
                device_key_id=device_key_id,
                pub_sec1=pub_sec1,
                binding_id=binding_id,
                issued_iso=issued_iso,
                valid_iso=valid_iso,
            )
            binding_cose = cose_sign1_es256(cbor_canonical(binding_map), self.service_priv, self.service_kid)

            con.execute(
                """
                INSERT INTO devices (
                    device_key_id_hex, creator_id_hex, enrollment_id, device_pubkey_sec1,
                    status, status_updated_at, enrolled_at, active_binding_id,
                    status_effective_at, status_recorded_at
                ) VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)
                """,
                (device_key_id_hex.lower(), creator_id_hex.lower(), enrollment_id, pub_sec1, issued_iso, issued_iso, binding_id, issued_iso, issued_iso),
            )
            con.execute(
                """
                INSERT INTO creator_bindings (
                    binding_id, creator_id_hex, device_key_id_hex, issued_at, valid_until, signed_binding_cose, binding_revision
                ) VALUES (?, ?, ?, ?, ?, ?, 1)
                """,
                (binding_id, creator_id_hex.lower(), device_key_id_hex.lower(), issued_iso, valid_iso, binding_cose),
            )
            con.execute(
                "UPDATE creators SET lifecycle_state = 'active' WHERE creator_id_hex = ? AND lifecycle_state != 'active'",
                (creator_id_hex.lower(),),
            )
            con.execute("COMMIT")
            return {
                "binding_id": binding_id,
                "enrollment_id": enrollment_id,
                "creator_binding_cose_hex": binding_cose.hex(),
                "service_key_id_hex": self.service_kid.hex(),
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def set_device_status(
        self,
        device_key_id_hex: str,
        status: str,
        reason: str = "",
        *,
        effective_at: str | None = None,
        suspected_compromise_from: str | None = None,
    ) -> dict:
        if status not in VALID_DEVICE_STATUSES:
            raise ValueError(f"Invalid status: {status}")
        now = utc_iso()
        eff = effective_at or now
        dkid = device_key_id_hex.lower()
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            cur = con.execute(
                """
                UPDATE devices
                SET status = ?, status_updated_at = ?, status_reason = ?,
                    status_effective_at = ?, status_recorded_at = ?,
                    suspected_compromise_from = COALESCE(?, suspected_compromise_from)
                WHERE device_key_id_hex = ?
                """,
                (status, now, reason, eff, now, suspected_compromise_from, dkid),
            )
            if cur.rowcount != 1:
                raise LookupError("Device not found")
            if status in {"retired", "lost", "compromised", "revoked"}:
                con.execute(
                    "UPDATE app_attest_credentials SET status = 'revoked' WHERE device_key_id_hex = ?",
                    (dkid,),
                )
                con.execute(
                    "UPDATE studio_sessions SET revoked = 1 WHERE device_key_id_hex = ? AND revoked = 0",
                    (dkid,),
                )
            con.execute("COMMIT")
            return {
                "device_key_id_hex": dkid,
                "status": status,
                "updated_at": now,
                "status_effective_at": eff,
                "status_recorded_at": now,
                "suspected_compromise_from": suspected_compromise_from,
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def register_receipt(self, receipt_cose_hex: str, app_attest_assertion_b64: str | None = None) -> dict:
        receipt_cose = bytes.fromhex(receipt_cose_hex)
        receipt_sha = hashlib.sha256(receipt_cose).digest()

        # 1. Expensive parsing & signature verification OUTSIDE write lock
        tag_obj = cbor2.loads(receipt_cose)
        if not isinstance(tag_obj, cbor2.CBORTag) or tag_obj.tag != 18:
            raise ValueError("Expected COSE_Sign1 tag 18")
        prot = cbor2.loads(tag_obj.value[0])
        kid = prot.get(4)
        if not isinstance(kid, bytes) or len(kid) != 16:
            raise ValueError("Missing 16-byte protected kid")
        kid_hex = kid.hex()

        con = self._connect()
        try:
            dev_pre = con.execute(
                "SELECT device_pubkey_sec1, creator_id_hex FROM devices WHERE device_key_id_hex = ?",
                (kid_hex,),
            ).fetchone()
            if not dev_pre:
                raise LookupError(f"Unknown device_key_id: {kid_hex}")

            pub = sec1_to_pubkey(dev_pre["device_pubkey_sec1"])
            payload_bytes, verified_kid = cose_verify1_es256(receipt_cose, pub)
            receipt = cbor2.loads(payload_bytes)

            lookup_id = receipt.get("lookup_id")
            if not isinstance(lookup_id, bytes) or len(lookup_id) != 16:
                raise ValueError("Invalid lookup_id in receipt")
            lookup_hex = lookup_id.hex()

            validate_receipt_schema(receipt, lookup_id, verified_kid, bytes.fromhex(dev_pre["creator_id_hex"]))

            ch = receipt.get("freshness", {}).get("challenge_id")
            if not isinstance(ch, bytes) or len(ch) != 16:
                raise ValueError("Missing 16-byte freshness.challenge_id")
            ch_hex = ch.hex()

            # 2. Short atomic `BEGIN IMMEDIATE` write transaction for all mutable state invariants!
            # Check idempotency BEFORE evaluating monotonic assertion counters so lost-response
            # retries with identical receipt bytes cleanly recover the original AcceptanceV1!
            con.execute("BEGIN IMMEDIATE")

            existing = con.execute(
                "SELECT receipt_cose_sha256_hex, acceptance_cose, registered_at FROM receipts WHERE lookup_id_hex = ?",
                (lookup_hex,),
            ).fetchone()
            if existing:
                con.execute("COMMIT")
                if existing["receipt_cose_sha256_hex"] == receipt_sha.hex():
                    acc_tag = cbor2.loads(existing["acceptance_cose"])
                    acc_map = cbor2.loads(acc_tag.value[2])
                    return {
                        "idempotent_replay": True,
                        "lookup_id_hex": lookup_hex,
                        "acceptance_cose_hex": existing["acceptance_cose"].hex(),
                        "registered_at": existing["registered_at"],
                        "attestation_environment": str(acc_map.get("attestation_environment", "unknown")),
                    }
                raise APIError("lookup_conflict", "Conflicting receipt already registered for lookup_id", status=409, retryable=False)

            # Re-check authoritative device status & DETERMINISTIC active binding inside lock!
            dev = con.execute(
                """
                SELECT d.status, d.enrollment_id, cb.binding_id, cb.issued_at, cb.valid_until
                FROM devices d
                JOIN creator_bindings cb
                  ON (d.active_binding_id IS NOT NULL AND cb.binding_id = d.active_binding_id)
                  OR (d.active_binding_id IS NULL AND cb.device_key_id_hex = d.device_key_id_hex)
                WHERE d.device_key_id_hex = ?
                ORDER BY cb.binding_revision DESC, cb.rowid DESC LIMIT 1
                """,
                (kid_hex,),
            ).fetchone()
            if not dev or dev["status"] != "active":
                raise PermissionError(f"Device key {kid_hex} is not active")

            now_dt = datetime.now(timezone.utc)
            iss_dt = datetime.fromisoformat(dev["issued_at"].replace("Z", "+00:00"))
            val_dt = datetime.fromisoformat(dev["valid_until"].replace("Z", "+00:00"))
            if not (iss_dt <= now_dt <= val_dt):
                raise PermissionError(f"Creator binding {dev['binding_id']} is expired or not yet valid")

            # H47 Clock-skew guard: validate captured_at_claimed is well-formed ISO-8601 and not >5m in the future!
            cap_claimed_raw = receipt.get("captured_at_claimed")
            if isinstance(cap_claimed_raw, str) and cap_claimed_raw.strip():
                try:
                    cap_dt = datetime.fromisoformat(cap_claimed_raw.strip().replace("Z", "+00:00"))
                    if cap_dt.tzinfo is None:
                        cap_dt = cap_dt.replace(tzinfo=timezone.utc)
                    if (cap_dt - now_dt).total_seconds() > 300.0:
                        raise APIError(
                            "capture_timestamp_future",
                            "Capture timestamp is too far in the future. Check your iPhone date & time settings.",
                            status=400,
                            retryable=False,
                        )
                except APIError:
                    raise
                except ValueError:
                    raise APIError("invalid_capture_timestamp", "Malformed captured_at_claimed ISO-8601 timestamp", status=400)

            # Server-side attestation adapter:
            # In production/staging, verifies the Apple assertion using the INDEPENDENT enrolled
            # `app_attest_credentials` keypair & counter (distinct from the ProofCam receipt signing key!).
            att_cred_id_hex = None
            if isinstance(self.attestation, DevAttestationAdapter):
                att_res = self.attestation.verify_capture_assertion(receipt_cose, ch, app_attest_assertion_b64)
            else:
                att_row = con.execute(
                    """
                    SELECT credential_id_hex, attested_pubkey_sec1, apple_environment, assertion_counter, status
                    FROM app_attest_credentials
                    WHERE device_key_id_hex = ? AND device_enrollment_id = ?
                    """,
                    (kid_hex, dev["enrollment_id"]),
                ).fetchone()
                if not att_row or att_row["status"] != "active":
                    raise PermissionError("No active Apple App Attest credential enrolled for this device")
                att_cred_id_hex = att_row["credential_id_hex"]
                att_pub = sec1_to_pubkey(bytes(att_row["attested_pubkey_sec1"]))
                att_res = self.attestation.verify_capture_assertion(
                    receipt_cose,
                    ch,
                    app_attest_assertion_b64,
                    attested_pubkey=att_pub,
                    previous_counter=int(att_row["assertion_counter"]),
                    enrolled_environment=str(att_row["apple_environment"]),
                )
                if not att_res.attestation_verified:
                    raise PermissionError("Attestation verification failed")

            # Atomic conditional single-use challenge consumption!
            now_ts = time.time()
            cur = con.execute(
                "UPDATE challenges SET consumed = 1 WHERE challenge_hex = ? AND consumed = 0 AND expires_at > ?",
                (ch_hex, now_ts),
            )
            if cur.rowcount != 1:
                row = con.execute("SELECT consumed, expires_at FROM challenges WHERE challenge_hex = ?", (ch_hex,)).fetchone()
                if not row:
                    raise APIError("challenge_unknown", "Unknown challenge_id", status=400, retryable=True)
                if row["consumed"]:
                    raise APIError("challenge_consumed", "Challenge already consumed (replay rejected)", status=400, retryable=False)
                raise APIError("challenge_expired", "Challenge expired", status=400, retryable=True)

            if att_cred_id_hex is not None and getattr(att_res, "new_counter", None) is not None:
                con.execute(
                    "UPDATE app_attest_credentials SET assertion_counter = ? WHERE credential_id_hex = ?",
                    (int(att_res.new_counter), att_cred_id_hex),
                )

            reg_at = utc_iso(now_dt)
            acceptance = {
                "v": 1,
                "receipt_cose_sha256": receipt_sha,
                "registered_at": reg_at,
                "creator_binding_id": dev["binding_id"],
                "device_enrollment_id": dev["enrollment_id"],
                "attestation_policy_version": att_res.policy_version,
                "attestation_environment": att_res.environment,
                "attestation_verified": att_res.attestation_verified,
                "service_signing_key_id": self.service_kid,
            }
            acceptance_cose = cose_sign1_es256(cbor_canonical(acceptance), self.service_priv, self.service_kid)

            con.execute(
                """
                INSERT INTO receipts (
                    lookup_id_hex, device_key_id_hex, binding_id, receipt_cose,
                    receipt_cose_sha256_hex, acceptance_cose, registered_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (lookup_hex, kid_hex, dev["binding_id"], receipt_cose, receipt_sha.hex(), acceptance_cose, reg_at),
            )
            # Atomically append to durable SQLite Merkle transparency log (0-indexed logical position = leaf_index - 1)
            leaf_cur = con.execute(
                """
                INSERT INTO merkle_leaves (lookup_id_hex, receipt_cose_sha256, appended_at)
                VALUES (?, ?, ?)
                """,
                (lookup_hex, receipt_sha, reg_at),
            )
            leaf_idx = int(leaf_cur.lastrowid) - 1
            con.execute("COMMIT")
            return {
                "idempotent_replay": False,
                "lookup_id_hex": lookup_hex,
                "acceptance_cose_hex": acceptance_cose.hex(),
                "registered_at": reg_at,
                "attestation_environment": att_res.environment,
                "merkle_leaf_index": leaf_idx,
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def get_receipt_bundle(self, lookup_id_hex: str) -> dict | None:
        con = self._connect()
        try:
            row = con.execute(
                """
                SELECT r.lookup_id_hex, r.receipt_cose, r.acceptance_cose, r.registered_at,
                       cb.signed_binding_cose, d.status AS device_key_status, d.status_updated_at,
                       d.status_effective_at, d.suspected_compromise_from, c.status AS creator_status
                FROM receipts r
                JOIN creator_bindings cb ON r.binding_id = cb.binding_id
                JOIN devices d ON r.device_key_id_hex = d.device_key_id_hex
                JOIN creators c ON d.creator_id_hex = c.creator_id_hex
                WHERE r.lookup_id_hex = ?
                """,
                (lookup_id_hex.lower(),),
            ).fetchone()
            if not row:
                return None
            if row["creator_status"] == "deleted" or not row["receipt_cose"]:
                return {"_deleted_account": True}
            out = {
                "lookup_id_hex": row["lookup_id_hex"],
                "receipt_cose_hex": row["receipt_cose"].hex(),
                "acceptance_cose_hex": row["acceptance_cose"].hex(),
                "creator_binding_cose_hex": row["signed_binding_cose"].hex(),
                "device_key_status": row["device_key_status"],
                "device_status_updated_at": row["status_updated_at"],
                "device_status_effective_at": row["status_effective_at"],
                "suspected_compromise_from": row["suspected_compromise_from"],
            }
        finally:
            con.close()
        out["transparency_proof"] = self.get_inclusion_proof(lookup_id_hex)
        return out

    def get_binding(self, binding_id: str) -> dict | None:
        con = self._connect()
        try:
            row = con.execute(
                "SELECT binding_id, signed_binding_cose, issued_at, valid_until FROM creator_bindings WHERE binding_id = ?",
                (binding_id,),
            ).fetchone()
            if not row:
                return None
            return {
                "binding_id": row["binding_id"],
                "creator_binding_cose_hex": row["signed_binding_cose"].hex(),
                "issued_at": row["issued_at"],
                "valid_until": row["valid_until"],
            }
        finally:
            con.close()

    def get_key_status(self, key_id_hex: str) -> dict | None:
        con = self._connect()
        try:
            # Red-Team B P2-1: Public endpoint returns ONLY status & revocation window fields (never private device_label/status_reason/enrolled_at).
            row = con.execute(
                """
                SELECT device_key_id_hex, status, status_updated_at,
                       status_effective_at, status_recorded_at, suspected_compromise_from
                FROM devices WHERE device_key_id_hex = ?
                """,
                (key_id_hex.lower(),),
            ).fetchone()
            return dict(row) if row else None
        finally:
            con.close()

    # ------------------------------------------------------------------
    # Sprint H9: Creator Lifecycle, Profile Revisions, Multi-Device & Lost-Phone Recovery
    # ------------------------------------------------------------------
    def _collect_active_verified_social_accounts_locked(
        self,
        con: sqlite3.Connection,
        creator_id_hex: str,
        now_iso: str,
    ) -> list[dict[str, str]]:
        """Collects cryptographically issuable active social confirmations strictly from `creator_social_identities`."""
        rows = con.execute(
            """
            SELECT provider, verified_username, canonical_profile_url, verified_at, assurance_expires_at
            FROM creator_social_identities
            WHERE creator_id_hex = ? AND status = 'active'
            ORDER BY provider ASC, verified_at DESC
            """,
            (creator_id_hex,),
        ).fetchall()
        out: list[dict[str, str]] = []
        seen_providers: set[str] = set()
        for r in rows:
            prov = str(r["provider"] or "").strip().lower()
            if prov not in {"x", "bluesky"} or prov in seen_providers:
                continue
            username = str(r["verified_username"] or "").strip().lstrip("@")
            url = str(r["canonical_profile_url"] or "").strip()
            ver_at = str(r["verified_at"] or "").strip()
            exp_at = str(r["assurance_expires_at"] or "").strip()
            if not username or not url or not ver_at or not exp_at:
                continue
            # Require unexpired assurance at issuance time
            if exp_at <= now_iso:
                continue
            seen_providers.add(prov)
            out.append({
                "provider": prov,
                "username": username,
                "url": url,
                "verified_at": ver_at,
                "assurance_expires_at": exp_at,
            })
        out.sort(key=lambda x: x["provider"])
        return out

    def _build_creator_binding_map_locked(
        self,
        con: sqlite3.Connection,
        creator_row: sqlite3.Row,
        creator_id_bytes: bytes,
        device_key_id: bytes,
        pub_sec1: bytes,
        binding_id: str,
        issued_iso: str,
        valid_iso: str,
    ) -> dict[str, Any]:
        binding_map: dict[str, Any] = {
            "v": 1,
            "binding_id": binding_id,
            "creator_id": creator_id_bytes,
            "device_key_id": device_key_id,
            "device_pubkey_sec1": pub_sec1,
            "verified_handle": creator_row["verified_handle"],
            "display_name": creator_row["display_name"],
            "verified_official_links": json.loads(creator_row["official_links_json"]),
            "verification_method": creator_row["verification_method"],
            "issued_at": issued_iso,
            "valid_until": valid_iso,
            "is_test_fixture": self.is_dev,
            "service_signing_key_id": self.service_kid,
        }
        verified_socials = self._collect_active_verified_social_accounts_locked(
            con, creator_id_bytes.hex(), issued_iso
        )
        if verified_socials:
            binding_map["verified_social_accounts"] = verified_socials
        return binding_map

    def _issue_fresh_binding_locked(
        self,
        con: sqlite3.Connection,
        creator_row: sqlite3.Row,
        device_row: sqlite3.Row,
        *,
        valid_days: int = 90,
    ) -> dict:
        prev_rev = con.execute(
            "SELECT COALESCE(MAX(binding_revision), 0) AS m FROM creator_bindings WHERE device_key_id_hex = ?",
            (device_row["device_key_id_hex"],),
        ).fetchone()
        next_rev = int(prev_rev["m"]) + 1
        binding_id = f"binding-{uuid.uuid4().hex[:12]}"
        now_dt = datetime.now(timezone.utc)
        issued_iso = utc_iso(now_dt)
        valid_iso = utc_iso(now_dt + timedelta(days=valid_days))

        binding_map = self._build_creator_binding_map_locked(
            con=con,
            creator_row=creator_row,
            creator_id_bytes=bytes.fromhex(creator_row["creator_id_hex"]),
            device_key_id=bytes.fromhex(device_row["device_key_id_hex"]),
            pub_sec1=bytes(device_row["device_pubkey_sec1"]),
            binding_id=binding_id,
            issued_iso=issued_iso,
            valid_iso=valid_iso,
        )
        binding_cose = cose_sign1_es256(cbor_canonical(binding_map), self.service_priv, self.service_kid)
        con.execute(
            """
            INSERT INTO creator_bindings (
                binding_id, creator_id_hex, device_key_id_hex, issued_at, valid_until, signed_binding_cose, binding_revision
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                binding_id,
                creator_row["creator_id_hex"],
                device_row["device_key_id_hex"],
                issued_iso,
                valid_iso,
                binding_cose,
                next_rev,
            ),
        )
        con.execute(
            "UPDATE devices SET active_binding_id = ? WHERE device_key_id_hex = ?",
            (binding_id, device_row["device_key_id_hex"]),
        )
        return {
            "binding_id": binding_id,
            "binding_revision": next_rev,
            "issued_at": issued_iso,
            "valid_until": valid_iso,
            "creator_binding_cose_hex": binding_cose.hex(),
        }

    def _verify_device_action(
        self,
        con: sqlite3.Connection,
        action_cose_hex: str,
        expected_action: str,
    ) -> tuple[dict, sqlite3.Row, sqlite3.Row]:
        """Verify a fresh, single-use challenge-bound COSE_Sign1 account action from an active enrolled device."""
        cose_bytes = bytes.fromhex(action_cose_hex)
        tag = cbor2.loads(cose_bytes)
        if not isinstance(tag, cbor2.CBORTag) or tag.tag != 18:
            raise APIError("invalid_action_signature", "Expected COSE_Sign1 tag 18", status=400)
        prot = cbor2.loads(tag.value[0])
        kid = prot.get(4)
        if not isinstance(kid, bytes) or len(kid) != 16:
            raise APIError("invalid_action_signature", "Missing 16-byte device kid", status=400)
        kid_hex = kid.hex()

        dev = con.execute("SELECT * FROM devices WHERE device_key_id_hex = ?", (kid_hex,)).fetchone()
        if not dev:
            raise APIError("device_not_active", "Enrolled device is not found", status=403)
        creator = con.execute(
            "SELECT * FROM creators WHERE creator_id_hex = ?",
            (dev["creator_id_hex"],),
        ).fetchone()
        if creator and creator["status"] == "deleted":
            raise APIError("account_deleted", "This Proofile has already been permanently deleted.", status=403)
        if dev["status"] != "active":
            code = "device_revoked" if dev["status"] in ("revoked", "retired", "lost", "compromised") else "device_not_active"
            raise APIError(code, f"Enrolled device is not active ({dev['status']})", status=403)
        if not creator or creator["status"] != "active":
            raise APIError("creator_not_active", "Creator account is not active", status=403)

        pub = sec1_to_pubkey(bytes(dev["device_pubkey_sec1"]))
        payload_bytes, verified_kid = cose_verify1_es256(cose_bytes, pub)
        if verified_kid != kid:
            raise APIError("invalid_action_signature", "COSE kid mismatch", status=403)
        payload = cbor2.loads(payload_bytes)
        if not isinstance(payload, dict):
            raise APIError("invalid_action_payload", "Action payload must be CBOR map", status=400)
        if payload.get("v") != 1 or payload.get("type") != "creator_account_action_v1":
            raise APIError("invalid_action_payload", "Unexpected action schema", status=400)
        if payload.get("action") != expected_action:
            raise APIError("action_mismatch", f"Expected action '{expected_action}'", status=400)
        if payload.get("device_key_id") != kid or payload.get("creator_id") != bytes.fromhex(creator["creator_id_hex"]):
            raise APIError("identity_mismatch", "Action identity does not match enrolled device", status=403)

        ch = payload.get("challenge_id")
        if not isinstance(ch, bytes) or len(ch) != 16:
            raise APIError("challenge_unknown", "Missing 16-byte challenge_id", status=400)
        ch_hex = ch.hex()
        cur = con.execute(
            "UPDATE challenges SET consumed = 1 WHERE challenge_hex = ? AND consumed = 0 AND expires_at > ?",
            (ch_hex, time.time()),
        )
        if cur.rowcount != 1:
            row = con.execute("SELECT consumed, expires_at FROM challenges WHERE challenge_hex = ?", (ch_hex,)).fetchone()
            if not row:
                raise APIError("challenge_unknown", "Unknown challenge_id", status=400)
            if row["consumed"]:
                raise APIError("challenge_replayed", "Challenge already consumed", status=409)
            raise APIError("challenge_expired", "Challenge expired", status=400, retryable=True)
        return payload, dev, creator

    def _log_security_event(
        self,
        con: sqlite3.Connection,
        creator_id_hex: str,
        event_type: str,
        actor_device_key_id_hex: str | None = None,
        target_device_key_id_hex: str | None = None,
        details: dict | None = None,
    ) -> None:
        con.execute(
            """
            INSERT INTO security_events (
                creator_id_hex, event_type, actor_device_key_id_hex, target_device_key_id_hex, details_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                creator_id_hex,
                event_type,
                actor_device_key_id_hex,
                target_device_key_id_hex,
                json.dumps(details or {}, separators=(",", ":")),
                utc_iso(),
            ),
        )

    def account_get_status(self, action_cose_hex: str) -> dict:
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            _, dev, creator = self._verify_device_action(con, action_cose_hex, "account_status")
            cid = creator["creator_id_hex"]
            devices = [
                {
                    "device_key_id_hex": r["device_key_id_hex"],
                    "device_label": r["device_label"],
                    "status": r["status"],
                    "enrolled_at": r["enrolled_at"],
                    "status_effective_at": r["status_effective_at"],
                    "suspected_compromise_from": r["suspected_compromise_from"],
                    "is_current_device": r["device_key_id_hex"] == dev["device_key_id_hex"],
                }
                for r in con.execute(
                    """
                    SELECT device_key_id_hex, device_label, status, enrolled_at,
                           status_effective_at, suspected_compromise_from
                    FROM devices WHERE creator_id_hex = ? ORDER BY enrolled_at DESC
                    """,
                    (cid,),
                ).fetchall()
            ]
            active_binding = con.execute(
                """
                SELECT binding_id, binding_revision, issued_at, valid_until
                FROM creator_bindings
                WHERE binding_id = ?
                """,
                (dev["active_binding_id"],),
            ).fetchone()
            rk_cnt = int(
                con.execute(
                    "SELECT COUNT(*) FROM creator_recovery_keys WHERE creator_id_hex = ? AND status = 'active'",
                    (cid,),
                ).fetchone()[0]
            )
            events = [
                {
                    "event_type": r["event_type"],
                    "created_at": r["created_at"],
                    "target_device_key_id_hex": r["target_device_key_id_hex"],
                }
                for r in con.execute(
                    "SELECT event_type, created_at, target_device_key_id_hex FROM security_events WHERE creator_id_hex = ? ORDER BY event_id DESC LIMIT 10",
                    (cid,),
                ).fetchall()
            ]
            con.execute("COMMIT")
            return {
                "creator_id_hex": cid,
                "verified_handle": creator["verified_handle"],
                "display_name": creator["display_name"],
                "official_links": json.loads(creator["official_links_json"]),
                "verification_method": creator["verification_method"],
                "public_profile_enabled": bool(creator["public_profile_enabled"]),
                "public_profile_indexable": bool(creator["public_profile_indexable"]),
                "active_binding": dict(active_binding) if active_binding else None,
                "devices": devices,
                "active_recovery_key_count": rk_cnt,
                "recent_security_events": events,
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def account_update_profile(self, action_cose_hex: str) -> dict:
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            payload, dev, creator = self._verify_device_action(con, action_cose_hex, "update_profile")
            cid = creator["creator_id_hex"]
            display_name = str(payload.get("display_name", creator["display_name"])).strip()
            if not display_name or len(display_name) > 80:
                raise APIError("invalid_profile", "display_name must be 1-80 characters", status=400)
            links = payload.get("official_links")
            if links is None:
                clean_links = json.loads(creator["official_links_json"])
            else:
                if not isinstance(links, list) or not links or len(links) > 5:
                    raise APIError("invalid_profile", "official_links must contain 1-5 https:// URLs", status=400)
                clean_links = []
                now_fresh = utc_iso()
                verified_social_urls_map = {
                    str(r["canonical_profile_url"]).rstrip("/").lower(): str(r["canonical_profile_url"]).rstrip("/")
                    for r in con.execute(
                        """
                        SELECT canonical_profile_url FROM creator_social_identities
                        WHERE creator_id_hex = ?
                          AND status = 'active'
                          AND (assurance_expires_at IS NULL OR assurance_expires_at > ?)
                        """,
                        (cid, now_fresh),
                    ).fetchall()
                }
                existing_links_map = {
                    str(u).rstrip("/").lower(): str(u).rstrip("/")
                    for u in json.loads(creator["official_links_json"] or "[]")
                    if isinstance(u, str)
                }
                for u in links:
                    cleaned_url, host = _validate_https_url(u, max_len=256)
                    if _is_verification_required_social_host(host):
                        # H16.1 + Red-Team B P1-2: Supported social profile URLs MUST be verified and canonical
                        # (reject query/fragment/subdomain spoofing and preserve verified canonical casing!).
                        parsed_u = urlsplit(cleaned_url)
                        if parsed_u.query or parsed_u.fragment:
                            raise APIError("invalid_profile", "Social profile links cannot include query parameters or fragments.", status=400)
                        if host not in {"x.com", "www.x.com", "twitter.com", "www.twitter.com", "bsky.app", "www.bsky.app"}:
                            raise APIError("invalid_profile", f"Unsupported social subdomain: {host}", status=400)
                        norm_u = _canonicalize_social_profile_url(cleaned_url, host)
                        if norm_u in verified_social_urls_map:
                            cleaned_url = verified_social_urls_map[norm_u]
                        elif cleaned_url.rstrip("/").lower() in existing_links_map:
                            cleaned_url = existing_links_map[cleaned_url.rstrip("/").lower()]
                        else:
                            prov_hint = "X (Twitter)" if ("x.com" in host or "twitter.com" in host) else "Bluesky"
                            raise APIError(
                                "social_link_requires_verification",
                                f"To add a {prov_hint} profile link ({cleaned_url}), confirm account ownership first in Proofile Studio → Connected Social Accounts.",
                                status=400,
                            )
                    clean_links.append(cleaned_url)

            now = utc_iso()
            con.execute(
                """
                INSERT INTO creator_profile_revisions (
                    creator_id_hex, verified_handle, display_name, official_links_json, verification_method, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (cid, creator["verified_handle"], display_name, json.dumps(clean_links), creator["verification_method"], now),
            )
            con.execute(
                "UPDATE creators SET display_name = ?, official_links_json = ? WHERE creator_id_hex = ?",
                (display_name, json.dumps(clean_links), cid),
            )
            updated_creator = con.execute("SELECT * FROM creators WHERE creator_id_hex = ?", (cid,)).fetchone()
            # Refresh CreatorBindingV1 for ALL active devices so sibling iPhones don't drift on stale profile metadata!
            binding = self._issue_fresh_binding_locked(con, updated_creator, dev)
            for other_dev in con.execute(
                "SELECT * FROM devices WHERE creator_id_hex = ? AND status = 'active' AND device_key_id_hex != ?",
                (cid, dev["device_key_id_hex"]),
            ).fetchall():
                self._issue_fresh_binding_locked(con, updated_creator, other_dev)
            self._log_security_event(
                con, cid, "profile_updated", actor_device_key_id_hex=dev["device_key_id_hex"],
                details={"display_name": display_name, "link_count": len(clean_links)},
            )
            con.execute("COMMIT")
            return {
                "creator_id_hex": cid,
                "verified_handle": updated_creator["verified_handle"],
                "display_name": display_name,
                "official_links": clean_links,
                **binding,
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def account_renew_binding(self, action_cose_hex: str) -> dict:
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            _, dev, creator = self._verify_device_action(con, action_cose_hex, "renew_binding")
            binding = self._issue_fresh_binding_locked(con, creator, dev)
            self._log_security_event(
                con, creator["creator_id_hex"], "binding_renewed",
                actor_device_key_id_hex=dev["device_key_id_hex"],
                details={"binding_id": binding["binding_id"], "revision": binding["binding_revision"]},
            )
            con.execute("COMMIT")
            return {
                "creator_id_hex": creator["creator_id_hex"],
                "verified_handle": creator["verified_handle"],
                **binding,
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def account_issue_pair_invite(self, action_cose_hex: str) -> dict:
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            payload, dev, creator = self._verify_device_action(con, action_cose_hex, "pair_device_invite")
            ttl = min(max(int(payload.get("ttl_seconds", 900)), 120), 1800)
            raw_code = f"PC-{os.urandom(12).hex()}"
            code_hash = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
            now_iso = utc_iso()
            exp = time.time() + ttl
            con.execute(
                """
                INSERT INTO creator_invites (invite_code_hash_hex, creator_id_hex, expires_at, consumed, created_at)
                VALUES (?, ?, ?, 0, ?)
                """,
                (code_hash, creator["creator_id_hex"], exp, now_iso),
            )
            self._log_security_event(
                con, creator["creator_id_hex"], "device_pair_invite_issued",
                actor_device_key_id_hex=dev["device_key_id_hex"],
                details={"ttl_seconds": ttl},
            )
            con.execute("COMMIT")
            return {"invite_code": raw_code, "creator_id_hex": creator["creator_id_hex"], "expires_in_seconds": ttl}
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def account_set_device_status(self, action_cose_hex: str) -> dict:
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            payload, dev, creator = self._verify_device_action(con, action_cose_hex, "set_device_status")
            target_kid = payload.get("target_device_key_id")
            if not isinstance(target_kid, bytes) or len(target_kid) != 16:
                raise APIError("invalid_target", "Missing 16-byte target_device_key_id", status=400)
            target_hex = target_kid.hex()
            new_status = str(payload.get("new_status", "")).strip()
            if new_status not in {"retired", "lost", "suspended", "compromised"}:
                raise APIError("invalid_status", f"Unsupported target status: {new_status!r}", status=400)
            reason = str(payload.get("reason", ""))[:160]
            comp_from = payload.get("suspected_compromise_from")
            comp_from_str = str(comp_from) if isinstance(comp_from, str) and comp_from.strip() else None

            target = con.execute(
                "SELECT device_key_id_hex, status, suspected_compromise_from FROM devices WHERE device_key_id_hex = ? AND creator_id_hex = ?",
                (target_hex, creator["creator_id_hex"]),
            ).fetchone()
            if not target:
                raise APIError("device_not_found", "Target device does not belong to this creator", status=404)

            # H10.3 Last-device lockout guard: refuse retiring/suspending the creator's ONLY active device
            # unless at least one active offline recovery key is registered!
            if target["status"] == "active" and new_status in {"retired", "suspended"}:
                other_active = int(
                    con.execute(
                        "SELECT COUNT(*) FROM devices WHERE creator_id_hex = ? AND status = 'active' AND device_key_id_hex != ?",
                        (creator["creator_id_hex"], target_hex),
                    ).fetchone()[0]
                )
                rk_active = int(
                    con.execute(
                        "SELECT COUNT(*) FROM creator_recovery_keys WHERE creator_id_hex = ? AND status = 'active'",
                        (creator["creator_id_hex"],),
                    ).fetchone()[0]
                )
                if other_active == 0 and rk_active == 0:
                    raise APIError(
                        "last_device_lockout_blocked",
                        "Cannot retire or suspend your only active device without an active Offline Recovery Kit or second enrolled device.",
                        status=409,
                    )

            # Compromise history is strictly terminal — never downgrade `compromised` to `retired`, `lost`, or `suspended`!
            if target["status"] == "compromised" and new_status != "compromised":
                raise APIError(
                    "compromise_history_immutable",
                    "A compromised device cannot be reclassified to another status; its compromise history must remain permanently visible.",
                    status=409,
                )

            now = utc_iso()
            con.execute(
                """
                UPDATE devices
                SET status = ?, status_updated_at = ?, status_reason = ?,
                    status_effective_at = ?, status_recorded_at = ?,
                    suspected_compromise_from = COALESCE(?, suspected_compromise_from)
                WHERE device_key_id_hex = ?
                """,
                (new_status, now, reason, now, now, comp_from_str, target_hex),
            )
            # Permanently revoke App Attest credential, active Studio sessions, & pending pairing invites (Red-Team B P0-1 + P2-4)!
            if new_status in {"retired", "lost", "compromised", "suspended"}:
                con.execute(
                    "UPDATE studio_sessions SET revoked = 1 WHERE device_key_id_hex = ? AND revoked = 0",
                    (target_hex,),
                )
            if new_status in {"retired", "lost", "compromised"}:
                con.execute(
                    "UPDATE app_attest_credentials SET status = 'revoked' WHERE device_key_id_hex = ?",
                    (target_hex,),
                )
            if new_status in {"lost", "compromised"}:
                con.execute(
                    "UPDATE creator_invites SET consumed = 1 WHERE creator_id_hex = ? AND consumed = 0",
                    (creator["creator_id_hex"],),
                )
            self._log_security_event(
                con, creator["creator_id_hex"], f"device_marked_{new_status}",
                actor_device_key_id_hex=dev["device_key_id_hex"],
                target_device_key_id_hex=target_hex,
                details={"reason": reason, "suspected_compromise_from": comp_from_str},
            )
            con.execute("COMMIT")
            return {
                "target_device_key_id_hex": target_hex,
                "status": new_status,
                "status_effective_at": now,
                "status_recorded_at": now,
                "suspected_compromise_from": comp_from_str,
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def account_register_recovery_key(self, action_cose_hex: str) -> dict:
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            payload, dev, creator = self._verify_device_action(con, action_cose_hex, "register_recovery_key")
            pub_sec1 = payload.get("recovery_pubkey_sec1")
            if not isinstance(pub_sec1, bytes) or len(pub_sec1) != 65:
                raise APIError("invalid_recovery_key", "Expected 65-byte uncompressed P-256 SEC1 recovery public key", status=400)
            sec1_to_pubkey(pub_sec1)
            rk_id_hex = hashlib.sha256(pub_sec1).digest()[:16].hex()
            label = str(payload.get("label", "Offline Recovery Kit")).strip()[:64] or "Offline Recovery Kit"
            now = utc_iso()
            existing_rk = con.execute(
                "SELECT creator_id_hex, status, label, created_at FROM creator_recovery_keys WHERE recovery_key_id_hex = ?",
                (rk_id_hex,),
            ).fetchone()
            if existing_rk is not None:
                if existing_rk["creator_id_hex"] != creator["creator_id_hex"] or existing_rk["status"] != "active":
                    raise APIError(
                        "recovery_key_already_used",
                        "This Offline Recovery Key was already rotated or belongs to another account. Generate a fresh Recovery Kit.",
                        status=409,
                    )
                con.execute("COMMIT")
                return {
                    "recovery_key_id_hex": rk_id_hex,
                    "label": existing_rk["label"],
                    "created_at": existing_rk["created_at"],
                    "idempotent_replay": True,
                }
            con.execute(
                """
                INSERT INTO creator_recovery_keys (
                    recovery_key_id_hex, creator_id_hex, recovery_pubkey_sec1, label, status, created_at
                ) VALUES (?, ?, ?, ?, 'active', ?)
                """,
                (rk_id_hex, creator["creator_id_hex"], pub_sec1, label, now),
            )
            self._log_security_event(
                con, creator["creator_id_hex"], "recovery_key_registered",
                actor_device_key_id_hex=dev["device_key_id_hex"],
                details={"recovery_key_id_hex": rk_id_hex, "label": label},
            )
            con.execute("COMMIT")
            return {"recovery_key_id_hex": rk_id_hex, "label": label, "created_at": now}
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def account_revoke_recovery_key(self, action_cose_hex: str) -> dict:
        """Red-Team B P0-1: Revoke a registered Offline Recovery Kit (e.g. if a stolen phone registered one)."""
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            payload, dev, creator = self._verify_device_action(con, action_cose_hex, "revoke_recovery_key")
            rk_id_hex = str(payload.get("recovery_key_id_hex") or "").strip().lower()
            if not re.match(r"^[0-9a-f]{32}$", rk_id_hex):
                raise APIError("invalid_recovery_key", "Expected 32-hex recovery_key_id_hex", status=400)
            now = utc_iso()
            cur = con.execute(
                """
                UPDATE creator_recovery_keys
                SET status = 'revoked', revoked_at = ?
                WHERE recovery_key_id_hex = ? AND creator_id_hex = ? AND status = 'active'
                """,
                (now, rk_id_hex, creator["creator_id_hex"]),
            )
            if cur.rowcount != 1:
                raise APIError("recovery_key_not_found", "Active recovery key not found for this account", status=404)
            self._log_security_event(
                con, creator["creator_id_hex"], "recovery_key_revoked",
                actor_device_key_id_hex=dev["device_key_id_hex"],
                details={"recovery_key_id_hex": rk_id_hex},
            )
            con.execute("COMMIT")
            return {"recovery_key_id_hex": rk_id_hex, "status": "revoked", "revoked_at": now}
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def account_delete_permanently(self, action_cose_hex: str) -> dict:
        """
        H59 Apple App Store Guideline 5.1.1(v) — Permanent In-App Proofile Deletion.
        - Authenticates active Secure Enclave device key + single-use challenge + explicit confirm_handle.
        - Atomically scrubs all personal account records (handle, display name, links, social identities,
          profile revisions, sessions, invites, recovery keys, stored receipt/binding blobs) and revokes
          all enrolled devices & App Attest credentials.
        - Preserves anonymous 32-byte `merkle_leaves` commitments so RFC 6962 log consistency & Bitcoin OTS
          checkpoints remain mathematically intact.
        """
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            payload, dev, creator = self._verify_device_action(con, action_cose_hex, "delete_account")
            cid = creator["creator_id_hex"]
            expected_handle = str(creator["verified_handle"] or "").strip()
            confirm_handle = str(payload.get("confirm_handle") or "").strip()
            if not confirm_handle or confirm_handle.lower() != expected_handle.lower():
                raise APIError(
                    "handle_confirmation_mismatch",
                    "Account deletion requires confirming your exact Proofile handle.",
                    status=400,
                )

            now = utc_iso()
            tombstone_handle = f"@deleted-{cid[:12]}"

            # 1. Revoke all devices (preserving prior terminal 'compromised' status so deletion never improves historical trust!),
            # App Attest credentials, sessions, enrollment_transactions, and invites (Pass #3 P1-2 + P2)
            con.execute(
                """
                DELETE FROM enrollment_transactions
                WHERE device_key_id_hex IN (SELECT device_key_id_hex FROM devices WHERE creator_id_hex = ?)
                """,
                (cid,),
            )
            con.execute(
                """
                UPDATE devices
                SET status = CASE WHEN status = 'compromised' THEN 'compromised' ELSE 'revoked' END,
                    device_label = 'Deleted device',
                    status_updated_at = ?,
                    status_effective_at = COALESCE(status_effective_at, ?),
                    status_recorded_at = ?,
                    status_reason = CASE WHEN status = 'compromised' THEN status_reason ELSE 'account_deleted' END
                WHERE creator_id_hex = ?
                """,
                (now, now, now, cid),
            )
            con.execute(
                """
                UPDATE app_attest_credentials SET status = 'revoked'
                WHERE device_key_id_hex IN (SELECT device_key_id_hex FROM devices WHERE creator_id_hex = ?)
                """,
                (cid,),
            )
            con.execute("DELETE FROM studio_sessions WHERE creator_id_hex = ?", (cid,))
            con.execute("DELETE FROM studio_login_sessions WHERE creator_id_hex = ?", (cid,))
            con.execute("DELETE FROM creator_invites WHERE creator_id_hex = ?", (cid,))

            # 2. Delete all mutable personal/social/recovery metadata
            con.execute("DELETE FROM creator_profile_revisions WHERE creator_id_hex = ?", (cid,))
            con.execute("DELETE FROM creator_social_identities WHERE creator_id_hex = ?", (cid,))
            con.execute("DELETE FROM studio_social_link_challenges WHERE creator_id_hex = ?", (cid,))
            con.execute("DELETE FROM creator_recovery_keys WHERE creator_id_hex = ?", (cid,))
            con.execute("DELETE FROM recovery_transactions WHERE creator_id_hex = ?", (cid,))
            con.execute("DELETE FROM used_social_posts WHERE creator_id_hex = ?", (cid,))
            con.execute("DELETE FROM social_onboarding_challenges WHERE created_creator_id_hex = ?", (cid,))
            con.execute("DELETE FROM domain_onboarding_challenges WHERE lower(verified_handle) = lower(?)", (expected_handle,))
            con.execute("DELETE FROM native_signup_challenges WHERE lower(requested_handle) = lower(?)", (expected_handle,))
            con.execute("DELETE FROM security_events WHERE creator_id_hex = ?", (cid,))

            # 3. Scrub personal receipt & binding blobs while keeping lookup_id_hex + merkle_leaves FK intact
            con.execute(
                """
                UPDATE receipts
                SET receipt_cose = X'', acceptance_cose = X''
                WHERE device_key_id_hex IN (SELECT device_key_id_hex FROM devices WHERE creator_id_hex = ?)
                """,
                (cid,),
            )
            con.execute(
                "UPDATE creator_bindings SET signed_binding_cose = X'' WHERE creator_id_hex = ?",
                (cid,),
            )

            # 4. Tombstone creators row (zero handle/display_name/links/domain retained)
            con.execute(
                """
                UPDATE creators
                SET status = 'deleted',
                    lifecycle_state = 'deleted',
                    verified_handle = ?,
                    display_name = '',
                    official_links_json = '[]',
                    public_profile_enabled = 0,
                    public_profile_indexable = 0,
                    verified_domain = NULL,
                    deleted_at = ?
                WHERE creator_id_hex = ?
                """,
                (tombstone_handle, now, cid),
            )
            self._log_security_event(
                con,
                cid,
                "account_deleted",
                actor_device_key_id_hex=dev["device_key_id_hex"],
                details={"deleted_at": now},
            )
            con.execute("COMMIT")
            return {
                "deleted": True,
                "creator_id_hex": cid,
                "deleted_at": now,
                "note": "Your Proofile, connected accounts, devices, recovery kits, and online verification records have been permanently removed. Anonymous Merkle log commitments remain intact for public log consistency, and previously exported files with embedded Passports remain verifiable by their holders.",
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def account_recover_with_key(self, recovery_cose_hex: str) -> dict:
        """
        Lost/Stolen Phone Account Recovery via registered Offline P-256 Recovery Key!
        - Zero old phone required; domain ownership alone NEVER grants recovery.
        - Atomically suspends/marks lost devices (`lost`/`compromised`), invalidates pending invites,
          and issues a fresh single-use replacement enrollment invite for the new iPhone.
        """
        cose_bytes = bytes.fromhex(recovery_cose_hex)
        tag = cbor2.loads(cose_bytes)
        if not isinstance(tag, cbor2.CBORTag) or tag.tag != 18:
            raise APIError("invalid_recovery_signature", "Expected COSE_Sign1 tag 18", status=400)
        prot = cbor2.loads(tag.value[0])
        rk_id = prot.get(4)
        if not isinstance(rk_id, bytes) or len(rk_id) != 16:
            raise APIError("invalid_recovery_signature", "Missing 16-byte recovery key kid", status=400)
        rk_hex = rk_id.hex()

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            rk_row = con.execute(
                "SELECT * FROM creator_recovery_keys WHERE recovery_key_id_hex = ?",
                (rk_hex,),
            ).fetchone()
            if not rk_row or rk_row["status"] not in ("active", "rotated"):
                raise APIError("recovery_key_invalid", "Unknown or inactive recovery key", status=403)
            creator = con.execute(
                "SELECT * FROM creators WHERE creator_id_hex = ? AND status = 'active'",
                (rk_row["creator_id_hex"],),
            ).fetchone()
            if not creator:
                raise APIError("creator_not_active", "Creator account is not active", status=403)

            pub = sec1_to_pubkey(bytes(rk_row["recovery_pubkey_sec1"]))
            payload_bytes, verified_kid = cose_verify1_es256(cose_bytes, pub)
            if verified_kid != rk_id:
                raise APIError("invalid_recovery_signature", "Recovery key kid mismatch", status=403)
            payload = cbor2.loads(payload_bytes)
            if not isinstance(payload, dict) or payload.get("v") != 1 or payload.get("type") != "creator_recovery_action_v1":
                raise APIError("invalid_recovery_payload", "Invalid recovery action schema", status=400)
            if payload.get("action") != "recover_lost_device":
                raise APIError("invalid_recovery_payload", "Unsupported recovery action", status=400)

            handle_claim = str(payload.get("verified_handle", "")).strip()
            if handle_claim:
                if handle_claim.startswith("@@"):
                    raise APIError("recovery_handle_mismatch", "Enter a single '@' before your handle", status=400)
                if not handle_claim.startswith("@"):
                    handle_claim = "@" + handle_claim
                if handle_claim.lower() != creator["verified_handle"].lower():
                    raise APIError("recovery_handle_mismatch", "Handle does not match registered recovery key", status=403)

            ch = payload.get("challenge_id")
            if not isinstance(ch, bytes) or len(ch) != 16:
                raise APIError("challenge_unknown", "Missing 16-byte challenge_id", status=400)
            ch_hex = ch.hex()

            # H10.3 / H11.3 / Red-Team P0-4 Resumable lost-response recovery:
            # Allow idempotent recovery ONLY if the creator still has ZERO active devices and within 24h of recovery,
            # and keep plaintext invites in memory only (never persisted to SQLite)!
            prior_rec = con.execute(
                "SELECT creator_id_hex, recovery_key_id_hex, response_json, created_at FROM recovery_transactions WHERE challenge_hex = ?",
                (ch_hex,),
            ).fetchone()
            if prior_rec is not None:
                if prior_rec["recovery_key_id_hex"] != rk_hex:
                    raise APIError("challenge_replayed", "Recovery challenge already consumed", status=409)
                active_dev_cnt = int(
                    con.execute(
                        "SELECT COUNT(*) FROM devices WHERE creator_id_hex = ? AND status = 'active'",
                        (prior_rec["creator_id_hex"],),
                    ).fetchone()[0]
                )
                if active_dev_cnt > 0:
                    raise APIError(
                        "recovery_already_completed",
                        "This account already has an active enrolled device; historical recovery transactions cannot mint new invites.",
                        status=409,
                    )
                try:
                    rec_created_ts = datetime.fromisoformat(str(prior_rec["created_at"]).replace("Z", "+00:00")).timestamp()
                except ValueError:
                    rec_created_ts = 0.0
                now_ts = time.time()
                if now_ts - rec_created_ts > 86400.0:
                    raise APIError("recovery_window_expired", "Recovery resumption window (24h) has expired.", status=410)
                out = json.loads(prior_rec["response_json"])
                prev_hash = str(out.get("invite_code_hash_hex") or "")
                legacy_plain = str(out.get("replacement_invite_code") or "")
                if not prev_hash and legacy_plain:
                    prev_hash = hashlib.sha256(legacy_plain.encode("utf-8")).hexdigest()
                inv_row = (
                    con.execute(
                        "SELECT consumed, expires_at FROM creator_invites WHERE invite_code_hash_hex = ?",
                        (prev_hash,),
                    ).fetchone()
                    if prev_hash
                    else None
                )
                rec_cache_key = f"rec:{ch_hex}"
                cached_code = self._get_ephemeral_invite(rec_cache_key) or (legacy_plain or None)
                if inv_row is not None and int(inv_row["consumed"]) == 0 and float(inv_row["expires_at"]) > now_ts and cached_code:
                    out["replacement_invite_code"] = cached_code
                    out["expires_in_seconds"] = max(1, int(float(inv_row["expires_at"]) - now_ts))
                elif inv_row is not None and int(inv_row["consumed"]) == 0:
                    # Safe expiry/restart refresh while zero active devices exist: reissue a fresh 30m invite!
                    con.execute(
                        "UPDATE creator_invites SET consumed = 1 WHERE invite_code_hash_hex = ?",
                        (prev_hash,),
                    )
                    fresh_code = f"PC-{os.urandom(12).hex()}"
                    fresh_hash = hashlib.sha256(fresh_code.encode("utf-8")).hexdigest()
                    ttl = 1800
                    exp_ts = now_ts + ttl
                    now_iso = utc_iso()
                    con.execute(
                        """
                        INSERT INTO creator_invites (invite_code_hash_hex, creator_id_hex, expires_at, consumed, created_at)
                        VALUES (?, ?, ?, 0, ?)
                        """,
                        (fresh_hash, prior_rec["creator_id_hex"], exp_ts, now_iso),
                    )
                    stored_meta = dict(out)
                    stored_meta.pop("replacement_invite_code", None)
                    stored_meta["invite_code_hash_hex"] = fresh_hash
                    stored_meta["expires_in_seconds"] = ttl
                    stored_meta["invite_refreshed"] = True
                    con.execute(
                        "UPDATE recovery_transactions SET response_json = ? WHERE challenge_hex = ?",
                        (json.dumps(stored_meta), ch_hex),
                    )
                    self._cache_ephemeral_invite(rec_cache_key, fresh_code, exp_ts)
                    out = dict(stored_meta)
                    out["replacement_invite_code"] = fresh_code
                    self._log_security_event(
                        con,
                        prior_rec["creator_id_hex"],
                        "account_recovery_invite_refreshed",
                        details={"challenge_hex": ch_hex, "recovery_key_id_hex": rk_hex},
                    )
                con.execute("COMMIT")
                out["idempotent_replay"] = True
                return out

            # Fresh recovery strictly requires an `active` (unrotated) recovery key!
            if rk_row["status"] != "active":
                raise APIError("recovery_key_invalid", "Unknown or inactive recovery key", status=403)

            cur = con.execute(
                "UPDATE challenges SET consumed = 1 WHERE challenge_hex = ? AND consumed = 0 AND expires_at > ?",
                (ch_hex, time.time()),
            )
            if cur.rowcount != 1:
                raise APIError("challenge_invalid", "Recovery challenge unknown, expired, or already used", status=400, retryable=True)

            lost_status = str(payload.get("lost_device_status", "lost")).strip()
            if lost_status not in {"lost", "compromised", "retired"}:
                raise APIError("invalid_status", "lost_device_status must be lost, compromised, or retired", status=400)
            comp_from = payload.get("suspected_compromise_from")
            comp_from_str = str(comp_from) if isinstance(comp_from, str) and comp_from.strip() else None

            now = utc_iso()
            cid = creator["creator_id_hex"]
            active_devs = [
                r["device_key_id_hex"]
                for r in con.execute(
                    "SELECT device_key_id_hex FROM devices WHERE creator_id_hex = ? AND status = 'active'",
                    (cid,),
                ).fetchall()
            ]
            for dkid in active_devs:
                con.execute(
                    """
                    UPDATE devices
                    SET status = ?, status_updated_at = ?, status_reason = 'account_recovery',
                        status_effective_at = ?, status_recorded_at = ?,
                        suspected_compromise_from = COALESCE(?, suspected_compromise_from)
                    WHERE device_key_id_hex = ?
                    """,
                    (lost_status, now, now, now, comp_from_str, dkid),
                )
                con.execute(
                    "UPDATE app_attest_credentials SET status = 'revoked' WHERE device_key_id_hex = ?",
                    (dkid,),
                )
                con.execute(
                    "UPDATE studio_sessions SET revoked = 1 WHERE device_key_id_hex = ? AND revoked = 0",
                    (dkid,),
                )

            con.execute("UPDATE creator_invites SET consumed = 1 WHERE creator_id_hex = ? AND consumed = 0", (cid,))
            con.execute("DELETE FROM recovery_transactions WHERE creator_id_hex = ?", (cid,))

            # Rotate/consume the used recovery key so it cannot be replayed indefinitely; creator registers a fresh kit!
            con.execute(
                "UPDATE creator_recovery_keys SET status = 'rotated', revoked_at = ? WHERE recovery_key_id_hex = ?",
                (now, rk_hex),
            )

            raw_code = f"PC-{os.urandom(12).hex()}"
            code_hash = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
            ttl = 1800
            exp_ts = time.time() + ttl
            con.execute(
                """
                INSERT INTO creator_invites (invite_code_hash_hex, creator_id_hex, expires_at, consumed, created_at)
                VALUES (?, ?, ?, 0, ?)
                """,
                (code_hash, cid, exp_ts, now),
            )
            stored_payload = {
                "creator_id_hex": cid,
                "verified_handle": creator["verified_handle"],
                "revoked_device_key_ids": active_devs,
                "lost_device_status": lost_status,
                "invite_code_hash_hex": code_hash,
                "recovery_key_rotated": True,
                "expires_in_seconds": ttl,
                "idempotent_replay": False,
            }
            con.execute(
                """
                INSERT INTO recovery_transactions (challenge_hex, creator_id_hex, recovery_key_id_hex, response_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (ch_hex, cid, rk_hex, json.dumps(stored_payload), now),
            )
            self._log_security_event(
                con, cid, "account_recovered_via_recovery_key",
                details={"revoked_devices": active_devs, "lost_device_status": lost_status, "recovery_key_id_hex": rk_hex},
            )
            con.execute("COMMIT")
            self._cache_ephemeral_invite(f"rec:{ch_hex}", raw_code, exp_ts)
            resp_payload = dict(stored_payload)
            resp_payload["replacement_invite_code"] = raw_code
            return resp_payload
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def _is_reclaimable_self_service_draft_locked(self, con: sqlite3.Connection, creator_id_hex: str, now_ts: float) -> bool:
        """
        Read-only eligibility predicate shared identically by handle-check, start, and complete (H41.4 P0-1).
        ONLY genuine self-service onboarding drafts still in `pending_enrollment` with ZERO devices
        and ALL invitations expired are eligible for reclamation. Admin-provisioned (`reserved`),
        previously activated (`active`), and historical (`legacy`) accounts are ALWAYS protected!
        """
        crow = con.execute(
            "SELECT status, provisioning_origin, lifecycle_state FROM creators WHERE creator_id_hex = ?",
            (creator_id_hex,),
        ).fetchone()
        if not crow:
            return False
        if crow["status"] != "active":
            return False
        if crow["provisioning_origin"] != "self_service" or crow["lifecycle_state"] != "pending_enrollment":
            return False
        dev_cnt = int(con.execute("SELECT COUNT(*) FROM devices WHERE creator_id_hex = ?", (creator_id_hex,)).fetchone()[0])
        if dev_cnt > 0:
            return False
        inv_stats = con.execute(
            "SELECT COUNT(*) AS cnt, COALESCE(MAX(expires_at), 0) AS max_exp FROM creator_invites WHERE creator_id_hex = ?",
            (creator_id_hex,),
        ).fetchone()
        return int(inv_stats["cnt"]) > 0 and float(inv_stats["max_exp"]) <= now_ts

    def _reclaim_abandoned_zero_device_creator_locked(self, con: sqlite3.Connection, creator_id_hex: str, now_ts: float) -> bool:
        """
        Authenticated draft reclamation (H41.4 P0-1):
        Invoked ONLY inside an authenticated completion transaction (`complete_dns_onboarding` /
        `complete_social_onboarding`), NEVER during unauthenticated `start_*` or `handle-check`.
        Soft-retires the abandoned self-service draft while preserving 100% of `security_events` audit history!
        """
        if not self._is_reclaimable_self_service_draft_locked(con, creator_id_hex, now_ts):
            return False
        crow = con.execute(
            "SELECT verified_handle, verified_domain FROM creators WHERE creator_id_hex = ?",
            (creator_id_hex,),
        ).fetchone()
        old_handle = crow["verified_handle"] if crow else ""
        old_domain = crow["verified_domain"] if crow else None
        retired_handle = f"@reclaimed_{creator_id_hex[:12]}"
        con.execute("DELETE FROM creator_invites WHERE creator_id_hex = ?", (creator_id_hex,))
        con.execute("DELETE FROM creator_social_identities WHERE creator_id_hex = ?", (creator_id_hex,))
        con.execute(
            "UPDATE social_onboarding_challenges SET cancelled = 1 WHERE created_creator_id_hex = ?",
            (creator_id_hex,),
        )
        con.execute(
            """
            UPDATE creators
            SET status = 'reclaimed',
                lifecycle_state = 'reclaimed',
                verified_handle = ?,
                verified_domain = NULL,
                public_profile_enabled = 0,
                public_profile_indexable = 0
            WHERE creator_id_hex = ?
            """,
            (retired_handle, creator_id_hex),
        )
        self._log_security_event(
            con,
            creator_id_hex,
            "abandoned_draft_reclaimed",
            details={"released_handle": old_handle, "released_domain": old_domain},
        )
        return True

    def _suggest_available_handles_locked(self, con: sqlite3.Connection, requested_handle: str, provider: str = "") -> list[str]:
        base = requested_handle.lstrip("@").strip()
        base_clean = re.sub(r"[^A-Za-z0-9_-]+", "", base.split(".")[0]) or "creator"
        suffixes = [f".{provider}" if provider in ("x", "bluesky") else ".photos", ".photos", ".studio", ".cam", "_official"]
        suggestions: list[str] = []
        seen: set[str] = {requested_handle.lower()}
        now_ts = time.time()
        for sfx in suffixes:
            cand = f"@{base_clean[: max(2, 32 - len(sfx))]}{sfx}"
            if cand.lower() in seen or not HANDLE_RE.match(cand):
                continue
            seen.add(cand.lower())
            row = con.execute("SELECT creator_id_hex FROM creators WHERE lower(verified_handle) = lower(?)", (cand,)).fetchone()
            if not row or self._is_reclaimable_self_service_draft_locked(con, row["creator_id_hex"], now_ts):
                suggestions.append(cand)
            if len(suggestions) >= 3:
                break
        return suggestions

    @staticmethod
    def _normalize_proofcam_handle(raw_handle: str) -> str:
        s = (raw_handle or "").strip()
        if not s or s.startswith("@@"):
            raise APIError("invalid_handle", "Handles must be 2–32 letters, numbers, '.', '_', or '-'.", status=400)
        if not s.startswith("@"):
            s = "@" + s
        if not HANDLE_RE.match(s):
            raise APIError("invalid_handle", "Handles must be 2–32 letters, numbers, '.', '_', or '-'.", status=400)
        bare = s[1:].lower()
        if bare in RESERVED_PROOFCAM_HANDLES or bare.startswith(("deleted-", "reclaimed_")):
            raise APIError("handle_reserved", f"{s} is a reserved handle on ProofCam. Choose a different handle.", status=409)
        return s

    def start_native_signup(self, handle: str, display_name: str = "") -> dict:
        """
        H46 Tier-0 Native Hardware-Attested Account Creation ($0 external API cost):
        Issues a short-lived 5-minute single-use `PC-NAT-...` code without creating any `creators` row
        until Apple App Attest + Secure Enclave hardware enrollment succeeds atomically!
        """
        norm_handle = self._normalize_proofcam_handle(handle)
        dname = (display_name or "").strip() or norm_handle
        if len(dname) > 80:
            raise APIError("invalid_display_name", "Display name must be 1–80 characters", status=400)

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            now_ts = time.time()
            con.execute("DELETE FROM native_signup_challenges WHERE expires_at < ?", (now_ts - 600,))
            existing = con.execute(
                "SELECT creator_id_hex FROM creators WHERE lower(verified_handle) = lower(?)",
                (norm_handle,),
            ).fetchone()
            if existing and not self._is_reclaimable_self_service_draft_locked(con, existing["creator_id_hex"], now_ts):
                sugg = self._suggest_available_handles_locked(con, norm_handle)
                sugg_hint = f" Try {', '.join(sugg)} instead." if sugg else ""
                raise APIError(
                    "handle_already_registered",
                    f"{norm_handle} is already claimed on ProofCam.{sugg_hint}",
                    status=409,
                )
            raw_code = f"PC-{os.urandom(12).hex()}"
            code_hash = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
            ttl = 300
            con.execute(
                """
                INSERT INTO native_signup_challenges (
                    signup_code_hash_hex, requested_handle, display_name, expires_at, consumed, created_at
                ) VALUES (?, ?, ?, ?, 0, ?)
                """,
                (code_hash, norm_handle, dname, now_ts + ttl, utc_iso()),
            )
            con.execute("COMMIT")
            return {
                "signup_code": raw_code,
                "normalized_handle": norm_handle,
                "display_name": dname,
                "expires_in_seconds": ttl,
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def _paid_provider_limits(self, provider: str) -> tuple[int, int, int, int] | None:
        """Return `(max_daily_calls, daily_budget_cents, monthly_budget_cents, est_cents_per_call)` for paid providers."""
        if provider != "x":
            return None
        try:
            max_daily = max(0, int(os.environ.get("PROOFCAM_X_MAX_DAILY_LOOKUPS", "200")))
            daily_cents = max(0, int(os.environ.get("PROOFCAM_X_DAILY_BUDGET_CENTS", "300")))
            monthly_cents = max(0, int(os.environ.get("PROOFCAM_X_MONTHLY_BUDGET_CENTS", "5000")))
            est_cents = max(1, int(os.environ.get("PROOFCAM_X_EST_COST_CENTS_PER_CALL", "2")))
        except ValueError:
            # Fail closed on misconfigured operator budget env vars!
            return (0, 0, 0, 2)
        return (max_daily, daily_cents, monthly_cents, est_cents)

    def _check_paid_provider_budget_available(self, provider: str) -> tuple[bool, str | None]:
        limits = self._paid_provider_limits(provider)
        if limits is None:
            return True, None
        max_daily, daily_cents, monthly_cents, est_cents = limits
        if max_daily <= 0 or daily_cents <= 0 or monthly_cents <= 0:
            return False, "X verification is temporarily paused by operator budget limits. Use Bluesky, Website DNS, or native in-app signup instead."
        now_dt = datetime.now(timezone.utc)
        day_key = f"day:{now_dt.strftime('%Y-%m-%d')}"
        month_key = f"month:{now_dt.strftime('%Y-%m')}"
        con = self._connect()
        try:
            day_row = con.execute(
                "SELECT call_count, estimated_cents FROM provider_spend_ledger WHERE provider = ? AND period_key = ?",
                (provider, day_key),
            ).fetchone()
            month_row = con.execute(
                "SELECT call_count, estimated_cents FROM provider_spend_ledger WHERE provider = ? AND period_key = ?",
                (provider, month_key),
            ).fetchone()
            d_calls = int(day_row["call_count"]) if day_row else 0
            d_cents = int(day_row["estimated_cents"]) if day_row else 0
            m_cents = int(month_row["estimated_cents"]) if month_row else 0
            if (d_calls + 1) > max_daily or (d_cents + est_cents) > daily_cents or (m_cents + est_cents) > monthly_cents:
                return False, "X verification has reached today's safety cap. Continue with Bluesky, Website DNS, or create a native account inside the ProofCam iPhone app."
            return True, None
        finally:
            con.close()

    def _reserve_paid_provider_budget(self, provider: str) -> None:
        """H46 Durable SQLite pre-call financial circuit breaker — prevents runaway API bills even under spam!"""
        limits = self._paid_provider_limits(provider)
        if limits is None:
            return
        max_daily, daily_cents, monthly_cents, est_cents = limits
        now_dt = datetime.now(timezone.utc)
        now_iso = utc_iso(now_dt)
        day_key = f"day:{now_dt.strftime('%Y-%m-%d')}"
        month_key = f"month:{now_dt.strftime('%Y-%m')}"
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            if max_daily <= 0 or daily_cents <= 0 or monthly_cents <= 0:
                raise APIError(
                    f"{provider}_budget_paused",
                    "X verification is temporarily paused by operator budget limits. Use Bluesky, Website DNS, or native in-app signup instead.",
                    status=503,
                    retryable=False,
                )
            day_row = con.execute(
                "SELECT call_count, estimated_cents FROM provider_spend_ledger WHERE provider = ? AND period_key = ?",
                (provider, day_key),
            ).fetchone()
            month_row = con.execute(
                "SELECT call_count, estimated_cents FROM provider_spend_ledger WHERE provider = ? AND period_key = ?",
                (provider, month_key),
            ).fetchone()
            d_calls = int(day_row["call_count"]) if day_row else 0
            d_cents = int(day_row["estimated_cents"]) if day_row else 0
            m_cents = int(month_row["estimated_cents"]) if month_row else 0
            if (d_calls + 1) > max_daily or (d_cents + est_cents) > daily_cents or (m_cents + est_cents) > monthly_cents:
                raise APIError(
                    f"{provider}_budget_exceeded",
                    "X verification has reached its safety cap for this period. Continue with Bluesky, Website DNS, or create a native account inside the ProofCam iPhone app.",
                    status=503,
                    retryable=True,
                )
            con.execute(
                """
                INSERT INTO provider_spend_ledger (provider, period_key, call_count, estimated_cents, updated_at)
                VALUES (?, ?, 1, ?, ?)
                ON CONFLICT(provider, period_key) DO UPDATE SET
                    call_count = call_count + 1,
                    estimated_cents = estimated_cents + excluded.estimated_cents,
                    updated_at = excluded.updated_at
                """,
                (provider, day_key, est_cents, now_iso),
            )
            con.execute(
                """
                INSERT INTO provider_spend_ledger (provider, period_key, call_count, estimated_cents, updated_at)
                VALUES (?, ?, 1, ?, ?)
                ON CONFLICT(provider, period_key) DO UPDATE SET
                    call_count = call_count + 1,
                    estimated_cents = estimated_cents + excluded.estimated_cents,
                    updated_at = excluded.updated_at
                """,
                (provider, month_key, est_cents, now_iso),
            )
            con.execute("COMMIT")
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def check_handle_availability(self, raw_handle: str, provider: str = "") -> dict:
        handle = (raw_handle or "").strip()
        if handle.startswith("@@"):
            return {
                "handle": handle,
                "valid": False,
                "available": False,
                "reason": "Enter a single '@' before your handle.",
                "suggestions": [],
            }
        if handle and not handle.startswith("@"):
            handle = "@" + handle
        if not HANDLE_RE.match(handle):
            return {
                "handle": handle,
                "valid": False,
                "available": False,
                "reason": "Handles must start with '@' and use 2–32 letters, numbers, '.', '_', or '-'.",
                "suggestions": [],
            }
        con = self._connect()
        try:
            existing = con.execute(
                "SELECT creator_id_hex FROM creators WHERE lower(verified_handle) = lower(?)",
                (handle,),
            ).fetchone()
            if not existing or self._is_reclaimable_self_service_draft_locked(con, existing["creator_id_hex"], time.time()):
                return {"handle": handle, "valid": True, "available": True, "suggestions": []}
            sugg = self._suggest_available_handles_locked(con, handle, provider=provider)
            return {
                "handle": handle,
                "valid": True,
                "available": False,
                "reason": f"{handle} is already claimed on ProofCam. Choose a unique ProofCam handle below — your verified social account still links cleanly to it.",
                "suggestions": sugg,
            }
        finally:
            con.close()

    def start_dns_onboarding(self, verified_handle: str, display_name: str, domain: str) -> dict:
        """Start self-service DNS TXT onboarding for a NEW creator (never recovers an existing account)."""
        handle = self._normalize_proofcam_handle(verified_handle)
        dname = display_name.strip()
        if not dname or len(dname) > 80:
            raise APIError("invalid_display_name", "Display name must be 1-80 characters", status=400)
        dom = domain.strip().lower().rstrip(".")
        if dom.startswith("https://"):
            dom = dom[8:].split("/", 1)[0]
        if not DOMAIN_RE.match(dom):
            raise APIError("invalid_domain", f"Invalid domain name: {domain!r}", status=400)

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            now_ts = time.time()
            existing = con.execute(
                "SELECT creator_id_hex FROM creators WHERE lower(verified_handle) = lower(?)",
                (handle,),
            ).fetchone()
            # Read-only eligibility check on start; actual reclamation runs ONLY inside authenticated complete!
            if existing and not self._is_reclaimable_self_service_draft_locked(con, existing["creator_id_hex"], now_ts):
                raise APIError(
                    "handle_already_registered",
                    "Handle is already registered; domain verification cannot recover an existing creator account.",
                    status=409,
                )
            existing_dom = con.execute(
                "SELECT creator_id_hex FROM creators WHERE lower(verified_domain) = lower(?) AND status = 'active'",
                (dom,),
            ).fetchone()
            if existing_dom and not self._is_reclaimable_self_service_draft_locked(con, existing_dom["creator_id_hex"], now_ts):
                raise APIError(
                    "domain_already_registered",
                    f"{dom} is already verified for an existing ProofCam creator account.",
                    status=409,
                )
            cid = f"dns-{uuid.uuid4().hex[:16]}"
            token = f"proofcam-verify={os.urandom(16).hex()}"
            txt_name = f"_proofcam.{dom}"
            exp = now_ts + 1800
            now = utc_iso()
            con.execute(
                """
                INSERT INTO domain_onboarding_challenges (
                    challenge_id, verified_handle, display_name, domain,
                    txt_record_name, expected_txt_value, expires_at, consumed, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (cid, handle, dname, dom, txt_name, token, exp, now),
            )
            con.execute("COMMIT")
            return {
                "onboarding_challenge_id": cid,
                "txt_record_name": txt_name,
                "expected_txt_value": token,
                "expires_in_seconds": 1800,
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def complete_dns_onboarding(self, onboarding_challenge_id: str) -> dict:
        con = self._connect()
        try:
            row = con.execute(
                "SELECT * FROM domain_onboarding_challenges WHERE challenge_id = ?",
                (onboarding_challenge_id,),
            ).fetchone()
            if not row:
                raise APIError("onboarding_not_found", "Unknown DNS onboarding challenge", status=404)
            if row["consumed"]:
                raise APIError("onboarding_consumed", "DNS onboarding challenge already used", status=409)
            if float(row["expires_at"]) <= time.time():
                raise APIError("onboarding_expired", "DNS onboarding challenge expired", status=400)

            txt_values = self.dns_txt_resolver(row["txt_record_name"])
            if row["expected_txt_value"] not in txt_values:
                raise APIError(
                    "dns_txt_not_found",
                    f"Expected TXT record {row['txt_record_name']} = {row['expected_txt_value']} not found yet",
                    status=400,
                    retryable=True,
                )

            con.execute("BEGIN IMMEDIATE")
            now_ts = time.time()
            cur = con.execute(
                "UPDATE domain_onboarding_challenges SET consumed = 1 WHERE challenge_id = ? AND consumed = 0 AND expires_at > ?",
                (onboarding_challenge_id, now_ts),
            )
            if cur.rowcount != 1:
                raise APIError("onboarding_consumed", "DNS onboarding challenge already consumed or expired", status=409)

            existing = con.execute(
                "SELECT creator_id_hex FROM creators WHERE lower(verified_handle) = lower(?)",
                (row["verified_handle"],),
            ).fetchone()
            if existing and not self._reclaim_abandoned_zero_device_creator_locked(con, existing["creator_id_hex"], now_ts):
                raise APIError("handle_already_registered", "Handle already registered", status=409)
            existing_dom = con.execute(
                "SELECT creator_id_hex FROM creators WHERE lower(verified_domain) = lower(?) AND status = 'active'",
                (row["domain"],),
            ).fetchone()
            if existing_dom and not self._reclaim_abandoned_zero_device_creator_locked(con, existing_dom["creator_id_hex"], now_ts):
                raise APIError("domain_already_registered", f"{row['domain']} is already registered to another creator", status=409)

            creator_id_hex = os.urandom(16).hex()
            now = utc_iso()
            official_link = f"https://{row['domain']}"
            con.execute(
                """
                INSERT INTO creators (
                    creator_id_hex, verified_handle, display_name, official_links_json,
                    verification_method, verified_at, status, verified_domain,
                    provisioning_origin, lifecycle_state
                ) VALUES (?, ?, ?, ?, 'dns_txt_v1', ?, 'active', ?, 'self_service', 'pending_enrollment')
                """,
                (creator_id_hex, row["verified_handle"], row["display_name"], json.dumps([official_link]), now, row["domain"]),
            )
            con.execute(
                """
                INSERT INTO creator_profile_revisions (
                    creator_id_hex, verified_handle, display_name, official_links_json, verification_method, created_at
                ) VALUES (?, ?, ?, ?, 'dns_txt_v1', ?)
                """,
                (creator_id_hex, row["verified_handle"], row["display_name"], json.dumps([official_link]), now),
            )
            raw_code = f"PC-{os.urandom(12).hex()}"
            code_hash = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
            con.execute(
                """
                INSERT INTO creator_invites (invite_code_hash_hex, creator_id_hex, expires_at, consumed, created_at)
                VALUES (?, ?, ?, 0, ?)
                """,
                (code_hash, creator_id_hex, time.time() + 3600, now),
            )
            self._log_security_event(
                con, creator_id_hex, "creator_onboarded_via_dns_txt",
                details={"domain": row["domain"], "verified_handle": row["verified_handle"]},
            )
            con.execute("COMMIT")
            return {
                "creator_id_hex": creator_id_hex,
                "verified_handle": row["verified_handle"],
                "display_name": row["display_name"],
                "official_links": [official_link],
                "invite_code": raw_code,
                "expires_in_seconds": 3600,
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    # ------------------------------------------------------------------
    # Milestone H15.4 + H15.5: Provider-Neutral Social Creator Onboarding (X API v2 + Bluesky ATProto)
    # ------------------------------------------------------------------
    def get_onboarding_providers(self) -> dict:
        x_v = self.social_verifiers.get("x")
        bsky_v = self.social_verifiers.get("bluesky")

        def _health(v, default_label: str, fallback_reason: str) -> dict:
            if v is None:
                return {"available": False, "status": "not_configured", "label": default_label, "reason": fallback_reason, "retry_after_seconds": None}
            if hasattr(v, "health_status"):
                h = dict(v.health_status())
                h["label"] = default_label
                return h
            avail = bool(getattr(v, "is_available", False))
            return {
                "available": avail,
                "status": "healthy" if avail else "not_configured",
                "label": default_label,
                "reason": None if avail else fallback_reason,
                "retry_after_seconds": None,
            }

        x_info = _health(x_v, "X (Twitter)", "X verification is temporarily unavailable. You can verify with Bluesky or your website instead.")
        if x_info["available"]:
            bud_ok, bud_reason = self._check_paid_provider_budget_available("x")
            if not bud_ok:
                x_info["available"] = False
                x_info["status"] = "budget_capped"
                x_info["reason"] = bud_reason
        return {
            "providers": {
                "x": x_info,
                "bluesky": _health(bsky_v, "Bluesky", "Bluesky verification is temporarily unavailable."),
                "dns": {
                    "available": True,
                    "status": "healthy",
                    "label": "Website (DNS TXT)",
                    "reason": None,
                    "retry_after_seconds": None,
                },
            }
        }

    def _cache_ephemeral_invite(self, challenge_id: str, invite_code: str, expires_at: float) -> None:
        now_ts = time.time()
        with self._ephemeral_invite_lock:
            expired = [k for k, (_, exp) in self._ephemeral_invites.items() if exp <= now_ts]
            for k in expired:
                del self._ephemeral_invites[k]
            self._ephemeral_invites[challenge_id] = (invite_code, expires_at)

    def _get_ephemeral_invite(self, challenge_id: str) -> str | None:
        now_ts = time.time()
        with self._ephemeral_invite_lock:
            item = self._ephemeral_invites.get(challenge_id)
            if not item:
                return None
            code, exp = item
            if exp <= now_ts:
                del self._ephemeral_invites[challenge_id]
                return None
            return code

    def _evict_ephemeral_invite(self, challenge_id: str) -> None:
        with self._ephemeral_invite_lock:
            self._ephemeral_invites.pop(challenge_id, None)

    def start_social_onboarding(
        self,
        *,
        provider: str,
        username: str,
        requested_handle: str = "",
        display_name: str = "",
        ttl_seconds: int = 600,
    ) -> dict:
        """
        Start a private, browser-bound social post verification challenge for a NEW creator account.
        H41.1: ProofCam owns an independent global `@handle` namespace decoupled from social platform usernames,
        so creators whose handle is already claimed on another platform can choose any available `@handle`!
        Returns a separate `browser_session_token` (stored hashed at rest; emitted ONLY via HttpOnly cookie)
        so observers of the creator's public social post can NEVER hijack the enrollment invite!
        """
        prov = (provider or "").strip().lower()
        verifier = self.social_verifiers.get(prov)
        if verifier is None:
            raise APIError("unsupported_provider", f"Unsupported social provider: {provider!r}", status=400)
        if not getattr(verifier, "is_available", False):
            h = verifier.health_status() if hasattr(verifier, "health_status") else {}
            reason = h.get("reason") or f"{prov.upper()} verification is temporarily unavailable. Use Bluesky or Website DNS instead."
            raise APIError(
                f"{prov}_provider_unavailable",
                str(reason),
                status=503,
                retryable=True,
            )

        custom_h = (requested_handle or "").strip()
        if custom_h:
            if not custom_h.startswith("@"):
                custom_h = "@" + custom_h
            if not HANDLE_RE.match(custom_h):
                raise APIError(
                    "invalid_handle",
                    "ProofCam handle must start with '@' and be 2–32 characters (letters, numbers, '.', '_', '-').",
                    status=400,
                )

        try:
            try:
                clean_username, default_handle = verifier.normalize_username(username, has_custom_handle=bool(custom_h))
            except TypeError:
                clean_username, default_handle = verifier.normalize_username(username)
        except SocialVerificationError as e:
            raise APIError(e.code, e.message, status=e.status, retryable=e.retryable) from e

        chosen_handle = custom_h or default_handle
        if not HANDLE_RE.match(chosen_handle):
            raise APIError(
                "invalid_handle",
                "ProofCam handle must start with '@' and be 2–32 characters (letters, numbers, '.', '_', '-').",
                status=400,
            )

        dname = (display_name or "").strip() or chosen_handle
        if len(dname) > 80:
            raise APIError("invalid_display_name", "Display name must be 1–80 characters", status=400)

        ttl = max(300, min(900, int(ttl_seconds)))
        challenge_code = generate_challenge_code(prov)
        expected_post_text = build_expected_post_text(chosen_handle, challenge_code, provider=prov)
        post_intent_url = verifier.build_post_intent_url(expected_post_text)
        cid = f"soc-{uuid.uuid4().hex[:16]}"
        browser_session_token = f"pcob_{os.urandom(32).hex()}"
        sess_hash = hashlib.sha256(browser_session_token.encode("utf-8")).hexdigest()
        now_ts = time.time()
        exp_ts = now_ts + ttl
        now_iso = utc_iso()

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            existing = con.execute(
                "SELECT creator_id_hex FROM creators WHERE lower(verified_handle) = lower(?)",
                (chosen_handle,),
            ).fetchone()
            if existing:
                # Read-only eligibility check on start (actual reclamation runs ONLY inside authenticated complete!);
                # also allow same-provider unfinished-enrollment resumption (authoritatively checked by subject_id on complete).
                reclaimable = self._is_reclaimable_self_service_draft_locked(con, existing["creator_id_hex"], now_ts)
                if not reclaimable:
                    dev_cnt = int(
                        con.execute(
                            "SELECT COUNT(*) FROM devices WHERE creator_id_hex = ?",
                            (existing["creator_id_hex"],),
                        ).fetchone()[0]
                    )
                    same_prov = con.execute(
                        "SELECT provider_subject_id FROM creator_social_identities WHERE creator_id_hex = ? AND provider = ?",
                        (existing["creator_id_hex"], prov),
                    ).fetchone()
                    if dev_cnt > 0 or same_prov is None:
                        sugg = self._suggest_available_handles_locked(con, chosen_handle, provider=prov)
                        sugg_hint = f" Try {', '.join(sugg)} instead." if sugg else ""
                        raise APIError(
                            "handle_already_registered",
                            f"{chosen_handle} is already claimed on ProofCam.{sugg_hint} Choose a different ProofCam @handle — your verified {prov.capitalize()} account still links to it.",
                            status=409,
                        )
            con.execute(
                "DELETE FROM social_onboarding_challenges WHERE expires_at < ? AND consumed = 0",
                (now_ts - 3600,),
            )
            con.execute(
                """
                INSERT INTO social_onboarding_challenges (
                    challenge_id, provider, username, requested_handle, display_name,
                    challenge_code, expected_post_text, browser_session_hash_hex,
                    created_ts, expires_at, consumed, cancelled, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)
                """,
                (
                    cid, prov, clean_username, chosen_handle, dname,
                    challenge_code, expected_post_text, sess_hash,
                    now_ts, exp_ts, now_iso,
                ),
            )
            con.execute("COMMIT")
            return {
                "onboarding_challenge_id": cid,
                "provider": prov,
                "username": clean_username,
                "requested_handle": chosen_handle,
                "display_name": dname,
                "challenge_code": challenge_code,
                "post_text": expected_post_text,
                "post_intent_url": post_intent_url,
                "expires_in_seconds": ttl,
                "browser_session_token": browser_session_token,
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def complete_social_onboarding(
        self,
        *,
        onboarding_challenge_id: str,
        post_url: str,
        browser_session_token: str,
    ) -> dict:
        """
        Verify the creator's public social post via the official provider API (outside SQLite lock!),
        confirm the initiating private browser session cookie matches, and atomically mint the creator
        record + immutable `creator_social_identities` + 15-minute single-use iPhone enrollment invite!
        """
        cid = (onboarding_challenge_id or "").strip()
        tok = (browser_session_token or "").strip()
        if not cid:
            raise APIError("invalid_onboarding_request", "onboarding_challenge_id is required", status=400)
        if not tok:
            raise APIError(
                "onboarding_session_required",
                "Private browser onboarding session cookie is required to claim an enrollment invite.",
                status=403,
            )
        tok_hash = hashlib.sha256(tok.encode("utf-8")).hexdigest()

        con_pre = self._connect()
        try:
            row = con_pre.execute(
                "SELECT * FROM social_onboarding_challenges WHERE challenge_id = ?",
                (cid,),
            ).fetchone()
        finally:
            con_pre.close()

        if not row:
            raise APIError("onboarding_not_found", "Unknown social onboarding challenge", status=404)
        if not hmac.compare_digest(str(row["browser_session_hash_hex"]), tok_hash):
            raise APIError(
                "onboarding_session_mismatch",
                "This verification challenge belongs to a different browser session.",
                status=403,
            )
        # Idempotent lost-response recovery for the EXACT initiating browser session (ZERO plaintext invite in SQLite!)
        if int(row["consumed"] or 0) == 1 and row["created_creator_id_hex"]:
            return self._resume_completed_social_onboarding(cid, tok_hash)
        if int(row["cancelled"] or 0) != 0:
            raise APIError("onboarding_cancelled", "This social onboarding challenge was cancelled.", status=409)
        if int(row["consumed"] or 0) != 0:
            raise APIError("onboarding_consumed", "This social onboarding challenge was already used.", status=409)
        if float(row["expires_at"]) <= time.time():
            raise APIError("onboarding_expired", "Social verification challenge expired (10 min limit). Start a fresh challenge.", status=410)

        if int(row["attempt_count"] or 0) >= 5:
            raise APIError("too_many_attempts", "Too many failed verification attempts for this challenge. Start a fresh challenge.", status=429)

        prov = str(row["provider"])
        verifier = self.social_verifiers.get(prov)
        if verifier is None or not getattr(verifier, "is_available", False):
            raise APIError(f"{prov}_provider_unavailable", f"{prov.upper()} verification is temporarily unavailable.", status=503)

        # Red-Team B P0-2: Reserve paid provider budget ONLY AFTER local URL/username validation passes!
        verify_kwargs = {
            "expected_username": str(row["username"]),
            "post_url": post_url,
            "expected_text": str(row["expected_post_text"]),
            "challenge_created_ts": float(row["created_ts"]),
            "challenge_expires_ts": float(row["expires_at"]),
        }
        sig = inspect.signature(verifier.verify_post)
        if "before_upstream_call" in sig.parameters:
            verify_kwargs["before_upstream_call"] = lambda: self._reserve_paid_provider_budget(prov)
        else:
            self._reserve_paid_provider_budget(prov)
        try:
            verified_post = verifier.verify_post(**verify_kwargs)
        except SocialVerificationError as e:
            con_fail = self._connect()
            try:
                con_fail.execute("BEGIN IMMEDIATE")
                con_fail.execute(
                    "UPDATE social_onboarding_challenges SET attempt_count = COALESCE(attempt_count, 0) + 1 WHERE challenge_id = ?",
                    (cid,),
                )
                con_fail.execute("COMMIT")
            except Exception:
                if con_fail.in_transaction:
                    con_fail.execute("ROLLBACK")
            finally:
                con_fail.close()
            raise APIError(e.code, e.message, status=e.status, retryable=e.retryable) from e

        # Atomic SQLite write transaction (`BEGIN IMMEDIATE`)!
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            fresh = con.execute(
                "SELECT * FROM social_onboarding_challenges WHERE challenge_id = ?",
                (cid,),
            ).fetchone()
            if not fresh or not hmac.compare_digest(str(fresh["browser_session_hash_hex"]), tok_hash):
                raise APIError("onboarding_session_mismatch", "Browser session mismatch", status=403)
            if int(fresh["consumed"] or 0) == 1 and fresh["created_creator_id_hex"]:
                con.execute("COMMIT")
                return self._resume_completed_social_onboarding(cid, tok_hash)
            if int(fresh["cancelled"] or 0) != 0:
                raise APIError("onboarding_cancelled", "Social onboarding challenge was cancelled", status=409)
            cur = con.execute(
                """
                UPDATE social_onboarding_challenges
                SET consumed = 1
                WHERE challenge_id = ? AND consumed = 0 AND cancelled = 0 AND expires_at > ?
                """,
                (cid, time.time()),
            )
            if cur.rowcount != 1:
                raise APIError("onboarding_consumed", "Social onboarding challenge expired or already completed", status=409)

            used_post = con.execute(
                "SELECT creator_id_hex FROM used_social_posts WHERE provider = ? AND post_id = ?",
                (verified_post.provider, verified_post.post_id),
            ).fetchone()
            if used_post:
                raise APIError("post_already_used", "This social post has already been used for onboarding.", status=409)

            existing_subject = con.execute(
                "SELECT creator_id_hex FROM creator_social_identities WHERE provider = ? AND provider_subject_id = ?",
                (verified_post.provider, verified_post.provider_subject_id),
            ).fetchone()
            existing_handle = con.execute(
                "SELECT creator_id_hex, verified_handle, display_name, official_links_json FROM creators WHERE lower(verified_handle) = lower(?)",
                (fresh["requested_handle"],),
            ).fetchone()

            now_dt = datetime.now(timezone.utc)
            now_iso = utc_iso(now_dt)
            assurance_exp_iso = utc_iso(now_dt + timedelta(days=30))
            invite_ttl = 900  # 15 minutes
            invite_exp_ts = time.time() + invite_ttl

            # Safe unfinished-enrollment resumption ONLY if the creator has ZERO enrolled devices AND
            # this exact immutable `(provider, provider_subject_id)` owns that unfinished creator record!
            resuming_never_enrolled = False
            if existing_subject is not None:
                sub_cid = existing_subject["creator_id_hex"]
                dev_cnt = int(
                    con.execute("SELECT COUNT(*) FROM devices WHERE creator_id_hex = ?", (sub_cid,)).fetchone()[0]
                )
                if dev_cnt > 0:
                    raise APIError(
                        "social_account_already_registered",
                        "This social account is already bound to an enrolled ProofCam creator. Social verification cannot recover or duplicate an existing creator account.",
                        status=409,
                    )
                resuming_never_enrolled = True
                creator_id_hex = sub_cid
                c_row = con.execute("SELECT verified_handle, display_name, official_links_json FROM creators WHERE creator_id_hex = ?", (creator_id_hex,)).fetchone()
                old_sub_row = con.execute(
                    "SELECT canonical_profile_url FROM creator_social_identities WHERE provider = ? AND provider_subject_id = ?",
                    (verified_post.provider, verified_post.provider_subject_id),
                ).fetchone()
                old_url_lower = str(old_sub_row["canonical_profile_url"]).rstrip("/").lower() if old_sub_row else ""
                final_handle = c_row["verified_handle"]
                final_display = c_row["display_name"]
                official_links = json.loads(c_row["official_links_json"])
                # Replace stale social URL if the creator renamed their username on the same subject_id
                if old_url_lower and old_url_lower != verified_post.canonical_profile_url.rstrip("/").lower():
                    official_links = [
                        verified_post.canonical_profile_url if isinstance(u, str) and u.rstrip("/").lower() == old_url_lower else u
                        for u in official_links
                    ]
                    con.execute(
                        "UPDATE creators SET official_links_json = ? WHERE creator_id_hex = ?",
                        (json.dumps(official_links), creator_id_hex),
                    )
                # Invalidate any old unused invites for this never-enrolled creator before minting a fresh one
                con.execute("UPDATE creator_invites SET consumed = 1 WHERE creator_id_hex = ? AND consumed = 0", (creator_id_hex,))
                con.execute(
                    """
                    UPDATE creator_social_identities
                    SET verified_username = ?, canonical_profile_url = ?, last_rechecked_at = ?, assurance_expires_at = ?
                    WHERE provider = ? AND provider_subject_id = ?
                    """,
                    (verified_post.verified_username, verified_post.canonical_profile_url, now_iso, assurance_exp_iso, verified_post.provider, verified_post.provider_subject_id),
                )
            else:
                if existing_handle is not None and not self._reclaim_abandoned_zero_device_creator_locked(con, existing_handle["creator_id_hex"], time.time()):
                    raise APIError("handle_already_registered", "Handle is already registered on ProofCam.", status=409)
                creator_id_hex = os.urandom(16).hex()
                final_handle = fresh["requested_handle"]
                final_display = fresh["display_name"]
                official_links = [verified_post.canonical_profile_url]
                # Preserve strict opt-in privacy: public_profile_enabled defaults to 0!
                con.execute(
                    """
                    INSERT INTO creators (
                        creator_id_hex, verified_handle, display_name, official_links_json,
                        verification_method, verified_at, status, public_profile_enabled, public_profile_indexable,
                        provisioning_origin, lifecycle_state
                    ) VALUES (?, ?, ?, ?, ?, ?, 'active', 0, 0, 'self_service', 'pending_enrollment')
                    """,
                    (
                        creator_id_hex,
                        final_handle,
                        final_display,
                        json.dumps(official_links),
                        verified_post.verification_method,
                        now_iso,
                    ),
                )
                con.execute(
                    """
                    INSERT INTO creator_social_identities (
                        provider, provider_subject_id, creator_id_hex, verified_username,
                        canonical_profile_url, verification_method, verified_at, last_rechecked_at,
                        assurance_expires_at, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active')
                    """,
                    (
                        verified_post.provider,
                        verified_post.provider_subject_id,
                        creator_id_hex,
                        verified_post.verified_username,
                        verified_post.canonical_profile_url,
                        verified_post.verification_method,
                        now_iso,
                        now_iso,
                        assurance_exp_iso,
                    ),
                )
                con.execute(
                    """
                    INSERT INTO creator_profile_revisions (
                        creator_id_hex, verified_handle, display_name, official_links_json, verification_method, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        creator_id_hex,
                        final_handle,
                        final_display,
                        json.dumps(official_links),
                        verified_post.verification_method,
                        now_iso,
                    ),
                )

            con.execute(
                """
                INSERT INTO used_social_posts (provider, post_id, creator_id_hex, used_at)
                VALUES (?, ?, ?, ?)
                """,
                (verified_post.provider, verified_post.post_id, creator_id_hex, now_iso),
            )
            raw_code = f"PC-{os.urandom(12).hex()}"
            code_hash = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
            con.execute(
                """
                INSERT INTO creator_invites (invite_code_hash_hex, creator_id_hex, expires_at, consumed, created_at)
                VALUES (?, ?, ?, 0, ?)
                """,
                (code_hash, creator_id_hex, invite_exp_ts, now_iso),
            )
            con.execute(
                """
                UPDATE social_onboarding_challenges
                SET created_creator_id_hex = ?, invite_code_hash_hex = ?, invite_expires_at = ?, completed_response_json = NULL
                WHERE challenge_id = ?
                """,
                (creator_id_hex, code_hash, invite_exp_ts, cid),
            )
            self._log_security_event(
                con,
                creator_id_hex,
                "creator_social_enrollment_resumed" if resuming_never_enrolled else f"creator_onboarded_via_{verified_post.provider}",
                details={
                    "provider": verified_post.provider,
                    "verified_username": verified_post.verified_username,
                    "verified_handle": final_handle,
                },
            )
            con.execute("COMMIT")
            self._cache_ephemeral_invite(cid, raw_code, invite_exp_ts)
            return {
                "status": "invite_available",
                "creator_id_hex": creator_id_hex,
                "provider": verified_post.provider,
                "verified_username": verified_post.verified_username,
                "verified_handle": final_handle,
                "display_name": final_display,
                "official_links": official_links,
                "invite_code": raw_code,
                "expires_in_seconds": invite_ttl,
                "idempotent_replay": False,
                "resumed_never_enrolled": resuming_never_enrolled,
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def _resume_completed_social_onboarding(self, challenge_id: str, expected_tok_hash: str) -> dict:
        """
        Recalculate exact invite status (`already_enrolled`, `invite_available`, or safe refresh if expired & never enrolled)
        from authoritative DB state without ever persisting plaintext invite codes to SQLite!
        """
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(
                "SELECT * FROM social_onboarding_challenges WHERE challenge_id = ?",
                (challenge_id,),
            ).fetchone()
            if not row or not hmac.compare_digest(str(row["browser_session_hash_hex"]), expected_tok_hash):
                raise APIError("onboarding_session_mismatch", "Browser session mismatch", status=403)
            cid = row["created_creator_id_hex"]
            creator = con.execute("SELECT * FROM creators WHERE creator_id_hex = ?", (cid,)).fetchone()
            if not creator or creator["status"] != "active":
                raise APIError("onboarding_expired", "This setup draft is no longer active. Start a fresh verification.", status=410)
            if (time.time() - float(row["created_ts"] or 0.0)) > 3600.0:
                raise APIError("onboarding_expired", "Setup resumption window expired (1 hour). Start a fresh verification.", status=410)
            inv = (
                con.execute("SELECT consumed, expires_at FROM creator_invites WHERE invite_code_hash_hex = ?", (row["invite_code_hash_hex"],)).fetchone()
                if row["invite_code_hash_hex"]
                else None
            )
            dev_cnt = int(con.execute("SELECT COUNT(*) FROM devices WHERE creator_id_hex = ?", (cid,)).fetchone()[0])
            if dev_cnt > 0 or (inv is not None and int(inv["consumed"]) == 1):
                con.execute("COMMIT")
                self._evict_ephemeral_invite(challenge_id)
                return {
                    "status": "already_enrolled",
                    "creator_id_hex": cid,
                    "provider": row["provider"],
                    "verified_username": row["username"],
                    "verified_handle": creator["verified_handle"],
                    "display_name": creator["display_name"],
                    "official_links": json.loads(creator["official_links_json"]),
                    "idempotent_replay": True,
                }

            now_ts = time.time()
            cached_code = self._get_ephemeral_invite(challenge_id)
            if inv is not None and float(inv["expires_at"]) > now_ts and cached_code:
                rem = max(1, int(float(inv["expires_at"]) - now_ts))
                con.execute("COMMIT")
                return {
                    "status": "invite_available",
                    "creator_id_hex": cid,
                    "provider": row["provider"],
                    "verified_username": row["username"],
                    "verified_handle": creator["verified_handle"],
                    "display_name": creator["display_name"],
                    "official_links": json.loads(creator["official_links_json"]),
                    "invite_code": cached_code,
                    "expires_in_seconds": rem,
                    "idempotent_replay": True,
                }

            # Invite expired or process restarted before enrollment -> safely mint a fresh 15m invite for this never-enrolled creator!
            if row["invite_code_hash_hex"]:
                con.execute("UPDATE creator_invites SET consumed = 1 WHERE invite_code_hash_hex = ?", (row["invite_code_hash_hex"],))
            invite_ttl = 900
            invite_exp_ts = now_ts + invite_ttl
            fresh_code = f"PC-{os.urandom(12).hex()}"
            fresh_hash = hashlib.sha256(fresh_code.encode("utf-8")).hexdigest()
            con.execute(
                "INSERT INTO creator_invites (invite_code_hash_hex, creator_id_hex, expires_at, consumed, created_at) VALUES (?, ?, ?, 0, ?)",
                (fresh_hash, cid, invite_exp_ts, utc_iso()),
            )
            con.execute(
                "UPDATE social_onboarding_challenges SET invite_code_hash_hex = ?, invite_expires_at = ? WHERE challenge_id = ?",
                (fresh_hash, invite_exp_ts, challenge_id),
            )
            con.execute("COMMIT")
            self._cache_ephemeral_invite(challenge_id, fresh_code, invite_exp_ts)
            return {
                "status": "invite_available",
                "creator_id_hex": cid,
                "provider": row["provider"],
                "verified_username": row["username"],
                "verified_handle": creator["verified_handle"],
                "display_name": creator["display_name"],
                "official_links": json.loads(creator["official_links_json"]),
                "invite_code": fresh_code,
                "expires_in_seconds": invite_ttl,
                "invite_refreshed": True,
                "idempotent_replay": True,
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def cancel_social_onboarding(self, *, onboarding_challenge_id: str, browser_session_token: str) -> dict:
        cid = (onboarding_challenge_id or "").strip()
        tok = (browser_session_token or "").strip()
        if not cid or not tok:
            return {"cancelled": True}
        tok_hash = hashlib.sha256(tok.encode("utf-8")).hexdigest()
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(
                "SELECT browser_session_hash_hex FROM social_onboarding_challenges WHERE challenge_id = ?",
                (cid,),
            ).fetchone()
            if row and hmac.compare_digest(str(row["browser_session_hash_hex"]), tok_hash):
                con.execute(
                    "UPDATE social_onboarding_challenges SET cancelled = 1 WHERE challenge_id = ? AND consumed = 0",
                    (cid,),
                )
            con.execute("COMMIT")
            return {"cancelled": True}
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def _load_merkle_log(self, con: sqlite3.Connection, limit: int | None = None) -> AppendOnlyMerkleLog:
        """Incrementally sync append-only Merkle leaves in memory to avoid O(N) SQLite table scans per request."""
        with self._merkle_lock:
            new_rows = con.execute(
                "SELECT leaf_index, receipt_cose_sha256 FROM merkle_leaves WHERE leaf_index > ? ORDER BY leaf_index ASC",
                (self._merkle_last_id,),
            ).fetchall()
            for r in new_rows:
                self._merkle_leaves_cache.append(bytes(r["receipt_cose_sha256"]))
                self._merkle_last_id = int(r["leaf_index"])
            if limit is None:
                leaves = list(self._merkle_leaves_cache)
            else:
                leaves = self._merkle_leaves_cache[:limit]
        return AppendOnlyMerkleLog(leaves)

    def create_checkpoint(self) -> dict:
        """Persist a signed RFC 6962 checkpoint over all committed leaves in SQLite.
        Timestamp lifecycle starts at `not_submitted` and is updated only by the timestamp subsystem."""
        ots_status = "not_submitted"
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            log = self._load_merkle_log(con)
            tree_size = log.size
            root_hash = log.root()
            prev = con.execute("SELECT COALESCE(MAX(checkpoint_seq), 0) AS m FROM checkpoints").fetchone()
            next_seq = int(prev["m"]) + 1
            issued_at = utc_iso()
            cp_cose = sign_checkpoint_v1(
                tree_size=tree_size,
                root_hash=root_hash,
                service_priv=self.service_priv,
                service_kid=self.service_kid,
                checkpoint_id=next_seq,
                log_id=self.log_id,
            )
            con.execute(
                """
                INSERT INTO checkpoints (
                    log_id, tree_size, merkle_root_sha256, checkpoint_cose, ots_status, issued_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (self.log_id, tree_size, root_hash, cp_cose, ots_status, issued_at),
            )
            con.execute("COMMIT")
            return {
                "log_id": self.log_id,
                "checkpoint_seq": next_seq,
                "tree_size": tree_size,
                "merkle_root_sha256_hex": root_hash.hex(),
                "checkpoint_cose_hex": cp_cose.hex(),
                "ots_status": ots_status,
                "issued_at": issued_at,
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def get_latest_checkpoint(self) -> dict | None:
        con = self._connect()
        try:
            row = con.execute(
                "SELECT * FROM checkpoints ORDER BY checkpoint_seq DESC LIMIT 1"
            ).fetchone()
            if not row:
                return None
            return {
                "log_id": row["log_id"],
                "checkpoint_seq": row["checkpoint_seq"],
                "tree_size": row["tree_size"],
                "merkle_root_sha256_hex": bytes(row["merkle_root_sha256"]).hex(),
                "checkpoint_cose_hex": bytes(row["checkpoint_cose"]).hex(),
                "ots_status": row["ots_status"],
                "issued_at": row["issued_at"],
            }
        finally:
            con.close()

    def get_public_checkpoint(self, seq: int | None = None) -> dict | None:
        """Public transparency log checkpoint endpoint payload (ZERO creator/receipt metadata)."""
        svc_pub_hex = pubkey_to_sec1(self.service_priv.public_key()).hex()
        con = self._connect()
        try:
            if seq is None:
                row = con.execute("SELECT * FROM checkpoints ORDER BY checkpoint_seq DESC LIMIT 1").fetchone()
                if not row:
                    return {
                        "log_id": self.log_id,
                        "service_key_id_hex": self.service_kid.hex(),
                        "service_pubkey_sec1_hex": svc_pub_hex,
                        "checkpoint_seq": 0,
                        "tree_size": 0,
                        "root_hash_hex": hashlib.sha256(b"").hexdigest(),
                        "issued_at": None,
                        "checkpoint_cose_hex": None,
                        "ots_status": "not_submitted",
                        "ots_bytes_hex": None,
                    }
            else:
                if seq < 1:
                    return None
                row = con.execute("SELECT * FROM checkpoints WHERE checkpoint_seq = ?", (seq,)).fetchone()
                if not row:
                    return None
            return {
                "log_id": row["log_id"],
                "service_key_id_hex": self.service_kid.hex(),
                "service_pubkey_sec1_hex": svc_pub_hex,
                "checkpoint_seq": int(row["checkpoint_seq"]),
                "tree_size": int(row["tree_size"]),
                "root_hash_hex": bytes(row["merkle_root_sha256"]).hex(),
                "issued_at": row["issued_at"],
                "checkpoint_cose_hex": bytes(row["checkpoint_cose"]).hex(),
                "ots_status": row["ots_status"],
                "ots_bytes_hex": bytes(row["ots_bytes"]).hex() if row["ots_bytes"] is not None else None,
            }
        finally:
            con.close()

    def _summarize_checkpoint_ots(self, seq: int, root_hex: str, stored_status: str, ots_bytes: bytes | None) -> tuple[str, int | None]:
        """Strictly validate & cache OTS proof summary for public Proof Stream display (H52 + Round 95 P1-1)."""
        raw_status = (stored_status or "not_submitted").strip().lower()
        # P1-1: Preserve development_fixture provenance BEFORE parsing or consulting cache!
        if raw_status == "development_fixture":
            return "development_fixture", None
        if raw_status not in ("not_submitted", "submission_pending", "calendar_pending", "proof_available"):
            return "invalid", None
        if ots_bytes is None:
            # Fail closed: never claim proof_available or calendar_pending without persisted OTS proof bytes!
            if raw_status in ("not_submitted", "submission_pending"):
                return raw_status, None
            return "invalid", None

        cache_key = (seq, hashlib.sha256(ots_bytes).hexdigest())
        with self._merkle_lock:
            cached = self._ots_parse_cache.get(cache_key)
        if cached is None:
            try:
                parsed = parse_ots_proof(ots_bytes, is_development_fixture=False)
                cached = {
                    "ok": True,
                    "status": str(parsed.get("status") or "invalid"),
                    "digest_hex": str(parsed.get("digest_hex") or "").lower(),
                    "claimed_bitcoin_block_height": parsed.get("claimed_bitcoin_block_height"),
                }
            except Exception:
                cached = {"ok": False, "status": "invalid", "digest_hex": "", "claimed_bitcoin_block_height": None}
            with self._merkle_lock:
                if len(self._ots_parse_cache) >= 256:
                    self._ots_parse_cache.clear()
                self._ots_parse_cache[cache_key] = cached

        if not cached.get("ok") or cached.get("digest_hex") != root_hex.lower():
            return "invalid", None

        parsed_status = cached["status"]
        # P1-1: Require strict consistency between stored status and parsed OTS evidence!
        if raw_status == "proof_available":
            if parsed_status != "proof_available":
                return "invalid", None
            h = cached.get("claimed_bitcoin_block_height")
            return ("proof_available", int(h)) if (isinstance(h, int) and h > 0) else ("invalid", None)
        if raw_status == "calendar_pending":
            return ("calendar_pending", None) if parsed_status == "calendar_pending" else ("invalid", None)
        # Stored not_submitted/submission_pending with attached bytes is contradictory -> invalid
        return "invalid", None

    def get_public_checkpoint_feed(self, *, limit: int = 12) -> dict:
        """
        H52 Public Proof Stream checkpoint feed (`GET /v1/log/blocks`).
        - Single consistent SQLite read snapshot (ZERO Merkle tree rebuilds, ZERO PII/handles/receipts).
        - Reads `limit + 1` rows so the oldest visible checkpoint has an exact `batch_leaf_count`.
        - Strictly distinguishes signed checkpoints, calendar_pending, and proof_available (never claims
          `independently_verified_on_chain = True`).
        """
        bounded_limit = max(1, min(24, int(limit)))
        con = self._connect()
        try:
            con.execute("BEGIN")
            total_row = con.execute("SELECT COUNT(*) AS c FROM merkle_leaves").fetchone()
            total_leaves = int(total_row["c"]) if total_row else 0
            max_cp_row = con.execute(
                "SELECT COALESCE(MAX(tree_size), 0) AS m FROM checkpoints WHERE log_id = ?",
                (self.log_id,),
            ).fetchone()
            committed_tree_size = int(max_cp_row["m"]) if max_cp_row else 0
            rows = con.execute(
                """
                SELECT checkpoint_seq, log_id, tree_size, merkle_root_sha256, ots_status, ots_bytes, issued_at
                FROM checkpoints
                WHERE log_id = ?
                ORDER BY checkpoint_seq DESC
                LIMIT ?
                """,
                (self.log_id, bounded_limit + 1),
            ).fetchall()
            con.execute("COMMIT")
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

        log_integrity_anomaly = committed_tree_size > total_leaves
        pending_leaf_count = None if log_integrity_anomaly else (total_leaves - committed_tree_size)
        visible_rows = rows[:bounded_limit]
        checkpoints_out: list[dict] = []
        for idx, row in enumerate(visible_rows):
            seq = int(row["checkpoint_seq"])
            tree_size = int(row["tree_size"])
            root_hex = bytes(row["merkle_root_sha256"]).hex()
            prev_row = rows[idx + 1] if (idx + 1) < len(rows) else None
            if prev_row is not None:
                prev_size = int(prev_row["tree_size"])
            elif seq == 1:
                prev_size = 0
            else:
                prev_size = 0
            integrity_anomaly = tree_size < prev_size
            batch_leaf_count = None if integrity_anomaly else (tree_size - prev_size)

            ots_bytes = bytes(row["ots_bytes"]) if row["ots_bytes"] is not None else None
            ots_status, claimed_height = self._summarize_checkpoint_ots(seq, root_hex, str(row["ots_status"] or ""), ots_bytes)
            checkpoints_out.append({
                "checkpoint_seq": seq,
                "tree_size": tree_size,
                "batch_leaf_count": batch_leaf_count,
                "merkle_root_sha256_hex": root_hex,
                "issued_at": row["issued_at"],
                "ots_status": ots_status,
                "claimed_bitcoin_block_height": claimed_height,
                "independently_verified_on_chain": False,
                "integrity_anomaly": integrity_anomaly,
            })

        return {
            "schema": "proofcam.checkpoint_feed.v1",
            "mode": "live",
            "environment": "development" if self.is_dev else "production",
            "log_id": self.log_id,
            "generated_at": utc_iso(),
            "total_leaves": total_leaves,
            "committed_tree_size": committed_tree_size,
            "pending_leaf_count": pending_leaf_count,
            "log_integrity_anomaly": log_integrity_anomaly,
            "checkpoint_policy": "when_new_records_are_available",
            "checkpoints": checkpoints_out,
        }

    def get_consistency_proof(self, first_size: int, second_size: int) -> dict:
        """Public RFC 6962 consistency proof between two committed checkpoint sizes (0 <= first <= second)."""
        if first_size < 0 or second_size < 0 or first_size > second_size:
            raise ValueError("Invalid consistency sizes: require 0 <= first <= second")
        con = self._connect()
        try:
            max_cp = con.execute("SELECT COALESCE(MAX(tree_size), 0) AS m FROM checkpoints").fetchone()
            max_committed = int(max_cp["m"]) if max_cp else 0
            if second_size > max_committed:
                raise LookupError(f"Requested tree_size {second_size} exceeds latest checkpoint tree_size {max_committed}")
            log = self._load_merkle_log(con, limit=second_size)
            if log.size < second_size:
                raise LookupError("Insufficient leaves for requested tree_size")
            proof = log.consistency_proof(first_size, second_size)
            return {
                "log_id": self.log_id,
                "first": first_size,
                "second": second_size,
                "first_root_hash_hex": log.root(first_size).hex(),
                "second_root_hash_hex": log.root(second_size).hex(),
                "proof_hashes_hex": [h.hex() for h in proof],
            }
        finally:
            con.close()

    def get_public_leaf_commitments(self, start: int, limit: int, tree_size: int) -> dict:
        """
        Return ONLY anonymous 32-byte `receipt_cose_sha256` leaf commitments in append order.
        NEVER exposes lookup_id, creator handles, bindings, or timestamps!
        """
        if start < 0 or limit < 1 or limit > 1000 or tree_size < 0 or start > tree_size:
            raise ValueError("Invalid pagination bounds (require 0 <= start <= tree_size and 1 <= limit <= 1000)")
        con = self._connect()
        try:
            max_cp = con.execute("SELECT COALESCE(MAX(tree_size), 0) AS m FROM checkpoints").fetchone()
            max_committed = int(max_cp["m"]) if max_cp else 0
            if tree_size > max_committed:
                raise LookupError(f"Requested tree_size {tree_size} exceeds latest checkpoint tree_size {max_committed}")
            remaining = max(0, tree_size - start)
            eff_limit = min(limit, remaining)
            rows = con.execute(
                "SELECT receipt_cose_sha256 FROM merkle_leaves ORDER BY leaf_index ASC LIMIT ? OFFSET ?",
                (eff_limit, start),
            ).fetchall()
            leaves_hex = [bytes(r["receipt_cose_sha256"]).hex() for r in rows]
            return {
                "log_id": self.log_id,
                "start": start,
                "tree_size": tree_size,
                "count": len(leaves_hex),
                "leaves_hex": leaves_hex,
            }
        finally:
            con.close()

    def get_inclusion_proof(self, lookup_id_hex: str) -> dict | None:
        con = self._connect()
        try:
            leaf_row = con.execute(
                "SELECT leaf_index, receipt_cose_sha256 FROM merkle_leaves WHERE lookup_id_hex = ?",
                (lookup_id_hex.lower(),),
            ).fetchone()
            if not leaf_row:
                return None
            leaf_idx = int(leaf_row["leaf_index"]) - 1
            cp_row = con.execute(
                "SELECT * FROM checkpoints WHERE tree_size > ? ORDER BY checkpoint_seq DESC LIMIT 1",
                (leaf_idx,),
            ).fetchone()
            if not cp_row:
                return None
            tree_size = int(cp_row["tree_size"])
            log = self._load_merkle_log(con, limit=tree_size)
            audit_path = log.inclusion_proof(leaf_idx, tree_size=tree_size)
            return {
                "log_id": cp_row["log_id"],
                "checkpoint_seq": cp_row["checkpoint_seq"],
                "tree_size": tree_size,
                "leaf_index": leaf_idx,
                "receipt_cose_sha256_hex": bytes(leaf_row["receipt_cose_sha256"]).hex(),
                "audit_path_hex": [h.hex() for h in audit_path],
                "checkpoint_cose_hex": bytes(cp_row["checkpoint_cose"]).hex(),
                "ots_status": cp_row["ots_status"],
            }
        finally:
            con.close()

    def start_studio_login(self, ttl_seconds: int = 180, browser_origin: str = "") -> dict:
        """Start a short-lived passwordless 'Sign in with ProofCam' web session (H14.1)."""
        ttl = max(60, min(300, int(ttl_seconds)))
        clean_origin = (browser_origin or "").strip().rstrip("/")
        words_a = ["mint", "butter", "sunny", "amber", "violet", "berry", "coral", "crisp"]
        words_b = ["lens", "frame", "shutter", "flash", "focus", "prism", "spark", "print"]
        raw = os.urandom(4)
        phrase = f"{words_a[raw[0] % len(words_a)]}-{words_b[raw[1] % len(words_b)]}-{1000 + (int.from_bytes(raw[2:4], 'big') % 9000)}"
        login_id = f"stl-{os.urandom(12).hex()}"
        ch_hex = os.urandom(16).hex()
        browser_poll_token = os.urandom(32).hex()
        poll_hash = hashlib.sha256(browser_poll_token.encode("utf-8")).hexdigest()
        pairing_code = f"PCS1.{login_id}.{ch_hex}"
        now = utc_iso()
        exp = time.time() + ttl
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            con.execute("DELETE FROM studio_login_sessions WHERE expires_at < ?", (time.time(),))
            con.execute("DELETE FROM studio_sessions WHERE expires_at < ? OR revoked = 1", (time.time() - 86400,))
            con.execute(
                """
                INSERT INTO studio_login_sessions (
                    login_id, challenge_hex, confirmation_phrase, browser_origin, browser_poll_token_hash_hex,
                    status, consumed, expires_at, created_at
                ) VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, ?)
                """,
                (login_id, ch_hex, phrase, clean_origin, poll_hash, exp, now),
            )
            con.execute("COMMIT")
            return {
                "login_id": login_id,
                "browser_poll_token": browser_poll_token,
                "browser_origin": clean_origin,
                "challenge_id_hex": ch_hex,
                "confirmation_phrase": phrase,
                "pairing_code": pairing_code,
                "status": "pending",
                "expires_in_seconds": ttl,
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def preview_studio_login(self, login_id: str, challenge_id_hex: str) -> dict:
        """
        Return pending Studio login details (including server-generated confirmation phrase & validated
        browser_origin) to an iPhone BEFORE the creator authenticates with Face ID and signs approval!
        Requires BOTH `login_id` and `challenge_id_hex` (from the pairing code) to prevent enumeration.
        """
        clean_id = (login_id or "").strip()
        clean_ch = (challenge_id_hex or "").strip().lower()
        if not clean_id or len(clean_ch) != 32:
            raise APIError("invalid_studio_login", "login_id and 32-hex challenge_id_hex are required", status=400)
        try:
            bytes.fromhex(clean_ch)
        except ValueError as e:
            raise APIError("invalid_studio_login", "Invalid challenge_id_hex", status=400) from e

        con = self._connect()
        try:
            row = con.execute(
                "SELECT login_id, challenge_hex, confirmation_phrase, browser_origin, status, expires_at FROM studio_login_sessions WHERE login_id = ?",
                (clean_id,),
            ).fetchone()
            if not row or not hmac.compare_digest(str(row["challenge_hex"]), clean_ch):
                raise APIError("studio_login_not_found", "Studio sign-in code is invalid or expired", status=404)
            now_ts = time.time()
            if float(row["expires_at"]) <= now_ts:
                raise APIError("studio_login_expired", "Studio sign-in code has expired", status=410)
            if row["status"] != "pending":
                raise APIError("studio_login_already_used", "Studio sign-in code has already been used", status=409)
            return {
                "login_id": row["login_id"],
                "confirmation_phrase": row["confirmation_phrase"],
                "browser_origin": row["browser_origin"] or "",
                "status": "pending",
                "expires_in_seconds": max(1, int(float(row["expires_at"]) - now_ts)),
            }
        finally:
            con.close()

    def approve_studio_login(self, action_cose_hex: str) -> dict:
        """
        Approve a pending browser Creator Studio sign-in using an active enrolled iPhone's Secure Enclave key!
        Verifies COSE_Sign1 (`studio_login_approve_v1`) bound to `(login_id, challenge_id, confirmation_phrase, creator_id, device_key_id)`
        AND checks that the approving device's active CreatorBindingV1 is currently valid (not expired).
        """
        cose_bytes = bytes.fromhex(action_cose_hex)
        tag = cbor2.loads(cose_bytes)
        if not isinstance(tag, cbor2.CBORTag) or tag.tag != 18:
            raise APIError("invalid_action_signature", "Expected COSE_Sign1 tag 18", status=400)
        prot = cbor2.loads(tag.value[0])
        kid = prot.get(4)
        if not isinstance(kid, bytes) or len(kid) != 16:
            raise APIError("invalid_action_signature", "Missing 16-byte device kid", status=400)
        kid_hex = kid.hex()

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            dev = con.execute("SELECT * FROM devices WHERE device_key_id_hex = ?", (kid_hex,)).fetchone()
            if not dev or dev["status"] != "active":
                raise APIError("device_not_active", "Enrolled device is not active", status=403)
            creator = con.execute(
                "SELECT * FROM creators WHERE creator_id_hex = ? AND status = 'active'",
                (dev["creator_id_hex"],),
            ).fetchone()
            if not creator:
                raise APIError("creator_not_active", "Creator account is not active", status=403)

            # Enforce active CreatorBindingV1 validity window consistently with capture registration
            binding_row = con.execute(
                """
                SELECT issued_at, valid_until FROM creator_bindings
                WHERE (binding_id = ? AND ? IS NOT NULL) OR (? IS NULL AND device_key_id_hex = ?)
                ORDER BY binding_revision DESC, rowid DESC LIMIT 1
                """,
                (dev["active_binding_id"], dev["active_binding_id"], dev["active_binding_id"], kid_hex),
            ).fetchone()
            if not binding_row:
                raise APIError("binding_expired", "No valid creator binding found for device", status=403)
            now_dt = datetime.now(timezone.utc)
            iss_dt = datetime.fromisoformat(binding_row["issued_at"].replace("Z", "+00:00"))
            val_dt = datetime.fromisoformat(binding_row["valid_until"].replace("Z", "+00:00"))
            if not (iss_dt <= now_dt <= val_dt):
                raise APIError("binding_expired", "Device creator binding is expired; renew binding before Studio sign-in", status=403)

            pub = sec1_to_pubkey(bytes(dev["device_pubkey_sec1"]))
            payload_bytes, verified_kid = cose_verify1_es256(cose_bytes, pub)
            if verified_kid != kid:
                raise APIError("invalid_action_signature", "COSE kid mismatch", status=403)
            payload = cbor2.loads(payload_bytes)
            if not isinstance(payload, dict) or payload.get("v") != 1 or payload.get("type") != "studio_login_approve_v1":
                raise APIError("invalid_action_payload", "Expected studio_login_approve_v1 payload", status=400)
            if payload.get("device_key_id") != kid or payload.get("creator_id") != bytes.fromhex(creator["creator_id_hex"]):
                raise APIError("identity_mismatch", "Studio approval identity does not match enrolled device", status=403)

            login_id = str(payload.get("login_id") or "").strip()
            ch = payload.get("challenge_id")
            if not login_id or not isinstance(ch, bytes) or len(ch) != 16:
                raise APIError("invalid_studio_login", "Missing login_id or 16-byte challenge_id", status=400)
            ch_hex = ch.hex()

            row = con.execute(
                "SELECT * FROM studio_login_sessions WHERE login_id = ?",
                (login_id,),
            ).fetchone()
            if not row or float(row["expires_at"]) <= time.time():
                raise APIError("studio_login_expired", "Studio sign-in code is unknown or expired", status=410)
            if not hmac.compare_digest(str(row["challenge_hex"]), ch_hex):
                raise APIError("studio_challenge_mismatch", "Studio login challenge mismatch", status=403)
            # Require signed confirmation_phrase AND browser_origin parity so the signed approval proves
            # the creator saw the exact browser destination & confirmation phrase before Face ID!
            signed_phrase = payload.get("confirmation_phrase")
            if not isinstance(signed_phrase, str) or not hmac.compare_digest(signed_phrase.strip().lower(), str(row["confirmation_phrase"]).lower()):
                raise APIError("studio_phrase_mismatch", "Signed confirmation phrase does not match pending browser session", status=403)
            recorded_origin = str(row["browser_origin"] or "").strip().rstrip("/").lower()
            if recorded_origin:
                signed_origin = payload.get("browser_origin")
                if not isinstance(signed_origin, str) or not hmac.compare_digest(signed_origin.strip().rstrip("/").lower(), recorded_origin):
                    raise APIError("studio_origin_mismatch", "Signed browser destination does not match pending browser session", status=403)
            if row["status"] != "pending":
                raise APIError("studio_login_already_used", "Studio sign-in code has already been used", status=409)

            cur = con.execute(
                """
                UPDATE studio_login_sessions
                SET status = 'approved', creator_id_hex = ?, approved_device_key_id_hex = ?
                WHERE login_id = ? AND status = 'pending' AND expires_at > ?
                """,
                (creator["creator_id_hex"], kid_hex, login_id, time.time()),
            )
            if cur.rowcount != 1:
                raise APIError("studio_login_already_used", "Studio sign-in could not be approved", status=409)

            self._log_security_event(
                con,
                creator["creator_id_hex"],
                "studio_login_approved",
                actor_device_key_id_hex=kid_hex,
                details={"login_id": login_id},
            )
            con.execute("COMMIT")
            return {
                "login_id": login_id,
                "status": "approved",
                "confirmation_phrase": row["confirmation_phrase"],
                "verified_handle": creator["verified_handle"],
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def poll_studio_login(self, login_id: str, browser_poll_token: str, session_ttl_seconds: int = 3600) -> dict:
        """
        Browser-bound poll for an approved Studio login.
        Requires the exact `browser_poll_token` returned to the initiating browser tab, atomically consumes
        the approved login once, and mints a server-side `studio_sessions` token for an HttpOnly cookie.
        """
        clean_id = (login_id or "").strip()
        clean_tok = (browser_poll_token or "").strip()
        if not clean_id or not clean_tok:
            raise APIError("invalid_poll_request", "login_id and browser_poll_token are required", status=400)
        tok_hash = hashlib.sha256(clean_tok.encode("utf-8")).hexdigest()

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute("SELECT * FROM studio_login_sessions WHERE login_id = ?", (clean_id,)).fetchone()
            if not row or not row["browser_poll_token_hash_hex"] or not hmac.compare_digest(row["browser_poll_token_hash_hex"], tok_hash):
                raise APIError("studio_login_unauthorized", "Invalid studio login poll credentials", status=403)
            now_ts = time.time()
            if float(row["expires_at"]) <= now_ts:
                raise APIError("studio_login_expired", "Studio sign-in session expired", status=410)
            if row["status"] == "pending":
                con.execute("COMMIT")
                return {
                    "status": "pending",
                    "expires_in_seconds": max(1, int(float(row["expires_at"]) - now_ts)),
                }
            if row["status"] != "approved" or int(row["consumed"] or 0) != 0:
                raise APIError("studio_login_already_used", "Studio sign-in session was already consumed", status=409)

            cur = con.execute(
                "UPDATE studio_login_sessions SET consumed = 1 WHERE login_id = ? AND status = 'approved' AND consumed = 0",
                (clean_id,),
            )
            if cur.rowcount != 1:
                raise APIError("studio_login_already_used", "Studio sign-in session was already consumed", status=409)

            cid = row["creator_id_hex"]
            dkid = row["approved_device_key_id_hex"]
            creator = con.execute("SELECT * FROM creators WHERE creator_id_hex = ? AND status = 'active'", (cid,)).fetchone()
            dev = con.execute("SELECT status FROM devices WHERE device_key_id_hex = ?", (dkid,)).fetchone()
            if not creator or not dev or dev["status"] != "active":
                raise APIError("device_not_active", "Approving device or creator is no longer active", status=403)

            session_ttl = max(300, min(86400, int(session_ttl_seconds)))
            raw_session = f"pcst_{os.urandom(32).hex()}"
            sess_hash = hashlib.sha256(raw_session.encode("utf-8")).hexdigest()
            con.execute(
                """
                INSERT INTO studio_sessions (
                    session_token_hash_hex, creator_id_hex, device_key_id_hex, expires_at, revoked, created_at
                ) VALUES (?, ?, ?, ?, 0, ?)
                """,
                (sess_hash, cid, dkid, now_ts + session_ttl, utc_iso()),
            )
            self._log_security_event(
                con,
                cid,
                "studio_session_created",
                actor_device_key_id_hex=dkid,
                details={"login_id": clean_id},
            )
            con.execute("COMMIT")
            return {
                "status": "authenticated",
                "session_token": raw_session,
                "expires_in_seconds": session_ttl,
                "verified_handle": creator["verified_handle"],
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def _resolve_active_studio_session(self, con: sqlite3.Connection, session_token: str) -> tuple[sqlite3.Row, sqlite3.Row, sqlite3.Row]:
        clean = (session_token or "").strip()
        if not clean:
            raise APIError("studio_unauthorized", "Not signed in to Creator Studio", status=401)
        shash = hashlib.sha256(clean.encode("utf-8")).hexdigest()
        sess = con.execute(
            "SELECT * FROM studio_sessions WHERE session_token_hash_hex = ?",
            (shash,),
        ).fetchone()
        if not sess or int(sess["revoked"]) != 0 or float(sess["expires_at"]) <= time.time():
            raise APIError("studio_unauthorized", "Studio session expired or signed out", status=401)
        dev = con.execute("SELECT * FROM devices WHERE device_key_id_hex = ?", (sess["device_key_id_hex"],)).fetchone()
        if not dev or dev["status"] != "active":
            raise APIError("studio_unauthorized", "Approving device is no longer active", status=401)
        if dev["active_binding_id"]:
            b_row = con.execute(
                "SELECT valid_until FROM creator_bindings WHERE binding_id = ?",
                (dev["active_binding_id"],),
            ).fetchone()
            if b_row and b_row["valid_until"]:
                try:
                    val_dt = datetime.fromisoformat(str(b_row["valid_until"]).replace("Z", "+00:00"))
                    if val_dt <= datetime.now(timezone.utc):
                        raise APIError("studio_unauthorized", "Device creator binding has expired; renew in the ProofCam app.", status=401)
                except ValueError:
                    pass
        creator = con.execute(
            "SELECT * FROM creators WHERE creator_id_hex = ? AND status = 'active'",
            (sess["creator_id_hex"],),
        ).fetchone()
        if not creator:
            raise APIError("studio_unauthorized", "Creator account is not active", status=401)
        return sess, dev, creator

    def get_studio_me(self, session_token: str) -> dict:
        """Return authenticated creator profile, devices, visibility settings, and recent security events."""
        con = self._connect()
        try:
            sess, dev, creator = self._resolve_active_studio_session(con, session_token)
            cid = creator["creator_id_hex"]
            devices = [
                {
                    "device_key_id_hex": r["device_key_id_hex"],
                    "device_label": r["device_label"],
                    "status": r["status"],
                    "enrolled_at": r["enrolled_at"],
                    "is_approving_device": r["device_key_id_hex"] == dev["device_key_id_hex"],
                }
                for r in con.execute(
                    """
                    SELECT device_key_id_hex, device_label, status, enrolled_at
                    FROM devices WHERE creator_id_hex = ? ORDER BY enrolled_at DESC
                    """,
                    (cid,),
                ).fetchall()
            ]
            rk_cnt = int(
                con.execute(
                    "SELECT COUNT(*) FROM creator_recovery_keys WHERE creator_id_hex = ? AND status = 'active'",
                    (cid,),
                ).fetchone()[0]
            )
            events = [
                {
                    "event_type": r["event_type"],
                    "created_at": r["created_at"],
                }
                for r in con.execute(
                    "SELECT event_type, created_at FROM security_events WHERE creator_id_hex = ? ORDER BY event_id DESC LIMIT 10",
                    (cid,),
                ).fetchall()
            ]
            now_dt = datetime.now(timezone.utc)
            social_accounts = []
            for sr in con.execute(
                """
                SELECT provider, verified_username, canonical_profile_url, verified_at, last_rechecked_at, assurance_expires_at
                FROM creator_social_identities
                WHERE creator_id_hex = ? AND status = 'active'
                ORDER BY verified_at ASC
                """,
                (cid,),
            ).fetchall():
                checked_at = sr["last_rechecked_at"] or sr["verified_at"]
                exp_iso = sr["assurance_expires_at"]
                assoc_status = "confirmed"
                if exp_iso:
                    try:
                        if datetime.fromisoformat(exp_iso.replace("Z", "+00:00")) <= now_dt:
                            assoc_status = "recheck_due"
                    except ValueError:
                        assoc_status = "recheck_due"
                social_accounts.append({
                    "provider": sr["provider"],
                    "username": sr["verified_username"],
                    "url": sr["canonical_profile_url"],
                    "verified_at": checked_at,
                    "assurance_expires_at": exp_iso,
                    "status": assoc_status,
                })
            bare_handle = creator["verified_handle"].lstrip("@")
            return {
                "authenticated": True,
                "verified_handle": creator["verified_handle"],
                "display_name": creator["display_name"],
                "official_links": json.loads(creator["official_links_json"]),
                "verification_method": creator["verification_method"],
                "public_profile_enabled": bool(creator["public_profile_enabled"]),
                "public_profile_indexable": bool(creator["public_profile_indexable"]),
                "public_profile_path": f"/@{bare_handle}",
                "social_accounts": social_accounts,
                "devices": devices,
                "active_recovery_key_count": rk_cnt,
                "recent_security_events": events,
                "session_expires_in_seconds": max(1, int(float(sess["expires_at"]) - time.time())),
            }
        finally:
            con.close()

    def update_studio_public_profile_settings(
        self,
        session_token: str,
        *,
        public_profile_enabled: bool,
        public_profile_indexable: bool = False,
    ) -> dict:
        """Toggle opt-in public creator profile visibility (`proofcam.me/@handle`) from an authenticated Studio session."""
        if not isinstance(public_profile_enabled, bool) or not isinstance(public_profile_indexable, bool):
            raise APIError("invalid_boolean", "public_profile_enabled must be an explicit JSON boolean", status=400)
        enabled_int = 1 if public_profile_enabled else 0
        # Beta privacy policy (Round 33): keep all public profiles non-indexable until indexing policy ships.
        indexable_int = 0
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            _, dev, creator = self._resolve_active_studio_session(con, session_token)
            cid = creator["creator_id_hex"]
            con.execute(
                "UPDATE creators SET public_profile_enabled = ?, public_profile_indexable = ? WHERE creator_id_hex = ?",
                (enabled_int, indexable_int, cid),
            )
            self._log_security_event(
                con,
                cid,
                "public_profile_settings_updated",
                actor_device_key_id_hex=dev["device_key_id_hex"],
                details={"public_profile_enabled": bool(enabled_int), "public_profile_indexable": bool(indexable_int)},
            )
            con.execute("COMMIT")
            bare_handle = creator["verified_handle"].lstrip("@")
            return {
                "verified_handle": creator["verified_handle"],
                "public_profile_enabled": bool(enabled_int),
                "public_profile_indexable": bool(indexable_int),
                "public_profile_path": f"/@{bare_handle}",
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def studio_start_social_link(
        self,
        session_token: str,
        *,
        provider: str,
        username: str,
        ttl_seconds: int = 600,
    ) -> dict:
        """Start a social-account verification post challenge for an ALREADY signed-in Creator Studio user (H15.7)."""
        prov = (provider or "").strip().lower()
        verifier = self.social_verifiers.get(prov)
        if verifier is None:
            raise APIError("unsupported_provider", f"Unsupported social provider: {provider!r}", status=400)
        if not getattr(verifier, "is_available", False):
            raise APIError(
                f"{prov}_provider_unavailable",
                f"{prov.upper()} verification is temporarily unavailable. You can verify with Bluesky instead.",
                status=503,
            )
        try:
            clean_username, _ = verifier.normalize_username(username)
        except SocialVerificationError as e:
            raise APIError(e.code, e.message, status=e.status, retryable=e.retryable) from e

        ttl = max(300, min(900, int(ttl_seconds)))
        challenge_code = generate_challenge_code(prov)
        cid_chal = f"slk-{uuid.uuid4().hex[:16]}"
        now_ts = time.time()
        exp_ts = now_ts + ttl
        now_iso = utc_iso()

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            _, _, creator = self._resolve_active_studio_session(con, session_token)
            creator_id_hex = creator["creator_id_hex"]
            handle = creator["verified_handle"]
            handle_for_post = handle.replace(".", "·") if (prov == "x" and "." in handle) else handle
            expected_post_text = (
                f"I'm confirming @{clean_username} for my {handle_for_post} Proofile on ProofCam.\n"
                f"ProofCam verification: {challenge_code}"
            )
            post_intent_url = verifier.build_post_intent_url(expected_post_text)
            con.execute(
                "DELETE FROM studio_social_link_challenges WHERE expires_at < ? AND consumed = 0",
                (now_ts - 3600,),
            )
            con.execute(
                """
                INSERT INTO studio_social_link_challenges (
                    challenge_id, creator_id_hex, provider, username, challenge_code,
                    expected_post_text, created_ts, expires_at, consumed, cancelled, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)
                """,
                (cid_chal, creator_id_hex, prov, clean_username, challenge_code, expected_post_text, now_ts, exp_ts, now_iso),
            )
            con.execute("COMMIT")
            return {
                "link_challenge_id": cid_chal,
                "provider": prov,
                "username": clean_username,
                "verified_handle": handle,
                "challenge_code": challenge_code,
                "post_text": expected_post_text,
                "post_intent_url": post_intent_url,
                "expires_in_seconds": ttl,
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def studio_complete_social_link(
        self,
        session_token: str,
        *,
        link_challenge_id: str,
        post_url: str,
    ) -> dict:
        """Verify the signed-in creator's X/Bluesky post via official API and bind it to their existing creator account."""
        cid_chal = (link_challenge_id or "").strip()
        if not cid_chal:
            raise APIError("invalid_link_request", "link_challenge_id is required", status=400)

        con_pre = self._connect()
        try:
            _, _, creator_pre = self._resolve_active_studio_session(con_pre, session_token)
            row = con_pre.execute(
                "SELECT * FROM studio_social_link_challenges WHERE challenge_id = ?",
                (cid_chal,),
            ).fetchone()
        finally:
            con_pre.close()

        if not row or row["creator_id_hex"] != creator_pre["creator_id_hex"]:
            raise APIError("link_challenge_not_found", "Social link challenge not found for your account.", status=404)
        if int(row["cancelled"] or 0) != 0:
            raise APIError("link_challenge_cancelled", "This verification challenge was cancelled.", status=409)
        if int(row["consumed"] or 0) != 0:
            # H16.0 Idempotent lost-response replay for the authenticated creator!
            con_id = self._connect()
            try:
                linked_row = con_id.execute(
                    """
                    SELECT provider, verified_username, canonical_profile_url, verified_at, assurance_expires_at
                    FROM creator_social_identities
                    WHERE creator_id_hex = ? AND provider = ? AND lower(verified_username) = lower(?) AND status = 'active'
                    """,
                    (creator_pre["creator_id_hex"], row["provider"], row["username"]),
                ).fetchone()
            finally:
                con_id.close()
            if linked_row:
                return {
                    "linked": True,
                    "idempotent_replay": True,
                    "provider": linked_row["provider"],
                    "verified_username": linked_row["verified_username"],
                    "canonical_profile_url": linked_row["canonical_profile_url"],
                    "verified_at": linked_row["verified_at"],
                    "assurance_expires_at": linked_row["assurance_expires_at"],
                    "verified_handle": creator_pre["verified_handle"],
                }
            raise APIError("link_challenge_consumed", "This verification challenge was already completed.", status=409)
        if float(row["expires_at"]) <= time.time():
            raise APIError("link_challenge_expired", "Verification challenge expired (10 min limit). Generate a fresh post.", status=410)

        if int(row["attempt_count"] or 0) >= 5:
            raise APIError("too_many_attempts", "Too many failed verification attempts for this link challenge. Generate a fresh post.", status=429)

        prov = str(row["provider"])
        verifier = self.social_verifiers.get(prov)
        if verifier is None or not getattr(verifier, "is_available", False):
            raise APIError(f"{prov}_provider_unavailable", f"{prov.upper()} verification is temporarily unavailable.", status=503)

        # Red-Team B P0-2: Reserve paid provider budget ONLY AFTER local URL/username validation passes!
        verify_kwargs = {
            "expected_username": str(row["username"]),
            "post_url": post_url,
            "expected_text": str(row["expected_post_text"]),
            "challenge_created_ts": float(row["created_ts"]),
            "challenge_expires_ts": float(row["expires_at"]),
        }
        sig = inspect.signature(verifier.verify_post)
        if "before_upstream_call" in sig.parameters:
            verify_kwargs["before_upstream_call"] = lambda: self._reserve_paid_provider_budget(prov)
        else:
            self._reserve_paid_provider_budget(prov)
        try:
            verified_post = verifier.verify_post(**verify_kwargs)
        except SocialVerificationError as e:
            con_fail = self._connect()
            try:
                con_fail.execute("BEGIN IMMEDIATE")
                con_fail.execute(
                    "UPDATE studio_social_link_challenges SET attempt_count = COALESCE(attempt_count, 0) + 1 WHERE challenge_id = ?",
                    (cid,),
                )
                con_fail.execute("COMMIT")
            except Exception:
                if con_fail.in_transaction:
                    con_fail.execute("ROLLBACK")
            finally:
                con_fail.close()
            raise APIError(e.code, e.message, status=e.status, retryable=e.retryable) from e

        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            _, dev, creator = self._resolve_active_studio_session(con, session_token)
            creator_id_hex = creator["creator_id_hex"]
            cur = con.execute(
                """
                UPDATE studio_social_link_challenges
                SET consumed = 1
                WHERE challenge_id = ? AND creator_id_hex = ? AND consumed = 0 AND cancelled = 0 AND expires_at > ?
                """,
                (cid_chal, creator_id_hex, time.time()),
            )
            if cur.rowcount != 1:
                linked_row = con.execute(
                    """
                    SELECT provider, verified_username, canonical_profile_url, verified_at, assurance_expires_at
                    FROM creator_social_identities
                    WHERE creator_id_hex = ? AND provider = ? AND provider_subject_id = ? AND status = 'active'
                    """,
                    (creator_id_hex, verified_post.provider, verified_post.provider_subject_id),
                ).fetchone()
                if linked_row:
                    con.execute("COMMIT")
                    return {
                        "linked": True,
                        "idempotent_replay": True,
                        "provider": linked_row["provider"],
                        "verified_username": linked_row["verified_username"],
                        "canonical_profile_url": linked_row["canonical_profile_url"],
                        "verified_at": linked_row["verified_at"],
                        "assurance_expires_at": linked_row["assurance_expires_at"],
                        "verified_handle": creator["verified_handle"],
                    }
                raise APIError("link_challenge_consumed", "Verification challenge expired or already completed.", status=409)

            used_post = con.execute(
                "SELECT creator_id_hex FROM used_social_posts WHERE provider = ? AND post_id = ?",
                (verified_post.provider, verified_post.post_id),
            ).fetchone()
            if used_post:
                raise APIError("post_already_used", "This social post was already used for verification.", status=409)

            existing_sub = con.execute(
                "SELECT creator_id_hex, canonical_profile_url FROM creator_social_identities WHERE provider = ? AND provider_subject_id = ?",
                (verified_post.provider, verified_post.provider_subject_id),
            ).fetchone()
            if existing_sub and existing_sub["creator_id_hex"] != creator_id_hex:
                raise APIError(
                    "social_account_already_registered",
                    "This social account is already linked to a different ProofCam creator.",
                    status=409,
                )

            now_dt = datetime.now(timezone.utc)
            now_iso = utc_iso(now_dt)
            assurance_exp_iso = utc_iso(now_dt + timedelta(days=30))
            prior_canon_lower = str(existing_sub["canonical_profile_url"]).rstrip("/").lower() if existing_sub else ""
            if existing_sub:
                con.execute(
                    """
                    UPDATE creator_social_identities
                    SET verified_username = ?, canonical_profile_url = ?, last_rechecked_at = ?, assurance_expires_at = ?, status = 'active'
                    WHERE provider = ? AND provider_subject_id = ?
                    """,
                    (
                        verified_post.verified_username,
                        verified_post.canonical_profile_url,
                        now_iso,
                        assurance_exp_iso,
                        verified_post.provider,
                        verified_post.provider_subject_id,
                    ),
                )
            else:
                con.execute(
                    """
                    INSERT INTO creator_social_identities (
                        provider, provider_subject_id, creator_id_hex, verified_username,
                        canonical_profile_url, verification_method, verified_at, last_rechecked_at,
                        assurance_expires_at, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active')
                    """,
                    (
                        verified_post.provider,
                        verified_post.provider_subject_id,
                        creator_id_hex,
                        verified_post.verified_username,
                        verified_post.canonical_profile_url,
                        verified_post.verification_method,
                        now_iso,
                        now_iso,
                        assurance_exp_iso,
                    ),
                )

            con.execute(
                "INSERT INTO used_social_posts (provider, post_id, creator_id_hex, used_at) VALUES (?, ?, ?, ?)",
                (verified_post.provider, verified_post.post_id, creator_id_hex, now_iso),
            )

            # Update creator's official_links (replace prior URL on rename, or append up to 5 links)
            links = json.loads(creator["official_links_json"] or "[]")
            canon_lower = verified_post.canonical_profile_url.rstrip("/").lower()
            links_changed = False
            if prior_canon_lower and prior_canon_lower != canon_lower:
                new_links = []
                for u in links:
                    if isinstance(u, str) and u.rstrip("/").lower() == prior_canon_lower:
                        new_links.append(verified_post.canonical_profile_url)
                        links_changed = True
                    else:
                        new_links.append(u)
                links = new_links
            if not any(isinstance(u, str) and u.rstrip("/").lower() == canon_lower for u in links):
                if len(links) < 5:
                    links.append(verified_post.canonical_profile_url)
                    links_changed = True
            if links_changed:
                con.execute(
                    "UPDATE creators SET official_links_json = ? WHERE creator_id_hex = ?",
                    (json.dumps(links), creator_id_hex),
                )
                con.execute(
                    """
                    INSERT INTO creator_profile_revisions (
                        creator_id_hex, verified_handle, display_name, official_links_json, verification_method, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (creator_id_hex, creator["verified_handle"], creator["display_name"], json.dumps(links), creator["verification_method"], now_iso),
                )
            # H16.1 + H83.2 Binding sync: ALWAYS issue fresh immutable CreatorBindingV1 revisions for all
            # active enrolled devices after social confirmation/renewal (even if the URL stayed identical!)
            updated_creator = con.execute("SELECT * FROM creators WHERE creator_id_hex = ?", (creator_id_hex,)).fetchone()
            for active_dev in con.execute(
                "SELECT * FROM devices WHERE creator_id_hex = ? AND status = 'active'",
                (creator_id_hex,),
            ).fetchall():
                self._issue_fresh_binding_locked(con, updated_creator, active_dev)

            self._log_security_event(
                con,
                creator_id_hex,
                f"studio_social_linked_{verified_post.provider}",
                actor_device_key_id_hex=dev["device_key_id_hex"],
                details={"provider": verified_post.provider, "verified_username": verified_post.verified_username},
            )
            con.execute("COMMIT")
            return {
                "linked": True,
                "provider": verified_post.provider,
                "verified_username": verified_post.verified_username,
                "canonical_profile_url": verified_post.canonical_profile_url,
                "verified_at": now_iso,
                "assurance_expires_at": assurance_exp_iso,
                "verified_handle": creator["verified_handle"],
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def studio_cancel_social_link(self, session_token: str, *, link_challenge_id: str) -> dict:
        cid_chal = (link_challenge_id or "").strip()
        if not cid_chal:
            return {"cancelled": True}
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            _, _, creator = self._resolve_active_studio_session(con, session_token)
            con.execute(
                "UPDATE studio_social_link_challenges SET cancelled = 1 WHERE challenge_id = ? AND creator_id_hex = ? AND consumed = 0",
                (cid_chal, creator["creator_id_hex"]),
            )
            con.execute("COMMIT")
            return {"cancelled": True}
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def logout_studio_session(self, session_token: str | None) -> dict:
        if not session_token:
            return {"signed_out": True}
        shash = hashlib.sha256(session_token.strip().encode("utf-8")).hexdigest()
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            sess = con.execute(
                "SELECT creator_id_hex, device_key_id_hex FROM studio_sessions WHERE session_token_hash_hex = ? AND revoked = 0",
                (shash,),
            ).fetchone()
            con.execute("UPDATE studio_sessions SET revoked = 1 WHERE session_token_hash_hex = ?", (shash,))
            if sess:
                self._log_security_event(
                    con,
                    sess["creator_id_hex"],
                    "studio_session_logged_out",
                    actor_device_key_id_hex=sess["device_key_id_hex"],
                )
            con.execute("COMMIT")
            return {"signed_out": True}
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def set_creator_public_profile_admin(
        self,
        creator_id_hex: str,
        *,
        public_profile_enabled: bool,
        public_profile_indexable: bool = False,
    ) -> dict:
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            cur = con.execute(
                "UPDATE creators SET public_profile_enabled = ?, public_profile_indexable = ? WHERE creator_id_hex = ? AND status = 'active'",
                (1 if public_profile_enabled else 0, 1 if (public_profile_enabled and public_profile_indexable) else 0, creator_id_hex.lower()),
            )
            if cur.rowcount != 1:
                raise LookupError("Active creator not found")
            con.execute("COMMIT")
            return {
                "creator_id_hex": creator_id_hex.lower(),
                "public_profile_enabled": bool(public_profile_enabled),
                "public_profile_indexable": bool(public_profile_enabled and public_profile_indexable),
            }
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def get_public_creator_profile(self, raw_handle: str) -> dict | None:
        """
        Opt-In Public Creator Profile (`GET /v1/creators/public/<handle>` — H14.2).
        Privacy invariants:
        - Strictly opt-in (`public_profile_enabled == 1`); returns None (uniform 404) otherwise.
        - Case-insensitive canonical handle lookup.
        - NEVER returns creator_id, device keys, device counts, capture counts, or activity timestamps.
        - Explicitly distinguishes `domain_verified` links from `creator_supplied` links!
        """
        cleaned = (raw_handle or "").strip()
        if not cleaned:
            return None
        if not cleaned.startswith("@"):
            cleaned = "@" + cleaned
        if not HANDLE_RE.match(cleaned):
            return None

        con = self._connect()
        try:
            row = con.execute(
                """
                SELECT creator_id_hex, verified_handle, display_name, official_links_json, verification_method,
                       verified_domain, public_profile_enabled, public_profile_indexable
                FROM creators
                WHERE lower(verified_handle) = lower(?) AND status = 'active'
                """,
                (cleaned,),
            ).fetchone()
            if not row or int(row["public_profile_enabled"] or 0) != 1:
                return None

            social_rows = con.execute(
                """
                SELECT provider, verified_username, canonical_profile_url, verified_at, last_rechecked_at, assurance_expires_at
                FROM creator_social_identities
                WHERE creator_id_hex = ? AND status = 'active'
                ORDER BY verified_at ASC
                """,
                (row["creator_id_hex"],),
            ).fetchall()
            now_dt = datetime.now(timezone.utc)
            verified_social_urls: set[str] = set()
            verified_social_accounts: list[dict[str, str | None]] = []
            for sr in social_rows:
                checked_at = sr["last_rechecked_at"] or sr["verified_at"]
                exp_iso = sr["assurance_expires_at"]
                if exp_iso:
                    try:
                        exp_dt = datetime.fromisoformat(exp_iso.replace("Z", "+00:00"))
                        assoc_status = "confirmed" if exp_dt > now_dt else "recheck_due"
                    except ValueError:
                        assoc_status = "recheck_due"
                else:
                    assoc_status = "confirmed"
                if assoc_status == "confirmed":
                    verified_social_urls.add(str(sr["canonical_profile_url"]).rstrip("/").lower())
                verified_social_accounts.append({
                    "provider": sr["provider"],
                    "username": sr["verified_username"],
                    "url": sr["canonical_profile_url"],
                    "verified_at": checked_at,
                    "assurance_expires_at": exp_iso,
                    "status": assoc_status,
                })

            raw_links = json.loads(row["official_links_json"] or "[]")
            verified_dom = (row["verified_domain"] or "").strip().lower()
            is_dns_verified = str(row["verification_method"] or "") == "dns_txt_v1"
            links_out: list[dict[str, str]] = []
            for url in raw_links:
                try:
                    clean_u, host = _validate_https_url(url, max_len=256)
                except APIError:
                    continue
                if clean_u.rstrip("/").lower() in verified_social_urls:
                    assurance = "account_verified"
                elif is_dns_verified and verified_dom and (host == verified_dom or host.endswith("." + verified_dom)):
                    assurance = "domain_verified"
                else:
                    assurance = "creator_supplied"
                links_out.append({"url": clean_u, "assurance": assurance})

            return {
                "v": 1,
                "handle": row["verified_handle"],
                "display_name": row["display_name"],
                "public_profile_indexable": False,
                "verification": {
                    "method": row["verification_method"],
                    "domain_control_verified": bool(is_dns_verified and verified_dom),
                    "verified_domain": verified_dom if (is_dns_verified and verified_dom) else None,
                    "social_accounts": verified_social_accounts,
                },
                "links": links_out,
            }
        finally:
            con.close()

    def create_live_proof_request(
        self,
        *,
        media_kind: object = "photo",
        prompt_key: object = "fresh_scene",
        expected_handle: object = None,
        now: float | None = None,
    ) -> dict:
        """Create a single-use, 5-minute, service-signed LiveProofRequestV1 challenge (Hardened H85.1)."""
        if not isinstance(media_kind, str):
            raise APIError("unsupported_media_kind", "media_kind must be a string ('photo')", status=400)
        mk = media_kind.strip().lower()
        if mk != "photo":
            raise APIError("unsupported_media_kind", "Only media_kind='photo' is supported in LiveProofRequestV1", status=400)
        if not isinstance(prompt_key, str):
            raise APIError("invalid_prompt_key", "prompt_key must be a string", status=400)
        pk = prompt_key.strip()
        if pk not in LIVE_PROOF_PROMPTS:
            raise APIError("invalid_prompt_key", "Prompt key is not in the curated LiveProofRequestV1 catalog", status=400)
        prompt_text = LIVE_PROOF_PROMPTS[pk]

        clean_expected: str | None = None
        if expected_handle is not None:
            if not isinstance(expected_handle, str):
                raise APIError("invalid_expected_handle", "expected_handle must be a string or null", status=400)
            raw_h = expected_handle.strip()
            if raw_h:
                cand = raw_h if raw_h.startswith("@") else f"@{raw_h}"
                body = cand[1:]
                if not HANDLE_RE.match(cand) or body in (".", "..") or ".." in body:
                    raise APIError("invalid_expected_handle", "expected_handle must be a valid @handle (2-32 chars)", status=400)
                clean_expected = cand

        now_ts = time.time() if now is None else float(now)
        issued_dt = datetime.fromtimestamp(now_ts, tz=timezone.utc)
        expires_ts = now_ts + LIVE_REQUEST_TTL_SECONDS
        expires_dt = datetime.fromtimestamp(expires_ts, tz=timezone.utc)
        issued_iso = utc_iso(issued_dt)
        expires_iso = utc_iso(expires_dt)

        req_id_bytes = os.urandom(16)
        req_id_hex = req_id_bytes.hex()
        nonce_bytes = os.urandom(16)
        nonce_hex = nonce_bytes.hex()
        status_token = os.urandom(32).hex()
        status_token_hash_hex = hashlib.sha256(status_token.encode("ascii")).hexdigest()
        prompt_digest = hashlib.sha256(pk.encode("utf-8") + b"\x00" + prompt_text.encode("utf-8")).digest()

        cbor_payload = {
            "v": 1,
            "type": "live_proof_request_v1",
            "log_id": self.log_id,
            "request_id": req_id_bytes,
            "request_nonce": nonce_bytes,
            "media_kind": mk,
            "prompt_key": pk,
            "prompt_text": prompt_text,
            "prompt_digest_sha256": prompt_digest,
            "expected_handle": clean_expected,
            "issued_at": issued_iso,
            "expires_at": expires_iso,
            "service_signing_key_id": self.service_kid,
        }

        con = self._connect()
        try:
            # Check active capacity BEFORE running ECDSA P-256 signing or acquiring a write lock!
            active_count = int(
                con.execute(
                    "SELECT COUNT(*) FROM live_proof_requests WHERE status = 'pending' AND expires_ts > ?",
                    (now_ts,),
                ).fetchone()[0]
            )
            if active_count >= MAX_ACTIVE_LIVE_REQUESTS:
                raise APIError(
                    "live_requests_capacity",
                    "Too many active live proof requests right now; retry shortly",
                    status=503,
                    retryable=True,
                )

            signed_cose = cose_sign1_es256(cbor_canonical(cbor_payload), self.service_priv, self.service_kid)

            con.execute("BEGIN IMMEDIATE")
            active_locked = int(
                con.execute(
                    "SELECT COUNT(*) FROM live_proof_requests WHERE status = 'pending' AND expires_ts > ?",
                    (now_ts,),
                ).fetchone()[0]
            )
            if active_locked >= MAX_ACTIVE_LIVE_REQUESTS:
                con.rollback()
                raise APIError(
                    "live_requests_capacity",
                    "Too many active live proof requests right now; retry shortly",
                    status=503,
                    retryable=True,
                )
            con.execute(
                """
                INSERT INTO live_proof_requests (
                    request_id, request_nonce_hex, media_kind, prompt_key, prompt_text,
                    prompt_digest_hex, expected_handle, issued_at, expires_at, expires_ts,
                    status, status_token_hash_hex, signed_request_cose
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (
                    req_id_hex,
                    nonce_hex,
                    mk,
                    pk,
                    prompt_text,
                    prompt_digest.hex(),
                    clean_expected,
                    issued_iso,
                    expires_iso,
                    expires_ts,
                    status_token_hash_hex,
                    signed_cose,
                ),
            )
            con.commit()
        except APIError:
            raise
        except Exception:
            if con.in_transaction:
                con.rollback()
            raise
        finally:
            con.close()

        return {
            "v": 1,
            "request_id": req_id_hex,
            "media_kind": mk,
            "prompt_key": pk,
            "prompt_text": prompt_text,
            "expected_handle": clean_expected,
            "issued_at": issued_iso,
            "expires_at": expires_iso,
            "status": "pending",
            "signed_request_cose_hex": signed_cose.hex(),
            "status_token": status_token,
        }

    def get_live_proof_request(
        self,
        request_id_hex: str,
        *,
        status_token: str | None = None,
        now: float | None = None,
    ) -> dict | None:
        """Fetch safe public challenge fields for a LiveProofRequestV1 (never leaks requester-only secrets)."""
        rid = str(request_id_hex or "").strip().lower()
        if not LIVE_REQUEST_ID_RE.match(rid):
            return None
        now_ts = time.time() if now is None else float(now)
        con = self._connect()
        try:
            row = con.execute(
                """
                SELECT request_id, media_kind, prompt_key, prompt_text, expected_handle,
                       issued_at, expires_at, expires_ts, status, status_token_hash_hex,
                       signed_request_cose, fulfilled_at
                FROM live_proof_requests
                WHERE request_id = ?
                """,
                (rid,),
            ).fetchone()
            if row is None:
                return None
            eff_status = row["status"]
            if eff_status == "pending" and now_ts >= float(row["expires_ts"]):
                eff_status = "expired"
            out = {
                "v": 1,
                "request_id": row["request_id"],
                "media_kind": row["media_kind"],
                "prompt_key": row["prompt_key"],
                "prompt_text": row["prompt_text"],
                "expected_handle": row["expected_handle"],
                "issued_at": row["issued_at"],
                "expires_at": row["expires_at"],
                "status": eff_status,
                "signed_request_cose_hex": bytes(row["signed_request_cose"]).hex(),
            }
            if status_token and isinstance(status_token, str):
                tok = status_token.strip().lower()
                if re.match(r"^[0-9a-f]{64}$", tok):
                    cand_hash = hashlib.sha256(tok.encode("ascii")).hexdigest()
                    if hmac.compare_digest(cand_hash, str(row["status_token_hash_hex"])) and eff_status == "fulfilled":
                        out["fulfilled_at"] = row["fulfilled_at"]
            return out
        finally:
            con.close()

    def consume_live_proof_request(
        self,
        request_id_hex: str,
        *,
        lookup_id_hex: str,
        now: float | None = None,
    ) -> dict:
        """Atomically mark a pending, unexpired LiveProofRequestV1 as fulfilled exactly once."""
        rid = str(request_id_hex or "").strip().lower()
        lid = str(lookup_id_hex or "").strip().lower()
        if not LIVE_REQUEST_ID_RE.match(rid) or not LIVE_REQUEST_ID_RE.match(lid):
            raise APIError("invalid_request_id", "Invalid live proof request or lookup ID", status=400)
        now_ts = time.time() if now is None else float(now)
        fulfilled_iso = utc_iso(datetime.fromtimestamp(now_ts, tz=timezone.utc))
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            cur = con.execute(
                """
                UPDATE live_proof_requests
                SET status = 'fulfilled', fulfilled_lookup_id_hex = ?, fulfilled_at = ?
                WHERE request_id = ? AND status = 'pending' AND expires_ts > ?
                """,
                (lid, fulfilled_iso, rid, now_ts),
            )
            if cur.rowcount != 1:
                row = con.execute(
                    "SELECT status, expires_ts FROM live_proof_requests WHERE request_id = ?",
                    (rid,),
                ).fetchone()
                con.rollback()
                if row is None:
                    raise APIError("live_request_not_found", "Live proof request not found", status=404)
                if row["status"] == "fulfilled":
                    raise APIError("live_request_already_fulfilled", "Live proof request was already used", status=409)
                raise APIError("live_request_expired", "Live proof request has expired", status=410)
            con.commit()
            return {"request_id": rid, "status": "fulfilled", "fulfilled_at": fulfilled_iso}
        except APIError:
            raise
        except Exception:
            if con.in_transaction:
                con.rollback()
            raise
        finally:
            con.close()

    def cleanup_expired_challenges(self, now: float | None = None) -> int:
        """Delete expired ephemeral challenges, sessions, and unused invites so SQLite stays bounded."""
        cutoff = time.time() if now is None else float(now)
        stale_cutoff = cutoff - 86400.0
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            cur = con.execute(
                "DELETE FROM challenges WHERE (consumed = 0 AND expires_at < ?) OR expires_at < ?",
                (cutoff, stale_cutoff),
            )
            deleted = int(cur.rowcount or 0)
            for sql, params in [
                ("DELETE FROM domain_onboarding_challenges WHERE expires_at < ?", (stale_cutoff,)),
                ("DELETE FROM social_onboarding_challenges WHERE expires_at < ? AND (consumed = 0 OR invite_expires_at IS NULL OR invite_expires_at < ?)", (stale_cutoff, stale_cutoff)),
                ("DELETE FROM studio_social_link_challenges WHERE expires_at < ?", (stale_cutoff,)),
                ("DELETE FROM studio_login_sessions WHERE expires_at < ?", (cutoff,)),
                ("DELETE FROM studio_sessions WHERE expires_at < ? OR (revoked = 1 AND expires_at < ?)", (cutoff, stale_cutoff)),
                ("DELETE FROM creator_invites WHERE expires_at < ? AND consumed = 1", (stale_cutoff,)),
                ("DELETE FROM live_proof_requests WHERE (status = 'pending' AND expires_ts < ?) OR expires_ts < ?", (cutoff - 3600.0, stale_cutoff)),
            ]:
                c2 = con.execute(sql, params)
                deleted += int(c2.rowcount or 0)
            con.commit()
            return deleted
        except Exception:
            if con.in_transaction:
                con.rollback()
            raise
        finally:
            con.close()


class SlidingWindowRateLimiter:
    """Short-lived, bounded-memory LRU per-client rate limiter using an ephemeral per-process salt (no raw IP storage)."""

    def __init__(self, limits: dict[str, tuple[int, float]] | None = None, max_clients: int = 4096) -> None:
        self._limits = limits or {
            "challenges": (60, 60.0),
            "attest_enroll": (10, 300.0),
            "receipts_post": (60, 60.0),
            "receipts_get": (240, 60.0),
            "log_public": (240, 60.0),
            "account_manage": (30, 60.0),
            "account_recover": (5, 300.0),
            "dns_onboarding": (25, 300.0),
            "onboarding_start": (25, 300.0),
            "onboarding_complete": (30, 300.0),
            "onboarding_cancel": (60, 300.0),
            "studio_social_link": (25, 300.0),
            "studio_login": (20, 60.0),
            "studio_poll": (180, 60.0),
            "public_profile": (120, 60.0),
            "live_requests_post": (10, 60.0),
            "live_requests_get": (120, 60.0),
        }
        self._max_clients_per_bucket = max(16, int(max_clients))
        self._salt = os.urandom(16)
        self._lock = threading.Lock()
        self._buckets: dict[str, OrderedDict[bytes, deque[float]]] = {}

    @property
    def _windows(self) -> dict[tuple[str, bytes], deque[float]]:
        """Backward-compatible inspection view across per-bucket LRU tables."""
        with self._lock:
            return {(b, k): dq for b, tbl in self._buckets.items() for k, dq in tbl.items()}

    def allow(self, bucket: str, client_key: str, now: float | None = None) -> tuple[bool, int]:
        spec = self._limits.get(bucket)
        if not spec:
            return True, 0
        max_req, window_sec = spec
        ts = time.monotonic() if now is None else float(now)
        key_digest = hashlib.blake2b(client_key.encode("utf-8", errors="ignore"), key=self._salt, digest_size=12).digest()
        with self._lock:
            table = self._buckets.get(bucket)
            if table is None:
                table = OrderedDict()
                self._buckets[bucket] = table
            dq = table.get(key_digest)
            if dq is None:
                while len(table) >= self._max_clients_per_bucket:
                    table.popitem(last=False)
                dq = deque()
                table[key_digest] = dq
            else:
                table.move_to_end(key_digest)
            cutoff = ts - window_sec
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= max_req:
                retry_after = max(1, int(window_sec - (ts - dq[0])) + 1)
                return False, retry_after
            dq.append(ts)
            return True, 0


def make_handler(
    store: ProofCamStore,
    *,
    trust_proxy_headers: bool = False,
    rate_limiter: SlidingWindowRateLimiter | None = None,
):
    limiter = rate_limiter if rate_limiter is not None else (SlidingWindowRateLimiter() if not store.is_dev else None)

    class BackendHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self) -> None:
            super().setup()
            # Red-Team Pass #2 P1-5: Close after each request so HTTP/1.1 keep-alive never pins bounded worker threads!
            self.close_connection = True
            try:
                self.request.settimeout(15.0)
            except OSError:
                pass

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        @staticmethod
        def _normalize_client_ip(raw_ip: str) -> str | None:
            try:
                addr = ipaddress.ip_address(raw_ip)
                # Red-Team B P0-3: Normalize IPv6 to /64 subnet so low-64-bit rotation cannot bypass rate limits!
                if isinstance(addr, ipaddress.IPv6Address):
                    return str(ipaddress.IPv6Network(f"{addr}/64", strict=False))
                return str(addr)
            except ValueError:
                return None

        def _client_key(self) -> str:
            peer = self.client_address[0] if self.client_address else "unknown"
            if trust_proxy_headers and peer in ("127.0.0.1", "::1"):
                for hdr in ("X-ProofCam-Client-IP", "CF-Connecting-IP"):
                    raw_ip = (self.headers.get(hdr) or "").strip()
                    if not raw_ip:
                        continue
                    norm = self._normalize_client_ip(raw_ip)
                    if norm:
                        return norm
            return self._normalize_client_ip(peer) or peer

        def _check_rate_limit(self, bucket: str, close_on_reject: bool = False) -> bool:
            if limiter is None:
                return True
            ok, retry_after = limiter.allow(bucket, self._client_key())
            if not ok:
                raw = json.dumps({
                    "error": {
                        "code": "rate_limited",
                        "retryable": True,
                        "message": f"Rate limit exceeded for {bucket}; retry in {retry_after}s",
                    }
                }).encode("utf-8")
                if close_on_reject:
                    self.close_connection = True
                self.send_response(429)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Retry-After", str(retry_after))
                if close_on_reject:
                    self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)
                return False
            return True

        def _json(self, obj: dict, status: int = 200, extra_headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(obj).encode("utf-8")
            req_id = f"PC-{os.urandom(3).hex().upper()}"
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            has_custom_cc = bool(extra_headers and any(k.lower() == "cache-control" for k in extra_headers))
            if not has_custom_cc:
                self.send_header("Cache-Control", "no-store")
            self.send_header("X-ProofCam-Request-Id", req_id)
            if self.close_connection:
                self.send_header("Connection", "close")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _is_https_cookie_context(self) -> bool:
            peer = self.client_address[0] if self.client_address else ""
            is_loopback = peer in ("127.0.0.1", "::1")
            xfp = (self.headers.get("X-Forwarded-Proto") or "").strip().lower()
            if not store.is_dev:
                return True
            return (not is_loopback) or (xfp == "https")

        def _studio_cookie_name(self) -> str:
            return "__Host-proofcam_studio" if self._is_https_cookie_context() else "proofcam_studio_dev"

        def _get_studio_cookie(self) -> str | None:
            raw_cookie = self.headers.get("Cookie") or ""
            expected = self._studio_cookie_name()
            for part in raw_cookie.split(";"):
                k, sep, v = part.strip().partition("=")
                if sep and k == expected and v:
                    return v.strip()
            return None

        def _studio_cookie_header(self, value: str, max_age: int) -> str:
            use_host_cookie = self._is_https_cookie_context()
            name = "__Host-proofcam_studio" if use_host_cookie else "proofcam_studio_dev"
            attrs = [f"{name}={value}", "Path=/", "HttpOnly", "SameSite=Strict", f"Max-Age={max_age}"]
            if use_host_cookie:
                attrs.append("Secure")
            return "; ".join(attrs)

        def _onboarding_cookie_name(self) -> str:
            return "__Host-proofcam_onboarding" if self._is_https_cookie_context() else "proofcam_onboarding_dev"

        def _get_onboarding_cookie(self) -> str | None:
            raw_cookie = self.headers.get("Cookie") or ""
            expected = self._onboarding_cookie_name()
            for part in raw_cookie.split(";"):
                k, sep, v = part.strip().partition("=")
                if sep and k == expected and v:
                    return v.strip()
            return None

        def _onboarding_cookie_header(self, value: str, max_age: int) -> str:
            use_host_cookie = self._is_https_cookie_context()
            name = "__Host-proofcam_onboarding" if use_host_cookie else "proofcam_onboarding_dev"
            attrs = [f"{name}={value}", "Path=/", "HttpOnly", "SameSite=Strict", f"Max-Age={max_age}"]
            if use_host_cookie:
                attrs.append("Secure")
            return "; ".join(attrs)

        def _require_studio_browser_guard(self) -> str | None:
            """
            Enforce consistent browser-origin, JSON content-type, and custom header guard on Studio web mutations.
            In non-dev (staging/production), strictly REQUIRES a valid HTTPS same-host Origin header.
            Returns the validated canonical browser origin string (or None on error, having written HTTP error).
            """
            if (self.headers.get("X-ProofCam-Studio") or "").strip() != "1":
                self._json({"error": {"code": "csrf_header_required", "retryable": False, "message": "Missing X-ProofCam-Studio header"}}, 403)
                return None
            ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                self._json({"error": {"code": "invalid_content_type", "retryable": False, "message": "Content-Type must be application/json"}}, 415)
                return None
            host = (self.headers.get("Host") or "").strip().lower()
            origin = (self.headers.get("Origin") or "").strip()
            if not origin:
                if not store.is_dev:
                    self._json({"error": {"code": "origin_required", "retryable": False, "message": "Valid HTTPS Origin header is required"}}, 403)
                    return None
                scheme = "https" if self._is_https_cookie_context() else "http"
                return f"{scheme}://{host}" if host else ""
            u = urlparse(origin)
            origin_host = (u.netloc or "").lower()
            if not host or origin_host != host or u.scheme not in ("https", "http"):
                self._json({"error": {"code": "cross_origin_rejected", "retryable": False, "message": "Cross-origin Studio request rejected"}}, 403)
                return None
            if not store.is_dev and u.scheme != "https":
                self._json({"error": {"code": "https_origin_required", "retryable": False, "message": "HTTPS Origin required"}}, 403)
                return None
            return f"{u.scheme}://{origin_host}"

        def _read_json(self, max_bytes: int = MAX_REQUEST_BYTES) -> dict:
            if self.headers.get("Transfer-Encoding") is not None:
                self.close_connection = True
                raise APIError("transfer_encoding_unsupported", "Chunked transfer encoding is not supported; send Content-Length.", status=400)
            raw_len = (self.headers.get("Content-Length") or "0").strip()
            try:
                length = int(raw_len)
            except ValueError as e:
                self.close_connection = True
                raise APIError("invalid_content_length", "Invalid Content-Length header", status=400) from e
            if length < 0:
                self.close_connection = True
                raise APIError("invalid_content_length", "Negative Content-Length header", status=400)
            if length > max_bytes:
                self.close_connection = True
                raise APIError("body_too_large", f"Body exceeds {max_bytes} byte zero-media limit", status=413)
            raw = self.rfile.read(length) if length > 0 else b"{}"
            if len(raw) != length:
                self.close_connection = True
                raise APIError("truncated_body", "Incomplete HTTP request body", status=400)
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as e:
                raise APIError("invalid_json", "Request body must be valid UTF-8 JSON", status=400) from e
            if not isinstance(parsed, dict):
                raise APIError("invalid_json", "Request body must be a JSON object", status=400)
            return parsed

        def _require_admin(self) -> bool:
            auth = self.headers.get("Authorization", "")
            tok = auth[7:].strip() if auth.startswith("Bearer ") else None
            return store.check_admin_token(tok)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/v1/log/blocks":
                if not self._check_rate_limit("log_public"):
                    return
                res = store.get_public_checkpoint_feed(limit=12)
                etag_basis = {k: v for k, v in res.items() if k != "generated_at"}
                etag = 'W/"' + hashlib.sha256(json.dumps(etag_basis, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()[:24] + '"'
                if_none_match = (self.headers.get("If-None-Match") or "").strip()
                if if_none_match == etag:
                    self.send_response(304)
                    self.send_header("ETag", etag)
                    self.send_header("Cache-Control", "public, max-age=15")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    return
                return self._json(
                    res,
                    200,
                    extra_headers={"ETag": etag, "Cache-Control": "public, max-age=15"},
                )
            if path == "/v1/log/checkpoint":
                if not self._check_rate_limit("log_public"):
                    return
                res = store.get_public_checkpoint(seq=None)
                return self._json(res, 200) if res is not None else self._json({"error": "not_found"}, 404)
            if path.startswith("/v1/log/checkpoints/"):
                if not self._check_rate_limit("log_public"):
                    return
                raw_seq = path[len("/v1/log/checkpoints/"):].strip("/")
                if not raw_seq.isdigit():
                    return self._json({"error": "invalid_checkpoint_seq"}, 400)
                res = store.get_public_checkpoint(seq=int(raw_seq))
                return self._json(res, 200) if res is not None else self._json({"error": "not_found"}, 404)
            if path == "/v1/log/consistency":
                if not self._check_rate_limit("log_public"):
                    return
                qs = parse_qs(parsed.query)
                try:
                    first_raw = (qs.get("first") or [None])[0]
                    second_raw = (qs.get("second") or [None])[0]
                    if first_raw is None or second_raw is None or not first_raw.isdigit() or not second_raw.isdigit():
                        raise ValueError("Query parameters 'first' and 'second' must be non-negative integers")
                    res = store.get_consistency_proof(int(first_raw), int(second_raw))
                    return self._json(res, 200)
                except ValueError as e:
                    return self._json({"error": str(e)}, 400)
                except LookupError as e:
                    return self._json({"error": str(e)}, 404)
            if path == "/v1/log/leaves":
                if not self._check_rate_limit("log_public"):
                    return
                qs = parse_qs(parsed.query)
                try:
                    start_raw = (qs.get("start") or ["0"])[0]
                    limit_raw = (qs.get("limit") or ["100"])[0]
                    tree_raw = (qs.get("tree_size") or [None])[0]
                    if not start_raw.isdigit() or not limit_raw.isdigit():
                        raise ValueError("'start' and 'limit' must be non-negative integers")
                    if tree_raw is None:
                        latest = store.get_public_checkpoint(seq=None)
                        tree_size = int(latest["tree_size"]) if latest else 0
                    elif tree_raw.isdigit():
                        tree_size = int(tree_raw)
                    else:
                        raise ValueError("'tree_size' must be a non-negative integer")
                    res = store.get_public_leaf_commitments(int(start_raw), int(limit_raw), tree_size)
                    return self._json(res, 200)
                except ValueError as e:
                    return self._json({"error": str(e)}, 400)
                except LookupError as e:
                    return self._json({"error": str(e)}, 404)
            if path.startswith("/v1/receipts/") and path.endswith("/inclusion"):
                if not self._check_rate_limit("receipts_get"):
                    return
                parts = path.strip("/").split("/")
                if len(parts) == 4:
                    res = store.get_inclusion_proof(parts[2])
                    return self._json(res, 200) if res else self._json({"error": "not_found"}, 404)
            if path.startswith("/v1/receipts/"):
                if not self._check_rate_limit("receipts_get"):
                    return
                res = store.get_receipt_bundle(path.split("/")[-1])
                if res is None:
                    return self._json({"error": "not_found"}, 404)
                if res.get("_deleted_account"):
                    return self._json(
                        {
                            "error": {
                                "code": "account_deleted",
                                "retryable": False,
                                "message": "Verification evidence is no longer available online because this Proofile was deleted.",
                            }
                        },
                        410,
                    )
                return self._json(res, 200)
            if path == "/v1/onboarding/providers":
                if not self._check_rate_limit("public_profile"):
                    return
                return self._json(store.get_onboarding_providers(), 200)
            if path == "/v1/onboarding/handle-check":
                if not self._check_rate_limit("public_profile"):
                    return
                qs = parse_qs(parsed.query)
                raw_h = (qs.get("handle") or [""])[0]
                raw_p = (qs.get("provider") or [""])[0]
                return self._json(store.check_handle_availability(raw_h, provider=raw_p), 200)
            if path == "/v1/studio/me":
                if not self._check_rate_limit("studio_poll"):
                    return
                try:
                    res = store.get_studio_me(self._get_studio_cookie() or "")
                    return self._json(res, 200)
                except APIError:
                    return self._json({"authenticated": False}, 200)
            if path.startswith("/v1/creators/public/"):
                if not self._check_rate_limit("public_profile"):
                    return
                raw_handle = unquote(path[len("/v1/creators/public/"):].strip("/"))
                res = store.get_public_creator_profile(raw_handle)
                if res is None:
                    return self._json({"error": "not_found"}, 404)
                extra = None if res.get("public_profile_indexable") else {"X-Robots-Tag": "noindex, nofollow"}
                return self._json(res, 200, extra_headers=extra)
            if path == "/v1/checkpoints/latest":
                if not self._check_rate_limit("log_public"):
                    return
                res = store.get_latest_checkpoint()
                return self._json(res, 200) if res else self._json({"error": "not_found"}, 404)
            if path.startswith("/v1/bindings/"):
                if not self._check_rate_limit("receipts_get"):
                    return
                res = store.get_binding(path.split("/")[-1])
                return self._json(res, 200) if res else self._json({"error": "not_found"}, 404)
            if path.startswith("/v1/key-status/"):
                if not self._check_rate_limit("receipts_get"):
                    return
                res = store.get_key_status(path.split("/")[-1])
                return self._json(res, 200) if res else self._json({"error": "not_found"}, 404)
            if path.startswith("/v1/live-requests/"):
                if not self._check_rate_limit("live_requests_get"):
                    return
                m_lr = re.match(r"^/v1/live-requests/([0-9a-fA-F]{32})$", path)
                if not m_lr:
                    return self._json({"error": "not_found"}, 404, extra_headers={"X-Robots-Tag": "noindex, nofollow"})
                req_id = m_lr.group(1).lower()
                status_tok = (self.headers.get("X-ProofCam-Status-Token") or "").strip() or None
                res = store.get_live_proof_request(req_id, status_token=status_tok)
                if res is None:
                    return self._json({"error": "not_found"}, 404, extra_headers={"X-Robots-Tag": "noindex, nofollow"})
                return self._json(
                    res,
                    200,
                    extra_headers={"X-Robots-Tag": "noindex, nofollow", "Vary": "X-ProofCam-Status-Token"},
                )
            self._json({"error": "not_found"}, 404)

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            try:
                if path == "/v1/challenges" and not self._check_rate_limit("challenges", close_on_reject=True):
                    return
                if path == "/v1/live-requests":
                    if not self._check_rate_limit("live_requests_post", close_on_reject=True):
                        return
                    ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                    if ctype != "application/json":
                        return self._json({"error": {"code": "json_content_type_required", "retryable": False, "message": "Content-Type: application/json required"}}, 415)
                    sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
                    if sfs and sfs not in ("same-origin", "none"):
                        return self._json({"error": {"code": "cross_site_forbidden", "retryable": False, "message": "Cross-site request forbidden"}}, 403)
                if path == "/v1/devices/attest-enroll" and not self._check_rate_limit("attest_enroll", close_on_reject=True):
                    return
                if path == "/v1/receipts" and not self._check_rate_limit("receipts_post", close_on_reject=True):
                    return
                limit = (
                    CHALLENGE_REQUEST_MAX_BYTES
                    if path == "/v1/challenges"
                    else (LIVE_REQUEST_MAX_BYTES if path == "/v1/live-requests" else MAX_REQUEST_BYTES)
                )
                body = self._read_json(max_bytes=limit)
                if path == "/v1/live-requests":
                    res = store.create_live_proof_request(
                        media_kind=body.get("media_kind", "photo"),
                        prompt_key=body.get("prompt_key", ""),
                        expected_handle=body.get("expected_handle"),
                    )
                    return self._json(res, 201, extra_headers={"X-Robots-Tag": "noindex, nofollow"})
                if path == "/v1/studio/login/start":
                    if not self._check_rate_limit("studio_login", close_on_reject=True):
                        return
                    validated_origin = self._require_studio_browser_guard()
                    if validated_origin is None:
                        return
                    return self._json(store.start_studio_login(browser_origin=validated_origin), 201)
                if path == "/v1/studio/login/preview":
                    if not self._check_rate_limit("studio_login", close_on_reject=True):
                        return
                    return self._json(
                        store.preview_studio_login(
                            login_id=body["login_id"],
                            challenge_id_hex=body["challenge_id_hex"],
                        ),
                        200,
                    )
                if path == "/v1/studio/login/approve":
                    if not self._check_rate_limit("studio_login", close_on_reject=True):
                        return
                    return self._json(store.approve_studio_login(body["action_cose_hex"]), 200)
                if path == "/v1/studio/login/poll":
                    if not self._check_rate_limit("studio_poll", close_on_reject=True):
                        return
                    if self._require_studio_browser_guard() is None:
                        return
                    res = store.poll_studio_login(
                        login_id=body["login_id"],
                        browser_poll_token=body["browser_poll_token"],
                    )
                    if res.get("status") == "authenticated":
                        tok = res.pop("session_token")
                        cookie = self._studio_cookie_header(tok, int(res["expires_in_seconds"]))
                        return self._json(res, 200, extra_headers={"Set-Cookie": cookie})
                    return self._json(res, 200)
                if path == "/v1/studio/profile-visibility":
                    if not self._check_rate_limit("studio_login", close_on_reject=True):
                        return
                    if self._require_studio_browser_guard() is None:
                        return
                    if "public_profile_enabled" not in body or not isinstance(body["public_profile_enabled"], bool):
                        return self._json({"error": {"code": "invalid_boolean", "retryable": False, "message": "public_profile_enabled must be an explicit JSON boolean"}}, 400)
                    raw_idx = body.get("public_profile_indexable", False)
                    if not isinstance(raw_idx, bool):
                        return self._json({"error": {"code": "invalid_boolean", "retryable": False, "message": "public_profile_indexable must be an explicit JSON boolean"}}, 400)
                    res = store.update_studio_public_profile_settings(
                        self._get_studio_cookie() or "",
                        public_profile_enabled=body["public_profile_enabled"],
                        public_profile_indexable=raw_idx,
                    )
                    return self._json(res, 200)
                if path == "/v1/studio/social/start":
                    if not self._check_rate_limit("studio_social_link", close_on_reject=True):
                        return
                    if self._require_studio_browser_guard() is None:
                        return
                    res = store.studio_start_social_link(
                        self._get_studio_cookie() or "",
                        provider=body["provider"],
                        username=body["username"],
                    )
                    return self._json(res, 201)
                if path == "/v1/studio/social/complete":
                    if not self._check_rate_limit("studio_social_link", close_on_reject=True):
                        return
                    if self._require_studio_browser_guard() is None:
                        return
                    res = store.studio_complete_social_link(
                        self._get_studio_cookie() or "",
                        link_challenge_id=body["link_challenge_id"],
                        post_url=body["post_url"],
                    )
                    return self._json(res, 200)
                if path == "/v1/studio/social/cancel":
                    if not self._check_rate_limit("onboarding_cancel", close_on_reject=True):
                        return
                    if self._require_studio_browser_guard() is None:
                        return
                    res = store.studio_cancel_social_link(
                        self._get_studio_cookie() or "",
                        link_challenge_id=body.get("link_challenge_id", ""),
                    )
                    return self._json(res, 200)
                if path == "/v1/studio/logout":
                    if not self._check_rate_limit("studio_login", close_on_reject=True):
                        return
                    if self._require_studio_browser_guard() is None:
                        return
                    res = store.logout_studio_session(self._get_studio_cookie())
                    cookie = self._studio_cookie_header("", 0)
                    return self._json(res, 200, extra_headers={"Set-Cookie": cookie})
                if path == "/v1/challenges":
                    return self._json(store.create_challenge(), 201)
                if path == "/v1/creators/provision":
                    if not self._require_admin():
                        return self._json({"error": "unauthorized"}, 401)
                    res = store.provision_creator(
                        creator_id_hex=body["creator_id_hex"],
                        verified_handle=body["verified_handle"],
                        display_name=body.get("display_name", body["verified_handle"]),
                        official_links=body["official_links"],
                        verification_method=body.get("verification_method", "dns_txt_v1"),
                    )
                    return self._json(res, 201)
                if path == "/v1/creators/invites":
                    if not self._require_admin():
                        return self._json({"error": {"code": "unauthorized", "retryable": False, "message": "Admin token required"}}, 401)
                    res = store.create_creator_invite(
                        creator_id_hex=body["creator_id_hex"],
                        ttl_seconds=int(body.get("ttl_seconds", 3600)),
                    )
                    return self._json(res, 201)
                if path == "/v1/devices/attest-enroll":
                    res = store.attest_enroll_device(
                        invite_code=body["invite_code"],
                        challenge_id_hex=body["challenge_id_hex"],
                        device_key_id_hex=body["device_key_id_hex"],
                        device_pubkey_sec1_hex=body["device_pubkey_sec1_hex"],
                        device_pop_cose_hex=body["device_pop_cose_hex"],
                        app_attest_key_id_hex=body["app_attest_key_id_hex"],
                        app_attest_object_b64=body["app_attest_object_b64"],
                    )
                    return self._json(res, 200 if res.get("idempotent_replay") else 201)
                if path == "/v1/devices/enroll":
                    if not self._require_admin():
                        return self._json({"error": "unauthorized"}, 401)
                    res = store.enroll_device(
                        creator_id_hex=body["creator_id_hex"],
                        device_key_id_hex=body["device_key_id_hex"],
                        device_pubkey_sec1_hex=body["device_pubkey_sec1_hex"],
                    )
                    return self._json(res, 201)
                if path == "/v1/checkpoints":
                    if not self._require_admin():
                        return self._json({"error": "unauthorized"}, 401)
                    return self._json(store.create_checkpoint(), 201)
                if path == "/v1/receipts":
                    # Notice: NO client-supplied app_attest_verified boolean accepted!
                    res = store.register_receipt(
                        receipt_cose_hex=body["receipt_cose_hex"],
                        app_attest_assertion_b64=body.get("app_attest_assertion_b64"),
                    )
                    return self._json(res, 200 if res["idempotent_replay"] else 201)
                if path == "/v1/account/status":
                    if not self._check_rate_limit("account_manage", close_on_reject=True):
                        return
                    return self._json(store.account_get_status(body["action_cose_hex"]), 200)
                if path == "/v1/account/profile":
                    if not self._check_rate_limit("account_manage", close_on_reject=True):
                        return
                    return self._json(store.account_update_profile(body["action_cose_hex"]), 200)
                if path == "/v1/account/binding/renew":
                    if not self._check_rate_limit("account_manage", close_on_reject=True):
                        return
                    return self._json(store.account_renew_binding(body["action_cose_hex"]), 200)
                if path == "/v1/account/devices/pair-invite":
                    if not self._check_rate_limit("account_manage", close_on_reject=True):
                        return
                    return self._json(store.account_issue_pair_invite(body["action_cose_hex"]), 201)
                if path == "/v1/account/devices/status":
                    if not self._check_rate_limit("account_manage", close_on_reject=True):
                        return
                    return self._json(store.account_set_device_status(body["action_cose_hex"]), 200)
                if path == "/v1/account/recovery-keys/register":
                    if not self._check_rate_limit("account_manage", close_on_reject=True):
                        return
                    return self._json(store.account_register_recovery_key(body["action_cose_hex"]), 201)
                if path == "/v1/account/recovery-keys/revoke":
                    if not self._check_rate_limit("account_manage", close_on_reject=True):
                        return
                    return self._json(store.account_revoke_recovery_key(body["action_cose_hex"]), 200)
                if path == "/v1/account/delete":
                    if not self._check_rate_limit("account_manage", close_on_reject=True):
                        return
                    return self._json(store.account_delete_permanently(body["action_cose_hex"]), 200)
                if path == "/v1/account/recover":
                    if not self._check_rate_limit("account_recover", close_on_reject=True):
                        return
                    return self._json(store.account_recover_with_key(body["recovery_cose_hex"]), 200)
                if path == "/v1/native-signup/start":
                    if not self._check_rate_limit("onboarding_start", close_on_reject=True):
                        return
                    return self._json(
                        store.start_native_signup(
                            handle=body.get("handle", ""),
                            display_name=body.get("display_name", ""),
                        ),
                        201,
                    )
                if path == "/v1/onboarding/dns/start":
                    if not self._check_rate_limit("onboarding_start", close_on_reject=True):
                        return
                    return self._json(
                        store.start_dns_onboarding(
                            verified_handle=body["verified_handle"],
                            display_name=body["display_name"],
                            domain=body["domain"],
                        ),
                        201,
                    )
                if path == "/v1/onboarding/dns/complete":
                    if not self._check_rate_limit("onboarding_complete", close_on_reject=True):
                        return
                    return self._json(store.complete_dns_onboarding(body["onboarding_challenge_id"]), 201)
                if path == "/v1/onboarding/social/start":
                    if not self._check_rate_limit("onboarding_start", close_on_reject=True):
                        return
                    if self._require_studio_browser_guard() is None:
                        return
                    res = store.start_social_onboarding(
                        provider=body["provider"],
                        username=body["username"],
                        requested_handle=body.get("requested_handle", ""),
                        display_name=body.get("display_name", ""),
                    )
                    tok = res.pop("browser_session_token")
                    cookie = self._onboarding_cookie_header(tok, int(res["expires_in_seconds"]) + 1800)
                    return self._json(res, 201, extra_headers={"Set-Cookie": cookie})
                if path == "/v1/onboarding/social/complete":
                    if not self._check_rate_limit("onboarding_complete", close_on_reject=True):
                        return
                    if self._require_studio_browser_guard() is None:
                        return
                    cur_tok = self._get_onboarding_cookie() or ""
                    res = store.complete_social_onboarding(
                        onboarding_challenge_id=body["onboarding_challenge_id"],
                        post_url=body["post_url"],
                        browser_session_token=cur_tok,
                    )
                    extra_hdrs = None
                    if res.get("status") == "invite_available" and cur_tok:
                        ext_age = max(900, int(res.get("expires_in_seconds", 900))) + 1800
                        extra_hdrs = {"Set-Cookie": self._onboarding_cookie_header(cur_tok, ext_age)}
                    elif res.get("status") == "already_enrolled":
                        extra_hdrs = {"Set-Cookie": self._onboarding_cookie_header("", 0)}
                    return self._json(res, 200 if res.get("idempotent_replay") else 201, extra_headers=extra_hdrs)
                if path == "/v1/onboarding/social/cancel":
                    if not self._check_rate_limit("onboarding_cancel", close_on_reject=True):
                        return
                    if self._require_studio_browser_guard() is None:
                        return
                    res = store.cancel_social_onboarding(
                        onboarding_challenge_id=body.get("onboarding_challenge_id", ""),
                        browser_session_token=self._get_onboarding_cookie() or "",
                    )
                    cookie = self._onboarding_cookie_header("", 0)
                    return self._json(res, 200, extra_headers={"Set-Cookie": cookie})
                return self._json({"error": "not_found"}, 404)
            except APIError as e:
                return self._json({"error": {"code": e.code, "retryable": e.retryable, "message": e.message}}, e.status)
            except KeyError as e:
                return self._json({"error": {"code": "bad_request", "retryable": False, "message": f"Missing required field: {e}"}}, 400)
            except LookupError as e:
                return self._json({"error": {"code": "not_found", "retryable": False, "message": str(e)}}, 404)
            except PermissionError as e:
                code = "binding_expired" if "binding" in str(e).lower() else "device_revoked" if "active" in str(e).lower() else "attestation_failed"
                return self._json({"error": {"code": code, "retryable": False, "message": str(e)}}, 403)
            except (ValueError, cbor2.CBORDecodeError, x509.ExtensionNotFound) as e:
                return self._json({"error": {"code": "bad_request", "retryable": False, "message": str(e)}}, 400)
            except InvalidSignature as e:
                return self._json({"error": {"code": "invalid_signature", "retryable": False, "message": "Cryptographic signature verification failed."}}, 403)
            except sqlite3.IntegrityError as e:
                return self._json({"error": {"code": "conflict", "retryable": False, "message": "Resource conflict — this record or credential already exists."}}, 409)
            except Exception as e:
                print(f"[ProofCam Backend 500] {path}: {type(e).__name__}: {e}", file=sys.stderr, flush=True)
                return self._json({"error": {"code": "internal_error", "retryable": True, "message": "An unexpected server error occurred. Please retry."}}, 500)

    return BackendHandler


DEFAULT_DEV_ADMIN_TOKEN = "proofcam-dev-admin-local"
DEFAULT_DEV_DB_PATH = str(ROOT / "backend" / "proofcam_dev.sqlite")


CANONICAL_LOG_IDS = {
    "dev": "proofcam-log-dev-v1",
    "staging": "proofcam-staging-v1",
    "production": "proofcam-log-prod-v1",
}
ALLOWED_LOG_IDS_BY_MODE = {
    "dev": frozenset({"proofcam-log-dev-v1", "proofcam-dev-v1"}),
    "staging": frozenset({"proofcam-staging-v1", "proofcam-log-staging-v1"}),
    "production": frozenset({"proofcam-log-prod-v1", "proofcam-production-v1"}),
}


def resolve_canonical_log_id(mode: str, explicit_log_id: str | None = None) -> str:
    """Single authoritative log_id resolver shared across backend CLI, maintenance, and production rehearsal."""
    norm_mode = str(mode or "dev").strip().lower()
    if norm_mode not in CANONICAL_LOG_IDS:
        raise ValueError(f"Unsupported backend mode: {mode}")
    raw = str(explicit_log_id or "").strip()
    if not raw:
        return CANONICAL_LOG_IDS[norm_mode]
    if raw not in ALLOWED_LOG_IDS_BY_MODE[norm_mode]:
        raise ValueError(
            f"Log ID '{raw}' is not permitted for mode '{norm_mode}' "
            f"(expected one of {sorted(ALLOWED_LOG_IDS_BY_MODE[norm_mode])})"
        )
    return raw


def build_store_from_cli_args(args: argparse.Namespace) -> ProofCamStore:
    """
    Construct a `ProofCamStore` with fail-closed startup validation for `staging` and `production`.
    Staging/production modes REFUSE to boot unless an independent service key PEM, pinned Apple
    App Attest Root CA PEM, Apple `<TEAM_ID>.<BUNDLE_ID>`, non-default admin token, and dedicated
    database path are explicitly provided.
    """
    mode = getattr(args, "mode", "dev")
    x_bearer = getattr(args, "x_bearer_token", None) or os.environ.get("PROOFCAM_X_BEARER_TOKEN")
    resolved_log_id = resolve_canonical_log_id(
        mode,
        getattr(args, "log_id", None) or os.environ.get("PROOFCAM_LOG_ID"),
    )
    if mode == "dev":
        service_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
        service_kid = bytes.fromhex("55555555666677778888999999999999")
        return ProofCamStore(
            Path(args.db),
            service_priv,
            service_kid,
            admin_token=args.admin_token,
            is_dev=True,
            log_id=resolved_log_id,
            x_bearer_token=x_bearer,
        )

    if mode not in ("staging", "production"):
        raise ValueError(f"Unsupported backend mode: {mode}")

    missing: list[str] = []
    if not getattr(args, "service_key_pem", None):
        missing.append("--service-key-pem")
    if not getattr(args, "apple_root_ca_pem", None):
        missing.append("--apple-root-ca-pem")
    if not getattr(args, "apple_app_id", None):
        missing.append("--apple-app-id")
    if not args.admin_token or args.admin_token == DEFAULT_DEV_ADMIN_TOKEN:
        missing.append("--admin-token (non-default)")
    if not args.db or Path(args.db).resolve() == Path(DEFAULT_DEV_DB_PATH).resolve():
        missing.append("--db (dedicated non-dev SQLite path)")
    if missing:
        raise RuntimeError(f"Refusing to start in '{mode}' mode without required configuration: {', '.join(missing)}")

    key_path = Path(args.service_key_pem).expanduser().resolve()
    ca_path = Path(args.apple_root_ca_pem).expanduser().resolve()
    service_priv = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(service_priv, ec.EllipticCurvePrivateKey) or not isinstance(service_priv.curve, ec.SECP256R1):
        raise ValueError("Service signing key PEM must be an EC P-256 (SECP256R1) private key")
    service_kid = hashlib.sha256(pubkey_to_sec1(service_priv.public_key())).digest()[:16]

    apple_root_ca = x509.load_pem_x509_certificate(ca_path.read_bytes())
    adapter = AppleAppAttestAdapter(
        app_id=args.apple_app_id,
        root_ca_cert=apple_root_ca,
        allowed_environments={"production"},
    )
    return ProofCamStore(
        Path(args.db).expanduser().resolve(),
        service_priv,
        service_kid,
        admin_token=args.admin_token,
        is_dev=False,
        attestation_adapter=adapter,
        log_id=resolved_log_id,
        x_bearer_token=x_bearer,
    )


class BoundedThreadPoolHTTPServer(HTTPServer):
    """Red-Team B P0-4: Bounded thread-pool HTTP server preventing thread/RAM exhaustion on 1 GB VPS."""

    allow_reuse_address = True

    def __init__(self, server_address, RequestHandlerClass, max_workers: int = 32):
        super().__init__(server_address, RequestHandlerClass)
        self._max_workers = max(4, int(max_workers))
        self._sem = threading.BoundedSemaphore(self._max_workers)
        self._pool = ThreadPoolExecutor(max_workers=self._max_workers, thread_name_prefix="proofcam-http")

    def process_request(self, request, client_address) -> None:
        if not self._sem.acquire(blocking=False):
            body = b'{"error":{"code":"overloaded","retryable":true}}'
            try:
                request.sendall(
                    (
                        "HTTP/1.1 503 Service Unavailable\r\n"
                        "Content-Type: application/json\r\n"
                        f"Content-Length: {len(body)}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("ascii")
                    + body
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        self._pool.submit(self._handle_worker, request, client_address)

    def _handle_worker(self, request, client_address) -> None:
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)
            self._sem.release()

    def server_close(self) -> None:
        super().server_close()
        self._pool.shutdown(wait=False)


def main() -> int:
    parser = argparse.ArgumentParser(description="ProofCam MVP Registration Backend v2")
    parser.add_argument("--mode", choices=["dev", "staging", "production"], default="dev")
    parser.add_argument("--log-id", default=os.environ.get("PROOFCAM_LOG_ID"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=7333)
    parser.add_argument("--db", default=DEFAULT_DEV_DB_PATH)
    parser.add_argument("--admin-token", default=os.environ.get("PROOFCAM_ADMIN_TOKEN", DEFAULT_DEV_ADMIN_TOKEN))
    parser.add_argument("--service-key-pem", default=os.environ.get("PROOFCAM_SERVICE_KEY_PEM"))
    parser.add_argument("--apple-root-ca-pem", default=os.environ.get("PROOFCAM_APPLE_ROOT_CA_PEM"))
    parser.add_argument("--apple-app-id", default=os.environ.get("PROOFCAM_APPLE_APP_ID"))
    parser.add_argument("--x-bearer-token", default=os.environ.get("PROOFCAM_X_BEARER_TOKEN"))
    parser.add_argument("--trust-proxy-headers", action="store_true", help="Trust CF-Connecting-IP strictly from loopback proxy")
    args = parser.parse_args()

    store = build_store_from_cli_args(args)
    srv = BoundedThreadPoolHTTPServer((args.host, args.port), make_handler(store, trust_proxy_headers=args.trust_proxy_headers))
    print(
        f"🛡️  ProofCam Backend API v2 ({args.mode}) live at http://{args.host}:{args.port} "
        f"(SQLite: {args.db}, kid: {store.service_kid.hex()})",
        flush=True,
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
