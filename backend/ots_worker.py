#!/usr/bin/env python3
"""
ProofCam Sprint F2 — Real OpenTimestamps (OTS) Calendar Submission & Upgrade Worker (`backend/ots_worker.py`).

Submits committed RFC 6962 Merkle checkpoint roots from SQLite `checkpoints` to standard
OpenTimestamps v1 calendars (`POST /digest`), persists the returned binary `.ots` proof in
SQLite (`ots_bytes`), upgrades pending proofs (`GET /timestamp/<commitment_hex>`), and strictly
separates `calendar_pending` and `proof_available` from `bitcoin_verified` (which is NEVER set
without independent trusted Bitcoin block-header verification).
"""

from __future__ import annotations

import hashlib
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from backend.merkle_ots import (
    OTS_HEADER_MAGIC,
    OTS_MAJOR_VERSION,
    OTS_OP_SHA256,
    parse_ots_proof,
    upgrade_ots_proof_branch,
)
from backend.server import ProofCamStore

# Submission endpoints (official OpenTimestamps pools)
DEFAULT_OTS_SUBMISSION_CALENDARS = (
    "https://a.pool.opentimestamps.org",
    "https://b.pool.opentimestamps.org",
)
# Backwards-compatible alias
DEFAULT_OTS_CALENDARS = DEFAULT_OTS_SUBMISSION_CALENDARS

# Authorized upgrade calendar origins: pools delegate pending attestations to their member calendars.
# Strict HTTPS-only origin allowlist prevents SSRF to arbitrary hosts!
DEFAULT_OTS_UPGRADE_CALENDARS = (
    "https://a.pool.opentimestamps.org",
    "https://b.pool.opentimestamps.org",
    "https://alice.btc.calendar.opentimestamps.org",
    "https://bob.btc.calendar.opentimestamps.org",
    "https://finney.calendar.eternitywall.com",
    "https://btc.calendar.catallaxy.com",
)
MAX_OTS_RESPONSE_BYTES = 65536


def normalize_ots_calendar_origin(url: str, *, allow_loopback_http: bool = False) -> str | None:
    """
    Strictly normalize and validate an OpenTimestamps calendar origin:
    - HTTPS only (except explicit loopback HTTP in offline unit tests)
    - Rejects userinfo, query strings, fragments, non-empty paths, and unexpected ports.
    """
    raw = str(url or "").strip().rstrip("/")
    if not raw:
        return None
    try:
        parsed = urllib.parse.urlsplit(raw)
    except Exception:
        return None
    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path:
        return None
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    if scheme == "https":
        if parsed.port not in (None, 443):
            return None
        return f"https://{host}"
    if allow_loopback_http and scheme == "http" and host in ("127.0.0.1", "localhost"):
        port_part = f":{parsed.port}" if parsed.port else ""
        return f"http://{host}{port_part}"
    return None


class _AllowlistedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed_prefixes: set[str]):
        super().__init__()
        self._allowed = allowed_prefixes

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        norm = newurl.rstrip("/")
        if not any(norm == p or norm.startswith(p + "/") for p in self._allowed):
            raise urllib.error.URLError(f"Blocked OTS redirect to unallowlisted URL: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.URLError(f"Blocked unexpected OTS upgrade redirect to: {newurl}")


def _open_bounded(
    req: urllib.request.Request,
    allowed_prefixes: set[str],
    timeout_seconds: float,
    *,
    allow_redirects: bool = True,
) -> tuple[int, bytes]:
    handler = _AllowlistedRedirectHandler(allowed_prefixes) if allow_redirects else _NoRedirectHandler()
    opener = urllib.request.build_opener(handler)
    with opener.open(req, timeout=timeout_seconds) as resp:
        data = resp.read(MAX_OTS_RESPONSE_BYTES + 1)
        if len(data) > MAX_OTS_RESPONSE_BYTES:
            raise ValueError(f"OTS calendar response exceeded {MAX_OTS_RESPONSE_BYTES}-byte safety limit")
        return int(resp.status), data


@dataclass
class OTSSubmissionOutcome:
    checkpoint_seq: int
    ots_status: str
    calendar_url: str | None
    ots_bytes_len: int


def submit_digest_to_calendar(
    root_sha256: bytes,
    calendar_url: str,
    *,
    timeout_seconds: float = 10.0,
) -> tuple[bytes, bytes]:
    """
    Submit a 32-byte Merkle root digest to an OpenTimestamps v1 calendar (`POST <url>/digest`).
    Returns `(full_ots_proof_bytes, raw_calendar_timestamp_bytes)`.

    Per OpenTimestamps HTTP protocol:
    - Request: `POST /digest` with raw 32-byte SHA-256 digest body,
      `Accept: application/vnd.opentimestamps.v1`, `Content-Type: application/x-www-form-urlencoded`.
    - Response: binary serialized OTS operations + pending/bitcoin attestation suffix.
    """
    if len(root_sha256) != 32:
        raise ValueError("Expected 32-byte SHA-256 Merkle root")
    endpoint = calendar_url.rstrip("/") + "/digest"
    req = urllib.request.Request(
        endpoint,
        data=root_sha256,
        method="POST",
        headers={
            "Accept": "application/vnd.opentimestamps.v1",
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "ProofCam-OTS-Worker/1.0",
        },
    )
    status, cal_suffix = _open_bounded(
        req,
        {calendar_url.rstrip("/")},
        timeout_seconds,
        allow_redirects=False,
    )
    if status != 200:
        raise RuntimeError(f"OTS calendar returned HTTP {status}")
    if not cal_suffix:
        raise ValueError("Empty OTS calendar response")

    # Assemble complete `.ots` v1 binary proof file
    ots_proof = OTS_HEADER_MAGIC + OTS_MAJOR_VERSION + OTS_OP_SHA256 + root_sha256 + cal_suffix
    return ots_proof, cal_suffix


def upgrade_pending_commitment(
    commitment_bytes: bytes,
    calendar_url: str,
    *,
    timeout_seconds: float = 10.0,
) -> bytes | None:
    """
    Poll `<calendar_url>/timestamp/<commitment_hex>` for an upgraded Bitcoin attestation proof.
    Returns raw upgraded suffix bytes if ready (HTTP 200), or None if still pending (HTTP 404).
    Redirects are strictly disabled on upgrade polls.
    """
    endpoint = f"{calendar_url.rstrip('/')}/timestamp/{commitment_bytes.hex()}"
    req = urllib.request.Request(
        endpoint,
        method="GET",
        headers={
            "Accept": "application/vnd.opentimestamps.v1",
            "User-Agent": "ProofCam-OTS-Worker/1.0",
        },
    )
    try:
        status, data = _open_bounded(req, {calendar_url.rstrip("/")}, timeout_seconds, allow_redirects=False)
        return data if status == 200 else None
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def classify_ots_proof(ots_proof: bytes) -> str:
    """Derive honest lifecycle status from full structural AST validation (NEVER raw byte search!)."""
    parsed = parse_ots_proof(ots_proof, is_development_fixture=False)
    return str(parsed["status"])


class OTSCheckpointWorker:
    """Durable SQLite worker that submits unanchored checkpoints and upgrades pending OTS proofs."""

    def __init__(
        self,
        store: ProofCamStore,
        calendars: tuple[str, ...] = DEFAULT_OTS_SUBMISSION_CALENDARS,
        upgrade_calendars: tuple[str, ...] | None = None,
        timeout_seconds: float = 10.0,
        max_upgrades_per_run: int = 50,
        max_run_seconds: float = 45.0,
    ):
        self.store = store
        self.calendars = calendars
        self.timeout_seconds = timeout_seconds
        self.max_upgrades_per_run = max(1, int(max_upgrades_per_run))
        self.max_run_seconds = max(1.0, float(max_run_seconds))

        # Build strict normalized upgrade allowlist: explicit upgrade_calendars (or official OTS defaults)
        # plus any submission calendars configured on this worker (including loopback mock calendars in tests).
        raw_upgrade_sources = (
            tuple(upgrade_calendars)
            if upgrade_calendars is not None
            else (tuple(DEFAULT_OTS_UPGRADE_CALENDARS) + tuple(calendars))
        )
        allow_loopback = any(
            str(c).strip().lower().startswith(("http://127.0.0.1", "http://localhost"))
            for c in (tuple(calendars) + tuple(upgrade_calendars or ()))
        )
        self._allow_loopback_http = allow_loopback
        allowed_set: set[str] = set()
        for raw_c in raw_upgrade_sources:
            norm = normalize_ots_calendar_origin(raw_c, allow_loopback_http=allow_loopback)
            if norm:
                allowed_set.add(norm)
        self.allowed_upgrade_calendars = frozenset(allowed_set)
        self.last_upgrade_stats: dict[str, int | bool] = {
            "examined": 0,
            "attempted": 0,
            "upgraded": 0,
            "still_pending": 0,
            "skipped_calendars": 0,
            "parse_errors": 0,
            "network_errors": 0,
            "validation_errors": 0,
            "database_conflicts": 0,
            "deadline_reached": False,
            "remaining_pending": 0,
            "oldest_pending_age_seconds": 0,
        }

    def _ensure_schedule_table(self, con: sqlite3.Connection) -> None:
        con.execute(
            """
            CREATE TABLE IF NOT EXISTS ots_upgrade_schedule (
                checkpoint_seq INTEGER PRIMARY KEY,
                last_attempt_at REAL NOT NULL DEFAULT 0,
                next_attempt_at REAL NOT NULL DEFAULT 0,
                consecutive_failures INTEGER NOT NULL DEFAULT 0,
                last_outcome TEXT NOT NULL DEFAULT ''
            )
            """
        )

    def _record_schedule_outcome(
        self,
        seq: int,
        outcome: str,
        *,
        now_ts: float,
        backoff_seconds: float,
        increment_failures: bool,
    ) -> None:
        con = self.store._connect()
        try:
            self._ensure_schedule_table(con)
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(
                "SELECT consecutive_failures FROM ots_upgrade_schedule WHERE checkpoint_seq = ?",
                (seq,),
            ).fetchone()
            prev_fail = int(row["consecutive_failures"]) if row else 0
            next_fail = (prev_fail + 1) if increment_failures else 0
            eff_backoff = backoff_seconds
            if increment_failures and outcome == "network_error":
                eff_backoff = min(3600.0, backoff_seconds * (2 ** min(next_fail - 1, 6)))
            con.execute(
                """
                INSERT INTO ots_upgrade_schedule (
                    checkpoint_seq, last_attempt_at, next_attempt_at, consecutive_failures, last_outcome
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(checkpoint_seq) DO UPDATE SET
                    last_attempt_at = excluded.last_attempt_at,
                    next_attempt_at = excluded.next_attempt_at,
                    consecutive_failures = excluded.consecutive_failures,
                    last_outcome = excluded.last_outcome
                """,
                (seq, now_ts, now_ts + eff_backoff, next_fail, outcome),
            )
            con.execute("COMMIT")
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def _clear_schedule_row(self, seq: int) -> None:
        con = self.store._connect()
        try:
            self._ensure_schedule_table(con)
            con.execute("BEGIN IMMEDIATE")
            con.execute("DELETE FROM ots_upgrade_schedule WHERE checkpoint_seq = ?", (seq,))
            con.execute("COMMIT")
        except Exception:
            if con.in_transaction:
                con.execute("ROLLBACK")
            raise
        finally:
            con.close()

    def process_pending_submissions(
        self,
        *,
        max_submissions_per_run: int = 10,
        max_run_seconds: float = 20.0,
    ) -> list[OTSSubmissionOutcome]:
        con = self.store._connect()
        outcomes: list[OTSSubmissionOutcome] = []
        started = time.monotonic()
        try:
            rows = con.execute(
                """
                SELECT checkpoint_seq, merkle_root_sha256
                FROM checkpoints
                WHERE ots_status IN ('not_submitted', 'submission_pending')
                ORDER BY checkpoint_seq ASC
                LIMIT ?
                """,
                (max(1, int(max_submissions_per_run)),),
            ).fetchall()
        finally:
            con.close()

        for row in rows:
            if (time.monotonic() - started) >= max_run_seconds:
                break
            seq = int(row["checkpoint_seq"])
            root_sha = bytes(row["merkle_root_sha256"])
            submitted = False
            for cal_url in self.calendars:
                try:
                    ots_proof, _cal_suffix = submit_digest_to_calendar(
                        root_sha, cal_url, timeout_seconds=self.timeout_seconds
                    )
                    parsed = parse_ots_proof(ots_proof, is_development_fixture=False)
                    if parsed.get("digest_hex") != root_sha.hex():
                        raise ValueError("Submitted OTS proof digest mismatch")
                    new_status = str(parsed["status"])
                    con = self.store._connect()
                    try:
                        con.execute("BEGIN IMMEDIATE")
                        cur = con.execute(
                            """
                            UPDATE checkpoints
                            SET ots_status = ?, ots_bytes = ?
                            WHERE checkpoint_seq = ?
                              AND ots_status IN ('not_submitted', 'submission_pending')
                              AND ots_bytes IS NULL
                            """,
                            (new_status, ots_proof, seq),
                        )
                        con.execute("COMMIT")
                    except Exception:
                        if con.in_transaction:
                            con.execute("ROLLBACK")
                        raise
                    finally:
                        con.close()
                    if cur.rowcount == 1:
                        outcomes.append(OTSSubmissionOutcome(seq, new_status, cal_url, len(ots_proof)))
                    submitted = True
                    break
                except Exception:
                    continue
            if not submitted:
                outcomes.append(OTSSubmissionOutcome(seq, "submission_pending", None, 0))
        return outcomes

    def process_pending_upgrades(self, *, now_epoch: float | None = None) -> list[OTSSubmissionOutcome]:
        """
        Poll authorized calendars for eligible `calendar_pending` checkpoints and persist validated
        `proof_available` proofs. Uses fair least-recently-attempted scheduling with per-outcome
        backoff (`ots_upgrade_schedule`) so unavailable old checkpoints never starve newer ones,
        and clamps each HTTP request timeout to the remaining `max_run_seconds` upgrade budget.
        """
        from datetime import datetime, timezone

        now_ts = float(now_epoch) if now_epoch is not None else time.time()
        stats: dict[str, int | bool] = {
            "examined": 0,
            "attempted": 0,
            "upgraded": 0,
            "still_pending": 0,
            "skipped_calendars": 0,
            "parse_errors": 0,
            "network_errors": 0,
            "validation_errors": 0,
            "database_conflicts": 0,
            "deadline_reached": False,
            "remaining_pending": 0,
            "oldest_pending_age_seconds": 0,
        }
        self.last_upgrade_stats = stats
        deadline = time.monotonic() + self.max_run_seconds

        con = self.store._connect()
        outcomes: list[OTSSubmissionOutcome] = []
        try:
            self._ensure_schedule_table(con)
            rows = con.execute(
                """
                SELECT c.checkpoint_seq, c.merkle_root_sha256, c.ots_bytes
                FROM checkpoints c
                LEFT JOIN ots_upgrade_schedule s ON s.checkpoint_seq = c.checkpoint_seq
                WHERE c.ots_status = 'calendar_pending'
                  AND c.ots_bytes IS NOT NULL
                  AND COALESCE(s.next_attempt_at, 0) <= ?
                ORDER BY COALESCE(s.last_attempt_at, 0) ASC, c.checkpoint_seq ASC
                LIMIT ?
                """,
                (now_ts, self.max_upgrades_per_run),
            ).fetchall()
        finally:
            con.close()

        for row in rows:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                stats["deadline_reached"] = True
                break
            stats["examined"] = int(stats["examined"]) + 1
            seq = int(row["checkpoint_seq"])
            root_sha = bytes(row["merkle_root_sha256"])
            existing_ots = bytes(row["ots_bytes"])
            try:
                parsed_pend = parse_ots_proof(existing_ots, is_development_fixture=False)
                if parsed_pend.get("digest_hex") != root_sha.hex():
                    stats["validation_errors"] = int(stats["validation_errors"]) + 1
                    self._record_schedule_outcome(seq, "validation_error", now_ts=now_ts, backoff_seconds=3600.0, increment_failures=True)
                    continue
                pending_branches = parsed_pend.get("pending_calendars") or []
            except Exception:
                stats["parse_errors"] = int(stats["parse_errors"]) + 1
                self._record_schedule_outcome(seq, "parse_error", now_ts=now_ts, backoff_seconds=3600.0, increment_failures=True)
                continue

            checkpoint_upgraded = False
            saw_still_pending = False
            saw_network_error = False
            saw_skipped_calendar = False
            saw_parse_or_val_error = False

            for branch in pending_branches:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    stats["deadline_reached"] = True
                    break
                raw_cal_url = str(branch.get("calendar_url") or "")
                cal_origin = normalize_ots_calendar_origin(
                    raw_cal_url, allow_loopback_http=self._allow_loopback_http
                )
                if not cal_origin or cal_origin not in self.allowed_upgrade_calendars:
                    stats["skipped_calendars"] = int(stats["skipped_calendars"]) + 1
                    saw_skipped_calendar = True
                    continue

                stats["attempted"] = int(stats["attempted"]) + 1
                try:
                    commitment_bytes = bytes.fromhex(str(branch["commitment_hex"]))
                except Exception:
                    stats["parse_errors"] = int(stats["parse_errors"]) + 1
                    saw_parse_or_val_error = True
                    continue

                req_timeout = min(self.timeout_seconds, max(0.5, remaining))
                try:
                    upgraded_suffix = upgrade_pending_commitment(
                        commitment_bytes, cal_origin, timeout_seconds=req_timeout
                    )
                except (urllib.error.URLError, TimeoutError, OSError):
                    stats["network_errors"] = int(stats["network_errors"]) + 1
                    saw_network_error = True
                    continue
                except Exception:
                    stats["network_errors"] = int(stats["network_errors"]) + 1
                    saw_network_error = True
                    continue

                if not upgraded_suffix:
                    stats["still_pending"] = int(stats["still_pending"]) + 1
                    saw_still_pending = True
                    continue

                try:
                    full_proof, did_replace = upgrade_ots_proof_branch(
                        existing_ots,
                        commitment_bytes,
                        upgraded_suffix,
                        target_calendar_url=raw_cal_url.rstrip("/"),
                    )
                except Exception:
                    stats["parse_errors"] = int(stats["parse_errors"]) + 1
                    saw_parse_or_val_error = True
                    continue

                if not did_replace:
                    stats["validation_errors"] = int(stats["validation_errors"]) + 1
                    saw_parse_or_val_error = True
                    continue

                try:
                    parsed_upgraded = parse_ots_proof(full_proof, is_development_fixture=False)
                except Exception:
                    stats["parse_errors"] = int(stats["parse_errors"]) + 1
                    saw_parse_or_val_error = True
                    continue

                # P1: Strictly validate checkpoint association & 32B Bitcoin commitment before DB promotion!
                if (
                    parsed_upgraded.get("digest_hex") != root_sha.hex()
                    or parsed_upgraded.get("status") != "proof_available"
                    or parsed_upgraded.get("verified_on_chain") is not False
                ):
                    stats["validation_errors"] = int(stats["validation_errors"]) + 1
                    saw_parse_or_val_error = True
                    continue

                con = self.store._connect()
                try:
                    con.execute("BEGIN IMMEDIATE")
                    cur = con.execute(
                        """
                        UPDATE checkpoints
                        SET ots_status = 'proof_available', ots_bytes = ?
                        WHERE checkpoint_seq = ? AND merkle_root_sha256 = ? AND ots_bytes = ?
                        """,
                        (full_proof, seq, root_sha, existing_ots),
                    )
                    con.execute("COMMIT")
                except Exception:
                    if con.in_transaction:
                        con.execute("ROLLBACK")
                    raise
                finally:
                    con.close()
                if cur.rowcount != 1:
                    stats["database_conflicts"] = int(stats["database_conflicts"]) + 1
                    checkpoint_upgraded = True
                    break
                self._clear_schedule_row(seq)
                stats["upgraded"] = int(stats["upgraded"]) + 1
                outcomes.append(OTSSubmissionOutcome(seq, "proof_available", cal_origin, len(full_proof)))
                checkpoint_upgraded = True
                break

            if not checkpoint_upgraded:
                if saw_still_pending:
                    self._record_schedule_outcome(seq, "still_pending", now_ts=now_ts, backoff_seconds=300.0, increment_failures=False)
                elif saw_network_error:
                    self._record_schedule_outcome(seq, "network_error", now_ts=now_ts, backoff_seconds=60.0, increment_failures=True)
                elif saw_parse_or_val_error:
                    self._record_schedule_outcome(seq, "parse_or_validation_error", now_ts=now_ts, backoff_seconds=3600.0, increment_failures=True)
                elif saw_skipped_calendar:
                    self._record_schedule_outcome(seq, "skipped_calendar", now_ts=now_ts, backoff_seconds=3600.0, increment_failures=True)

        # Populate remaining backlog observability counters
        con = self.store._connect()
        try:
            agg = con.execute(
                """
                SELECT COUNT(*) AS cnt, MIN(issued_at) AS oldest_iso
                FROM checkpoints
                WHERE ots_status = 'calendar_pending' AND ots_bytes IS NOT NULL
                """
            ).fetchone()
            stats["remaining_pending"] = int(agg["cnt"]) if agg else 0
            oldest_iso = agg["oldest_iso"] if agg else None
            if oldest_iso:
                try:
                    dt = datetime.fromisoformat(str(oldest_iso).replace("Z", "+00:00"))
                    stats["oldest_pending_age_seconds"] = max(0, int(now_ts - dt.timestamp()))
                except Exception:
                    stats["oldest_pending_age_seconds"] = 0
        finally:
            con.close()

        return outcomes
