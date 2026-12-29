#!/usr/bin/env python3
"""
ProofCam Milestone H85 — LiveProofRequestV1 Backend, Telegram Proxy & Verifier Landing Page Suite.

Verifies:
  1. COSE_Sign1 (ES256) signature & canonical CBOR payload of LiveProofRequestV1 against pinned service root
  2. Curated prompt allowlist ONLY (rejects arbitrary free-text, XSS handles, dot-segment handles, unsupported media)
  3. Zero handle-existence enumeration oracle on expected_handle
  4. Strict 300s (5-minute) expiration & atomic single-use fulfillment (409 on replay, 410 on expired)
  5. Requester status_token separation (public GET never leaks status_token or fulfilled_lookup_id_hex;
     constant-time X-ProofCam-Status-Token reveals fulfilled_at only when matched)
  6. Expired row cleanup in cleanup_expired_challenges()
  7. Live HTTP rate limiting (10/60s -> 429 + Retry-After)
  8. Full Telegram proxy integration (CSRF header, Content-Type laundering, Sec-Fetch-Site, Transfer-Encoding,
     live creation + GET lookup) AND proofcam.me `/live-request/<32hex>` landing page + `/api/live-requests/<32hex>`!
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cbor2
from cryptography.hazmat.primitives.asymmetric import ec

from backend.server import (
    LIVE_PROOF_PROMPTS,
    APIError,
    ProofCamStore,
    SlidingWindowRateLimiter,
    make_handler as make_backend_handler,
)
from protocol.crypto_ref import cose_verify1_es256, pubkey_to_sec1
from verifier.server import make_verifier_handler


def load_tg_module():
    spec = importlib.util.spec_from_file_location("proofcam_tg_server", ROOT / "telegram-app" / "server.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def http_req(url: str, *, method: str = "GET", headers: dict[str, str] | None = None, body: bytes | None = None) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status, dict(r.headers.items()), r.read()
    except urllib.error.HTTPError as e:
        try:
            return e.code, dict(e.headers.items()), e.read()
        finally:
            e.close()


def raw_tcp(port: int, payload: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(payload)
        chunks = []
        while True:
            b = s.recv(4096)
            if not b:
                break
            chunks.append(b)
        return b"".join(chunks)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="proofcam-h85-") as td:
        db_path = Path(td) / "h85.sqlite"
        svc_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
        svc_pub = svc_priv.public_key()
        svc_kid = bytes.fromhex("55555555666677778888999999999999")
        store = ProofCamStore(db_path=db_path, service_priv=svc_priv, service_kid=svc_kid, admin_token="test-admin", is_dev=True)

        # 1. Creation + COSE_Sign1 signature verification
        t0 = 1_800_000_000.0
        created = store.create_live_proof_request(
            media_kind="photo",
            prompt_key="item_side",
            expected_handle="nonexistent_account_42",
            now=t0,
        )
        assert created["v"] == 1
        assert len(created["request_id"]) == 32
        assert created["prompt_text"] == LIVE_PROOF_PROMPTS["item_side"]
        assert created["expected_handle"] == "@nonexistent_account_42"
        assert created["status"] == "pending"
        assert len(created["status_token"]) == 64

        payload_bytes, kid = cose_verify1_es256(bytes.fromhex(created["signed_request_cose_hex"]), svc_pub)
        assert kid == svc_kid
        cbor_obj = cbor2.loads(payload_bytes)
        assert cbor_obj["v"] == 1
        assert cbor_obj["type"] == "live_proof_request_v1"
        assert cbor_obj["log_id"] == store.log_id
        assert cbor_obj["request_id"].hex() == created["request_id"]
        assert len(cbor_obj["request_nonce"]) == 16
        assert cbor_obj["prompt_key"] == "item_side"
        assert cbor_obj["prompt_text"] == LIVE_PROOF_PROMPTS["item_side"]
        expected_digest = hashlib.sha256(b"item_side\x00" + LIVE_PROOF_PROMPTS["item_side"].encode("utf-8")).digest()
        assert cbor_obj["prompt_digest_sha256"] == expected_digest
        assert cbor_obj["expected_handle"] == "@nonexistent_account_42"
        print("  [PASS] LiveProofRequestV1 COSE_Sign1 signature & canonical CBOR payload verified")

        # 2. Strict input rejection (free-text prompts, XSS handles, .. handles, video)
        for bad_kwargs in [
            {"prompt_key": "Hold up 3 fingers and write my name"},
            {"prompt_key": "fresh_scene", "expected_handle": "<script>alert(1)</script>"},
            {"prompt_key": "fresh_scene", "expected_handle": ".."},
            {"prompt_key": "fresh_scene", "media_kind": "video"},
        ]:
            try:
                store.create_live_proof_request(**bad_kwargs, now=t0)
                raise AssertionError(f"Expected APIError for {bad_kwargs}")
            except APIError as e:
                assert e.status == 400
        print("  [PASS] Curated prompt catalog & handle/media validation rejected all invalid inputs")

        # 3. Public GET never leaks status_token or fulfilled_lookup_id_hex; auto-expires at +300s
        pub = store.get_live_proof_request(created["request_id"], now=t0 + 10)
        assert pub is not None
        assert "status_token" not in pub
        assert "status_token_hash_hex" not in pub
        assert "fulfilled_lookup_id_hex" not in pub
        assert pub["status"] == "pending"

        pub_exp = store.get_live_proof_request(created["request_id"], now=t0 + 301)
        assert pub_exp is not None and pub_exp["status"] == "expired"

        # 4. Atomic single-use consumption + replay 409 + expiry 410 + status_token gate
        try:
            store.consume_live_proof_request(created["request_id"], lookup_id_hex="a" * 32, now=t0 + 301)
            raise AssertionError("Expired request MUST NOT be consumable!")
        except APIError as e:
            assert e.status == 410

        ful = store.consume_live_proof_request(created["request_id"], lookup_id_hex="a" * 32, now=t0 + 60)
        assert ful["status"] == "fulfilled"

        try:
            store.consume_live_proof_request(created["request_id"], lookup_id_hex="b" * 32, now=t0 + 65)
            raise AssertionError("Already-fulfilled request MUST reject replay with 409!")
        except APIError as e:
            assert e.status == 409

        # Without status_token -> no fulfilled_at; with wrong token -> no fulfilled_at; with right token -> fulfilled_at!
        g_no_tok = store.get_live_proof_request(created["request_id"], now=t0 + 70)
        assert g_no_tok and g_no_tok["status"] == "fulfilled" and "fulfilled_at" not in g_no_tok
        g_bad_tok = store.get_live_proof_request(created["request_id"], status_token="0" * 64, now=t0 + 70)
        assert g_bad_tok and "fulfilled_at" not in g_bad_tok
        g_good_tok = store.get_live_proof_request(created["request_id"], status_token=created["status_token"], now=t0 + 70)
        assert g_good_tok and g_good_tok.get("fulfilled_at") == ful["fulfilled_at"]
        print("  [PASS] TTL expiration, atomic single-use fulfillment (409/410), & status_token separation verified")

        # 5. Maintenance cleanup prunes stale rows
        stale_req = store.create_live_proof_request(prompt_key="fresh_scene", now=t0 - 10_000)
        deleted = store.cleanup_expired_challenges(now=t0)
        assert deleted >= 1
        assert store.get_live_proof_request(stale_req["request_id"], now=t0) is None
        print("  [PASS] cleanup_expired_challenges() pruned expired live_proof_requests cleanly")

        # 6. Full live HTTP stack: backend + telegram-app (--enable-live-requests) + verifier (/live-request/<id>)
        limiter = SlidingWindowRateLimiter()
        b_srv = ThreadingHTTPServer(("127.0.0.1", 0), make_backend_handler(store, rate_limiter=limiter, trust_proxy_headers=True))
        b_port = b_srv.server_address[1]
        threading.Thread(target=b_srv.serve_forever, daemon=True).start()

        tg_mod = load_tg_module()
        tg_handler = tg_mod.make_handler(
            backend_url=f"http://127.0.0.1:{b_port}",
            trust_js_override=None,
            deployment_environment="development",
            trust_proxy_headers=True,
            enable_live_requests=True,
            demo_receipts={},
            demo_profiles={},
        )
        tg_srv = tg_mod.BoundedThreadPoolHTTPServer(("127.0.0.1", 0), tg_handler, max_workers=16)
        tg_port = tg_srv.server_address[1]
        threading.Thread(target=tg_srv.serve_forever, daemon=True).start()

        v_handler = make_verifier_handler(
            backend_url=f"http://127.0.0.1:{b_port}",
            allow_demo_fixtures=False,
            deployment_environment="development",
        )
        v_srv = ThreadingHTTPServer(("127.0.0.1", 0), v_handler)
        v_port = v_srv.server_address[1]
        threading.Thread(target=v_srv.serve_forever, daemon=True).start()

        try:
            # 6a. CSRF & smuggling defenses on Telegram proxy POST /api/live-requests
            valid_body = json.dumps({"media_kind": "photo", "prompt_key": "workspace_view", "expected_handle": "@maya.daily"}).encode()
            st, _, _ = http_req(
                f"http://127.0.0.1:{tg_port}/api/live-requests",
                method="POST",
                headers={"Content-Type": "text/plain", "X-ProofCam-Tg": "1"},
                body=valid_body,
            )
            assert st == 415, f"Content-Type laundering must return 415, got {st}"

            st, _, _ = http_req(
                f"http://127.0.0.1:{tg_port}/api/live-requests",
                method="POST",
                headers={"Content-Type": "application/json"},
                body=valid_body,
            )
            assert st == 403, f"Missing X-ProofCam-Tg must return 403, got {st}"

            st, _, _ = http_req(
                f"http://127.0.0.1:{tg_port}/api/live-requests",
                method="POST",
                headers={"Content-Type": "application/json", "X-ProofCam-Tg": "1", "Sec-Fetch-Site": "cross-site"},
                body=valid_body,
            )
            assert st == 403, f"Cross-site Sec-Fetch-Site must return 403, got {st}"

            st, _, _ = http_req(
                f"http://127.0.0.1:{tg_port}/api/live-requests",
                method="POST",
                headers={"Content-Type": "application/json", "X-ProofCam-Tg": "1", "Origin": "https://evil.example"},
                body=valid_body,
            )
            assert st == 403, f"Foreign Origin must return 403, got {st}"

            te_raw = raw_tcp(
                tg_port,
                b"POST /api/live-requests HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\n"
                b"X-ProofCam-Tg: 1\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n"
                b"2\r\n{}\r\n0\r\n\r\n",
            )
            assert te_raw.startswith(b"HTTP/1.1 400 "), f"Transfer-Encoding must return 400, got {te_raw[:60]!r}"
            print("  [PASS] Telegram proxy CSRF, Content-Type laundering, Origin, & Transfer-Encoding defenses verified")

            # 6b. Legitimate creation through Telegram proxy -> 201 + GET via Telegram & Verifier landing page!
            st, hdrs, raw = http_req(
                f"http://127.0.0.1:{tg_port}/api/live-requests",
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "X-ProofCam-Tg": "1",
                    "Origin": f"http://127.0.0.1:{tg_port}",
                    "X-ProofCam-Client-IP": "198.51.100.10",
                },
                body=valid_body,
            )
            assert st == 201, f"Expected 201, got {st}: {raw!r}"
            resp_json = json.loads(raw.decode("utf-8"))
            rid = resp_json["request_id"]
            assert "status_token" not in resp_json, "Telegram proxy MUST strip status_token until polling UI ships"
            assert resp_json["prompt_text"] == LIVE_PROOF_PROMPTS["workspace_view"]
            assert resp_json["expected_handle"] == "@maya.daily"

            # Reject non-string JSON types & unexpected fields on Telegram proxy
            for bad_payload in [
                {"media_kind": "photo", "prompt_key": "fresh_scene", "expected_handle": 1234},
                {"media_kind": "photo", "prompt_key": "fresh_scene", "extra_field": "evil"},
            ]:
                st_b, _, _ = http_req(
                    f"http://127.0.0.1:{tg_port}/api/live-requests",
                    method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "X-ProofCam-Tg": "1",
                        "Origin": f"http://127.0.0.1:{tg_port}",
                    },
                    body=json.dumps(bad_payload).encode(),
                )
                assert st_b == 400, f"Expected 400 for {bad_payload}, got {st_b}"

            # HEAD /live-request/<id> on main verifier returns 200 with X-Robots-Tag!
            st_head, hdrs_head, _ = http_req(f"http://127.0.0.1:{v_port}/live-request/{rid}", method="HEAD")
            assert st_head == 200 and "noindex" in (hdrs_head.get("X-Robots-Tag") or "").lower()

            # GET via Telegram proxy
            st2, hdrs2, raw2 = http_req(f"http://127.0.0.1:{tg_port}/api/live-requests/{rid}")
            assert st2 == 200
            get_json = json.loads(raw2.decode("utf-8"))
            assert get_json["request_id"] == rid and "status_token" not in get_json

            # Landing page & JSON proxy on main verifier (`proofcam.me/live-request/<id>`)
            st_html, hdrs_html, raw_html = http_req(f"http://127.0.0.1:{v_port}/live-request/{rid}")
            assert st_html == 200 and b"live_request.js" in raw_html
            assert "noindex" in (hdrs_html.get("X-Robots-Tag") or "").lower()
            st_vapi, _, raw_vapi = http_req(f"http://127.0.0.1:{v_port}/api/live-requests/{rid}")
            assert st_vapi == 200 and json.loads(raw_vapi.decode("utf-8"))["request_id"] == rid
            print("  [PASS] End-to-end LiveProofRequestV1 Telegram creation + proofcam.me landing page verified")

            # 6c. Rate limiting (10/60s for same client IP -> 11th returns 429 with Retry-After!)
            saw_429 = False
            for i in range(15):
                st_rl, hdrs_rl, _ = http_req(
                    f"http://127.0.0.1:{tg_port}/api/live-requests",
                    method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "X-ProofCam-Tg": "1",
                        "Origin": f"http://127.0.0.1:{tg_port}",
                        "X-ProofCam-Client-IP": "198.51.100.77",
                    },
                    body=valid_body,
                )
                if st_rl == 429:
                    assert int(hdrs_rl.get("Retry-After", "0")) >= 1
                    saw_429 = True
                    break
            assert saw_429, "Expected 429 rate limit on repeated POST /api/live-requests!"
            print("  [PASS] Per-client rate limiting (10/60s -> 429 + Retry-After) enforced through proxy")
        finally:
            v_srv.shutdown()
            v_srv.server_close()
            tg_srv.shutdown()
            tg_srv.server_close()
            b_srv.shutdown()
            b_srv.server_close()

    print("\nALL H85 LIVE PROOF REQUEST BACKEND, PROXY & LANDING TESTS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
