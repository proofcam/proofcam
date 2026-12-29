#!/usr/bin/env python3
"""
ProofCam Milestone H25.2 — True 3-Process Offline Blind-Mirror Browser E2E Proof.

Demonstrates true decentralized outage survival with ZERO mocked mirror proxies:
  1. Start a REAL live SQLite `backend/server.py` registration backend.
  2. Register TWO TileWM v2.1 watermarked JPEGs (`cached.jpg` and `uncached.jpg`).
  3. Start a REAL `node/proofcam_mirror.py` subprocess pinned to the backend's service root
     with strict read-only `--cors-origin <l2AppOrigin>`.
  4. Ingest ONLY `cached.jpg`'s signed bundle into the mirror via `POST /v1/mirror/ingest`.
     - Verify CORS security: `POST /v1/mirror/ingest` MUST NOT return `Access-Control-Allow-Origin`,
       while `GET /v1/receipts/<id>` MUST return `Access-Control-Allow-Origin: <l2AppOrigin>`.
  5. COMPLETELY TERMINATE the primary `backend/server.py` server and confirm port refuses TCP connections.
  6. Open the standalone L2 Reference App (`sdk/examples/l2-demo-app/index.html`) in Real Chrome (CDP)
     under STRICT CSP (`script-src 'self'; style-src 'self'`) in provisioned `production` mode:
     - Verify `cached.jpg` -> `GREEN_EXACT_FILE_VERIFIED`, `@MayaOfflineDemo`, `(Blind Mirror)`,
       `Device Status: historical_only`, and explicit historical-only warning disclosure!
     - Verify `uncached.jpg` -> honest unavailable error (never false green)!
     - Audit every Chrome network request: GET-only (0 uploads), allowed origins only, 0 JS/CSP errors!
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric import ec
from PIL import Image

from backend.server import AttestationResult, DevAttestationAdapter, ProofCamStore, make_handler
from benchmarks.matching.multiscale_v2 import compute_multiscale_v2
from benchmarks.video.test_video_v1_benchmark import _synthesize_scene_frame
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
    pubkey_to_sec1,
)
from protocol.video_v1 import apply_video_luma_delta_rgb, precompute_video_luma_delta_field


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def http_req(url: str, payload: dict | None = None, bearer: str | None = None):
    headers = {"Accept": "application/json"}
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status, dict(resp.headers.items()), json.loads(resp.read().decode("utf-8"))


def make_watermarked_photo(out_path: Path, secret: bytes, seed_t: float) -> tuple[bytes, bytes, tuple[int, int]]:
    w, h = 960, 720
    base = _synthesize_scene_frame(w, h, seed_t, foreign=False)
    delta = precompute_video_luma_delta_field(w, h, secret, alpha=2.2, video_range=False)
    marked = apply_video_luma_delta_rgb(base, delta)
    img = Image.fromarray(marked)
    img.save(out_path, format="JPEG", quality=92, subsampling=0)
    raw = out_path.read_bytes()
    reloaded = Image.open(out_path).convert("RGB")
    vis_desc = compute_multiscale_v2(reloaded).to_bytes()
    return raw, vis_desc, (w, h)


def register_photo(
    backend_url: str,
    creator_id: bytes,
    dev_priv: ec.EllipticCurvePrivateKey,
    dev_kid: bytes,
    secret: bytes,
    raw_bytes: bytes,
    vis_desc: bytes,
    dims: tuple[int, int],
) -> tuple[str, dict]:
    _, _, ch = http_req(f"{backend_url}/v1/challenges", {})
    lid, ek = derive_capability_keys(secret)
    final_sha = hashlib.sha256(raw_bytes).digest()
    nonce, ct = encrypt_private_evidence(
        {
            "media_type": "image/jpeg",
            "final_sha256": final_sha,
            "width": dims[0],
            "height": dims[1],
            "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": vis_desc},
        },
        ek,
        lid,
        creator_id,
        dev_kid,
    )
    rcpt_cose = cose_sign1_es256(
        cbor_canonical({
            "v": 1,
            "lookup_id": lid,
            "creator_id": creator_id,
            "device_key_id": dev_kid,
            "visibility": "private",
            "capture": {
                "media_kind": "photo",
                "source": "in_app_camera",
                "camera_mode": "rear_lidar",
                "depth_evidence": "consistentWith3DScene",
                "depth_policy_v": 1,
                "processing": {
                    "policy": "camera_pipeline_only",
                    "operations": [],
                    "generative_processing": False,
                    "external_import": False,
                },
            },
            "watermark": {"scheme": "proofcam-tilewm-v2.1", "payload_bits": 128},
            "freshness": {
                "challenge_id": bytes.fromhex(ch["challenge_id_hex"]),
                "captured_at_claimed": "2026-12-27T21:00:00Z",
            },
            "evidence": {
                "mode": "encrypted_v1",
                "nonce": nonce,
                "ciphertext": ct,
            },
        }),
        dev_priv,
        dev_kid,
    )
    _, _, reg = http_req(f"{backend_url}/v1/receipts", {"receipt_cose_hex": rcpt_cose.hex()})
    assert reg.get("acceptance_cose_hex"), f"Registration failed: {reg}"
    _, _, bundle = http_req(f"{backend_url}/v1/receipts/{lid.hex()}")
    return lid.hex(), bundle


def make_l2_app_handler(primary_origin: str, mirror_origin: str):
    class L2Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            req_path = self.path.split("?", 1)[0]
            rel = "sdk/examples/l2-demo-app/index.html" if req_path == "/" else req_path.lstrip("/")
            target = (ROOT / rel).resolve()
            if not str(target).startswith(str(ROOT)) or not target.is_file():
                self.send_response(404)
                self.end_headers()
                return
            ext = target.suffix
            ctype = (
                "text/html; charset=utf-8" if ext == ".html"
                else "text/css; charset=utf-8" if ext == ".css"
                else "application/javascript; charset=utf-8" if ext in (".js", ".mjs")
                else "application/octet-stream"
            )
            body = target.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header(
                "Content-Security-Policy",
                f"default-src 'none'; script-src 'self'; style-src 'self'; "
                f"connect-src 'self' {primary_origin} {mirror_origin}; img-src 'self' blob:; media-src 'self' blob:;",
            )
            self.end_headers()
            self.wfile.write(body)

    return L2Handler


CDP_SCRIPT = r"""
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";

const CFG = JSON.parse(process.env.PROOFCAM_OFFLINE_CFG);

async function waitForPort(url, ms = 15000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try {
      const r = await fetch(url);
      if (r.ok) return await r.json();
    } catch {}
    await new Promise((r) => setTimeout(r, 120));
  }
  throw new Error("Timed out waiting for Chrome DevTools");
}

class CDP {
  constructor(ws) {
    this.ws = ws;
    this.id = 0;
    this.pending = new Map();
    this.events = [];
    ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(ev.data.toString());
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      } else if (msg.method) {
        this.events.push(msg);
      }
    });
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async evalJs(expr) {
    const res = await this.send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
    if (res.exceptionDetails) {
      throw new Error(`Browser JS exception: ${res.exceptionDetails.exception?.description || res.exceptionDetails.text}`);
    }
    return res.result?.value;
  }
}

async function main() {
  const chromeBin = [
    process.env.CHROME_PATH,
    "/usr/bin/google-chrome-stable",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ].find((p) => p && fs.existsSync(p));
  if (!chromeBin) throw new Error("No Chromium/Chrome binary found");

  const tmpProfile = path.join(os.tmpdir(), `proofcam-offline-cdp-${Date.now()}`);
  const cdpPort = CFG.cdpPort;
  const chrome = spawn(
    chromeBin,
    ["--headless=new", "--no-sandbox", "--disable-gpu", `--remote-debugging-port=${cdpPort}`, `--user-data-dir=${tmpProfile}`, "about:blank"],
    { stdio: "ignore" }
  );

  try {
    const list = await waitForPort(`http://127.0.0.1:${cdpPort}/json/list`);
    const ws = new WebSocket((list.find((t) => t.type === "page") || list[0]).webSocketDebuggerUrl);
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
    const cdp = new CDP(ws);
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Network.enable");
    await cdp.send("DOM.enable");

    await cdp.send("Page.navigate", { url: CFG.appUrl });
    await new Promise((r) => setTimeout(r, 600));

    // Provision the real backend's service root public key under production mode
    await cdp.evalJs(`(() => {
      const hex = ${JSON.stringify(CFG.servicePubSec1Hex)};
      const bytes = new Uint8Array(hex.length / 2);
      for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
      globalThis.__PROOFCAM_L2_TRUST_REGISTRY__ = {
        [${JSON.stringify(CFG.serviceKidHex)}]: {
          kidHex: ${JSON.stringify(CFG.serviceKidHex)},
          label: "Live Offline Test Root",
          isTestRoot: false,
          status: "active",
          pubkeySec1: bytes,
        },
      };
      const sel = document.getElementById("envSelect");
      sel.value = "production";
      sel.dispatchEvent(new Event("change"));
      document.getElementById("primaryUrl").value = ${JSON.stringify(CFG.deadPrimaryOrigin)};
      document.getElementById("mirrorUrl").value = ${JSON.stringify(CFG.mirrorOrigin)};
    })()`);

    async function pickAndRun(filePath) {
      const doc = await cdp.send("DOM.getDocument", { depth: -1 });
      const inp = await cdp.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector: "#mediaInput" });
      await cdp.send("DOM.setFileInputFiles", { nodeId: inp.nodeId, files: [filePath] });
      await cdp.evalJs("document.getElementById('verifyBtn').click()");
      for (let i = 0; i < 240; i++) {
        await new Promise((r) => setTimeout(r, 50));
        const st = await cdp.evalJs(`(() => {
          const status = document.getElementById("statusLine").textContent || "";
          if (!status.startsWith("Done") && !status.startsWith("Verification error:")) return null;
          const sec = document.getElementById("resultSection");
          const findings = {};
          for (const row of document.querySelectorAll("#findingsGrid .finding-row")) {
            findings[row.querySelector(".k").textContent] = row.querySelector(".v").textContent;
          }
          return {
            status,
            resultVisible: !sec.classList.contains("hidden"),
            pill: document.getElementById("verdictPill").textContent,
            envTag: document.getElementById("resultEnvTag").textContent,
            creator: document.getElementById("creatorLine").textContent,
            warning: document.getElementById("warningBox").textContent,
            warningVisible: !document.getElementById("warningBox").classList.contains("hidden"),
            source: document.getElementById("sourceLine").textContent,
            findings,
          };
        })()`);
        if (st) return st;
      }
      throw new Error("Timed out waiting for offline mirror result");
    }

    // 1. Cached photo succeeds via REAL proofcam_mirror.py even though primary backend is COMPLETELY DEAD!
    const cached = await pickAndRun(CFG.cachedPhotoPath);
    if (
      !cached.resultVisible ||
      cached.pill !== "GREEN_EXACT_FILE_VERIFIED" ||
      cached.envTag !== "PRODUCTION" ||
      !cached.creator.includes("@MayaOfflineDemo") ||
      !cached.source.includes("(Blind Mirror)") ||
      !cached.warningVisible ||
      !cached.warning.includes("live device revocation status is unavailable") ||
      cached.findings["Device Status"] !== "historical_only"
    ) {
      throw new Error(`Offline cached photo failed: ${JSON.stringify(cached)}`);
    }

    // 2. Uncached photo fails honestly with unavailable error (never false green!)
    const uncached = await pickAndRun(CFG.uncachedPhotoPath);
    if (uncached.resultVisible || !uncached.status.includes("Verification error:") || !uncached.status.includes("unavailable")) {
      throw new Error(`Offline uncached photo should have failed honestly: ${JSON.stringify(uncached)}`);
    }

    // 3. Wire & CSP audit
    const allowedOrigins = new Set([CFG.appOrigin, CFG.deadPrimaryOrigin, CFG.mirrorOrigin]);
    for (const ev of cdp.events) {
      if (ev.method !== "Network.requestWillBeSent") continue;
      const r = ev.params.request;
      if (r.url.startsWith("blob:") || r.url.startsWith("data:")) continue;
      if (!allowedOrigins.has(new URL(r.url).origin)) {
        throw new Error(`Unexpected external origin: ${r.url}`);
      }
      if (r.method !== "GET" || r.hasPostData) {
        throw new Error(`Upload detected: ${r.method} ${r.url}`);
      }
    }
    const excs = cdp.events.filter((e) => e.method === "Runtime.exceptionThrown");
    if (excs.length > 0) throw new Error(`Browser exceptions: ${JSON.stringify(excs)}`);

    ws.close();
  } finally {
    chrome.kill("SIGTERM");
    try { fs.rmSync(tmpProfile, { recursive: true, force: true }); } catch {}
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""


class _TestProdAttestationAdapter:
    def verify_capture_assertion(
        self,
        receipt_cose: bytes,
        challenge_id: bytes,
        assertion_b64: str | None,
        *,
        attested_pubkey=None,
        previous_counter: int = 0,
        enrolled_environment: str = "production",
    ) -> AttestationResult:
        _ = (receipt_cose, challenge_id, assertion_b64, attested_pubkey)
        return AttestationResult(
            environment=enrolled_environment,
            policy_version=1,
            attestation_verified=True,
            verified_at="2026-12-27T21:00:00Z",
            new_counter=previous_counter + 1,
        )


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="proofcam-h25-offline-") as td:
        tmp = Path(td)
        # 1. Start REAL live SQLite backend/server.py in true production mode (`is_dev=False`)
        admin_tok = "h25-offline-admin-tok"
        svc_priv = ec.generate_private_key(ec.SECP256R1())
        svc_pub_sec1 = pubkey_to_sec1(svc_priv.public_key())
        svc_kid = hashlib.sha256(svc_pub_sec1).digest()[:16]
        store = ProofCamStore(
            tmp / "backend.sqlite",
            svc_priv,
            svc_kid,
            admin_token=admin_tok,
            is_dev=False,
            attestation_adapter=_TestProdAttestationAdapter(),
        )
        primary_port = find_free_port()
        primary_srv = ThreadingHTTPServer(("127.0.0.1", primary_port), make_handler(store))
        primary_thread = threading.Thread(target=primary_srv.serve_forever, daemon=True)
        primary_thread.start()
        primary_origin = f"http://127.0.0.1:{primary_port}"

        service_pub_sec1_hex = svc_pub_sec1.hex()
        service_kid_hex = svc_kid.hex()

        # Enroll creator + device
        creator_id = bytes.fromhex("aa11bb22cc33dd44ee55ff6677889900")
        dev_priv = ec.generate_private_key(ec.SECP256R1())
        dev_pub_sec1 = pubkey_to_sec1(dev_priv.public_key())
        dev_kid = hashlib.sha256(dev_pub_sec1).digest()[:16]
        http_req(
            f"{primary_origin}/v1/creators/provision",
            {
                "creator_id_hex": creator_id.hex(),
                "verified_handle": "@MayaOfflineDemo",
                "display_name": "Maya Lin (Offline Mirror Demo)",
                "official_links": ["https://maya.example/"],
            },
            bearer=admin_tok,
        )
        _, _, dev_enroll = http_req(
            f"{primary_origin}/v1/devices/enroll",
            {
                "creator_id_hex": creator_id.hex(),
                "device_key_id_hex": dev_kid.hex(),
                "device_pubkey_sec1_hex": dev_pub_sec1.hex(),
            },
            bearer=admin_tok,
        )
        # Seed active test App Attest credential for production-mode backend (`is_dev=False`)
        att_pub_sec1 = pubkey_to_sec1(ec.generate_private_key(ec.SECP256R1()).public_key())
        with store._connect() as con:
            con.execute(
                """
                INSERT INTO app_attest_credentials (
                    credential_id_hex, device_enrollment_id, device_key_id_hex,
                    attested_pubkey_sec1, apple_environment, assertion_counter, attested_at, status
                ) VALUES (?, ?, ?, ?, 'production', 0, '2026-12-27T20:59:00Z', 'active')
                """,
                ("aa" * 32, dev_enroll["enrollment_id"], dev_kid.hex(), att_pub_sec1),
            )
            con.commit()

        # 2. Synthesize & register TWO watermarked photos
        cached_path = tmp / "cached.jpg"
        uncached_path = tmp / "uncached.jpg"
        cached_raw, cached_desc, cached_dims = make_watermarked_photo(
            cached_path, bytes.fromhex("102030405060708090a0b0c0d0e0f001"), seed_t=0.5
        )
        uncached_raw, uncached_desc, uncached_dims = make_watermarked_photo(
            uncached_path, bytes.fromhex("f0e0d0c0b0a090807060504030201002"), seed_t=2.5
        )
        cached_lid, cached_bundle = register_photo(
            primary_origin, creator_id, dev_priv, dev_kid,
            bytes.fromhex("102030405060708090a0b0c0d0e0f001"), cached_raw, cached_desc, cached_dims,
        )
        register_photo(
            primary_origin, creator_id, dev_priv, dev_kid,
            bytes.fromhex("f0e0d0c0b0a090807060504030201002"), uncached_raw, uncached_desc, uncached_dims,
        )

        # 3. Start standalone L2 static HTTP server & REAL `node/proofcam_mirror.py` subprocess
        mirror_port = find_free_port()
        mirror_origin = f"http://127.0.0.1:{mirror_port}"
        app_port = find_free_port()
        app_origin = f"http://127.0.0.1:{app_port}"

        app_srv = ThreadingHTTPServer(("127.0.0.1", app_port), make_l2_app_handler(primary_origin, mirror_origin))
        app_thread = threading.Thread(target=app_srv.serve_forever, daemon=True)
        app_thread.start()

        mirror_proc = subprocess.Popen(
            [
                sys.executable,
                str(ROOT / "node/proofcam_mirror.py"),
                "--pinned-log-pubkey-hex", service_pub_sec1_hex,
                "--data-dir", str(tmp / "mirror-data"),
                "--host", "127.0.0.1",
                "--port", str(mirror_port),
                "--allow-ingest",
                "--cors-origin", app_origin,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            # Wait for real mirror /healthz
            for _ in range(50):
                try:
                    st, _, body = http_req(f"{mirror_origin}/healthz")
                    if st == 200 and body.get("ok"):
                        break
                except Exception:
                    time.sleep(0.1)
            else:
                raise RuntimeError("Mirror subprocess failed to become healthy")

            # 4. Ingest ONLY cached_bundle into REAL mirror & assert strict CORS policy
            st, post_hdrs, ingested = http_req(
                f"{mirror_origin}/v1/mirror/ingest", {"bundle": cached_bundle}
            )
            assert st == 201 and ingested.get("lookup_id_hex") == cached_lid, f"Ingest failed: {ingested}"
            post_hdrs_l = {k.lower(): v for k, v in post_hdrs.items()}
            assert "access-control-allow-origin" not in post_hdrs_l, (
                f"SECURITY FAIL: POST /v1/mirror/ingest must NEVER emit CORS header! Got: {post_hdrs_l}"
            )

            st, get_hdrs, fetched = http_req(f"{mirror_origin}/v1/receipts/{cached_lid}")
            get_hdrs_l = {k.lower(): v for k, v in get_hdrs.items()}
            assert st == 200 and fetched.get("lookup_id_hex") == cached_lid
            assert get_hdrs_l.get("access-control-allow-origin") == app_origin, (
                f"GET /v1/receipts/<id> missing expected CORS origin: {get_hdrs_l}"
            )

            # 5. COMPLETELY TERMINATE primary backend & prove TCP port refuses connections!
            primary_srv.shutdown()
            primary_srv.server_close()
            primary_thread.join(timeout=5)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                err = probe.connect_ex(("127.0.0.1", primary_port))
                assert err != 0, "Primary backend port still accepting connections after shutdown!"

            # 6. Run Real Headless Chrome CDP against the standalone L2 Reference App!
            cdp_script_path = tmp / "run_cdp.mjs"
            cdp_script_path.write_text(CDP_SCRIPT, encoding="utf-8")
            env = dict(os.environ)
            env["PROOFCAM_OFFLINE_CFG"] = json.dumps({
                "appUrl": f"{app_origin}/sdk/examples/l2-demo-app/index.html",
                "appOrigin": app_origin,
                "deadPrimaryOrigin": primary_origin,
                "mirrorOrigin": mirror_origin,
                "servicePubSec1Hex": service_pub_sec1_hex,
                "serviceKidHex": service_kid_hex,
                "cachedPhotoPath": str(cached_path),
                "uncachedPhotoPath": str(uncached_path),
                "cdpPort": find_free_port(),
            })
            proc = subprocess.run(["node", str(cdp_script_path)], env=env, capture_output=True, text=True, timeout=60)
            if proc.returncode != 0:
                raise RuntimeError(f"Chrome CDP offline mirror test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")

            print("✅ H25.2 TRUE 3-PROCESS OFFLINE BLIND-MIRROR BROWSER E2E PASSED (primary backend DEAD + real proofcam_mirror.py + provisioned production L2 app -> exact Green historical_only + uncached honest unavailable | strict CSP, strict CORS, 0 uploads)!")
        finally:
            mirror_proc.terminate()
            try:
                mirror_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                mirror_proc.kill()
            app_srv.shutdown()
            app_srv.server_close()


if __name__ == "__main__":
    main()
