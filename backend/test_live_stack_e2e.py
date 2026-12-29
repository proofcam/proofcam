#!/usr/bin/env python3
"""
ProofCam Live Full-Stack Integration Test (`backend/test_live_stack_e2e.py`).

Proves the complete creator-to-fan flow with ZERO demo fixtures:
  Fresh SQLite Backend (:7343)
    -> HTTP Creator Provision + Device Enroll + Challenge + TileWM v2.1 Receipt Registration
    -> Live Verifier Server (:7342, --backend-url http://127.0.0.1:7343 --no-demo-fixtures)
    -> Share link `/r/<lookup_id>#s=<secret>` opened in REAL headless Chrome (CDP)
    -> Exact JPEG -> Green ("Exact file verified", @LiveFounderTest)
    -> Instagram derivative -> Blue ("Strong visual match", @LiveFounderTest)
    -> 0 external origins, 0 uploaded bytes, 0 CSP/JS errors!
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric import ec
from PIL import Image

from backend.server import ProofCamStore, make_handler
from benchmarks.corpus.generate_corpus import generate_corpus
from benchmarks.matching.multiscale_v2 import compute_crop_refs_v1, compute_multiscale_v2
from benchmarks.transforms.pipeline import TRANSFORMS
from benchmarks.watermark.tile_sync_wm import embed_tile_watermark
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
    pubkey_to_sec1,
)
from verifier.server import make_verifier_handler


def http_json(url: str, payload: dict | None = None, bearer: str | None = None) -> dict:
    headers = {"Accept": "application/json"}
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    service_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
    service_kid = bytes.fromhex("55555555666677778888999999999999")
    admin_tok = "live-e2e-admin-secret"

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        store = ProofCamStore(td_path / "live.sqlite", service_priv, service_kid, admin_token=admin_tok, is_dev=True)

        backend_srv = ThreadingHTTPServer(("127.0.0.1", 7343), make_handler(store))
        verifier_srv = ThreadingHTTPServer(
            ("127.0.0.1", 7342),
            make_verifier_handler(backend_url="http://127.0.0.1:7343", allow_demo_fixtures=False),
        )
        t_back = threading.Thread(target=backend_srv.serve_forever, daemon=True)
        t_ver = threading.Thread(target=verifier_srv.serve_forever, daemon=True)
        t_back.start()
        t_ver.start()

        try:
            # 1. Provision creator & enroll fresh device over live HTTP
            creator_id = os.urandom(16)
            http_json(
                "http://127.0.0.1:7343/v1/creators/provision",
                {
                    "creator_id_hex": creator_id.hex(),
                    "verified_handle": "@LiveFounderTest",
                    "display_name": "Live Founder Test",
                    "official_links": ["https://founder.example/official"],
                },
                bearer=admin_tok,
            )
            dev_priv = ec.generate_private_key(ec.SECP256R1())
            dev_kid = os.urandom(16)
            http_json(
                "http://127.0.0.1:7343/v1/devices/enroll",
                {
                    "creator_id_hex": creator_id.hex(),
                    "device_key_id_hex": dev_kid.hex(),
                    "device_pubkey_sec1_hex": pubkey_to_sec1(dev_priv.public_key()).hex(),
                },
                bearer=admin_tok,
            )

            # 2. Capture -> TileWM v2.1 -> JPEG -> decode -> descriptor + integer crop_refs -> register!
            scenes = dict(generate_corpus(width=900, height=1200)["positives"])
            base_img = scenes["daylight_horizon"]
            secret = os.urandom(16)
            lookup_id, enc_key = derive_capability_keys(secret)

            marked = embed_tile_watermark(base_img, secret)
            export_path = td_path / "founder_export.jpg"
            buf = io.BytesIO()
            marked.save(buf, format="JPEG", quality=95, subsampling=2)
            export_bytes = buf.getvalue()
            export_path.write_bytes(export_bytes)

            decoded = Image.open(io.BytesIO(export_bytes)).convert("RGB")
            ig_path = td_path / "founder_instagram.jpg"
            TRANSFORMS["sim_instagram"][1](decoded).save(ig_path, format="JPEG", quality=85)

            ch_resp = http_json("http://127.0.0.1:7343/v1/challenges", {})
            ch_bytes = bytes.fromhex(ch_resp["challenge_id_hex"])

            priv_ev = {
                "media_type": "image/jpeg",
                "final_sha256": hashlib.sha256(export_bytes).digest(),
                "source_capture_sha256": hashlib.sha256(base_img.tobytes()).digest(),
                "width": decoded.width,
                "height": decoded.height,
                "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": compute_multiscale_v2(decoded).to_bytes()},
                "crop_refs": compute_crop_refs_v1(decoded),
            }
            nonce, ct = encrypt_private_evidence(priv_ev, enc_key, lookup_id, creator_id, dev_kid)
            receipt_map = {
                "v": 1,
                "lookup_id": lookup_id,
                "creator_id": creator_id,
                "device_key_id": dev_kid,
                "visibility": "private",
                "capture": {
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
                "freshness": {"challenge_id": ch_bytes, "captured_at_claimed": "2026-12-27T04:15:00Z"},
                "evidence": {"mode": "encrypted_v1", "nonce": nonce, "ciphertext": ct},
            }
            receipt_cose = cose_sign1_es256(cbor_canonical(receipt_map), dev_priv, dev_kid)

            reg1 = http_json("http://127.0.0.1:7343/v1/receipts", {"receipt_cose_hex": receipt_cose.hex()})
            reg2 = http_json("http://127.0.0.1:7343/v1/receipts", {"receipt_cose_hex": receipt_cose.hex()})
            assert reg1["idempotent_replay"] is False and reg2["idempotent_replay"] is True
            assert reg1["attestation_environment"] == reg2["attestation_environment"] == "development_simulation"

            # 3. Verify share link `/r/<lookup_id>#s=<secret>` in REAL headless Chrome against live verifier!
            sec_b64 = base64.urlsafe_b64encode(secret).rstrip(b"=").decode("ascii")
            share_url = f"http://127.0.0.1:7342/r/{lookup_id.hex()}#s={sec_b64}"

            node_script = f"""
            import {{ spawn }} from "node:child_process";
            import fs from "node:fs";
            import os from "node:os";
            import path from "node:path";
            const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
            const tmpProfile = fs.mkdtempSync(path.join(os.tmpdir(), "proofcam-live-cdp-"));
            const chrome = spawn("/usr/bin/google-chrome-stable", [
              "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
              "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
              "--remote-debugging-port=9347", `--user-data-dir=${{tmpProfile}}`, "about:blank"
            ], {{ stdio: ["ignore", "ignore", "pipe"] }});
            let chromeErr = "";
            chrome.stderr.on("data", (d) => {{ chromeErr += String(d).slice(0, 1024); }});
            try {{
              let wsUrl = null;
              for (let i = 0; i < 150; i++) {{
                try {{
                  const res = await fetch("http://127.0.0.1:9347/json/list");
                  if (res.ok) {{
                    const p = (await res.json()).find((x) => x.type === "page" && x.webSocketDebuggerUrl);
                    if (p) {{ wsUrl = p.webSocketDebuggerUrl; break; }}
                  }}
                }} catch {{}}
                await sleep(200);
              }}
              if (!wsUrl) throw new Error("Chrome DevTools failed to start on 9347: " + chromeErr.slice(0, 400));
              const ws = new WebSocket(wsUrl);
              await new Promise((res, rej) => {{ ws.addEventListener("open", res); ws.addEventListener("error", rej); }});
              let id = 0; const pending = new Map(); const reqs = []; const errs = [];
              ws.addEventListener("message", (ev) => {{
                const m = JSON.parse(String(ev.data));
                if (m.id && pending.has(m.id)) {{ const p = pending.get(m.id); pending.delete(m.id); m.error ? p.rej(m.error) : p.res(m.result); }}
                else if (m.method === "Network.requestWillBeSent") reqs.push(m.params.request);
                else if (m.method === "Runtime.exceptionThrown") errs.push(m.params);
              }});
              const send = (method, params = {{}}) => new Promise((res, rej) => {{ const cid = ++id; pending.set(cid, {{ res, rej }}); ws.send(JSON.stringify({{ id: cid, method, params }})); }});
              await send("Network.enable"); await send("Page.enable"); await send("DOM.enable"); await send("Runtime.enable");
              await send("Page.navigate", {{ url: {json.dumps(share_url)} }});
              let ready = false;
              for (let i = 0; i < 120; i++) {{
                const r = await send("Runtime.evaluate", {{ returnByValue: true, expression: "Boolean(globalThis.__proofcamReady)" }});
                if (r.result?.value === true) {{ ready = true; break; }}
                await sleep(50);
              }}
              if (!ready) throw new Error("Verifier page failed to initialize __proofcamReady");

              for (const [fpath, wantTitle] of [[{json.dumps(str(export_path))}, "Exact file verified"], [{json.dumps(str(ig_path))}, "Strong visual match"]]) {{
                await send("Runtime.evaluate", {{ expression: "document.getElementById('fileInput').value=''; document.getElementById('resultCard').classList.add('hidden');" }});
                const doc = await send("DOM.getDocument", {{ depth: -1 }});
                const inp = await send("DOM.querySelector", {{ nodeId: doc.root.nodeId, selector: "#fileInput" }});
                await send("DOM.setFileInputFiles", {{ nodeId: inp.nodeId, files: [fpath] }});
                let out = null;
                for (let i = 0; i < 300; i++) {{
                  await sleep(50);
                  const r = await send("Runtime.evaluate", {{ returnByValue: true, expression: `(() => {{ const c = document.getElementById('resultCard'); if (!c || c.classList.contains('hidden')) return null; return {{ title: document.getElementById('badgeTitle').textContent, handle: document.getElementById('creatorHandle').textContent }}; }})()` }});
                  if (r.result?.value) {{ out = r.result.value; break; }}
                }}
                if (!out || out.title !== wantTitle || !out.handle.includes("@LiveFounderTest")) {{
                  const st = await send("Runtime.evaluate", {{ returnByValue: true, expression: "document.getElementById('statusBar')?.textContent || ''" }});
                  throw new Error("Live CDP mismatch for " + fpath + ": out=" + JSON.stringify(out) + " status=" + JSON.stringify(st.result?.value) + " errs=" + JSON.stringify(errs));
                }}
              }}
              for (const r of reqs) {{
                if (r.url.startsWith("blob:") || r.url.startsWith("data:")) continue;
                if (new URL(r.url).origin !== "http://127.0.0.1:7342" || r.method !== "GET" || r.hasPostData) {{
                  throw new Error("Privacy violation: " + r.method + " " + r.url);
                }}
              }}
              if (errs.length) throw new Error("Runtime exceptions: " + JSON.stringify(errs));
              console.log("LIVE_FULL_STACK_CDP_OK:reqs=" + reqs.length);
              ws.close();
            }} finally {{
              chrome.kill("SIGKILL");
              try {{ fs.rmSync(tmpProfile, {{ recursive: true, force: true, maxRetries: 5, retryDelay: 50 }}); }} catch {{}}
            }}
            """
            proc = subprocess.run(["node", "--input-type=module", "-e", node_script], capture_output=True, text=True, timeout=60)
            if proc.returncode != 0:
                raise RuntimeError(proc.stderr or proc.stdout)
            print(f"✅ LIVE BACKEND -> LIVE VERIFIER (/r/<id>#s=...) -> REAL CHROME CDP PASSED ({proc.stdout.strip()})!")
        finally:
            backend_srv.shutdown()
            verifier_srv.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
