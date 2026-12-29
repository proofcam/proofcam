#!/usr/bin/env python3
"""
ProofCam Sprint H5 — Cross-Platform Apple iOS Simulator -> Linux Chrome Interoperability Verifier!

Ingests the 4 synthetic Publishing Set exports ACTUALLY RENDERED by Apple Core Image + Swift
`ProofCamTileWatermarkV2` + `UIImage.jpegData(0.95)` + Apple CryptoKit COSE inside the iOS
Simulator on `macos-15-arm64`, and verifies ALL 4 end-to-end on Linux in:
  1. Python reference `decode_tile_watermark` + COSE/HKDF/AES-GCM verification
  2. REAL Headless Chrome (`verifier/app.js` + zero-copy `worker.js` + WebCrypto `verifyAnchoredBundle`)
     for BOTH exact Swift JPEGs (Green!) AND Instagram-recompressed derivatives (Blue!) with 0 uploads!
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives.asymmetric import ec
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from benchmarks.watermark.tile_sync_wm import decode_tile_watermark
from protocol.crypto_ref import cose_verify1_es256, decrypt_private_evidence, derive_capability_keys
from protocol.portable_bundle_v1 import MAX_OUTER_JSON_BYTES, decode_portable_bundle
from verifier.server import make_verifier_handler

# Pinned development fixture root public key matching SyntheticDevServiceRoot & verifier/trust.js
DEV_ROOT_KID_HEX = "55555555666677778888999999999999"
DEV_ROOT_PUB_SEC1 = bytes.fromhex(
    "04e45054eb5b1abd976650f7f395bf51d0d8dd193e0174e7a14a1c8c127fbdf2"
    "dbaefe3293b0445f3f92bf8e108202e009415c899499620c71b7f6df9021132c9c"
)
EXPECTED_PRESETS = {"original", "portrait_4x5", "square_1x1", "story_9x16"}


def _safe_child_path(base_dir: Path, filename: str) -> Path:
    if not filename or "/" in filename or "\\" in filename or filename in (".", ".."):
        raise RuntimeError(f"Unsafe interop filename: {filename!r}")
    resolved = (base_dir / filename).resolve()
    if resolved.parent != base_dir.resolve() or not resolved.is_file():
        raise RuntimeError(f"Interop file missing or outside directory: {filename!r}")
    return resolved


def _verify_passport_chain_python(passport_bytes: bytes, secret: bytes, expected_jpeg_bytes: bytes, expected_core_id_hex: str) -> None:
    if len(passport_bytes) > MAX_OUTER_JSON_BYTES:
        raise RuntimeError("Swift Passport exceeds 512 KiB outer JSON bound")
    p_dec = decode_portable_bundle(passport_bytes, secret=secret, expected_purpose="portable")
    assert p_dec["core_id"].hex() == expected_core_id_hex, "Swift Passport core_id mismatch in Python"
    assert p_dec["padded_payload_bytes"] == 8192, f"Unexpected Swift Passport bucket size: {p_dec['padded_payload_bytes']}"

    svc_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), DEV_ROOT_PUB_SEC1)
    # 1. Verify CreatorBindingV1 under pinned dev root
    b_raw, b_kid = cose_verify1_es256(p_dec["creator_binding_cose"], svc_pub)
    assert b_kid.hex() == DEV_ROOT_KID_HEX
    binding = cbor2.loads(b_raw)
    assert binding["v"] == 1 and binding["verified_handle"] == "@SwiftSimCreator"
    # 2. Verify AcceptanceV1 under pinned dev root + bind receipt digest & binding_id
    a_raw, a_kid = cose_verify1_es256(p_dec["acceptance_cose"], svc_pub)
    assert a_kid.hex() == DEV_ROOT_KID_HEX
    acceptance = cbor2.loads(a_raw)
    assert acceptance["v"] == 1 and acceptance["attestation_verified"] is True
    assert acceptance["creator_binding_id"] == binding["binding_id"]
    assert acceptance["receipt_cose_sha256"] == hashlib.sha256(p_dec["receipt_cose"]).digest()
    # 3. Verify ReceiptV1 under device pubkey extracted from CreatorBindingV1
    dev_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), binding["device_pubkey_sec1"])
    r_raw, r_kid = cose_verify1_es256(p_dec["receipt_cose"], dev_pub)
    receipt = cbor2.loads(r_raw)
    lookup_id, enc_key = derive_capability_keys(secret)
    assert receipt["v"] == 1 and receipt["lookup_id"] == lookup_id
    assert r_kid == binding["device_key_id"] == receipt["device_key_id"]
    assert receipt["creator_id"] == binding["creator_id"]
    # 4. Decrypt private evidence & match final_sha256 against actual Swift-rendered JPEG!
    ev = decrypt_private_evidence(
        receipt["evidence"]["nonce"],
        receipt["evidence"]["ciphertext"],
        enc_key,
        lookup_id,
        binding["creator_id"],
        r_kid,
    )
    actual_jpeg_sha = hashlib.sha256(expected_jpeg_bytes).digest()
    assert ev["final_sha256"] == actual_jpeg_sha, "Decrypted Swift Passport final_sha256 != actual Swift JPEG SHA-256"


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: verify_swift_interop_bundle.py <interop_dir>")
        return 2
    interop_dir = Path(sys.argv[1]).resolve()
    bundle = json.loads((interop_dir / "swift_interop_bundle.json").read_text(encoding="utf-8"))
    exports = bundle["exports"]
    assert len(exports) == 4, f"Expected 4 Swift exports, got {len(exports)}"
    actual_presets = {item["preset_id"] for item in exports}
    if actual_presets != EXPECTED_PRESETS:
        raise RuntimeError(f"Unexpected Swift export set: {actual_presets} != {EXPECTED_PRESETS}")
    passport_files = [item.get("passport_file") for item in exports]
    if any(not p for p in passport_files) or len(set(passport_files)) != 4:
        raise RuntimeError(f"Expected 4 distinct mandatory Passport files, got {passport_files}")
    lookup_ids = [item.get("lookup_id_hex") for item in exports]
    if any(not lid for lid in lookup_ids) or len(set(lookup_ids)) != 4:
        raise RuntimeError("Expected 4 distinct lookup_id_hex values across Swift exports")
    for item in exports:
        if not item.get("core_id_hex"):
            raise RuntimeError(f"Missing mandatory core_id_hex for {item['preset_id']}")

    # 1. Python TileWM v2.1 + FULL authenticated COSE/Passport chain on all 4 real Swift-rendered JPEGs + IG recompression
    ig_paths: dict[str, Path] = {}
    bundles_by_lookup: dict[str, dict] = {}
    with tempfile.TemporaryDirectory() as td:
        for item in exports:
            jpg_path = _safe_child_path(interop_dir, item["jpeg_file"])
            passport_path = _safe_child_path(interop_dir, item["passport_file"])
            jpg_bytes = jpg_path.read_bytes()
            img = Image.open(jpg_path).convert("RGB")
            ex_payload, ex_ok, ex_z, _ = decode_tile_watermark(img)
            assert ex_ok, f"Python failed to decode Swift TileWM v2.1 on exact {item['preset_id']}: Z={ex_z}"
            assert ex_payload.hex() == item["secret_hex"], (
                f"Swift->Python payload mismatch on {item['preset_id']}"
            )

            # Simulate realistic Instagram Feed/Stories recompression (width <= 1080, Q75 4:2:0 JPEG)
            scale = min(1.0, 1080.0 / img.width)
            ig_img = img.resize((max(1, int(round(img.width * scale))), max(1, int(round(img.height * scale)))), Image.Resampling.LANCZOS)
            ig_path = Path(td) / f"{item['preset_id']}_ig.jpg"
            ig_img.save(ig_path, format="JPEG", quality=75, subsampling=2)
            ig_paths[item["preset_id"]] = ig_path

            ig_payload, ig_ok, ig_z, _ = decode_tile_watermark(Image.open(ig_path).convert("RGB"))
            assert ig_ok and ig_payload.hex() == item["secret_hex"], (
                f"Swift->Python TileWM v2.1 failed after IG recompression on {item['preset_id']}: Z={ig_z}"
            )
            bundles_by_lookup[item["lookup_id_hex"]] = {
                "lookup_id_hex": item["lookup_id_hex"],
                "receipt_cose_hex": item["receipt_cose_hex"],
                "acceptance_cose_hex": item["acceptance_cose_hex"],
                "creator_binding_cose_hex": item["creator_binding_cose_hex"],
            }
            # Mandatory H29.2.7: Authenticate FULL Python COSE chain + decrypted JPEG digest on Swift-exported Passport!
            _verify_passport_chain_python(
                passport_path.read_bytes(),
                bytes.fromhex(item["secret_hex"]),
                jpg_bytes,
                item["core_id_hex"],
            )
            print(f"   ✓ Python authenticated Swift Passport + TileWM v2.1 {item['preset_id']} ({img.width}x{img.height}): exact Z={ex_z:.1f}σ | IG Z={ig_z:.1f}σ")

        # 2. Spin up mock backend serving the Swift-signed receipts + real verifier server -> REAL Headless Chrome CDP!
        class MockSwiftBackend(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/v1/receipts/"):
                    lid = self.path[len("/v1/receipts/"):].strip("/").lower()
                    b = bundles_by_lookup.get(lid)
                    if b:
                        body = json.dumps(b).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                self.send_response(404)
                self.end_headers()

        be_srv = ThreadingHTTPServer(("127.0.0.1", 7363), MockSwiftBackend)
        ver_srv = ThreadingHTTPServer(("127.0.0.1", 7362), make_verifier_handler("http://127.0.0.1:7363", allow_demo_fixtures=False))
        threading.Thread(target=be_srv.serve_forever, daemon=True).start()
        threading.Thread(target=ver_srv.serve_forever, daemon=True).start()

        try:
            cases = []
            for item in exports:
                cases.append([str(interop_dir / item["jpeg_file"]), "Exact file verified", f"swift-{item['preset_id']}-exact"])
                cases.append([str(ig_paths[item["preset_id"]]), "Strong visual match", f"swift-{item['preset_id']}-ig"])

            node_script = f"""
            import {{ spawn }} from "node:child_process";
            import fs from "node:fs";
            import os from "node:os";
            import path from "node:path";
            const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
            const tmpProfile = fs.mkdtempSync(path.join(os.tmpdir(), "proofcam-swift-cdp-"));
            const chrome = spawn("/usr/bin/google-chrome-stable", [
              "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
              "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
              "--remote-debugging-port=9367", `--user-data-dir=${{tmpProfile}}`, "about:blank"
            ], {{ stdio: "ignore" }});
            try {{
              let wsUrl = null;
              for (let i = 0; i < 200; i++) {{
                try {{
                  const res = await fetch("http://127.0.0.1:9367/json/list");
                  if (res.ok) {{
                    const p = (await res.json()).find((x) => x.type === "page" && x.webSocketDebuggerUrl);
                    if (p) {{ wsUrl = p.webSocketDebuggerUrl; break; }}
                  }}
                }} catch {{}}
                await sleep(150);
              }}
              if (!wsUrl) throw new Error("Timed out after 30s waiting for Chrome CDP target on port 9367");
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
              await send("Page.navigate", {{ url: "http://127.0.0.1:7362/" }});
              let ready = false;
              for (let i = 0; i < 120; i++) {{
                const r = await send("Runtime.evaluate", {{ returnByValue: true, expression: "Boolean(globalThis.__proofcamReady)" }});
                if (r.result?.value === true) {{ ready = true; break; }}
                await sleep(50);
              }}
              if (!ready) throw new Error("Verifier page failed to initialize __proofcamReady");
              // Confirm --no-demo-fixtures stripped sample buttons from staging HTML!
              const demoBtns = await send("Runtime.evaluate", {{ returnByValue: true, expression: "document.querySelectorAll('[data-sample]').length" }});
              if (demoBtns.result?.value !== 0) throw new Error("Staging HTML still exposed demo fixture buttons: " + demoBtns.result?.value);

              const cases = {json.dumps(cases)};
              for (const [fpath, wantTitle, label] of cases) {{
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
                if (!out || out.title !== wantTitle || !out.handle.includes("@SwiftSimCreator")) {{
                  const st = await send("Runtime.evaluate", {{ returnByValue: true, expression: "document.getElementById('statusBar')?.textContent || ''" }});
                  throw new Error("Swift->Chrome mismatch on " + label + ": out=" + JSON.stringify(out) + " status=" + JSON.stringify(st.result?.value));
                }}
                console.log("   ✓ Chrome JS verified " + label + " -> " + out.title + " (" + out.handle + ")");
              }}
              for (const r of reqs) {{
                if (r.url.startsWith("blob:") || r.url.startsWith("data:")) continue;
                if (new URL(r.url).origin !== "http://127.0.0.1:7362" || r.method !== "GET" || r.hasPostData) {{
                  throw new Error("Privacy violation: " + r.method + " " + r.url);
                }}
              }}
              if (errs.length) throw new Error("Chrome runtime errors: " + JSON.stringify(errs));
              ws.close();
            }} finally {{
              chrome.kill("SIGKILL");
              try {{ fs.rmSync(tmpProfile, {{ recursive: true, force: true, maxRetries: 5, retryDelay: 50 }}); }} catch {{}}
            }}
            """
            proc = subprocess.run(["node", "--input-type=module", "-e", node_script], capture_output=True, text=True, timeout=120)
            if proc.returncode != 0:
                raise RuntimeError(proc.stderr or proc.stdout)
            print(proc.stdout.strip())

            # Mandatory H29.2.7: Verify ALL 4 Swift-exported Passports OFFLINE in WebCrypto (0 network calls)!
            passport_items = [
                {
                    "preset_id": it["preset_id"],
                    "passport_path": str(_safe_child_path(interop_dir, it["passport_file"])),
                    "jpeg_path": str(_safe_child_path(interop_dir, it["jpeg_file"])),
                    "secret_hex": it["secret_hex"],
                    "core_id_hex": it["core_id_hex"],
                }
                for it in exports
            ]
            assert len(passport_items) == 4, "Expected exactly 4 Swift Passports for WebCrypto verification"
            wc_script = f"""
            import assert from "node:assert/strict";
            import fs from "node:fs";
            import {{ bytesToHex, hexToBytes, sha256, verifyAnchoredBundle }} from "./verifier/cbor_cose.js";
            import {{ decodePortableBundle }} from "./verifier/portable_bundle.js";
            const items = {json.dumps(passport_items)};
            let verifiedCount = 0;
            for (const it of items) {{
              const raw = fs.readFileSync(it.passport_path, "utf8");
              const jpegBytes = new Uint8Array(fs.readFileSync(it.jpeg_path));
              const secret = hexToBytes(it.secret_hex);
              const dec = await decodePortableBundle(raw, {{ secretBytes: secret, expectedPurpose: "portable" }});
              assert.equal(bytesToHex(dec.coreId), it.core_id_hex, "WebCrypto coreId mismatch for Swift Passport " + it.preset_id);
              assert.equal(dec.paddedPayloadBytes, 8192);
              const anchored = await verifyAnchoredBundle({{
                secretBytes: secret,
                receiptCose: dec.receiptCose,
                acceptanceCose: dec.acceptanceCose,
                creatorBindingCose: dec.creatorBindingCose,
              }});
              assert.equal(anchored.verifiedCreator.handle, "@SwiftSimCreator");
              const actualSha = await sha256(jpegBytes);
              assert.equal(bytesToHex(anchored.evidence.get("final_sha256")), bytesToHex(actualSha), "WebCrypto JPEG digest mismatch for " + it.preset_id);
              verifiedCount += 1;
              console.log("   ✓ WebCrypto offline authenticated Swift Passport " + it.preset_id + " -> @SwiftSimCreator (coreId=" + it.core_id_hex.slice(0, 12) + "…)");
            }}
            assert.equal(verifiedCount, 4, "Must authenticate all 4 Swift Passports in WebCrypto");
            """
            wc_proc = subprocess.run(["node", "--input-type=module", "-e", wc_script], cwd=ROOT, capture_output=True, text=True, timeout=60)
            if wc_proc.returncode != 0:
                raise RuntimeError(wc_proc.stderr or wc_proc.stdout)
            print(wc_proc.stdout.strip())

            print("   Swift → Python authenticated Passport    4/4")
            print("   Swift → WebCrypto authenticated Passport 4/4")
            print("   Swift → Chrome exact JPEG                4/4")
            print("   Swift → Chrome social derivative         4/4")
            print("✅ CROSS-PLATFORM APPLE IOS SIMULATOR -> LINUX CHROME + MANDATORY BIDIRECTIONAL PASSPORT INTEROP PASSED (0 UPLOADS)!")
        finally:
            be_srv.shutdown()
            ver_srv.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
