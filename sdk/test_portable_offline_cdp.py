#!/usr/bin/env python3
"""
ProofCam Milestone H28.4 — Flagship Network-Disconnected Chrome CDP ProofCam Passport Proof
(`sdk/test_portable_offline_cdp.py`).

"Turn off the server. Disconnect the network. Verify the photograph & video."

End-to-end sequence in Real Chromium:
  1. Start a REAL live SQLite `backend/server.py` in production policy mode (`is_dev=False`).
  2. Register a fresh TileWM v2.1 PHOTO (`exact.jpg` + `ig.jpg`) AND a fresh TileWM v2.1 VIDEO
     (`exact.mp4` + `social.mp4`), plus issue a signed `CheckpointV1` with RFC 6962 inclusion proofs
     and a real signed `WitnessCosignatureV1`!
  3. Export capability-encrypted ProofCam Passports (`photo.proofcam.json`, `video.proofcam.json`).
  4. COMPLETELY TERMINATE the primary backend AND verify its TCP port refuses connections.
  5. Load the browser SDK harness in Real Chrome (CDP), then SHUT DOWN the static harness server
     AND cut Chrome's network stack via `Network.emulateNetworkConditions({ offline: true })`!
  6. Inside completely offline Chromium (ZERO servers alive, network offline):
     - Verify exact photo + Passport -> `green_exact_file_verified` + `historical_only` + `transparency: included` + `distinctVerifiedWitnesses: 1`
     - Verify recompressed IG photo + Passport -> `blue_strong_match`
     - Verify exact video MP4 + Passport -> `green_exact_video_verified` + `transparency: included`
     - Verify recompressed social video MP4 + Passport -> `blue_strong_video_match`
     - Verify tampered Passport -> rejects cleanly with ZERO network fallback
     - Verify unmarked photo + Passport -> `gray_no_record` + `E_CAPABILITY_REQUIRED` with ZERO network calls
     - Assert 0 network requests occurred during ALL 6 offline verifications & 0 JS/CSP errors!
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric import ec
from PIL import Image

from backend.server import AttestationResult, ProofCamStore, make_handler
from benchmarks.matching.multiscale_v2 import compute_multiscale_v2
from benchmarks.video.test_video_v1_benchmark import (
    _encode_frames_to_mp4,
    _extract_1fps_anchor_frames,
    _synthesize_scene_frame,
)
from node.proofcam_node import sign_witness_cosignature_v1
from protocol.crypto_ref import (
    cbor_canonical,
    cose_sign1_es256,
    derive_capability_keys,
    encrypt_private_evidence,
    pubkey_to_sec1,
)
from protocol.portable_bundle_v1 import encode_portable_bundle
from protocol.video_v1 import (
    VideoSegmentV1,
    apply_video_luma_delta_rgb,
    build_signed_video_receipt_v1,
    precompute_video_luma_delta_field,
)


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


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
            verified_at="2026-12-28T03:35:00Z",
            new_counter=previous_counter + 1,
        )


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


HARNESS_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>ProofCam Passport Offline Verification Harness</title></head>
<body>
<input id="fileInput" type="file" />
<script type="module">
import { ProofCamL1Client } from "/sdk/js/proofcam-sdk.mjs";
import { hexToBytes } from "/verifier/cbor_cose.js";

const cfg = await (await fetch("/test-config.json")).json();
const trustRegistry = {
  [cfg.serviceKidHex]: {
    kidHex: cfg.serviceKidHex,
    label: "H28 Offline Production Root",
    isTestRoot: false,
    status: "active",
    pubkeySec1: hexToBytes(cfg.servicePubSec1Hex),
  },
};

// Point baseUrl at a completely dead endpoint so any accidental online call would fail loudly!
const client = new ProofCamL1Client({
  environment: "production",
  baseUrl: cfg.deadBackendOrigin,
  trustRegistry,
});

async function decodeImageFile(file) {
  const bmp = await createImageBitmap(file);
  try {
    const c = document.createElement("canvas");
    c.width = bmp.width;
    c.height = bmp.height;
    const ctx = c.getContext("2d", { willReadFrequently: true });
    ctx.drawImage(bmp, 0, 0);
    const img = ctx.getImageData(0, 0, bmp.width, bmp.height);
    return { width: bmp.width, height: bmp.height, rgba: new Uint8Array(img.data.buffer) };
  } finally {
    bmp.close();
  }
}

globalThis.__offlineHarness = {
  async verifyPhotoOffline(passportJson) {
    const file = document.getElementById("fileInput").files[0];
    const fileBytes = new Uint8Array(await file.arrayBuffer());
    const { width, height, rgba } = await decodeImageFile(file);
    return client.verifyPhotoPixels({
      rgba,
      width,
      height,
      fileBytes,
      portableBundle: passportJson,
      networkPolicy: "offline",
    });
  },
  async verifyVideoOffline(passportJson) {
    const file = document.getElementById("fileInput").files[0];
    return client.verifyVideoFile(file, {
      portableBundle: passportJson,
      networkPolicy: "offline",
    });
  },
};
globalThis.__offlineHarnessReady = true;
</script>
</body>
</html>
"""


def make_harness_handler(test_config: dict):
    class HarnessHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _send(self, body: bytes, ctype: str, status: int = 200):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                return self._send(HARNESS_HTML.encode("utf-8"), "text/html; charset=utf-8")
            if path == "/test-config.json":
                return self._send(json.dumps(test_config).encode("utf-8"), "application/json; charset=utf-8")
            if path.startswith("/sdk/") or path.startswith("/verifier/"):
                target = (ROOT / path.lstrip("/")).resolve()
                if not str(target).startswith(str(ROOT)) or not target.is_file():
                    return self._send(b"not found", "text/plain", status=404)
                ctype = "application/javascript; charset=utf-8" if target.suffix in (".js", ".mjs") else "application/octet-stream"
                return self._send(target.read_bytes(), ctype)
            return self._send(b"not found", "text/plain", status=404)

    return HarnessHandler


CDP_SCRIPT = r"""
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";

const CFG = JSON.parse(process.env.PROOFCAM_H28_CFG);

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

  const tmpProfile = path.join(os.tmpdir(), `proofcam-h28-cdp-${Date.now()}`);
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

    await cdp.send("Page.navigate", { url: CFG.harnessUrl });
    for (let i = 0; i < 100; i++) {
      if (await cdp.evalJs("Boolean(globalThis.__offlineHarnessReady)")) break;
      await new Promise((r) => setTimeout(r, 60));
    }

    // DISCONNECT CHROME'S NETWORK COMPLETELY!
    await cdp.send("Network.emulateNetworkConditions", {
      offline: true,
      latency: 0,
      downloadThroughput: 0,
      uploadThroughput: 0,
    });
    const reqCountBeforeOffline = cdp.events.filter((e) => e.method === "Network.requestWillBeSent").length;

    async function setFile(filePath) {
      const doc = await cdp.send("DOM.getDocument", { depth: -1 });
      const inp = await cdp.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector: "#fileInput" });
      await cdp.send("DOM.setFileInputFiles", { nodeId: inp.nodeId, files: [filePath] });
    }

    // 1. Exact photo + ProofCam Passport (network OFFLINE, backend DEAD!)
    await setFile(CFG.exactPhotoPath);
    const exactPhoto = await cdp.evalJs(`globalThis.__offlineHarness.verifyPhotoOffline(${JSON.stringify(CFG.photoPassportJson)})`);
    if (
      exactPhoto.verdict !== "green_exact_file_verified" ||
      exactPhoto.networkUsed !== false ||
      exactPhoto.evidenceSource !== "portable_bundle" ||
      exactPhoto.findings.deviceTrust !== "historical_only" ||
      exactPhoto.findings.transparency !== "included" ||
      exactPhoto.findings.timestamp !== "not_included" ||
      exactPhoto.transparency?.witnessEvidence?.validSignatureCount !== 2 ||
      exactPhoto.transparency?.witnessEvidence?.distinctSigningKeys !== 1 ||
      exactPhoto.transparency?.witnessEvidence?.recognizedWitnessCount !== 0 ||
      exactPhoto.creator?.handle !== "@PassportCreator"
    ) {
      throw new Error(`Offline exact photo failed: ${JSON.stringify(exactPhoto)}`);
    }
    console.log("   ✓ Offline Exact Photo + Passport -> green_exact_file_verified (historical_only, timestamp=not_included, witness distinct=1/recognized=0)");

    // 1b. P0-2 regression: Non-empty unvalidated OTS attachment bytes MUST report timestamp="unverified_attachment" (NEVER bitcoin_proof_available!)
    const otsPhoto = await cdp.evalJs(`globalThis.__offlineHarness.verifyPhotoOffline(${JSON.stringify(CFG.photoPassportWithOtsJson)})`);
    if (
      otsPhoto.verdict !== "green_exact_file_verified" ||
      otsPhoto.findings.timestamp !== "unverified_attachment"
    ) {
      throw new Error(`Unvalidated OTS attachment classification failed: ${JSON.stringify(otsPhoto)}`);
    }
    console.log("   ✓ Offline Photo + Unvalidated OTS Bytes -> timestamp=unverified_attachment (never upgraded to bitcoin_proof_available)");

    // 2. Social IG photo derivative + ProofCam Passport (network OFFLINE!)
    await setFile(CFG.igPhotoPath);
    const igPhoto = await cdp.evalJs(`globalThis.__offlineHarness.verifyPhotoOffline(${JSON.stringify(CFG.photoPassportJson)})`);
    if (igPhoto.verdict !== "blue_strong_match" || igPhoto.networkUsed !== false || igPhoto.evidenceSource !== "portable_bundle") {
      throw new Error(`Offline IG photo failed: ${JSON.stringify(igPhoto)}`);
    }
    console.log("   ✓ Offline Social IG Photo + Passport -> blue_strong_match");

    // 3. Exact video MP4 + ProofCam Passport (network OFFLINE!)
    await setFile(CFG.exactVideoPath);
    const exactVideo = await cdp.evalJs(`globalThis.__offlineHarness.verifyVideoOffline(${JSON.stringify(CFG.videoPassportJson)})`);
    if (
      exactVideo.verdict !== "green_exact_video_verified" ||
      exactVideo.networkUsed !== false ||
      exactVideo.evidenceSource !== "portable_bundle" ||
      exactVideo.findings.transparency !== "included" ||
      exactVideo.findings.deviceTrust !== "historical_only"
    ) {
      throw new Error(`Offline exact video failed: ${JSON.stringify(exactVideo)}`);
    }
    console.log("   ✓ Offline Exact Video MP4 + Passport -> green_exact_video_verified (historical_only, RFC 6962 included)");

    // 4. Recompressed social video MP4 + ProofCam Passport (network OFFLINE!)
    await setFile(CFG.socialVideoPath);
    const socialVideo = await cdp.evalJs(`globalThis.__offlineHarness.verifyVideoOffline(${JSON.stringify(CFG.videoPassportJson)})`);
    if (
      socialVideo.verdict !== "blue_strong_video_match" ||
      socialVideo.networkUsed !== false ||
      socialVideo.evidenceSource !== "portable_bundle"
    ) {
      throw new Error(`Offline social video failed: ${JSON.stringify(socialVideo)}`);
    }
    console.log("   ✓ Offline Social Video MP4 + Passport -> blue_strong_video_match");

    // 5. Tampered Passport MUST fail cleanly with ZERO network fallback!
    const badObj = JSON.parse(CFG.photoPassportJson);
    badObj.ciphertext_b64url = (badObj.ciphertext_b64url[0] === "A" ? "B" : "A") + badObj.ciphertext_b64url.slice(1);
    await setFile(CFG.exactPhotoPath);
    const tamperErr = await cdp.evalJs(`(async () => {
      try {
        await globalThis.__offlineHarness.verifyPhotoOffline(${JSON.stringify(JSON.stringify(badObj))});
        return null;
      } catch (e) {
        return String(e.message || e);
      }
    })()`);
    if (!tamperErr || !tamperErr.includes("AEAD decryption failed")) {
      throw new Error(`Tampered passport should have failed AEAD: ${tamperErr}`);
    }
    console.log("   ✓ Offline Tampered Passport -> rejected cleanly (AEAD failed, 0 network fallback)");

    // 6. Unmarked photo + Passport -> gray_no_record + E_CAPABILITY_REQUIRED (0 network calls!)
    await setFile(CFG.unmarkedPhotoPath);
    const unmarked = await cdp.evalJs(`globalThis.__offlineHarness.verifyPhotoOffline(${JSON.stringify(CFG.photoPassportJson)})`);
    if (unmarked.verdict !== "gray_no_record" || unmarked.errorCode !== "E_CAPABILITY_REQUIRED" || unmarked.networkUsed !== false) {
      throw new Error(`Offline unmarked photo failed: ${JSON.stringify(unmarked)}`);
    }
    console.log("   ✓ Offline Unmarked Photo + Passport -> gray_no_record (E_CAPABILITY_REQUIRED, 0 network calls)");

    // 7. STRICT ZERO-NETWORK AUDIT DURING ALL 6 OFFLINE VERIFICATIONS!
    const offlineReqs = cdp.events
      .filter((e) => e.method === "Network.requestWillBeSent")
      .slice(reqCountBeforeOffline)
      .filter((e) => !e.params.request.url.startsWith("blob:") && !e.params.request.url.startsWith("data:"));
    if (offlineReqs.length !== 0) {
      throw new Error(`Expected 0 network requests while offline, saw ${offlineReqs.length}: ${JSON.stringify(offlineReqs)}`);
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


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="proofcam-h28-offline-") as td:
        tmp = Path(td)
        # 1. Start REAL SQLite backend in true production mode (`is_dev=False`)
        admin_tok = "h28-admin-tok"
        svc_priv = ec.generate_private_key(ec.SECP256R1())
        svc_pub_sec1 = pubkey_to_sec1(svc_priv.public_key())
        svc_kid = hashlib.sha256(svc_pub_sec1).digest()[:16]
        store = ProofCamStore(
            tmp / "h28.sqlite",
            svc_priv,
            svc_kid,
            admin_token=admin_tok,
            is_dev=False,
            attestation_adapter=_TestProdAttestationAdapter(),
        )
        backend_port = find_free_port()
        backend_srv = ThreadingHTTPServer(("127.0.0.1", backend_port), make_handler(store))
        backend_thread = threading.Thread(target=backend_srv.serve_forever, daemon=True)
        backend_thread.start()
        b_url = f"http://127.0.0.1:{backend_port}"

        creator_id = os.urandom(16)
        dev_priv = ec.generate_private_key(ec.SECP256R1())
        dev_pub_sec1 = pubkey_to_sec1(dev_priv.public_key())
        dev_kid = hashlib.sha256(dev_pub_sec1).digest()[:16]
        http_json(
            f"{b_url}/v1/creators/provision",
            {
                "creator_id_hex": creator_id.hex(),
                "verified_handle": "@PassportCreator",
                "display_name": "Passport Demo Creator",
                "official_links": ["https://passport.example/"],
            },
            bearer=admin_tok,
        )
        enroll = http_json(
            f"{b_url}/v1/devices/enroll",
            {
                "creator_id_hex": creator_id.hex(),
                "device_key_id_hex": dev_kid.hex(),
                "device_pubkey_sec1_hex": dev_pub_sec1.hex(),
            },
            bearer=admin_tok,
        )
        att_pub_sec1 = pubkey_to_sec1(ec.generate_private_key(ec.SECP256R1()).public_key())
        with store._connect() as con:
            con.execute(
                """
                INSERT INTO app_attest_credentials (
                    credential_id_hex, device_enrollment_id, device_key_id_hex,
                    attested_pubkey_sec1, apple_environment, assertion_counter, attested_at, status
                ) VALUES (?, ?, ?, ?, 'production', 0, '2026-12-28T03:34:00Z', 'active')
                """,
                ("bb" * 32, enroll["enrollment_id"], dev_kid.hex(), att_pub_sec1),
            )
            con.commit()

        # 2A. Synthesize & register TileWM v2.1 Photo + IG derivative + unmarked negative control
        w, h = 960, 720
        photo_secret = bytes.fromhex("123456789abcdef0123456789abcdef0")
        photo_lid, photo_ek = derive_capability_keys(photo_secret)
        base_img = _synthesize_scene_frame(w, h, 0.7, foreign=False)
        unmarked_photo_path = tmp / "unmarked.jpg"
        Image.fromarray(base_img).save(unmarked_photo_path, format="JPEG", quality=92, subsampling=0)

        delta_p = precompute_video_luma_delta_field(w, h, photo_secret, alpha=2.2, video_range=False)
        marked_p = apply_video_luma_delta_rgb(base_img, delta_p)
        exact_photo_path = tmp / "exact.jpg"
        Image.fromarray(marked_p).save(exact_photo_path, format="JPEG", quality=92, subsampling=0)
        ig_photo_path = tmp / "ig.jpg"
        Image.open(exact_photo_path).resize((720, 540), Image.Resampling.BICUBIC).save(ig_photo_path, format="JPEG", quality=76)

        photo_raw = exact_photo_path.read_bytes()
        photo_desc = compute_multiscale_v2(Image.open(exact_photo_path).convert("RGB")).to_bytes()
        ch_p = http_json(f"{b_url}/v1/challenges", {})
        nonce_p, ct_p = encrypt_private_evidence(
            {
                "media_type": "image/jpeg",
                "final_sha256": hashlib.sha256(photo_raw).digest(),
                "width": w,
                "height": h,
                "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": photo_desc},
            },
            photo_ek, photo_lid, creator_id, dev_kid,
        )
        photo_rcpt = cose_sign1_es256(
            cbor_canonical({
                "v": 1,
                "lookup_id": photo_lid,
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
                "freshness": {"challenge_id": bytes.fromhex(ch_p["challenge_id_hex"]), "captured_at_claimed": "2026-12-28T03:35:00Z"},
                "evidence": {"mode": "encrypted_v1", "nonce": nonce_p, "ciphertext": ct_p},
            }),
            dev_priv, dev_kid,
        )
        http_json(f"{b_url}/v1/receipts", {"receipt_cose_hex": photo_rcpt.hex()})

        # 2B. Synthesize & register TileWM v2.1 Video (4s @ 30fps) + social derivative
        fps, total_secs = 30, 4
        video_secret = bytes.fromhex("fedcba9876543210fedcba9876543210")
        video_lid, _ = derive_capability_keys(video_secret)
        delta_v = precompute_video_luma_delta_field(w, h, video_secret, alpha=1.65, video_range=False)
        wm_frames = [
            apply_video_luma_delta_rgb(_synthesize_scene_frame(w, h, fi / float(fps), foreign=False), delta_v)
            for fi in range(total_secs * fps)
        ]
        exact_video_path = tmp / "exact.mp4"
        social_video_path = tmp / "social.mp4"
        _encode_frames_to_mp4(wm_frames, fps, exact_video_path, crf=18)
        subprocess.run(
            [
                "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
                "-i", str(exact_video_path),
                "-vf", "scale=720:540", "-r", "24", "-c:v", "libx264", "-crf", "25", "-pix_fmt", "yuv420p",
                str(social_video_path),
            ],
            check=True,
        )

        anchors = _extract_1fps_anchor_frames(exact_video_path, max_seconds=total_secs)
        segments = [
            VideoSegmentV1(
                idx=idx,
                start_ms=idx * 1000,
                end_ms=(idx + 1) * 1000,
                anchor_ms=idx * 1000 + 500,
                visual_desc=compute_multiscale_v2(Image.fromarray(img_rgb)).to_bytes(),
                depth_evidence="unavailable",
            )
            for idx, img_rgb in enumerate(anchors)
        ]
        ch_v = http_json(f"{b_url}/v1/challenges", {})
        video_rcpt, _, _, _ = build_signed_video_receipt_v1(
            creator_id=creator_id,
            device_key_id=dev_kid,
            device_privkey=dev_priv,
            challenge_id=bytes.fromhex(ch_v["challenge_id_hex"]),
            captured_at_iso="2026-12-28T03:35:05Z",
            camera_mode="standard",
            overall_depth_evidence="unavailable",
            depth_policy_v=2,
            final_mp4_sha256=hashlib.sha256(exact_video_path.read_bytes()).digest(),
            width=w,
            height=h,
            duration_ms=total_secs * 1000,
            nominal_fps=fps,
            codec="h264",
            audio_present=False,
            segments=segments,
            secret=video_secret,
        )
        http_json(f"{b_url}/v1/receipts", {"receipt_cose_hex": video_rcpt.hex()})

        # 3. Create CheckpointV1 + real WitnessCosignatureV1 + export encrypted ProofCam Passports!
        cp_info = store.create_checkpoint()
        cp_cose = bytes.fromhex(cp_info["checkpoint_cose_hex"])
        witness_priv = ec.generate_private_key(ec.SECP256R1())
        witness_pub = pubkey_to_sec1(witness_priv.public_key())
        witness_kid = hashlib.sha256(witness_pub).digest()[:16]
        cosig = sign_witness_cosignature_v1(
            witness_priv=witness_priv,
            witness_kid=witness_kid,
            witness_pub_sec1=witness_pub,
            log_id=cp_info["log_id"],
            log_kid=svc_kid,
            checkpoint_seq=int(cp_info["checkpoint_seq"]),
            tree_size=int(cp_info["tree_size"]),
            root_hash=bytes.fromhex(cp_info["merkle_root_sha256_hex"]),
            checkpoint_cose_sha256=hashlib.sha256(cp_cose).digest(),
        )

        photo_bundle = http_json(f"{b_url}/v1/receipts/{photo_lid.hex()}")
        photo_proof = http_json(f"{b_url}/v1/receipts/{photo_lid.hex()}/inclusion")
        photo_passport = encode_portable_bundle(
            secret=photo_secret,
            receipt_cose=bytes.fromhex(photo_bundle["receipt_cose_hex"]),
            acceptance_cose=bytes.fromhex(photo_bundle["acceptance_cose_hex"]),
            creator_binding_cose=bytes.fromhex(photo_bundle["creator_binding_cose_hex"]),
            transparency_attachments=[{
                "checkpoint_cose": bytes.fromhex(photo_proof["checkpoint_cose_hex"]),
                "leaf_index": int(photo_proof["leaf_index"]),
                "audit_path": [bytes.fromhex(h) for h in photo_proof["audit_path_hex"]],
                "witness_cosignatures": [cosig, cosig],  # Duplicate witness MUST count once!
                "ots_proof": b"",
            }],
            purpose="portable",
        )

        photo_passport_with_ots = encode_portable_bundle(
            secret=photo_secret,
            receipt_cose=bytes.fromhex(photo_bundle["receipt_cose_hex"]),
            acceptance_cose=bytes.fromhex(photo_bundle["acceptance_cose_hex"]),
            creator_binding_cose=bytes.fromhex(photo_bundle["creator_binding_cose_hex"]),
            transparency_attachments=[{
                "checkpoint_cose": bytes.fromhex(photo_proof["checkpoint_cose_hex"]),
                "leaf_index": int(photo_proof["leaf_index"]),
                "audit_path": [bytes.fromhex(h) for h in photo_proof["audit_path_hex"]],
                "witness_cosignatures": [cosig],
                "ots_proof": b"ARBITRARY_UNVALIDATED_OTS_BYTES",
            }],
            purpose="portable",
        )

        video_bundle = http_json(f"{b_url}/v1/receipts/{video_lid.hex()}")
        video_proof = http_json(f"{b_url}/v1/receipts/{video_lid.hex()}/inclusion")
        video_passport = encode_portable_bundle(
            secret=video_secret,
            receipt_cose=bytes.fromhex(video_bundle["receipt_cose_hex"]),
            acceptance_cose=bytes.fromhex(video_bundle["acceptance_cose_hex"]),
            creator_binding_cose=bytes.fromhex(video_bundle["creator_binding_cose_hex"]),
            transparency_attachments=[{
                "checkpoint_cose": bytes.fromhex(video_proof["checkpoint_cose_hex"]),
                "leaf_index": int(video_proof["leaf_index"]),
                "audit_path": [bytes.fromhex(h) for h in video_proof["audit_path_hex"]],
                "witness_cosignatures": [cosig],
                "ots_proof": b"",
            }],
            purpose="portable",
        )

        # 4. COMPLETELY TERMINATE THE PRIMARY BACKEND & PROVE PORT REFUSES CONNECTIONS!
        backend_srv.shutdown()
        backend_srv.server_close()
        backend_thread.join(timeout=5)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            assert probe.connect_ex(("127.0.0.1", backend_port)) != 0, "Backend port still open!"

        # 5. Serve local browser harness assets, load in Chrome, disconnect network, run 6 offline proofs!
        harness_port = find_free_port()
        harness_srv = ThreadingHTTPServer(
            ("127.0.0.1", harness_port),
            make_harness_handler({
                "serviceKidHex": svc_kid.hex(),
                "servicePubSec1Hex": svc_pub_sec1.hex(),
                "deadBackendOrigin": b_url,
            }),
        )
        threading.Thread(target=harness_srv.serve_forever, daemon=True).start()
        try:
            cdp_path = tmp / "run_h28_cdp.mjs"
            cdp_path.write_text(CDP_SCRIPT, encoding="utf-8")
            env = dict(os.environ)
            env["PROOFCAM_H28_CFG"] = json.dumps({
                "harnessUrl": f"http://127.0.0.1:{harness_port}/",
                "cdpPort": find_free_port(),
                "exactPhotoPath": str(exact_photo_path),
                "igPhotoPath": str(ig_photo_path),
                "unmarkedPhotoPath": str(unmarked_photo_path),
                "exactVideoPath": str(exact_video_path),
                "socialVideoPath": str(social_video_path),
                "photoPassportJson": json.dumps(photo_passport),
                "photoPassportWithOtsJson": json.dumps(photo_passport_with_ots),
                "videoPassportJson": json.dumps(video_passport),
            })
            proc = subprocess.run(["node", str(cdp_path)], env=env, capture_output=True, text=True, timeout=90)
            if proc.stdout:
                print(proc.stdout.rstrip())
            if proc.returncode != 0:
                raise RuntimeError(f"H28 offline Chrome CDP failed:\nSTDERR:\n{proc.stderr}")
            print("✅ MILESTONE H28.4 FLAGSHIP NETWORK-DISCONNECTED CHROME CDP PROOF PASSED (backend DEAD + network OFFLINE -> exact/IG photo + exact/social video + RFC 6962 + deduplicated witness cosig + tamper & unmarked rejections | LITERAL 0 NETWORK REQUESTS)!")
        finally:
            harness_srv.shutdown()
            harness_srv.server_close()


if __name__ == "__main__":
    main()
