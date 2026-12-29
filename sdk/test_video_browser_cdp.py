#!/usr/bin/env python3
"""
ProofCam Milestone H24.1 — Real Headless Chrome (CDP) L1 Video SDK (`verifyVideoFile`) E2E Audit.

Tests the public `ProofCamL1Client.verifyVideoFile()` browser API directly inside Chromium
against real FFmpeg H.264 MP4s and a real live SQLite ProofCam backend:
  1. Exact MP4 without link -> `green_exact_video_verified` (watermark discovered)
  2. Exact MP4 with shareLink -> `green_exact_video_verified` (`fastPathSkippedDecode: true`)
  3. Social H.264 CRF26/540p/24fps derivative without link -> `blue_strong_video_match`
  4. End-trimmed +170ms fractionally shifted MP4 (iPhone Photos style) -> `blue_partial_video_match`
     (directly exercises H18.7 `refineVideoAlignmentWithSignedAnchors` through the public SDK!)
  5. Mid-clip splice (0:02..0:04) -> `amber_video_visual_differences` (`attribution: "unconfirmed_association"`)
  6. Different watermark capability vs supplied shareLink -> `conflict_association`
  7. Unmarked negative control MP4 -> `gray_no_record` (0 receipt fetches!)
  8. Oversized 200 MiB mock Blob -> rejected (`RangeError`) BEFORE `arrayBuffer()` allocation
  9. Aborted `AbortSignal` -> clean `AbortError` cancellation
 10. Wire audit: GET-only, 0 video bytes uploaded, 0 external origins, 0 capability leaks, 0 console/JS errors!
"""

from __future__ import annotations

import hashlib
import json
import os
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

from backend.server import ProofCamStore, make_handler
from benchmarks.matching.multiscale_v2 import compute_multiscale_v2
from benchmarks.video.test_video_v1_benchmark import (
    _encode_frames_to_mp4,
    _extract_1fps_anchor_frames,
    _synthesize_scene_frame,
)
from protocol.crypto_ref import b64u_encode, derive_capability_keys, pubkey_to_sec1
from protocol.video_v1 import (
    VideoSegmentV1,
    apply_video_luma_delta_rgb,
    build_signed_video_receipt_v1,
    precompute_video_luma_delta_field,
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
<head><meta charset="utf-8"><title>ProofCam L1 Video SDK Browser Harness</title></head>
<body>
<input id="mp4Input" type="file" accept="video/mp4" />
<script type="module">
import { ProofCamL1Client } from "/sdk/js/proofcam-sdk.mjs";
import { hexToBytes } from "/verifier/cbor_cose.js";

const cfg = await (await fetch("/test-config.json")).json();
const trustRegistry = {
  [cfg.serviceKidHex]: {
    kidHex: cfg.serviceKidHex,
    label: "Live H24 SDK Test Root",
    isTestRoot: false,
    status: "active",
    pubkeySec1: hexToBytes(cfg.servicePubSec1Hex),
  },
};

const client = new ProofCamL1Client({
  environment: "development",
  baseUrl: location.origin,
  trustRegistry,
});

globalThis.__sdkHarness = {
  async verifySelectedFile(opts = {}) {
    const inp = document.getElementById("mp4Input");
    const file = inp.files?.[0];
    if (!file) throw new Error("No file selected");
    return client.verifyVideoFile(file, opts);
  },
  async testOversizedBlob() {
    let arrayBufferCalled = false;
    const fakeBlob = Object.create(Blob.prototype);
    Object.defineProperty(fakeBlob, "size", { value: 200 * 1024 * 1024 });
    fakeBlob.arrayBuffer = async () => {
      arrayBufferCalled = true;
      return new ArrayBuffer(0);
    };
    try {
      await client.verifyVideoFile(fakeBlob);
      return { ok: false, reason: "Expected RangeError" };
    } catch (err) {
      return { ok: err instanceof RangeError && !arrayBufferCalled, name: err.name, arrayBufferCalled };
    }
  },
  async testAbortedSignal() {
    const ac = new AbortController();
    ac.abort(new DOMException("Cancelled by caller", "AbortError"));
    const small = new Blob([new Uint8Array([1, 2, 3, 4])], { type: "video/mp4" });
    try {
      await client.verifyVideoFile(small, { signal: ac.signal });
      return { ok: false, reason: "Expected AbortError" };
    } catch (err) {
      return { ok: err.name === "AbortError", name: err.name };
    }
  },
};
globalThis.__sdkReady = true;
</script>
</body>
</html>
"""


def make_harness_handler(backend_url: str, test_config: dict):
    class HarnessHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _send(self, body: bytes, ctype: str, status: int = 200):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; script-src 'self' 'unsafe-inline'; connect-src 'self'; media-src 'self' blob:; img-src 'self' blob:;",
            )
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                self._send(HARNESS_HTML.encode("utf-8"), "text/html; charset=utf-8")
                return
            if path == "/test-config.json":
                self._send(json.dumps(test_config).encode("utf-8"), "application/json; charset=utf-8")
                return
            if path.startswith("/api/receipts/"):
                lookup = path[len("/api/receipts/"):].strip("/")
                try:
                    with urllib.request.urlopen(f"{backend_url}/v1/receipts/{lookup}", timeout=10) as r:
                        self._send(r.read(), "application/json; charset=utf-8", status=r.status)
                except urllib.error.HTTPError as e:
                    self._send(e.read(), "application/json; charset=utf-8", status=e.code)
                return
            if path.startswith("/sdk/") or path.startswith("/verifier/"):
                target = (ROOT / path.lstrip("/")).resolve()
                if not str(target).startswith(str(ROOT)) or not target.is_file():
                    self._send(b"not found", "text/plain", status=404)
                    return
                ctype = "application/javascript; charset=utf-8" if target.suffix in (".js", ".mjs") else "application/octet-stream"
                self._send(target.read_bytes(), ctype)
                return
            self._send(b"not found", "text/plain", status=404)

    return HarnessHandler


CDP_RUNNER = r"""
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";

const BASE_URL = process.env.PROOFCAM_SDK_URL;
const FILES = JSON.parse(process.env.PROOFCAM_SDK_FILES);
const META = JSON.parse(process.env.PROOFCAM_SDK_META);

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
  async evalAsync(expr) {
    const res = await this.send("Runtime.evaluate", {
      expression: expr,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(`Browser JS exception: ${res.exceptionDetails.exception?.description || res.exceptionDetails.text}`);
    }
    return res.result?.value;
  }
}

async function main() {
  const tmpProfile = os.tmpdir() + `/proofcam-sdk-cdp-${Date.now()}`;
  const chromeBin = [
    process.env.CHROME_PATH,
    "/usr/bin/google-chrome-stable",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/brave",
  ].find((p) => p && fs.existsSync(p));
  if (!chromeBin) throw new Error("No Chromium/Chrome binary found");
  const port = 9347;
  const chrome = spawn(
    chromeBin,
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      `--remote-debugging-port=${port}`,
      `--user-data-dir=${tmpProfile}`,
      "about:blank",
    ],
    { stdio: "ignore" }
  );

  try {
    const list = await waitForPort(`http://127.0.0.1:${port}/json/list`);
    const pageTarget = list.find((t) => t.type === "page") || list[0];
    const ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
    const cdp = new CDP(ws);
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Network.enable");
    await cdp.send("DOM.enable");

    await cdp.send("Page.navigate", { url: BASE_URL });
    for (let i = 0; i < 120; i++) {
      if (await cdp.evalAsync("Boolean(globalThis.__sdkReady)")) break;
      await new Promise((r) => setTimeout(r, 50));
    }

    async function runVideo(filePath, opts = {}) {
      const doc = await cdp.send("DOM.getDocument", { depth: -1 });
      const inp = await cdp.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector: "#mp4Input" });
      await cdp.send("DOM.setFileInputFiles", { nodeId: inp.nodeId, files: [filePath] });
      return cdp.evalAsync(`globalThis.__sdkHarness.verifySelectedFile(${JSON.stringify(opts)})`);
    }

    const receiptReqCount = () =>
      cdp.events.filter((e) => e.method === "Network.requestWillBeSent" && e.params.request.url.includes("/api/receipts/")).length;

    // 1. Exact MP4 without link -> green_exact_video_verified (watermark discovered)
    const rExact = await runVideo(FILES.exact);
    if (rExact.verdict !== "green_exact_video_verified" || rExact.source !== "watermark" || rExact.creator?.handle !== "@SdkVideoCreator") {
      throw new Error(`1. Exact MP4 failed: ${JSON.stringify(rExact)}`);
    }
    console.log("   ✓ Browser SDK verifyVideoFile(exact MP4, no link) -> green_exact_video_verified");

    // 2. Exact MP4 WITH link -> green_exact_video_verified + fastPathSkippedDecode === true!
    const rExactLink = await runVideo(FILES.exact, { shareLink: META.validShareLink });
    if (rExactLink.verdict !== "green_exact_video_verified" || rExactLink.fastPathSkippedDecode !== true) {
      throw new Error(`2. Exact MP4 fast-path failed: ${JSON.stringify(rExactLink)}`);
    }
    console.log("   ✓ Browser SDK verifyVideoFile(exact MP4, with link) -> green_exact_video_verified (fast-path skipped decode)");

    // 3. Social CRF26/540p derivative without link -> blue_strong_video_match
    const rSocial = await runVideo(FILES.social);
    if (rSocial.verdict !== "blue_strong_video_match" || rSocial.findings?.attribution !== "verified") {
      throw new Error(`3. Social MP4 failed: ${JSON.stringify(rSocial)}`);
    }
    console.log("   ✓ Browser SDK verifyVideoFile(social 540p, no link) -> blue_strong_video_match");

    // 4. End-trimmed +170ms fractional shift -> blue_partial_video_match (H18.7 refinement!)
    const rShift = await runVideo(FILES.endTrimShift);
    if (rShift.verdict !== "blue_partial_video_match" || rShift.timeline?.sourceStartSec !== 0 || rShift.timeline?.sourceEndSec !== 5) {
      throw new Error(`4. End-trimmed +170ms shift failed: ${JSON.stringify(rShift)}`);
    }
    console.log("   ✓ Browser SDK verifyVideoFile(end-trim +170ms shift) -> blue_partial_video_match (0..5s, H18.7 refined)");

    // 5. Mid-clip splice (0:02..0:04) -> amber_video_visual_differences + unconfirmed_association
    const rSplice = await runVideo(FILES.splice);
    if (
      rSplice.verdict !== "amber_video_visual_differences" ||
      rSplice.findings?.attribution !== "unconfirmed_association" ||
      !Array.isArray(rSplice.timeline?.alteredSeconds) ||
      !rSplice.timeline.alteredSeconds.includes(2)
    ) {
      throw new Error(`5. Mid-clip splice failed: ${JSON.stringify(rSplice)}`);
    }
    console.log(`   ✓ Browser SDK verifyVideoFile(mid-clip splice) -> amber_video_visual_differences (altered=${JSON.stringify(rSplice.timeline.alteredSeconds)}, attribution=unconfirmed_association)`);

    // 6. Different embedded capability vs supplied shareLink -> conflict_association!
    const rConflict = await runVideo(FILES.social, { shareLink: META.otherShareLink });
    if (rConflict.verdict !== "conflict_association") {
      throw new Error(`6. Conflict association failed: ${JSON.stringify(rConflict)}`);
    }
    console.log("   ✓ Browser SDK verifyVideoFile(social MP4 + wrong shareLink) -> conflict_association");

    // 7. Unmarked negative control -> gray_no_record + ZERO receipt requests!
    const beforeUnmarked = receiptReqCount();
    const rUnmarked = await runVideo(FILES.unmarked);
    if (rUnmarked.verdict !== "gray_no_record" || receiptReqCount() !== beforeUnmarked) {
      throw new Error(`7. Unmarked video failed: ${JSON.stringify(rUnmarked)}`);
    }
    console.log("   ✓ Browser SDK verifyVideoFile(unmarked MP4) -> gray_no_record (0 receipt fetches)");

    // 8. Oversized 200 MiB mock Blob -> RangeError BEFORE arrayBuffer() allocation
    const rBig = await cdp.evalAsync("globalThis.__sdkHarness.testOversizedBlob()");
    if (!rBig.ok) throw new Error(`8. Oversized check failed: ${JSON.stringify(rBig)}`);
    console.log("   ✓ Browser SDK verifyVideoFile(200 MiB mock) -> RangeError before allocation");

    // 9. Aborted signal -> clean AbortError
    const rAbort = await cdp.evalAsync("globalThis.__sdkHarness.testAbortedSignal()");
    if (!rAbort.ok) throw new Error(`9. Abort check failed: ${JSON.stringify(rAbort)}`);
    console.log("   ✓ Browser SDK verifyVideoFile(aborted signal) -> AbortError");

    // 10. Strict Wire Audit across ALL Chrome network events
    for (const ev of cdp.events) {
      if (ev.method !== "Network.requestWillBeSent") continue;
      const req = ev.params.request;
      if (req.url.startsWith("blob:") || req.url.startsWith("data:")) continue;
      const u = new URL(req.url);
      if (u.origin !== new URL(BASE_URL).origin) throw new Error(`External origin contacted: ${req.url}`);
      if (req.method !== "GET" || req.hasPostData) throw new Error(`Upload/non-GET detected: ${req.method} ${req.url}`);
      if (req.url.includes(META.secretB64) || req.url.toLowerCase().includes(META.secretHex)) {
        throw new Error(`Capability secret leaked in URL: ${req.url}`);
      }
    }
    const consoleErrs = cdp.events.filter((e) => e.method === "Runtime.exceptionThrown");
    if (consoleErrs.length > 0) throw new Error(`Browser exceptions: ${JSON.stringify(consoleErrs)}`);

    ws.close();
  } finally {
    chrome.kill("SIGTERM");
  }
}

main().catch((err) => {
  console.error("❌ REAL CHROME VIDEO SDK AUDIT FAILED:", err);
  process.exit(1);
});
"""


def main() -> None:
    service_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
    service_kid = bytes.fromhex("55555555666677778888999999999999")
    admin_tok = "sdk-admin-token"

    with tempfile.TemporaryDirectory(prefix="proofcam-sdk-video-cdp-") as td:
        tmp = Path(td)
        store = ProofCamStore(tmp / "sdk_video.db", service_priv, service_kid, admin_token=admin_tok, is_dev=True)
        backend_srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(store))
        b_port = backend_srv.server_address[1]
        b_url = f"http://127.0.0.1:{b_port}"
        threading.Thread(target=backend_srv.serve_forever, daemon=True).start()

        # Provision creator + enroll hardware-simulated device
        creator_id = os.urandom(16)
        http_json(
            f"{b_url}/v1/creators/provision",
            {
                "creator_id_hex": creator_id.hex(),
                "verified_handle": "@SdkVideoCreator",
                "display_name": "SDK Video Creator",
                "official_links": ["https://sdkvideo.example/"],
            },
            bearer=admin_tok,
        )
        dev_priv = ec.generate_private_key(ec.SECP256R1())
        dev_kid = os.urandom(16)
        http_json(
            f"{b_url}/v1/devices/enroll",
            {
                "creator_id_hex": creator_id.hex(),
                "device_key_id_hex": dev_kid.hex(),
                "device_pubkey_sec1_hex": pubkey_to_sec1(dev_priv.public_key()).hex(),
            },
            bearer=admin_tok,
        )

        # Synthesize 6-second 30fps 960x720 watermarked H.264 MP4 + derivatives
        w, h, fps, total_secs = 960, 720, 30, 6
        secret = bytes.fromhex("33445566778899aabbccddeeff001122")
        lookup_id, _ = derive_capability_keys(secret)
        delta_field = precompute_video_luma_delta_field(w, h, secret, alpha=1.65, video_range=False)

        wm_frames = []
        raw_frames = []
        spliced_frames = []
        for fi in range(total_secs * fps):
            t = fi / float(fps)
            base = _synthesize_scene_frame(w, h, t, foreign=False)
            marked = apply_video_luma_delta_rgb(base, delta_field)
            raw_frames.append(base)
            wm_frames.append(marked)
            spliced_frames.append(_synthesize_scene_frame(w, h, t, foreign=True) if 2.0 <= t < 4.0 else marked)

        exact_mp4 = tmp / "exact.mp4"
        unmarked_mp4 = tmp / "unmarked.mp4"
        splice_mp4 = tmp / "splice.mp4"
        _encode_frames_to_mp4(wm_frames, fps, exact_mp4, crf=18)
        _encode_frames_to_mp4(raw_frames, fps, unmarked_mp4, crf=18)
        _encode_frames_to_mp4(spliced_frames, fps, splice_mp4, crf=20)

        # Register VideoReceiptV1 against live backend!
        anchors = _extract_1fps_anchor_frames(exact_mp4, max_seconds=total_secs)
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

        ch = http_json(f"{b_url}/v1/challenges", {})
        receipt_cose, _, _, _ = build_signed_video_receipt_v1(
            creator_id=creator_id,
            device_key_id=dev_kid,
            device_privkey=dev_priv,
            challenge_id=bytes.fromhex(ch["challenge_id_hex"]),
            captured_at_iso="2026-12-27T18:00:00Z",
            camera_mode="standard",
            overall_depth_evidence="unavailable",
            depth_policy_v=2,
            final_mp4_sha256=hashlib.sha256(exact_mp4.read_bytes()).digest(),
            width=w,
            height=h,
            duration_ms=total_secs * 1000,
            nominal_fps=fps,
            codec="h264",
            audio_present=False,
            segments=segments,
            secret=secret,
        )
        reg1 = http_json(f"{b_url}/v1/receipts", {"receipt_cose_hex": receipt_cose.hex()})
        assert reg1.get("acceptance_cose_hex"), f"Registration 1 failed: {reg1}"

        # Also register a SECOND distinct video record for conflict_association test!
        other_secret = bytes.fromhex("99887766554433221100ffeeddccbbaa")
        other_lookup, _ = derive_capability_keys(other_secret)
        ch2 = http_json(f"{b_url}/v1/challenges", {})
        receipt_cose2, _, _, _ = build_signed_video_receipt_v1(
            creator_id=creator_id,
            device_key_id=dev_kid,
            device_privkey=dev_priv,
            challenge_id=bytes.fromhex(ch2["challenge_id_hex"]),
            captured_at_iso="2026-12-27T18:01:00Z",
            camera_mode="standard",
            overall_depth_evidence="unavailable",
            depth_policy_v=2,
            final_mp4_sha256=hashlib.sha256(unmarked_mp4.read_bytes()).digest(),
            width=w,
            height=h,
            duration_ms=total_secs * 1000,
            nominal_fps=fps,
            codec="h264",
            audio_present=False,
            segments=segments,
            secret=other_secret,
        )
        reg2 = http_json(f"{b_url}/v1/receipts", {"receipt_cose_hex": receipt_cose2.hex()})
        assert reg2.get("acceptance_cose_hex"), f"Registration 2 failed: {reg2}"

        # Derivatives: social CRF26/540p, end-trimmed +170ms fractional shift
        social_mp4 = tmp / "social.mp4"
        subprocess.run(
            ["ffmpeg", "-y", "-v", "error", "-i", str(exact_mp4), "-vf", "scale=720:540,fps=24", "-c:v", "libx264", "-crf", "26", "-pix_fmt", "yuv420p", str(social_mp4)],
            check=True,
        )
        shift_mp4 = tmp / "end_trim_shift.mp4"
        subprocess.run(
            ["ffmpeg", "-y", "-v", "error", "-ss", "0.17", "-t", "4.83", "-i", str(exact_mp4), "-c:v", "libx264", "-crf", "23", "-pix_fmt", "yuv420p", str(shift_mp4)],
            check=True,
        )

        # Start harness HTTP server serving SDK + verifier modules + backend proxy
        test_cfg = {
            "serviceKidHex": service_kid.hex(),
            "servicePubSec1Hex": pubkey_to_sec1(service_priv.public_key()).hex(),
        }
        harness_srv = ThreadingHTTPServer(("127.0.0.1", 0), make_harness_handler(b_url, test_cfg))
        h_port = harness_srv.server_address[1]
        h_url = f"http://127.0.0.1:{h_port}"
        threading.Thread(target=harness_srv.serve_forever, daemon=True).start()

        env = os.environ.copy()
        env["PROOFCAM_SDK_URL"] = f"{h_url}/"
        env["PROOFCAM_SDK_FILES"] = json.dumps({
            "exact": str(exact_mp4),
            "social": str(social_mp4),
            "endTrimShift": str(shift_mp4),
            "splice": str(splice_mp4),
            "unmarked": str(unmarked_mp4),
        })
        env["PROOFCAM_SDK_META"] = json.dumps({
            "secretHex": secret.hex(),
            "secretB64": b64u_encode(secret),
            "validShareLink": f"{h_url}/r/{lookup_id.hex()}#s={b64u_encode(secret)}",
            "otherShareLink": f"{h_url}/r/{other_lookup.hex()}#s={b64u_encode(other_secret)}",
        })

        try:
            proc = subprocess.run(["node", "--input-type=module", "-e", CDP_RUNNER], env=env, text=True)
            if proc.returncode != 0:
                sys.exit(proc.returncode)
            print("✅ MILESTONE H24.1 REAL CHROME (CDP) L1 VIDEO SDK (`verifyVideoFile`) E2E PASSED (9/9, 0 uploads, 0 secret leaks)!")
        finally:
            harness_srv.shutdown()
            backend_srv.shutdown()


if __name__ == "__main__":
    main()
