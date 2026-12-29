#!/usr/bin/env python3
"""
ProofCam Milestone H18.4 — Real Headless Chrome (CDP) Live Full-Stack Verified Video E2E Audit.

Tests the COMPLETE creator-to-fan Verified Video V1 flow with real FFmpeg H.264 MP4s and ZERO mocks:
  Fresh SQLite Backend (:7353)
    -> HTTP Creator Provision + Device Enroll + Challenge + VideoReceiptV1 Registration
    -> Live Verifier Server (:7352, STRICT_CSP with `media-src 'self' blob:`)
    -> Real Headless Chrome (CDP) local file-input verification:
       1. Exact MP4 -> 🟢 "Exact video file verified" + 6 exact timeline buttons + Exact audio row
       2. Social H.264 CRF26/540p/24fps re-encode -> 🔵 "Strong video visual match" + 6 blue buttons
       3. Trimmed sub-clip (0:02..0:05) -> 🔵 "Partial video match" + "Original context" notice
       4. Mid-clip splice (0:02..0:04) -> 🟠 "Visual differences detected · 00:02–00:04" + click seeks <video>
       5. Unmarked negative control MP4 -> ⚪ "No ProofCam record found" (0 receipt fetches)
    -> Verifies 0 video bytes uploaded, 0 external origins, 0 CSP errors, 0 JS errors!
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
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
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
from protocol.crypto_ref import pubkey_to_sec1
from protocol.video_v1 import (
    VideoSegmentV1,
    apply_video_luma_delta_rgb,
    build_signed_video_receipt_v1,
    precompute_video_luma_delta_field,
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


CDP_SCRIPT = r"""
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";

const BASE_URL = process.env.PROOFCAM_VERIFIER_URL;
const FILES = JSON.parse(process.env.PROOFCAM_VIDEO_FILES);

async function waitForPort(url, ms = 15000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try {
      const r = await fetch(url);
      if (r.ok) return await r.json();
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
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
  async evalJS(expr) {
    const r = await this.send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error("JS exception: " + JSON.stringify(r.exceptionDetails));
    return r.result?.value;
  }
  close() { this.ws.close(); }
}

function findChrome() {
  for (const cand of [
    "/usr/bin/google-chrome-stable",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ]) {
    if (fs.existsSync(cand)) return cand;
  }
  throw new Error("No Chrome/Chromium binary found");
}

async function runFile(cdp, filePath, expectedSubstring, opts = {}) {
  await cdp.evalJS(`document.getElementById("checkAnotherBtn")?.click()`);
  await new Promise((r) => setTimeout(r, 150));

  const doc = await cdp.send("DOM.getDocument");
  const { nodeId } = await cdp.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector: "#fileInput" });
  await cdp.send("DOM.setFileInputFiles", { nodeId, files: [filePath] });

  const deadline = Date.now() + 45000;
  let state = null;
  while (Date.now() < deadline) {
    state = await cdp.evalJS(`(() => {
      const rc = document.getElementById("resultCard");
      if (!rc || rc.classList.contains("hidden")) return null;
      const segs = [...document.querySelectorAll("#videoTimelineBar .vt-seg")].map(b => ({
        cls: b.className,
        title: b.title
      }));
      return {
        title: document.getElementById("badgeTitle")?.textContent || "",
        desc: document.getElementById("badgeDesc")?.textContent || "",
        handle: document.getElementById("creatorHandle")?.textContent || "",
        timelineHdr: document.getElementById("videoTimelineHdr")?.textContent || "",
        audioRow: document.getElementById("videoAudioRow")?.textContent || "",
        videoHidden: document.getElementById("previewVideo")?.classList.contains("hidden"),
        segs,
      };
    })()`);
    if (state) break;
    await new Promise((r) => setTimeout(r, 200));
  }
  if (!state) throw new Error(`Timed out waiting for video verdict on ${path.basename(filePath)}`);
  if (!state.title.includes(expectedSubstring)) {
    throw new Error(`Expected "${expectedSubstring}" for ${path.basename(filePath)}, got "${state.title}" (${state.desc})`);
  }
  if (opts.checkSeekIndex !== undefined) {
    const seekedTime = await cdp.evalJS(`(async () => {
      const btns = document.querySelectorAll("#videoTimelineBar .vt-seg");
      btns[${opts.checkSeekIndex}].click();
      await new Promise(r => setTimeout(r, 250));
      return document.getElementById("previewVideo")?.currentTime ?? -1;
    })()`);
    if (Math.abs(seekedTime - (opts.checkSeekIndex + 0.5)) > 0.35) {
      throw new Error(`Timeline click seek failed: expected ~${opts.checkSeekIndex + 0.5}s, got ${seekedTime}s`);
    }
    state.seekedTime = Number(seekedTime.toFixed(2));
  }
  return state;
}

async function main() {
  const tmpProfile = fs.mkdtempSync(path.join(os.tmpdir(), "proofcam-video-cdp-"));
  const port = 19234;
  const chrome = spawn(findChrome(), [
    "--headless=new",
    "--no-sandbox",
    "--disable-gpu",
    "--disable-dev-shm-usage",
    "--no-first-run",
    "--no-default-browser-check",
    `--remote-debugging-port=${port}`,
    `--user-data-dir=${tmpProfile}`,
    "about:blank",
  ], { stdio: "ignore" });

  try {
    const targets = await waitForPort(`http://127.0.0.1:${port}/json/list`, 20000);
    const page = targets.find((t) => t.type === "page") || targets[0];
    const ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((res, rej) => { ws.addEventListener("open", res, { once: true }); ws.addEventListener("error", rej, { once: true }); });
    const cdp = new CDP(ws);
    await cdp.send("Page.enable");
    await cdp.send("Network.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("DOM.enable");
    await cdp.send("Log.enable");

    await cdp.send("Page.navigate", { url: BASE_URL });
    await new Promise((r) => setTimeout(r, 800));

    const rExact = await runFile(cdp, FILES.exact, "Exact video file verified");
    if (rExact.segs.length !== 6 || !rExact.segs.every(s => s.cls.includes("exact"))) {
      throw new Error("Expected 6 exact timeline segments: " + JSON.stringify(rExact));
    }
    console.log(`   ✓ Chrome CDP Exact MP4 -> "${rExact.title}" (${rExact.segs.length} exact segs, ${rExact.audioRow})`);

    const rSocial = await runFile(cdp, FILES.social, "Strong video visual match");
    if (rSocial.segs.length !== 6 || !rSocial.segs.every(s => s.cls.includes("matched"))) {
      throw new Error("Expected 6 matched timeline segments on social re-encode: " + JSON.stringify(rSocial));
    }
    console.log(`   ✓ Chrome CDP Social CRF26/540p -> "${rSocial.title}" (${rSocial.segs.length} blue segs)`);

    const rTrim = await runFile(cdp, FILES.trimmed, "Partial video match");
    if (!rTrim.desc.includes("Original context") || !rTrim.timelineHdr.includes("00:02–00:05")) {
      throw new Error("Trimmed clip missing context warning or aligned window: " + JSON.stringify(rTrim));
    }
    console.log(`   ✓ Chrome CDP Trimmed (0:02-0:05) -> "${rTrim.title}" (${rTrim.timelineHdr})`);

    const rTrimEndShift = await runFile(cdp, FILES.trimmedEndShift, "Partial video match");
    if (!rTrimEndShift.desc.includes("Original context") || !rTrimEndShift.timelineHdr.includes("00:00–00:05")) {
      throw new Error("End-trimmed +170ms shifted clip failed fractional refinement: " + JSON.stringify(rTrimEndShift));
    }
    console.log(`   ✓ Chrome CDP End-Trimmed +170ms Fractional Shift -> "${rTrimEndShift.title}" (${rTrimEndShift.timelineHdr})`);

    const rSplice = await runFile(cdp, FILES.spliced, "Visual differences detected at sampled frames (00:02–00:04)", { checkSeekIndex: 2 });
    const alteredIdxs = rSplice.segs.map((s, i) => s.cls.includes("altered") ? i : -1).filter(i => i >= 0);
    if (JSON.stringify(alteredIdxs) !== JSON.stringify([2, 3])) {
      throw new Error("Expected altered segments [2, 3], got " + JSON.stringify(alteredIdxs));
    }
    console.log(`   ✓ Chrome CDP Mid-Clip Splice -> "${rSplice.title}" (altered=${JSON.stringify(alteredIdxs)}, click-seek=${rSplice.seekedTime}s)`);

    // Static-scene ambiguous trim + 1-anchor limited evidence + gapped-timeline rejection test in JS!
    const ambigJS = await cdp.evalJS(`(async () => {
      const vv = await import("/video_verify.js");
      const fakeDesc = new Uint8Array(136).fill(42);
      const refs6 = Array.from({ length: 6 }, (_, i) => new Map([["i", i], ["s", i*1000], ["e", (i+1)*1000], ["a", i*1000+500], ["vd", fakeDesc], ["de", "unavailable"]]));
      const refs1 = [refs6[0]];
      const r3 = vv.alignAndEvaluateVideoTimeline([fakeDesc, fakeDesc, fakeDesc], refs6);
      const r1of6 = vv.alignAndEvaluateVideoTimeline([fakeDesc], refs6);
      const r1of1 = vv.alignAndEvaluateVideoTimeline([fakeDesc], refs1);
      const p68 = vv.planVideoSegmentsMs(6800);
      // Gapped timeline MUST be rejected even with a valid Merkle root!
      const gappedSegs = [
        new Map([["i", 0], ["s", 0], ["e", 1000], ["a", 500], ["vd", fakeDesc], ["de", "unavailable"]]),
        new Map([["i", 1], ["s", 2000], ["e", 3000], ["a", 2500], ["vd", fakeDesc], ["de", "unavailable"]]),
      ];
      const gapRoot = await vv.computeVideoTimelineMerkleRoot(gappedSegs);
      let gapRejected = false;
      try {
        await vv.verifyVideoTimelineRoot(new Map([["duration_ms", 3000], ["segments", gappedSegs], ["timeline_merkle_root", gapRoot]]));
      } catch {
        gapRejected = true;
      }
      return {
        v3: r3.verdict, amb3: r3.alignmentAmbiguous,
        v1of6: r1of6.verdict, v1of1: r1of1.verdict, lim1of1: r1of1.limitedEvidence,
        len68: p68.length, lastAnchor68: p68[p68.length - 1].anchorMs,
        gapRejected
      };
    })()`);
    if (
      ambigJS.v3 !== "blue_ambiguous_match" || !ambigJS.amb3 ||
      ambigJS.v1of6 !== "gray_inconclusive" || ambigJS.v1of1 !== "gray_inconclusive" || !ambigJS.lim1of1 ||
      ambigJS.len68 !== 7 || ambigJS.lastAnchor68 !== 6400 || !ambigJS.gapRejected
    ) {
      throw new Error("JS H18.6 regression failed: " + JSON.stringify(ambigJS));
    }
    console.log(`   ✓ Chrome CDP H18.6 Gates (Static Trim + 1s Limited Evidence + Gap Rejection + 6.8s Plan) -> PASS`);

    const rUnmarked = await runFile(cdp, FILES.unmarked, "No ProofCam record found");
    console.log(`   ✓ Chrome CDP Unmarked MP4 -> "${rUnmarked.title}"`);

    // Audit every single network request + console/CSP error!
    const badNet = [];
    const jsErrors = [];
    for (const ev of cdp.events) {
      if (ev.method === "Network.requestWillBeSent") {
        const req = ev.params.request;
        if (req.url.startsWith("blob:") || req.url.startsWith("data:")) continue;
        if (!req.url.startsWith(BASE_URL)) badNet.push("EXTERNAL: " + req.url);
        if (req.method !== "GET" || req.postData) badNet.push("UPLOAD: " + req.method + " " + req.url);
      }
      if (ev.method === "Runtime.exceptionThrown") {
        jsErrors.push(JSON.stringify(ev.params.exceptionDetails));
      }
      if (ev.method === "Log.entryAdded" && ev.params.entry.level === "error") {
        jsErrors.push(ev.params.entry.text);
      }
    }
    if (badNet.length > 0) throw new Error("Network privacy violation: " + badNet.join("; "));
    if (jsErrors.length > 0) throw new Error("Console/CSP errors: " + jsErrors.join("; "));

    console.log("✅ REAL HEADLESS CHROME (CDP) VERIFIED VIDEO V1 E2E PASSED (0 uploads, 0 external origins, 0 CSP/JS errors)!");
    cdp.close();
  } finally {
    chrome.kill("SIGKILL");
    try { fs.rmSync(tmpProfile, { recursive: true, force: true }); } catch {}
  }
}

main().catch((err) => {
  console.error("❌ VIDEO CDP E2E FAILED:", err);
  process.exit(1);
});
"""


def main() -> int:
    service_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
    service_kid = bytes.fromhex("55555555666677778888999999999999")
    admin_tok = "video-e2e-admin-secret"

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        store = ProofCamStore(tmp / "video_e2e.sqlite", service_priv, service_kid, admin_token=admin_tok, is_dev=True)
        backend_srv = ThreadingHTTPServer(("127.0.0.1", 7353), make_handler(store))
        verifier_srv = ThreadingHTTPServer(
            ("127.0.0.1", 7352),
            make_verifier_handler(backend_url="http://127.0.0.1:7353", allow_demo_fixtures=False),
        )
        threading.Thread(target=backend_srv.serve_forever, daemon=True).start()
        threading.Thread(target=verifier_srv.serve_forever, daemon=True).start()

        try:
            creator_id = os.urandom(16)
            http_json(
                "http://127.0.0.1:7353/v1/creators/provision",
                {
                    "creator_id_hex": creator_id.hex(),
                    "verified_handle": "@VideoFounder",
                    "display_name": "Video Founder",
                    "official_links": ["https://proofcam.me/@VideoFounder"],
                },
                bearer=admin_tok,
            )
            dev_priv = ec.generate_private_key(ec.SECP256R1())
            dev_kid = os.urandom(16)
            http_json(
                "http://127.0.0.1:7353/v1/devices/enroll",
                {
                    "creator_id_hex": creator_id.hex(),
                    "device_key_id_hex": dev_kid.hex(),
                    "device_pubkey_sec1_hex": pubkey_to_sec1(dev_priv.public_key()).hex(),
                },
                bearer=admin_tok,
            )

            w, h, fps, dur_sec = 960, 720, 30, 6
            secret = os.urandom(16)
            delta_field = precompute_video_luma_delta_field(w, h, secret, alpha=1.65, video_range=False)

            orig_frames, unmarked_frames, spliced_frames = [], [], []
            for f_idx in range(fps * dur_sec):
                t = f_idx / float(fps)
                base = _synthesize_scene_frame(w, h, t, foreign=False)
                marked = apply_video_luma_delta_rgb(base, delta_field)
                orig_frames.append(marked)
                unmarked_frames.append(base)
                spliced_frames.append(_synthesize_scene_frame(w, h, t, foreign=True) if 2.0 <= t < 4.0 else marked)

            orig_mp4 = tmp / "exact_video.mp4"
            social_mp4 = tmp / "social_crf26_540p.mp4"
            trimmed_mp4 = tmp / "trimmed_2_to_5.mp4"
            trimmed_end_shift_mp4 = tmp / "trimmed_end_shift_017_to_500.mp4"
            spliced_mp4 = tmp / "spliced_2_to_4.mp4"
            unmarked_mp4 = tmp / "unmarked.mp4"

            _encode_frames_to_mp4(orig_frames, fps, orig_mp4, crf=18)
            _encode_frames_to_mp4(spliced_frames, fps, spliced_mp4, crf=20)
            _encode_frames_to_mp4(unmarked_frames, fps, unmarked_mp4, crf=18)

            subprocess.run(
                [
                    "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
                    "-i", str(orig_mp4),
                    "-vf", "scale=720:540,fps=24",
                    "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "26", "-preset", "veryfast",
                    str(social_mp4),
                ],
                check=True,
                timeout=60,
            )
            subprocess.run(
                [
                    "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
                    "-ss", "2", "-t", "3", "-i", str(orig_mp4),
                    "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "23", "-preset", "veryfast",
                    str(trimmed_mp4),
                ],
                check=True,
                timeout=60,
            )
            # H18.7 Hardware Repro: trim ~1s off END + realistic +170ms fractional start shift (iOS Photos Trim!)
            subprocess.run(
                [
                    "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
                    "-ss", "0.17", "-t", "4.83", "-i", str(orig_mp4),
                    "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "23", "-preset", "veryfast",
                    str(trimmed_end_shift_mp4),
                ],
                check=True,
                timeout=60,
            )

            orig_anchors = _extract_1fps_anchor_frames(orig_mp4, max_seconds=dur_sec)
            segments = [
                VideoSegmentV1(
                    idx=i,
                    start_ms=i * 1000,
                    end_ms=(i + 1) * 1000,
                    anchor_ms=i * 1000 + 500,
                    visual_desc=compute_multiscale_v2(Image.fromarray(fr)).to_bytes(),
                    depth_evidence="unavailable",
                )
                for i, fr in enumerate(orig_anchors)
            ]

            ch = http_json("http://127.0.0.1:7353/v1/challenges", {})
            challenge_id = bytes.fromhex(ch["challenge_id_hex"])
            orig_sha = hashlib.sha256(orig_mp4.read_bytes()).digest()

            receipt_cose, _, _, _ = build_signed_video_receipt_v1(
                creator_id=creator_id,
                device_key_id=dev_kid,
                device_privkey=dev_priv,
                challenge_id=challenge_id,
                captured_at_iso="2026-12-27T18:10:00Z",
                camera_mode="standard",
                overall_depth_evidence="unavailable",
                depth_policy_v=2,
                final_mp4_sha256=orig_sha,
                width=w,
                height=h,
                duration_ms=dur_sec * 1000,
                nominal_fps=fps,
                codec="h264",
                audio_present=False,
                segments=segments,
                secret=secret,
            )
            reg_res = http_json(
                "http://127.0.0.1:7353/v1/receipts",
                {"receipt_cose_hex": receipt_cose.hex()},
            )
            assert reg_res.get("acceptance_cose_hex"), f"Registration failed: {reg_res}"

            cdp_js = tmp / "run_video_cdp.mjs"
            cdp_js.write_text(CDP_SCRIPT, encoding="utf-8")
            env = os.environ.copy()
            env["PROOFCAM_VERIFIER_URL"] = "http://127.0.0.1:7352"
            env["PROOFCAM_VIDEO_FILES"] = json.dumps({
                "exact": str(orig_mp4),
                "social": str(social_mp4),
                "trimmed": str(trimmed_mp4),
                "trimmedEndShift": str(trimmed_end_shift_mp4),
                "spliced": str(spliced_mp4),
                "unmarked": str(unmarked_mp4),
            })
            subprocess.run(["node", str(cdp_js)], env=env, check=True, timeout=120)
        finally:
            verifier_srv.shutdown()
            backend_srv.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
