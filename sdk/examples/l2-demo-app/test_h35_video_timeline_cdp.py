#!/usr/bin/env python3
"""
ProofCam Milestone H35.4 — Flagship Standalone L2 Offline Video Timeline Integration Suite
(`sdk/examples/l2-demo-app/test_h35_video_timeline_cdp.py`).

Proves the complete developer platform + offline Passport + interactive video timeline architecture
in ONE independent L2 application (`sdk/examples/l2-demo-app/`) running inside Real Headless Chrome:
  1. Generates a real 6-second TileWM v2.1 signed silent MP4 (`exact.mp4`) + real PortableBundleV1 Passport
     plus a fractional 6.20-second signed MP4 (`exact_620.mp4` + Passport -> 7 signed segments, final
     segment `00:06.0–00:06.2`), AND 3 genuine FFmpeg derivatives:
       - `transcoded.mp4` (H.264 social re-encode)
       - `trimmed.mp4` (genuine 4s clip from 00:02..00:06)
       - `spliced.mp4` (genuine mid-clip splice replacing 00:02..00:04 with foreign scene)
  2. Opens `sdk/examples/l2-demo-app/index.html` under STRICT CSP (`script-src 'self'; style-src 'self'`).
  3. Loads Passport and COMPLETELY DISCONNECTS Chrome's network (`offline: true`).
  4. Exact silent MP4 -> `GREEN_EXACT_VIDEO_VERIFIED`, creator shown, 6 exact segments, AND honest silent
     audio disclosure ("contains no audio track" — P1-1 regression!).
  5. Exact fractional 6.20s MP4 -> `GREEN_EXACT_VIDEO_VERIFIED`, 7 segments, final segment labeled
     `00:06.0–00:06.2`, seeking to actual signed anchor `6.1s` (P1-2 regression!).
  6. Transcoded MP4 -> `BLUE_STRONG_VIDEO_MATCH`, honest derivative audio notice displayed.
  7. Trimmed MP4 -> `BLUE_PARTIAL_VIDEO_MATCH`, clicks matched segment `00:02` -> asserts accurate
     `<video>` seek (`currentTime ~ 2.5s`), candidate -> source (`00:02 -> 00:04`), keyboard `ArrowRight`/`End`,
     and `>= 52px × 44px` segment target!
  8. Spliced MP4 -> `AMBER_VIDEO_VISUAL_DIFFERENCES`, confirms creator attribution STRICTLY WITHHELD
     (`No verified creator attribution` + `devJson.creator === null`) and altered segments highlighted!
  9. P1-3 Thumbnail clearing regression: switches from rendered Video A thumbnail to invalid/unplayable
     state and proves Video A pixels are completely absent from `#segmentThumbCanvas`!
 10. Wire, storage & responsive audit: 0 network requests while offline, 0 persisted storage entries,
     0 CSP/JS errors, 0 horizontal overflow at 320px/390px/1440px, and optional screenshot export!
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric import ec
from PIL import Image

from benchmarks.matching.multiscale_v2 import compute_multiscale_v2
from benchmarks.video.test_video_v1_benchmark import (
    _encode_frames_to_mp4,
    _extract_1fps_anchor_frames,
    _synthesize_scene_frame,
)
from protocol.crypto_ref import cbor_canonical, cose_sign1_es256, derive_capability_keys, pubkey_to_sec1
from protocol.portable_bundle_v1 import encode_portable_bundle
from protocol.video_v1 import (
    VideoSegmentV1,
    apply_video_luma_delta_rgb,
    build_signed_video_receipt_v1,
    plan_video_segments,
    precompute_video_luma_delta_field,
)


def make_l2_static_handler():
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
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                "img-src 'self' blob:; media-src 'self' blob:;",
            )
            self.end_headers()
            self.wfile.write(body)

    return L2Handler


def _sign_video_and_passport(
    *,
    mp4_path: Path,
    secret: bytes,
    duration_ms: int,
    w: int,
    h: int,
    fps: int,
    audio_present: bool,
    segments: list[VideoSegmentV1],
    out_passport: Path,
) -> None:
    svc_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
    svc_kid = bytes.fromhex("55555555666677778888999999999999")
    dev_priv = ec.generate_private_key(ec.SECP256R1())
    dev_kid = hashlib.sha256(pubkey_to_sec1(dev_priv.public_key())).digest()[:16]
    creator_id = hashlib.sha256(b"@VideoWorkbenchDemo").digest()[:16]

    rcpt_cose, _local_stmt, secret, lookup_id = build_signed_video_receipt_v1(
        creator_id=creator_id,
        device_key_id=dev_kid,
        device_privkey=dev_priv,
        challenge_id=b"\x35" * 16,
        captured_at_iso="2026-12-28T07:00:00Z",
        camera_mode="rear_lidar",
        overall_depth_evidence="consistentWith3DScene",
        depth_policy_v=1,
        final_mp4_sha256=hashlib.sha256(mp4_path.read_bytes()).digest(),
        width=w,
        height=h,
        duration_ms=duration_ms,
        nominal_fps=fps,
        codec="h264",
        audio_present=audio_present,
        segments=segments,
        secret=secret,
    )
    acc = {
        "v": 1,
        "registered_at": "2026-12-28T07:00:05Z",
        "creator_binding_id": "binding-h35-workbench-video",
        "receipt_cose_sha256": hashlib.sha256(rcpt_cose).digest(),
        "attestation_verified": True,
        "device_enrollment_id": "enroll-h35-workbench-video",
        "service_signing_key_id": svc_kid,
        "attestation_environment": "development_simulation",
        "attestation_policy_version": 1,
    }
    acc_cose = cose_sign1_es256(cbor_canonical(acc), svc_priv, svc_kid)
    binding = {
        "v": 1,
        "binding_id": "binding-h35-workbench-video",
        "creator_id": creator_id,
        "device_key_id": dev_kid,
        "device_pubkey_sec1": pubkey_to_sec1(dev_priv.public_key()),
        "verified_handle": "@VideoWorkbenchDemo",
        "display_name": "Workbench Video Creator",
        "verified_official_links": ["https://creator.example/"],
        "verification_method": "dns_txt_v1",
        "issued_at": "2026-12-26T00:00:00Z",
        "valid_until": "2027-12-26T00:00:00Z",
        "is_test_fixture": True,
        "service_signing_key_id": svc_kid,
    }
    bind_cose = cose_sign1_es256(cbor_canonical(binding), svc_priv, svc_kid)

    passport_obj = encode_portable_bundle(
        secret=secret,
        receipt_cose=rcpt_cose,
        acceptance_cose=acc_cose,
        creator_binding_cose=bind_cose,
        transparency_attachments=[],
    )
    out_passport.write_text(json.dumps(passport_obj, indent=2) + "\n", encoding="utf-8")


def build_video_fixtures(tmp: Path) -> dict[str, str]:
    w, h, fps, dur_s = 960, 720, 24, 6
    secret = hashlib.sha256(b"proofcam-h35-offline-video-workbench-secret").digest()[:16]

    # 1. Synthesize 6.00s silent 960x720 TileWM v2.1 watermarked MP4
    delta = precompute_video_luma_delta_field(w, h, secret, alpha=1.65, video_range=False)
    orig_frames = []
    for fi in range(dur_s * fps):
        base = _synthesize_scene_frame(w, h, fi / fps, foreign=False)
        orig_frames.append(apply_video_luma_delta_rgb(base, delta))

    exact_mp4 = tmp / "exact.mp4"
    _encode_frames_to_mp4(orig_frames, fps, exact_mp4, crf=18)

    anchors = _extract_1fps_anchor_frames(exact_mp4, dur_s)
    segments = [
        VideoSegmentV1(
            idx=idx,
            start_ms=idx * 1000,
            end_ms=(idx + 1) * 1000,
            anchor_ms=idx * 1000 + 500,
            visual_desc=compute_multiscale_v2(Image.fromarray(frame_rgb)).to_bytes(),
        )
        for idx, frame_rgb in enumerate(anchors)
    ]
    passport_path = tmp / "video-workbench.proofcam.json"
    _sign_video_and_passport(
        mp4_path=exact_mp4,
        secret=secret,
        duration_ms=6000,
        w=w,
        h=h,
        fps=fps,
        audio_present=False,
        segments=segments,
        out_passport=passport_path,
    )

    # 2. Synthesize fractional 6.20s (149 frames @ 24fps) exact MP4 -> 7 signed segments (final 00:06.0–00:06.2)!
    secret_620 = hashlib.sha256(b"proofcam-h35-fractional-6200ms-secret").digest()[:16]
    delta_620 = precompute_video_luma_delta_field(w, h, secret_620, alpha=1.65, video_range=False)
    frames_620 = []
    for fi in range(149):  # 149 / 24 = 6.208s
        base = _synthesize_scene_frame(w, h, fi / fps, foreign=False)
        frames_620.append(apply_video_luma_delta_rgb(base, delta_620))
    exact_620_mp4 = tmp / "exact_620.mp4"
    _encode_frames_to_mp4(frames_620, fps, exact_620_mp4, crf=18)

    plan_620 = plan_video_segments(6200)
    assert len(plan_620) == 7 and plan_620[6] == (6, 6000, 6200, 6100)
    segs_620 = []
    for idx, s_ms, e_ms, a_ms in plan_620:
        fi = min(len(frames_620) - 1, int(round((a_ms / 1000.0) * fps)))
        segs_620.append(
            VideoSegmentV1(
                idx=idx,
                start_ms=s_ms,
                end_ms=e_ms,
                anchor_ms=a_ms,
                visual_desc=compute_multiscale_v2(Image.fromarray(frames_620[fi])).to_bytes(),
            )
        )
    passport_620_path = tmp / "video-620.proofcam.json"
    _sign_video_and_passport(
        mp4_path=exact_620_mp4,
        secret=secret_620,
        duration_ms=6200,
        w=w,
        h=h,
        fps=fps,
        audio_present=True,
        segments=segs_620,
        out_passport=passport_620_path,
    )

    # 3. Genuine FFmpeg derivatives of 6.00s clip:
    transcoded_mp4 = tmp / "transcoded.mp4"
    subprocess.run(
        [
            "ffmpeg", "-y", "-loglevel", "error", "-i", str(exact_mp4),
            "-c:v", "libx264", "-preset", "veryfast", "-crf", "26",
            "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(transcoded_mp4),
        ],
        check=True,
    )

    trimmed_mp4 = tmp / "trimmed.mp4"
    subprocess.run(
        [
            "ffmpeg", "-y", "-loglevel", "error", "-ss", "2.0", "-t", "4.0", "-i", str(exact_mp4),
            "-c:v", "libx264", "-preset", "veryfast", "-crf", "23",
            "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(trimmed_mp4),
        ],
        check=True,
    )

    spliced_frames = list(orig_frames)
    for fi in range(2 * fps, 4 * fps):
        foreign_base = _synthesize_scene_frame(w, h, fi / fps, foreign=True)
        spliced_frames[fi] = apply_video_luma_delta_rgb(foreign_base, delta)
    spliced_mp4 = tmp / "spliced.mp4"
    _encode_frames_to_mp4(spliced_frames, fps, spliced_mp4, crf=20)

    return {
        "passport": str(passport_path),
        "exact": str(exact_mp4),
        "passport620": str(passport_620_path),
        "exact620": str(exact_620_mp4),
        "transcoded": str(transcoded_mp4),
        "trimmed": str(trimmed_mp4),
        "spliced": str(spliced_mp4),
    }


CDP_RUNNER = r"""
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";

const CFG = JSON.parse(process.env.PROOFCAM_H35_CFG);
const SCREENSHOT_DIR = process.env.PROOFCAM_H35_SCREENSHOT_DIR || "";
if (SCREENSHOT_DIR) fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }
function findChrome() {
  for (const c of ["google-chrome-stable", "google-chrome", "chromium", "chromium-browser"]) {
    try { const p = execFileSync("which", [c], { encoding: "utf8" }).trim(); if (p) return p; } catch {}
  }
  throw new Error("No Chrome binary found");
}
async function getFreePort() {
  return new Promise((res, rej) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => res(p)); });
    s.on("error", rej);
  });
}
async function waitTarget(port) {
  const t0 = Date.now();
  while (Date.now() - t0 < 25000) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/json/list`);
      if (r.ok) {
        const list = await r.json();
        const pg = list.find((x) => x.type === "page" && x.webSocketDebuggerUrl);
        if (pg) return pg.webSocketDebuggerUrl;
      }
    } catch {}
    await sleep(120);
  }
  throw new Error("Timed out waiting for CDP target");
}

class Cdp {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.id = 0;
    this.pending = new Map();
    this.listeners = new Map();
    this.ready = new Promise((res, rej) => {
      this.ws.addEventListener("open", res);
      this.ws.addEventListener("error", rej);
    });
    this.ws.addEventListener("message", (ev) => {
      const m = JSON.parse(String(ev.data));
      if (m.id && this.pending.has(m.id)) {
        const { resolve, reject } = this.pending.get(m.id);
        this.pending.delete(m.id);
        if (m.error) reject(new Error(m.error.message));
        else resolve(m.result);
      } else if (m.method && this.listeners.has(m.method)) {
        for (const fn of this.listeners.get(m.method)) fn(m.params);
      }
    });
  }
  on(m, fn) { if (!this.listeners.has(m)) this.listeners.set(m, []); this.listeners.get(m).push(fn); }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async evalJs(expression) {
    const r = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(`JS exception: ${JSON.stringify(r.exceptionDetails)}`);
    return r.result?.value;
  }
  close() { try { this.ws.close(); } catch {} }
}

async function main() {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofcam-h35-cdp-"));
  const cdpPort = await getFreePort();
  let chrome = null;
  let cdp = null;
  try {
    chrome = spawn(findChrome(), [
      "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
      "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
      `--remote-debugging-port=${cdpPort}`, `--user-data-dir=${path.join(workDir, "profile")}`,
      "about:blank",
    ], { stdio: "ignore" });

    cdp = new Cdp(await waitTarget(cdpPort));
    await cdp.ready;
    await cdp.send("Page.enable");
    await cdp.send("Network.enable");
    await cdp.send("DOM.enable");
    await cdp.send("Runtime.enable");

    const allReqs = [];
    const errors = [];
    cdp.on("Network.requestWillBeSent", (p) => allReqs.push({ url: p.request.url, method: p.request.method }));
    cdp.on("Runtime.exceptionThrown", (p) => errors.push(p.exceptionDetails?.text || "Runtime exception"));
    cdp.on("Runtime.consoleAPICalled", (p) => {
      if (p.type === "error") errors.push(p.args.map((a) => a.value || a.description).join(" "));
    });

    // 1. Open standalone L2 Workbench
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    await cdp.send("Page.navigate", { url: CFG.appUrl });
    for (let i = 0; i < 80; i++) {
      await sleep(50);
      if (await cdp.evalJs(`document.readyState === "complete" && Boolean(document.getElementById("passportInput"))`)) break;
    }

    const loadedIndex = allReqs.some((r) => r.url.endsWith("/sdk/index.mjs"));
    if (!loadedIndex) throw new Error(`Expected /sdk/index.mjs to be loaded; saw ${JSON.stringify(allReqs)}`);
    const limitsTxt = await cdp.evalJs(`document.getElementById("mediaLimitsLine")?.textContent || ""`);
    if (!limitsTxt.includes("128 MiB")) throw new Error(`Expected SDK-derived 128 MiB limit, got "${limitsTxt}"`);

    async function loadPassport(passportPath) {
      const doc = await cdp.send("DOM.getDocument", { depth: -1 });
      const node = await cdp.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector: "#passportInput" });
      await cdp.send("DOM.setFileInputFiles", { nodeId: node.nodeId, files: [passportPath] });
      for (let i = 0; i < 60; i++) {
        await sleep(50);
        const txt = await cdp.evalJs(`document.getElementById("passportStateLine")?.textContent || ""`);
        if (txt.includes("Offline Passport loaded")) return;
      }
      throw new Error(`Passport failed to load: ${passportPath}`);
    }

    // 2. Load 6.00s silent Passport & DISCONNECT CHROME NETWORK COMPLETELY!
    await loadPassport(CFG.passport);
    await cdp.send("Network.emulateNetworkConditions", {
      offline: true, latency: 0, downloadThroughput: 0, uploadThroughput: 0,
    });
    const reqsAtOffline = allReqs.length;

    async function verifyVideo(filePath) {
      const doc = await cdp.send("DOM.getDocument", { depth: -1 });
      const inp = await cdp.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector: "#mediaInput" });
      await cdp.send("DOM.setFileInputFiles", { nodeId: inp.nodeId, files: [filePath] });
      await sleep(80);
      await cdp.evalJs(`document.getElementById("verifyBtn").click()`);
      for (let i = 0; i < 400; i++) {
        await sleep(80);
        const st = await cdp.evalJs(`(() => {
          const status = document.getElementById("statusLine")?.textContent || "";
          const sec = document.getElementById("resultSection");
          if (!status.startsWith("Done") || !sec || sec.classList.contains("hidden")) return null;
          return {
            status,
            pill: document.getElementById("verdictPill")?.textContent || "",
            headline: document.getElementById("verdictHeadline")?.textContent || "",
            creator: document.getElementById("creatorLine")?.textContent || "",
            timelineHidden: document.getElementById("videoWorkbenchPanel")?.classList.contains("hidden"),
            segLabels: Array.from(document.querySelectorAll("#videoTimelineBar .tl-seg")).map((b) => b.textContent),
            audioNotice: document.getElementById("videoAudioNotice")?.textContent || "",
            devJson: JSON.parse(document.getElementById("devJsonPre")?.textContent || "{}"),
          };
        })()`);
        if (st) return st;
      }
      const errStatus = await cdp.evalJs(`document.getElementById("statusLine")?.textContent || ""`);
      throw new Error(`Timed out verifying ${filePath}; status="${errStatus}"`);
    }

    // 3. Exact 6.00s silent MP4 -> GREEN_EXACT_VIDEO_VERIFIED + honest silent audio disclosure (P1-1!)
    const exactRes = await verifyVideo(CFG.exact);
    if (
      exactRes.pill !== "GREEN_EXACT_VIDEO_VERIFIED" ||
      !exactRes.creator.includes("@VideoWorkbenchDemo") ||
      exactRes.timelineHidden ||
      exactRes.segLabels.length !== 6 ||
      !exactRes.audioNotice.includes("contains no audio track") ||
      exactRes.audioNotice.includes("including the signed audio track") ||
      exactRes.devJson.networkUsed !== false
    ) {
      throw new Error(`P1-1 Exact silent MP4 offline failed: ${JSON.stringify(exactRes)}`);
    }

    // 4. Fractional 6.20s exact MP4 -> 7 signed segments, final segment `00:06.0–00:06.2`, exact with-audio disclosure (P1-2!)
    await loadPassport(CFG.passport620);
    const exact620Res = await verifyVideo(CFG.exact620);
    if (
      exact620Res.pill !== "GREEN_EXACT_VIDEO_VERIFIED" ||
      exact620Res.segLabels.length !== 7 ||
      exact620Res.segLabels[6] !== "00:06.0–00:06.2" ||
      !exact620Res.audioNotice.includes("including the signed audio track")
    ) {
      throw new Error(`P1-2 Fractional 6.20s exact MP4 failed: ${JSON.stringify(exact620Res)}`);
    }
    // Click 7th fractional segment and verify seek to actual signed anchor 6.10s!
    await cdp.evalJs(`document.querySelectorAll("#videoTimelineBar .tl-seg")[6].click()`);
    let seek620 = null;
    for (let i = 0; i < 60; i++) {
      await sleep(60);
      seek620 = await cdp.evalJs(`({
        t: Number((document.getElementById("previewVideo")?.currentTime || 0).toFixed(2)),
        times: document.getElementById("inspectorTimes")?.textContent || "",
      })`);
      if (seek620.t >= 5.95) break;
    }
    if (seek620.t < 5.95 || !seek620.times.includes("00:06.0–00:06.2") || !seek620.times.includes("6.10s")) {
      throw new Error(`Fractional 6.20s anchor seek failed: ${JSON.stringify(seek620)}`);
    }

    // Switch back to 6.00s Passport for derivative suite
    await loadPassport(CFG.passport);

    // 5. Transcoded MP4 -> BLUE_STRONG_VIDEO_MATCH + audio limitation disclosed
    const transRes = await verifyVideo(CFG.transcoded);
    if (
      transRes.pill !== "BLUE_STRONG_VIDEO_MATCH" ||
      !transRes.creator.includes("@VideoWorkbenchDemo") ||
      !transRes.audioNotice.includes("Audio authenticity is not verified")
    ) {
      throw new Error(`Transcoded MP4 offline failed: ${JSON.stringify(transRes)}`);
    }

    // 6. Trimmed MP4 -> BLUE_PARTIAL_VIDEO_MATCH + interactive segment seek + keyboard nav + >=52x44 target!
    const trimRes = await verifyVideo(CFG.trimmed);
    if (
      trimRes.pill !== "BLUE_PARTIAL_VIDEO_MATCH" ||
      !trimRes.creator.includes("@VideoWorkbenchDemo") ||
      trimRes.segLabels.length < 3
    ) {
      throw new Error(`Trimmed MP4 offline failed: ${JSON.stringify(trimRes)}`);
    }

    await cdp.evalJs(`document.querySelector('#videoTimelineBar .tl-seg[data-cand-sec="2"]').click()`);
    let seekState = null;
    for (let i = 0; i < 60; i++) {
      await sleep(60);
      seekState = await cdp.evalJs(`(() => {
        const v = document.getElementById("previewVideo");
        const btn = document.querySelector('#videoTimelineBar .tl-seg[data-cand-sec="2"]');
        const r = btn ? btn.getBoundingClientRect() : null;
        return {
          pressed: btn?.getAttribute("aria-pressed"),
          currentTime: Number((v?.currentTime || 0).toFixed(2)),
          inspectorTimes: document.getElementById("inspectorTimes")?.textContent || "",
          btnWidth: r ? Math.round(r.width) : 0,
          btnHeight: r ? Math.round(r.height) : 0,
        };
      })()`);
      if (seekState.currentTime >= 2.0 && seekState.currentTime <= 3.1) break;
    }
    if (
      seekState.pressed !== "true" ||
      seekState.currentTime < 2.0 ||
      seekState.currentTime > 3.1 ||
      !seekState.inspectorTimes.includes("Candidate: 00:02") ||
      !seekState.inspectorTimes.includes("Signed source: 00:04") ||
      seekState.btnWidth < 52 ||
      seekState.btnHeight < 44
    ) {
      throw new Error(`Interactive segment seek failed: ${JSON.stringify(seekState)}`);
    }

    // Keyboard ArrowRight & End navigation on timeline!
    const kbdTl = await cdp.evalJs(`(() => {
      const b2 = document.querySelector('#videoTimelineBar .tl-seg[data-cand-sec="2"]');
      b2.focus();
      b2.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
      const afterRight = document.activeElement?.dataset?.candSec;
      document.activeElement.dispatchEvent(new KeyboardEvent("keydown", { key: "Home", bubbles: true }));
      const afterHome = document.activeElement?.dataset?.candSec;
      return { afterRight, afterHome };
    })()`);
    if (kbdTl.afterRight !== "3" || kbdTl.afterHome !== "0") {
      throw new Error(`Timeline keyboard navigation failed: ${JSON.stringify(kbdTl)}`);
    }

    if (SCREENSHOT_DIR) {
      await cdp.evalJs(`document.querySelector('#videoTimelineBar .tl-seg[data-cand-sec="2"]').click(); document.getElementById("resultSection").scrollIntoView({ behavior: "instant", block: "start" });`);
      await sleep(160);
      const s1 = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
      fs.writeFileSync(path.join(SCREENSHOT_DIR, "workbench-timeline-1440px.png"), Buffer.from(s1.data, "base64"));
    }

    // 7. Spliced MP4 -> AMBER_VIDEO_VISUAL_DIFFERENCES + creator attribution STRICTLY WITHHELD!
    const spliceRes = await verifyVideo(CFG.spliced);
    if (
      spliceRes.pill !== "AMBER_VIDEO_VISUAL_DIFFERENCES" ||
      spliceRes.creator !== "No verified creator attribution" ||
      spliceRes.devJson.creator !== null ||
      spliceRes.devJson.findings?.attribution !== "unconfirmed_association"
    ) {
      throw new Error(`Spliced Amber MP4 offline attribution guard failed: ${JSON.stringify(spliceRes)}`);
    }
    const alteredCount = await cdp.evalJs(`document.querySelectorAll('#videoTimelineBar .tl-seg[data-status="altered"]').length`);
    if (alteredCount < 1) throw new Error("Expected at least 1 altered Amber segment on spliced timeline");

    // Wait for thumbnail to draw on Video A (spliced), confirm non-blank canvas, then verify P1-3 clearing on invalidation!
    let drewVideoA = false;
    for (let i = 0; i < 40; i++) {
      await sleep(60);
      drewVideoA = await cdp.evalJs(`(() => {
        const c = document.getElementById("segmentThumbCanvas");
        const d = c.getContext("2d").getImageData(0, 0, c.width, c.height).data;
        let bright = 0;
        for (let i = 0; i < d.length; i += 16) if (d[i] > 40 || d[i+1] > 40 || d[i+2] > 40) bright++;
        return bright > 20;
      })()`);
      if (drewVideoA) break;
    }
    if (!drewVideoA) throw new Error("Expected spliced video thumbnail to render on canvas");

    if (SCREENSHOT_DIR) {
      await cdp.evalJs(`document.getElementById("resultSection").scrollIntoView({ behavior: "instant", block: "start" })`);
      await sleep(80);
      const s2 = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
      fs.writeFileSync(path.join(SCREENSHOT_DIR, "workbench-amber-1440px.png"), Buffer.from(s2.data, "base64"));
    }

    // Responsive 320px, 390px, 1440px overflow check + mobile Amber timeline screenshot!
    for (const vp of [{ w: 320, h: 568, mob: true }, { w: 390, h: 844, mob: true }, { w: 1440, h: 900, mob: false }]) {
      await cdp.send("Emulation.setDeviceMetricsOverride", { width: vp.w, height: vp.h, deviceScaleFactor: vp.mob ? 2 : 1, mobile: vp.mob });
      await sleep(60);
      const ov = await cdp.evalJs(`document.documentElement.scrollWidth > window.innerWidth + 1`);
      if (ov) throw new Error(`L2 Workbench horizontal overflow at ${vp.w}px!`);
      if (SCREENSHOT_DIR && vp.w === 390) {
        await cdp.evalJs(`document.getElementById("resultSection").scrollIntoView({ behavior: "instant", block: "start" })`);
        await sleep(60);
        const s3 = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
        fs.writeFileSync(path.join(SCREENSHOT_DIR, "workbench-amber-390px.png"), Buffer.from(s3.data, "base64"));
      }
    }

    // 8. P1-3 Stale thumbnail clearing regression: trigger invalidation via config change ->
    //    canvas MUST be cleared to dark background (0 bright pixels from Video A survive)!
    await cdp.evalJs(`(() => {
      const sel = document.getElementById("envSelect");
      sel.value = "production";
      sel.dispatchEvent(new Event("change"));
    })()`);
    await sleep(60);
    const staleBright = await cdp.evalJs(`(() => {
      const c = document.getElementById("segmentThumbCanvas");
      const d = c.getContext("2d").getImageData(0, 0, c.width, c.height).data;
      let bright = 0;
      for (let i = 0; i < d.length; i += 16) if (d[i] > 40 || d[i+1] > 40 || d[i+2] > 40) bright++;
      return bright;
    })()`);
    if (staleBright !== 0) {
      throw new Error(`P1-3 Stale thumbnail pixels survived invalidation: ${staleBright} bright pixels remained!`);
    }

    // 9. Zero offline network requests + zero persisted storage + zero CSP/JS errors!
    const offlineReqs = allReqs.slice(reqsAtOffline).filter((r) => !r.url.startsWith("blob:") && !r.url.startsWith("data:"));
    if (offlineReqs.length !== 0) {
      throw new Error(`Offline L2 verification leaked network requests: ${JSON.stringify(offlineReqs)}`);
    }
    const storageLeak = await cdp.evalJs(`(async () => {
      const ls = localStorage.length;
      const ss = sessionStorage.length;
      const dbs = typeof indexedDB.databases === "function" ? (await indexedDB.databases()).length : 0;
      return { ls, ss, dbs };
    })()`);
    if (storageLeak.ls !== 0 || storageLeak.ss !== 0 || storageLeak.dbs !== 0) {
      throw new Error(`Persisted media/Passport storage leak detected: ${JSON.stringify(storageLeak)}`);
    }
    if (errors.length > 0) {
      throw new Error(`L2 Workbench CSP/JS errors: ${errors.join("; ")}`);
    }

    console.log("✅ ALL H35.1 STANDALONE L2 OFFLINE VIDEO TIMELINE GATES PASSED!");
    console.log(`   - P1-1 Silent Exact MP4      -> "contains no audio track" (never falsely claims signed audio)`);
    console.log(`   - P1-2 Fractional 6.20s MP4  -> 7 signed segments (final 00:06.0–00:06.2, seek=${seek620.t}s, with-audio copy)`);
    console.log(`   - Interactive Timeline Seek  -> 00:02 -> 00:04 (${seekState.currentTime}s, ${seekState.btnWidth}x${seekState.btnHeight}px, ArrowRight/Home)`);
    console.log(`   - P1-3 Thumbnail Clearing    -> 0 stale pixels after invalidation + Amber attribution strictly withheld`);
    console.log(`   - Privacy & Responsive       -> 0 offline requests, 0 storage leaks, 0 overflow (320/390/1440px), 0 CSP/JS errors`);
  } finally {
    if (cdp) cdp.close();
    if (chrome && chrome.exitCode === null) {
      chrome.kill("SIGTERM");
      const t0 = Date.now();
      while (chrome.exitCode === null && Date.now() - t0 < 5000) await sleep(80);
      if (chrome.exitCode === null) chrome.kill("SIGKILL");
      await sleep(120);
    }
    fs.rmSync(workDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

main().catch((err) => {
  console.error("❌ H35.1 L2 Offline Video Timeline Suite FAILED:", err);
  process.exit(1);
});
"""


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="proofcam-h35-vid-") as td:
        tmp = Path(td)
        fixtures = build_video_fixtures(tmp)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_l2_static_handler())
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            runner_path = tmp / "run_h35_cdp.mjs"
            runner_path.write_text(CDP_RUNNER, encoding="utf-8")
            cfg = {
                "appUrl": f"http://127.0.0.1:{port}/sdk/examples/l2-demo-app/index.html",
                **fixtures,
            }
            env = {**os.environ, "PROOFCAM_H35_CFG": json.dumps(cfg)}
            subprocess.run(["node", str(runner_path)], env=env, check=True)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    main()
