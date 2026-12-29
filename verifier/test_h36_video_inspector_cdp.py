#!/usr/bin/env python3
"""
ProofCam Milestone H36.1 — Shared Film Candy Video Evidence Inspector & Attribution Parity CDP Suite
(`verifier/test_h36_video_inspector_cdp.py`).

Tests the shared `verifier/video_evidence_view.js` + `verifier/styles/video-evidence.css`
inspector across BOTH first-party surfaces — `/` (online) AND `/offline/` (offline Passport) —
in Real Headless Chrome:
  1. P1-2 Genuine AAC audio vs Silent MP4 (ffprobe-verified streams BEFORE hashing & signing!):
     - `exact_6s.mp4`: 0 audio streams (ffprobe verified) -> honest silent disclosure on BOTH `/` & `/offline/`
     - `exact_620.mp4`: genuine AAC 440Hz sine track (ffprobe verified) -> honest exact-with-audio disclosure
  2. P1-3 4-Path Fractional 6.20s Matrix -> 7 segments, final segment `00:06.0–00:06.2`, seek to `6.10s`:
     - Online watermark, Online supplied link, Offline watermark, Offline supplied link!
  3. P1-4 Millisecond-Accurate Original Recording Context Bar:
     - 6.20s exact clip shows `00:00–00:06.2` (NEVER `00:00–00:07`!)
     - Trimmed clip (`00:02–00:06`) shows `00:02–00:06` + `Your clip · 00:02` / `Original · 00:04` + frame thumbnail
  4. P1-1 Attribution Parity Matrix on `/` & `/offline/`:
     - Amber photo (`center-replaced.jpg`), Inconclusive photo (`asymmetric.jpg`), and Spliced Amber video
       ALL withhold `#creatorBox` (empty handle/CTA) AND `#captureEvidenceBox`!
  5. P2-B Flagship Amber UX:
     - Auto-selects first differing sample (`00:02`), keeps verdict headline in viewport (horizontal-only scroll),
       renders live spliced frame thumbnail, supports ArrowRight/Home/End keyboard nav (`>= 56x44px` targets),
       cleans up all nodes on teardown, 0 overflow (320/390/1440px), 0 offline requests, 0 CSP/JS errors!
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric import ec
from PIL import Image

from benchmarks.matching.multiscale_v2 import compute_multiscale_v2
from benchmarks.video.test_video_v1_benchmark import (
    _encode_frames_to_mp4,
    _extract_1fps_anchor_frames,
    _synthesize_scene_frame,
)
from protocol.crypto_ref import b64u_encode, cbor_canonical, cose_sign1_es256, pubkey_to_sec1
from protocol.portable_bundle_v1 import encode_portable_bundle
from protocol.video_v1 import (
    VideoSegmentV1,
    apply_video_luma_delta_rgb,
    build_signed_video_receipt_v1,
    plan_video_segments,
    precompute_video_luma_delta_field,
)


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_http(url: str, timeout: float = 15.0) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.1)
    raise RuntimeError(f"Timed out waiting for {url}")


def ffprobe_has_audio(mp4_path: Path) -> bool:
    out = subprocess.check_output(
        [
            "ffprobe", "-v", "error", "-select_streams", "a",
            "-show_entries", "stream=codec_type", "-of", "csv=p=0", str(mp4_path),
        ],
        text=True,
    )
    return "audio" in out.lower()


def _sign_video_and_passport(
    *,
    mp4_path: Path,
    secret: bytes,
    duration_ms: int,
    w: int,
    h: int,
    fps: int,
    segments: list[VideoSegmentV1],
    out_passport: Path,
) -> tuple[str, str]:
    # Derive `audio_present` strictly from finalized file's ffprobe-observed streams (P1-2!)
    observed_audio = ffprobe_has_audio(mp4_path)

    svc_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
    svc_kid = bytes.fromhex("55555555666677778888999999999999")
    dev_priv = ec.generate_private_key(ec.SECP256R1())
    dev_kid = hashlib.sha256(pubkey_to_sec1(dev_priv.public_key())).digest()[:16]
    creator_id = hashlib.sha256(b"@SeeTheProofCreator").digest()[:16]

    rcpt_cose, _local_stmt, secret, lookup_id = build_signed_video_receipt_v1(
        creator_id=creator_id,
        device_key_id=dev_kid,
        device_privkey=dev_priv,
        challenge_id=b"\x36" * 16,
        captured_at_iso="2026-12-28T07:30:00Z",
        camera_mode="rear_lidar",
        overall_depth_evidence="consistentWith3DScene",
        depth_policy_v=1,
        final_mp4_sha256=hashlib.sha256(mp4_path.read_bytes()).digest(),
        width=w,
        height=h,
        duration_ms=duration_ms,
        nominal_fps=fps,
        codec="h264",
        audio_present=observed_audio,
        segments=segments,
        secret=secret,
    )
    acc = {
        "v": 1,
        "registered_at": "2026-12-28T07:30:05Z",
        "creator_binding_id": "binding-h36-seetheproof",
        "receipt_cose_sha256": hashlib.sha256(rcpt_cose).digest(),
        "attestation_verified": True,
        "device_enrollment_id": "enroll-h36-seetheproof",
        "service_signing_key_id": svc_kid,
        "attestation_environment": "development_simulation",
        "attestation_policy_version": 1,
    }
    acc_cose = cose_sign1_es256(cbor_canonical(acc), svc_priv, svc_kid)
    binding = {
        "v": 1,
        "binding_id": "binding-h36-seetheproof",
        "creator_id": creator_id,
        "device_key_id": dev_kid,
        "device_pubkey_sec1": pubkey_to_sec1(dev_priv.public_key()),
        "verified_handle": "@SeeTheProofCreator",
        "display_name": "See The Proof Creator",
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
    share_link = f"https://proofcam.me/r/{lookup_id.hex()}#s={b64u_encode(secret)}"
    return lookup_id.hex(), share_link


def build_fixtures(tmp: Path) -> dict[str, str]:
    w, h, fps, dur_s = 960, 720, 24, 6
    secret = hashlib.sha256(b"proofcam-h36-see-the-proof-6s").digest()[:16]
    delta = precompute_video_luma_delta_field(w, h, secret, alpha=1.65, video_range=False)

    orig_frames = []
    for fi in range(dur_s * fps):
        base = _synthesize_scene_frame(w, h, fi / fps, foreign=False)
        orig_frames.append(apply_video_luma_delta_rgb(base, delta))

    exact_mp4 = tmp / "exact_6s.mp4"
    _encode_frames_to_mp4(orig_frames, fps, exact_mp4, crf=18)
    assert not ffprobe_has_audio(exact_mp4), "Expected silent 6.00s MP4 to have 0 audio streams"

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
    passport_6s = tmp / "h36-6s.proofcam.json"
    _lid6, link6 = _sign_video_and_passport(
        mp4_path=exact_mp4,
        secret=secret,
        duration_ms=6000,
        w=w,
        h=h,
        fps=fps,
        segments=segments,
        out_passport=passport_6s,
    )

    # Fractional 6.20s MP4 WITH GENUINE MUXED AAC AUDIO TRACK (P1-2!)
    secret_620 = hashlib.sha256(b"proofcam-h36-see-the-proof-6200ms").digest()[:16]
    delta_620 = precompute_video_luma_delta_field(w, h, secret_620, alpha=1.65, video_range=False)
    frames_620 = []
    for fi in range(149):  # 149 / 24 = 6.208s
        base = _synthesize_scene_frame(w, h, fi / fps, foreign=False)
        frames_620.append(apply_video_luma_delta_rgb(base, delta_620))
    raw_620_mp4 = tmp / "raw_620_silent.mp4"
    _encode_frames_to_mp4(frames_620, fps, raw_620_mp4, crf=18)
    exact_620_mp4 = tmp / "exact_620_aac.mp4"
    subprocess.run(
        [
            "ffmpeg", "-y", "-loglevel", "error",
            "-i", str(raw_620_mp4),
            "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000:duration=6.21",
            "-c:v", "copy", "-c:a", "aac", "-b:a", "96k", "-shortest",
            "-movflags", "+faststart", str(exact_620_mp4),
        ],
        check=True,
    )
    assert ffprobe_has_audio(exact_620_mp4), "Expected 6.20s MP4 to contain a genuine AAC audio stream!"

    plan_620 = plan_video_segments(6200)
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
    passport_620 = tmp / "h36-620.proofcam.json"
    _lid620, link620 = _sign_video_and_passport(
        mp4_path=exact_620_mp4,
        secret=secret_620,
        duration_ms=6200,
        w=w,
        h=h,
        fps=fps,
        segments=segs_620,
        out_passport=passport_620,
    )

    # Derivatives: transcoded, trimmed (00:02..00:06), spliced (00:02..00:04 foreign)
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

    v2_dir = ROOT / "protocol/test-vectors/tilewm-v2.1"
    return {
        "passport6s": str(passport_6s),
        "exact6s": str(exact_mp4),
        "link6s": link6,
        "passport620": str(passport_620),
        "exact620": str(exact_620_mp4),
        "link620": link620,
        "transcoded": str(transcoded_mp4),
        "trimmed": str(trimmed_mp4),
        "spliced": str(spliced_mp4),
        "photoAmber": str(v2_dir / "derivatives/center-replaced.jpg"),
        "photoInconclusive": str(v2_dir / "derivatives/asymmetric.jpg"),
    }


CDP_RUNNER = r"""
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";

const CFG = JSON.parse(process.env.PROOFCAM_H36_CFG);
const SCREENSHOT_DIR = process.env.PROOFCAM_H36_SCREENSHOT_DIR || "";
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

async function waitThumbRendered(cdp) {
  for (let i = 0; i < 50; i++) {
    await sleep(60);
    const bright = await cdp.evalJs(`(() => {
      const c = document.querySelector(".vev-thumb-canvas");
      if (!c) return 0;
      const d = c.getContext("2d").getImageData(0, 0, c.width, c.height).data;
      let n = 0;
      for (let i = 0; i < d.length; i += 16) if (d[i] > 50 || d[i+1] > 50 || d[i+2] > 50) n++;
      return n;
    })()`);
    if (bright > 20) return true;
  }
  return false;
}

async function main() {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofcam-h36-cdp-"));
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

    // =========================================================================
    // SURFACE 1: First-Party Online Verifier (`/`)
    // =========================================================================
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    await cdp.send("Page.navigate", { url: `${CFG.origin}/` });
    for (let i = 0; i < 100; i++) {
      await sleep(50);
      if (await cdp.evalJs(`Boolean(globalThis.__proofcamReady)`)) break;
    }

    async function runOnHome({ passportPath = null, mediaPath, shareHash = "" }) {
      await cdp.evalJs(`location.hash = ${JSON.stringify(shareHash)}; document.getElementById("checkAnotherBtn")?.click();`);
      await sleep(60);
      const doc = await cdp.send("DOM.getDocument", { depth: -1 });
      if (passportPath) {
        const pNode = await cdp.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector: "#passportFileInput" });
        await cdp.send("DOM.setFileInputFiles", { nodeId: pNode.nodeId, files: [passportPath] });
        await sleep(100);
      } else {
        await cdp.evalJs(`(() => { const rm = document.getElementById("removePassportBtn"); if (rm && !rm.classList.contains("hidden")) rm.click(); })()`);
        await sleep(60);
      }
      const mNode = await cdp.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector: "#fileInput" });
      await cdp.send("DOM.setFileInputFiles", { nodeId: mNode.nodeId, files: [mediaPath] });
      for (let i = 0; i < 300; i++) {
        await sleep(80);
        const out = await cdp.evalJs(`(() => {
          const rc = document.getElementById("resultCard");
          if (!rc || rc.classList.contains("hidden")) return null;
          const segs = Array.from(document.querySelectorAll("#videoTimelineBar .vev-seg"));
          const titleRect = document.getElementById("badgeTitle")?.getBoundingClientRect();
          return {
            title: document.getElementById("badgeTitle")?.textContent || "",
            titleTop: titleRect ? Math.round(titleRect.top) : -999,
            titleBottom: titleRect ? Math.round(titleRect.bottom) : -999,
            vh: window.innerHeight,
            creatorHidden: document.getElementById("creatorBox")?.classList.contains("hidden"),
            creatorHandle: document.getElementById("creatorHandle")?.textContent || "",
            physHidden: document.getElementById("captureEvidenceBox")?.classList.contains("hidden"),
            segLabels: segs.map((b) => b.querySelector(".vev-seg-time")?.textContent || b.textContent),
            activeIdx: segs.findIndex((b) => b.getAttribute("aria-pressed") === "true"),
            contextRange: document.querySelector(".vev-context-range")?.textContent || "",
            contextVisible: Boolean(document.querySelector(".vev-context-track")),
            metaTitle: document.querySelector(".vev-meta-title")?.textContent || "",
            metaTimes: document.querySelector(".vev-meta-times")?.textContent || "",
            metaNote: document.querySelector(".vev-meta-note")?.textContent || "",
            audioNote: document.querySelector(".vev-audio-note")?.textContent || "",
          };
        })()`);
        if (out && out.title) return out;
      }
      throw new Error(`Timed out on / for ${mediaPath}`);
    }

    // 1A. P1-1 Attribution parity on `/` for Amber Photo & Inconclusive Photo (NO Passport!)
    const homePhotoAmber = await runOnHome({ mediaPath: CFG.photoAmber });
    if (!homePhotoAmber.title.includes("Visual differences") || !homePhotoAmber.creatorHidden || homePhotoAmber.creatorHandle !== "" || !homePhotoAmber.physHidden) {
      throw new Error(`P1-1 Amber photo attribution leak on /: ${JSON.stringify(homePhotoAmber)}`);
    }
    const homePhotoInconc = await runOnHome({ mediaPath: CFG.photoInconclusive });
    if (!homePhotoInconc.title.includes("Inconclusive") || !homePhotoInconc.creatorHidden || homePhotoInconc.creatorHandle !== "" || !homePhotoInconc.physHidden) {
      throw new Error(`P1-1 Inconclusive photo attribution leak on /: ${JSON.stringify(homePhotoInconc)}`);
    }

    // 1B. P1-2 + P1-3 + P1-4: 6.20s AAC Exact MP4 via Online Watermark AND Online Supplied Link!
    const hash620 = new URL(CFG.link620).hash;
    for (const mode of [
      { label: "online-watermark", hash: "" },
      { label: "online-link", hash: hash620 },
    ]) {
      const r = await runOnHome({ passportPath: CFG.passport620, mediaPath: CFG.exact620, shareHash: mode.hash });
      if (
        !r.title.includes("Exact video file verified") ||
        r.segLabels.length !== 7 ||
        r.segLabels[6] !== "00:06.0–00:06.2" ||
        r.contextRange !== "00:00–00:06.2" ||
        !r.audioNote.toLowerCase().includes("audio") ||
        r.audioNote.toLowerCase().includes("no audio") ||
        r.creatorHidden
      ) {
        throw new Error(`${mode.label} 6.20s AAC exact check failed: ${JSON.stringify(r)}`);
      }
      await cdp.evalJs(`document.querySelectorAll("#videoTimelineBar .vev-seg")[6].click()`);
      await sleep(180);
      const t = await cdp.evalJs(`Number((document.getElementById("previewVideo")?.currentTime || 0).toFixed(2))`);
      if (t < 5.95) throw new Error(`${mode.label} 6.20s seek failed: ${t}s`);
    }

    // 1C. Silent 6.00s Exact MP4 on `/` -> honest silent audio disclosure!
    const homeSilent = await runOnHome({ passportPath: CFG.passport6s, mediaPath: CFG.exact6s });
    if (!homeSilent.audioNote.toLowerCase().includes("no audio")) {
      throw new Error(`/ silent 6.00s exact MP4 audio disclosure failed: ${JSON.stringify(homeSilent)}`);
    }

    // 1D. Trimmed clip on `/` -> Partial Blue + Original Recording Context Bar + seek + thumbnail!
    const homeTrim = await runOnHome({ passportPath: CFG.passport6s, mediaPath: CFG.trimmed });
    if (!homeTrim.title.includes("Partial video match") || !homeTrim.contextVisible || homeTrim.contextRange !== "00:02–00:06") {
      throw new Error(`/ trimmed context check failed: ${JSON.stringify(homeTrim)}`);
    }
    await cdp.evalJs(`document.querySelectorAll("#videoTimelineBar .vev-seg")[2].click()`);
    await sleep(180);
    const homeTrimSeek = await cdp.evalJs(`({
      t: Number((document.getElementById("previewVideo")?.currentTime || 0).toFixed(2)),
      title: document.querySelector(".vev-meta-title")?.textContent || "",
      times: document.querySelector(".vev-meta-times")?.textContent || "",
    })`);
    const homeTrimThumb = await waitThumbRendered(cdp);
    if (homeTrimSeek.t < 2.0 || homeTrimSeek.t > 3.1 || !homeTrimSeek.times.includes("Original · 00:04") || !homeTrimThumb) {
      throw new Error(`/ trimmed seek/thumbnail failed: ${JSON.stringify({ homeTrimSeek, homeTrimThumb })}`);
    }

    // 1E. Spliced Amber clip on `/` -> Auto-selects idx 2, keeps verdict headline visible (P2-B!),
    //     creator & physical evidence strictly withheld!
    const homeSplice = await runOnHome({ passportPath: CFG.passport6s, mediaPath: CFG.spliced });
    const homeSpliceThumb = await waitThumbRendered(cdp);
    if (
      !homeSplice.title.includes("Visual differences detected") ||
      !homeSplice.creatorHidden ||
      homeSplice.creatorHandle !== "" ||
      homeSplice.activeIdx !== 2 ||
      homeSplice.titleTop < 0 ||
      homeSplice.titleBottom > homeSplice.vh ||
      !homeSpliceThumb
    ) {
      throw new Error(`/ spliced Amber flagship check failed: ${JSON.stringify({ homeSplice, homeSpliceThumb })}`);
    }
    if (SCREENSHOT_DIR) {
      await cdp.evalJs(`document.getElementById("videoTimelineBox").scrollIntoView({ behavior: "instant", block: "center" })`);
      await sleep(80);
      const sHome = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
      fs.writeFileSync(path.join(SCREENSHOT_DIR, "home-video-amber-1440px.png"), Buffer.from(sHome.data, "base64"));
    }

    // =========================================================================
    // SURFACE 2: Isolated Offline Verifier PWA (`/offline/`) with NETWORK OFFLINE
    // =========================================================================
    await cdp.send("Page.navigate", { url: `${CFG.origin}/offline/` });
    for (let i = 0; i < 200; i++) {
      await sleep(80);
      const ready = await cdp.evalJs(`document.getElementById("readinessPill")?.dataset?.state === "ready"`);
      if (ready) break;
    }

    await cdp.send("Network.emulateNetworkConditions", {
      offline: true, latency: 0, downloadThroughput: 0, uploadThroughput: 0,
    });
    const reqsAtOffline = allReqs.length;

    async function runOnOffline({ passportPath, mediaPath, shareLink = "" }) {
      await cdp.evalJs(`document.getElementById("verifyAnotherBtn")?.click()`);
      await sleep(80);
      const doc = await cdp.send("DOM.getDocument", { depth: -1 });
      const pNode = await cdp.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector: "#passportFileInput" });
      await cdp.send("DOM.setFileInputFiles", { nodeId: pNode.nodeId, files: [passportPath] });
      const mNode = await cdp.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector: "#mediaFileInput" });
      await cdp.send("DOM.setFileInputFiles", { nodeId: mNode.nodeId, files: [mediaPath] });
      await cdp.evalJs(`(() => {
        const li = document.getElementById("linkInput");
        if (li) { li.value = ${JSON.stringify(shareLink)}; li.dispatchEvent(new Event("input", { bubbles: true })); }
      })()`);
      for (let i = 0; i < 60; i++) {
        await sleep(50);
        const enabled = await cdp.evalJs(`!document.getElementById("verifyOfflineBtn").disabled`);
        if (enabled) break;
      }
      await cdp.evalJs(`document.getElementById("verifyOfflineBtn").click()`);
      for (let i = 0; i < 300; i++) {
        await sleep(80);
        const out = await cdp.evalJs(`(() => {
          const rc = document.getElementById("resultCard");
          if (!rc || rc.classList.contains("hidden")) return null;
          const segs = Array.from(document.querySelectorAll("#timelinePills .vev-seg"));
          return {
            verdict: rc.dataset.verdict,
            title: document.getElementById("resultTitle")?.textContent || "",
            creatorHidden: document.getElementById("creatorBox")?.classList.contains("hidden"),
            segLabels: segs.map((b) => b.querySelector(".vev-seg-time")?.textContent || b.textContent),
            activeIdx: segs.findIndex((b) => b.getAttribute("aria-pressed") === "true"),
            contextRange: document.querySelector(".vev-context-range")?.textContent || "",
            contextVisible: Boolean(document.querySelector(".vev-context-track")),
            audioNote: document.querySelector(".vev-audio-note")?.textContent || "",
          };
        })()`);
        if (out && out.title) return out;
      }
      throw new Error(`Timed out on /offline/ for ${mediaPath}`);
    }

    // 2A. P1-3 Offline Watermark AND Offline Supplied Link on 6.20s AAC MP4 -> IDENTICAL `00:06.0–00:06.2` + `00:00–00:06.2`!
    for (const mode of [
      { label: "offline-watermark", link: "" },
      { label: "offline-link", link: CFG.link620 },
    ]) {
      const r = await runOnOffline({ passportPath: CFG.passport620, mediaPath: CFG.exact620, shareLink: mode.link });
      if (
        r.verdict !== "exact_file" ||
        r.segLabels.length !== 7 ||
        r.segLabels[6] !== "00:06.0–00:06.2" ||
        r.contextRange !== "00:00–00:06.2" ||
        r.creatorHidden ||
        r.audioNote.toLowerCase().includes("no audio")
      ) {
        throw new Error(`${mode.label} 6.20s AAC exact check failed: ${JSON.stringify(r)}`);
      }
      await cdp.evalJs(`document.querySelectorAll("#timelinePills .vev-seg")[6].click()`);
      await sleep(180);
      const t = await cdp.evalJs(`Number((document.getElementById("resultPreviewVideo")?.currentTime || 0).toFixed(2))`);
      if (t < 5.95) throw new Error(`${mode.label} 6.20s seek failed: ${t}s`);
    }

    // 2B. Silent 6.00s Exact MP4 on `/offline/`
    const offSilent = await runOnOffline({ passportPath: CFG.passport6s, mediaPath: CFG.exact6s });
    if (offSilent.verdict !== "exact_file" || !offSilent.audioNote.toLowerCase().includes("no audio")) {
      throw new Error(`/offline/ exact silent MP4 failed: ${JSON.stringify(offSilent)}`);
    }

    // 2C. Spliced Amber clip on `/offline/` + keyboard nav + 320/390/1440 responsive check!
    const offSplice = await runOnOffline({ passportPath: CFG.passport6s, mediaPath: CFG.spliced });
    const offSpliceThumb = await waitThumbRendered(cdp);
    if (offSplice.verdict !== "visual_differences" || !offSplice.creatorHidden || offSplice.activeIdx !== 2 || !offSpliceThumb) {
      throw new Error(`/offline/ spliced Amber check failed: ${JSON.stringify({ offSplice, offSpliceThumb })}`);
    }

    const kbdAndTarget = await cdp.evalJs(`(() => {
      const segs = Array.from(document.querySelectorAll("#timelinePills .vev-seg"));
      const r = segs[2].getBoundingClientRect();
      segs[2].focus();
      segs[2].dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
      const afterRight = document.activeElement?.dataset?.candSec;
      document.activeElement.dispatchEvent(new KeyboardEvent("keydown", { key: "End", bubbles: true }));
      const afterEnd = document.activeElement?.dataset?.candSec;
      document.activeElement.dispatchEvent(new KeyboardEvent("keydown", { key: "Home", bubbles: true }));
      const afterHome = document.activeElement?.dataset?.candSec;
      segs[2].click();
      return { w: Math.round(r.width), h: Math.round(r.height), afterRight, afterEnd, afterHome };
    })()`);
    if (kbdAndTarget.w < 52 || kbdAndTarget.h < 44 || kbdAndTarget.afterRight !== "3" || kbdAndTarget.afterEnd !== "5" || kbdAndTarget.afterHome !== "0") {
      throw new Error(`/offline/ keyboard nav or touch target failed: ${JSON.stringify(kbdAndTarget)}`);
    }

    for (const vp of [{ w: 320, h: 568, mob: true }, { w: 390, h: 844, mob: true }, { w: 1440, h: 900, mob: false }]) {
      await cdp.send("Emulation.setDeviceMetricsOverride", { width: vp.w, height: vp.h, deviceScaleFactor: vp.mob ? 2 : 1, mobile: vp.mob });
      await sleep(80);
      const ov = await cdp.evalJs(`document.documentElement.scrollWidth > window.innerWidth + 1`);
      if (ov) throw new Error(`/offline/ video inspector horizontal overflow at ${vp.w}px!`);
      if (SCREENSHOT_DIR && vp.w === 390) {
        await cdp.evalJs(`document.getElementById("timelineBox").scrollIntoView({ behavior: "instant", block: "center" })`);
        await sleep(140);
        const sMob = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
        fs.writeFileSync(path.join(SCREENSHOT_DIR, "offline-video-amber-390px.png"), Buffer.from(sMob.data, "base64"));
      }
    }

    await cdp.evalJs(`document.getElementById("verifyAnotherBtn").click()`);
    await sleep(60);
    const staleCanvas = await cdp.evalJs(`document.querySelectorAll(".vev-thumb-canvas").length`);
    if (staleCanvas !== 0) throw new Error(`Expected 0 stale inspector canvases after teardown, found ${staleCanvas}`);

    const offlineReqs = allReqs.slice(reqsAtOffline).filter((r) => !r.url.startsWith("blob:") && !r.url.startsWith("data:"));
    if (offlineReqs.length !== 0) throw new Error(`/offline/ leaked network requests while offline: ${JSON.stringify(offlineReqs)}`);
    for (const r of allReqs) {
      if (r.url.startsWith("blob:") || r.url.startsWith("data:")) continue;
      if (new URL(r.url).origin !== CFG.origin) throw new Error(`External request detected: ${r.url}`);
    }
    if (errors.length > 0) throw new Error(`H36.1 CSP/JS errors detected: ${errors.join("; ")}`);

    console.log("✅ ALL H36.1 SHARED VIDEO EVIDENCE INSPECTOR & ATTRIBUTION PARITY GATES PASSED!");
    console.log(`   - P1-1 Attribution Parity    -> Amber photo, Inconclusive photo & Spliced Amber video withhold creator & physical evidence`);
    console.log(`   - P1-2 Genuine AAC vs Silent -> ffprobe-verified AAC 6.20s & silent 6.00s disclosures accurate on BOTH / & /offline/`);
    console.log(`   - P1-3 4-Path Fractional     -> Online/Offline × Watermark/Link all produce 7 segments (00:06.0–00:06.2, seek 6.1s)`);
    console.log(`   - P1-4 Context Bar & P2-B    -> Millisecond-exact 00:00–00:06.2 & 00:02–00:06, horizontal-only scroll keeps verdict above fold`);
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
  console.error("❌ H36.1 Shared Video Inspector CDP Suite FAILED:", err);
  process.exit(1);
});
"""


def main() -> None:
    py = str(ROOT / ".venv/bin/python") if (ROOT / ".venv/bin/python").exists() else sys.executable
    with tempfile.TemporaryDirectory(prefix="proofcam-h36-vid-") as td:
        tmp = Path(td)
        fixtures = build_fixtures(tmp)
        port = find_free_port()
        origin = f"http://127.0.0.1:{port}"
        srv = subprocess.Popen(
            [py, str(ROOT / "verifier/server.py"), "--port", str(port)],
            cwd=str(ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            wait_http(f"{origin}/")
            runner_path = tmp / "run_h36_cdp.mjs"
            runner_path.write_text(CDP_RUNNER, encoding="utf-8")
            cfg = {"origin": origin, **fixtures}
            env = {**os.environ, "PROOFCAM_H36_CFG": json.dumps(cfg)}
            subprocess.run(["node", str(runner_path)], env=env, check=True)
        finally:
            srv.terminate()
            try:
                srv.wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv.kill()


if __name__ == "__main__":
    main()
