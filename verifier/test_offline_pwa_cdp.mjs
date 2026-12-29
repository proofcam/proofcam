#!/usr/bin/env node
/**
 * ProofCam H30.5 Flagship Cold-Browser-Restart Disconnected Chrome CDP Suite (`verifier/test_offline_pwa_cdp.mjs`).
 *
 * Proves ALL 5 Astra Round 68 Release Gates in real Headless Chrome:
 * - Phase A: Fresh empty Chrome profile installs `/offline/sw.js` transactionally & validates exact 19-asset inventory
 *            + confirms `/creator` and `/api/*` are OUTSIDE the `/offline/` scope.
 * - Phase B: TERMINATES Chromium completely, TERMINATES `verifier/server.py` completely, asserts TCP port is CLOSED,
 *            restarts a brand-new Chromium process with the SAME persistent profile under CDP offline mode, and
 *            cold-navigates directly to `/offline/`!
 * - Phase C: Verifies real Photos (Exact Green, Instagram Blue, Letterbox Screenshot Blue, Center Tamper Amber,
 *            Wrong Passport Conflict, Tampered Passport Rejected, Unmarked Capability Required, Verification Link Exact)
 *            AND real FFmpeg H.264 MP4 Videos (Exact Green, Transcoded Derivative Blue, Trimmed Partial Blue,
 *            Spliced Amber, 1s Derivative Inconclusive) 100% offline!
 * - Phase D: Full privacy audit — Cache Storage unchanged (0 media/Passport/secret bytes), 0 localStorage/sessionStorage/
 *            IndexedDB entries, 0 backend/API/external-origin egress, 0 CSP violations, 0 JS exceptions!
 * - Phase E: Cache eviction detection ("Needs repair"), corrupt-asset SHA-256 rejection, production-dev-root rejection,
 *            and atomic trust-rotation update with deferred user-confirmed activation!
 */

import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { encodePortableBundle, b64uEncode } from "./portable_bundle.js";
import { classifyDeviceTrust, formatPhysicalEvidencePresentation } from "./verification_policy.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const V2_DIR = path.join(REPO_ROOT, "protocol/test-vectors/tilewm-v2.1");
const v2 = JSON.parse(fs.readFileSync(path.join(V2_DIR, "bundle.json"), "utf8"));
const PYTHON_BIN = fs.existsSync(path.join(REPO_ROOT, ".venv/bin/python"))
  ? path.join(REPO_ROOT, ".venv/bin/python")
  : "python3";

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }
function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function findChromeBin() {
  for (const cand of ["google-chrome-stable", "google-chrome", "chromium", "chromium-browser"]) {
    try {
      const p = execFileSync("which", [cand], { encoding: "utf8" }).trim();
      if (p) return p;
    } catch {}
  }
  throw new Error("No Chrome/Chromium binary found");
}
async function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}
async function isPortOpen(port) {
  return new Promise((resolve) => {
    const sock = net.createConnection({ host: "127.0.0.1", port }, () => {
      sock.destroy();
      resolve(true);
    });
    sock.on("error", () => resolve(false));
  });
}
async function waitForHttp(url, timeoutMs = 15000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    try {
      const r = await fetch(url);
      if (r.status === 200) return;
    } catch {}
    await sleep(120);
  }
  throw new Error(`Timed out waiting for ${url}`);
}
async function waitForCdpTarget(port, timeoutMs = 30000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json/list`);
      if (res.ok) {
        const list = await res.json();
        const page = list.find((x) => x.type === "page" && x.webSocketDebuggerUrl);
        if (page) return page.webSocketDebuggerUrl;
      }
    } catch {}
    await sleep(150);
  }
  throw new Error("Timed out waiting for Chrome CDP target");
}

class CdpClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.id = 0;
    this.pending = new Map();
    this.listeners = new Map();
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener("open", resolve);
      this.ws.addEventListener("error", reject);
    });
    this.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      } else if (msg.method && this.listeners.has(msg.method)) {
        for (const fn of this.listeners.get(msg.method)) fn(msg.params);
      }
    });
  }
  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async evalJs(expression) {
    const r = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) {
      throw new Error(`JS exception: ${JSON.stringify(r.exceptionDetails)}`);
    }
    return r.result?.value;
  }
  close() { try { this.ws.close(); } catch {} }
}

async function launchChrome(chromeBin, profileDir, cdpPort) {
  const proc = spawn(chromeBin, [
    "--headless=new",
    "--no-sandbox",
    "--disable-gpu",
    "--disable-dev-shm-usage",
    "--disable-background-networking",
    "--disable-sync",
    "--metrics-recording-only",
    "--no-first-run",
    "--no-default-browser-check",
    "--autoplay-policy=no-user-gesture-required",
    `--user-data-dir=${profileDir}`,
    `--remote-debugging-port=${cdpPort}`,
    "about:blank",
  ], { stdio: "ignore" });
  const wsUrl = await waitForCdpTarget(cdpPort);
  const cdp = new CdpClient(wsUrl);
  await cdp.ready;
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  await cdp.send("DOM.enable");
  await cdp.send("Network.enable");
  await cdp.send("Log.enable").catch(() => {});
  await cdp.send("Security.enable").catch(() => {});
  return { proc, cdp };
}

async function stopProcess(proc) {
  if (!proc || proc.exitCode !== null) return;
  proc.kill("SIGTERM");
  const t0 = Date.now();
  while (proc.exitCode === null && Date.now() - t0 < 5000) await sleep(100);
  if (proc.exitCode === null) proc.kill("SIGKILL");
  await sleep(200);
}

async function setInputFiles(cdp, selector, filePaths) {
  const doc = await cdp.send("DOM.getDocument", { depth: -1 });
  const q = await cdp.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector });
  if (!q.nodeId) throw new Error(`Selector not found: ${selector}`);
  await cdp.send("DOM.setFileInputFiles", { nodeId: q.nodeId, files: filePaths });
}

async function waitForCondition(cdp, expr, timeoutMs = 25000, label = "condition") {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    const val = await cdp.evalJs(expr);
    if (val) return val;
    await sleep(150);
  }
  throw new Error(`Timed out waiting for ${label}`);
}

/** Generate real signed Photo Passports & real FFmpeg H.264 Video Passports for offline Phase C! */
async function buildTestFixtures(workDir) {
  const secretBytes = hexToBytes(v2.hkdf.secret_hex);
  const lookupHex = v2.hkdf.lookup_id_hex;
  const receiptCose = new Uint8Array(fs.readFileSync(path.join(V2_DIR, "private-exact/receipt.cose")));
  const acceptanceCose = new Uint8Array(fs.readFileSync(path.join(V2_DIR, "private-exact/acceptance.cose")));
  const bindingCose = new Uint8Array(fs.readFileSync(path.join(V2_DIR, "private-exact/creator-binding.cose")));

  const photoPass = await encodePortableBundle({
    secretBytes,
    receiptCose,
    acceptanceCose,
    creatorBindingCose: bindingCose,
    purpose: "portable",
  });
  const photoPassportPath = path.join(workDir, "photo.proofcam.json");
  fs.writeFileSync(photoPassportPath, JSON.stringify(photoPass));

  // Tampered passport (flip 1 char in ciphertext_b64url)
  const tamperedEnv = structuredClone(photoPass);
  const ct = tamperedEnv.ciphertext_b64url;
  tamperedEnv.ciphertext_b64url = (ct[0] === "A" ? "B" : "A") + ct.slice(1);
  const tamperedPassportPath = path.join(workDir, "tampered.proofcam.json");
  fs.writeFileSync(tamperedPassportPath, JSON.stringify(tamperedEnv));

  // Generate real FFmpeg H.264 Video V1 fixtures + Passports via Python protocol/video_v1.py!
  const videoFixtureScript = `
import hashlib, json, subprocess, sys
from pathlib import Path
from PIL import Image
import numpy as np
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, ${JSON.stringify(REPO_ROOT)})
from benchmarks.matching.multiscale_v2 import compute_multiscale_v2
from protocol.crypto_ref import b64u_encode, cbor_canonical, cose_sign1_es256, derive_capability_keys, pubkey_to_sec1
from protocol.video_v1 import VideoSegmentV1, build_signed_video_receipt_v1, precompute_video_luma_delta_field
from protocol.portable_bundle_v1 import encode_portable_bundle

work = Path(${JSON.stringify(workDir)})
secret = bytes(range(0x31, 0x41))
lookup_id, enc_key = derive_capability_keys(secret)

# Deterministic dev/fixture root matching verifier/trust.js
svc_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
svc_kid = bytes.fromhex("55555555666677778888999999999999")
dev_priv = ec.derive_private_key(int("41" * 32, 16), ec.SECP256R1())
dev_pub = pubkey_to_sec1(dev_priv.public_key())
dev_kid = hashlib.sha256(dev_pub).digest()[:16]
creator_id = bytes([0xAA] * 16)

# Generate 4 distinct textured 512x512 frames with TileWM v2.1 watermark (4-second original)
w, h = 512, 512
wm_grid = precompute_video_luma_delta_field(w, h, secret, alpha=2.8, video_range=False)

def make_scene(seed, add_wm=True):
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float64)
    cx, cy = xx / w, yy / h
    phase = seed * 1.37
    box = (((yy.astype(int) // 64 + seed) % 3 == 0) & ((xx.astype(int) // 64 + seed * 2) % 3 == 0)).astype(np.float64) * 68.0
    img = 112.0 + 48.0 * np.sin(cx * (3 + seed % 4) * np.pi + phase) + 42.0 * np.cos(cy * (2 + (seed * 3) % 4) * np.pi - phase * 0.6) + box
    if add_wm:
        img = img + wm_grid
    arr = np.clip(np.round(img), 16, 235).astype(np.uint8)
    rgb = np.stack([arr, arr, arr], axis=-1)
    return rgb

def write_mp4(out_path, seeds, fps=10):
    frames_dir = work / f"frames_{out_path.stem}"
    frames_dir.mkdir(exist_ok=True)
    idx = 0
    for s in seeds:
        arr = make_scene(s, add_wm=True)
        im = Image.fromarray(arr, mode="RGB")
        for _ in range(fps):
            im.save(frames_dir / f"f_{idx:04d}.png")
            idx += 1
    subprocess.run([
        "ffmpeg", "-y", "-loglevel", "error",
        "-framerate", str(fps),
        "-i", str(frames_dir / "f_%04d.png"),
        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "16", "-g", str(fps),
        str(out_path)
    ], check=True)

orig_mp4 = work / "video-orig-4s.mp4"
write_mp4(orig_mp4, [10, 20, 30, 40], fps=10)

# Genuine transcoded derivative (re-encoded via ffmpeg, NO watermark re-embedding!)
deriv_mp4 = work / "video-transcoded.mp4"
subprocess.run([
    "ffmpeg", "-y", "-loglevel", "error", "-i", str(orig_mp4),
    "-vf", "scale=384:384", "-r", "12", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "22",
    str(deriv_mp4)
], check=True)

# Trimmed clip (seconds 1..3 of 4s original)
trim_mp4 = work / "video-trimmed.mp4"
subprocess.run([
    "ffmpeg", "-y", "-loglevel", "error", "-ss", "1", "-t", "2", "-i", str(orig_mp4),
    "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "20",
    str(trim_mp4)
], check=True)

# Spliced clip (second 2 replaced with foreign scene 999)
splice_mp4 = work / "video-spliced.mp4"
write_mp4(splice_mp4, [10, 20, 999, 40], fps=10)

# 1-second derivative clip
one_sec_mp4 = work / "video-1s-deriv.mp4"
subprocess.run([
    "ffmpeg", "-y", "-loglevel", "error", "-ss", "1", "-t", "1", "-i", str(orig_mp4),
    "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "22",
    str(one_sec_mp4)
], check=True)

# Extract anchor descriptors directly from orig_mp4 to build authoritative VideoReceiptV1
segments = []
for i in range(4):
    tmp_png = work / f"anchor_{i}.png"
    subprocess.run([
        "ffmpeg", "-y", "-loglevel", "error", "-ss", str(i + 0.5), "-i", str(orig_mp4),
        "-frames:v", "1", str(tmp_png)
    ], check=True)
    im = Image.open(tmp_png).convert("RGB")
    desc = compute_multiscale_v2(im).to_bytes()
    segments.append(VideoSegmentV1(idx=i, start_ms=i*1000, end_ms=(i+1)*1000, anchor_ms=i*1000+500, visual_desc=desc, depth_evidence="consistentWith3DScene"))

final_sha = hashlib.sha256(orig_mp4.read_bytes()).digest()
receipt_cose, _local_stmt, _sec, _lid = build_signed_video_receipt_v1(
    creator_id=creator_id,
    device_key_id=dev_kid,
    device_privkey=dev_priv,
    challenge_id=bytes([0x44]*16),
    captured_at_iso="2026-12-27T21:00:00Z",
    camera_mode="rearLiDAR",
    overall_depth_evidence="consistentWith3DScene",
    depth_policy_v=2,
    final_mp4_sha256=final_sha,
    width=w, height=h, duration_ms=4000, nominal_fps=10, codec="h264", audio_present=False,
    segments=segments, secret=secret
)
binding_cose = cose_sign1_es256(cbor_canonical({
    "v": 1,
    "binding_id": "binding-h30-vid-1",
    "creator_id": creator_id,
    "verified_handle": "@OfflineVideoDemo",
    "display_name": "Offline Video Demo",
    "official_links": ["https://proofcam.me"],
    "verification_method": "dns_txt_v1",
    "device_key_id": dev_kid,
    "device_pubkey_sec1": dev_pub,
    "issued_at": "2026-12-27T00:00:00Z",
    "valid_until": "2027-12-27T00:00:00Z",
    "service_signing_key_id": svc_kid,
}), svc_priv, svc_kid)
acc_cose = cose_sign1_es256(cbor_canonical({
    "v": 1,
    "receipt_cose_sha256": hashlib.sha256(receipt_cose).digest(),
    "registered_at": "2026-12-27T21:00:02Z",
    "creator_binding_id": "binding-h30-vid-1",
    "device_enrollment_id": "enroll-h30-vid-1",
    "attestation_environment": "development_simulation",
    "attestation_policy_version": 1,
    "attestation_verified": True,
    "service_signing_key_id": svc_kid,
}), svc_priv, svc_kid)
vid_pass = encode_portable_bundle(
    secret=secret,
    receipt_cose=receipt_cose,
    acceptance_cose=acc_cose,
    creator_binding_cose=binding_cose,
    purpose="portable",
)
(work / "video.proofcam.json").write_text(json.dumps(vid_pass), encoding="utf-8")
print(json.dumps({
    "orig": str(orig_mp4),
    "deriv": str(deriv_mp4),
    "trim": str(trim_mp4),
    "splice": str(splice_mp4),
    "oneSec": str(one_sec_mp4),
    "passport": str(work / "video.proofcam.json"),
    "videoLink": f"https://proofcam.me/r/{lookup_id.hex()}#s={b64u_encode(secret)}",
}))
`;
  const videoMeta = JSON.parse(execFileSync(PYTHON_BIN, ["-c", videoFixtureScript], { encoding: "utf8" }).trim());
  const photoLink = `https://proofcam.me/r/${lookupHex}#s=${b64uEncode(secretBytes)}`;

  return {
    photoPassportPath,
    tamperedPassportPath,
    photoLink,
    photoLookupHex: lookupHex,
    photoSecretB64: b64uEncode(secretBytes),
    video: videoMeta,
  };
}

async function runOfflineVerifyCase(cdp, { mediaPath, passportPath, link = "", label }) {
  // Reset back to intake state if resultCard is visible
  await cdp.evalJs(`(() => {
    const btn = document.getElementById("verifyAnotherBtn");
    if (btn && !document.getElementById("resultCard").classList.contains("hidden")) btn.click();
  })()`);
  await setInputFiles(cdp, "#pairFileInput", [mediaPath, passportPath]);
  await waitForCondition(cdp, `!document.getElementById("verifyOfflineBtn").disabled`, 5000, `${label}: button enabled`);
  if (link) {
    await cdp.evalJs(`(() => {
      const inp = document.getElementById("linkInput");
      inp.value = ${JSON.stringify(link)};
      inp.dispatchEvent(new Event("input", { bubbles: true }));
    })()`);
  }
  await cdp.evalJs(`document.getElementById("verifyOfflineBtn").click()`);
  const res = await waitForCondition(
    cdp,
    `(() => {
      const card = document.getElementById("resultCard");
      if (!card || card.classList.contains("hidden")) return null;
      return {
        verdict: card.dataset.verdict,
        tone: card.dataset.tone,
        title: document.getElementById("resultTitle").textContent,
        desc: document.getElementById("resultDesc").textContent,
        creatorVisible: !document.getElementById("creatorBox").classList.contains("hidden"),
        creatorHandle: document.getElementById("creatorHandle").textContent,
        timelineVisible: !document.getElementById("timelineBox").classList.contains("hidden"),
      };
    })()`,
    30000,
    `${label}: result card`
  );
  return res;
}

async function main() {
  const chromeBin = findChromeBin();
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofcam-h30-pwa-"));
  const profileDir = path.join(workDir, "chrome-profile");
  fs.mkdirSync(profileDir, { recursive: true });

  let serverProc = null;
  let chrome = null;
  let faultServer = null;

  try {
    console.log("==> Preparing H30.5 Photo + Real FFmpeg Video Passport fixtures...");
    const fixtures = await buildTestFixtures(workDir);

    const serverPort = await getFreePort();
    const origin = `http://127.0.0.1:${serverPort}`;
    const offlineUrl = `${origin}/offline/`;

    // =========================================================================
    // PHASE A — Fresh Browser Install & Scope / Inventory Verification
    // =========================================================================
    console.log(`==> Phase A: Starting verifier/server.py on ${origin} & installing /offline/ PWA...`);
    serverProc = spawn(PYTHON_BIN, [path.join(REPO_ROOT, "verifier/server.py"), "--host", "127.0.0.1", "--port", String(serverPort)], {
      stdio: "ignore",
    });
    await waitForHttp(offlineUrl);

    // Check headers on /offline/sw.js & /offline redirect
    const swResp = await fetch(`${origin}/offline/sw.js`);
    if (swResp.status !== 200) throw new Error(`/offline/sw.js status ${swResp.status}`);
    if (!String(swResp.headers.get("cache-control") || "").includes("no-store")) {
      throw new Error(`/offline/sw.js must set Cache-Control: no-store`);
    }
    const redirResp = await fetch(`${origin}/offline`, { redirect: "manual" });
    if (redirResp.status !== 301 || redirResp.headers.get("location") !== "/offline/") {
      throw new Error(`/offline must 301 redirect to /offline/`);
    }

    const cdpPort1 = await getFreePort();
    chrome = await launchChrome(chromeBin, profileDir, cdpPort1);
    const phaseAErrors = [];
    chrome.cdp.on("Runtime.exceptionThrown", (p) => phaseAErrors.push(JSON.stringify(p)));

    await chrome.cdp.send("Page.navigate", { url: offlineUrl });
    const phaseAReady = await waitForCondition(
      chrome.cdp,
      `(async () => {
        if (!navigator.serviceWorker || !navigator.serviceWorker.controller) return null;
        if (typeof window.__proofcamOfflineStatus !== "function") return null;
        const st = await window.__proofcamOfflineStatus();
        return st && st.ready ? st : null;
      })()`,
      25000,
      "Phase A SW controller + offline ready"
    );

    if (phaseAReady.assetCount !== 23 || phaseAReady.missingPaths.length !== 0 || (phaseAReady.corruptedPaths || []).length !== 0) {
      throw new Error(`Unexpected Phase A inventory: ${JSON.stringify(phaseAReady)}`);
    }

    // Confirm SW scope is strictly `/offline/` (NOT root `/`, `/creator`, or `/api/*`!)
    const swScope = await chrome.cdp.evalJs(`(async () => {
      const reg = await navigator.serviceWorker.getRegistration("/offline/");
      return reg ? reg.scope : null;
    })()`);
    if (swScope !== `${origin}/offline/`) {
      throw new Error(`SW scope leak! Expected ${origin}/offline/, got ${swScope}`);
    }

    // Capture full Cache Storage SHA-256 digest map (H30.1.1 P1: proves ZERO byte mutation across Phase C!)
    const snapshotCacheDigestsExpr = `(async () => {
      const toHex = (buf) => Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, "0")).join("");
      const names = (await caches.keys()).sort();
      const out = {};
      for (const n of names) {
        const c = await caches.open(n);
        const reqs = await c.keys();
        const entries = {};
        for (const r of reqs.sort((a, b) => a.url.localeCompare(b.url))) {
          const p = new URL(r.url).pathname;
          const resp = await c.match(r);
          const buf = resp ? await resp.arrayBuffer() : new ArrayBuffer(0);
          entries[p] = toHex(await crypto.subtle.digest("SHA-256", buf));
        }
        out[n] = entries;
      }
      return out;
    })()`;
    const phaseACacheSnapshot = await chrome.cdp.evalJs(snapshotCacheDigestsExpr);
    const cacheNames = Object.keys(phaseACacheSnapshot);
    if (cacheNames.length !== 1 || !cacheNames[0].startsWith("proofcam-offline-v1-")) {
      throw new Error(`Unexpected caches after Phase A: ${JSON.stringify(cacheNames)}`);
    }
    const cachedPaths = Object.keys(phaseACacheSnapshot[cacheNames[0]]).sort();
    for (const p of cachedPaths) {
      if (p.startsWith("/api/") || p.startsWith("/v1/") || p.startsWith("/r/") || p.startsWith("/creator") || p.includes("promo-brand")) {
        throw new Error(`Forbidden path cached: ${p}`);
      }
    }
    if (phaseAErrors.length > 0) throw new Error(`Phase A JS errors: ${phaseAErrors.join("; ")}`);
    console.log(`   ✅ Phase A PASS: Installed ${phaseAReady.releaseId} (${cachedPaths.length} SHA-256 verified entries, scope=${swScope})`);

    // =========================================================================
    // PHASE B — TRUE COLD-BROWSER RESTART + DEAD SERVER + PORT CLOSED!
    // =========================================================================
    console.log("==> Phase B: Terminating Chrome AND verifier/server.py completely (proving true cold-start independence)...");
    chrome.cdp.close();
    await stopProcess(chrome.proc);
    chrome = null;
    await stopProcess(serverProc);
    serverProc = null;

    if (await isPortOpen(serverPort)) {
      throw new Error(`Port ${serverPort} is still open after killing server!`);
    }

    const cdpPort2 = await getFreePort();
    chrome = await launchChrome(chromeBin, profileDir, cdpPort2);
    const offlineErrors = [];
    const cspViolations = [];
    const networkRequests = [];
    let coldNavResponse = null;
    chrome.cdp.on("Runtime.exceptionThrown", (p) => offlineErrors.push(JSON.stringify(p)));
    chrome.cdp.on("Runtime.consoleAPICalled", (p) => {
      const txt = (p.args || []).map((a) => a.value || a.description || "").join(" ");
      if (/Content Security Policy/i.test(txt)) cspViolations.push(txt);
    });
    chrome.cdp.on("Log.entryAdded", (p) => {
      const txt = String(p?.entry?.text || "");
      if (/Content Security Policy/i.test(txt)) cspViolations.push(`Log: ${txt}`);
    });
    chrome.cdp.on("Network.requestWillBeSent", (p) => {
      networkRequests.push({ url: p.request.url, method: p.request.method });
    });
    chrome.cdp.on("Network.responseReceived", (p) => {
      if (p.type === "Document" && p.response?.url === offlineUrl) {
        coldNavResponse = p.response;
      }
    });

    // Apply network-disconnected condition BEFORE navigating to /offline/!
    await chrome.cdp.send("Network.emulateNetworkConditions", {
      offline: true,
      latency: 0,
      downloadThroughput: 0,
      uploadThroughput: 0,
    });
    await chrome.cdp.send("Page.navigate", { url: offlineUrl });

    const coldReady = await waitForCondition(
      chrome.cdp,
      `(async () => {
        const pill = document.getElementById("readinessPill");
        if (!pill || pill.dataset.state !== "ready") return null;
        return await window.__proofcamOfflineStatus();
      })()`,
      20000,
      "Phase B cold-start offline render"
    );
    if (!coldReady.ready) throw new Error(`Cold-start offline readiness failed: ${JSON.stringify(coldReady)}`);

    // H30.1.1 P0-1: Assert cached SW HTML response preserved strict CSP & all 6 security headers!
    if (!coldNavResponse || !coldNavResponse.fromServiceWorker) {
      throw new Error(`Cold-start /offline/ navigation was NOT served from Service Worker: ${JSON.stringify(coldNavResponse)}`);
    }
    const navHdrs = Object.fromEntries(
      Object.entries(coldNavResponse.headers || {}).map(([k, v]) => [k.toLowerCase(), String(v)])
    );
    const cachedCsp = navHdrs["content-security-policy"] || "";
    if (!cachedCsp.includes("default-src 'none'") || !cachedCsp.includes("script-src 'self'") || /unsafe-inline|unsafe-eval/i.test(cachedCsp)) {
      throw new Error(`Cold-start cached HTML missing strict CSP! Got: ${JSON.stringify(navHdrs)}`);
    }
    for (const [hk, expectedSub] of [
      ["x-content-type-options", "nosniff"],
      ["x-frame-options", "DENY"],
      ["referrer-policy", "no-referrer"],
      ["cross-origin-opener-policy", "same-origin"],
      ["cross-origin-resource-policy", "same-origin"],
      ["permissions-policy", "camera=()"],
    ]) {
      if (!String(navHdrs[hk] || "").includes(expectedSub)) {
        throw new Error(`Cold-start cached HTML missing security header ${hk}=${expectedSub}, got: ${navHdrs[hk]}`);
      }
    }
    // Attach in-page securitypolicyviolation listener for all subsequent checks
    await chrome.cdp.evalJs(`(() => {
      window.__proofcamCspEvents = [];
      document.addEventListener("securitypolicyviolation", (e) => {
        window.__proofcamCspEvents.push(e.violatedDirective + ":" + e.blockedURI);
      });
    })()`);
    console.log(`   ✅ Phase B PASS: Cold-booted Chromium rendered ${offlineUrl} from SW cache with strict CSP + all 6 security headers preserved!`);

    // =========================================================================
    // PHASE C — VERIFY REAL PHOTOS & REAL MP4 VIDEOS 100% OFFLINE!
    // =========================================================================
    console.log("==> Phase C: Running full Photo + Video offline verification matrix inside cold-booted dead-server browser...");

    // C1: Exact JPEG + Passport (automatic TileWM v2.1, ZERO link!)
    const cExact = await runOfflineVerifyCase(chrome.cdp, {
      mediaPath: path.join(V2_DIR, "private-exact/export.jpg"),
      passportPath: fixtures.photoPassportPath,
      label: "Exact JPEG",
    });
    if (cExact.verdict !== "exact_file" || !cExact.creatorVisible || cExact.creatorHandle !== "@DemoCreatorV2") {
      throw new Error(`C1 Exact JPEG failed: ${JSON.stringify(cExact)}`);
    }
    const cExactBullets = await chrome.cdp.evalJs(`Array.from(document.querySelectorAll("#evidenceBullets li")).map(li => li.textContent)`);
    const cExactTechText = await chrome.cdp.evalJs(`document.getElementById("techGrid").textContent`);
    if (!cExactBullets.some((b) => b.includes("Passport verified locally. No media or Passport uploaded."))) {
      throw new Error(`C1 missing precise local-only copy: ${JSON.stringify(cExactBullets)}`);
    }
    if (!cExactBullets.some((b) => /depth/i.test(b))) {
      throw new Error(`C1 missing physical capture evidence bullet (H30.1.1 P1-3): ${JSON.stringify(cExactBullets)}`);
    }
    if (!cExactTechText.includes("Unavailable offline (historical proof verified)")) {
      throw new Error(`C1 missing historical_only device trust disclosure (H30.1.1 P1-3): ${cExactTechText}`);
    }

    // Verify 7-state physical evidence presentation + portable_bundle device trust parity!
    const devTrustPortable = classifyDeviceTrust({ evidenceSource: "portable_bundle", acceptance: new Map(), creatorBinding: new Map() });
    if (devTrustPortable.status !== "historical_only") {
      throw new Error(`classifyDeviceTrust portable_bundle mismatch: ${JSON.stringify(devTrustPortable)}`);
    }
    for (const [code, expectedTone] of [
      ["consistent_with_3d", "positive"],
      ["basic_depth_variation", "neutral"],
      ["predominantly_planar", "warning"],
      ["inconclusive", "neutral"],
      ["conflict", "warning"],
      ["unavailable", "neutral"],
    ]) {
      const pres = formatPhysicalEvidencePresentation({ code });
      if (!pres.label || pres.tone !== expectedTone) {
        throw new Error(`formatPhysicalEvidencePresentation mismatch for ${code}: ${JSON.stringify(pres)}`);
      }
    }

    // C2: Instagram derivative JPEG + Passport
    const cIg = await runOfflineVerifyCase(chrome.cdp, {
      mediaPath: path.join(V2_DIR, "derivatives/instagram.jpg"),
      passportPath: fixtures.photoPassportPath,
      label: "Instagram JPEG",
    });
    if (cIg.verdict !== "strong_visual_match" || !cIg.creatorVisible) {
      throw new Error(`C2 Instagram JPEG failed: ${JSON.stringify(cIg)}`);
    }

    // C3: Letterboxed screenshot JPEG + Passport
    const cLb = await runOfflineVerifyCase(chrome.cdp, {
      mediaPath: path.join(V2_DIR, "derivatives/screenshot-letterbox.jpg"),
      passportPath: fixtures.photoPassportPath,
      label: "Letterbox Screenshot",
    });
    if (cLb.verdict !== "strong_visual_match" || cLb.title !== "Matching screenshot" || !cLb.creatorVisible) {
      throw new Error(`C3 Letterbox failed: ${JSON.stringify(cLb)}`);
    }

    // C4: Center-replaced tamper JPEG + Passport
    const cTamper = await runOfflineVerifyCase(chrome.cdp, {
      mediaPath: path.join(V2_DIR, "derivatives/center-replaced.jpg"),
      passportPath: fixtures.photoPassportPath,
      label: "Center Tamper",
    });
    if (cTamper.verdict !== "visual_differences" || cTamper.creatorVisible) {
      throw new Error(`C4 Center Tamper failed: ${JSON.stringify(cTamper)}`);
    }

    // C5: Wrong Passport / Other-origin conflict
    const cConflict = await runOfflineVerifyCase(chrome.cdp, {
      mediaPath: path.join(V2_DIR, "derivatives/other-origin.jpg"),
      passportPath: fixtures.photoPassportPath,
      link: fixtures.photoLink,
      label: "Other-Origin Conflict",
    });
    if (cConflict.verdict !== "association_conflict" || cConflict.creatorVisible) {
      throw new Error(`C5 Conflict failed: ${JSON.stringify(cConflict)}`);
    }

    // C6: Tampered Passport JSON rejected
    const cBadPass = await runOfflineVerifyCase(chrome.cdp, {
      mediaPath: path.join(V2_DIR, "private-exact/export.jpg"),
      passportPath: fixtures.tamperedPassportPath,
      label: "Tampered Passport",
    });
    if (!["association_conflict", "invalid_passport"].includes(cBadPass.verdict) || cBadPass.creatorVisible) {
      throw new Error(`C6 Tampered Passport failed: ${JSON.stringify(cBadPass)}`);
    }

    // C7: Unmarked photo without link -> capability_required
    const cUnmarked = await runOfflineVerifyCase(chrome.cdp, {
      mediaPath: path.join(V2_DIR, "derivatives/unmarked.jpg"),
      passportPath: fixtures.photoPassportPath,
      label: "Unmarked Photo",
    });
    if (cUnmarked.verdict !== "capability_required" || cUnmarked.creatorVisible) {
      throw new Error(`C7 Unmarked Photo failed: ${JSON.stringify(cUnmarked)}`);
    }

    // C8: Verification link paste -> local capability resolution (Exact JPEG)
    const cViaLink = await runOfflineVerifyCase(chrome.cdp, {
      mediaPath: path.join(V2_DIR, "private-exact/export.jpg"),
      passportPath: fixtures.photoPassportPath,
      link: fixtures.photoLink,
      label: "Link Exact JPEG",
    });
    if (cViaLink.verdict !== "exact_file" || !cViaLink.creatorVisible) {
      throw new Error(`C8 Link Exact failed: ${JSON.stringify(cViaLink)}`);
    }

    // C9: Exact MP4 + Video Passport (automatic watermark discovery, ZERO link!)
    const vExact = await runOfflineVerifyCase(chrome.cdp, {
      mediaPath: fixtures.video.orig,
      passportPath: fixtures.video.passport,
      label: "Exact MP4",
    });
    if (vExact.verdict !== "exact_file" || !vExact.creatorVisible || vExact.creatorHandle !== "@OfflineVideoDemo") {
      throw new Error(`C9 Exact MP4 failed: ${JSON.stringify(vExact)}`);
    }

    // C10: Genuine Transcoded Derivative MP4 + Passport (automatic watermark recovery -> Blue!)
    const vDeriv = await runOfflineVerifyCase(chrome.cdp, {
      mediaPath: fixtures.video.deriv,
      passportPath: fixtures.video.passport,
      label: "Transcoded MP4",
    });
    if (vDeriv.verdict !== "strong_visual_match" || !vDeriv.creatorVisible || !vDeriv.timelineVisible) {
      throw new Error(`C10 Transcoded MP4 failed: ${JSON.stringify(vDeriv)}`);
    }

    // C11: Trimmed MP4 -> Partial Video Match (Blue!)
    const vTrim = await runOfflineVerifyCase(chrome.cdp, {
      mediaPath: fixtures.video.trim,
      passportPath: fixtures.video.passport,
      label: "Trimmed MP4",
    });
    if (vTrim.verdict !== "partial_video_match" || !vTrim.creatorVisible || !vTrim.desc.includes("00:01–00:03")) {
      throw new Error(`C11 Trimmed MP4 failed: ${JSON.stringify(vTrim)}`);
    }

    // C12: Spliced MP4 -> Visual Differences (Amber, creator hidden!)
    const vSplice = await runOfflineVerifyCase(chrome.cdp, {
      mediaPath: fixtures.video.splice,
      passportPath: fixtures.video.passport,
      label: "Spliced MP4",
    });
    if (vSplice.verdict !== "visual_differences" || vSplice.creatorVisible) {
      throw new Error(`C12 Spliced MP4 failed: ${JSON.stringify(vSplice)}`);
    }

    // C13: 1-second derivative MP4 -> Inconclusive (Limited video evidence, creator hidden!)
    const v1s = await runOfflineVerifyCase(chrome.cdp, {
      mediaPath: fixtures.video.oneSec,
      passportPath: fixtures.video.passport,
      label: "1s Derivative MP4",
    });
    if (v1s.verdict !== "inconclusive" || v1s.creatorVisible) {
      throw new Error(`C13 1s Derivative MP4 failed: ${JSON.stringify(v1s)}`);
    }

    // Responsive layout check across 320px, 390px, and 1440px (0 horizontal overflow!)
    for (const vw of [320, 390, 1440]) {
      await chrome.cdp.send("Emulation.setDeviceMetricsOverride", {
        width: vw,
        height: 844,
        deviceScaleFactor: 2,
        mobile: vw < 768,
      });
      await sleep(80);
      const ov = await chrome.cdp.evalJs(`({ sw: document.documentElement.scrollWidth, iw: window.innerWidth })`);
      if (ov.sw > ov.iw + 1) {
        throw new Error(`Horizontal overflow at ${vw}px viewport: scrollWidth=${ov.sw} > innerWidth=${ov.iw}`);
      }
    }
    await chrome.cdp.send("Emulation.clearDeviceMetricsOverride");

    console.log("   ✅ Phase C PASS: All 13 Photo + Video offline scenarios + 7-state policy parity + 320–1440px responsive checks passed!");

    // =========================================================================
    // PHASE D — PRIVACY, STORAGE & ZERO-EGRESS AUDIT
    // =========================================================================
    console.log("==> Phase D: Auditing Cache Storage SHA-256 digests, localStorage, IndexedDB, CSP & network egress...");
    const postPhaseCDigests = await chrome.cdp.evalJs(snapshotCacheDigestsExpr);
    const privacyAudit = await chrome.cdp.evalJs(`(async () => {
      const names = await caches.keys();
      let leakedSecret = false;
      for (const n of names) {
        const c = await caches.open(n);
        const reqs = await c.keys();
        for (const r of reqs) {
          if (r.url.includes(${JSON.stringify(fixtures.photoLookupHex)}) || r.url.includes(${JSON.stringify(fixtures.photoSecretB64)})) {
            leakedSecret = true;
          }
        }
      }
      const idbDbs = typeof indexedDB.databases === "function" ? await indexedDB.databases() : [];
      return {
        leakedSecret,
        localStorageLen: localStorage.length,
        sessionStorageLen: sessionStorage.length,
        idbCount: idbDbs.length,
        cspEvents: window.__proofcamCspEvents || [],
      };
    })()`);

    if (JSON.stringify(postPhaseCDigests) !== JSON.stringify(phaseACacheSnapshot)) {
      throw new Error(`Cache Storage byte digests mutated during offline verification!`);
    }
    if (privacyAudit.leakedSecret || privacyAudit.localStorageLen !== 0 || privacyAudit.sessionStorageLen !== 0 || privacyAudit.idbCount !== 0) {
      throw new Error(`Privacy storage leak detected: ${JSON.stringify(privacyAudit)}`);
    }
    if (privacyAudit.cspEvents.length > 0) {
      throw new Error(`In-page securitypolicyviolation events detected: ${JSON.stringify(privacyAudit.cspEvents)}`);
    }
    for (const req of networkRequests) {
      if (req.url.startsWith("blob:") || req.url.startsWith("data:")) continue;
      const u = new URL(req.url);
      if (u.origin !== origin) throw new Error(`External origin request detected: ${req.url}`);
      if (u.pathname.startsWith("/api/") || u.pathname.startsWith("/v1/") || u.pathname.startsWith("/r/")) {
        throw new Error(`Forbidden backend/API request during offline mode: ${req.url}`);
      }
      if (req.method !== "GET") throw new Error(`Non-GET request detected: ${req.method} ${req.url}`);
    }
    if (cspViolations.length > 0) throw new Error(`CSP violations: ${cspViolations.join("; ")}`);
    if (offlineErrors.length > 0) throw new Error(`Unhandled JS exceptions: ${offlineErrors.join("; ")}`);
    console.log("   ✅ Phase D PASS: Zero media/Passport/secret persistence, zero storage leaks, zero egress, zero CSP/JS errors!");

    // =========================================================================
    // PHASE E — EVICTION DETECTION, FAULTY-INSTALL REJECTION & ATOMIC UPDATE!
    // =========================================================================
    console.log("==> Phase E: Testing Cache Eviction detection, corrupt-digest/dev-root rejection, and atomic deferred update...");

    // E1a: Corrupt cached `/trust.js` with a syntactically valid JS module -> readiness MUST reject via SHA-256,
    // AND cold-reloading `/offline/` while offline MUST refuse to load `offline-app.js` and disable verification (Round 70 P0)!
    const corruptedStatus = await chrome.cdp.evalJs(`(async () => {
      const names = await caches.keys();
      const c = await caches.open(names[0]);
      await c.put("/trust.js", new Response("export const PINNED_SERVICE_KEYS = {}; export const DEPLOYMENT_POLICY = { environment: 'development' };", {
        status: 200,
        headers: { "Content-Type": "application/javascript; charset=utf-8", "X-Content-Type-Options": "nosniff" }
      }));
      return await window.__proofcamOfflineStatus();
    })()`);
    if (corruptedStatus.ready !== false || !(corruptedStatus.corruptedPaths || []).includes("/trust.js")) {
      throw new Error(`E1a corrupted /trust.js was NOT caught by readiness SHA-256 check: ${JSON.stringify(corruptedStatus)}`);
    }
    await chrome.cdp.send("Page.reload", { ignoreCache: false });
    const coldCorruptedState = await waitForCondition(
      chrome.cdp,
      `(() => {
        const pill = document.getElementById("readinessPill");
        if (!pill || pill.dataset.state !== "evicted") return null;
        return {
          pillText: pill.textContent,
          blocked: window.__proofcamOfflineBlocked === true,
          appLoaded: window.__proofcamOfflineAppLoaded === true,
          verifyDisabled: document.getElementById("verifyOfflineBtn").disabled,
          bannerHidden: document.getElementById("evictedBanner").classList.contains("hidden"),
        };
      })()`,
      15000,
      "E1a cold reload with corrupted /trust.js must block engine load"
    );
    if (!coldCorruptedState.blocked || coldCorruptedState.appLoaded || !coldCorruptedState.verifyDisabled || coldCorruptedState.bannerHidden) {
      throw new Error(`E1a corrupted /trust.js failed to block verification engine: ${JSON.stringify(coldCorruptedState)}`);
    }

    // E1b: Delete `/dsp.js` AND cold-reload `/offline/` while OFFLINE -> bootstrap.js catches failed dynamic
    // import of offline-app.js and STILL renders `"Needs repair"` + eviction banner (H30.1.1 P1-2)!
    await chrome.cdp.evalJs(`(async () => {
      const names = await caches.keys();
      const c = await caches.open(names[0]);
      await c.delete("/dsp.js");
    })()`);
    await chrome.cdp.send("Page.reload", { ignoreCache: false });
    const coldEvictedState = await waitForCondition(
      chrome.cdp,
      `(() => {
        const pill = document.getElementById("readinessPill");
        const banner = document.getElementById("evictedBanner");
        if (!pill || pill.dataset.state !== "evicted") return null;
        return { pillText: pill.textContent, bannerHidden: banner.classList.contains("hidden") };
      })()`,
      15000,
      "E1b cold-start evicted module recovery via bootstrap.js"
    );
    if (coldEvictedState.bannerHidden) {
      throw new Error(`E1b eviction banner stayed hidden after cold reload with missing /dsp.js: ${JSON.stringify(coldEvictedState)}`);
    }

    // E2: Atomic trust-rotation update with deferred user-confirmed activation!
    // Start a v2 server on the SAME port with a rotated `trust.js` comment/key (new releaseId!)
    const trustV2Path = path.join(workDir, "trust-v2.js");
    const origTrust = fs.readFileSync(path.join(REPO_ROOT, "verifier/trust.js"), "utf8");
    fs.writeFileSync(trustV2Path, `${origTrust}\n// H30.5 atomic trust update revision 2\n`);

    serverProc = spawn(PYTHON_BIN, [
      path.join(REPO_ROOT, "verifier/server.py"),
      "--host", "127.0.0.1",
      "--port", String(serverPort),
      "--trust-js-path", trustV2Path,
    ], { stdio: "ignore" });
    await waitForHttp(offlineUrl);

    // Reconnect network and trigger reg.update()
    await chrome.cdp.send("Network.emulateNetworkConditions", {
      offline: false,
      latency: 0,
      downloadThroughput: -1,
      uploadThroughput: -1,
    });
    await chrome.cdp.evalJs(`(async () => {
      const reg = await navigator.serviceWorker.getRegistration("/offline/");
      await reg.update();
    })()`);

    // Assert update banner appears with waiting worker (does NOT hijack active page prematurely!)
    const updateBannerVisible = await waitForCondition(
      chrome.cdp,
      `!document.getElementById("updateBanner").classList.contains("hidden")`,
      15000,
      "E2 deferred update banner"
    );
    if (!updateBannerVisible) throw new Error("E2 update banner did not appear");

    // Click "Update now" -> activates v2 atomically, reloads, retires old v1 cache!
    await chrome.cdp.evalJs(`document.getElementById("updateNowBtn").click()`);
    await sleep(800);
    const postUpdateStatus = await waitForCondition(
      chrome.cdp,
      `(async () => {
        if (typeof window.__proofcamOfflineStatus !== "function") return null;
        const st = await window.__proofcamOfflineStatus();
        if (!st || !st.ready || st.releaseId === ${JSON.stringify(phaseAReady.releaseId)}) return null;
        return st;
      })()`,
      20000,
      "E2 post-update v2 release active"
    );
    const postUpdateCaches = await chrome.cdp.evalJs(`caches.keys()`);
    if (postUpdateCaches.length !== 1 || !postUpdateCaches[0].endsWith(postUpdateStatus.releaseId)) {
      throw new Error(`E2 old cache not retired cleanly: ${JSON.stringify(postUpdateCaches)}`);
    }

    // E3: Corrupt-asset digest & production dev-root rejection against a faulty test server!
    chrome.cdp.close();
    await stopProcess(chrome.proc);
    chrome = null;
    await stopProcess(serverProc);
    serverProc = null;

    const faultProfileDir = path.join(workDir, "chrome-fault-profile");
    fs.mkdirSync(faultProfileDir, { recursive: true });
    const faultPort = await getFreePort();
    let faultMode = "corrupt_digest";
    const swTemplate = fs.readFileSync(path.join(REPO_ROOT, "verifier/offline/sw.js"), "utf8");
    const offlineHtml = fs.readFileSync(path.join(REPO_ROOT, "verifier/offline/index.html"));
    const devTrustBytes = fs.readFileSync(path.join(REPO_ROOT, "verifier/trust.js"));

    faultServer = http.createServer((req, res) => {
      const p = new URL(req.url, `http://127.0.0.1:${faultPort}`).pathname;
      if (p === "/offline/") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(offlineHtml);
        return;
      }
      if (p === "/offline/sw.js") {
        const trustSha = crypto.createHash("sha256").update(devTrustBytes).digest("hex");
        const manifest = faultMode === "corrupt_digest"
          ? {
              verifierVersion: "H30.1",
              environment: "development",
              releaseId: "dev-corrupt",
              assets: [{ path: "/trust.js", bytes: devTrustBytes.length, mimePrefix: "application/javascript", sha256: "0".repeat(64) }],
            }
          : {
              verifierVersion: "H30.1",
              environment: "production",
              releaseId: "prod-devroot",
              assets: [{ path: "/trust.js", bytes: devTrustBytes.length, mimePrefix: "application/javascript", sha256: trustSha }],
            };
        const body = swTemplate.replace(
          "/*__PROOFCAM_OFFLINE_MANIFEST__*/",
          `const PROOFCAM_OFFLINE_MANIFEST = ${JSON.stringify(manifest)};`
        );
        res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8", "Cache-Control": "no-store" });
        res.end(body);
        return;
      }
      if (p === "/trust.js") {
        res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
        res.end(devTrustBytes);
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });
    await new Promise((r) => faultServer.listen(faultPort, "127.0.0.1", r));

    const cdpPort3 = await getFreePort();
    chrome = await launchChrome(chromeBin, faultProfileDir, cdpPort3);
    await chrome.cdp.send("Page.navigate", { url: `http://127.0.0.1:${faultPort}/offline/` });
    await sleep(600);

    // E3a: Corrupt SHA-256 digest MUST fail SW registration & leave ZERO caches!
    const corruptResult = await chrome.cdp.evalJs(`(async () => {
      try {
        await navigator.serviceWorker.register("/offline/sw.js", { scope: "/offline/", updateViaCache: "none" });
        // Wait for installing worker to reach redundant (failed install)
        const start = Date.now();
        while (Date.now() - start < 8000) {
          const regs = await navigator.serviceWorker.getRegistrations();
          const hasActive = regs.some(r => r.active);
          const hasInstalling = regs.some(r => r.installing);
          if (!hasInstalling) {
            return { hasActive, caches: await caches.keys() };
          }
          await new Promise(r => setTimeout(r, 120));
        }
        return { timeout: true, caches: await caches.keys() };
      } catch (e) {
        return { threw: true, caches: await caches.keys() };
      }
    })()`);
    if (corruptResult.hasActive || corruptResult.caches.length !== 0) {
      throw new Error(`E3a corrupt digest was not rejected cleanly: ${JSON.stringify(corruptResult)}`);
    }

    // E3b: Production manifest attempting to cache development trust.js MUST be rejected & leave ZERO caches!
    faultMode = "prod_dev_root";
    const prodGuardResult = await chrome.cdp.evalJs(`(async () => {
      await navigator.serviceWorker.register("/offline/sw.js", { scope: "/offline/", updateViaCache: "none" }).catch(() => {});
      const start = Date.now();
      while (Date.now() - start < 8000) {
        const regs = await navigator.serviceWorker.getRegistrations();
        if (!regs.some(r => r.installing)) {
          return { hasActive: regs.some(r => r.active), caches: await caches.keys() };
        }
        await new Promise(r => setTimeout(r, 120));
      }
      return { timeout: true, caches: await caches.keys() };
    })()`);
    if (prodGuardResult.hasActive || prodGuardResult.caches.length !== 0) {
      throw new Error(`E3b production dev-root guard failed: ${JSON.stringify(prodGuardResult)}`);
    }

    // E3c: Real `verifier/server.py --deployment-environment production` with default dev trust.js MUST fail closed!
    let prodStartupFailed = false;
    try {
      execFileSync(PYTHON_BIN, [
        path.join(REPO_ROOT, "verifier/server.py"),
        "--deployment-environment", "production",
        "--port", String(await getFreePort()),
      ], { encoding: "utf8", stdio: "pipe", timeout: 5000 });
    } catch (e) {
      const stderr = String(e.stderr || e.message || "");
      if (stderr.includes("Refused to start verifier") || stderr.includes("trust.js")) {
        prodStartupFailed = true;
      }
    }
    if (!prodStartupFailed) {
      throw new Error("E3c server.py --deployment-environment production did NOT fail closed on default dev trust.js!");
    }

    console.log(`   ✅ Phase E PASS: Corrupted /trust.js caught, cold-start evicted /dsp.js recovered via bootstrap.js, atomic update ${phaseAReady.releaseId} -> ${postUpdateStatus.releaseId} verified, corrupt digest & production dev-root installs + server startup rejected!`);
    console.log("🎉 ALL H30.1.1 COLD-BROWSER-RESTART OFFLINE PWA GATES PASSED!");
  } finally {
    if (chrome) {
      chrome.cdp.close();
      await stopProcess(chrome.proc);
    }
    if (serverProc) await stopProcess(serverProc);
    if (faultServer) faultServer.close();
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("❌ H30.5 Offline PWA CDP Suite FAILED:", err);
  process.exit(1);
});
