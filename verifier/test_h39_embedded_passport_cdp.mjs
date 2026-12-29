#!/usr/bin/env node
/**
 * ProofCam H39 "ProofCam Inside" Single-File Offline Verification Chrome CDP Suite
 * (`verifier/test_h39_embedded_passport_cdp.mjs`).
 *
 * Proves true zero-JSON single-file offline verification after server shutdown (Airplane Mode):
 * 1. Single embedded JPEG (`photo-proof-inside.jpg`) auto-verifies GREEN ("Original media verified",
 *    `✓ Proof included in this file`, `integrityScope=registered_media_bytes`, 0 network requests, 0 JSON!)
 * 2. Single embedded MP4 (`video-proof-inside.mp4`, with real AAC audio) auto-verifies GREEN
 *    ("Original media verified", `✓ Proof included in this file`, interactive video timeline populated,
 *    exact audio verified, 0 network requests, 0 JSON!)
 * 3. Plain unembedded JPEG dropped alone shows friendly guidance ("This copy doesn't contain an
 *    offline Passport") and auto-opens the optional separate Passport drawer
 * 4. Swapped-passport attack (different capture's Passport embedded in photo) fails closed ("Verification conflict")
 * 5. Truncated & unknown-version embedded JPEGs fail closed with explicit verdicts ("Incomplete embedded proof",
 *    "Unsupported proof version")
 * 6. Embedded JPEG + conflicting separate `.proofcam.json` fails closed ("Verification conflict")
 */

import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const PYTHON_BIN = fs.existsSync(path.join(REPO_ROOT, ".venv/bin/python"))
  ? path.join(REPO_ROOT, ".venv/bin/python")
  : "python3";

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }
function findBin(cands) {
  for (const c of cands) {
    try {
      const p = execFileSync("which", [c], { encoding: "utf8" }).trim();
      if (p) return p;
    } catch {}
  }
  return null;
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
      this.ws.onopen = resolve;
      this.ws.onerror = reject;
    });
    this.ws.onmessage = (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && this.pending.has(m.id)) {
        const { resolve, reject } = this.pending.get(m.id);
        this.pending.delete(m.id);
        if (m.error) reject(new Error(m.error.message || JSON.stringify(m.error)));
        else resolve(m.result);
      } else if (m.method && this.listeners.has(m.method)) {
        for (const fn of this.listeners.get(m.method)) fn(m.params);
      }
    };
  }
  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }
  async send(method, params = {}) {
    await this.ready;
    const cid = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(cid, { resolve, reject });
      this.ws.send(JSON.stringify({ id: cid, method, params }));
    });
  }
  async evalJs(expression) {
    const r = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (r.exceptionDetails) throw new Error(`JS exception: ${JSON.stringify(r.exceptionDetails)}`);
    return r.result ? r.result.value : undefined;
  }
  close() { try { this.ws.close(); } catch {} }
}

function assert(cond, msg) {
  if (!cond) throw new Error(`ASSERTION FAILED: ${msg}`);
}

async function waitForCondition(cdp, expr, timeoutMs, label) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    const val = await cdp.evalJs(expr);
    if (val) return val;
    await sleep(90);
  }
  throw new Error(`Timed out waiting for ${label}`);
}

async function setInputFiles(cdp, inputSelector, files) {
  const doc = await cdp.send("DOM.getDocument", { depth: -1 });
  const node = await cdp.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector: inputSelector });
  assert(node && node.nodeId, `Could not find ${inputSelector}`);
  await cdp.send("DOM.setFileInputFiles", { nodeId: node.nodeId, files });
}

function buildFixtures(workDir) {
  const script = `
import hashlib, io, json, struct, subprocess, sys
from pathlib import Path
import numpy as np
from PIL import Image
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, ${JSON.stringify(REPO_ROOT)})
from benchmarks.matching.multiscale_v2 import compute_multiscale_v2
from protocol.crypto_ref import cbor_canonical, cose_sign1_es256, derive_capability_keys, encrypt_private_evidence, pubkey_to_sec1
from protocol.embedded_passport_v1 import embed_passport_in_jpeg, embed_passport_in_mp4
from protocol.portable_bundle_v1 import encode_portable_bundle
from protocol.video_v1 import VideoSegmentV1, build_signed_video_receipt_v1, precompute_video_luma_delta_field

work = Path(${JSON.stringify(workDir)})
svc_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
svc_kid = bytes.fromhex("55555555666677778888999999999999")
dev_priv = ec.derive_private_key(int("41" * 32, 16), ec.SECP256R1())
dev_pub = pubkey_to_sec1(dev_priv.public_key())
dev_kid = hashlib.sha256(dev_pub).digest()[:16]
creator_id = bytes([0xCC] * 16)

binding_cose = cose_sign1_es256(cbor_canonical({
    "v": 1,
    "binding_id": "binding-h39-inside-1",
    "creator_id": creator_id,
    "verified_handle": "@ProofInsideDemo",
    "display_name": "Proof Inside Demo",
    "official_links": ["https://proofcam.me"],
    "verification_method": "dns_txt_v1",
    "device_key_id": dev_kid,
    "device_pubkey_sec1": dev_pub,
    "issued_at": "2026-12-27T00:00:00Z",
    "valid_until": "2027-12-27T00:00:00Z",
    "service_signing_key_id": svc_kid,
}), svc_priv, svc_kid)

# 1. Real TileWM-watermarked JPEG photo + embedded Passport!
p_secret = bytes(range(0x51, 0x61))
p_lookup, p_enc = derive_capability_keys(p_secret)
w, h = 640, 480
p_wm_grid = precompute_video_luma_delta_field(w, h, p_secret, alpha=3.2, video_range=False)
yy, xx = np.mgrid[0:h, 0:w].astype(np.float64)
r = 128.0 + 52.0 * np.sin(xx / 43.0) + 38.0 * np.cos(yy / 37.0) + p_wm_grid
g = 120.0 + 48.0 * np.cos(xx / 51.0 + 0.5) + 42.0 * np.sin(yy / 29.0) + p_wm_grid
b = 134.0 + 45.0 * np.sin((xx + yy) / 59.0) + p_wm_grid
wm_img = Image.fromarray(np.clip(np.round(np.stack([r, g, b], axis=-1)), 16, 235).astype(np.uint8), mode="RGB")
buf = io.BytesIO()
wm_img.save(buf, format="JPEG", quality=93, subsampling=0)
plain_jpg_bytes = buf.getvalue()
(work / "photo-plain.jpg").write_bytes(plain_jpg_bytes)

p_desc = compute_multiscale_v2(Image.open(io.BytesIO(plain_jpg_bytes)).convert("RGB")).to_bytes()
p_final_sha = hashlib.sha256(plain_jpg_bytes).digest()
p_evidence = {
    "v": 1,
    "media_kind": "photo",
    "final_sha256": p_final_sha,
    "width": w,
    "height": h,
    "visual_descriptor": {"alg": "proofcam-msgrid-v2.2", "bytes": p_desc},
    "depth_evidence": "consistentWith3DScene",
    "depth_policy_v": 2,
    "camera_mode": "rearLiDAR",
}
p_nonce, p_ct = encrypt_private_evidence(p_evidence, p_enc, p_lookup, creator_id, dev_kid)
p_receipt_cose = cose_sign1_es256(cbor_canonical({
    "v": 1,
    "visibility": "private",
    "creator_id": creator_id,
    "device_key_id": dev_kid,
    "lookup_id": p_lookup,
    "capture": {
        "source": "in_app_camera",
        "camera_mode": "rear_lidar",
        "depth_evidence": "consistentWith3DScene",
        "depth_policy_v": 2,
        "processing": {
            "policy": "basic_adjustments_v1",
            "operations": ["exposure"],
            "generative_processing": False,
            "external_import": False,
        },
    },
    "watermark": {
        "scheme": "proofcam-tilewm-v2.1",
        "payload_bits": 128,
    },
    "freshness": {
        "challenge_id": bytes([0x22] * 16),
        "captured_at_claimed": "2026-12-28T10:00:00Z",
    },
    "evidence": {
        "mode": "encrypted_v1",
        "nonce": p_nonce,
        "ciphertext": p_ct,
    },
}), dev_priv, dev_kid)
p_acc_cose = cose_sign1_es256(cbor_canonical({
    "v": 1,
    "receipt_cose_sha256": hashlib.sha256(p_receipt_cose).digest(),
    "registered_at": "2026-12-28T10:00:01Z",
    "creator_binding_id": "binding-h39-inside-1",
    "device_enrollment_id": "enroll-h39-1",
    "attestation_verified": True,
    "attestation_env": "production",
    "service_signing_key_id": svc_kid,
}), svc_priv, svc_kid)
p_passport_dict = encode_portable_bundle(
    secret=p_secret,
    receipt_cose=p_receipt_cose,
    acceptance_cose=p_acc_cose,
    creator_binding_cose=binding_cose,
    transparency_attachments=[],
    purpose="portable",
)
p_passport_bytes = json.dumps(p_passport_dict).encode("utf-8")
(work / "photo.proofcam.json").write_bytes(p_passport_bytes)

emb_jpg = embed_passport_in_jpeg(plain_jpg_bytes, p_passport_bytes)
(work / "photo-proof-inside.jpg").write_bytes(emb_jpg)

# 2. Real TileWM-watermarked MP4 with genuine AAC audio + embedded Passport!
v_secret = bytes(range(0x71, 0x81))
vw, vh = 384, 384
wm_grid = precompute_video_luma_delta_field(vw, vh, v_secret, alpha=3.0, video_range=False)
frames_dir = work / "vframes"
frames_dir.mkdir(exist_ok=True)
fps = 10
idx = 0
for s in [11, 22, 33]:
    y2, x2 = np.mgrid[0:vh, 0:vw].astype(np.float64)
    cx, cy = x2 / vw, y2 / vh
    phase = s * 1.4
    box = (((y2.astype(int) // 48 + s) % 3 == 0) & ((x2.astype(int) // 48 + s * 2) % 3 == 0)).astype(np.float64) * 65.0
    img = 112.0 + 48.0 * np.sin(cx * 4 * np.pi + phase) + 40.0 * np.cos(cy * 3 * np.pi - phase * 0.5) + box + wm_grid
    arr = np.clip(np.round(img), 16, 235).astype(np.uint8)
    im = Image.fromarray(np.stack([arr, arr, arr], axis=-1), mode="RGB")
    for _ in range(fps):
        im.save(frames_dir / f"f_{idx:04d}.png")
        idx += 1

plain_mp4 = work / "video-plain.mp4"
subprocess.run([
    "ffmpeg", "-y", "-loglevel", "error",
    "-framerate", str(fps), "-i", str(frames_dir / "f_%04d.png"),
    "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=48000:duration=3.0",
    "-c:v", "libx264", "-pix_fmt", "yuv420p", "-crf", "16", "-g", str(fps),
    "-c:a", "aac", "-b:a", "64k", "-ac", "1", "-movflags", "+faststart",
    str(plain_mp4)
], check=True)

segments = []
for i in range(3):
    ap = work / f"vanchor_{i}.png"
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-ss", str(i + 0.5), "-i", str(plain_mp4), "-frames:v", "1", str(ap)], check=True)
    desc = compute_multiscale_v2(Image.open(ap).convert("RGB")).to_bytes()
    segments.append(VideoSegmentV1(idx=i, start_ms=i*1000, end_ms=(i+1)*1000, anchor_ms=i*1000+500, visual_desc=desc, depth_evidence="consistentWith3DScene"))

v_bytes = plain_mp4.read_bytes()
v_receipt, _, _, _ = build_signed_video_receipt_v1(
    creator_id=creator_id,
    device_key_id=dev_kid,
    device_privkey=dev_priv,
    challenge_id=bytes([0x33]*16),
    captured_at_iso="2026-12-28T10:05:00Z",
    camera_mode="rearLiDAR",
    overall_depth_evidence="consistentWith3DScene",
    depth_policy_v=2,
    final_mp4_sha256=hashlib.sha256(v_bytes).digest(),
    width=vw, height=vh, duration_ms=3000, nominal_fps=fps, codec="h264", audio_present=True,
    segments=segments, secret=v_secret,
)
v_acc = cose_sign1_es256(cbor_canonical({
    "v": 1,
    "receipt_cose_sha256": hashlib.sha256(v_receipt).digest(),
    "registered_at": "2026-12-28T10:05:01Z",
    "creator_binding_id": "binding-h39-inside-1",
    "device_enrollment_id": "enroll-h39-1",
    "attestation_verified": True,
    "attestation_env": "production",
    "service_signing_key_id": svc_kid,
}), svc_priv, svc_kid)
v_passport_dict = encode_portable_bundle(
    secret=v_secret,
    receipt_cose=v_receipt,
    acceptance_cose=v_acc,
    creator_binding_cose=binding_cose,
    transparency_attachments=[],
    purpose="portable",
)
v_passport_bytes = json.dumps(v_passport_dict).encode("utf-8")
(work / "video.proofcam.json").write_bytes(v_passport_bytes)
(work / "video-proof-inside.mp4").write_bytes(embed_passport_in_mp4(v_bytes, v_passport_bytes))

# 3. Adversarial fixtures:
# (a) Swapped passport: video's Passport embedded inside photo's JPEG!
(work / "photo-swapped-passport.jpg").write_bytes(embed_passport_in_jpeg(plain_jpg_bytes, v_passport_bytes))
# (b) Unknown framing version 0x02 inside JPEG APP11
unk = bytearray(emb_jpg)
magic_pos = unk.index(b"PROOFCAM_PASSPORT_V1\\x00")
unk[magic_pos + 21] = 0x02
(work / "photo-unknown-version.jpg").write_bytes(bytes(unk))
# (c) Truncated JPEG
(work / "photo-truncated.jpg").write_bytes(emb_jpg[:-120])
print("FIXTURES_OK")
`;
  const out = execFileSync(PYTHON_BIN, ["-c", script], { encoding: "utf8" });
  assert(out.includes("FIXTURES_OK"), "Fixture generation failed");
}

async function main() {
  const chromeBin = findBin(["google-chrome-stable", "google-chrome", "chromium", "chromium-browser"]);
  assert(chromeBin, "Chrome/Chromium binary not found");

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofcam-h39-work-"));
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofcam-h39-cdp-"));
  const verifierPort = await getFreePort();
  const cdpPort = await getFreePort();

  let verifierProc = null;
  let chromeProc = null;
  let cdp = null;

  try {
    buildFixtures(workDir);

    verifierProc = spawn(PYTHON_BIN, ["-m", "verifier.server", "--host", "127.0.0.1", "--port", String(verifierPort)], {
      cwd: REPO_ROOT,
      stdio: ["ignore", "pipe", "pipe"],
    });
    await waitForHttp(`http://127.0.0.1:${verifierPort}/offline/`);

    chromeProc = spawn(
      chromeBin,
      [
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        `--remote-debugging-port=${cdpPort}`,
        `--user-data-dir=${userDataDir}`,
        "about:blank",
      ],
      { stdio: "ignore" }
    );
    const wsUrl = await waitForCdpTarget(cdpPort);
    cdp = new CdpClient(wsUrl);
    await cdp.send("Page.enable");
    await cdp.send("Network.enable");
    const observedHttp = [];
    cdp.on("Network.requestWillBeSent", (p) => {
      if (p?.request?.url?.startsWith("http")) observedHttp.push(`${p.request.method} ${p.request.url}`);
    });

    // Gate 0 (Astra Round 84 P1-3): Online `/` with navigator.onLine===true verifies embedded JPEG & MP4 with ZERO additional HTTP requests!
    await cdp.send("Page.navigate", { url: `http://127.0.0.1:${verifierPort}/` });
    await waitForCondition(cdp, `document.readyState === "complete" && Boolean(globalThis.__proofcamReady)`, 15000, "Online / ready");
    await cdp.evalJs(`window.scrollTo(0, document.body.scrollHeight)`);
    await sleep(350);
    await cdp.evalJs(`window.scrollTo(0, 0)`);
    await sleep(150);
    const baselineReqs = observedHttp.length;

    await setInputFiles(cdp, "#fileInput", [path.join(workDir, "photo-proof-inside.jpg")]);
    const onlinePhotoRes = await waitForCondition(
      cdp,
      `(() => {
        const card = document.getElementById("resultCard");
        if (!card || card.classList.contains("hidden")) return null;
        const t = document.getElementById("badgeTitle")?.textContent || "";
        return t ? { title: t, desc: document.getElementById("badgeDesc")?.textContent || "" } : null;
      })()`,
      15000,
      "Online / embedded JPEG verification"
    );
    assert(onlinePhotoRes.title === "Original media verified", `Online / embedded JPEG unexpected title: ${JSON.stringify(onlinePhotoRes)}`);
    assert(
      observedHttp.length === baselineReqs,
      `Online / embedded JPEG leaked HTTP request(s): ${JSON.stringify(observedHttp.slice(baselineReqs))}`
    );

    await setInputFiles(cdp, "#fileInput", [path.join(workDir, "video-proof-inside.mp4")]);
    const onlineVideoRes = await waitForCondition(
      cdp,
      `(() => {
        const card = document.getElementById("resultCard");
        if (!card || card.classList.contains("hidden")) return null;
        const d = document.getElementById("badgeDesc")?.textContent || "";
        return d.includes("This video matches") ? { title: document.getElementById("badgeTitle")?.textContent || "", desc: d } : null;
      })()`,
      20000,
      "Online / embedded MP4 verification"
    );
    assert(onlineVideoRes.title === "Original media verified", `Online / embedded MP4 unexpected title: ${JSON.stringify(onlineVideoRes)}`);
    assert(
      observedHttp.length === baselineReqs,
      `Online / embedded MP4 leaked HTTP request(s): ${JSON.stringify(observedHttp.slice(baselineReqs))}`
    );

    const offlineUrl = `http://127.0.0.1:${verifierPort}/offline/`;
    await cdp.send("Page.navigate", { url: offlineUrl });
    await waitForCondition(
      cdp,
      `document.getElementById("readinessPill")?.dataset?.state === "ready"`,
      20000,
      "Offline PWA ready"
    );

    // KILL the server completely -> TRUE AIRPLANE MODE (zero network possible!)
    verifierProc.kill("SIGKILL");
    verifierProc = null;
    await sleep(300);

    // Reload directly from Service Worker cache while server is DEAD!
    await cdp.send("Page.reload", { ignoreCache: false });
    await waitForCondition(
      cdp,
      `document.getElementById("readinessPill")?.dataset?.state === "ready"`,
      15000,
      "Offline PWA ready after server shutdown"
    );

    // Test 1: Single-file ProofCam Inside JPEG -> auto-verifies GREEN with ZERO JSON file!
    await setInputFiles(cdp, "#mediaFileInput", [path.join(workDir, "photo-proof-inside.jpg")]);
    const photoRes = await waitForCondition(
      cdp,
      `(() => {
        const card = document.getElementById("resultCard");
        if (!card || card.classList.contains("hidden")) return null;
        return {
          tone: card.dataset.tone,
          verdict: card.dataset.verdict,
          integrityScope: card.dataset.integrityScope,
          title: document.getElementById("resultTitle").textContent,
          desc: document.getElementById("resultDesc").textContent,
          badgeVisible: !document.getElementById("proofInsideBadge").classList.contains("hidden"),
          badgeText: document.getElementById("proofInsideBadge").textContent,
          handle: document.getElementById("creatorHandle").textContent,
          tech: document.getElementById("techGrid").innerText,
        };
      })()`,
      15000,
      "Single-file embedded JPEG verification"
    );
    assert(photoRes.tone === "exact", `Expected exact tone for embedded JPEG, got ${JSON.stringify(photoRes)}`);
    assert(photoRes.verdict === "exact_original_media", `Expected exact_original_media, got ${photoRes.verdict}`);
    assert(photoRes.integrityScope === "registered_media_bytes", `Unexpected integrityScope ${photoRes.integrityScope}`);
    assert(photoRes.title === "Original media verified", `Unexpected title ${photoRes.title}`);
    assert(photoRes.badgeVisible && photoRes.badgeText.includes("Proof included"), "ProofCam Inside badge missing");
    assert(photoRes.handle === "@ProofInsideDemo", `Unexpected handle ${photoRes.handle}`);

    // Reset & Test 2: Single-file ProofCam Inside MP4 (with real AAC) -> auto-verifies GREEN + interactive timeline!
    await cdp.evalJs(`document.getElementById("verifyAnotherBtn").click()`);
    await setInputFiles(cdp, "#mediaFileInput", [path.join(workDir, "video-proof-inside.mp4")]);
    const videoRes = await waitForCondition(
      cdp,
      `(() => {
        const card = document.getElementById("resultCard");
        if (!card || card.classList.contains("hidden")) return null;
        return {
          tone: card.dataset.tone,
          verdict: card.dataset.verdict,
          integrityScope: card.dataset.integrityScope,
          title: document.getElementById("resultTitle").textContent,
          desc: document.getElementById("resultDesc").textContent,
          desc: document.getElementById("resultDesc").textContent,
          badgeVisible: !document.getElementById("proofInsideBadge").classList.contains("hidden"),
          handle: document.getElementById("creatorHandle").textContent,
          pillCount: document.querySelectorAll("#timelinePills .timeline-pill").length,
        };
      })()`,
      20000,
      "Single-file embedded MP4 verification"
    );
    assert(videoRes.tone === "exact" && videoRes.verdict === "exact_original_media", `Unexpected video result: ${JSON.stringify(videoRes)}`);
    assert(videoRes.badgeVisible, "ProofCam Inside badge missing on embedded MP4");
    assert(videoRes.handle === "@ProofInsideDemo", `Unexpected video handle ${videoRes.handle}`);
    assert(videoRes.pillCount === 3, `Expected 3 timeline pills, got ${videoRes.pillCount}`);
    assert(videoRes.desc.includes("video and audio bytes verified"), `Expected AAC audio confirmation, got ${videoRes.desc}`);

    // Reset & Test 3: Plain unembedded JPEG alone -> clear guidance + separate Passport disclosure opened!
    await cdp.evalJs(`document.getElementById("verifyAnotherBtn").click()`);
    await setInputFiles(cdp, "#mediaFileInput", [path.join(workDir, "photo-plain.jpg")]);
    const plainRes = await waitForCondition(
      cdp,
      `(() => {
        const err = document.getElementById("errorBox");
        if (!err || err.classList.contains("hidden")) return null;
        return {
          errorText: err.textContent,
          disclosureOpen: document.getElementById("separatePassportDisclosure").open,
          verifyDisabled: document.getElementById("verifyOfflineBtn").disabled,
        };
      })()`,
      8000,
      "Plain JPEG guidance"
    );
    assert(plainRes.errorText.includes("doesn't contain an offline Passport"), `Unexpected guidance: ${plainRes.errorText}`);
    assert(plainRes.disclosureOpen === true, "Separate Passport disclosure should auto-open for unembedded copy");
    assert(plainRes.verifyDisabled === true, "Verify button must remain disabled until Passport attached");

    // Test 4: Swapped Passport embedded inside photo -> fails closed with Verification conflict!
    await setInputFiles(cdp, "#mediaFileInput", [path.join(workDir, "photo-swapped-passport.jpg")]);
    const swappedRes = await waitForCondition(
      cdp,
      `(() => {
        const card = document.getElementById("resultCard");
        if (!card || card.classList.contains("hidden")) return null;
        return { tone: card.dataset.tone, verdict: card.dataset.verdict, title: document.getElementById("resultTitle").textContent };
      })()`,
      12000,
      "Swapped passport conflict"
    );
    assert(swappedRes.tone === "danger" && swappedRes.verdict === "association_conflict", `Expected conflict, got ${JSON.stringify(swappedRes)}`);

    // Test 5: Unknown framing version -> explicit Unsupported proof version!
    await cdp.evalJs(`document.getElementById("verifyAnotherBtn").click()`);
    await setInputFiles(cdp, "#mediaFileInput", [path.join(workDir, "photo-unknown-version.jpg")]);
    const unkRes = await waitForCondition(
      cdp,
      `(() => {
        const card = document.getElementById("resultCard");
        if (!card || card.classList.contains("hidden")) return null;
        return { tone: card.dataset.tone, verdict: card.dataset.verdict, title: document.getElementById("resultTitle").textContent };
      })()`,
      10000,
      "Unknown framing version verdict"
    );
    assert(unkRes.verdict === "unsupported_proof_version" && unkRes.title === "Unsupported proof version", `Unexpected: ${JSON.stringify(unkRes)}`);

    // Test 6: Truncated embedded JPEG -> explicit Incomplete embedded proof!
    await cdp.evalJs(`document.getElementById("verifyAnotherBtn").click()`);
    await setInputFiles(cdp, "#mediaFileInput", [path.join(workDir, "photo-truncated.jpg")]);
    const truncRes = await waitForCondition(
      cdp,
      `(() => {
        const card = document.getElementById("resultCard");
        if (!card || card.classList.contains("hidden")) return null;
        return { verdict: card.dataset.verdict, title: document.getElementById("resultTitle").textContent };
      })()`,
      10000,
      "Truncated embedded JPEG verdict"
    );
    assert(truncRes.verdict === "truncated_embedded_proof" && truncRes.title === "Incomplete embedded proof", `Unexpected: ${JSON.stringify(truncRes)}`);

    // Test 7: Embedded photo + conflicting separate video Passport -> Verification conflict!
    await cdp.evalJs(`document.getElementById("verifyAnotherBtn").click()`);
    await setInputFiles(cdp, "#pairFileInput", [
      path.join(workDir, "photo-proof-inside.jpg"),
      path.join(workDir, "video.proofcam.json"),
    ]);
    await waitForCondition(cdp, `!document.getElementById("verifyOfflineBtn").disabled`, 5000, "Verify enabled");
    await cdp.evalJs(`document.getElementById("verifyOfflineBtn").click()`);
    const conflictRes = await waitForCondition(
      cdp,
      `(() => {
        const card = document.getElementById("resultCard");
        if (!card || card.classList.contains("hidden")) return null;
        return { tone: card.dataset.tone, verdict: card.dataset.verdict, title: document.getElementById("resultTitle").textContent };
      })()`,
      10000,
      "Embedded vs separate Passport conflict"
    );
    assert(conflictRes.tone === "danger" && conflictRes.verdict === "association_conflict", `Expected conflict, got ${JSON.stringify(conflictRes)}`);

    console.log("✅ ALL H39 PROOFCAM INSIDE SINGLE-FILE ONLINE (0-REQUEST) & AIRPLANE-MODE CHROME CDP GATES PASSED (JPEG + MP4 + 5 ADVERSARIAL CASES)!");
  } finally {
    if (cdp) cdp.close();
    if (chromeProc) {
      try { chromeProc.kill("SIGKILL"); } catch {}
      await new Promise((r) => {
        if (chromeProc.exitCode !== null) return r();
        chromeProc.once("exit", r);
        setTimeout(r, 1500);
      });
    }
    if (verifierProc) { try { verifierProc.kill("SIGKILL"); } catch {} }
    try { fs.rmSync(workDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch {}
    try { fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch {}
  }
}

main().catch((err) => {
  console.error("❌ H39 ProofCam Inside CDP Suite failed:", err);
  process.exit(1);
});
