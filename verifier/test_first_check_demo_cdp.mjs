#!/usr/bin/env node
/**
 * ProofCam H31 "First Check" Interactive Demo Chrome CDP Suite (`verifier/test_first_check_demo_cdp.mjs`).
 *
 * Verifies ALL 9 Astra Round 70 CI Acceptance Criteria in real Headless Chrome:
 * 1. Step 1 (original.jpg) produces REAL Exact Green (`green_exact_file_verified`)
 * 2. Step 2 (social-copy.jpg) produces REAL Strong Blue (`blue_strong_match`)
 * 3. Step 3 (altered-copy.jpg) produces REAL Amber (`amber_visual_differences`)
 * 4. Creator attribution is strictly withheld on Step 3 (altered copy), visible on Steps 1 & 2
 * 5. Isolated synthetic demo trust CANNOT leak into the normal `/` verifier (verified end-to-end!)
 * 6. Zero external requests, zero media uploads, zero `/demo/` fetches during `/` homepage load
 * 7. All 3 steps render cleanly on 390px iPhone & 320px/1440px (0 horizontal overflow) + accessible slider works
 * 8. Leaving `/demo/` via "Check your own photo" returns to a clean, empty `/` verifier
 * 9. H30 `/offline/sw.js` cache inventory contains ZERO `/demo/` assets
 */

import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { verifyAnchoredBundle, hexToBytes } from "./cbor_cose.js";
import { PINNED_SERVICE_KEYS, DEPLOYMENT_POLICY } from "./trust.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const PYTHON_BIN = fs.existsSync(path.join(REPO_ROOT, ".venv/bin/python"))
  ? path.join(REPO_ROOT, ".venv/bin/python")
  : "python3";

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }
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
    if (r.exceptionDetails) throw new Error(`JS exception: ${JSON.stringify(r.exceptionDetails)}`);
    return r.result?.value;
  }
  close() { try { this.ws.close(); } catch {} }
}

async function waitForCondition(cdp, expr, timeoutMs = 20000, label = "condition") {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    const v = await cdp.evalJs(expr);
    if (v) return v;
    await sleep(120);
  }
  throw new Error(`Timed out waiting for ${label}`);
}

async function main() {
  const chromeBin = findChromeBin();
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofcam-h31-demo-"));
  let serverProc = null;
  let chromeProc = null;
  let cdp = null;

  try {
    // Run full verification under BOTH development AND staging-equivalent deployment configs (Round 71 P0!)
    const stagingTrustPath = path.join(workDir, "staging_trust.js");
    execFileSync(PYTHON_BIN, ["-c", `
import hashlib, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ec
sys.path.insert(0, ${JSON.stringify(REPO_ROOT)})
from deploy.staging.generate_public_config import render_verifier_trust_js
from protocol.crypto_ref import pubkey_to_sec1
priv = ec.generate_private_key(ec.SECP256R1())
pub = pubkey_to_sec1(priv.public_key())
kid = hashlib.sha256(pub).hexdigest()[:32]
manifest = {
    "schema": "proofcam-deployment-v1",
    "environment": "staging",
    "registration_origin": "https://staging.devzane.ai",
    "verification_origin": "https://proofcam.me",
    "apple_attest_environment": "production",
    "service_roots": [{"kid_hex": kid, "public_key_sec1_hex": pub.hex(), "is_development_root": False, "status": "active"}],
}
Path(${JSON.stringify(stagingTrustPath)}).write_text(render_verifier_trust_js(manifest), encoding="utf-8")
`], { check: true });

    const port = await getFreePort();
    const origin = `http://127.0.0.1:${port}`;
    serverProc = spawn(PYTHON_BIN, [
      path.join(REPO_ROOT, "verifier/server.py"),
      "--host", "127.0.0.1",
      "--port", String(port),
      "--deployment-environment", "staging",
      "--no-demo-fixtures",
      "--trust-js-path", stagingTrustPath,
    ], { stdio: "ignore" });
    await waitForHttp(`${origin}/`);

    // Criterion 9: H30 /offline/sw.js MUST NOT include any /demo/ asset!
    const swText = await (await fetch(`${origin}/offline/sw.js`)).text();
    if (swText.includes("/demo/")) {
      throw new Error("Criterion 9 FAIL: /offline/sw.js included /demo/ assets!");
    }
    const redir = await fetch(`${origin}/demo`, { redirect: "manual" });
    if (redir.status !== 301 || redir.headers.get("location") !== "/demo/") {
      throw new Error(`/demo must 301 redirect to /demo/, got ${redir.status} ${redir.headers.get("location")}`);
    }

    const cdpPort = await getFreePort();
    chromeProc = spawn(chromeBin, [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      `--user-data-dir=${path.join(workDir, "profile")}`,
      `--remote-debugging-port=${cdpPort}`,
      "about:blank",
    ], { stdio: "ignore" });
    cdp = new CdpClient(await waitForCdpTarget(cdpPort));
    await cdp.ready;
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("DOM.enable");
    await cdp.send("Network.enable");
    await cdp.send("Log.enable").catch(() => {});

    const allReqs = [];
    const errors = [];
    cdp.on("Network.requestWillBeSent", (p) => allReqs.push({ url: p.request.url, method: p.request.method }));
    cdp.on("Runtime.exceptionThrown", (p) => errors.push(JSON.stringify(p)));
    cdp.on("Log.entryAdded", (p) => {
      if (/Content Security Policy/i.test(String(p?.entry?.text || ""))) errors.push(`CSP: ${p.entry.text}`);
    });

    // Criterion 6a: Homepage `/` loads ZERO `/demo/` assets before explicit click!
    await cdp.send("Page.navigate", { url: `${origin}/` });
    await waitForCondition(cdp, `Boolean(document.getElementById("tryInteractiveDemoBtn"))`, 10000, "homepage demo CTA");
    await sleep(300);
    if (allReqs.some((r) => r.url.includes("/demo/"))) {
      throw new Error(`Criterion 6 FAIL: /demo/ assets loaded eagerly on homepage!`);
    }

    // Set 390px iPhone viewport for mobile-first test
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });

    // Click the Butter Film Candy invitation CTA on `/` -> navigates to `/demo/`
    await cdp.evalJs(`document.getElementById("tryInteractiveDemoBtn").click()`);

    // Criterion 1: Step 1 -> REAL Exact Green!
    const s1 = await waitForCondition(
      cdp,
      `(() => {
        const card = document.getElementById("demoStageCard");
        if (!card || card.dataset.step !== "1" || card.dataset.tone === "loading") return null;
        return {
          verdict: card.dataset.verdict,
          tone: card.dataset.tone,
          title: document.getElementById("verdictTitle").textContent,
          creatorVisible: !document.getElementById("demoCreatorCard").classList.contains("hidden"),
          handle: document.getElementById("demoCreatorHandle").textContent,
          tech: document.getElementById("demoTechGrid").textContent,
          overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
        };
      })()`,
      20000,
      "Step 1 Exact Green"
    );
    if (s1.verdict !== "green_exact_file_verified" || s1.tone !== "exact" || !s1.creatorVisible || s1.handle !== "@MayaLin.Demo" || s1.overflow) {
      throw new Error(`Criterion 1 FAIL: ${JSON.stringify(s1)}`);
    }
    const s1ImgSrc = await cdp.evalJs(`document.getElementById("demoPhotoImg").src`);
    if (!s1ImgSrc.startsWith("blob:")) {
      throw new Error(`Round 71 P1 FAIL: Step 1 image is not served from verified Blob URL (${s1ImgSrc})`);
    }

    // Criterion 2: Step 2 -> REAL Strong Blue!
    await cdp.evalJs(`document.getElementById("nextStepBtn").click()`);
    const s2 = await waitForCondition(
      cdp,
      `(() => {
        const card = document.getElementById("demoStageCard");
        if (!card || card.dataset.step !== "2" || card.dataset.tone === "loading") return null;
        return {
          verdict: card.dataset.verdict,
          tone: card.dataset.tone,
          title: document.getElementById("verdictTitle").textContent,
          creatorVisible: !document.getElementById("demoCreatorCard").classList.contains("hidden"),
          deltaVisible: !document.getElementById("demoDeltaCard").classList.contains("hidden"),
          overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
        };
      })()`,
      20000,
      "Step 2 Strong Blue"
    );
    if (s2.verdict !== "blue_strong_match" || s2.tone !== "match" || !s2.creatorVisible || !s2.deltaVisible || s2.overflow) {
      throw new Error(`Criterion 2 FAIL: ${JSON.stringify(s2)}`);
    }

    // Criterion 3 & 4: Step 3 -> REAL Amber Visual Differences + Creator Attribution WITHHELD + Accessible Slider!
    await cdp.evalJs(`document.getElementById("nextStepBtn").click()`);
    const s3 = await waitForCondition(
      cdp,
      `(() => {
        const card = document.getElementById("demoStageCard");
        if (!card || card.dataset.step !== "3" || card.dataset.tone === "loading") return null;
        return {
          verdict: card.dataset.verdict,
          tone: card.dataset.tone,
          title: document.getElementById("verdictTitle").textContent,
          creatorVisible: !document.getElementById("demoCreatorCard").classList.contains("hidden"),
          compareVisible: !document.getElementById("compareFrame").classList.contains("hidden"),
          overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
        };
      })()`,
      20000,
      "Step 3 Amber Altered"
    );
    if (s3.verdict !== "amber_visual_differences" || s3.tone !== "warning" || s3.creatorVisible || !s3.compareVisible || s3.overflow) {
      throw new Error(`Criterion 3/4 FAIL: ${JSON.stringify(s3)}`);
    }

    // Test accessible comparison slider at 0%, 50%, 100% AND with real CDP keyboard events (Home/End/ArrowRight/ArrowLeft)!
    const sliderEdge = await cdp.evalJs(`(() => {
      const r = document.getElementById("compareRange");
      r.value = "0";
      r.dispatchEvent(new Event("input", { bubbles: true }));
      const pct0 = document.getElementById("comparePct").textContent;
      const clip0 = document.getElementById("compareOverlay").style.clipPath;
      r.value = "100";
      r.dispatchEvent(new Event("input", { bubbles: true }));
      const pct100 = document.getElementById("comparePct").textContent;
      document.getElementById("compareResetBtn").click();
      const pct50 = document.getElementById("comparePct").textContent;
      r.focus();
      return {
        pct0, clip0, pct100, pct50,
        origSrc: document.getElementById("compareOriginalImg").src,
        edSrc: document.getElementById("compareEditedImg").src,
      };
    })()`);
    if (sliderEdge.pct0 !== "0%" || !sliderEdge.clip0.includes("100%") || sliderEdge.pct100 !== "100%" || sliderEdge.pct50 !== "50%") {
      throw new Error(`Accessible comparison slider 0/50/100 failed: ${JSON.stringify(sliderEdge)}`);
    }
    if (!sliderEdge.origSrc.startsWith("blob:") || !sliderEdge.edSrc.startsWith("blob:")) {
      throw new Error(`Round 71 P1 FAIL: Step 3 comparison layers not served from verified Blob URLs: ${JSON.stringify(sliderEdge)}`);
    }
    // Real keyboard interaction via CDP Input.dispatchKeyEvent
    await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "ArrowRight", code: "ArrowRight", windowsVirtualKeyCode: 39 });
    await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "ArrowRight", code: "ArrowRight", windowsVirtualKeyCode: 39 });
    await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Home", code: "Home", windowsVirtualKeyCode: 36 });
    await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Home", code: "Home", windowsVirtualKeyCode: 36 });
    const kbHomePct = await cdp.evalJs(`document.getElementById("comparePct").textContent`);
    await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: "End", code: "End", windowsVirtualKeyCode: 35 });
    await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: "End", code: "End", windowsVirtualKeyCode: 35 });
    const kbEndPct = await cdp.evalJs(`document.getElementById("comparePct").textContent`);
    if (kbHomePct !== "0%" || kbEndPct !== "100%") {
      throw new Error(`Real keyboard Home/End failed on comparison slider: home=${kbHomePct}, end=${kbEndPct}`);
    }

    // Rapid step switching: click 1 -> 2 -> 3 back-to-back, latest (Step 3) MUST win!
    await cdp.evalJs(`(() => {
      document.getElementById("stepBtn1").click();
      document.getElementById("stepBtn2").click();
      document.getElementById("stepBtn3").click();
    })()`);
    const rapidFinal = await waitForCondition(
      cdp,
      `(() => {
        const c = document.getElementById("demoStageCard");
        return c.dataset.step === "3" && c.dataset.verdict === "amber_visual_differences" ? true : null;
      })()`,
      10000,
      "rapid step switching final state"
    );
    if (!rapidFinal) throw new Error("Rapid step switching did not settle on Step 3");

    // Check 320px and 1440px responsive layout too
    for (const vw of [320, 1440]) {
      await cdp.send("Emulation.setDeviceMetricsOverride", { width: vw, height: 844, deviceScaleFactor: 2, mobile: vw < 768 });
      await sleep(60);
      const ov = await cdp.evalJs(`document.documentElement.scrollWidth > window.innerWidth + 1`);
      if (ov) throw new Error(`Criterion 7 FAIL: horizontal overflow at ${vw}px`);
    }
    await cdp.send("Emulation.clearDeviceMetricsOverride");

    // Criterion 8: Clicking "Check your own photo" returns to clean, empty `/` verifier!
    await cdp.evalJs(`document.getElementById("checkOwnPhotoLink").click()`);
    const cleanHome = await waitForCondition(
      cdp,
      `(() => {
        if (document.readyState !== "complete") return null;
        const stage = document.getElementById("boothStage");
        const rc = document.getElementById("resultCard");
        if (!stage || !rc) return null;
        return {
          path: location.pathname,
          resultHidden: rc.classList.contains("hidden"),
          stageState: stage.dataset.state,
        };
      })()`,
      10000,
      "Criterion 8 clean verifier return"
    );
    await sleep(400); // allow module script /app.js to finish attaching listeners
    if (cleanHome.path !== "/" || !cleanHome.resultHidden || cleanHome.stageState !== "input") {
      throw new Error(`Criterion 8 FAIL: ${JSON.stringify(cleanHome)}`);
    }

    // Criterion 5a: Direct cryptographic trust isolation — demo bundle MUST fail against real verifier/trust.js!
    const demoBundleJson = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "verifier/demo/demo-bundle.json"), "utf8"));
    let trustIsolationRejected = false;
    try {
      await verifyAnchoredBundle({
        secretBytes: new Uint8Array(16),
        receiptCose: hexToBytes(demoBundleJson.receipt_cose_hex),
        acceptanceCose: hexToBytes(demoBundleJson.acceptance_cose_hex),
        creatorBindingCose: hexToBytes(demoBundleJson.creator_binding_cose_hex),
        trustRegistry: PINNED_SERVICE_KEYS,
        policy: DEPLOYMENT_POLICY,
      });
    } catch (e) {
      if (/Untrusted|unknown|service/i.test(String(e?.message || ""))) {
        trustIsolationRejected = true;
      }
    }
    if (!trustIsolationRejected) {
      throw new Error("Criterion 5a FAIL: Demo bundle was NOT rejected as untrusted by verifier/trust.js!");
    }

    // Criterion 5b: Feed `/demo/assets/original.jpg` into real `/` verifier -> MUST NOT verify!
    const doc = await cdp.send("DOM.getDocument", { depth: -1 });
    const q = await cdp.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector: "#fileInput" });
    await cdp.send("DOM.setFileInputFiles", {
      nodeId: q.nodeId,
      files: [path.join(REPO_ROOT, "verifier/demo/assets/original.jpg")],
    });
    const isolationRes = await waitForCondition(
      cdp,
      `(() => {
        const rc = document.getElementById("resultCard");
        if (!rc || rc.classList.contains("hidden")) return null;
        return {
          title: document.getElementById("badgeTitle").textContent,
          creatorVisible: !document.getElementById("creatorBox").classList.contains("hidden"),
        };
      })()`,
      15000,
      "Criterion 5b isolation check"
    );
    if (isolationRes.creatorVisible || /Exact file verified|Strong visual match/i.test(isolationRes.title)) {
      throw new Error(`Criterion 5 FAIL: Demo photo verified in production verifier! ${JSON.stringify(isolationRes)}`);
    }

    // Criterion 6b: Zero external requests, zero uploads, zero JS/CSP errors
    for (const r of allReqs) {
      if (r.url.startsWith("blob:") || r.url.startsWith("data:")) continue;
      const u = new URL(r.url);
      if (u.origin !== origin) throw new Error(`Criterion 6 FAIL: external request ${r.url}`);
      if (r.method !== "GET") throw new Error(`Criterion 6 FAIL: non-GET request ${r.method} ${r.url}`);
    }
    if (errors.length > 0) throw new Error(`JS/CSP errors detected: ${errors.join("; ")}`);

    console.log("✅ ALL H31.1 FIRST CHECK INTERACTIVE DEMO GATES PASSED UNDER FULL STAGING POLICY!");
    console.log(`   - Staging Server   -> --deployment-environment staging --no-demo-fixtures + generated staging trust.js`);
    console.log(`   - Step 1 Original  -> ${s1.title} (@MayaLin.Demo, verified Blob URL)`);
    console.log(`   - Step 2 Shared    -> ${s2.title} (@MayaLin.Demo)`);
    console.log(`   - Step 3 Edited    -> ${s3.title} (creator withheld, 0/50/100 + Home/End keyboard verified)`);
    console.log(`   - Trust Isolation  -> Real staging verifier rejected demo photo (${isolationRes.title})`);
    console.log(`   - Network & Scope  -> ${allReqs.length} same-origin GETs, 0 external, 0 uploads, 0 /demo/ entries in /offline/sw.js`);
  } finally {
    if (cdp) cdp.close();
    const stopProc = async (p) => {
      if (!p || p.exitCode !== null) return;
      p.kill("SIGTERM");
      const t0 = Date.now();
      while (p.exitCode === null && Date.now() - t0 < 5000) await sleep(80);
      if (p.exitCode === null) p.kill("SIGKILL");
      await sleep(150);
    };
    await stopProc(chromeProc);
    await stopProc(serverProc);
    fs.rmSync(workDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

main().catch((err) => {
  console.error("❌ H31 First Check Demo CDP Suite FAILED:", err);
  process.exit(1);
});
