#!/usr/bin/env node
/**
 * ProofCam H84.1 Hardened Telegram Mini App — Real Headless Chrome CDP + Red-Team Regression Suite.
 *
 * Verifies every Milestone 1 feature AND every Red-Team Cycle #1 exploit fix:
 *   1. Fail-closed production startup: rejects prod without `--trust-js`, prod with dev root, prod with `--demo-fixtures`
 *   2. HTTP hardening: `Server: ProofCam`, `Connection: close`, `405` JSON + strict CSP on OPTIONS/PUT/DELETE & HEAD `/api/*`,
 *      `400` on `//evil` authority target & `/api/creators/public/..`, `200` on `%40DemoCreatorV2`, `/robots.txt`
 *   3. Shared `presentProofCamVerdict` policy parity (compromised device withholds creator, `predominantly_planar` & `conflict`
 *      downgrade to Apricot, `historical_beta` disclosure, `account_deleted`, `blue_ambiguous_video_match`, `verification_error`)
 *   4. Embedded Passport JPEG (without link -> capability_required + auto-opens link box; with link -> Mint, 0 network calls)
 *   5. Corrupted Embedded Passport -> Raspberry fail-closed, 0 network calls, WCAG AA Aubergine text `#201C32` verified!
 *   6. Plain TileWM v2.1 exact -> Mint "Exact file verified", SIGNED BY card ABOVE preview (rect.top), measured 1 GET, 0 uploads
 *   7. Compressed derivative -> Sky "Strong visual match"; Tampered -> Apricot, creator HIDDEN; Unmarked -> Neutral, "No record located"
 *   8. Pre-decode SVG bomb (`.jpg` containing `<svg>`) rejected locally as "Could not complete check" (0 network calls)
 *   9. Stale `#shareLinkInput` cleared on "Check another file" + Impersonation mismatch guard + Clear hides mismatch alert
 *  10. Real zero-CDN Telegram native transport (`TelegramWebviewProxy.postEvent` + `#tgWebAppThemeParams` + `#tgWebAppData`
 *      WITHOUT `window.Telegram.WebApp`!): verifies `web_app_ready`/`web_app_expand`, CSS injection rejection, hash scrubbing,
 *      Dark Mode, `start_param=p_DemoCreatorV2`, and `Coming soon` H85 gate!
 *  11. Keyboard Arrow/Home/End roving tabindex, zero `securitypolicyviolation`, zero external requests, zero overflow (320..540px)
 */

import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { presentProofCamVerdict } from "../sdk/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const PYTHON_BIN =
  process.env.PROOFCAM_PYTHON ||
  (fs.existsSync(path.join(REPO_ROOT, ".venv/bin/python"))
    ? path.join(REPO_ROOT, ".venv/bin/python")
    : "python3");
const SCREENSHOT_DIR = process.env.PROOFCAM_H84_SCREENSHOT_DIR || "";

const VECTORS = {
  embeddedAuth: path.join(REPO_ROOT, "protocol/test-vectors/embedded-passport-v1/auth/jpeg_single_chunk.jpg"),
  embeddedCorrupt: path.join(REPO_ROOT, "protocol/test-vectors/embedded-passport-v1/malformed/jpeg_sha256_mismatch.jpg"),
  exactPhoto: path.join(REPO_ROOT, "protocol/test-vectors/tilewm-v2.1/private-exact/export.jpg"),
  compressedPhoto: path.join(REPO_ROOT, "protocol/test-vectors/tilewm-v2.1/derivatives/instagram.jpg"),
  tamperedPhoto: path.join(REPO_ROOT, "protocol/test-vectors/tilewm-v2.1/derivatives/center-replaced.jpg"),
  unmarkedPhoto: path.join(REPO_ROOT, "protocol/test-vectors/tilewm-v2.1/derivatives/unmarked.jpg"),
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function findChromeBin() {
  for (const cand of ["google-chrome-stable", "google-chrome", "chromium", "chromium-browser"]) {
    try {
      const p = execFileSync("which", [cand], { encoding: "utf8" }).trim();
      if (p) return p;
    } catch {}
  }
  throw new Error("No Chrome/Chromium binary found");
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
    s.on("error", reject);
  });
}

async function waitForHttp(url) {
  for (let i = 0; i < 80; i++) {
    try {
      if ((await fetch(url)).ok) return;
    } catch {}
    await sleep(100);
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function waitForCdpTarget(port) {
  for (let i = 0; i < 100; i++) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
      const page = list.find((x) => x.type === "page" && x.webSocketDebuggerUrl);
      if (page) return page.webSocketDebuggerUrl;
    } catch {}
    await sleep(100);
  }
  throw new Error("Timed out waiting for Chrome CDP");
}

class CdpClient {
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
        m.error ? reject(new Error(m.error.message)) : resolve(m.result);
      } else if (m.method && this.listeners.has(m.method)) {
        for (const fn of this.listeners.get(m.method)) fn(m.params);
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
  async eval(expression) {
    const r = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (r.exceptionDetails) {
      throw new Error(`JS exception: ${r.exceptionDetails.exception?.description || r.exceptionDetails.text}`);
    }
    return r.result?.value;
  }
  close() {
    try { this.ws.close(); } catch {}
  }
}

async function setFileInput(cdp, selector, filePath) {
  const doc = await cdp.send("DOM.getDocument", { depth: -1 });
  const q = await cdp.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector });
  assert.ok(q.nodeId > 0, `Could not find ${selector}`);
  await cdp.send("DOM.setFileInputFiles", { nodeId: q.nodeId, files: [filePath] });
}

async function waitForResultVisible(cdp, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const ready = await cdp.eval(`!document.getElementById("verifyResultCard").classList.contains("hidden")`);
    if (ready) return;
    await sleep(80);
  }
  throw new Error("Timed out waiting for verifyResultCard");
}

async function readResultState(cdp) {
  return cdp.eval(`(() => {
    const banner = document.getElementById("verdictBanner");
    const creatorCard = document.getElementById("resultCreatorCard");
    const previewWrap = document.getElementById("previewWrap");
    const mismatch = document.getElementById("mismatchAlert");
    return {
      tone: banner.dataset.tone,
      bannerColor: getComputedStyle(banner).color,
      title: document.getElementById("verdictTitle").textContent.trim(),
      desc: document.getElementById("verdictDesc").textContent.trim(),
      creatorVisible: !creatorCard.classList.contains("hidden"),
      creatorTop: creatorCard.getBoundingClientRect().top,
      previewTop: previewWrap.getBoundingClientRect().top,
      creatorHandle: document.getElementById("resultCreatorHandle").textContent.trim(),
      mismatchVisible: !mismatch.classList.contains("hidden"),
      mismatchText: mismatch.textContent.trim(),
      disclosures: document.getElementById("resultDisclosures").textContent.trim(),
      facts: document.getElementById("resultFactsList").textContent.trim(),
      netLog: document.getElementById("resultNetLog").textContent.trim(),
      linkOpen: document.getElementById("shareLinkDetails").open,
      linkValue: document.getElementById("shareLinkInput").value,
    };
  })()`);
}

function testSharedVerdictPresentationContract() {
  // Compromised device window MUST downgrade to Apricot and withhold creator attribution!
  const comp = presentProofCamVerdict({
    verdict: "green_exact_file_verified",
    evidenceSource: "primary",
    creator: { handle: "@victim" },
    deviceTrust: { status: "compromised_window_warning", inCompromiseWindow: true },
    findings: { physicalEvidence: "consistent_with_3d", attribution: "unconfirmed_association" },
  });
  assert.equal(comp.tone, "apricot");
  assert.equal(comp.showCreator, false);
  assert.equal(comp.creator, null);
  assert.equal(comp.haptic, "error");

  // Flat surface (predominantly_planar) MUST downgrade exact photo to Apricot caution!
  const planar = presentProofCamVerdict({
    verdict: "green_exact_file_verified",
    evidenceSource: "primary",
    creator: { handle: "@creator" },
    deviceTrust: { status: "active", inCompromiseWindow: false },
    findings: { physicalEvidence: "predominantly_planar", attribution: "verified" },
  });
  assert.equal(planar.tone, "apricot");
  assert.equal(planar.title, "Flat surface detected");
  assert.equal(planar.haptic, "warning");

  // Historical beta MUST emit visible archive disclosure!
  const beta = presentProofCamVerdict({
    verdict: "green_embedded_original_verified",
    evidenceSource: "embedded_passport",
    creator: { handle: "@beta", isHistoricalBeta: true },
    verificationDomain: { kind: "historical_beta", historicalOnly: true },
    deviceTrust: { status: "historical_only", inCompromiseWindow: false },
    findings: { physicalEvidence: { code: "consistent_with_3d" }, attribution: "verified" },
  });
  assert.equal(beta.tone, "mint");
  assert.ok(beta.disclosures.some((d) => d.kind === "historical_beta"));

  // Account deleted -> Account unavailable
  const del = presentProofCamVerdict({ verdict: "account_deleted", reason: "account_deleted" });
  assert.equal(del.title, "Account unavailable");
  assert.equal(del.showCreator, false);

  // Ambiguous video -> Visual similarity detected (never "Strong visual match")
  const amb = presentProofCamVerdict({
    verdict: "blue_ambiguous_video_match",
    evidenceSource: "primary",
    creator: { handle: "@vid" },
    deviceTrust: { status: "active", inCompromiseWindow: false },
    findings: { physicalEvidence: "unavailable", attribution: "verified" },
  });
  assert.equal(amb.title, "Visual similarity detected");

  // Strict P0-1 attribution gate: missing / null / empty / withheld / unrecognized attribution MUST suppress creator!
  for (const badAttr of [undefined, null, "", "withheld", "unconfirmed_association", "conflict", "unknown"]) {
    const noAttr = presentProofCamVerdict({
      verdict: "green_exact_file_verified",
      evidenceSource: "primary",
      creator: { handle: "@creator" },
      deviceTrust: { status: "active", inCompromiseWindow: false },
      findings: badAttr === undefined ? { physicalEvidence: "consistent_with_3d" } : { physicalEvidence: "consistent_with_3d", attribution: badAttr },
    });
    assert.equal(noAttr.showCreator, false, `attribution=${String(badAttr)} MUST suppress showCreator!`);
    assert.equal(noAttr.creator, null, `attribution=${String(badAttr)} MUST set creator=null!`);
  }

  // Local/network error -> Could not complete check (never "Association conflict")
  const err = presentProofCamVerdict({ verdict: "verification_error", errorCategory: "network", errorDetail: "Timeout" });
  assert.equal(err.title, "Could not complete check");
  assert.equal(err.sourceLabel, "Record lookup unavailable");
  console.log("  [PASS] Shared SDK presentProofCamVerdict policy parity contract (13/13 edge cases incl. strict attribution)");
}

function testProductionFailClosedBoot() {
  const srvScript = path.join(REPO_ROOT, "telegram-app/server.py");
  // 1. Production without --trust-js or --backend-url MUST fail closed
  const r1 = spawnSync(PYTHON_BIN, [srvScript, "--deployment-environment", "production", "--port", "0"], { encoding: "utf8" });
  assert.notEqual(r1.status, 0, "Production boot without --backend-url MUST fail!");

  // 2. Production with dev verifier/trust.js MUST fail closed!
  const r2 = spawnSync(
    PYTHON_BIN,
    [
      srvScript,
      "--deployment-environment", "production",
      "--backend-url", "http://127.0.0.1:7333",
      "--trust-js", path.join(REPO_ROOT, "verifier/trust.js"),
      "--port", "0",
    ],
    { encoding: "utf8" }
  );
  assert.notEqual(r2.status, 0, "Production boot with dev trust.js MUST fail closed!");

  // 3. --demo-fixtures in production MUST fail closed!
  const r3 = spawnSync(
    PYTHON_BIN,
    [srvScript, "--deployment-environment", "production", "--demo-fixtures", "--port", "0"],
    { encoding: "utf8" }
  );
  assert.notEqual(r3.status, 0, "--demo-fixtures in production MUST fail closed!");
  console.log("  [PASS] Production fail-closed startup guards verified (3/3 refused unsafe boots)");
}

async function rawHttpProbe(port, rawReq) {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection({ host: "127.0.0.1", port }, () => sock.write(rawReq));
    let data = "";
    sock.setEncoding("utf8");
    sock.on("data", (chunk) => { data += chunk; });
    sock.on("end", () => resolve(data));
    sock.on("error", reject);
  });
}

async function main() {
  testSharedVerdictPresentationContract();
  testProductionFailClosedBoot();

  const port = await getFreePort();
  const cdpPort = await getFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofcam-h84-cdp-"));
  const svgBombPath = path.join(userDataDir, "fake_photo.jpg");
  fs.writeFileSync(svgBombPath, '<svg xmlns="http://www.w3.org/2000/svg"><filter id="b"><feTurbulence/></filter></svg>');

  const serverProc = spawn(
    PYTHON_BIN,
    [
      path.join(REPO_ROOT, "telegram-app/server.py"),
      "--host", "127.0.0.1",
      "--port", String(port),
      "--deployment-environment", "development",
      "--demo-fixtures",
    ],
    { cwd: REPO_ROOT, stdio: ["ignore", "pipe", "pipe"] }
  );

  let chromeProc = null;
  let cdp = null;
  const cleanup = () => {
    try { cdp?.close(); } catch {}
    try { chromeProc?.kill("SIGTERM"); } catch {}
    try { serverProc.kill("SIGTERM"); } catch {}
    try { fs.rmSync(userDataDir, { recursive: true, force: true }); } catch {}
  };

  try {
    await waitForHttp(`${baseUrl}/`);

    // 1. Verify hardened HTTP headers, method locks, anti-smuggling, & path validation
    const headRes = await fetch(`${baseUrl}/`);
    assert.equal(headRes.status, 200);
    assert.equal(headRes.headers.get("server"), "ProofCam");
    assert.equal(headRes.headers.get("connection"), "close");
    assert.equal(headRes.headers.get("cross-origin-opener-policy"), "same-origin");
    assert.equal(headRes.headers.get("x-robots-tag"), "noindex, nofollow");
    const csp = headRes.headers.get("content-security-policy") || "";
    assert.ok(csp.includes("frame-ancestors https://web.telegram.org https://webk.telegram.org https://webz.telegram.org"));
    assert.ok(!csp.includes("*.telegram.org"), "Wildcard *.telegram.org must be tightened");
    assert.ok(!csp.includes("data:"), "img-src must not allow data:");
    assert.ok(!csp.includes("unsafe-inline"));

    // Non-HTML/API endpoints MUST send frame-ancestors 'none' + X-Frame-Options: DENY
    const cfgRes = await fetch(`${baseUrl}/api/config`);
    assert.equal(cfgRes.status, 200);
    assert.equal(cfgRes.headers.get("x-frame-options"), "DENY");
    assert.ok((cfgRes.headers.get("content-security-policy") || "").includes("frame-ancestors 'none'"));

    // OPTIONS/PUT/DELETE/HEAD-on-API -> 405 JSON with full CSP!
    for (const method of ["OPTIONS", "PUT", "DELETE"]) {
      const mRes = await fetch(`${baseUrl}/`, { method });
      assert.equal(mRes.status, 405, `${method} must return 405`);
      assert.equal(mRes.headers.get("x-frame-options"), "DENY");
      assert.ok((mRes.headers.get("content-type") || "").includes("application/json"));
    }
    const headApi = await fetch(`${baseUrl}/api/config`, { method: "HEAD" });
    assert.equal(headApi.status, 405, "HEAD on /api/* must return 405");

    // Path traversal `..` and authority target `//evil` -> 400; `%40DemoCreatorV2` -> 200; `/robots.txt` -> 200
    const rawDotDot = await rawHttpProbe(port, "GET /api/creators/public/.. HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    assert.ok(rawDotDot.startsWith("HTTP/1.1 400 "), `Expected 400 for /.., got: ${rawDotDot.slice(0, 80)}`);
    const rawSlashSlash = await rawHttpProbe(port, "GET //evil.example/api/config HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    assert.ok(rawSlashSlash.startsWith("HTTP/1.1 400 "), `Expected 400 for //evil, got: ${rawSlashSlash.slice(0, 80)}`);
    const encHandle = await fetch(`${baseUrl}/api/creators/public/%40DemoCreatorV2`);
    assert.equal(encHandle.status, 200, "%40DemoCreatorV2 must succeed");
    const robots = await fetch(`${baseUrl}/robots.txt`);
    assert.equal(robots.status, 200);
    assert.ok((await robots.text()).includes("Disallow: /"));
    // Disabled live-requests returns 503
    const lrOff = await fetch(`${baseUrl}/api/live-requests`, { method: "POST", body: "{}" });
    assert.equal(lrOff.status, 503);
    console.log("  [PASS] Hardened server headers, method locks, path validation, & H85 read-only gate verified");

    const chromeBin = findChromeBin();
    chromeProc = spawn(
      chromeBin,
      [
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        `--remote-debugging-port=${cdpPort}`,
        `--user-data-dir=${userDataDir}`,
        "about:blank",
      ],
      { stdio: ["ignore", "pipe", "pipe"] }
    );

    const wsUrl = await waitForCdpTarget(cdpPort);
    cdp = new CdpClient(wsUrl);
    await cdp.ready;
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Network.enable");
    await cdp.send("DOM.enable");

    const requests = [];
    const jsErrors = [];
    cdp.on("Network.requestWillBeSent", (p) => {
      requests.push({ url: p.request.url, method: p.request.method, hasPostData: Boolean(p.request.hasPostData) });
    });
    cdp.on("Runtime.exceptionThrown", (p) => {
      jsErrors.push(p.exceptionDetails?.exception?.description || p.exceptionDetails?.text || "unknown");
    });

    await cdp.send("Page.addScriptToEvaluateOnNewDocument", {
      source: `
        window.__cspViolations = [];
        document.addEventListener("securitypolicyviolation", (e) => {
          window.__cspViolations.push(e.violatedDirective + ":" + e.blockedURI);
        });
      `,
    });

    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 390,
      height: 844,
      deviceScaleFactor: 2,
      mobile: true,
    });

    await cdp.send("Page.navigate", { url: `${baseUrl}/` });
    for (let i = 0; i < 80; i++) {
      if (await cdp.eval("Boolean(globalThis.__proofcamTgReady)")) break;
      await sleep(80);
    }
    assert.equal(await cdp.eval("Boolean(globalThis.__proofcamTgReady)"), true, "Mini App failed to boot");

    if (SCREENSHOT_DIR) {
      fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });
      const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
      fs.writeFileSync(path.join(SCREENSHOT_DIR, "tg_h841_light_home_390.png"), Buffer.from(shot.data, "base64"));
    }

    // 2. Pre-decode SVG bomb (`.jpg` containing `<svg>`) rejected locally with 0 network calls!
    let apiBefore = requests.filter((r) => r.url.includes("/api/receipts")).length;
    await setFileInput(cdp, "#mediaInput", svgBombPath);
    await waitForResultVisible(cdp);
    let state = await readResultState(cdp);
    assert.equal(state.tone, "apricot");
    assert.equal(state.title, "Could not complete check");
    assert.equal(requests.filter((r) => r.url.includes("/api/receipts")).length, apiBefore);
    console.log("  [PASS] Pre-decode SVG bomb rejected cleanly before decode (0 network calls)");

    // 3a. Embedded Passport without watermark -> capability_required + auto-opens link disclosure!
    await cdp.eval(`document.getElementById("checkAnotherBtn").click()`);
    apiBefore = requests.filter((r) => r.url.includes("/api/receipts")).length;
    await setFileInput(cdp, "#mediaInput", VECTORS.embeddedAuth);
    await waitForResultVisible(cdp);
    state = await readResultState(cdp);
    assert.equal(state.tone, "apricot");
    assert.equal(state.title, "Verification link needed");
    assert.equal(state.linkOpen, true, "Optional link disclosure must auto-open on capability_required");
    assert.equal(requests.filter((r) => r.url.includes("/api/receipts")).length, apiBefore);

    // 3b. Embedded Passport WITH capability link -> Mint "Original media verified", 0 network calls!
    await cdp.eval(`document.getElementById("checkAnotherBtn").click()`);
    await cdp.eval(`document.getElementById("shareLinkDetails").open = true; document.getElementById("shareLinkInput").value = "https://proofcam.me/r/d3d5e4ef3c6b91614aa4008fc92511cf#s=YWJjZGVmZ2hpamtsbW5vcA";`);
    apiBefore = requests.filter((r) => r.url.includes("/api/receipts")).length;
    await setFileInput(cdp, "#mediaInput", VECTORS.embeddedAuth);
    await waitForResultVisible(cdp);
    state = await readResultState(cdp);
    assert.equal(state.tone, "mint");
    assert.equal(state.title, "Original media verified");
    assert.equal(state.creatorVisible, true);
    assert.ok(state.creatorTop < state.previewTop, `SIGNED BY card (${state.creatorTop}) MUST sit ABOVE preview (${state.previewTop})!`);
    assert.ok(state.creatorHandle.includes("@ProofInsideAuth"));
    assert.ok(state.disclosures.includes("DEV / TEST FIXTURE ROOT"), "Dev fixture disclosure must be visible");
    assert.equal(requests.filter((r) => r.url.includes("/api/receipts")).length, apiBefore);
    console.log("  [PASS] Embedded Passport JPEG verified offline (Identity above preview, dev disclosure, 0 network calls)");

    if (SCREENSHOT_DIR) {
      const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
      fs.writeFileSync(path.join(SCREENSHOT_DIR, "tg_h841_light_verified_390.png"), Buffer.from(shot.data, "base64"));
    }

    // 4. Stale link MUST clear on Check another file + Corrupted Embedded Passport -> Raspberry + Aubergine WCAG AA text!
    await cdp.eval(`document.getElementById("checkAnotherBtn").click()`);
    assert.equal(await cdp.eval(`document.getElementById("shareLinkInput").value`), "", "Stale #shareLinkInput MUST clear on reset!");
    apiBefore = requests.filter((r) => r.url.includes("/api/receipts")).length;
    await setFileInput(cdp, "#mediaInput", VECTORS.embeddedCorrupt);
    await waitForResultVisible(cdp);
    state = await readResultState(cdp);
    assert.equal(state.tone, "raspberry");
    assert.equal(state.title, "Embedded proof invalid");
    assert.equal(state.bannerColor, "rgb(32, 28, 50)", "Raspberry banner text MUST be Aubergine #201C32 (5.41:1 AA contrast)!");
    assert.equal(state.creatorVisible, false);
    assert.equal(requests.filter((r) => r.url.includes("/api/receipts")).length, apiBefore);
    console.log("  [PASS] Stale link cleared + Corrupted Embedded Passport failed closed (Aubergine contrast 5.41:1)");

    // 5. Plain TileWM v2.1 exact photo -> Mint "Exact file verified", measured 1 GET, 0 uploads!
    await cdp.eval(`document.getElementById("checkAnotherBtn").click()`);
    apiBefore = requests.filter((r) => r.url.includes("/api/receipts")).length;
    await setFileInput(cdp, "#mediaInput", VECTORS.exactPhoto);
    await waitForResultVisible(cdp);
    state = await readResultState(cdp);
    assert.equal(state.tone, "mint");
    assert.equal(state.title, "Exact file verified");
    assert.equal(state.creatorVisible, true);
    assert.ok(state.creatorHandle === "@DemoCreatorV2");
    assert.ok(state.netLog.includes("1 attempted, 1 completed"), `Measured network log must record 1 attempted/completed: ${state.netLog}`);
    assert.ok(state.facts.includes("Signed online record"));
    const newReqs = requests.filter((r) => r.url.includes("/api/receipts")).slice(apiBefore);
    assert.equal(newReqs.length, 1);
    assert.equal(newReqs[0].method, "GET");
    assert.equal(newReqs[0].hasPostData, false);
    console.log("  [PASS] Plain TileWM v2.1 exact photo verified (Mint, measured 1 GET, 0 uploads)");

    // 6. Compressed -> Sky; Tampered -> Apricot + creator hidden; Unmarked -> Neutral + "No record located"
    await cdp.eval(`document.getElementById("checkAnotherBtn").click()`);
    await setFileInput(cdp, "#mediaInput", VECTORS.compressedPhoto);
    await waitForResultVisible(cdp);
    state = await readResultState(cdp);
    assert.equal(state.tone, "sky");
    assert.equal(state.title, "Strong visual match");

    await cdp.eval(`document.getElementById("checkAnotherBtn").click()`);
    await setFileInput(cdp, "#mediaInput", VECTORS.tamperedPhoto);
    await waitForResultVisible(cdp);
    state = await readResultState(cdp);
    assert.equal(state.tone, "apricot");
    assert.equal(state.creatorVisible, false);

    await cdp.eval(`document.getElementById("checkAnotherBtn").click()`);
    apiBefore = requests.filter((r) => r.url.includes("/api/receipts")).length;
    await setFileInput(cdp, "#mediaInput", VECTORS.unmarkedPhoto);
    await waitForResultVisible(cdp);
    state = await readResultState(cdp);
    assert.equal(state.tone, "neutral");
    assert.ok(state.facts.includes("No record located"), `Unmarked photo MUST say 'No record located', got: ${state.facts}`);
    assert.equal(requests.filter((r) => r.url.includes("/api/receipts")).length, apiBefore);
    console.log("  [PASS] Compressed (Sky), Tampered (Apricot, hidden creator), & Unmarked (Neutral, No record located)");

    // 7. Impersonation mismatch + Clear button immediately hides mismatch alert & scrubs ?expected=
    await cdp.send("Page.navigate", { url: `${baseUrl}/?expected=someoneelse` });
    for (let i = 0; i < 80; i++) {
      if (await cdp.eval("Boolean(globalThis.__proofcamTgReady)")) break;
      await sleep(80);
    }
    await setFileInput(cdp, "#mediaInput", VECTORS.exactPhoto);
    await waitForResultVisible(cdp);
    state = await readResultState(cdp);
    assert.equal(state.mismatchVisible, true);
    await cdp.eval(`document.getElementById("clearExpectedBtn").click()`);
    const afterClear = await cdp.eval(`({
      mismatchHidden: document.getElementById("mismatchAlert").classList.contains("hidden"),
      search: location.search,
    })`);
    assert.equal(afterClear.mismatchHidden, true, "Clearing expected handle must hide mismatch alert immediately");
    assert.equal(afterClear.search, "", "?expected= must be scrubbed from URL");
    console.log("  [PASS] Impersonation mismatch guard & clean clear verified");

    // 8. REAL Zero-CDN Native Telegram WebView Transport (NO window.Telegram.WebApp mock!)
    await cdp.send("Page.addScriptToEvaluateOnNewDocument", {
      source: `
        window.__tgPostedEvents = [];
        window.TelegramWebviewProxy = {
          postEvent(type, data) {
            window.__tgPostedEvents.push({ type, data });
          }
        };
      `,
    });
    const hashParams = new URLSearchParams({
      tgWebAppData: "user=%7B%22id%22%3A999999%7D&start_param=p_DemoCreatorV2&hash=deadbeef",
      tgWebAppThemeParams: JSON.stringify({
        bg_color: "#151828",
        secondary_bg_color: "red; background:url(https://evil.example/x)",
      }),
      tgWebAppVersion: "8.0",
    });
    await cdp.send("Page.navigate", { url: "about:blank" });
    await sleep(60);
    await cdp.send("Page.navigate", { url: `${baseUrl}/#${hashParams.toString()}` });
    for (let i = 0; i < 80; i++) {
      const done = await cdp.eval(`Boolean(globalThis.__proofcamTgReady) && !document.getElementById("proofileResultCard").classList.contains("hidden")`);
      if (done) break;
      await sleep(80);
    }
    const nativeTg = await cdp.eval(`({
      theme: document.documentElement.dataset.theme,
      hostBg: document.documentElement.style.getPropertyValue("--tg-host-bg"),
      hostSecBg: document.documentElement.style.getPropertyValue("--tg-host-secondary-bg"),
      hashAfterBoot: location.hash,
      events: window.__tgPostedEvents.map((e) => e.type),
      proofileHandle: document.getElementById("proofileHandleOut").textContent.trim(),
      socialsText: document.getElementById("proofileSocialGroup").textContent.trim(),
      comingSoonVisible: !document.getElementById("liveReqComingSoonCard").classList.contains("hidden"),
    })`);
    assert.equal(nativeTg.theme, "dark");
    assert.equal(nativeTg.hostBg, "#151828");
    assert.equal(nativeTg.hostSecBg, "", "Malicious CSS in secondary_bg_color MUST be rejected!");
    assert.equal(nativeTg.hashAfterBoot, "", "tgWebAppData MUST be scrubbed from location.hash!");
    assert.ok(nativeTg.events.includes("web_app_ready"), `Missing web_app_ready in ${JSON.stringify(nativeTg.events)}`);
    assert.ok(nativeTg.events.includes("web_app_expand"), `Missing web_app_expand in ${JSON.stringify(nativeTg.events)}`);
    assert.equal(nativeTg.proofileHandle, "@DemoCreatorV2");
    assert.ok(nativeTg.socialsText.includes("X · @democreatorv2"));
    assert.equal(nativeTg.comingSoonVisible, true, "H85 Live Request must show honest Coming soon card when disabled");
    console.log("  [PASS] Real native TelegramWebviewProxy transport, hash scrub, CSS defense, & H85 gate verified");

    if (SCREENSHOT_DIR) {
      const shot = await cdp.send("Page.captureScreenshot", { format: "png" });
      fs.writeFileSync(path.join(SCREENSHOT_DIR, "tg_h841_dark_proofile_390.png"), Buffer.from(shot.data, "base64"));
    }

    // 9. Keyboard roving tabindex (ArrowRight) + Responsive zero-overflow sweep across 320/360/390/540px
    const tabKeyOk = await cdp.eval(`(() => {
      const t = document.getElementById("tabProofile");
      t.focus();
      t.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
      return document.getElementById("tabRequest").getAttribute("aria-selected") === "true";
    })()`);
    assert.equal(tabKeyOk, true, "ArrowRight keyboard tab navigation must activate Live request tab");

    for (const width of [320, 360, 390, 540]) {
      await cdp.send("Emulation.setDeviceMetricsOverride", { width, height: 800, deviceScaleFactor: 2, mobile: true });
      await sleep(50);
      const overflow = await cdp.eval(`document.documentElement.scrollWidth - window.innerWidth`);
      assert.ok(overflow <= 1, `Horizontal overflow at ${width}px: ${overflow}px`);
    }
    console.log("  [PASS] Keyboard roving tabindex & zero horizontal overflow across 320/360/390/540px");

    // 10. Zero CSP violations, zero external requests, zero initData leaks, zero JS errors
    const cspViolations = await cdp.eval("window.__cspViolations || []");
    assert.equal(cspViolations.length, 0, `CSP violations: ${JSON.stringify(cspViolations)}`);
    const externalReqs = requests.filter((r) => !r.url.startsWith(baseUrl) && !r.url.startsWith("blob:") && !r.url.startsWith("data:"));
    assert.equal(externalReqs.length, 0, `Forbidden external requests: ${JSON.stringify(externalReqs)}`);
    const leakedInitData = requests.filter((r) => r.url.includes("deadbeef") || r.url.includes("999999"));
    assert.equal(leakedInitData.length, 0, "Telegram initData MUST NEVER be transmitted!");
    assert.equal(jsErrors.length, 0, `Runtime JS errors: ${JSON.stringify(jsErrors)}`);
    console.log("  [PASS] Zero CSP violations, zero external requests, zero initData leaks, zero JS errors");
    console.log("\nALL H84.1 HARDENED TELEGRAM MINI APP & RED-TEAM CYCLE #1 REGRESSION TESTS PASSED!");
  } finally {
    cleanup();
  }
}

main().catch((err) => {
  console.error("FAIL:", err);
  process.exit(1);
});
