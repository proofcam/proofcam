#!/usr/bin/env node
/**
 * ProofCam H34.1 — Observatory 2.0 Loopback Dashboard Chrome CDP Suite (`node/test_observatory_cdp.mjs`).
 *
 * Audits `node/dashboard.html`, `node/dashboard.css`, and `node/dashboard.js` under the exact strict CSP
 * (`DASHBOARD_CSP`) in real Headless Chrome:
 *   1. Initial pre-status paint: neutral `checking` state (NOT `healthy`), diagnostics button disabled
 *   2. First-sync guard (`last_sync_at: null` even if `health: "healthy"`): stays in honest `checking` state
 *   3. Honest health hierarchy across all 7 live states + peer witness-key terminology
 *   4. Interactive Pause / Resume actions (`POST /api/pause` & `POST /api/resume` with `X-ProofCam-Node: 1`)
 *   5. Mirror states: Witness-only (Off) -> Opt-in Mirror active -> `capacity_reached` ("Your evidence cache is full.")
 *   6. P1-1 Disconnected state: HTTP 500 & failed admin POST immediately drop `.healthy`, transition to
 *      `.disconnected` ("Your local node isn't responding."), disable stale export, and recover cleanly
 *   7. P1-2 Sanitized Diagnostics Export: strict enum validation converts unexpected strings in
 *      `latest_ots_status`, `health`, and `mirror.state` to `"unknown"`, generates `exported_at` at download
 *      time, and leaks ZERO secrets/keys/URLs/IPs/paths/handles
 *   8. Responsive 320px, 390px, 1440px (0 overflow, buttons >= 44px), zero external requests, zero CSP/JS errors
 */

import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCREENSHOT_DIR = process.env.PROOFCAM_H34_SCREENSHOT_DIR || "";

const DASHBOARD_CSP =
  "default-src 'self'; " +
  "connect-src 'self'; " +
  "script-src 'self'; " +
  "style-src 'self'; " +
  "img-src 'self' data:; " +
  "object-src 'none'; " +
  "base-uri 'none'; " +
  "frame-ancestors 'none'";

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

function makeStatusFixture(overrides = {}) {
  return {
    health: "healthy",
    paused: false,
    last_sync_at: "2026-12-28T07:00:00Z",
    last_sync_error: null,
    log_url: "https://staging.devzane.ai",
    pinned_log_id: "proofcam-staging-log-1",
    trust_source: "bundled_staging_manifest",
    pinned_log_kid_hex: "70c1eb92ae36b18dc464c2cdf3e380de",
    witness_key_id_hex: "aa11bb22cc33dd44ee55ff6677889900",
    witnessed_records: 412,
    verified_checkpoints_count: 19,
    verified_leaves_count: 412,
    latest_checkpoint_seq: 19,
    latest_root_hash_hex: "a".repeat(64),
    latest_ots_status: "confirmed",
    disk_bytes: 148992,
    peers: [],
    distinct_verified_witnesses: 0,
    equivocation_events: [],
    verification_mode: { full_leaf_reconstruction: "enabled" },
    mirror: { enabled: false, state: "not_enabled" },
    ...overrides,
  };
}

async function main() {
  const chromeBin = findChromeBin();
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofcam-obs-cdp-"));
  const dlDir = path.join(workDir, "downloads");
  fs.mkdirSync(dlDir, { recursive: true });
  if (SCREENSHOT_DIR) fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });

  const cdpPort = await getFreePort();
  const dashHtml = fs.readFileSync(path.join(__dirname, "dashboard.html"));
  const dashCss = fs.readFileSync(path.join(__dirname, "dashboard.css"));
  const dashJs = fs.readFileSync(path.join(__dirname, "dashboard.js"));

  let statusDelayMs = 450;
  let forceHttp500 = false;
  let currentStatus = makeStatusFixture({ last_sync_at: null, health: "healthy" });
  const postLog = [];

  const server = http.createServer((req, res) => {
    const commonHeaders = {
      "Content-Security-Policy": DASHBOARD_CSP,
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Cache-Control": "no-store",
    };
    if (req.method === "GET" && req.url === "/") {
      res.writeHead(200, { ...commonHeaders, "Content-Type": "text/html; charset=utf-8" });
      res.end(dashHtml);
      return;
    }
    if (req.method === "GET" && req.url === "/dashboard.css") {
      res.writeHead(200, { ...commonHeaders, "Content-Type": "text/css; charset=utf-8" });
      res.end(dashCss);
      return;
    }
    if (req.method === "GET" && req.url === "/dashboard.js") {
      res.writeHead(200, { ...commonHeaders, "Content-Type": "application/javascript; charset=utf-8" });
      res.end(dashJs);
      return;
    }
    if (req.method === "GET" && req.url === "/api/status") {
      if (forceHttp500) {
        res.writeHead(500, { ...commonHeaders, "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "local witness error" }));
        return;
      }
      const delay = statusDelayMs;
      statusDelayMs = 0;
      setTimeout(() => {
        res.writeHead(200, { ...commonHeaders, "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(currentStatus));
      }, delay);
      return;
    }
    if (req.method === "POST" && ["/api/sync", "/api/pause", "/api/resume"].includes(req.url)) {
      postLog.push({ url: req.url, header: req.headers["x-proofcam-node"] });
      if (forceHttp500) {
        res.writeHead(500, { ...commonHeaders, "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "internal failure" }));
        return;
      }
      if (req.url === "/api/pause") {
        currentStatus = makeStatusFixture({ health: "paused", paused: true });
      } else if (req.url === "/api/resume") {
        currentStatus = makeStatusFixture({ health: "healthy", paused: false });
      }
      res.writeHead(200, { ...commonHeaders, "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify(currentStatus));
      return;
    }
    res.writeHead(404, commonHeaders);
    res.end("Not found");
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;

  let chromeProc = null;
  let cdp = null;

  try {
    chromeProc = spawn(
      chromeBin,
      [
        "--headless=new",
        "--no-sandbox",
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        `--remote-debugging-port=${cdpPort}`,
        `--user-data-dir=${path.join(workDir, "profile")}`,
        "about:blank",
      ],
      { stdio: "ignore" }
    );

    const wsUrl = await waitForCdpTarget(cdpPort);
    cdp = new CdpClient(wsUrl);
    await cdp.ready;
    await cdp.send("Page.enable");
    await cdp.send("Network.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: dlDir });

    const allReqs = [];
    const errors = [];
    cdp.on("Network.requestWillBeSent", (p) => allReqs.push(p.request.url));
    cdp.on("Runtime.exceptionThrown", (p) => errors.push(p.exceptionDetails?.text || "Runtime exception"));
    cdp.on("Runtime.consoleAPICalled", (p) => {
      if (p.type === "error") {
        const txt = p.args.map((a) => a.value || a.description).join(" ");
        // Expected intentional 500 during P1-1 disconnected test is logged by Chrome network console; ignore only that expected test fault.
        if (!txt.includes("status of 500")) errors.push(txt);
      }
    });

    // 1. Pre-status initial HTML MUST be neutral `checking` (NEVER premature green `healthy`)!
    await cdp.send("Page.navigate", { url: `${origin}/` });
    await sleep(100);
    const preStatus = await cdp.evalJs(`({
      cls: document.getElementById("statusCard")?.className,
      headline: document.getElementById("headline")?.textContent,
      exportDisabled: Boolean(document.getElementById("exportDiagBtn")?.disabled),
    })`);
    if (
      !preStatus.cls?.includes("checking") ||
      preStatus.cls?.includes("healthy") ||
      preStatus.headline !== "Checking the public record…" ||
      !preStatus.exportDisabled
    ) {
      throw new Error(`Initial pre-status Observatory state invalid: ${JSON.stringify(preStatus)}`);
    }

    // 2. First sync with `last_sync_at: null` MUST stay `checking`!
    await sleep(500);
    const firstSync = await cdp.evalJs(`({
      cls: document.getElementById("statusCard")?.className,
      headline: document.getElementById("headline")?.textContent,
      witnessSummary: document.getElementById("witnessSummary")?.textContent,
    })`);
    if (
      !firstSync.cls?.includes("checking") ||
      firstSync.headline !== "Checking the public record…" ||
      firstSync.witnessSummary === "History consistent"
    ) {
      throw new Error(`First-sync checking guard failed: ${JSON.stringify(firstSync)}`);
    }

    // 3. Test EVERY honest health state + Mirror states + distinct witness key terminology!
    const stateChecks = [
      {
        fixture: makeStatusFixture({
          health: "healthy",
          peers: [{ peer_url: "http://127.0.0.1:7441", status: "agree", identity_status: "pinned", detail: "consistent", last_checked_at: "2026-12-28T07:00:00Z" }],
          distinct_verified_witnesses: 2,
          mirror: { enabled: true, state: "ready", mirrored_bundles_count: 14, max_records: 1000, disk_bytes: 524288, display_url: "http://127.0.0.1:7445", status_copy: "Cached evidence available" },
        }),
        expectClass: "healthy",
        expectHeadline: "You're helping protect ProofCam.",
        expectMirrorHidden: false,
        expectMode: "LOOPBACK · WITNESS + MIRROR",
        expectPeerSummary: "2 distinct witness keys confirmed matching history.",
      },
      {
        fixture: makeStatusFixture({
          health: "stale",
          mirror: { enabled: true, state: "capacity_reached", mirrored_bundles_count: 1000, max_records: 1000, disk_bytes: 52428800, display_url: "http://127.0.0.1:7445" },
        }),
        expectClass: "stale",
        expectHeadline: "Your last verified checkpoint is still safe.",
        expectMirrorSummary: "Your evidence cache is full.",
      },
      {
        fixture: makeStatusFixture({ health: "sync_offline", last_sync_error: "upstream unreachable" }),
        expectClass: "sync_offline",
        expectHeadline: "Waiting for the network.",
        expectMirrorHidden: true,
      },
      {
        fixture: makeStatusFixture({ health: "warning_inconsistent", last_sync_error: "signature mismatch" }),
        expectClass: "warning_inconsistent",
        expectHeadline: "This update could not be verified.",
      },
      {
        fixture: makeStatusFixture({
          health: "alert_equivocation",
          equivocation_events: [{
            evidence_id: 7,
            detected_at: "2026-12-28T07:01:00Z",
            reason: "Conflicting Merkle roots for tree_size=412",
            tree_size_a: 412,
            root_a_hex: "11".repeat(32),
            tree_size_b: 412,
            root_b_hex: "22".repeat(32),
          }],
        }),
        expectClass: "alert_equivocation",
        expectHeadline: "Conflicting signed histories detected.",
        expectEquivocationVisible: true,
      },
    ];

    for (const sc of stateChecks) {
      currentStatus = sc.fixture;
      await cdp.evalJs(`document.getElementById("syncBtn").click()`);
      await sleep(80);
      const st = await cdp.evalJs(`({
        cls: document.getElementById("statusCard")?.className,
        headline: document.getElementById("headline")?.textContent,
        modeTag: document.getElementById("modeTag")?.textContent,
        peerSummary: document.getElementById("peerSummary")?.textContent,
        mirrorHidden: document.getElementById("mirrorShareCard")?.classList.contains("hidden"),
        mirrorSummary: document.getElementById("mirrorSummary")?.textContent,
        eqHidden: document.getElementById("equivocationCard")?.classList.contains("hidden"),
        eqText: document.getElementById("equivocationList")?.textContent || "",
      })`);
      if (!st.cls?.includes(sc.expectClass) || st.headline !== sc.expectHeadline) {
        throw new Error(`State ${sc.expectClass} mismatch: ${JSON.stringify(st)}`);
      }
      if (sc.expectMode && st.modeTag !== sc.expectMode) {
        throw new Error(`Expected modeTag ${sc.expectMode}, got ${st.modeTag}`);
      }
      if (sc.expectPeerSummary && st.peerSummary !== sc.expectPeerSummary) {
        throw new Error(`Expected peerSummary "${sc.expectPeerSummary}", got "${st.peerSummary}"`);
      }
      if (typeof sc.expectMirrorHidden === "boolean" && st.mirrorHidden !== sc.expectMirrorHidden) {
        throw new Error(`Expected mirrorShareCard hidden=${sc.expectMirrorHidden}, got ${st.mirrorHidden}`);
      }
      if (sc.expectMirrorSummary && st.mirrorSummary !== sc.expectMirrorSummary) {
        throw new Error(`Expected mirrorSummary "${sc.expectMirrorSummary}", got "${st.mirrorSummary}"`);
      }
      if (sc.expectEquivocationVisible && (st.eqHidden || !st.eqText.includes("Evidence #7"))) {
        throw new Error(`Equivocation alert card missing evidence: ${JSON.stringify(st)}`);
      }
    }

    // 4. Interactive Pause / Resume toggle
    await cdp.evalJs(`document.getElementById("pauseBtn").click()`);
    await sleep(80);
    const pausedState = await cdp.evalJs(`({
      cls: document.getElementById("statusCard")?.className,
      headline: document.getElementById("headline")?.textContent,
      btn: document.getElementById("pauseBtn")?.textContent,
    })`);
    if (!pausedState.cls?.includes("paused") || pausedState.headline !== "Your witness is paused." || pausedState.btn !== "Resume") {
      throw new Error(`Pause toggle failed: ${JSON.stringify(pausedState)}`);
    }

    await cdp.evalJs(`document.getElementById("pauseBtn").click()`);
    await sleep(80);
    const resumedState = await cdp.evalJs(`({
      cls: document.getElementById("statusCard")?.className,
      headline: document.getElementById("headline")?.textContent,
      btn: document.getElementById("pauseBtn")?.textContent,
    })`);
    if (!resumedState.cls?.includes("healthy") || resumedState.headline !== "You're helping protect ProofCam." || resumedState.btn !== "Pause") {
      throw new Error(`Resume toggle failed: ${JSON.stringify(resumedState)}`);
    }
    if (!postLog.every((p) => p.header === "1")) {
      throw new Error(`Missing X-ProofCam-Node: 1 CSRF header on POST actions: ${JSON.stringify(postLog)}`);
    }

    // 5. P1-1 Disconnected state regression: HTTP 500 MUST immediately drop `.healthy`, show honest
    //    disconnected copy with last-checked timestamp, and disable stale diagnostics export!
    forceHttp500 = true;
    await cdp.evalJs(`document.getElementById("syncBtn").click()`);
    await sleep(100);
    const discState = await cdp.evalJs(`({
      cls: document.getElementById("statusCard")?.className,
      headline: document.getElementById("headline")?.textContent,
      subline: document.getElementById("subline")?.textContent,
      exportDisabled: Boolean(document.getElementById("exportDiagBtn")?.disabled),
    })`);
    if (
      !discState.cls?.includes("disconnected") ||
      discState.cls?.includes("healthy") ||
      discState.headline !== "Your local node isn't responding." ||
      !discState.subline?.includes("Showing the last available status") ||
      !discState.exportDisabled
    ) {
      throw new Error(`P1-1 Disconnected state regression failed: ${JSON.stringify(discState)}`);
    }
    forceHttp500 = false;

    // 6. P1-2 Sanitized Diagnostics Export — inject arbitrary untrusted strings into categorical fields
    //    and verify they become `"unknown"` in the downloaded JSON, with `exported_at` generated on click!
    currentStatus = makeStatusFixture({
      health: "sneaky_custom_health_https://secret.example",
      latest_ots_status: "leaked_token_abc123_from_upstream",
      witnessed_records: -42,
      mirror: { enabled: true, state: "custom_path_/home/user/secret", mirrored_bundles_count: 3, max_records: 100, disk_bytes: 1024 },
    });
    await cdp.evalJs(`document.getElementById("syncBtn").click()`);
    await sleep(120);
    const tBeforeClick = Date.now();
    await sleep(30);
    await cdp.evalJs(`document.getElementById("exportDiagBtn").click()`);
    let diagPath = null;
    for (let i = 0; i < 60; i++) {
      await sleep(50);
      const files = fs.readdirSync(dlDir).filter((f) => f.endsWith(".json"));
      if (files.length > 0) {
        diagPath = path.join(dlDir, files[0]);
        break;
      }
    }
    if (!diagPath) throw new Error("Sanitized diagnostics JSON file was not downloaded");
    const diagRaw = fs.readFileSync(diagPath, "utf8");
    const diag = JSON.parse(diagRaw);
    const allowedKeys = new Set([
      "schema",
      "exported_at",
      "health",
      "paused",
      "witnessed_records",
      "verified_checkpoints_count",
      "latest_checkpoint_seq",
      "latest_ots_status",
      "peer_count",
      "distinct_verified_witnesses",
      "mirror_enabled",
      "mirror_state",
      "photos_or_videos_stored",
    ]);
    for (const k of Object.keys(diag)) {
      if (!allowedKeys.has(k)) throw new Error(`Unexpected non-allowlisted diagnostics key: ${k}`);
    }
    if (
      diag.schema !== "proofcam-observatory-diagnostics-v1" ||
      diag.photos_or_videos_stored !== 0 ||
      diag.health !== "unknown" ||
      diag.latest_ots_status !== "unknown" ||
      diag.mirror_state !== "unknown" ||
      diag.witnessed_records !== 0
    ) {
      throw new Error(`P1-2 Enum/integer sanitization failed: ${diagRaw}`);
    }
    if (Date.parse(diag.exported_at) < tBeforeClick - 1000) {
      throw new Error(`exported_at was not generated at click time: ${diag.exported_at}`);
    }
    for (const forbidden of ["devzane", "127.0.0.1", "70c1eb92", "aa11bb22", "/home/", "leaked_token", "secret.example"]) {
      if (diagRaw.includes(forbidden)) {
        throw new Error(`Sensitive field "${forbidden}" leaked into sanitized diagnostics export!`);
      }
    }

    // Restore clean healthy state for responsive screenshots!
    currentStatus = makeStatusFixture({ health: "healthy" });
    await cdp.evalJs(`document.getElementById("syncBtn").click()`);
    await sleep(80);

    // 7. Responsive 320px, 390px, 1440px (0 overflow, buttons >= 44px) + optional visual screenshots!
    for (const vp of [{ w: 320, h: 568, mob: true }, { w: 390, h: 844, mob: true }, { w: 1440, h: 900, mob: false }]) {
      await cdp.send("Emulation.setDeviceMetricsOverride", {
        width: vp.w,
        height: vp.h,
        deviceScaleFactor: vp.mob ? 2 : 1,
        mobile: vp.mob,
      });
      await sleep(70);
      const layout = await cdp.evalJs(`(() => {
        const btns = Array.from(document.querySelectorAll(".status-card .btn")).map((b) => Math.round(b.getBoundingClientRect().height));
        return {
          overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
          minBtnHeight: Math.min(...btns),
        };
      })()`);
      if (layout.overflow || layout.minBtnHeight < 44) {
        throw new Error(`Observatory layout/touch-target failure at ${vp.w}x${vp.h}: ${JSON.stringify(layout)}`);
      }
      if (SCREENSHOT_DIR && (vp.w === 390 || vp.w === 1440)) {
        const shot = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
        fs.writeFileSync(path.join(SCREENSHOT_DIR, `observatory-${vp.w}px.png`), Buffer.from(shot.data, "base64"));
      }
    }

    // 8. Zero external requests, zero CSP/JS errors
    for (const uStr of allReqs) {
      if (uStr.startsWith("blob:") || uStr.startsWith("data:")) continue;
      if (new URL(uStr).origin !== origin) throw new Error(`External request detected: ${uStr}`);
    }
    if (errors.length > 0) throw new Error(`Observatory CSP/JS errors: ${errors.join("; ")}`);

    console.log("✅ ALL H34.1 OBSERVATORY 2.0 DASHBOARD CDP GATES PASSED!");
    console.log(`   - Pre-status & first-sync checking guards -> Verified (never prematurely green)`);
    console.log(`   - All 7 honest live states + Disconnected HTTP 500 guard + Pause/Resume + Mirror capacity_reached -> Verified`);
    console.log(`   - Sanitized diagnostics JSON export -> Enum-validated (arbitrary strings -> "unknown", 0 secrets/IPs/paths)`);
    console.log(`   - Responsive 320/390/1440px -> 0 overflow, >=44px touch targets, 0 CSP/JS errors`);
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
    server.close();
    fs.rmSync(workDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

main().catch((err) => {
  console.error("❌ H34.1 Observatory CDP Suite FAILED:", err);
  process.exit(1);
});
