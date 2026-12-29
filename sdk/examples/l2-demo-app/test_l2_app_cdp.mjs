#!/usr/bin/env node
/**
 * Real Headless Chrome (CDP) E2E test for the standalone ProofCam L2 Reference App
 * (`sdk/examples/l2-demo-app/index.html` + `app.mjs` + `style.css`).
 *
 * Covers:
 *   1. Permanent DEVELOPMENT MODE warning banner visible in development environment
 *   2. Unprovisioned production environment fails closed (Verify disabled + warning banner)
 *   3. Exact signed JPEG locally -> GREEN_EXACT_FILE_VERIFIED
 *   4. Social derivative JPEG locally -> BLUE_STRONG_MATCH
 *   5. Stale selection P0 regression: pick Exact JPEG via file input, then drop IG JPEG onto dropzone,
 *      verify IG JPEG, click Verify locally again -> MUST stay BLUE_STRONG_MATCH (never revert to Exact!)
 *   6. Strict CSP (ZERO `'unsafe-inline'` in scripts OR styles), ZERO uploads, ZERO external origins, ZERO JS errors!
 *
 * NOTE: True 3-process offline mirror availability (real `backend/server.py` terminated + real `node/proofcam_mirror.py`)
 * is additionally verified in `sdk/examples/l2-demo-app/test_offline_mirror_e2e.py`.
 */

import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../../..");
const V2_DIR = path.join(ROOT, "protocol/test-vectors/tilewm-v2.1");
const PY = process.env.PROOFCAM_PYTHON || (fs.existsSync(path.join(ROOT, ".venv/bin/python")) ? path.join(ROOT, ".venv/bin/python") : "python3");
const API_PORT = 7369;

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
  const apiSrv = spawn(PY, [path.join(ROOT, "verifier/server.py"), "--port", String(API_PORT)], { stdio: "ignore" });
  await new Promise((r) => setTimeout(r, 1100));

  const appSrv = http.createServer(async (req, res) => {
    const reqPath = (req.url || "/").split("?")[0];
    if (reqPath.startsWith("/api/receipts/")) {
      const r = await fetch(`http://127.0.0.1:${API_PORT}${reqPath}`);
      res.writeHead(r.status, { "Content-Type": "application/json; charset=utf-8" });
      res.end(await r.text());
      return;
    }
    const target = path.resolve(ROOT, reqPath === "/" ? "sdk/examples/l2-demo-app/index.html" : reqPath.replace(/^\/+/, ""));
    if (!target.startsWith(ROOT) || !fs.existsSync(target) || fs.statSync(target).isDirectory()) {
      res.writeHead(404);
      res.end("Not found");
      return;
    }
    const ext = path.extname(target);
    const ctype =
      ext === ".html" ? "text/html; charset=utf-8"
      : ext === ".css" ? "text/css; charset=utf-8"
      : (ext === ".js" || ext === ".mjs") ? "application/javascript; charset=utf-8"
      : "application/octet-stream";
    res.writeHead(200, {
      "Content-Type": ctype,
      "Content-Security-Policy":
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' blob:; media-src 'self' blob:;",
    });
    res.end(fs.readFileSync(target));
  });
  await new Promise((resolve) => appSrv.listen(0, "127.0.0.1", resolve));
  const appOrigin = `http://127.0.0.1:${appSrv.address().port}`;
  const appUrl = `${appOrigin}/sdk/examples/l2-demo-app/index.html`;

  const chromeBin = [
    process.env.CHROME_PATH,
    "/usr/bin/google-chrome-stable",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ].find((p) => p && fs.existsSync(p));
  if (!chromeBin) throw new Error("No Chromium/Chrome binary found");

  const tmpProfile = path.join(os.tmpdir(), `proofcam-l2-cdp-${Date.now()}`);
  const cdpPort = 9349;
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

    await cdp.send("Page.navigate", { url: appUrl });
    await new Promise((r) => setTimeout(r, 500));

    // 1. Verify permanent DEVELOPMENT MODE banner & unprovisioned production fail-closed UI
    const envCheck = await cdp.evalJs(`(() => {
      const devVisible = !document.getElementById('devBanner').classList.contains('hidden');
      const sel = document.getElementById('envSelect');
      sel.value = 'production';
      sel.dispatchEvent(new Event('change'));
      const prodBannerVisible = !document.getElementById('unprovisionedBanner').classList.contains('hidden');
      const prodBtnDisabled = document.getElementById('verifyBtn').disabled;
      sel.value = 'development';
      sel.dispatchEvent(new Event('change'));
      return { devVisible, prodBannerVisible, prodBtnDisabled };
    })()`);
    if (!envCheck.devVisible || !envCheck.prodBannerVisible || !envCheck.prodBtnDisabled) {
      throw new Error(`Environment warning / fail-closed check failed: ${JSON.stringify(envCheck)}`);
    }

    async function waitForDone() {
      for (let i = 0; i < 200; i++) {
        await new Promise((r) => setTimeout(r, 50));
        const st = await cdp.evalJs(`(() => {
          const sec = document.getElementById('resultSection');
          if (!sec || sec.classList.contains('hidden')) return null;
          return {
            pill: document.getElementById('verdictPill').textContent,
            envTag: document.getElementById('resultEnvTag').textContent,
            headline: document.getElementById('verdictHeadline').textContent,
            creator: document.getElementById('creatorLine').textContent,
            status: document.getElementById('statusLine').textContent,
          };
        })()`);
        if (st && st.status.startsWith("Done")) return st;
      }
      throw new Error("Timed out waiting for L2 verification result");
    }

    async function pickAndVerify(filePath) {
      const doc = await cdp.send("DOM.getDocument", { depth: -1 });
      const inp = await cdp.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector: "#mediaInput" });
      await cdp.send("DOM.setFileInputFiles", { nodeId: inp.nodeId, files: [filePath] });
      await cdp.evalJs("document.getElementById('verifyBtn').click()");
      return waitForDone();
    }

    // 2. Exact JPEG via picker -> Green
    const exactRes = await pickAndVerify(path.join(V2_DIR, "private-exact/export.jpg"));
    if (
      exactRes.pill !== "GREEN_EXACT_FILE_VERIFIED" ||
      exactRes.envTag !== "DEVELOPMENT" ||
      !exactRes.creator.includes("@DemoCreatorV2")
    ) {
      throw new Error(`L2 exact photo failed: ${JSON.stringify(exactRes)}`);
    }

    // 3. Stale selection P0 regression: drop IG JPEG onto dropzone, then click Verify locally again -> MUST stay Blue!
    const igB64 = fs.readFileSync(path.join(V2_DIR, "derivatives/instagram.jpg")).toString("base64");
    await cdp.evalJs(`(() => {
      const bin = atob(${JSON.stringify(igB64)});
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      const dt = new DataTransfer();
      dt.items.add(new File([bytes], "instagram.jpg", { type: "image/jpeg" }));
      const ev = new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: dt });
      document.getElementById("dropzone").dispatchEvent(ev);
    })()`);
    const dropRes = await waitForDone();
    if (dropRes.pill !== "BLUE_STRONG_MATCH") {
      throw new Error(`L2 drop IG photo failed: ${JSON.stringify(dropRes)}`);
    }
    // Now click Verify locally again — must NOT revert to stale Exact JPEG from picker!
    await cdp.evalJs("document.getElementById('verifyBtn').click()");
    const reverifyRes = await waitForDone();
    if (reverifyRes.pill !== "BLUE_STRONG_MATCH") {
      throw new Error(`Stale selection regression! Re-verify returned ${JSON.stringify(reverifyRes)}`);
    }

    // 3b. Configuration invalidation P1 regression: switching envSelect after a completed verdict
    // MUST immediately hide stale resultSection & clear Developer JSON!
    const invCheck = await cdp.evalJs(`(() => {
      const sel = document.getElementById("envSelect");
      sel.value = "production";
      sel.dispatchEvent(new Event("change"));
      const hiddenAfterSwitch = document.getElementById("resultSection").classList.contains("hidden");
      const devJsonCleared = document.getElementById("devJsonPre").textContent === "";
      const btnDisabled = document.getElementById("verifyBtn").disabled;
      sel.value = "development";
      sel.dispatchEvent(new Event("change"));
      return { hiddenAfterSwitch, devJsonCleared, btnDisabled };
    })()`);
    if (!invCheck.hiddenAfterSwitch || !invCheck.devJsonCleared || !invCheck.btnDisabled) {
      throw new Error(`Configuration invalidation P1 regression failed: ${JSON.stringify(invCheck)}`);
    }

    // 3c. P0-3 L2 Passport offline-intent regression:
    // Empty 0-byte Passport & >512 KiB oversized Passport MUST stay offline with Verify disabled (0 network reqs),
    // and clicking Remove Passport MUST restore online verification!
    const reqsBeforePassport = cdp.events.filter((e) => e.method === "Network.requestWillBeSent").length;
    const passportUiCheck = await cdp.evalJs(`(async () => {
      const inp = document.getElementById("passportInput");
      const btn = document.getElementById("verifyBtn");
      const clearBtn = document.getElementById("clearPassportBtn");
      // Select empty 0-byte passport
      const dtEmpty = new DataTransfer();
      dtEmpty.items.add(new File([new Uint8Array(0)], "empty.proofcam.json", { type: "application/json" }));
      inp.files = dtEmpty.files;
      inp.dispatchEvent(new Event("change"));
      await new Promise((r) => setTimeout(r, 50));
      const emptyDisabled = btn.disabled;
      const emptyStatus = document.getElementById("statusLine").textContent;
      const clearVisible = !clearBtn.classList.contains("hidden");

      // Select oversized >512 KiB passport
      const dtBig = new DataTransfer();
      dtBig.items.add(new File([new Uint8Array(600000)], "huge.proofcam.json", { type: "application/json" }));
      inp.files = dtBig.files;
      inp.dispatchEvent(new Event("change"));
      await new Promise((r) => setTimeout(r, 50));
      const bigDisabled = btn.disabled;
      const bigStatus = document.getElementById("statusLine").textContent;

      // Remove passport -> online mode restored
      clearBtn.click();
      const restoredEnabled = !btn.disabled;
      return { emptyDisabled, emptyStatus, clearVisible, bigDisabled, bigStatus, restoredEnabled };
    })()`);
    const reqsAfterPassport = cdp.events.filter((e) => e.method === "Network.requestWillBeSent").length;
    if (
      !passportUiCheck.emptyDisabled ||
      !passportUiCheck.emptyStatus.includes("empty") ||
      !passportUiCheck.clearVisible ||
      !passportUiCheck.bigDisabled ||
      !passportUiCheck.bigStatus.includes("512 KiB") ||
      !passportUiCheck.restoredEnabled ||
      reqsAfterPassport !== reqsBeforePassport
    ) {
      throw new Error(`L2 Passport P0-3 regression failed: ${JSON.stringify(passportUiCheck)}`);
    }

    // 4. Wire & CSP audit
    for (const ev of cdp.events) {
      if (ev.method !== "Network.requestWillBeSent") continue;
      const r = ev.params.request;
      if (r.url.startsWith("blob:") || r.url.startsWith("data:")) continue;
      if (new URL(r.url).origin !== appOrigin) throw new Error(`Unexpected external origin: ${r.url}`);
      if (r.method !== "GET" || r.hasPostData) throw new Error(`Upload detected: ${r.method} ${r.url}`);
    }
    const excs = cdp.events.filter((e) => e.method === "Runtime.exceptionThrown");
    if (excs.length > 0) throw new Error(`Browser exceptions: ${JSON.stringify(excs)}`);

    ws.close();
    console.log("✅ H25.1 L2 REFERENCE APP CHROME CDP E2E PASSED (dev banner + fail-closed prod + exact Green + drop IG Blue + stale-selection regression | strict CSP, 0 uploads, 0 JS errors)!");
  } finally {
    chrome.kill("SIGTERM");
    appSrv.close();
    apiSrv.kill("SIGTERM");
    try { fs.rmSync(tmpProfile, { recursive: true, force: true }); } catch {}
  }
}

main().catch((err) => {
  console.error("❌ L2 APP CDP TEST FAILED:", err);
  process.exit(1);
});
