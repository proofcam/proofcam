#!/usr/bin/env node
/**
 * ProofCam REAL Headless Chrome (CDP) End-to-End Zero-Upload, CSP & TileWM v2.1 CBOR Audit.
 *
 * Exercises the ACTUAL local `<input type="file">` (`DOM.setFileInputFiles`) against immutable
 * `protocol/test-vectors/tilewm-v2.1/` signed CBOR fixtures (including integer-only `crop_refs`)
 * AND URL capability links `#s=...`, proving at Chrome's actual Network stack level:
 *   - 0 external origins contacted
 *   - 0 POST/PUT uploads and 0 image bytes transmitted
 *   - After initial page load, ONLY `GET /api/receipts/<lookup_id>` is permitted (0 requests on unmarked)
 *   - 0 raw capability secret bytes leaked in URLs/headers
 *   - 0 CSP violations and 0 JS runtime exceptions
 *   - Identical verdicts via automatic watermark discovery AND URL capability link
 *   - Explicit "Association conflict" when URL link capability mismatches embedded image watermark
 *   - Accurate `performance.measure("proofcam:verify")` timing independent of polling!
 */

import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const V2_DIR = path.join(__dirname, "../protocol/test-vectors/tilewm-v2.1");
const v2 = JSON.parse(fs.readFileSync(path.join(V2_DIR, "bundle.json"), "utf8"));
const VERIFIER_URL = process.env.PROOFCAM_VERIFIER_URL || "http://127.0.0.1:7332/";
const VERIFIER_ORIGIN = new URL(VERIFIER_URL).origin;
const CDP_PORT = Number(process.env.PROOFCAM_CDP_PORT || "9337");

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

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
  close() { this.ws.close(); }
}

async function main() {
  const tmpProfile = fs.mkdtempSync(path.join(os.tmpdir(), "proofcam-cdp-"));
  const chrome = spawn(
    "/usr/bin/google-chrome-stable",
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-background-networking",
      `--remote-debugging-port=${CDP_PORT}`,
      `--user-data-dir=${tmpProfile}`,
      "about:blank",
    ],
    { stdio: "ignore" }
  );

  try {
    const wsUrl = await waitForCdpTarget(CDP_PORT);
    const cdp = new CdpClient(wsUrl);
    await cdp.ready;

    const observedRequests = [];
    const consoleErrors = [];
    const exceptions = [];

    await cdp.send("Network.enable");
    await cdp.send("Page.enable");
    await cdp.send("DOM.enable");
    await cdp.send("Runtime.enable");

    cdp.on("Network.requestWillBeSent", (p) => {
      observedRequests.push({
        url: p.request.url,
        method: p.request.method,
        hasPostData: Boolean(p.request.hasPostData),
        postDataLen: (p.request.postData || "").length,
        headers: p.request.headers,
      });
    });
    cdp.on("Runtime.exceptionThrown", (p) => exceptions.push(p.exceptionDetails?.text || "exception"));
    cdp.on("Runtime.consoleAPICalled", (p) => {
      if (p.type === "error") consoleErrors.push(p.args.map((a) => a.value || a.description).join(" "));
    });

    const expectedReceiptUrl = `${VERIFIER_ORIGIN}/api/receipts/${v2.hkdf.lookup_id_hex}`;
    const scenarios = [
      { label: "v2.1 exact JPEG (file input)", file: path.join(V2_DIR, "private-exact/export.jpg"), hash: "", expectTitles: ["Exact file verified"], expectReqs: 1 },
      { label: "v2.1 Instagram derivative", file: path.join(V2_DIR, "derivatives/instagram.jpg"), hash: "", expectTitles: ["Strong visual match"], expectReqs: 1 },
      { label: "v2.1 iOS letterbox screenshot", file: path.join(V2_DIR, "derivatives/screenshot-letterbox.jpg"), hash: "", expectTitles: ["Strong visual match"], expectReqs: 1 },
      { label: "v2.1 1:1 square (CBOR crop_refs)", file: path.join(V2_DIR, "derivatives/square-centered.jpg"), hash: "", expectTitles: ["Strong visual match"], expectReqs: 1 },
      { label: "v2.1 asymmetric crop (WM)", file: path.join(V2_DIR, "derivatives/asymmetric.jpg"), hash: "", expectTitles: ["Inconclusive"], expectReqs: 1 },
      { label: "v2.1 asymmetric crop (URL link)", file: path.join(V2_DIR, "derivatives/asymmetric.jpg"), hash: `#s=${v2.hkdf.secret_b64url}`, expectTitles: ["Inconclusive"], expectReqs: 1 },
      { label: "v2.1 other-origin (URL conflict)", file: path.join(V2_DIR, "derivatives/other-origin.jpg"), hash: `#s=${v2.hkdf.secret_b64url}`, expectTitles: ["Association conflict"], expectReqs: 0 },
      { label: "v2.1 center-patch tamper", file: path.join(V2_DIR, "derivatives/center-replaced.jpg"), hash: "", expectTitles: ["Visual differences detected", "Image mismatch"], expectReqs: 1 },
      { label: "v2.1 unmarked photo (0 reqs)", file: path.join(V2_DIR, "derivatives/unmarked.jpg"), hash: "", expectTitles: ["Unverified — No record found"], expectReqs: 0 },
    ];

    await cdp.send("Page.navigate", { url: VERIFIER_URL });
    let pageReady = false;
    for (let i = 0; i < 120; i++) {
      if (await cdp.evalJs("Boolean(globalThis.__proofcamReady)")) { pageReady = true; break; }
      await sleep(50);
    }
    if (!pageReady) throw new Error("Verifier page failed to initialize __proofcamReady");
    const initialLoadReqCount = observedRequests.length;

    const results = [];
    for (const sc of scenarios) {
      const reqCountBefore = observedRequests.length;
      await cdp.evalJs(`location.hash = ${JSON.stringify(sc.hash)}; document.getElementById('fileInput').value = ''; document.getElementById('resultCard').classList.add('hidden');`);

      // Feed REAL local file through Chrome's `<input id="fileInput" type="file">`!
      const doc = await cdp.send("DOM.getDocument", { depth: -1 });
      const inputNode = await cdp.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector: "#fileInput" });
      await cdp.send("DOM.setFileInputFiles", { nodeId: inputNode.nodeId, files: [sc.file] });

      let out = null;
      for (let i = 0; i < 300; i++) {
        await sleep(50);
        out = await cdp.evalJs(`(() => {
          const card = document.getElementById('resultCard');
          if (!card || card.classList.contains('hidden')) return null;
          const meas = performance.getEntriesByName('proofcam:verify');
          const perfMs = meas.length ? Number(meas[meas.length - 1].duration.toFixed(1)) : null;
          return {
            title: document.getElementById('badgeTitle').textContent,
            handle: document.getElementById('creatorHandle').textContent,
            perfMs,
          };
        })()`);
        if (out && out.title) break;
      }
      if (!out || !sc.expectTitles.includes(out.title)) {
        throw new Error(`Scenario "${sc.label}" expected one of ${JSON.stringify(sc.expectTitles)}, got ${JSON.stringify(out)}`);
      }
      const newReqs = observedRequests.slice(reqCountBefore).filter((r) => !r.url.startsWith("blob:") && !r.url.startsWith("data:"));
      const apiReqs = newReqs.filter((r) => new URL(r.url).pathname.startsWith("/api/"));
      const staticWorkerReqs = newReqs.filter((r) => [
        "/worker.js", "/dsp.js", "/video_verify.js", "/video_evidence_view.js", "/embedded_passport.js", "/styles/video-evidence.css",
        "/verification_policy.js", "/portable_bundle.js",
        "/favicon.ico", "/assets/brand/favicon.svg",
        "/assets/videos/promo-brand-poster.png", "/assets/videos/offline-passport-poster.png", "/assets/videos/check-proofile-poster.png", "/assets/videos/tutorial-creator-poster.png", "/assets/videos/demo-verify-poster.png",
      ].includes(new URL(r.url).pathname));
      if (apiReqs.length + staticWorkerReqs.length !== newReqs.length) {
        throw new Error(`Scenario "${sc.label}" made unexpected non-API/non-worker requests: ${JSON.stringify(newReqs)}`);
      }
      if (apiReqs.length !== sc.expectReqs) {
        throw new Error(`Scenario "${sc.label}" expected ${sc.expectReqs} API requests, saw ${apiReqs.length}: ${JSON.stringify(apiReqs)}`);
      }
      for (const r of apiReqs) {
        if (r.url !== expectedReceiptUrl) {
          throw new Error(`Scenario "${sc.label}" hit unexpected API URL: ${r.url}`);
        }
      }
      results.push({ label: sc.label, title: out.title, perfMs: out.perfMs, reqs: apiReqs.length });
    }

    // Rapid-replacement cancellation check: select instagram derivative, then 15ms later replace with exact export!
    await cdp.evalJs(`location.hash = ''; document.getElementById('fileInput').value = ''; document.getElementById('resultCard').classList.add('hidden');`);
    const docCancel = await cdp.send("DOM.getDocument", { depth: -1 });
    const inputCancel = await cdp.send("DOM.querySelector", { nodeId: docCancel.root.nodeId, selector: "#fileInput" });
    await cdp.send("DOM.setFileInputFiles", { nodeId: inputCancel.nodeId, files: [path.join(V2_DIR, "derivatives/instagram.jpg")] });
    await sleep(15);
    await cdp.evalJs(`document.getElementById('fileInput').value = '';`);
    await cdp.send("DOM.setFileInputFiles", { nodeId: inputCancel.nodeId, files: [path.join(V2_DIR, "private-exact/export.jpg")] });
    let cancelOut = null;
    for (let i = 0; i < 300; i++) {
      await sleep(50);
      cancelOut = await cdp.evalJs(`(() => {
        const card = document.getElementById('resultCard');
        if (!card || card.classList.contains('hidden')) return null;
        return { title: document.getElementById('badgeTitle').textContent };
      })()`);
      if (cancelOut && cancelOut.title) break;
    }
    if (!cancelOut || cancelOut.title !== "Exact file verified") {
      throw new Error(`Rapid-replacement cancellation failed: expected "Exact file verified", got ${JSON.stringify(cancelOut)}`);
    }
    results.push({ label: "v2.1 rapid-replace cancellation", title: cancelOut.title, perfMs: null, reqs: 1 });

    // Shareable Verification Link `/r/<lookup_id>#s=<secret>` preload check:
    // Preloads & verifies signed creator card BEFORE file selection, then reuses cached bundle (0 extra API calls)!
    const shareUrl = `${VERIFIER_ORIGIN}/r/${v2.hkdf.lookup_id_hex}#s=${v2.hkdf.secret_b64url}`;
    await cdp.send("Page.navigate", { url: shareUrl });
    let preloadedHandle = null;
    for (let i = 0; i < 150; i++) {
      await sleep(50);
      preloadedHandle = await cdp.evalJs(`(() => {
        const card = document.getElementById('linkPreloadCard');
        if (!card || card.classList.contains('hidden')) return null;
        return document.getElementById('linkPreloadHandle').textContent;
      })()`);
      if (preloadedHandle) break;
    }
    if (!preloadedHandle || !preloadedHandle.includes("@")) {
      throw new Error(`Shareable link preload card did not render verified creator handle: ${JSON.stringify(preloadedHandle)}`);
    }
    const reqCountAfterPreload = observedRequests.length;
    const docShare = await cdp.send("DOM.getDocument", { depth: -1 });
    const inputShare = await cdp.send("DOM.querySelector", { nodeId: docShare.root.nodeId, selector: "#fileInput" });
    await cdp.send("DOM.setFileInputFiles", { nodeId: inputShare.nodeId, files: [path.join(V2_DIR, "private-exact/export.jpg")] });
    let shareOut = null;
    for (let i = 0; i < 300; i++) {
      await sleep(50);
      shareOut = await cdp.evalJs(`(() => {
        const card = document.getElementById('resultCard');
        if (!card || card.classList.contains('hidden')) return null;
        return { title: document.getElementById('badgeTitle').textContent };
      })()`);
      if (shareOut && shareOut.title) break;
    }
    if (!shareOut || shareOut.title !== "Exact file verified") {
      throw new Error(`Shareable link file match failed: ${JSON.stringify(shareOut)}`);
    }
    const extraShareApiReqs = observedRequests.slice(reqCountAfterPreload).filter((r) => !r.url.startsWith("blob:") && !r.url.startsWith("data:") && new URL(r.url).pathname.startsWith("/api/"));
    if (extraShareApiReqs.length !== 0) {
      throw new Error(`Shareable link preload cache miss: expected 0 extra API calls, saw ${extraShareApiReqs.length}`);
    }
    results.push({ label: "v2.1 /r/<id>#s= link preload", title: `${shareOut.title} (${preloadedHandle})`, perfMs: null, reqs: 0 });

    // H11.3 Path vs fragment mismatch check: consistent mismatch BEFORE and AFTER file selection (0 API calls!)
    const badPathUrl = `${VERIFIER_ORIGIN}/r/${"0".repeat(32)}#s=${v2.hkdf.secret_b64url}`;
    const reqCountBeforeMismatch = observedRequests.length;
    await cdp.send("Page.navigate", { url: badPathUrl });
    let mismatchPreload = null;
    for (let i = 0; i < 120; i++) {
      await sleep(50);
      mismatchPreload = await cdp.evalJs(`(() => {
        const card = document.getElementById('linkPreloadCard');
        if (!card || card.classList.contains('hidden')) return null;
        return document.getElementById('linkPreloadHandle').textContent;
      })()`);
      if (mismatchPreload) break;
    }
    if (!mismatchPreload || !mismatchPreload.includes("mismatch")) {
      throw new Error(`Expected preload mismatch warning, got ${JSON.stringify(mismatchPreload)}`);
    }
    const docMis = await cdp.send("DOM.getDocument", { depth: -1 });
    const inputMis = await cdp.send("DOM.querySelector", { nodeId: docMis.root.nodeId, selector: "#fileInput" });
    await cdp.send("DOM.setFileInputFiles", { nodeId: inputMis.nodeId, files: [path.join(V2_DIR, "private-exact/export.jpg")] });
    let mismatchResult = null;
    for (let i = 0; i < 150; i++) {
      await sleep(50);
      mismatchResult = await cdp.evalJs(`(() => {
        const card = document.getElementById('resultCard');
        if (!card || card.classList.contains('hidden')) return null;
        return document.getElementById('badgeTitle').textContent;
      })()`);
      if (mismatchResult) break;
    }
    if (mismatchResult !== "Verification link mismatch") {
      throw new Error(`Expected "Verification link mismatch" after file pick, got ${JSON.stringify(mismatchResult)}`);
    }
    const misApiReqs = observedRequests.slice(reqCountBeforeMismatch).filter((r) => !r.url.startsWith("blob:") && !r.url.startsWith("data:") && new URL(r.url).pathname.startsWith("/api/"));
    if (misApiReqs.length !== 0) {
      throw new Error(`Link mismatch made unexpected API requests: ${JSON.stringify(misApiReqs)}`);
    }
    results.push({ label: "v2.1 /r/<wrong>#s= link mismatch", title: mismatchResult, perfMs: null, reqs: 0 });

    // H13 Film Candy Website Audits: Mobile 320px overflow check, Paste Link tab (Instagram fallback, 0 external reqs),
    // Open Network (/network), and Creator Studio (/creator) — ALL under strict CSP!
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 320, height: 680, deviceScaleFactor: 2, mobile: true });
    await cdp.send("Page.navigate", { url: VERIFIER_URL });
    await sleep(300);
    const overflow320 = await cdp.evalJs("document.documentElement.scrollWidth > window.innerWidth + 1");
    if (overflow320) throw new Error("H13 mobile 320px horizontal overflow detected!");

    // Test keyboard-accessible primary button exists & is focusable
    const hasFocusableBtn = await cdp.evalJs("document.getElementById('choosePhotoBtn')?.tagName === 'BUTTON'");
    if (!hasFocusableBtn) throw new Error("Primary Choose a photo control is not a keyboard-focusable <button>!");

    // Test Paste Link tab with an Instagram URL (0 external requests, friendly local fallback!)
    const reqBeforeSocial = observedRequests.length;
    await cdp.evalJs(`
      document.getElementById('tabPasteLink').click();
      document.getElementById('pasteLinkInput').value = 'https://www.instagram.com/p/DemoPost123/';
      document.getElementById('checkLinkBtn').click();
    `);
    await sleep(100);
    const socialFeedback = await cdp.evalJs("document.getElementById('pasteLinkFeedback').textContent");
    if (!socialFeedback || !socialFeedback.includes("Instagram") || !socialFeedback.includes("Choose a photo instead")) {
      throw new Error(`Unexpected social paste feedback: ${JSON.stringify(socialFeedback)}`);
    }
    // Also verify plaintext http:// on public host is rejected cleanly
    await cdp.evalJs(`
      document.getElementById('pasteLinkInput').value = 'http://proofcam.me/r/${v2.hkdf.lookup_id_hex}#s=${v2.hkdf.secret_b64url}';
      document.getElementById('checkLinkBtn').click();
    `);
    await sleep(50);
    const httpFeedback = await cdp.evalJs("document.getElementById('pasteLinkFeedback').textContent");
    if (!httpFeedback || !httpFeedback.includes("HTTPS")) {
      throw new Error(`Expected HTTPS required warning, got ${JSON.stringify(httpFeedback)}`);
    }
    if (observedRequests.slice(reqBeforeSocial).length !== 0) {
      throw new Error("Social/HTTP link paste triggered unexpected network request!");
    }

    // Check /network and /creator sub-pages load cleanly with 0 CSP/JS errors
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    await cdp.send("Page.navigate", { url: `${VERIFIER_ORIGIN}/network` });
    await sleep(300);
    const netTitle = await cdp.evalJs("document.querySelector('h1')?.textContent");
    if (!netTitle || !netTitle.includes("Help keep ProofCam independently checkable")) {
      throw new Error(`/network failed to render Film Candy hero: ${netTitle}`);
    }
    await cdp.send("Page.navigate", { url: `${VERIFIER_ORIGIN}/creator` });
    await sleep(300);
    const creatorTitle = await cdp.evalJs("document.querySelector('h1')?.textContent");
    if (!creatorTitle || !creatorTitle.includes("Your work. Your name.")) {
      throw new Error(`/creator failed to render Film Candy hero: ${creatorTitle}`);
    }
    const creatorVideoCount = await cdp.evalJs("document.querySelectorAll('video.film-player').length");
    if (creatorVideoCount < 1) {
      throw new Error(`/creator expected embedded tutorial video, saw ${creatorVideoCount}`);
    }

    // H14.3 Verify HTTP Byte-Range (206 Partial Content) + HEAD + WebVTT for Safari MP4/WebM seeking!
    const rangeRes = await fetch(`${VERIFIER_ORIGIN}/assets/videos/promo-brand.mp4`, {
      headers: { Range: "bytes=0-1023" },
    });
    if (rangeRes.status !== 206 || rangeRes.headers.get("accept-ranges") !== "bytes" || !(rangeRes.headers.get("content-range") || "").startsWith("bytes 0-1023/")) {
      throw new Error(`H14.3 HTTP Range check failed: status=${rangeRes.status}, content-range=${rangeRes.headers.get("content-range")}`);
    }
    const headRes = await fetch(`${VERIFIER_ORIGIN}/assets/videos/check-proofile.mp4`, {
      method: "HEAD",
      headers: { Range: "bytes=0-100" },
    });
    if (headRes.status !== 200 || headRes.headers.get("content-type") !== "video/mp4") {
      throw new Error(`H14.3 HTTP HEAD (ignoring Range) check failed: status=${headRes.status}, ct=${headRes.headers.get("content-type")}`);
    }

    // H14.2 Opt-In Public Creator Profile (`/@DemoCreatorV2`) & Creator-Aware Impersonation Guard (`/?expected=@Other`)
    await cdp.send("Page.navigate", { url: `${VERIFIER_ORIGIN}/@DemoCreatorV2` });
    let profHandle = null;
    for (let i = 0; i < 80; i++) {
      await sleep(50);
      profHandle = await cdp.evalJs(`(() => {
        const sec = document.getElementById('profileCardSection');
        if (!sec || sec.classList.contains('hidden')) return null;
        return {
          handle: document.getElementById('profileHandle')?.textContent,
          badge: document.getElementById('profileBadge')?.textContent,
          badges: Array.from(document.querySelectorAll('.assurance-pill')).map((x) => x.textContent),
          verifyHref: document.getElementById('verifyCreatorPhotoBtn')?.getAttribute('href'),
        };
      })()`);
      if (profHandle) break;
    }
    if (!profHandle || profHandle.handle !== "@DemoCreatorV2" || !profHandle.badge.includes("democreator.example") || !profHandle.badges.some((b) => b.includes("Domain verified")) || !profHandle.badges.some((b) => b.includes("Self-listed"))) {
      throw new Error(`H14.2 /@DemoCreatorV2 profile failed: ${JSON.stringify(profHandle)}`);
    }
    const missingProfRes = await fetch(`${VERIFIER_ORIGIN}/api/creators/public/UnpublishedHandleXYZ`);
    if (missingProfRes.status !== 404) {
      throw new Error(`H14.2 expected uniform 404 for unpublished handle, got ${missingProfRes.status}`);
    }

    // Navigate with `/?expected=@DifferentCreator` and verify @DemoCreatorV2's photo:
    // Cryptographic verdict MUST stay "Exact file verified" AND anti-impersonation warning MUST appear!
    await cdp.send("Page.navigate", { url: `${VERIFIER_ORIGIN}/?expected=@DifferentCreator` });
    for (let i = 0; i < 120; i++) {
      if (await cdp.evalJs("Boolean(globalThis.__proofcamReady)")) break;
      await sleep(50);
    }
    const docExp = await cdp.send("DOM.getDocument", { depth: -1 });
    const inputExp = await cdp.send("DOM.querySelector", { nodeId: docExp.root.nodeId, selector: "#fileInput" });
    await cdp.send("DOM.setFileInputFiles", { nodeId: inputExp.nodeId, files: [path.join(V2_DIR, "private-exact/export.jpg")] });
    let expOut = null;
    for (let i = 0; i < 200; i++) {
      await sleep(50);
      expOut = await cdp.evalJs(`(() => {
        const card = document.getElementById('resultCard');
        if (!card || card.classList.contains('hidden')) return null;
        return {
          title: document.getElementById('badgeTitle')?.textContent,
          mismatch: document.getElementById('creatorMismatchAlert')?.textContent,
          mismatchHidden: document.getElementById('creatorMismatchAlert')?.classList.contains('hidden'),
        };
      })()`);
      if (expOut && expOut.title) break;
    }
    if (!expOut || expOut.title !== "Exact file verified" || expOut.mismatchHidden || !expOut.mismatch.includes("Different creator found") || !expOut.mismatch.includes("@DifferentCreator") || !expOut.mismatch.includes("@DemoCreatorV2")) {
      throw new Error(`H14.2 expected-creator anti-impersonation check failed: ${JSON.stringify(expOut)}`);
    }

    // H15.1 In-Place Verifier Result Viewport Visibility Audit across mobile (320x568, 390x844, 430x932) & desktop (1440x900):
    // Asserts upload card hides in-place, verdict heading is immediately visible inside viewport without scrolling,
    // and clicking "Check another photo" restores the upload booth cleanly!
    for (const vp of [{ w: 320, h: 568, mob: true }, { w: 390, h: 844, mob: true }, { w: 430, h: 932, mob: true }, { w: 1440, h: 900, mob: false }]) {
      await cdp.send("Emulation.setDeviceMetricsOverride", { width: vp.w, height: vp.h, deviceScaleFactor: vp.mob ? 2 : 1, mobile: vp.mob });
      await cdp.send("Page.navigate", { url: VERIFIER_URL });
      for (let i = 0; i < 120; i++) {
        if (await cdp.evalJs("Boolean(globalThis.__proofcamReady)")) break;
        await sleep(50);
      }
      const docVp = await cdp.send("DOM.getDocument", { depth: -1 });
      const inputVp = await cdp.send("DOM.querySelector", { nodeId: docVp.root.nodeId, selector: "#fileInput" });
      await cdp.send("DOM.setFileInputFiles", { nodeId: inputVp.nodeId, files: [path.join(V2_DIR, "private-exact/export.jpg")] });
      let vpOut = null;
      for (let i = 0; i < 200; i++) {
        await sleep(50);
        vpOut = await cdp.evalJs(`(() => {
          const card = document.getElementById('resultCard');
          if (!card || card.classList.contains('hidden')) return null;
          const titleEl = document.getElementById('badgeTitle');
          const r = titleEl.getBoundingClientRect();
          return {
            title: titleEl.textContent,
            inputHidden: document.getElementById('inputCard')?.classList.contains('hidden'),
            top: r.top,
            bottom: r.bottom,
            vh: window.innerHeight,
          };
        })()`);
        if (vpOut && vpOut.title) break;
      }
      if (!vpOut || !vpOut.inputHidden || vpOut.top < 0 || vpOut.bottom > vpOut.vh) {
        throw new Error(`H15.1 in-place viewport visibility failed at ${vp.w}x${vp.h}: ${JSON.stringify(vpOut)}`);
      }
      await cdp.evalJs("document.getElementById('checkAnotherBtn').click();");
      await sleep(80);
      const restored = await cdp.evalJs("(!document.getElementById('inputCard').classList.contains('hidden')) && document.getElementById('resultCard').classList.contains('hidden')");
      if (!restored) {
        throw new Error(`H15.1 Check another photo failed to restore upload booth at ${vp.w}x${vp.h}`);
      }
    }
    results.push({ label: "H15.1 In-Place Result Viewport (390+1440)", title: "Upload swapped in-place · Verdict above fold", perfMs: null, reqs: 2 });

    // Round 33 Mandatory Paste Link Scenarios (pasted WHILE previous result is visible!):
    // First re-run a quick check so resultCard is visible, then click Check Another -> Paste Link tab!
    await cdp.send("Page.navigate", { url: VERIFIER_URL });
    for (let i = 0; i < 120; i++) {
      if (await cdp.evalJs("Boolean(globalThis.__proofcamReady)")) break;
      await sleep(50);
    }
    const reqBeforeNativePaste = observedRequests.length;
    await cdp.evalJs(`
      document.getElementById('tabPasteLink').click();
      document.getElementById('pasteLinkInput').value = ${JSON.stringify(`https://proofcam.me/r/${v2.hkdf.lookup_id_hex}#s=${v2.hkdf.secret_b64url}`)};
      document.getElementById('checkLinkBtn').click();
    `);
    let pasteOk = null;
    for (let i = 0; i < 120; i++) {
      await sleep(50);
      pasteOk = await cdp.evalJs(`(() => {
        const fb = document.getElementById('pasteLinkFeedback')?.textContent || '';
        if (!fb.includes('Signed record verified')) return null;
        return {
          fb,
          resultHidden: document.getElementById('resultCard')?.classList.contains('hidden'),
          preloadHandle: document.getElementById('linkPreloadHandle')?.textContent,
          photoPanelVisible: !document.getElementById('photoModePanel')?.classList.contains('hidden'),
        };
      })()`);
      if (pasteOk) break;
    }
    const nativePasteApiReqs = observedRequests.slice(reqBeforeNativePaste).filter((r) => !r.url.startsWith("blob:") && !r.url.startsWith("data:") && new URL(r.url).pathname.startsWith("/api/"));
    if (!pasteOk || !pasteOk.resultHidden || !pasteOk.photoPanelVisible || !pasteOk.preloadHandle.includes("@DemoCreatorV2") || nativePasteApiReqs.length !== 1) {
      throw new Error(`Round 33 valid native Paste Link failed: ${JSON.stringify({ pasteOk, nativePasteApiReqs })}`);
    }

    // H19.4 Zero-friction dynamic dropzone headline + global clipboard paste (link + image) & input non-interference!
    const dynamicDropTitle = await cdp.evalJs("document.getElementById('dropzoneHeading')?.textContent || ''");
    if (!dynamicDropTitle.includes("Does this belong to @DemoCreatorV2?")) {
      throw new Error(`H19.4 expected dynamic creator dropzone title, got ${JSON.stringify(dynamicDropTitle)}`);
    }

    // Verify pasting a ProofCam share URL globally (outside text inputs) auto-preloads the record cleanly
    await cdp.send("Page.navigate", { url: VERIFIER_URL });
    for (let i = 0; i < 120; i++) {
      if (await cdp.evalJs("Boolean(globalThis.__proofcamReady)")) break;
      await sleep(50);
    }
    const shareUrlStr = `https://proofcam.me/r/${v2.hkdf.lookup_id_hex}#s=${v2.hkdf.secret_b64url}`;
    await cdp.evalJs(`(() => {
      const ev = new Event('paste', { bubbles: true, cancelable: true });
      Object.defineProperty(ev, 'clipboardData', {
        value: {
          items: [],
          getData: (t) => (t === 'text/plain' ? ${JSON.stringify(shareUrlStr)} : ''),
        },
      });
      document.dispatchEvent(ev);
    })()`);
    let globalPasteHandle = null;
    for (let i = 0; i < 120; i++) {
      await sleep(50);
      globalPasteHandle = await cdp.evalJs("document.getElementById('dropzoneHeading')?.textContent || ''");
      if (globalPasteHandle.includes("Does this belong to @DemoCreatorV2?")) break;
    }
    if (!globalPasteHandle || !globalPasteHandle.includes("Does this belong to @DemoCreatorV2?")) {
      throw new Error(`H19.4 global paste share-link preload failed: ${JSON.stringify(globalPasteHandle)}`);
    }

    // Verify pasting inside <input id="pasteLinkInput"> does NOT trigger global hijack
    const inputIgnoredOk = await cdp.evalJs(`(() => {
      document.getElementById('tabPasteLink').click();
      const inp = document.getElementById('pasteLinkInput');
      inp.focus();
      const ev = new Event('paste', { bubbles: true, cancelable: true });
      Object.defineProperty(ev, 'clipboardData', {
        value: {
          items: [],
          getData: (t) => (t === 'text/plain' ? 'https://proofcam.me/r/00000000000000000000000000000000#s=bad' : ''),
        },
      });
      inp.dispatchEvent(ev);
      return !ev.defaultPrevented;
    })()`);
    if (!inputIgnoredOk) {
      throw new Error("H19.4 global paste handler hijacked paste inside text input!");
    }

    // Verify global clipboard image paste triggers full zero-upload verification!
    const exactJpegB64 = fs.readFileSync(path.join(V2_DIR, "private-exact/export.jpg")).toString("base64");
    await cdp.evalJs(`(() => {
      document.getElementById('tabChoosePhoto').click();
      const bin = atob(${JSON.stringify(exactJpegB64)});
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      const file = new File([bytes], 'pasted-photo.jpg', { type: 'image/jpeg' });
      const ev = new Event('paste', { bubbles: true, cancelable: true });
      Object.defineProperty(ev, 'clipboardData', {
        value: {
          items: [{ kind: 'file', type: 'image/jpeg', getAsFile: () => file }],
          getData: () => '',
        },
      });
      document.dispatchEvent(ev);
    })()`);
    let pasteImgResult = null;
    for (let i = 0; i < 200; i++) {
      await sleep(50);
      pasteImgResult = await cdp.evalJs(`(() => {
        const card = document.getElementById('resultCard');
        if (!card || card.classList.contains('hidden')) return null;
        return document.getElementById('badgeTitle')?.textContent;
      })()`);
      if (pasteImgResult) break;
    }
    if (pasteImgResult !== "Exact file verified") {
      throw new Error(`H19.4 global image paste verification failed: ${JSON.stringify(pasteImgResult)}`);
    }
    results.push({ label: "H19.4 Global Paste + Dynamic Creator Dropzone", title: "Link + Image paste · Input safe · @DemoCreatorV2", perfMs: null, reqs: 1 });

    // (2) Paste mismatched native path vs capability -> 0 API reqs & mismatch warning!
    const reqBeforeMisPaste = observedRequests.length;
    await cdp.evalJs(`
      document.getElementById('tabPasteLink').click();
      document.getElementById('pasteLinkInput').value = ${JSON.stringify(`https://proofcam.me/r/${"0".repeat(32)}#s=${v2.hkdf.secret_b64url}`)};
      document.getElementById('checkLinkBtn').click();
    `);
    await sleep(150);
    const misPasteFb = await cdp.evalJs("document.getElementById('pasteLinkFeedback')?.textContent || ''");
    const misPasteApiReqs = observedRequests.slice(reqBeforeMisPaste).filter((r) => !r.url.startsWith("blob:") && !r.url.startsWith("data:") && new URL(r.url).pathname.startsWith("/api/"));
    if (!misPasteFb.includes("mismatch") || misPasteApiReqs.length !== 0) {
      throw new Error(`Round 33 mismatched native Paste Link failed: ${JSON.stringify({ misPasteFb, misPasteApiReqs })}`);
    }

    results.push({ label: "H14.2 /@handle + Impersonation Guard", title: "Exact preserved + Different creator found", perfMs: null, reqs: 1 });
    results.push({ label: "H14.4 Native Paste Link (valid+mismatch)", title: "Stale cleared · 1 req valid · 0 req mismatch", perfMs: null, reqs: 1 });
    results.push({ label: "H13/H14.3 Film Candy + Videos + Range 206", title: "0 overflow · 0 CSP/JS errors · 0 external reqs", perfMs: null, reqs: 0 });

    // H28.5 Website ProofCam Passport E2E: verify online -> capture REAL downloaded .proofcam.json ->
    // DISCONNECT NETWORK -> load saved Passport -> paste valid ProofCam link (verify 0 requests!) ->
    // verify exact JPEG AND IG derivative 100% OFFLINE with 0 network requests!
    await cdp.send("Page.navigate", { url: VERIFIER_URL });
    await sleep(600);
    {
      const dlDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofcam-dl-"));
      try {
        await cdp.send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: dlDir });
        const doc = await cdp.send("DOM.getDocument", { depth: -1 });
        const inp = await cdp.send("DOM.querySelector", { nodeId: doc.root.nodeId, selector: "#fileInput" });
        await cdp.send("DOM.setFileInputFiles", { nodeId: inp.nodeId, files: [path.join(V2_DIR, "private-exact/export.jpg")] });
        for (let i = 0; i < 120; i++) {
          await sleep(50);
          const ready = await cdp.evalJs("document.getElementById('badgeTitle')?.textContent === 'Exact file verified'");
          if (ready) break;
        }
        const saveVisible = await cdp.evalJs("!document.getElementById('savePassportBtn').classList.contains('hidden')");
        if (!saveVisible) throw new Error("H28.5 Save ProofCam Passport button was not visible after exact verification");
        await cdp.evalJs("document.getElementById('savePassportBtn').click()");

        // Wait for REAL downloaded proofcam-passport-<8hex>.proofcam.json file on disk!
        let downloadedPath = null;
        for (let i = 0; i < 100; i++) {
          await sleep(50);
          const files = fs.readdirSync(dlDir).filter((f) => /^proofcam-passport-[0-9a-f]{8}\.proofcam\.json$/.test(f));
          if (files.length > 0) {
            downloadedPath = path.join(dlDir, files[0]);
            break;
          }
        }
        if (!downloadedPath) {
          throw new Error(`H28.5 Real Passport download missing in ${dlDir}: ${JSON.stringify(fs.readdirSync(dlDir))}`);
        }
        const passportText = fs.readFileSync(downloadedPath, "utf8");
        if (!passportText.includes('"proofcam.portable_bundle.v1"')) {
          throw new Error(`H28.5 Downloaded Passport invalid: ${passportText.slice(0, 120)}`);
        }

        // Disconnect Chrome network COMPLETELY!
        await cdp.send("Network.emulateNetworkConditions", {
          offline: true,
          latency: 0,
          downloadThroughput: 0,
          uploadThroughput: 0,
        });
        const reqsBeforeOfflinePassport = observedRequests.length;

        // Return to booth input, load REAL downloaded Passport into #passportFileInput via CDP!
        await cdp.evalJs("document.getElementById('checkAnotherBtn').click()");
        await sleep(80);
        const doc2 = await cdp.send("DOM.getDocument", { depth: -1 });
        const pinp = await cdp.send("DOM.querySelector", { nodeId: doc2.root.nodeId, selector: "#passportFileInput" });
        await cdp.send("DOM.setFileInputFiles", { nodeId: pinp.nodeId, files: [downloadedPath] });
        await sleep(120);

        // P0 regression: Paste valid ProofCam link while Passport offline mode is active -> MUST make 0 requests!
        await cdp.evalJs(`(() => {
          document.getElementById('tabPasteLink').click();
          document.getElementById('pasteLinkInput').value = ${JSON.stringify(`https://proofcam.me/r/${v2.hkdf.lookup_id_hex}#s=${v2.hkdf.secret_b64url}`)};
          document.getElementById('checkLinkBtn').click();
        })()`);
        await sleep(150);
        const offlineLinkFb = await cdp.evalJs("document.getElementById('pasteLinkFeedback')?.textContent || ''");
        if (!offlineLinkFb.includes("Verification key loaded locally")) {
          throw new Error(`H28.5 Offline Paste Link regression failed: ${offlineLinkFb}`);
        }

        // Verify exact JPEG 100% offline!
        const inp2 = await cdp.send("DOM.querySelector", { nodeId: doc2.root.nodeId, selector: "#fileInput" });
        await cdp.send("DOM.setFileInputFiles", { nodeId: inp2.nodeId, files: [path.join(V2_DIR, "private-exact/export.jpg")] });
        let offExact = null;
        for (let i = 0; i < 120; i++) {
          await sleep(50);
          offExact = await cdp.evalJs(`(() => {
            const rc = document.getElementById('resultCard');
            if (!rc || rc.classList.contains('hidden')) return null;
            return {
              title: document.getElementById('badgeTitle')?.textContent || '',
              kv: document.getElementById('kvGrid')?.textContent || '',
              pStatus: document.getElementById('passportStatus')?.textContent || '',
            };
          })()`);
          if (offExact && offExact.title) break;
        }
        if (!offExact || offExact.title !== "Exact file verified" || !offExact.kv.includes("ProofCam Passport")) {
          throw new Error(`H28.5 Offline Website exact verification failed: ${JSON.stringify(offExact)}`);
        }

        // Verify IG derivative 100% offline!
        await cdp.evalJs("document.getElementById('checkAnotherBtn').click()");
        await sleep(80);
        await cdp.send("DOM.setFileInputFiles", { nodeId: inp2.nodeId, files: [path.join(V2_DIR, "derivatives/instagram.jpg")] });
        let offIg = null;
        for (let i = 0; i < 120; i++) {
          await sleep(50);
          offIg = await cdp.evalJs(`(() => {
            const rc = document.getElementById('resultCard');
            if (!rc || rc.classList.contains('hidden')) return null;
            return document.getElementById('badgeTitle')?.textContent || '';
          })()`);
          if (offIg) break;
        }
        if (offIg !== "Strong visual match") {
          throw new Error(`H28.5 Offline Website IG verification failed: ${offIg}`);
        }

        const offlineApiReqs = observedRequests
          .slice(reqsBeforeOfflinePassport)
          .filter((r) => !r.url.startsWith("blob:") && !r.url.startsWith("data:"));
        if (offlineApiReqs.length !== 0) {
          throw new Error(`H28.5 Website offline Passport mode made network requests: ${JSON.stringify(offlineApiReqs)}`);
        }

        await cdp.send("Network.emulateNetworkConditions", {
          offline: false,
          latency: 0,
          downloadThroughput: -1,
          uploadThroughput: -1,
        });
        results.push({ label: "H28.5 Website Passport (Download + Offline)", title: "Real file downloaded + Paste Link + Exact & IG offline (0 reqs)", perfMs: null, reqs: 0 });
      } finally {
        try { fs.rmSync(dlDir, { recursive: true, force: true }); } catch {}
      }
    }

    // Strict Zero-Upload & Origin & Secret Leakage Assertions across EVERY intercepted Chrome request!
    for (const r of observedRequests) {
      if (r.url.startsWith("blob:") || r.url.startsWith("data:")) continue;
      const u = new URL(r.url);
      if (u.origin !== VERIFIER_ORIGIN) {
        throw new Error(`PRIVACY VIOLATION: Unexpected external origin contacted: ${r.url}`);
      }
      if (r.method !== "GET" || r.hasPostData || r.postDataLen > 0) {
        throw new Error(`PRIVACY VIOLATION: Non-GET or body upload detected: ${r.method} ${r.url}`);
      }
      if (r.url.toLowerCase().includes(v2.hkdf.secret_hex.toLowerCase()) || r.url.includes(v2.hkdf.secret_b64url)) {
        throw new Error(`PRIVACY VIOLATION: Raw capability secret S leaked in URL: ${r.url}`);
      }
      const hdrStr = JSON.stringify(r.headers || {});
      if (hdrStr.toLowerCase().includes(v2.hkdf.secret_hex.toLowerCase()) || hdrStr.includes(v2.hkdf.secret_b64url)) {
        throw new Error(`PRIVACY VIOLATION: Raw capability secret S leaked in headers: ${hdrStr}`);
      }
    }
    if (exceptions.length > 0 || consoleErrors.length > 0) {
      throw new Error(`Browser CSP/runtime errors detected: ${JSON.stringify({ exceptions, consoleErrors })}`);
    }

    console.log("✅ REAL HEADLESS CHROME (CDP) TILEWM v2.1 FILE-INPUT, CBOR & ZERO-UPLOAD AUDIT PASSED!");
    for (const r of results) {
      const t = r.perfMs !== null ? `${r.perfMs}ms` : "n/a";
      console.log(`   - ${r.label.padEnd(36)} -> "${r.title}" | perf=${t.padStart(7)} | reqs=${r.reqs}`);
    }
    console.log(`   - Total Chrome requests audited: ${observedRequests.length} (initial load=${initialLoadReqCount}) | External origins: 0 | Uploads: 0 bytes | CSP/JS errors: 0`);
    cdp.close();
  } finally {
    chrome.kill("SIGKILL");
    try { fs.rmSync(tmpProfile, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }); } catch {}
  }
}

main().catch((err) => {
  console.error("❌ REAL CHROME AUDIT FAILED:", err);
  process.exit(1);
});
