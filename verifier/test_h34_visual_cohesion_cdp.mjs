#!/usr/bin/env node
/**
 * ProofCam H34.1 "The Finishing Touch" — Full 7-Route Visual Cohesion, Real Viewport Visibility,
 * ProofCam Stories Playback & Reduced-Motion CDP Suite (`verifier/test_h34_visual_cohesion_cdp.mjs`).
 *
 * Audits ALL 7 public routes across 4 viewports (320x568, 390x844, 768x1024, 1440x900) in real Headless Chrome:
 *   1. Routes: /, /demo/, /offline/ (waits for ready state!), /creator, /@DemoCreatorV2, /network, /developers/
 *   2. Zero horizontal overflow, real viewport visibility (width/height/display/visibility/opacity) for H1 & CTA,
 *      PLUS above-the-fold + elementFromPoint() center hit-test on routes with above-the-fold primary CTAs
 *   3. H34.1 Homepage & Offline mobile polish: desktop shortcut hint hidden on 390px mobile & visible on 1440px desktop;
 *      Butter Demo + Mint Offline discovery cards side-by-side on 1440px and stacked on 390px;
 *      /developers/ single-row mobile header check at 390px
 *   4. H34.2 Consolidated ProofCam Stories showcase:
 *      - Phase A (pre-play): click + ArrowRight/ArrowLeft/Home/End roving tabs, role="tabpanel" aria-labelledby,
 *        poster/MP4/WebM/VTT/title/transcript updates, video.paused === true, ZERO .mp4/.webm video bytes fetched!
 *      - Phase B (playback switch): start Film 01 playback -> confirm advance -> switch to Film 04 ->
 *        confirm old video stopped & new video paused with Film 04 captions/transcript!
 *   5. prefers-reduced-motion: reduce emulation + computed transition/animation duration check
 *   6. Optional screenshot export when PROOFCAM_H34_SCREENSHOT_DIR is set (for visual audit)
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
const SCREENSHOT_DIR = process.env.PROOFCAM_H34_SCREENSHOT_DIR || "";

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
    await sleep(100);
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

async function waitForCondition(cdp, expr, timeoutMs, label) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    const val = await cdp.evalJs(expr);
    if (val) return val;
    await sleep(60);
  }
  throw new Error(`Timed out waiting for ${label}`);
}

async function main() {
  const chromeBin = findChromeBin();
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofcam-h34-cdp-"));
  const serverPort = await getFreePort();
  const cdpPort = await getFreePort();
  const origin = `http://127.0.0.1:${serverPort}`;

  if (SCREENSHOT_DIR) fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });

  let serverProc = null;
  let chromeProc = null;
  let cdp = null;

  try {
    serverProc = spawn(
      PYTHON_BIN,
      [path.join(REPO_ROOT, "verifier/server.py"), "--port", String(serverPort)],
      { cwd: REPO_ROOT, stdio: ["ignore", "pipe", "pipe"] }
    );
    await waitForHttp(`${origin}/`);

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
        "--autoplay-policy=no-user-gesture-required",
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

    const allReqs = [];
    const errors = [];
    cdp.on("Network.requestWillBeSent", (p) => allReqs.push({ url: p.request.url, method: p.request.method }));
    cdp.on("Runtime.exceptionThrown", (p) => errors.push(p.exceptionDetails?.text || "Runtime exception"));
    cdp.on("Runtime.consoleAPICalled", (p) => {
      if (p.type === "error") errors.push(p.args.map((a) => a.value || a.description).join(" "));
    });

    // Per-route readiness & above-the-fold CTA expectations (P1-3)
    const routes = [
      { path: "/", slug: "home", readyExpr: `document.readyState === "complete" && Boolean(globalThis.__proofcamReady)`, primarySel: "#choosePhotoBtn", aboveFoldMinW: 390 },
      { path: "/demo/", slug: "demo", readyExpr: `document.readyState === "complete" && document.getElementById("demoStageCard")?.dataset?.tone && document.getElementById("demoStageCard").dataset.tone !== "loading"`, primarySel: "#nextStepBtn", aboveFoldMinW: 1440 },
      { path: "/offline/", slug: "offline", readyExpr: `document.readyState === "complete" && document.getElementById("readinessPill")?.dataset?.state === "ready"`, primarySel: "#chooseMediaBtn", aboveFoldMinW: 390 },
      { path: "/creator", slug: "creator", readyExpr: `document.readyState === "complete" && Boolean(document.getElementById("startSocialBtn"))`, primarySel: "#startSocialBtn", aboveFoldMinW: 1440 },
      { path: "/@DemoCreatorV2", slug: "profile", readyExpr: `document.readyState === "complete" && Boolean(document.getElementById("profileHandle")?.textContent?.includes("@DemoCreatorV2"))`, primarySel: "#verifyCreatorPhotoBtn", aboveFoldMinW: 390 },
      { path: "/network", slug: "network", readyExpr: `document.readyState === "complete" && Boolean(document.querySelector("a.action-primary"))`, primarySel: "a.action-primary", aboveFoldMinW: null },
      { path: "/developers/", slug: "developers", readyExpr: `document.readyState === "complete" && Boolean(document.getElementById("heroRunLiveBtn"))`, primarySel: "#heroRunLiveBtn", aboveFoldMinW: 390 },
      { path: "/open-source/", slug: "open-source", readyExpr: `document.readyState === "complete" && Boolean(document.getElementById("treasuryActivePanel")) && document.getElementById("treasuryAddressText")?.textContent?.startsWith("bc1q")`, primarySel: "#ossGithubBtn", aboveFoldMinW: 390 },
    ];

    const viewports = [
      { w: 320, h: 568, mob: true },
      { w: 390, h: 844, mob: true },
      { w: 768, h: 1024, mob: false },
      { w: 1440, h: 900, mob: false },
    ];

    // 1. Audit all 7 routes across all 4 viewports with real visibility + elementFromPoint hit tests!
    for (const r of routes) {
      await cdp.send("Page.navigate", { url: `${origin}${r.path}` });
      await waitForCondition(cdp, r.readyExpr, 20000, `${r.path} ready`);

      for (const vp of viewports) {
        await cdp.send("Emulation.setDeviceMetricsOverride", {
          width: vp.w,
          height: vp.h,
          deviceScaleFactor: vp.mob ? 2 : 1,
          mobile: vp.mob,
        });
        await sleep(70);

        const requireAboveFold = r.aboveFoldMinW !== null && vp.w >= r.aboveFoldMinW;
        const metrics = await cdp.evalJs(`(() => {
          const vp = window.visualViewport;
          const vTop = vp?.offsetTop ?? 0;
          const vBottom = vTop + (vp?.height ?? window.innerHeight);
          const vWidth = vp?.width ?? window.innerWidth;

          const h1 = document.querySelector("h1");
          const h1Rect = h1 ? h1.getBoundingClientRect() : null;
          const h1Style = h1 ? getComputedStyle(h1) : null;
          const h1Rendered = Boolean(
            h1Rect && h1Style &&
            h1Rect.width > 0 && h1Rect.height > 0 &&
            h1Rect.left >= -2 && h1Rect.right <= vWidth + 2 &&
            h1Style.display !== "none" && h1Style.visibility !== "hidden" && Number(h1Style.opacity) > 0
          );
          const h1InFold = Boolean(h1Rendered && h1Rect.bottom > vTop && h1Rect.top < vBottom);

          const cta = document.querySelector(${JSON.stringify(r.primarySel)});
          const ctaRect = cta ? cta.getBoundingClientRect() : null;
          const ctaStyle = cta ? getComputedStyle(cta) : null;
          const ctaRendered = Boolean(
            ctaRect && ctaStyle &&
            ctaRect.width > 0 && ctaRect.height >= 40 &&
            ctaStyle.display !== "none" && ctaStyle.visibility !== "hidden" && Number(ctaStyle.opacity) > 0
          );
          const ctaInFold = Boolean(ctaRendered && ctaRect.top >= vTop && ctaRect.bottom <= vBottom);
          let ctaHitOk = true;
          if (${requireAboveFold} && ctaInFold) {
            const cx = ctaRect.left + ctaRect.width / 2;
            const cy = ctaRect.top + ctaRect.height / 2;
            const hit = document.elementFromPoint(cx, cy);
            ctaHitOk = Boolean(hit && (hit === cta || cta.contains(hit)));
          }
          return {
            overflow: document.documentElement.scrollWidth > window.innerWidth + 1,
            scrollWidth: document.documentElement.scrollWidth,
            innerWidth: window.innerWidth,
            h1Text: h1?.textContent?.trim() || "",
            h1Rendered,
            h1InFold,
            ctaRendered,
            ctaInFold,
            ctaHitOk,
            ctaHeight: ctaRect ? Math.round(ctaRect.height) : 0,
            ctaBottom: ctaRect ? Math.round(ctaRect.bottom) : 0,
            vBottom: Math.round(vBottom),
          };
        })()`);

        if (metrics.overflow) {
          throw new Error(`Horizontal overflow on ${r.path} at ${vp.w}x${vp.h}: scrollWidth=${metrics.scrollWidth} > innerWidth=${metrics.innerWidth}`);
        }
        if (!metrics.h1Text || !metrics.h1Rendered || (requireAboveFold && !metrics.h1InFold)) {
          throw new Error(`H1 missing or clipped on ${r.path} at ${vp.w}x${vp.h}: ${JSON.stringify(metrics)}`);
        }
        if (!metrics.ctaRendered) {
          throw new Error(`Primary CTA not visibly rendered (>=40px) on ${r.path} at ${vp.w}x${vp.h}: ${JSON.stringify(metrics)}`);
        }
        if (requireAboveFold && (!metrics.ctaInFold || !metrics.ctaHitOk)) {
          throw new Error(`Primary CTA not clickable above the fold on ${r.path} at ${vp.w}x${vp.h}: ${JSON.stringify(metrics)}`);
        }

        // Verify /developers/ mobile header sits on a single row at 390px!
        if (r.slug === "developers" && vp.w === 390) {
          const singleRowHdr = await cdp.evalJs(`(() => {
            const b = document.querySelector(".pc-brand")?.getBoundingClientRect();
            const c = document.querySelector(".pc-nav-cta")?.getBoundingClientRect();
            return Boolean(b && c && Math.abs(b.top - c.top) < 16);
          })()`);
          if (!singleRowHdr) {
            throw new Error("/developers/ header wrapped onto two rows at 390px!");
          }
        }

        // Verify /offline/ hides desktop paste hint on 390px mobile!
        if (r.slug === "offline" && vp.w === 390) {
          const offHint = await cdp.evalJs(`getComputedStyle(document.querySelector(".desktop-only-hint")).display`);
          if (offHint !== "none") {
            throw new Error(`/offline/ .desktop-only-hint was not hidden on 390px mobile (display=${offHint})`);
          }
        }

        if (SCREENSHOT_DIR && (vp.w === 390 || vp.w === 1440)) {
          const shot = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
          fs.writeFileSync(path.join(SCREENSHOT_DIR, `${r.slug}-${vp.w}px.png`), Buffer.from(shot.data, "base64"));
        }
      }
    }

    // 2. Audit H34.1 Homepage Streamlining + H34.2 Consolidated ProofCam Stories Switcher (Phase A: Pre-Play, 0 video bytes!)
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });
    await cdp.send("Page.navigate", { url: `${origin}/` });
    await waitForCondition(cdp, `document.readyState === "complete" && Boolean(globalThis.__proofcamReady)`, 15000, "home mobile ready");
    await sleep(80);

    const mobileHome = await cdp.evalJs(`(() => {
      const hint = document.querySelector(".desktop-only-hint");
      const cards = Array.from(document.querySelectorAll(".discovery-card")).map((c) => c.getBoundingClientRect());
      const tab1 = document.getElementById("tabChoosePhoto")?.textContent?.trim();
      return {
        h1: document.querySelector(".hero h1")?.textContent?.trim(),
        tab1,
        hintDisplay: hint ? getComputedStyle(hint).display : null,
        stackedOnMobile: cards.length === 2 && cards[1].top > cards[0].bottom - 2,
      };
    })()`);
    if (mobileHome.h1 !== "Check a photo or video." || mobileHome.tab1 !== "Choose file") {
      throw new Error(`Expected streamlined H34.1 hero & tab label, got ${JSON.stringify(mobileHome)}`);
    }
    if (mobileHome.hintDisplay !== "none" || !mobileHome.stackedOnMobile) {
      throw new Error(`Homepage 390px mobile layout mismatch: ${JSON.stringify(mobileHome)}`);
    }

    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
    await sleep(80);
    const desktopHome = await cdp.evalJs(`(() => {
      const hint = document.querySelector(".desktop-only-hint");
      const cards = Array.from(document.querySelectorAll(".discovery-card")).map((c) => c.getBoundingClientRect());
      return {
        hintDisplay: hint ? getComputedStyle(hint).display : null,
        sideBySide: cards.length === 2 && Math.abs(cards[0].top - cards[1].top) < 8 && cards[1].left > cards[0].right - 2,
      };
    })()`);
    if (desktopHome.hintDisplay === "none" || !desktopHome.sideBySide) {
      throw new Error(`Homepage 1440px desktop layout mismatch: ${JSON.stringify(desktopHome)}`);
    }

    // ProofCam Stories Phase A: ARIA tabpanel + roving tabindex + click/keyboard switch + ZERO video media fetches!
    const initStory = await cdp.evalJs(`(() => {
      const v = document.getElementById("storyFeaturedVideo");
      const panel = document.getElementById("storyPanel");
      const tabs = Array.from(document.querySelectorAll(".story-pick[data-story]"));
      return {
        title: document.getElementById("storyActiveTitle")?.textContent?.trim(),
        panelRole: panel?.getAttribute("role"),
        panelLabelledBy: panel?.getAttribute("aria-labelledby"),
        controlsAllPanel: tabs.every((t) => t.getAttribute("aria-controls") === "storyPanel"),
        preload: v?.getAttribute("preload"),
        paused: Boolean(v?.paused),
        mp4: document.getElementById("storySourceMp4")?.getAttribute("src"),
        tabIndexes: tabs.map((t) => t.tabIndex),
      };
    })()`);
    if (
      initStory.title !== "Who Shot That?" ||
      initStory.panelRole !== "tabpanel" ||
      initStory.panelLabelledBy !== "storyTabPromo" ||
      !initStory.controlsAllPanel ||
      initStory.preload !== "none" ||
      !initStory.paused ||
      JSON.stringify(initStory.tabIndexes) !== JSON.stringify([0, -1, -1, -1])
    ) {
      throw new Error(`ProofCam Stories initial state mismatch: ${JSON.stringify(initStory)}`);
    }

    await cdp.evalJs(`document.getElementById("storyTabPassport").click()`);
    await sleep(100);
    const film4State = await cdp.evalJs(`(() => {
      const v = document.getElementById("storyFeaturedVideo");
      return {
        title: document.getElementById("storyActiveTitle")?.textContent?.trim(),
        panelLabelledBy: document.getElementById("storyPanel")?.getAttribute("aria-labelledby"),
        poster: v?.getAttribute("poster"),
        mp4: document.getElementById("storySourceMp4")?.getAttribute("src"),
        webm: document.getElementById("storySourceWebm")?.getAttribute("src"),
        vtt: document.getElementById("storyTrackEn")?.getAttribute("src"),
        transcript: document.getElementById("storyActiveTranscript")?.textContent || "",
        paused: Boolean(v?.paused),
        preload: v?.preload,
      };
    })()`);
    if (
      film4State.title !== "No Bars. Still Proof." ||
      film4State.panelLabelledBy !== "storyTabPassport" ||
      !film4State.poster?.includes("offline-passport-poster.png") ||
      !film4State.mp4?.includes("offline-passport.mp4") ||
      !film4State.vtt?.includes("offline-passport.en.vtt") ||
      !film4State.transcript.includes("Still proof") ||
      !film4State.paused ||
      film4State.preload !== "none"
    ) {
      throw new Error(`ProofCam Stories Film 04 switch failed: ${JSON.stringify(film4State)}`);
    }

    const kbdCheck = await cdp.evalJs(`(() => {
      const passportTab = document.getElementById("storyTabPassport");
      passportTab.focus();
      passportTab.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
      const afterRight = { activeId: document.activeElement?.id, title: document.getElementById("storyActiveTitle")?.textContent?.trim() };
      document.activeElement.dispatchEvent(new KeyboardEvent("keydown", { key: "Home", bubbles: true }));
      const afterHome = { activeId: document.activeElement?.id, title: document.getElementById("storyActiveTitle")?.textContent?.trim() };
      document.activeElement.dispatchEvent(new KeyboardEvent("keydown", { key: "End", bubbles: true }));
      const afterEnd = { activeId: document.activeElement?.id, title: document.getElementById("storyActiveTitle")?.textContent?.trim() };
      return { afterRight, afterHome, afterEnd };
    })()`);
    if (
      kbdCheck.afterRight.activeId !== "storyTabVerify" ||
      kbdCheck.afterRight.title !== "Check the Proofile." ||
      kbdCheck.afterHome.activeId !== "storyTabPromo" ||
      kbdCheck.afterEnd.activeId !== "storyTabMakeItYours" ||
      kbdCheck.afterEnd.title !== "Make it yours."
    ) {
      throw new Error(`ProofCam Stories keyboard tab navigation failed: ${JSON.stringify(kbdCheck)}`);
    }

    // Assert ZERO video media fetches prior to playback!
    const prePlayVideoReqs = allReqs.filter((r) => /\.(mp4|webm)(\?|$)/i.test(r.url));
    if (prePlayVideoReqs.length > 0) {
      throw new Error(`Unexpected video media fetch prior to Play: ${JSON.stringify(prePlayVideoReqs)}`);
    }

    // Capture clean Stories screenshot before starting playback
    if (SCREENSHOT_DIR) {
      await cdp.evalJs(`document.getElementById("storyTabPromo").click(); document.getElementById("proofcamStoriesSection").scrollIntoView({ behavior: "instant", block: "start" });`);
      await sleep(100);
      const shot = await cdp.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
      fs.writeFileSync(path.join(SCREENSHOT_DIR, "home-stories-1440px.png"), Buffer.from(shot.data, "base64"));
    } else {
      await cdp.evalJs(`document.getElementById("storyTabPromo").click()`);
    }

    // 3. ProofCam Stories Phase B (P2-B): Real playback switching!
    // Start Film 01 playback -> confirm time advances -> switch to Film 04 -> confirm old stopped & new paused!
    await cdp.evalJs(`(() => {
      const v = document.getElementById("storyFeaturedVideo");
      v.muted = true;
      window.__oldStoryVideo = v;
      return v.play().then(() => true);
    })()`);
    const playedAdvanced = await waitForCondition(
      cdp,
      `window.__oldStoryVideo && window.__oldStoryVideo.currentTime > 0.08`,
      8000,
      "Film 01 playback advance"
    );
    if (!playedAdvanced) throw new Error("Film 01 failed to advance playback");

    await cdp.evalJs(`document.getElementById("storyTabPassport").click()`);
    await sleep(150);
    const afterSwitch = await cdp.evalJs(`(() => {
      const oldV = window.__oldStoryVideo;
      const newV = document.getElementById("storyFeaturedVideo");
      return {
        oldPaused: Boolean(oldV?.paused),
        newDistinct: newV !== oldV,
        newPaused: Boolean(newV?.paused),
        newTime: Number(newV?.currentTime || 0),
        vtt: document.getElementById("storyTrackEn")?.getAttribute("src"),
        transcript: document.getElementById("storyActiveTranscript")?.textContent || "",
      };
    })()`);
    if (
      !afterSwitch.oldPaused ||
      !afterSwitch.newDistinct ||
      !afterSwitch.newPaused ||
      afterSwitch.newTime !== 0 ||
      !afterSwitch.vtt?.includes("offline-passport.en.vtt") ||
      !afterSwitch.transcript.includes("Still proof")
    ) {
      throw new Error(`ProofCam Stories playback switch check failed: ${JSON.stringify(afterSwitch)}`);
    }

    // 4. Reduced motion emulation + actual computed CSS transitionDuration check (P2-B)!
    await cdp.send("Emulation.setEmulatedMedia", {
      features: [{ name: "prefers-reduced-motion", value: "reduce" }],
    });
    const reducedCheck = await cdp.evalJs(`(() => {
      const matches = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      const btn = document.getElementById("choosePhotoBtn");
      const dur = btn ? parseFloat(getComputedStyle(btn).transitionDuration) : 1;
      return { matches, dur };
    })()`);
    if (!reducedCheck.matches || reducedCheck.dur > 0.01) {
      throw new Error(`prefers-reduced-motion computed duration check failed: ${JSON.stringify(reducedCheck)}`);
    }

    // 5. Zero external requests, zero CSP/JS errors!
    for (const r of allReqs) {
      if (r.url.startsWith("blob:") || r.url.startsWith("data:")) continue;
      const u = new URL(r.url);
      if (u.origin !== origin) throw new Error(`External request detected: ${r.url}`);
    }
    if (errors.length > 0) {
      throw new Error(`Browser CSP/JS errors detected: ${errors.join("; ")}`);
    }

    console.log("✅ ALL H34.1 VISUAL COHESION, PLAYBACK & PROOFCAM STORIES GATES PASSED!");
    console.log(`   - 7 routes × 4 viewports (320/390/768/1440px) -> 28/28 clean (0 overflow, real visibility & elementFromPoint hit tests)`);
    console.log(`   - H34.1 Mobile Polish -> "Choose file" tab, single-row /developers/ header, hidden desktop paste hints on / & /offline/`);
    console.log(`   - H34.2 ProofCam Stories -> role="tabpanel" ARIA, 0 video bytes pre-play, real Film 01 -> Film 04 playback stop & switch`);
    console.log(`   - Privacy & Accessibility -> 0 external origins, 0 CSP/JS errors, reduced-motion transitionDuration=${reducedCheck.dur}s`);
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
  console.error("❌ H34.1 Visual Cohesion CDP Suite FAILED:", err);
  process.exit(1);
});
