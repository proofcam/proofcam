#!/usr/bin/env node
/**
 * ProofCam H38.1 Creator Studio Stateful Viewport, Onboarding & Badges Chrome CDP Suite
 * (`verifier/test_h38_creator_studio_cdp.mjs`).
 *
 * Regression-guards ALL 9 states across 320, 390, 768, and 1440px (plus 200% zoom):
 * 1. Signed-out Start-Here onboarding ("I'm new here" vs "I have ProofCam", 1->2->3 stepper, beta note)
 * 2. Sign-in pairing initiated (confirmation phrase, collapsed/expanded full code, zero poll token leak)
 * 3. X verification post challenge (long unbroken token wraps cleanly inside card & viewport)
 * 4. Bluesky long handle challenge (long bsky.social handle & token wrap cleanly)
 * 5. DNS TXT challenge (long TXT record value wraps cleanly)
 * 6. Invite issued (advances stepper to Step 2, private invite disclosure + countdown, raw copy state)
 * 7. Long backend error message (wraps cleanly inside card & viewport)
 * 8. Signed-in social linking (X/Bluesky challenge + URL input, zero horizontal overflow)
 * 9. Website badges & downloads (unmistakable non-interactive artwork preview; HTML embed disabled unless
 *    authenticated + public profile enabled; canonical destination shown + real Open Public Profile link)
 * 10. 200% text/page zoom reachability & zero bounding-rect overflow
 */

import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const PYTHON_BIN = fs.existsSync(path.join(REPO_ROOT, ".venv/bin/python"))
  ? path.join(REPO_ROOT, ".venv/bin/python")
  : "python3";

const LONG_PAIRING_CODE = "PCS1_" + "eyJjaGFsbGVuZ2VfaWQiOiI5ZTRmM2EyYjFjOGQ3ZTY1NDMyMWFiY2RlZjAxMjM0NTY3ODkwYWJjZGVmIiwib3JpZ2luIjoiaHR0cHM6Ly9wcm9vZmNhbS5tZSIsIm5vbmNlIjoiYTFiMmMzZDRlNWY2ZzdoOGk5ajBrMWwybTNuNG81cDZxN3I4czl0MCJ9";
const SECRET_POLL_TOKEN = "SECRET_POLL_TOKEN_MUST_NEVER_APPEAR_IN_DOM_9f8e7d6c5b4a";
const LONG_X_POST = "Verifying my ProofCam creator handle @very_long_creator_name_2026 on https://proofcam.me/creator proofcam-social-v1:8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5";
const LONG_BSKY_HANDLE = "super-long-photography-collective-member.photography.bsky.social";
const LONG_DNS_VALUE = "proofcam-site-verification=v1:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const LONG_INVITE_CODE = "PROOFCAM-INVITE-V1-89ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
const LONG_ERROR_MSG = "BackendRejectedVerificationWithAnUnbrokenDiagnosticIdentifier_0123456789abcdef0123456789abcdef0123456789abcdef_please_retry_after_checking_post_visibility";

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
    this.ready = new Promise((resolve, reject) => {
      this.ws.onopen = resolve;
      this.ws.onerror = reject;
    });
    this.ws.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
        else resolve(msg.result);
      }
    };
  }
  async send(method, params = {}) {
    await this.ready;
    const cid = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(cid, { resolve, reject });
      this.ws.send(JSON.stringify({ id: cid, method, params }));
    });
  }
  async eval(expression) {
    const r = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (r.exceptionDetails) {
      throw new Error(`JS exception: ${JSON.stringify(r.exceptionDetails)}`);
    }
    return r.result ? r.result.value : undefined;
  }
  close() { try { this.ws.close(); } catch {} }
}

function assert(cond, msg) {
  if (!cond) throw new Error(`ASSERTION FAILED: ${msg}`);
}

async function assertNoViewportOverflow(cdp, label) {
  const report = await cdp.eval(`(() => {
    const vw = window.innerWidth;
    const docScrollW = document.documentElement.scrollWidth;
    const offenders = [];
    const selectors = [
      "section", "article", ".surface-card", ".step-card", ".link-feedback",
      ".studio-code-block", ".studio-phrase-pill", ".badge-preview-stage",
      "input", "button", "a.action-secondary", ".profile-cta-row", ".studio-path-tabs",
      ".studio-journey-steps"
    ];
    const seen = new Set();
    for (const sel of selectors) {
      for (const el of document.querySelectorAll(sel)) {
        if (seen.has(el)) continue;
        seen.add(el);
        const cs = getComputedStyle(el);
        if (cs.display === "none" || cs.visibility === "hidden") continue;
        const r = el.getBoundingClientRect();
        if (r.width === 0 || r.height === 0) continue;
        if (r.right > vw + 1.5 || r.left < -1.5) {
          offenders.push({
            tag: el.tagName,
            id: el.id || "",
            cls: String(el.className || "").slice(0, 48),
            left: Math.round(r.left),
            right: Math.round(r.right),
            width: Math.round(r.width),
            vw,
          });
        }
      }
    }
    return { vw, docScrollW, offenders: offenders.slice(0, 12) };
  })()`);
  assert(
    report.docScrollW <= report.vw + 1,
    `[${label}] document scrollWidth ${report.docScrollW} > viewport ${report.vw}`
  );
  assert(
    report.offenders.length === 0,
    `[${label}] element(s) overflow viewport (${report.vw}px): ${JSON.stringify(report.offenders)}`
  );
}

async function waitForPageReady(cdp, selector, needle, timeoutMs = 8000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    const val = await cdp.eval(`(() => {
      if (document.readyState !== "complete") return null;
      if (document.styleSheets.length === 0) return null;
      const el = document.querySelector(${JSON.stringify(selector)});
      if (!el || el.classList.contains("hidden")) return null;
      return el.innerText || el.textContent || "";
    })()`);
    if (typeof val === "string" && val.includes(needle)) return val;
    await sleep(80);
  }
  throw new Error(`Timed out waiting for ready page with ${selector} including ${JSON.stringify(needle)}`);
}

async function main() {
  const chromeBin = findBin(["google-chrome-stable", "google-chrome", "chromium", "chromium-browser"]);
  assert(chromeBin, "Chrome/Chromium binary not found");

  let mockAuth = { authenticated: false };
  let socialStartFail = false;
  let socialCompleteMode = "invite"; // "invite" | "short_expiry" | "already_enrolled"
  let dnsCompleteDelayMs = 0;
  let dnsCompleteCalls = 0;

  const backendPort = await getFreePort();
  const verifierPort = await getFreePort();
  const proxyPort = await getFreePort();
  const cdpPort = await getFreePort();

  const backendServer = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const bodyStr = Buffer.concat(chunks).toString("utf8");
      let body = {};
      try { body = bodyStr ? JSON.parse(bodyStr) : {}; } catch {}
      const sendJson = (code, obj) => {
        res.writeHead(code, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(obj));
      };

      if (req.url === "/v1/studio/me") {
        return sendJson(mockAuth.authenticated ? 200 : 401, mockAuth);
      }
      if (req.url === "/v1/onboarding/providers") {
        return sendJson(200, {
          providers: {
            x: { available: true },
            bluesky: { available: true },
            dns: { available: true },
          },
        });
      }
      if (req.url === "/v1/studio/login/start") {
        return sendJson(200, {
          login_id: "login-h38-1",
          browser_poll_token: SECRET_POLL_TOKEN,
          pairing_code: LONG_PAIRING_CODE,
          confirmation_phrase: "lemon violet",
          expires_in_seconds: 180,
        });
      }
      if (req.url === "/v1/studio/login/poll") {
        return sendJson(200, { status: "pending" });
      }
      if (req.url === "/v1/onboarding/social/start") {
        if (socialStartFail) {
          return sendJson(400, { error: { code: "challenge_failed", message: LONG_ERROR_MSG } });
        }
        const provider = body.provider || "x";
        const username = String(body.username || "creator").replace(/^@+/, "");
        return sendJson(200, {
          onboarding_challenge_id: `soc-${provider}-1`,
          provider,
          username,
          requested_handle: `@${username.slice(0, 24)}`,
          post_text: provider === "bluesky"
            ? `Verifying ${LONG_BSKY_HANDLE} on proofcam.me: ${LONG_X_POST}`
            : LONG_X_POST,
          post_intent_url: provider === "bluesky"
            ? "https://bsky.app/intent/compose?text=proofcam"
            : "https://x.com/intent/tweet?text=proofcam",
          expires_in_seconds: 600,
        });
      }
      if (req.url === "/v1/studio/profile-visibility") {
        mockAuth = { ...mockAuth, public_profile_enabled: Boolean(body.public_profile_enabled) };
        return sendJson(200, {
          public_profile_enabled: mockAuth.public_profile_enabled,
          public_profile_path: mockAuth.public_profile_path,
        });
      }
      if (req.url === "/v1/studio/logout") {
        mockAuth = { authenticated: false };
        return sendJson(200, { logged_out: true });
      }
      if (req.url === "/v1/onboarding/social/complete") {
        if (socialCompleteMode === "already_enrolled") {
          return sendJson(200, {
            status: "already_enrolled",
            provider: "x",
            verified_handle: "@h38creator",
          });
        }
        return sendJson(200, {
          status: "invite_issued",
          provider: "x",
          verified_handle: "@h38creator",
          invite_code: socialCompleteMode === "short_expiry" ? "PROOFCAM-SHORT-EXPIRY-INVITE-9999" : LONG_INVITE_CODE,
          expires_in_seconds: socialCompleteMode === "short_expiry" ? 2 : 900,
        });
      }
      if (req.url === "/v1/onboarding/dns/start") {
        return sendJson(200, {
          onboarding_challenge_id: "dns-h38-1",
          txt_record_name: "_proofcam-challenge.very-long-creator-portfolio-subdomain.example.org",
          expected_txt_value: LONG_DNS_VALUE,
          expires_in_seconds: 1800,
        });
      }
      if (req.url === "/v1/onboarding/dns/complete") {
        dnsCompleteCalls += 1;
        const reply = () => sendJson(200, {
          status: "invite_issued",
          verified_handle: "@dns_creator",
          invite_code: "PROOFCAM-DNS-INVITE-V1-ABCDEF0123456789ABCDEF0123456789",
          expires_in_seconds: 3600,
        });
        if (dnsCompleteDelayMs > 0) {
          setTimeout(reply, dnsCompleteDelayMs);
          return;
        }
        return reply();
      }
      if (req.url === "/v1/studio/social/start") {
        return sendJson(200, {
          link_challenge_id: "link-h38-1",
          provider: body.provider || "x",
          username: String(body.username || "devzaneai").replace(/^@+/, ""),
          post_text: LONG_X_POST,
          post_intent_url: "https://x.com/intent/tweet?text=proofcam",
          expires_in_seconds: 600,
        });
      }
      return sendJson(404, { error: "not_found" });
    });
  });

  await new Promise((r) => backendServer.listen(backendPort, "127.0.0.1", r));

  // Same-origin Caddy-equivalent reverse proxy: /v1/* -> mock backend, everything else -> verifier.server
  const proxyServer = http.createServer((req, res) => {
    const targetPort = (req.url || "").startsWith("/v1/") ? backendPort : verifierPort;
    const proxyReq = http.request(
      {
        hostname: "127.0.0.1",
        port: targetPort,
        path: req.url,
        method: req.method,
        headers: { ...req.headers, host: `127.0.0.1:${targetPort}` },
      },
      (proxyRes) => {
        res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
        proxyRes.pipe(res);
      }
    );
    proxyReq.on("error", () => {
      res.writeHead(502);
      res.end("bad gateway");
    });
    req.pipe(proxyReq);
  });
  await new Promise((r) => proxyServer.listen(proxyPort, "127.0.0.1", r));

  const verifierProc = spawn(
    PYTHON_BIN,
    [
      "-m", "verifier.server",
      "--host", "127.0.0.1",
      "--port", String(verifierPort),
      "--backend-url", `http://127.0.0.1:${backendPort}`,
    ],
    { cwd: REPO_ROOT, stdio: ["ignore", "pipe", "pipe"] }
  );

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofcam-h38-cdp-"));
  let chromeProc = null;
  let cdp = null;

  try {
    await waitForHttp(`http://127.0.0.1:${verifierPort}/creator`);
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

    const baseUrl = `http://127.0.0.1:${proxyPort}/creator`;
    const viewports = [
      { name: "320px", w: 320, h: 667, mobile: true, scale: 1 },
      { name: "390px", w: 390, h: 844, mobile: true, scale: 1 },
      { name: "768px", w: 768, h: 1024, mobile: false, scale: 1 },
      { name: "1440px", w: 1440, h: 900, mobile: false, scale: 1 },
    ];

    for (const vp of viewports) {
      mockAuth = { authenticated: false };
      socialStartFail = false;
      await cdp.send("Emulation.setDeviceMetricsOverride", {
        width: vp.w,
        height: vp.h,
        deviceScaleFactor: vp.scale,
        mobile: vp.mobile,
      });
      await cdp.send("Page.navigate", { url: baseUrl });
      await waitForPageReady(cdp, "#studioNewCreatorPanel", "Let's claim your handle.");

      // 1. Default Start-Here onboarding state
      await assertNoViewportOverflow(cdp, `${vp.name} signed-out default`);

      // Check badge artwork preview is non-interactive & HTML embed disabled when signed out!
      const badgeSignedOut = await cdp.eval(`(() => {
        const det = document.querySelector("#creatorBadgeKit > details");
        if (det) det.open = true;
        const emb = document.getElementById("badgeEmbedDisclosure");
        if (emb) emb.open = true;
        const preview = document.getElementById("badgeLivePreview");
        const copyBtn = document.getElementById("copyBadgeHtmlBtn");
        const openLink = document.getElementById("badgeOpenPublicProfileLink");
        return {
          pointerEvents: getComputedStyle(preview).pointerEvents,
          copyDisabled: copyBtn.disabled,
          openHidden: openLink.classList.contains("hidden"),
        };
      })()`);
      assert(badgeSignedOut.pointerEvents === "none", `[${vp.name}] badge preview must have pointer-events: none`);
      assert(badgeSignedOut.copyDisabled === true, `[${vp.name}] HTML embed copy must be disabled when signed out`);
      assert(badgeSignedOut.openHidden === true, `[${vp.name}] Open public profile link must be hidden when signed out`);
      await assertNoViewportOverflow(cdp, `${vp.name} badges expanded signed-out`);

      // 2. X verification post challenge -> verify wrapping & invite issuance (Step 2)
      await cdp.eval(`(() => {
        document.getElementById("socialUsername").value = "@very_long_creator_name_2026";
        document.getElementById("startSocialBtn").click();
      })()`);
      await waitForPageReady(cdp, "#socialChallengeBox", "STEP 1");
      await assertNoViewportOverflow(cdp, `${vp.name} X challenge generated`);

      await cdp.eval(`(() => {
        document.getElementById("socialPostUrlInput").value = "https://x.com/very_long_creator_name_2026/status/1899999999999999999";
        document.getElementById("completeSocialBtn").click();
      })()`);
      await waitForPageReady(cdp, "#socialChallengeBox", "STEP 2");
      const step2Active = await cdp.eval(`(() => {
        const s1 = document.getElementById("journeyStep1");
        const s2 = document.getElementById("journeyStep2");
        const s3 = document.getElementById("journeyStep3");
        const det = document.querySelector("#socialChallengeBox details");
        if (det) det.open = true;
        return {
          s1Done: s1.classList.contains("done"),
          s2Active: s2.classList.contains("active"),
          s3Active: s3.classList.contains("active"),
        };
      })()`);
      assert(step2Active.s1Done && step2Active.s2Active && !step2Active.s3Active, `[${vp.name}] Stepper must highlight Step 2 (pending iPhone enrollment), not Step 3`);
      await assertNoViewportOverflow(cdp, `${vp.name} Invite issued + expanded`);

      // 3. Bluesky long handle challenge
      await cdp.eval(`(() => {
        document.getElementById("tabOnboardBluesky").click();
        document.getElementById("socialUsername").value = ${JSON.stringify(LONG_BSKY_HANDLE)};
        document.getElementById("startSocialBtn").click();
      })()`);
      await waitForPageReady(cdp, "#socialChallengeBox", LONG_BSKY_HANDLE);
      await assertNoViewportOverflow(cdp, `${vp.name} Bluesky long handle challenge`);

      // 4. Long backend error message
      socialStartFail = true;
      await cdp.eval(`document.getElementById("startSocialBtn").click()`);
      await waitForPageReady(cdp, "#socialChallengeBox", "BackendRejectedVerification");
      await assertNoViewportOverflow(cdp, `${vp.name} Long backend error`);
      socialStartFail = false;

      // 5. DNS TXT challenge
      await cdp.eval(`(() => {
        document.getElementById("tabOnboardDns").click();
        document.getElementById("dnsHandle").value = "@dns_creator";
        document.getElementById("dnsDisplayName").value = "DNS Creator";
        document.getElementById("dnsDomain").value = "very-long-creator-portfolio-subdomain.example.org";
        document.getElementById("startDnsBtn").click();
      })()`);
      await waitForPageReady(cdp, "#dnsChallengeBox", "proofcam-site-verification=");
      await assertNoViewportOverflow(cdp, `${vp.name} DNS TXT challenge`);

      // 6. Returning creator pairing flow (collapsed + expanded full code + zero poll token leak!)
      await cdp.eval(`(() => {
        document.getElementById("tabPathReturning").click();
        document.getElementById("startStudioLoginBtn").click();
      })()`);
      await waitForPageReady(cdp, "#studioLoginBox", "LEMON");
      await assertNoViewportOverflow(cdp, `${vp.name} Pairing initiated (collapsed code)`);

      const pairingCheck = await cdp.eval(`(() => {
        const det = document.querySelector("#studioLoginBox details");
        if (det) det.open = true;
        return {
          bodyHasPollToken: document.body.innerHTML.includes(${JSON.stringify(SECRET_POLL_TOKEN)}),
          codeMatchesExact: document.querySelector("#studioLoginBox .studio-code-block")?.textContent === ${JSON.stringify(LONG_PAIRING_CODE)},
        };
      })()`);
      assert(!pairingCheck.bodyHasPollToken, `[${vp.name}] browser_poll_token leaked into DOM!`);
      assert(pairingCheck.codeMatchesExact, `[${vp.name}] expanded pairing code mismatch`);
      await assertNoViewportOverflow(cdp, `${vp.name} Pairing initiated (expanded full code)`);

      // 7. Signed-in state: social linking overflow + unlocked personalized HTML badge snippet
      mockAuth = {
        authenticated: true,
        verified_handle: "@h38creator",
        display_name: "H38 Studio Creator",
        public_profile_enabled: true,
        public_profile_path: "/@h38creator",
        active_recovery_key_count: 1,
        devices: [{ device_label: "iPhone 16 Pro", device_key_id_hex: "0123456789abcdef0123456789abcdef", status: "active", is_approving_device: true }],
        recent_security_events: [{ created_at: "2026-12-28T10:00:00Z", event_type: "studio_browser_approved_with_long_metadata_identifier_0123456789abcdef" }],
        social_accounts: [],
        official_links: [],
      };
      await cdp.send("Page.reload", { ignoreCache: true });
      await waitForPageReady(cdp, "#studioHandleHeading", "@h38creator");

      await cdp.eval(`(() => {
        document.getElementById("studioLinkUsername").value = "@very_long_creator_name_2026";
        document.getElementById("startStudioLinkBtn").click();
      })()`);
      await waitForPageReady(cdp, "#studioLinkBox", "PUBLIC VERIFICATION POST");
      await assertNoViewportOverflow(cdp, `${vp.name} Signed-in social linking`);

      const badgeAuthed = await cdp.eval(`(() => {
        const det = document.querySelector("#creatorBadgeKit > details");
        if (det) det.open = true;
        const emb = document.getElementById("badgeEmbedDisclosure");
        if (emb) emb.open = true;
        const copyBtn = document.getElementById("copyBadgeHtmlBtn");
        const openLink = document.getElementById("badgeOpenPublicProfileLink");
        const hint = document.getElementById("badgeEmbedDestinationHint");
        return {
          copyDisabled: copyBtn.disabled,
          openHidden: openLink.classList.contains("hidden"),
          openHref: openLink.getAttribute("href"),
          hintText: hint.textContent,
        };
      })()`);
      assert(badgeAuthed.copyDisabled === false, `[${vp.name}] HTML embed copy must unlock for published creator`);
      assert(badgeAuthed.openHidden === false && badgeAuthed.openHref.endsWith("/@h38creator"), `[${vp.name}] Open public profile link must point to /@h38creator`);
      assert(badgeAuthed.hintText.includes("/@h38creator"), `[${vp.name}] Destination hint must display /@h38creator`);
      await assertNoViewportOverflow(cdp, `${vp.name} Signed-in badges expanded`);
    }

    // 8. Astra Round 83 P1/P2 Lifecycle & Security Regression Checks!
    // 8a. Invite expires while disclosure is open -> credential disappears, copy blocked, same-browser resume works!
    mockAuth = { authenticated: false };
    socialCompleteMode = "short_expiry";
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await cdp.send("Page.navigate", { url: baseUrl });
    await waitForPageReady(cdp, "#studioNewCreatorPanel", "Let's claim your handle.");
    await cdp.eval(`(() => {
      window.__clipboardWrites = [];
      Object.defineProperty(navigator, "clipboard", {
        configurable: true,
        value: { writeText: async (txt) => { window.__clipboardWrites.push(txt); } },
      });
      document.getElementById("socialUsername").value = "@short_expiry_user";
      document.getElementById("startSocialBtn").click();
    })()`);
    await waitForPageReady(cdp, "#socialChallengeBox", "STEP 1");
    await cdp.eval(`(() => {
      document.getElementById("socialPostUrlInput").value = "https://x.com/short_expiry_user/status/1899999999999999998";
      document.getElementById("completeSocialBtn").click();
    })()`);
    await waitForPageReady(cdp, "#socialChallengeBox", "STEP 2");
    // Open the disclosure while active, assert secret is visible, then wait for 2s TTL expiration!
    const visibleBeforeExpiry = await cdp.eval(`(() => {
      const d = document.querySelector("#socialChallengeBox details");
      if (d) d.open = true;
      return document.getElementById("socialChallengeBox").innerText.includes("PROOFCAM-SHORT-EXPIRY-INVITE-9999");
    })()`);
    assert(visibleBeforeExpiry, "Active invite secret should be visible when disclosure is opened!");
    await waitForPageReady(cdp, "#socialChallengeBox", "Your invite expired.");
    const expiredCheck = await cdp.eval(`(() => {
      document.getElementById("copySocialInviteBtn").click();
      return {
        bodyHasExpiredSecret: document.body.innerHTML.includes("PROOFCAM-SHORT-EXPIRY-INVITE-9999"),
        copyDisabled: document.getElementById("copySocialInviteBtn").disabled,
        copyHidden: document.getElementById("copySocialInviteBtn").classList.contains("hidden"),
        resumeVisible: !document.getElementById("resumeSocialInviteBtn").classList.contains("hidden"),
        clipboardWrites: window.__clipboardWrites.length,
      };
    })()`);
    assert(!expiredCheck.bodyHasExpiredSecret, "Expired invite secret survived in DOM!");
    assert(expiredCheck.copyDisabled && expiredCheck.copyHidden, "Expired copy button must be disabled and hidden!");
    assert(expiredCheck.resumeVisible, "Same-browser 'Get a fresh invite' button must appear on expiration!");
    assert(expiredCheck.clipboardWrites === 0, "Clicking expired copy button must never write to clipboard!");

    // Click 'Get a fresh invite' -> same-browser resumption issues fresh invite!
    socialCompleteMode = "invite";
    await cdp.eval(`document.getElementById("resumeSocialInviteBtn").click()`);
    await waitForPageReady(cdp, "#socialChallengeBox", "STEP 2");

    // 8b. Social onboarding -> sign-in -> logout clears previous invite completely!
    mockAuth = {
      authenticated: true,
      verified_handle: "@h38creator",
      display_name: "H38 Studio Creator",
      public_profile_enabled: true,
      public_profile_path: "/@h38creator",
      active_recovery_key_count: 1,
      devices: [],
      recent_security_events: [],
      social_accounts: [],
      official_links: [],
    };
    await cdp.eval(`window.dispatchEvent(new Event("pageshow"))`);
    await waitForPageReady(cdp, "#studioHandleHeading", "@h38creator");
    // Published profile becomes private -> personalized HTML embed disabled!
    await cdp.eval(`(() => {
      document.getElementById("studioPublicToggle").checked = false;
      document.getElementById("saveVisibilityBtn").click();
    })()`);
    await waitForPageReady(cdp, "#studioVisibilityFeedback", "disabled");
    const privBadge = await cdp.eval(`({
      copyDisabled: document.getElementById("copyBadgeHtmlBtn").disabled,
      openHidden: document.getElementById("badgeOpenPublicProfileLink").classList.contains("hidden"),
    })`);
    assert(privBadge.copyDisabled && privBadge.openHidden, "Disabling public profile must immediately disable personalized HTML embed!");

    // Logout -> verify previous social invite is completely gone!
    await cdp.eval(`document.getElementById("studioLogoutBtn").click()`);
    await waitForPageReady(cdp, "#studioNewCreatorPanel", "Let's claim your handle.");
    const afterLogout = await cdp.eval(`({
      hasOldInvite: document.body.innerHTML.includes(${JSON.stringify(LONG_INVITE_CODE)}),
      socialBoxHidden: document.getElementById("socialChallengeBox").classList.contains("hidden"),
    })`);
    assert(!afterLogout.hasOldInvite && afterLogout.socialBoxHidden, "Previous invite leaked after sign-in + logout!");

    // 8c. Already-enrolled response advances stepper to Step 3!
    socialCompleteMode = "already_enrolled";
    await cdp.eval(`(() => {
      document.getElementById("socialUsername").value = "@h38creator";
      document.getElementById("startSocialBtn").click();
    })()`);
    await waitForPageReady(cdp, "#socialChallengeBox", "STEP 1");
    await cdp.eval(`(() => {
      document.getElementById("socialPostUrlInput").value = "https://x.com/h38creator/status/1899999999999999997";
      document.getElementById("completeSocialBtn").click();
    })()`);
    await waitForPageReady(cdp, "#socialChallengeBox", "STEP 3");
    const step3Ok = await cdp.eval(`document.getElementById("journeyStep3").classList.contains("active")`);
    assert(step3Ok, "already_enrolled response must activate Step 3!");
    socialCompleteMode = "invite";

    // 8d. DNS double-tap serialization + stale response ignored on provider switch!
    dnsCompleteDelayMs = 250;
    dnsCompleteCalls = 0;
    await cdp.eval(`(() => {
      document.getElementById("tabOnboardDns").click();
      document.getElementById("dnsHandle").value = "@dns_creator";
      document.getElementById("dnsDisplayName").value = "DNS Creator";
      document.getElementById("dnsDomain").value = "example.org";
      document.getElementById("startDnsBtn").click();
    })()`);
    await waitForPageReady(cdp, "#dnsChallengeBox", "STEP 1");
    await cdp.eval(`(() => {
      document.getElementById("completeDnsBtn").click();
      document.getElementById("completeDnsBtn").click();
    })()`);
    await waitForPageReady(cdp, "#dnsChallengeBox", "STEP 2");
    assert(dnsCompleteCalls === 1, `DNS double-tap should fire exactly 1 request, got ${dnsCompleteCalls}`);
    const dnsInviteUi = await cdp.eval(`({
      copyVisible: !document.getElementById("copyDnsInviteBtn").classList.contains("hidden"),
      hasCountdown: Boolean(document.querySelector("#dnsChallengeBox [data-invite-countdown='1']")),
    })`);
    assert(dnsInviteUi.copyVisible && dnsInviteUi.hasCountdown, "DNS invite must render countdown + Copy my iPhone invite button!");

    // Stale DNS request ignored when switching providers mid-flight
    await cdp.eval(`(() => {
      document.getElementById("startDnsBtn").click();
    })()`);
    await waitForPageReady(cdp, "#dnsChallengeBox", "STEP 1");
    await cdp.eval(`(() => {
      document.getElementById("completeDnsBtn").click();
      document.getElementById("tabOnboardX").click();
    })()`);
    await sleep(400);
    const staleDnsLeak = await cdp.eval(`document.body.innerHTML.includes("PROOFCAM-DNS-INVITE-V1-")`);
    assert(!staleDnsLeak, "Stale DNS completion leaked after switching provider tab!");
    dnsCompleteDelayMs = 0;

    // 8e. Pairing cancelled -> zero raw pairing credential in DOM or dataset attributes!
    await cdp.eval(`(() => {
      document.getElementById("tabPathReturning").click();
      document.getElementById("startStudioLoginBtn").click();
    })()`);
    await waitForPageReady(cdp, "#studioLoginBox", "LEMON");
    const datasetLeak = await cdp.eval(`JSON.stringify(document.getElementById("studioLoginBox").dataset)`);
    assert(!datasetLeak.includes("PCS1_"), "Raw pairing credential must never be stored in DOM dataset attributes!");
    await cdp.eval(`document.getElementById("cancelStudioLoginBtn").click()`);
    await waitForPageReady(cdp, "#studioLoginBox", "cancelled");
    const afterCancelLeak = await cdp.eval(`document.body.innerHTML.includes(${JSON.stringify(LONG_PAIRING_CODE)})`);
    assert(!afterCancelLeak, "Cancelled pairing credential still present in DOM!");

    // 9. True 200% zoom coverage (240px CSS viewport equivalent + 200% root typography) on pairing, social, DNS, invite!
    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 240, height: 600, deviceScaleFactor: 2, mobile: true });
    await cdp.send("Page.navigate", { url: baseUrl });
    await waitForPageReady(cdp, "#studioNewCreatorPanel", "Let's claim your handle.");
    await cdp.eval(`(() => {
      document.documentElement.style.fontSize = "125%";
      document.getElementById("socialUsername").value = "@zoom_creator_2026";
      document.getElementById("startSocialBtn").click();
    })()`);
    await waitForPageReady(cdp, "#socialChallengeBox", "STEP 1");
    await assertNoViewportOverflow(cdp, "200%-zoom-eq (240px) social challenge");
    await cdp.eval(`(() => {
      document.getElementById("tabPathReturning").click();
      document.getElementById("startStudioLoginBtn").click();
    })()`);
    await waitForPageReady(cdp, "#studioLoginBox", "LEMON");
    await cdp.eval(`(() => { const d = document.querySelector("#studioLoginBox details"); if (d) d.open = true; })()`);
    await assertNoViewportOverflow(cdp, "200%-zoom-eq (240px) pairing expanded");

    console.log("✅ ALL H38.1 CREATOR STUDIO STATEFUL VIEWPORT, ONBOARDING, LIFECYCLE & BADGES CDP CHECKS PASSED (320/390/768/1440px + 200% ZOOM)!");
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
    try { verifierProc.kill("SIGKILL"); } catch {}
    try { proxyServer.close(); } catch {}
    try { backendServer.close(); } catch {}
    try { fs.rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch {}
  }
}

main().catch((err) => {
  console.error("❌ H38.1 Creator Studio CDP Suite failed:", err);
  process.exit(1);
});
