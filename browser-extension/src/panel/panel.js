/**
 * ProofCam Browser Extension — Side Panel Controller (`panel/panel.js` — H90.1 / H90.2 / H90.3).
 *
 * Security & Honesty Invariants:
 * - Zero `innerHTML` anywhere (100% DOM `createElement` / `textContent` against XSS).
 * - Consumes canonical bundled Layer 1 SDK (`../vendor/sdk/index.mjs`) and shared presentation adapter
 *   (`presentProofCamVerdict`) directly — NEVER re-implements authorization or attribution gating!
 * - Zero photo/video bytes or page/image URLs are ever sent to ProofCam servers.
 * - Strict anti-downgrade: corrupted embedded Passports NEVER fall back to online lookup.
 * - Embedded Passport previews render strictly from verified `res.registeredMediaBytes`.
 * - Monotonic run IDs + AbortController prevent stale results across rapid clicks or tab changes.
 */

import {
  EmbeddedPassportError,
  MAX_EMBEDDED_PHOTO_FILE_BYTES,
  MAX_EMBEDDED_VIDEO_FILE_BYTES,
  MAX_PHOTO_BYTES,
  MAX_PHOTO_DIMENSION,
  MAX_PHOTO_PIXELS,
  MAX_VIDEO_BYTES,
  ProofCamL1Client,
  extractEmbeddedPassport,
  presentProofCamVerdict,
} from "../vendor/sdk/index.mjs";
import {
  PROOFCAM_MP4_UUID_BYTES,
  PROOFCAM_PASSPORT_MAGIC,
} from "../vendor/verifier/embedded_passport.js";
import { streamAnalyzeVideoFile } from "../vendor/verifier/video_verify.js";
import {
  API_ORIGIN,
  DEPLOYMENT_POLICY,
  EXTENSION_ENV,
  EXTENSION_VERSION,
  HISTORICAL_BETA_KEYS,
  HISTORICAL_BETA_POLICY,
  PINNED_SERVICE_KEYS,
  PUBLIC_WEB_ORIGIN,
} from "../vendor/trust-config.mjs";
import {
  assertSafePhotoBytes,
  decodeInlineImageBytes,
  fetchRemoteImageBounded,
  sniffMediaHeader,
  validateImageSourceUrl,
} from "../acquisition.js";

const extApi = typeof browser !== "undefined" ? browser : typeof chrome !== "undefined" ? chrome : null;
const $ = (id) => document.getElementById(id);

const HANDLE_BODY_RE = /^[A-Za-z0-9._-]{2,32}$/;
const X_USERNAME_RE = /^[A-Za-z0-9_]{1,15}$/;
const BSKY_USERNAME_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

const LOCAL_ONLY_STORAGE_KEY = "proofcam_ext_local_only_v1";
const DERIVATIVE_VIDEO_VERDICTS = new Set([
  "blue_strong_video_match",
  "blue_partial_video_match",
  "blue_ambiguous_video_match",
  "amber_video_visual_differences",
]);

let activeMode = "verify";
let localOnlyMode = false;
try {
  localOnlyMode = localStorage.getItem(LOCAL_ONLY_STORAGE_KEY) === "1";
} catch {}
let expectedHandle = null;
let activeVerifyRunId = 0;
let activeVerifyAbort = null;
let activeProofileRunId = 0;
let activeProofileAbort = null;
let currentPreviewUrl = null;
const seenJobIds = new Set();
let pendingPermissionSource = null;
let activeWindowId = -1;

// Per-operation network telemetry (proves zero media uploads!)
function createOperationTelemetry() {
  const stats = { receiptLookups: 0, completed: 0, failed: 0, canceled: 0 };
  const fetchImpl = async (input, init = {}) => {
    stats.receiptLookups += 1;
    try {
      const res = await globalThis.fetch(input, init);
      stats.completed += 1;
      return res;
    } catch (err) {
      if (err?.name === "AbortError") stats.canceled += 1;
      else stats.failed += 1;
      throw err;
    }
  };
  return { stats, fetchImpl };
}

function createL1Client(fetchImpl = globalThis.fetch) {
  return new ProofCamL1Client({
    environment: EXTENSION_ENV,
    baseUrl: API_ORIGIN,
    primaryRoute: "/api/receipts/",
    trustRegistry: PINNED_SERVICE_KEYS,
    historicalRegistry: HISTORICAL_BETA_KEYS,
    historicalPolicy: HISTORICAL_BETA_POLICY,
    policy: DEPLOYMENT_POLICY,
    fetchImpl,
  });
}

function sanitizeText(raw, maxLen = 120) {
  return String(raw || "")
    .replace(/[\u0000-\u001F\u007F-\u009F\u00AD\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/g, "")
    .trim()
    .slice(0, maxLen);
}

function normalizeHandle(raw) {
  const clean = sanitizeText(raw, 40).replace(/^@+/, "");
  if (!clean || clean === "." || clean === ".." || clean.includes("..") || !HANDLE_BODY_RE.test(clean)) {
    return null;
  }
  return `@${clean}`;
}

function bytesContainPattern(haystack, needle) {
  if (!haystack || haystack.length < needle.length) return false;
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    if (haystack[i] !== needle[0]) continue;
    for (let j = 1; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

function makeAvatarInitials(handleOrName) {
  const clean = sanitizeText(handleOrName, 32).replace(/^@+/, "");
  const parts = clean.split(/[._\-\s]+/).filter(Boolean);
  if (parts.length >= 2) {
    const a = [...parts[0]][0] || "";
    const b = [...parts[1]][0] || "";
    return (a + b).toUpperCase() || "PC";
  }
  return ([...clean].slice(0, 2).join("") || "PC").toUpperCase();
}

function buildPublicProfileUrl(handle) {
  const bare = String(handle || "").replace(/^@+/, "");
  return `${PUBLIC_WEB_ORIGIN}/@${encodeURIComponent(bare)}`;
}

function validateConfirmedSocial(account) {
  if (!account || typeof account !== "object") return null;
  const prov = String(account.provider || "").toLowerCase();
  const handle = sanitizeText(account.handle || account.username || "", 80).replace(/^@+/, "");
  if (prov === "x" || prov === "twitter") {
    if (!X_USERNAME_RE.test(handle)) return null;
    return { kind: "social", label: `✓ X · @${handle}`, url: `https://x.com/${handle}` };
  }
  if (prov === "bluesky" || prov === "bsky") {
    if (!BSKY_USERNAME_RE.test(handle)) return null;
    return { kind: "social", label: `✓ Bluesky · @${handle}`, url: `https://bsky.app/profile/${handle}` };
  }
  if (prov === "dns" || prov === "domain" || prov === "website") {
    const dom = handle.toLowerCase();
    if (!DOMAIN_RE.test(dom)) return null;
    return { kind: "domain", label: `✓ ${dom}`, url: `https://${dom}` };
  }
  return null;
}

function revokePreview() {
  const vid = $("previewVideo");
  try {
    vid.pause();
    vid.removeAttribute("src");
    vid.load();
  } catch {}
  vid.classList.add("hidden");
  const img = $("previewImg");
  img.removeAttribute("src");
  img.classList.add("hidden");
  $("previewCard").classList.add("hidden");
  if (currentPreviewUrl) {
    URL.revokeObjectURL(currentPreviewUrl);
    currentPreviewUrl = null;
  }
}

function setMode(mode) {
  if (mode !== "verify" && mode !== "proofile") return;
  if (activeMode === "verify" && mode !== "verify") {
    try { $("previewVideo").pause(); } catch {}
  }
  activeMode = mode;
  for (const btn of document.querySelectorAll(".pc-tab")) {
    const on = btn.dataset.mode === mode;
    btn.classList.toggle("active", on);
    btn.setAttribute("aria-selected", on ? "true" : "false");
  }
  $("panelVerify").classList.toggle("hidden", mode !== "verify");
  $("panelProofile").classList.toggle("hidden", mode !== "proofile");
}

function setExpectedHandle(raw) {
  const norm = raw ? normalizeHandle(raw) : null;
  expectedHandle = norm;
  if (!norm) {
    $("expectedBar").classList.add("hidden");
    $("expectedText").textContent = "";
    return;
  }
  $("expectedText").textContent = `Checking media expected from ${norm}`;
  $("expectedBar").classList.remove("hidden");
}

function showVerifyScreen(screen) {
  $("verifyIdleCard").classList.toggle("hidden", screen !== "idle");
  $("verifyCheckingCard").classList.toggle("hidden", screen !== "checking");
  $("permissionCard").classList.toggle("hidden", screen !== "permission");
  $("verifyResultWrap").classList.toggle("hidden", screen !== "result");
}

function resetVerifyView({ clearExpected = false } = {}) {
  ++activeVerifyRunId;
  if (activeVerifyAbort) {
    activeVerifyAbort.abort();
    activeVerifyAbort = null;
  }
  pendingPermissionSource = null;
  revokePreview();
  $("mediaInput").value = "";
  $("mismatchAlert").classList.add("hidden");
  $("mismatchAlert").textContent = "";
  $("disclosuresWrap").classList.add("hidden");
  $("disclosuresWrap").replaceChildren();
  $("creatorCard").classList.add("hidden");
  $("evidenceDetails").open = false;
  $("techDetails").open = false;
  if (clearExpected) setExpectedHandle(null);
  showVerifyScreen("idle");
}

// Dynamic progress checklist (strictly displays only executed steps!)
class StepTracker {
  constructor(listEl) {
    this.listEl = listEl;
    this.steps = [];
    this.listEl.replaceChildren();
  }
  start(label) {
    for (const s of this.steps) {
      if (s.state === "active") s.state = "done";
    }
    this.steps.push({ label, state: "active" });
    this._render();
  }
  completeAll() {
    for (const s of this.steps) s.state = "done";
    this._render();
  }
  _render() {
    this.listEl.replaceChildren();
    for (const s of this.steps) {
      const li = document.createElement("li");
      li.className = `pc-step-item ${s.state}`;
      const glyph = document.createElement("span");
      glyph.className = "pc-step-glyph";
      glyph.textContent = s.state === "done" ? "✓" : "●";
      const txt = document.createElement("span");
      txt.textContent = s.label;
      li.append(glyph, txt);
      this.listEl.appendChild(li);
    }
  }
}

async function decodeImageBytesBounded(bytes, mime, signal) {
  const blobUrl = URL.createObjectURL(new Blob([bytes], { type: mime || "image/jpeg" }));
  const canvas = document.createElement("canvas");
  try {
    const img = new Image();
    await new Promise((resolve, reject) => {
      const onAbort = () => {
        img.onload = null;
        img.onerror = null;
        img.src = "";
        reject(new DOMException("Aborted", "AbortError"));
      };
      if (signal?.aborted) {
        onAbort();
        return;
      }
      signal?.addEventListener("abort", onAbort, { once: true });
      img.onload = () => {
        signal?.removeEventListener("abort", onAbort);
        resolve();
      };
      img.onerror = () => {
        signal?.removeEventListener("abort", onAbort);
        reject(new Error("Could not decode image file. Choose a valid JPEG, PNG, or WebP photo."));
      };
      img.src = blobUrl;
    });
    signal?.throwIfAborted?.();
    const natW = img.naturalWidth;
    const natH = img.naturalHeight;
    if (!Number.isFinite(natW) || !Number.isFinite(natH) || natW < 32 || natH < 32) {
      throw new Error("Image is too small to contain ProofCam provenance evidence.");
    }
    let w = natW;
    let h = natH;
    const maxEdge = Math.max(w, h);
    if (maxEdge > MAX_PHOTO_DIMENSION) {
      const s = MAX_PHOTO_DIMENSION / maxEdge;
      w = Math.max(32, Math.round(w * s));
      h = Math.max(32, Math.round(h * s));
    }
    if (w * h > MAX_PHOTO_PIXELS) {
      const s = Math.sqrt(MAX_PHOTO_PIXELS / (w * h));
      w = Math.max(32, Math.round(w * s));
      h = Math.max(32, Math.round(h * s));
    }
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) throw new Error("Browser could not allocate image decoding surface.");
    ctx.drawImage(img, 0, 0, w, h);
    const rgba = ctx.getImageData(0, 0, w, h).data;
    return { rgba, width: w, height: h };
  } finally {
    canvas.width = 0;
    canvas.height = 0;
    URL.revokeObjectURL(blobUrl);
  }
}

function appendKv(dl, key, val, { mono = false } = {}) {
  const dt = document.createElement("dt");
  dt.textContent = key;
  const dd = document.createElement("dd");
  dd.textContent = String(val);
  if (mono) dd.className = "mono";
  dl.append(dt, dd);
}

function renderSocialBadges(accounts, socialWrap, socialList, domainWrap, domainList) {
  socialList.replaceChildren();
  domainList.replaceChildren();
  let socialCount = 0;
  let domainCount = 0;
  const seen = new Set();
  for (const acc of Array.isArray(accounts) ? accounts : []) {
    const clean = validateConfirmedSocial(acc);
    if (!clean || seen.has(clean.url)) continue;
    seen.add(clean.url);
    const a = document.createElement("a");
    a.className = clean.kind === "domain" ? "pc-social-badge domain" : "pc-social-badge";
    a.href = clean.url;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.textContent = clean.label;
    if (clean.kind === "domain") {
      domainList.appendChild(a);
      domainCount++;
    } else {
      socialList.appendChild(a);
      socialCount++;
    }
  }
  socialWrap.classList.toggle("hidden", socialCount === 0);
  domainWrap.classList.toggle("hidden", domainCount === 0);
  return socialCount + domainCount;
}

function renderVerificationResult(res, { previewBytes, previewMime, mediaKind, telemetry }) {
  const pres = presentProofCamVerdict(res);

  // 1. Verdict banner
  const banner = $("verdictBanner");
  banner.className = `pc-card pc-verdict-banner tone-${pres.tone}`;
  $("verdictIcon").textContent = pres.icon;
  $("verdictTitle").textContent = pres.title;
  $("verdictDesc").textContent = pres.desc;

  // 2. Expected handle mismatch check
  const creatorHandle = pres.showCreator && pres.creator?.handle ? normalizeHandle(pres.creator.handle) : null;
  if (expectedHandle && pres.showCreator && creatorHandle && creatorHandle.toLowerCase() !== expectedHandle.toLowerCase()) {
    $("mismatchAlert").textContent = `Account mismatch: expected ${expectedHandle}, but this media was signed by ${creatorHandle}.`;
    $("mismatchAlert").classList.remove("hidden");
  } else {
    $("mismatchAlert").classList.add("hidden");
    $("mismatchAlert").textContent = "";
  }

  // 3. Disclosures (Historical Beta, Dev Fixture, derivative video audio note)
  const discWrap = $("disclosuresWrap");
  discWrap.replaceChildren();
  const discItems = [...(pres.disclosures || [])];
  if (mediaKind === "video" && DERIVATIVE_VIDEO_VERDICTS.has(res?.verdict)) {
    discItems.push({
      tone: "info",
      text: "Derivative video check inspects sampled visual frames only; exact audio integrity requires the original file.",
    });
  }
  for (const d of discItems) {
    const div = document.createElement("div");
    div.className = `pc-disclosure-pill tone-${d.tone || "info"}`;
    div.textContent = d.text;
    discWrap.appendChild(div);
  }
  discWrap.classList.toggle("hidden", discItems.length === 0);

  // 4. Creator identity card ABOVE media preview (strictly gated by pres.showCreator!)
  if (pres.showCreator && creatorHandle) {
    const cleanDisplayName = sanitizeText(pres.creator?.displayName || "", 80);
    $("creatorAvatar").textContent = makeAvatarInitials(cleanDisplayName || creatorHandle);
    $("creatorHandle").textContent = creatorHandle;
    $("creatorName").textContent = cleanDisplayName;
    $("creatorName").classList.toggle("hidden", !cleanDisplayName);
    const verifiedAccounts =
      pres.creator?.verifiedSocialAccounts ||
      pres.creator?.confirmedSocialAccounts ||
      pres.creator?.socialAccounts ||
      [];
    renderSocialBadges(
      verifiedAccounts,
      $("creatorSocialWrap"),
      $("creatorSocialList"),
      $("creatorDomainWrap"),
      $("creatorDomainList")
    );
    $("creatorProofileLink").href = buildPublicProfileUrl(creatorHandle);
    $("creatorCard").classList.remove("hidden");
  } else {
    $("creatorCard").classList.add("hidden");
  }

  // 5. Media preview (for embedded Passports, STRICTLY render verified res.registeredMediaBytes!)
  revokePreview();
  const safePreviewBytes =
    res?.evidenceSource === "embedded_passport"
      ? res?.registeredMediaBytes instanceof Uint8Array
        ? res.registeredMediaBytes
        : null
      : previewBytes;

  if (safePreviewBytes && safePreviewBytes.length > 0) {
    currentPreviewUrl = URL.createObjectURL(new Blob([safePreviewBytes], { type: previewMime || "image/jpeg" }));
    if (mediaKind === "video") {
      $("previewVideo").src = currentPreviewUrl;
      $("previewVideo").classList.remove("hidden");
    } else {
      $("previewImg").src = currentPreviewUrl;
      $("previewImg").classList.remove("hidden");
    }
    $("previewCard").classList.remove("hidden");
  }

  // 6. Capture evidence drawer
  const ev = $("evidenceList");
  ev.replaceChildren();
  appendKv(ev, "Media integrity", pres.title);
  if (pres.deviceTrustLabel) appendKv(ev, "Device status", pres.deviceTrustLabel);
  if (pres.physical?.label) appendKv(ev, "Depth evidence", pres.physical.label);
  const hasTransparency = Boolean(
    res?.transparency?.verified ||
    typeof res?.transparency?.merkleRootHex === "string" ||
    res?.findings?.transparency === "verified" ||
    res?.findings?.transparency === "included"
  );
  appendKv(ev, "Transparency", hasTransparency ? "Checkpoint included" : "Unavailable");
  if (pres.timestampLabel) appendKv(ev, "Bitcoin timestamp", pres.timestampLabel);
  appendKv(ev, "Verification", res?.evidenceSource === "embedded_passport" ? "Offline (proof inside file)" : pres.sourceLabel);

  // 7. Technical details drawer
  const tech = $("techList");
  tech.replaceChildren();
  appendKv(tech, "Verdict code", res?.verdict || "unknown", { mono: true });
  appendKv(tech, "Trust domain", res?.verificationDomain?.kind || EXTENSION_ENV, { mono: true });
  if (res?.lookupIdHex) appendKv(tech, "Lookup ID", `${res.lookupIdHex.slice(0, 12)}…`, { mono: true });
  if (res?.transparency?.logId) appendKv(tech, "Log ID", res.transparency.logId, { mono: true });
  appendKv(tech, "Media uploaded", "0 bytes (local only)", { mono: true });
  appendKv(tech, "Record lookups", String(telemetry?.receiptLookups ?? 0), { mono: true });
  appendKv(tech, "Extension", `ProofCam v${EXTENSION_VERSION}`, { mono: true });

  showVerifyScreen("result");
}

function showPermissionFallback({ title, message, hostname = null, originPattern = null, sourceUrl = null }) {
  pendingPermissionSource = hostname && originPattern && sourceUrl ? { hostname, originPattern, sourceUrl } : null;
  $("permTitle").textContent = title || "Permission may be needed";
  $("permMessage").textContent = message || "Your browser couldn't read this image directly.";
  if (hostname && originPattern) {
    $("permHostRow").textContent = hostname;
    $("permHostRow").classList.remove("hidden");
    $("grantHostBtn").textContent = `Allow ${hostname}`;
    $("grantHostBtn").classList.remove("hidden");
    $("permExplain").classList.remove("hidden");
  } else {
    $("permHostRow").classList.add("hidden");
    $("grantHostBtn").classList.add("hidden");
    $("permExplain").classList.add("hidden");
  }
  showVerifyScreen("permission");
}

/**
 * Core local verification pipeline shared by local file picker, drag-drop, and right-click image acquisition.
 */
async function verifyRawMediaBytes(rawBytes, { mimeHint = "", fileName = "media", runId, signal, steps, telemetry }) {
  const isStale = () => runId !== activeVerifyRunId || signal.aborted;
  const sniff = sniffMediaHeader(rawBytes.subarray(0, Math.min(rawBytes.length, 65536)));

  if (sniff.kind === "forbidden" || sniff.kind === "unknown") {
    throw new Error(
      sniff.kind === "forbidden"
        ? "SVG and HTML files cannot be verified as photos or videos."
        : "Unsupported file format. Choose a JPEG, PNG, WebP photo or MP4/MOV/WebM video."
    );
  }

  // Enforce container size bounds BEFORE scanning or parsing embedded framing
  const maxEmbeddedLim = sniff.kind === "video" ? MAX_EMBEDDED_VIDEO_FILE_BYTES : MAX_EMBEDDED_PHOTO_FILE_BYTES;
  if (rawBytes.length > maxEmbeddedLim) {
    throw new Error("File exceeds ProofCam's safe verification size limit.");
  }

  const client = createL1Client(telemetry.fetchImpl);

  // 1. Check for EmbeddedPassportV1 framing FIRST (100% offline, zero network!)
  const hasJpegPassportMarker =
    sniff.format === "jpeg" && bytesContainPattern(rawBytes, PROOFCAM_PASSPORT_MAGIC);
  const hasMp4PassportMarker =
    sniff.format === "mp4" && bytesContainPattern(rawBytes, PROOFCAM_MP4_UUID_BYTES);

  if (hasJpegPassportMarker || hasMp4PassportMarker) {
    steps.start("Checking embedded proof");
    let preExtracted;
    try {
      preExtracted = await extractEmbeddedPassport(rawBytes);
    } catch (err) {
      // STRICT ANTI-DOWNGRADE: corrupted embedded proof NEVER falls back to online lookup!
      const msg =
        err instanceof EmbeddedPassportError
          ? err.message
          : "Embedded ProofCam proof in this file is damaged or invalid.";
      return {
        res: {
          verdict: err?.code === "unsupported_proof_version" ? "unsupported_proof_version" : "malformed_embedded_passport",
          errorCategory: "embedded_corrupt",
          errorMessage: msg,
          evidenceSource: "embedded_passport",
          findings: { attribution: "unconfirmed_association" },
        },
        previewBytes: null,
        previewMime: sniff.mime || mimeHint,
        mediaKind: sniff.kind,
      };
    }

    // Only stay on embedded path when canonical embedded framing is actually present (prevents EXIF-comment DoS!)
    if (preExtracted?.hasEmbeddedPassport) {
      steps.start("Verifying signatures offline");
      try {
        let res;
        if (preExtracted.mediaKind === "photo") {
          assertSafePhotoBytes(preExtracted.registeredMediaBytes);
          const { rgba, width, height } = await decodeImageBytesBounded(
            preExtracted.registeredMediaBytes,
            "image/jpeg",
            signal
          );
          if (isStale()) return null;
          res = await client.verifyEmbeddedMediaBytes({
            mediaBytes: rawBytes,
            preExtracted,
            rgba,
            width,
            height,
            signal,
          });
        } else {
          const regBlob = new Blob([preExtracted.registeredMediaBytes], { type: "video/mp4" });
          const analysis = await streamAnalyzeVideoFile(regBlob, {
            needWatermark: true,
            isCancelled: () => isStale(),
          });
          if (isStale()) return null;
          res = await client.verifyEmbeddedMediaBytes({
            mediaBytes: rawBytes,
            preExtracted,
            capabilitySecret: analysis?.watermark?.payload || null,
            signal,
          });
        }
        if (isStale()) return null;
        steps.completeAll();
        return {
          res,
          previewBytes: res?.registeredMediaBytes || null,
          previewMime: sniff.mime || mimeHint,
          mediaKind: sniff.kind,
        };
      } catch (err) {
        if (err?.name === "AbortError" || isStale()) throw err;
        return {
          res: {
            verdict: "embedded_passport_invalid",
            errorCategory: "embedded_corrupt",
            errorMessage: err instanceof Error ? err.message : "Embedded ProofCam proof failed cryptographic verification.",
            evidenceSource: "embedded_passport",
            findings: { attribution: "unconfirmed_association" },
          },
          previewBytes: null,
          previewMime: sniff.mime || mimeHint,
          mediaKind: sniff.kind,
        };
      }
    }
  }

  // 2. If Local-Only mode is enabled and no embedded proof was present, stop honestly with 0 network calls!
  if (localOnlyMode) {
    steps.completeAll();
    return {
      res: {
        verdict: "no_embedded_passport",
        evidenceSource: "none",
        message: "No embedded ProofCam proof found in this file. Disable 'Local verification only' in Settings to check invisible watermarks online.",
        findings: { attribution: "unconfirmed_association" },
      },
      previewBytes: rawBytes,
      previewMime: sniff.mime || mimeHint,
      mediaKind: sniff.kind,
    };
  }

  // 3. Online zero-upload verification via TileWM v2.1 / video timeline
  if (sniff.kind === "photo") {
    assertSafePhotoBytes(rawBytes);
    if (rawBytes.length > MAX_PHOTO_BYTES) {
      throw new Error("Photo exceeds ProofCam's 25 MiB verification limit.");
    }
    steps.start("Reading invisible watermark");
    const { rgba, width, height } = await decodeImageBytesBounded(rawBytes, sniff.mime || mimeHint, signal);
    if (isStale()) return null;

    steps.start("Retrieving signed evidence & verifying signatures");
    const res = await client.verifyPhotoPixels({
      rgba,
      width,
      height,
      fileBytes: rawBytes,
      signal,
    });
    if (isStale()) return null;
    steps.completeAll();
    return { res, previewBytes: rawBytes, previewMime: sniff.mime || mimeHint, mediaKind: "photo" };
  }

  // Local video verification
  if (rawBytes.length > MAX_VIDEO_BYTES) {
    throw new Error("Video exceeds ProofCam's verification size limit.");
  }
  steps.start("Inspecting sampled video frames");
  const fileObj = new File([rawBytes], fileName, { type: sniff.mime || mimeHint || "video/mp4" });
  const res = await client.verifyVideoFile(fileObj, { signal });
  if (isStale()) return null;
  steps.completeAll();
  return { res, previewBytes: rawBytes, previewMime: sniff.mime || mimeHint, mediaKind: "video" };
}

async function handleLocalFile(file) {
  if (!file) return;
  setMode("verify");
  revokePreview();
  pendingPermissionSource = null;
  const runId = ++activeVerifyRunId;
  if (activeVerifyAbort) activeVerifyAbort.abort();
  activeVerifyAbort = new AbortController();
  const { signal } = activeVerifyAbort;

  const telemetry = createOperationTelemetry();
  $("checkingHeading").textContent = "Checking this file…";
  const steps = new StepTracker($("checkingSteps"));
  steps.start("Inspecting file locally");
  showVerifyScreen("checking");

  try {
    if (!Number.isFinite(file.size) || file.size <= 0) {
      throw new Error("Selected file is empty.");
    }
    if (file.size > MAX_EMBEDDED_VIDEO_FILE_BYTES) {
      throw new Error("File exceeds ProofCam's maximum supported size limit.");
    }
    const ab = await file.arrayBuffer();
    if (runId !== activeVerifyRunId || signal.aborted) return;
    const rawBytes = new Uint8Array(ab);
    const out = await verifyRawMediaBytes(rawBytes, {
      mimeHint: file.type || "",
      fileName: file.name || "media",
      runId,
      signal,
      steps,
      telemetry,
    });
    if (!out || runId !== activeVerifyRunId || signal.aborted) return;
    renderVerificationResult(out.res, {
      previewBytes: out.previewBytes,
      previewMime: out.previewMime,
      mediaKind: out.mediaKind,
      telemetry: telemetry.stats,
    });
  } catch (err) {
    if (err?.name === "AbortError" || runId !== activeVerifyRunId) return;
    renderVerificationResult(
      {
        verdict: "verification_error",
        errorCategory: err?.code === "E_UNAVAILABLE" ? "network" : "local",
        errorMessage: err instanceof Error ? err.message : String(err),
        findings: { attribution: "unconfirmed_association" },
      },
      { previewBytes: null, previewMime: "", mediaKind: "photo", telemetry: telemetry.stats }
    );
  }
}

async function handleContextMenuImageUrl(rawUrl) {
  setMode("verify");
  revokePreview();
  pendingPermissionSource = null;
  const runId = ++activeVerifyRunId;
  if (activeVerifyAbort) activeVerifyAbort.abort();
  activeVerifyAbort = new AbortController();
  const { signal } = activeVerifyAbort;

  const check = validateImageSourceUrl(rawUrl);
  if (!check.ok) {
    showPermissionFallback({
      title: "Save this file to check it",
      message: check.message,
    });
    return;
  }

  if (localOnlyMode && check.kind === "https") {
    showPermissionFallback({
      title: "Offline-only mode is on",
      message: "Local verification only is enabled in Settings, so ProofCam won't download remote web images. Save the image and choose it below, or disable Offline-only mode.",
    });
    return;
  }

  const telemetry = createOperationTelemetry();
  $("checkingHeading").textContent = "Checking this photo…";
  const steps = new StepTracker($("checkingSteps"));
  showVerifyScreen("checking");

  try {
    let rawBytes;
    let mimeHint = "";
    if (check.kind === "data") {
      steps.start("Decoding inline image locally");
      rawBytes = decodeInlineImageBytes(check.base64);
      mimeHint = check.mime;
    } else {
      steps.start(`Retrieving image from ${check.hostname}`);
      const fetched = await fetchRemoteImageBounded(check.url, { signal });
      if (runId !== activeVerifyRunId || signal.aborted) return;
      rawBytes = fetched.bytes;
      mimeHint = fetched.contentType;
    }

    steps.start("Inspecting file format");
    assertSafePhotoBytes(rawBytes);

    const out = await verifyRawMediaBytes(rawBytes, {
      mimeHint,
      fileName: "image",
      runId,
      signal,
      steps,
      telemetry,
    });
    if (!out || runId !== activeVerifyRunId || signal.aborted) return;
    renderVerificationResult(out.res, {
      previewBytes: out.previewBytes,
      previewMime: out.previewMime,
      mediaKind: out.mediaKind,
      telemetry: telemetry.stats,
    });
  } catch (err) {
    if (err?.name === "AbortError" || runId !== activeVerifyRunId) return;
    if (err?.code === "permission_or_cors" && check.kind === "https") {
      let alreadyGranted = false;
      try {
        if (extApi?.permissions?.contains) {
          alreadyGranted = await extApi.permissions.contains({ origins: [check.originPattern] });
        }
      } catch {}
      if (runId !== activeVerifyRunId || signal.aborted) return;
      if (!alreadyGranted && extApi?.permissions?.request) {
        $("grantHostBtn").disabled = false;
        showPermissionFallback({
          title: "Permission may be needed",
          message: "Your browser couldn't read this image directly.",
          hostname: check.hostname,
          originPattern: check.originPattern,
          sourceUrl: check.url,
        });
        return;
      }
      showPermissionFallback({
        title: "Couldn't retrieve this image directly",
        message: "This website blocked anonymous retrieval or requires a login session. Save the image to your device and choose it below.",
      });
      return;
    }

    if (err?.code === "redirect_blocked" || err?.code === "auth_required" || err?.code === "timeout") {
      showPermissionFallback({
        title: "Save this image to check it",
        message: err.message,
      });
      return;
    }

    renderVerificationResult(
      {
        verdict: "verification_error",
        errorCategory: err?.code === "E_UNAVAILABLE" ? "network" : "local",
        errorMessage: err instanceof Error ? err.message : String(err),
        findings: { attribution: "unconfirmed_association" },
      },
      { previewBytes: null, previewMime: "", mediaKind: "photo", telemetry: telemetry.stats }
    );
  }
}

// Proofile Lookup (strictly via SDK `fetchPublicCreatorProfile`)
async function lookupProofile(rawInput) {
  if (localOnlyMode) {
    $("proofileError").textContent = "Offline-only mode is enabled in Settings. Disable it to look up Proofile records online.";
    $("proofileError").classList.remove("hidden");
    $("proofileResultCard").classList.add("hidden");
    return;
  }
  const norm = normalizeHandle(rawInput);
  if (!norm) {
    $("proofileError").textContent = "Enter a valid ProofCam handle (letters, numbers, dots, underscores, hyphens).";
    $("proofileError").classList.remove("hidden");
    $("proofileResultCard").classList.add("hidden");
    return;
  }

  const runId = ++activeProofileRunId;
  if (activeProofileAbort) activeProofileAbort.abort();
  activeProofileAbort = new AbortController();

  $("proofileError").classList.add("hidden");
  $("proofileSubmitBtn").disabled = true;
  $("proofileSubmitBtn").textContent = "Looking up…";

  try {
    const client = createL1Client();
    const prof = await client.fetchPublicCreatorProfile(norm, { signal: activeProofileAbort.signal });
    if (runId !== activeProofileRunId) return;

    if (!prof || prof.found === false) {
      $("proofileError").textContent = `No public Proofile found for ${norm}.`;
      $("proofileError").classList.remove("hidden");
      $("proofileResultCard").classList.add("hidden");
      return;
    }

    const handle = normalizeHandle(prof.handle || norm) || norm;
    const displayName = sanitizeText(prof.display_name || prof.displayName || "", 80);
    $("pfAvatar").textContent = makeAvatarInitials(displayName || handle);
    $("pfHandle").textContent = handle;
    $("pfName").textContent = displayName;
    $("pfName").classList.toggle("hidden", !displayName);

    const rawSocials = Array.isArray(prof.verification?.social_accounts)
      ? prof.verification.social_accounts.filter((a) => a && a.status === "confirmed")
      : Array.isArray(prof.verified_social_accounts)
        ? prof.verified_social_accounts
        : [];
    const accounts = [...rawSocials];
    if (prof.verification?.domain_control_verified === true && typeof prof.verification?.verified_domain === "string") {
      accounts.push({ provider: "domain", handle: prof.verification.verified_domain });
    }
    const count = renderSocialBadges(
      accounts,
      $("pfSocialWrap"),
      $("pfSocialList"),
      $("pfDomainWrap"),
      $("pfDomainList")
    );
    $("pfNoBadges").classList.toggle("hidden", count > 0);
    $("pfCheckMediaBtn").textContent = `Check media from ${handle}`;
    $("pfCheckMediaBtn").dataset.handle = handle;
    $("pfOpenPublicLink").href = buildPublicProfileUrl(handle);
    $("proofileResultCard").classList.remove("hidden");
  } catch (err) {
    if (err?.name === "AbortError" || runId !== activeProofileRunId) return;
    $("proofileError").textContent = "Couldn't reach ProofCam right now. Check your connection and try again.";
    $("proofileError").classList.remove("hidden");
    $("proofileResultCard").classList.add("hidden");
  } finally {
    if (runId === activeProofileRunId) {
      $("proofileSubmitBtn").disabled = false;
      $("proofileSubmitBtn").textContent = "Look up Proofile →";
    }
  }
}

// Manage user-granted optional host permissions
async function refreshGrantedSites() {
  const list = $("grantedSitesList");
  list.replaceChildren();
  if (!extApi?.permissions?.getAll) {
    $("grantedSitesCount").textContent = "Unavailable";
    return;
  }
  try {
    const perms = await extApi.permissions.getAll();
    const apiPrefix = `${API_ORIGIN}/`;
    const origins = (perms?.origins || []).filter((o) => o && !o.startsWith(apiPrefix));
    $("grantedSitesCount").textContent = origins.length ? `${origins.length} site${origins.length === 1 ? "" : "s"}` : "None";
    for (const origin of origins) {
      const row = document.createElement("div");
      row.className = "pc-site-row";
      const label = document.createElement("span");
      label.textContent = origin.replace(/^https:\/\//, "").replace(/\/\*$/, "");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "pc-link-btn";
      btn.textContent = "Revoke";
      btn.addEventListener("click", async () => {
        try {
          await extApi.permissions.remove({ origins: [origin] });
        } catch {}
        await refreshGrantedSites();
      });
      row.append(label, btn);
      list.appendChild(row);
    }
  } catch {
    $("grantedSitesCount").textContent = "None";
  }
}

function handleIncomingJob(job) {
  if (!job || typeof job.srcUrl !== "string") return;
  const jid = job.jobId != null ? String(job.jobId) : "";
  if (jid && seenJobIds.has(jid)) return;
  if (typeof job.windowId === "number" && activeWindowId >= 0 && job.windowId >= 0 && job.windowId !== activeWindowId) {
    return;
  }
  if (jid) {
    seenJobIds.add(jid);
    if (seenJobIds.size > 100) {
      const oldest = seenJobIds.values().next().value;
      if (oldest) seenJobIds.delete(oldest);
    }
    try {
      extApi?.runtime?.sendMessage?.({ type: "PROOFCAM_ACK_JOB", jobId: jid, windowId: job.windowId });
    } catch {}
  }
  void handleContextMenuImageUrl(job.srcUrl);
}

function syncLocalOnlyUi() {
  $("localOnlyToggle").checked = localOnlyMode;
  $("statusPill").classList.toggle("offline", localOnlyMode);
  $("statusPillText").textContent = localOnlyMode ? "Offline only" : "Local check";
}

// Wire DOM events
$("demoLink").href = `${PUBLIC_WEB_ORIGIN}/demo/`;
syncLocalOnlyUi();

const tabButtons = [...document.querySelectorAll(".pc-tab")];
for (const tab of tabButtons) {
  tab.addEventListener("click", () => setMode(tab.dataset.mode));
  tab.addEventListener("keydown", (e) => {
    if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
      e.preventDefault();
      const idx = tabButtons.indexOf(tab);
      const next = tabButtons[(idx + (e.key === "ArrowRight" ? 1 : tabButtons.length - 1)) % tabButtons.length];
      setMode(next.dataset.mode);
      next.focus();
    }
  });
}

$("chooseFileBtn").addEventListener("click", () => $("mediaInput").click());
$("permChooseFileBtn").addEventListener("click", () => $("mediaInput").click());
$("checkAnotherBtn").addEventListener("click", () => resetVerifyView({ clearExpected: false }));
$("cancelCheckBtn").addEventListener("click", () => resetVerifyView({ clearExpected: false }));
$("clearExpectedBtn").addEventListener("click", () => setExpectedHandle(null));
$("clearCheckBtn").addEventListener("click", () => {
  resetVerifyView({ clearExpected: true });
  $("settingsPanel").classList.add("hidden");
  $("settingsBtn").setAttribute("aria-expanded", "false");
});

$("mediaInput").addEventListener("change", (e) => {
  const f = e.target.files?.[0];
  e.target.value = "";
  if (f) void handleLocalFile(f);
});

// Prevent browser navigation when dropping files anywhere on the side panel
window.addEventListener("dragover", (e) => {
  e.preventDefault();
});
window.addEventListener("drop", (e) => {
  e.preventDefault();
  $("verifyIdleCard").classList.remove("drag-over");
  const f = e.dataTransfer?.files?.[0];
  if (f) void handleLocalFile(f);
});

const dz = $("verifyIdleCard");
dz.addEventListener("dragover", (e) => {
  e.preventDefault();
  if (e.dataTransfer?.types?.includes("Files")) {
    dz.classList.add("drag-over");
  }
});
dz.addEventListener("dragleave", (e) => {
  if (!dz.contains(e.relatedTarget)) {
    dz.classList.remove("drag-over");
  }
});

$("grantHostBtn").addEventListener("click", async () => {
  const src = pendingPermissionSource;
  if (!src || !extApi?.permissions?.request) return;
  const permRunId = ++activeVerifyRunId;
  pendingPermissionSource = null;
  $("grantHostBtn").disabled = true;
  try {
    const granted = await extApi.permissions.request({ origins: [src.originPattern] });
    await refreshGrantedSites();
    if (permRunId !== activeVerifyRunId) return;
    if (granted) {
      void handleContextMenuImageUrl(src.sourceUrl);
    } else {
      showPermissionFallback({
        title: "Site access wasn't granted",
        message: "No problem — save the image to your device and choose it below to verify locally.",
      });
    }
  } catch {
    if (permRunId !== activeVerifyRunId) return;
    showPermissionFallback({
      title: "Save this image to check it",
      message: "Your browser declined site access. Save the image to your device and choose it below.",
    });
  } finally {
    $("grantHostBtn").disabled = false;
  }
});

$("proofileForm").addEventListener("submit", (e) => {
  e.preventDefault();
  void lookupProofile($("proofileInput").value);
});

$("pfCheckMediaBtn").addEventListener("click", () => {
  const h = $("pfCheckMediaBtn").dataset.handle;
  if (h) {
    setExpectedHandle(h);
    resetVerifyView({ clearExpected: false });
    setMode("verify");
  }
});

$("settingsBtn").addEventListener("click", async () => {
  const willOpen = $("settingsPanel").classList.contains("hidden");
  $("settingsPanel").classList.toggle("hidden", !willOpen);
  $("settingsBtn").setAttribute("aria-expanded", willOpen ? "true" : "false");
  if (willOpen) await refreshGrantedSites();
});

$("settingsCloseBtn").addEventListener("click", () => {
  $("settingsPanel").classList.add("hidden");
  $("settingsBtn").setAttribute("aria-expanded", "false");
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("settingsPanel").classList.contains("hidden")) {
    $("settingsPanel").classList.add("hidden");
    $("settingsBtn").setAttribute("aria-expanded", "false");
    $("settingsBtn").focus();
  }
});

$("localOnlyToggle").addEventListener("change", (e) => {
  localOnlyMode = Boolean(e.target.checked);
  try {
    localStorage.setItem(LOCAL_ONLY_STORAGE_KEY, localOnlyMode ? "1" : "0");
  } catch {}
  syncLocalOnlyUi();
});

// Expose minimal test hooks ONLY in explicit dev-test builds (never in production!)
if (EXTENSION_ENV === "development") {
  globalThis.__proofcamExtensionTest = {
    handleContextMenuImageUrl,
    handleLocalFile,
    lookupProofile,
    resetVerifyView,
    setLocalOnly: (v) => {
      $("localOnlyToggle").checked = Boolean(v);
      $("localOnlyToggle").dispatchEvent(new Event("change"));
    },
    setExpectedHandle,
  };
}

// Connect to MV3 background worker & claim any pending right-click job for this window
async function initExtensionBridge() {
  if (!extApi?.runtime) return;
  try {
    if (extApi.windows?.getCurrent) {
      const win = await extApi.windows.getCurrent();
      if (typeof win?.id === "number") activeWindowId = win.id;
    }
  } catch {}

  async function claimPendingJob() {
    try {
      const resp = await extApi.runtime.sendMessage({
        type: "PROOFCAM_PANEL_READY",
        windowId: activeWindowId,
      });
      if (resp?.ok && resp.job) {
        handleIncomingJob(resp.job);
      }
    } catch {}
  }

  extApi.runtime.onMessage?.addListener((msg, sender) => {
    if (!sender || sender.id !== extApi.runtime.id) return false;
    if (msg?.type === "PROOFCAM_JOB_AVAILABLE") {
      if (typeof msg.windowId === "number" && activeWindowId >= 0 && msg.windowId >= 0 && msg.windowId !== activeWindowId) {
        return false;
      }
      void claimPendingJob();
    } else if (msg?.type === "PROOFCAM_DELIVER_IMAGE" && msg.job) {
      handleIncomingJob(msg.job);
    }
    return false;
  });

  await claimPendingJob();
}

void initExtensionBridge();
