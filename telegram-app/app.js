/**
 * ProofCam for Telegram — Hardened L2 Mini App Controller (`telegram-app/app.js` — H84.1 / H85).
 *
 * Strictly consumes the public Apache-2.0 Layer 1 SDK (`/sdk/index.mjs`), the shared verdict
 * presentation adapter (`presentProofCamVerdict`), and host-provisioned trust roots (`/verifier/trust.js`).
 *
 * Red-Team Cycle #1 Hardened Invariants:
 * - Zero photo/video bytes ever leave the device (instrumented fetch counter verifies actual network calls).
 * - Pre-decode 64 KiB header sniffing rejects SVG/XML/unknown formats and >48 MP / >12000px decompression bombs.
 * - Single `file.arrayBuffer()` read + `verifyEmbeddedMediaBytes({ preExtracted })` eliminates 6x RAM spikes on WKWebView.
 * - Embedded Passport previews render strictly from verified `res.registeredMediaBytes` (not outer file!).
 * - Strict anti-downgrade: corrupted embedded proofs NEVER fall back to online lookup.
 * - Full policy parity: compromised device windows withhold attribution; flat-surface/depth conflicts downgrade banner;
 *   historical beta & dev fixture roots display explicit disclosure pills; transport errors never claim "Association conflict".
 * - Independent monotonic generation counters & `AbortController` on BOTH media checks AND Proofile lookups.
 * - Strict canonical social URL + username validation with separate historical vs current Proofile wording.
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
  parseShareLink,
  presentProofCamVerdict,
} from "/sdk/index.mjs";
import {
  PROOFCAM_MP4_UUID_BYTES,
  PROOFCAM_PASSPORT_MAGIC,
} from "/verifier/embedded_passport.js";
import {
  DEPLOYMENT_POLICY,
  HISTORICAL_BETA_KEYS,
  HISTORICAL_BETA_POLICY,
  PINNED_SERVICE_KEYS,
} from "/verifier/trust.js";
import {
  getCapturedHashSecret,
  initTelegramBridge,
  parseStartIntent,
  sanitizeDisplayText,
} from "./tg_bridge.js";

const $ = (id) => document.getElementById(id);

const HANDLE_BODY_RE = /^[A-Za-z0-9._-]{2,32}$/;
const X_USERNAME_RE = /^[A-Za-z0-9_]{1,15}$/;
const BSKY_USERNAME_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const LIVE_REQ_ID_RE = /^[0-9a-f]{32}$/i;
const MAX_PREDECODE_DIM = MAX_PHOTO_DIMENSION * 2; // 12,000 px
const MAX_PREDECODE_PIXELS = 48_000_000; // 48 MP safe ceiling

// Per-operation telemetry factory (isolated per verification run; never mixes Proofile & media logs, never leaks IDs!)
function createOperationTelemetry() {
  const stats = { attempted: 0, completed: 0, failed: 0, canceled: 0 };
  const fetchImpl = async (input, init = {}) => {
    stats.attempted += 1;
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
    environment: DEPLOYMENT_POLICY.environment || "production",
    baseUrl: location.origin,
    trustRegistry: PINNED_SERVICE_KEYS,
    historicalRegistry: HISTORICAL_BETA_KEYS,
    historicalPolicy: HISTORICAL_BETA_POLICY,
    policy: DEPLOYMENT_POLICY,
    fetchImpl,
  });
}

const profileClient = createL1Client();

let activeMode = "verify";
let expectedHandle = null;
let activeVerifyRunId = 0;
let activeVerifyAbort = null;
let activeProofileRunId = 0;
let activeProofileAbort = null;
let activeLiveReqRunId = 0;
let activeLiveReqAbort = null;
let currentPreviewUrl = null;
let activeResultCreatorHandle = null;
let activeLiveRequest = null;
let liveRequestsEnabled = false;
let publicWebOrigin = DEPLOYMENT_POLICY.environment === "production" ? "https://proofcam.me" : location.origin;
let copyBtnTimer = null;

const TAB_ORDER = ["verify", "proofile", "request"];

const bridge = initTelegramBridge({
  onBack: () => {
    if (activeMode === "verify" && !$("verifyResultCard").classList.contains("hidden")) {
      resetVerifyView({ clearExpected: false });
    } else if (activeMode !== "verify") {
      setMode("verify");
    }
  },
});

function isValidHandleBody(body) {
  return typeof body === "string" && HANDLE_BODY_RE.test(body) && body !== "." && body !== ".." && !body.includes("..");
}

function normalizeHandleDisplay(raw) {
  const clean = sanitizeDisplayText(raw, 40).replace(/^@+/, "");
  return isValidHandleBody(clean) ? `@${clean}` : null;
}

function setMode(mode) {
  if (!TAB_ORDER.includes(mode)) return;
  if (activeMode === "verify" && mode !== "verify") {
    try { $("previewVideo").pause(); } catch {}
  }
  activeMode = mode;
  for (const tab of document.querySelectorAll(".tg-nav-tab")) {
    const on = tab.dataset.mode === mode;
    tab.classList.toggle("active", on);
    tab.setAttribute("aria-selected", on ? "true" : "false");
    tab.setAttribute("tabindex", on ? "0" : "-1");
  }
  $("panelVerify").classList.toggle("hidden", mode !== "verify");
  $("panelProofile").classList.toggle("hidden", mode !== "proofile");
  $("panelRequest").classList.toggle("hidden", mode !== "request");
  bridge.setBackVisible(mode !== "verify" || !$("verifyResultCard").classList.contains("hidden"));
}

function scrubQueryParam(key) {
  try {
    const u = new URL(location.href);
    if (u.searchParams.has(key)) {
      u.searchParams.delete(key);
      history.replaceState(null, "", u.pathname + (u.search ? u.search : ""));
    }
  } catch {}
}

function setExpectedHandle(raw) {
  const norm = raw ? normalizeHandleDisplay(raw) : null;
  if (!norm) {
    expectedHandle = null;
    $("expectedBar").classList.add("hidden");
    $("mismatchAlert").classList.add("hidden");
    $("mismatchAlert").textContent = "";
    scrubQueryParam("expected");
    return;
  }
  expectedHandle = norm;
  $("expectedText").textContent = `Checking media attributed to ${expectedHandle}`;
  $("expectedBar").classList.remove("hidden");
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
  img.classList.remove("expanded");
  img.classList.add("hidden");
  $("previewWrap").classList.add("hidden");
  if (currentPreviewUrl) {
    URL.revokeObjectURL(currentPreviewUrl);
    currentPreviewUrl = null;
  }
}

function resetVerifyView({ clearExpected = false } = {}) {
  ++activeVerifyRunId;
  if (activeVerifyAbort) {
    activeVerifyAbort.abort();
    activeVerifyAbort = null;
  }
  revokePreview();
  $("mediaInput").value = "";
  $("shareLinkInput").value = "";
  $("shareLinkError").classList.add("hidden");
  $("shareLinkError").textContent = "";
  $("shareLinkDetails").open = false;
  $("verifyInputCard").classList.remove("hidden");
  $("verifyWorkingCard").classList.add("hidden");
  $("verifyResultCard").classList.add("hidden");
  $("mismatchAlert").classList.add("hidden");
  $("mismatchAlert").textContent = "";
  $("resultDisclosures").classList.add("hidden");
  $("resultDisclosures").replaceChildren();
  $("resultCreatorCard").classList.add("hidden");
  activeResultCreatorHandle = null;
  if (clearExpected) setExpectedHandle(null);
  bridge.setBackVisible(activeMode !== "verify");
}

/**
 * Inspect first 64 KiB magic bytes & raster container dimensions BEFORE full buffer allocation or browser decode.
 * Defends against SVG filter bombs, renamed containers, and 30,000x30,000 PNG/JPEG decompression bombs!
 */
function sniffMediaHeader(headerBytes) {
  if (!(headerBytes instanceof Uint8Array) || headerBytes.length < 12) {
    return { kind: "unknown", format: "unknown" };
  }
  const b = headerBytes;
  // Reject XML / SVG / HTML explicitly
  const asciiHead = new TextDecoder("ascii", { fatal: false }).decode(b.subarray(0, 256)).trimStart().toLowerCase();
  if (asciiHead.startsWith("<svg") || asciiHead.startsWith("<?xml") || asciiHead.startsWith("<!doctype") || asciiHead.startsWith("<html")) {
    return { kind: "forbidden", format: "svg_or_markup" };
  }
  // JPEG: FF D8 FF
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) {
    let w = 0;
    let h = 0;
    let off = 2;
    while (off + 4 < b.length) {
      if (b[off] !== 0xff) break;
      while (off < b.length && b[off] === 0xff) off++;
      if (off >= b.length) break;
      const marker = b[off++];
      if (marker === 0xd9 || marker === 0xda) break;
      if (off + 2 > b.length) break;
      const segLen = (b[off] << 8) | b[off + 1];
      if (segLen < 2 || off + segLen > b.length) break;
      // SOF0..SOF3, SOF5..SOF7, SOF9..SOF11, SOF13..SOF15
      if (
        (marker >= 0xc0 && marker <= 0xc3) ||
        (marker >= 0xc5 && marker <= 0xc7) ||
        (marker >= 0xc9 && marker <= 0xcb) ||
        (marker >= 0xcd && marker <= 0xcf)
      ) {
        if (segLen >= 7) {
          h = (b[off + 3] << 8) | b[off + 4];
          w = (b[off + 5] << 8) | b[off + 6];
        }
        break;
      }
      off += segLen;
    }
    return { kind: "photo", format: "jpeg", width: w, height: h, mime: "image/jpeg" };
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A + IHDR
  if (
    b.length >= 24 &&
    b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47 &&
    b[4] === 0x0d && b[5] === 0x0a && b[6] === 0x1a && b[7] === 0x0a
  ) {
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    const w = dv.getUint32(16, false);
    const h = dv.getUint32(20, false);
    return { kind: "photo", format: "png", width: w, height: h, mime: "image/png" };
  }
  // WebP: RIFF....WEBP
  if (
    b.length >= 30 &&
    b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 &&
    b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50
  ) {
    let w = 0;
    let h = 0;
    const chunk = String.fromCharCode(b[12], b[13], b[14], b[15]);
    if (chunk === "VP8X" && b.length >= 30) {
      w = 1 + (b[24] | (b[25] << 8) | (b[26] << 16));
      h = 1 + (b[27] | (b[28] << 8) | (b[29] << 16));
    } else if (chunk === "VP8 " && b.length >= 30) {
      w = (b[26] | (b[27] << 8)) & 0x3fff;
      h = (b[28] | (b[29] << 8)) & 0x3fff;
    } else if (chunk === "VP8L" && b.length >= 25) {
      const bits = b[21] | (b[22] << 8) | (b[23] << 16) | (b[24] << 24);
      w = (bits & 0x3fff) + 1;
      h = ((bits >> 14) & 0x3fff) + 1;
    }
    return { kind: "photo", format: "webp", width: w, height: h, mime: "image/webp" };
  }
  // ISO-BMFF (`ftyp` at offset 4): distinguish HEIF/HEIC/AVIF images from MP4/MOV video
  if (b[4] === 0x66 && b[5] === 0x74 && b[6] === 0x79 && b[7] === 0x70) {
    const brand = String.fromCharCode(b[8], b[9], b[10], b[11]).toLowerCase();
    const avifBrands = new Set(["avif", "avis"]);
    if (avifBrands.has(brand)) {
      return { kind: "photo", format: "avif", width: 0, height: 0, mime: "image/avif" };
    }
    const heifBrands = new Set(["heic", "heix", "hevc", "hevx", "heis", "heim", "hevm", "mif1", "msf1", "miaf"]);
    if (heifBrands.has(brand)) {
      return { kind: "photo", format: "heif", width: 0, height: 0, mime: "image/heic" };
    }
    return { kind: "video", format: "mp4", mime: "video/mp4" };
  }
  // WebM / Matroska: 1A 45 DF A3
  if (b[0] === 0x1a && b[1] === 0x45 && b[2] === 0xdf && b[3] === 0xa3) {
    return { kind: "video", format: "webm", mime: "video/webm" };
  }
  return { kind: "unknown", format: "unknown" };
}

/**
 * Full-buffer JPEG SOF / WebP chunk dimension scanner (defeats >64 KiB EXIF & standalone-marker bomb bypasses!).
 */
function inspectFullImageDimensions(rawBytes, format) {
  if (format === "jpeg") {
    let off = 2;
    let markers = 0;
    while (off + 2 <= rawBytes.length && markers < 4096) {
      if (rawBytes[off] !== 0xff) return { found: false, width: 0, height: 0 };
      while (off < rawBytes.length && rawBytes[off] === 0xff) off++;
      if (off >= rawBytes.length) break;
      const marker = rawBytes[off++];
      markers++;
      if (marker === 0xd9 || marker === 0xda) break;
      // Standalone 0-length markers (TEM 0x01, RST0..RST7 0xD0..0xD7, SOI 0xD8)
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) continue;
      if (off + 2 > rawBytes.length) return { found: false, width: 0, height: 0 };
      const segLen = (rawBytes[off] << 8) | rawBytes[off + 1];
      if (segLen < 2 || off + segLen > rawBytes.length) return { found: false, width: 0, height: 0 };
      if (
        (marker >= 0xc0 && marker <= 0xc3) ||
        (marker >= 0xc5 && marker <= 0xc7) ||
        (marker >= 0xc9 && marker <= 0xcb) ||
        (marker >= 0xcd && marker <= 0xcf)
      ) {
        if (segLen >= 7) {
          const h = (rawBytes[off + 3] << 8) | rawBytes[off + 4];
          const w = (rawBytes[off + 5] << 8) | rawBytes[off + 6];
          return { found: w > 0 && h > 0, width: w, height: h };
        }
        return { found: false, width: 0, height: 0 };
      }
      off += segLen;
    }
    return { found: false, width: 0, height: 0 };
  }
  if (format === "webp" && rawBytes.length >= 20) {
    let off = 12;
    let chunks = 0;
    while (off + 8 <= rawBytes.length && chunks < 256) {
      const fourcc = String.fromCharCode(rawBytes[off], rawBytes[off + 1], rawBytes[off + 2], rawBytes[off + 3]);
      const sz = (rawBytes[off + 4] | (rawBytes[off + 5] << 8) | (rawBytes[off + 6] << 16) | (rawBytes[off + 7] << 24)) >>> 0;
      const dataOff = off + 8;
      if (dataOff + sz > rawBytes.length) break;
      if (fourcc === "VP8X" && sz >= 10) {
        const w = 1 + (rawBytes[dataOff + 4] | (rawBytes[dataOff + 5] << 8) | (rawBytes[dataOff + 6] << 16));
        const h = 1 + (rawBytes[dataOff + 7] | (rawBytes[dataOff + 8] << 8) | (rawBytes[dataOff + 9] << 16));
        return { found: true, width: w, height: h };
      }
      if (fourcc === "VP8 " && sz >= 10 && rawBytes[dataOff + 3] === 0x9d && rawBytes[dataOff + 4] === 0x01 && rawBytes[dataOff + 5] === 0x2a) {
        const w = (rawBytes[dataOff + 6] | (rawBytes[dataOff + 7] << 8)) & 0x3fff;
        const h = (rawBytes[dataOff + 8] | (rawBytes[dataOff + 9] << 8)) & 0x3fff;
        return { found: w > 0 && h > 0, width: w, height: h };
      }
      if (fourcc === "VP8L" && sz >= 5 && rawBytes[dataOff] === 0x2f) {
        const bits = rawBytes[dataOff + 1] | (rawBytes[dataOff + 2] << 8) | (rawBytes[dataOff + 3] << 16) | (rawBytes[dataOff + 4] << 24);
        const w = (bits & 0x3fff) + 1;
        const h = ((bits >> 14) & 0x3fff) + 1;
        return { found: true, width: w, height: h };
      }
      off = dataOff + sz + (sz & 1);
      chunks++;
    }
    return { found: false, width: 0, height: 0 };
  }
  return { found: false, width: 0, height: 0 };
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

/**
 * Bounded browser image decoder with abort cancellation & immediate canvas surface release (iOS WKWebView safe).
 */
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
    if (natW > MAX_PREDECODE_DIM || natH > MAX_PREDECODE_DIM || natW * natH > MAX_PREDECODE_PIXELS) {
      throw new Error(`Image dimensions (${natW}×${natH}) exceed safe mobile decoding limits.`);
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

/**
 * Strict canonical social badge validator matching `verifier/cbor_cose.js` (anti-phishing link guard).
 */
function validateCanonicalSocialBadge(acct) {
  if (!acct || typeof acct !== "object") return null;
  const prov = String(acct.provider || "").toLowerCase();
  if (prov !== "x" && prov !== "bluesky") return null;
  // Preserve full valid username (never truncate Bluesky domains!)
  const username = sanitizeDisplayText(String(acct.username || ""), 253).replace(/^@+/, "");
  if (prov === "x" && !X_USERNAME_RE.test(username)) return null;
  if (prov === "bluesky" && (!BSKY_USERNAME_RE.test(username) || username.length > 253)) return null;

  const expectedUrl = prov === "x"
    ? `https://x.com/${username}`
    : `https://bsky.app/profile/${username}`;
  const rawUrl = String(acct.url || acct.canonical_profile_url || "").trim();
  let safeUrl = null;
  if (rawUrl) {
    try {
      const u = new URL(rawUrl);
      if (
        u.protocol === "https:" &&
        !u.port &&
        !u.username &&
        !u.password &&
        !u.search &&
        !u.hash &&
        u.href.replace(/\/+$/, "").toLowerCase() === expectedUrl.toLowerCase()
      ) {
        safeUrl = expectedUrl;
      }
    } catch {}
  }
  return { provider: prov, username, safeUrl };
}

function renderSocialPills(container, socials, { kickerText, emptyText, linkable = true }) {
  container.replaceChildren();
  container.classList.remove("hidden");

  const seenProviders = new Set();
  const validBadges = [];
  if (Array.isArray(socials)) {
    for (const acct of socials) {
      const badge = validateCanonicalSocialBadge(acct);
      if (!badge || seenProviders.has(badge.provider)) continue;
      seenProviders.add(badge.provider);
      validBadges.push(badge);
    }
  }

  if (validBadges.length > 0) {
    if (kickerText) {
      const kicker = document.createElement("div");
      kicker.className = "tg-kicker";
      kicker.textContent = kickerText;
      container.append(kicker);
    }
    const row = document.createElement("div");
    row.className = "tg-social-pills";
    for (const badge of validBadges) {
      const el = linkable && badge.safeUrl ? document.createElement("a") : document.createElement("span");
      el.className = badge.provider === "x" ? "tg-social-pill x" : "tg-social-pill bluesky";
      if (linkable && badge.safeUrl) {
        el.href = badge.safeUrl;
        el.target = "_blank";
        el.rel = "noopener noreferrer";
      }
      el.textContent = `✓ ${badge.provider === "x" ? "X" : "Bluesky"} · @${badge.username}`;
      row.append(el);
    }
    container.append(row);
    return;
  }

  const neutral = document.createElement("span");
  neutral.className = "tg-social-pill neutral";
  neutral.textContent = emptyText;
  container.append(neutral);
}

function formatMeasuredNetworkSummary(stats, note) {
  if (!stats || stats.attempted === 0) {
    return `0 network requests · 0 media bytes uploaded · ${note}`;
  }
  const parts = [`${stats.attempted} attempted`, `${stats.completed} completed`];
  if (stats.failed > 0) parts.push(`${stats.failed} failed`);
  if (stats.canceled > 0) parts.push(`${stats.canceled} canceled`);
  return `Signed receipt lookup (${parts.join(", ")}) · 0 media bytes uploaded · ${note}`;
}

function renderVerifyResult(runId, { previewBlob, previewMediaKind, res, telemetryStats, networkNote }) {
  if (runId !== activeVerifyRunId) return;
  $("verifyInputCard").classList.add("hidden");
  $("verifyWorkingCard").classList.add("hidden");
  $("verifyResultCard").classList.remove("hidden");
  bridge.setBackVisible(true);

  const pres = presentProofCamVerdict(res);
  const banner = $("verdictBanner");
  banner.dataset.tone = pres.tone;
  $("verdictIcon").textContent = pres.icon;
  $("verdictTitle").textContent = pres.title;
  $("verdictDesc").textContent = pres.desc;

  // Render policy disclosures (Historical Beta Archive, Dev Fixture, Physical Caution, Compromised Warning)
  const discEl = $("resultDisclosures");
  discEl.replaceChildren();
  if (pres.disclosures.length > 0) {
    for (const d of pres.disclosures) {
      const pill = document.createElement("div");
      pill.className = `tg-disclosure-pill ${d.tone}`;
      pill.textContent = sanitizeDisplayText(d.text, 220);
      discEl.append(pill);
    }
    discEl.classList.remove("hidden");
  } else {
    discEl.classList.add("hidden");
  }

  // Creator attribution & impersonation guard (STRICTLY hidden on amber/compromised/conflict/invalid!)
  const mismatchEl = $("mismatchAlert");
  mismatchEl.classList.add("hidden");
  mismatchEl.textContent = "";

  let finalHaptic = pres.haptic;
  const creator = pres.showCreator && pres.creator?.handle ? pres.creator : null;
  if (creator) {
    const cleanHandle = normalizeHandleDisplay(creator.handle) || sanitizeDisplayText(creator.handle, 40);
    const cleanName = sanitizeDisplayText(creator.displayName || "", 60);
    activeResultCreatorHandle = cleanHandle;
    $("resultCreatorCard").classList.remove("hidden");
    $("resultCreatorHandle").textContent = cleanHandle;
    if (cleanName && cleanName.toLowerCase() !== cleanHandle.toLowerCase()) {
      $("resultCreatorName").textContent = cleanName;
      $("resultCreatorName").classList.remove("hidden");
    } else {
      $("resultCreatorName").textContent = "";
      $("resultCreatorName").classList.add("hidden");
    }
    // Historical capture social confirmations are non-clickable historical evidence (distinct from live Proofile!)
    renderSocialPills($("resultSocialGroup"), creator.verifiedSocialAccounts, {
      kickerText: "CONFIRMED AT REGISTRATION",
      emptyText: "No social confirmation recorded for this capture.",
      linkable: false,
    });
    $("openCreatorProofileBtn").classList.remove("hidden");

    if (expectedHandle && cleanHandle.toLowerCase() !== expectedHandle.toLowerCase()) {
      mismatchEl.textContent = `Different account found: you started checking media attributed to ${expectedHandle}, but this capture was signed by ${cleanHandle}.`;
      mismatchEl.classList.remove("hidden");
      finalHaptic = "error";
    }
  } else {
    activeResultCreatorHandle = null;
    $("resultCreatorCard").classList.add("hidden");
    $("openCreatorProofileBtn").classList.add("hidden");
  }

  // Fire ONE resolved haptic after all warnings & impersonation checks!
  bridge.haptic(finalHaptic);

  // Local media preview (uses verified `registeredMediaBytes` for Embedded Passports!)
  revokePreview();
  if (previewBlob) {
    currentPreviewUrl = URL.createObjectURL(previewBlob);
    $("previewWrap").classList.remove("hidden");
    if (previewMediaKind === "video") {
      $("previewVideo").src = currentPreviewUrl;
      $("previewVideo").classList.remove("hidden");
    } else {
      $("previewImg").src = currentPreviewUrl;
      $("previewImg").classList.remove("hidden");
    }
  }

  // Auto-open optional link disclosure if capability link is needed
  if (res?.verdict === "capability_required") {
    $("shareLinkDetails").open = true;
  }

  // Independent structured facts
  const factsEl = $("resultFactsList");
  factsEl.replaceChildren();
  const addFact = (k, v) => {
    const dt = document.createElement("dt");
    dt.textContent = k;
    const dd = document.createElement("dd");
    dd.textContent = v;
    factsEl.append(dt, dd);
  };
  addFact("Source", pres.sourceLabel);
  if (pres.physical && pres.physical.code !== "unavailable" && pres.showCreator) {
    addFact("Capture depth", pres.physical.label);
  } else if (res?.findings?.physicalEvidence && pres.showCreator) {
    addFact("Capture depth", pres.physical.label);
  }
  if (pres.deviceTrustLabel) {
    addFact("Device status", pres.deviceTrustLabel);
  }
  if (pres.timestampLabel) {
    addFact("Timestamp", pres.timestampLabel);
  }

  $("resultNetLog").textContent = formatMeasuredNetworkSummary(telemetryStats, networkNote);
  $("verdictTitle").focus?.();
}

async function handleSelectedFile(file) {
  if (!file) return;
  const runId = ++activeVerifyRunId;
  if (activeVerifyAbort) activeVerifyAbort.abort();
  const abortCtrl = new AbortController();
  activeVerifyAbort = abortCtrl;
  const telemetry = createOperationTelemetry();
  const runClient = createL1Client(telemetry.fetchImpl);
  revokePreview();

  $("shareLinkError").classList.add("hidden");
  $("shareLinkError").textContent = "";

  if (!globalThis.isSecureContext || !globalThis.crypto?.subtle) {
    renderVerifyResult(runId, {
      previewBlob: null,
      previewMediaKind: "photo",
      res: {
        verdict: "verification_error",
        errorCategory: "local",
        errorDetail: "Web Crypto requires a secure HTTPS context to verify ProofCam signatures locally.",
      },
      telemetryStats: telemetry.stats,
      networkNote: "Secure context check failed locally",
    });
    return;
  }

  // Validate optional ProofCam link inline BEFORE touching the file!
  const rawLink = ($("shareLinkInput").value || "").trim() || null;
  if (rawLink) {
    try {
      await parseShareLink(rawLink);
    } catch {
      $("shareLinkDetails").open = true;
      $("shareLinkError").textContent = "That ProofCam link looks incomplete. Include the full link with #s=… or clear it.";
      $("shareLinkError").classList.remove("hidden");
      $("mediaInput").value = "";
      bridge.haptic("warning");
      return;
    }
  }

  $("verifyInputCard").classList.add("hidden");
  $("verifyResultCard").classList.add("hidden");
  $("verifyWorkingCard").classList.remove("hidden");
  $("workingTitle").textContent = "Inspecting file locally…";
  $("workingSub").textContent = "Zero photo or video bytes leave your device.";

  try {
    if (file.size <= 0) {
      throw Object.assign(new Error("Selected file is empty (0 bytes)."), { errorCategory: "local" });
    }

    // 1. Pre-decode 64 KiB header sniff (blocks SVG bombs, renamed containers, & obvious decompression bombs!)
    const headBytes = new Uint8Array(await file.slice(0, 65536).arrayBuffer());
    abortCtrl.signal.throwIfAborted();
    const sniff = sniffMediaHeader(headBytes);
    if (sniff.kind === "forbidden" || sniff.kind === "unknown") {
      throw Object.assign(
        new Error("Unsupported file format. Choose a JPEG, PNG, WebP photo or MP4/MOV/WebM video."),
        { errorCategory: "local" }
      );
    }
    if (sniff.kind === "photo" && sniff.width > 0 && sniff.height > 0) {
      if (sniff.width > MAX_PREDECODE_DIM || sniff.height > MAX_PREDECODE_DIM || sniff.width * sniff.height > MAX_PREDECODE_PIXELS) {
        throw Object.assign(
          new Error(`Image dimensions (${sniff.width}×${sniff.height}) exceed safe mobile decoding limits.`),
          { errorCategory: "local" }
        );
      }
    }

    const supportsEmbedded = sniff.format === "jpeg" || sniff.format === "mp4";
    const maxAllowedBytes = supportsEmbedded
      ? (sniff.kind === "video" ? MAX_EMBEDDED_VIDEO_FILE_BYTES : MAX_EMBEDDED_PHOTO_FILE_BYTES)
      : (sniff.kind === "video" ? MAX_VIDEO_BYTES : MAX_PHOTO_BYTES);
    if (file.size > maxAllowedBytes) {
      throw Object.assign(
        new Error(`File exceeds ${Math.round(maxAllowedBytes / (1024 * 1024))} MB mobile safety limit.`),
        { errorCategory: "local" }
      );
    }

    // For plain WebM (no Embedded Passport support), skip full rawBytes copy so video decoder has full RAM!
    if (sniff.kind === "video" && !supportsEmbedded) {
      $("workingTitle").textContent = "Analyzing video frames locally…";
      const vidRes = await runClient.verifyVideoFile(file, {
        shareLink: rawLink,
        networkPolicy: "online",
        signal: abortCtrl.signal,
      });
      renderVerifyResult(runId, {
        previewBlob: file,
        previewMediaKind: "video",
        res: vidRes,
        telemetryStats: telemetry.stats,
        networkNote: vidRes.networkUsed ? "Checked locally + read-only signed receipt" : "Checked strictly locally",
      });
      return;
    }

    // Read file bytes ONCE for JPEG/PNG/WebP/HEIF/MP4
    let rawBytes = new Uint8Array(await file.arrayBuffer());
    abortCtrl.signal.throwIfAborted();

    // 2. Check for Embedded ProofCam Passport FIRST on JPEG/MP4 (strict anti-downgrade ONLY when ProofCam marker exists!)
    let extracted = { hasEmbeddedPassport: false };
    if (supportsEmbedded) {
      const hasProofCamMarker =
        sniff.format === "jpeg"
          ? bytesContainPattern(rawBytes, PROOFCAM_PASSPORT_MAGIC)
          : bytesContainPattern(rawBytes, PROOFCAM_MP4_UUID_BYTES);
      try {
        extracted = await extractEmbeddedPassport(rawBytes);
      } catch (err) {
        if (
          err instanceof EmbeddedPassportError &&
          (err.code === "unsupported_container_profile" || !hasProofCamMarker)
        ) {
          extracted = { hasEmbeddedPassport: false };
        } else {
          renderVerifyResult(runId, {
            previewBlob: null,
            previewMediaKind: sniff.kind,
            res: {
              verdict: "embedded_passport_invalid",
              evidenceSource: "embedded_passport",
              errorDetail: `Embedded ProofCam Passport failed validation (${sanitizeDisplayText(err.code || err.message, 80)}). Refusing to downgrade.`,
              networkUsed: false,
            },
            telemetryStats: telemetry.stats,
            networkNote: "Embedded proof failed closed (no online downgrade)",
          });
          return;
        }
      }
    }

    if (extracted.hasEmbeddedPassport) {
      $("workingTitle").textContent = "Verifying proof inside file…";
      try {
        let embeddedRes;
        if (extracted.mediaKind === "video") {
          let capSecret = null;
          if (!rawLink) {
            const recoveredBlob = new Blob([extracted.registeredMediaBytes], { type: "video/mp4" });
            const vidMod = await import("/verifier/video_verify.js");
            const analyzed = await vidMod.streamAnalyzeVideoFile(recoveredBlob, {
              needWatermark: true,
              isCancelled: () => Boolean(abortCtrl.signal.aborted),
            });
            if (analyzed.wmResult?.found && analyzed.wmResult.payload?.length === 16) {
              capSecret = analyzed.wmResult.payload;
            }
          }
          embeddedRes = await runClient.verifyEmbeddedMediaBytes({
            mediaBytes: rawBytes,
            preExtracted: extracted,
            capabilitySecret: capSecret,
            link: rawLink,
            signal: abortCtrl.signal,
          });
        } else {
          let rgba = null;
          let width = 0;
          let height = 0;
          if (!rawLink) {
            const fullDim = inspectFullImageDimensions(extracted.registeredMediaBytes, "jpeg");
            if (!fullDim.found || fullDim.width > MAX_PREDECODE_DIM || fullDim.height > MAX_PREDECODE_DIM || fullDim.width * fullDim.height > MAX_PREDECODE_PIXELS) {
              throw new Error("Recovered JPEG dimensions are missing or exceed mobile safety limits.");
            }
            const dec = await decodeImageBytesBounded(extracted.registeredMediaBytes, "image/jpeg", abortCtrl.signal);
            rgba = dec.rgba;
            width = dec.width;
            height = dec.height;
          }
          embeddedRes = await runClient.verifyEmbeddedMediaBytes({
            mediaBytes: rawBytes,
            preExtracted: extracted,
            rgba,
            width,
            height,
            link: rawLink,
            signal: abortCtrl.signal,
          });
        }

        // CRITICAL: Preview strictly renders verified `registeredMediaBytes` (matching L1 integrity scope!)
        const previewBlob =
          embeddedRes.registeredMediaBytes instanceof Uint8Array
            ? new Blob([embeddedRes.registeredMediaBytes], {
                type: extracted.mediaKind === "video" ? "video/mp4" : "image/jpeg",
              })
            : null;
        renderVerifyResult(runId, {
          previewBlob,
          previewMediaKind: extracted.mediaKind,
          res: embeddedRes,
          telemetryStats: telemetry.stats,
          networkNote: "Verified locally from Embedded Passport",
        });
      } catch (err) {
        if (abortCtrl.signal.aborted) return;
        renderVerifyResult(runId, {
          previewBlob: null,
          previewMediaKind: extracted.mediaKind,
          res: {
            verdict: "embedded_passport_invalid",
            evidenceSource: "embedded_passport",
            errorDetail: sanitizeDisplayText(err?.message || "Embedded ProofCam verification failed.", 140),
            networkUsed: false,
          },
          telemetryStats: telemetry.stats,
          networkNote: "Embedded Passport verification failed closed",
        });
      }
      return;
    }

    // 3. No embedded Passport -> verify plain photo or video locally via public L1 SDK!
    if (sniff.kind === "video") {
      if (file.size > MAX_VIDEO_BYTES) {
        throw Object.assign(new Error(`Video exceeds ${Math.round(MAX_VIDEO_BYTES / (1024 * 1024))} MB limit.`), { errorCategory: "local" });
      }
      // Release rawBytes buffer BEFORE verifyVideoFile reads the file (prevents 2x RAM spike on WKWebView!)
      rawBytes = null;
      $("workingTitle").textContent = "Analyzing video frames locally…";
      const vidRes = await runClient.verifyVideoFile(file, {
        shareLink: rawLink,
        networkPolicy: "online",
        signal: abortCtrl.signal,
      });
      renderVerifyResult(runId, {
        previewBlob: file,
        previewMediaKind: "video",
        res: vidRes,
        telemetryStats: telemetry.stats,
        networkNote: vidRes.networkUsed ? "Checked locally + read-only signed receipt" : "Checked strictly locally",
      });
      return;
    }

    if (file.size > MAX_PHOTO_BYTES) {
      throw Object.assign(new Error(`Photo exceeds ${Math.round(MAX_PHOTO_BYTES / (1024 * 1024))} MB limit.`), { errorCategory: "local" });
    }
    // Full-buffer pre-decode dimension check for JPEG/WebP (blocks >64 KiB EXIF & standalone-marker bombs!)
    if (sniff.format === "jpeg" || sniff.format === "webp") {
      const fullDim = inspectFullImageDimensions(rawBytes, sniff.format);
      if (!fullDim.found) {
        throw Object.assign(new Error("Could not read valid image dimensions from file header."), { errorCategory: "local" });
      }
      if (fullDim.width > MAX_PREDECODE_DIM || fullDim.height > MAX_PREDECODE_DIM || fullDim.width * fullDim.height > MAX_PREDECODE_PIXELS) {
        throw Object.assign(
          new Error(`Image dimensions (${fullDim.width}×${fullDim.height}) exceed safe mobile decoding limits.`),
          { errorCategory: "local" }
        );
      }
    }

    $("workingTitle").textContent = "Decoding pixels & scanning watermark…";
    const { rgba, width, height } = await decodeImageBytesBounded(rawBytes, sniff.mime, abortCtrl.signal);
    const photoRes = await runClient.verifyPhotoPixels({
      rgba,
      width,
      height,
      fileBytes: rawBytes,
      shareLink: rawLink,
      signal: abortCtrl.signal,
    });
    renderVerifyResult(runId, {
      previewBlob: file,
      previewMediaKind: "photo",
      res: photoRes,
      telemetryStats: telemetry.stats,
      networkNote: photoRes.networkUsed ? "Checked locally + read-only signed receipt" : "Checked strictly locally",
    });
  } catch (err) {
    if (abortCtrl.signal.aborted || runId !== activeVerifyRunId) return;
    const isNet = err?.code === "E_UNAVAILABLE" || err?.code === "E_PRIMARY_HTTP" || err?.name === "TimeoutError";
    renderVerifyResult(runId, {
      previewBlob: null,
      previewMediaKind: "photo",
      res: {
        verdict: "verification_error",
        errorCategory: isNet ? "network" : (err?.errorCategory || "local"),
        errorDetail: sanitizeDisplayText(
          isNet
            ? "Could not reach ProofCam's signed receipt server right now. Check your connection and try again."
            : (err?.message || "Could not inspect this file locally."),
          160
        ),
        networkUsed: telemetry.stats.attempted > 0,
      },
      telemetryStats: telemetry.stats,
      networkNote: isNet ? "Network lookup unavailable" : "Stopped during local validation",
    });
  }
}

async function lookupProofile(rawHandle) {
  const runId = ++activeProofileRunId;
  if (activeProofileAbort) activeProofileAbort.abort();
  const abortCtrl = new AbortController();
  activeProofileAbort = abortCtrl;

  const clean = sanitizeDisplayText(rawHandle, 40).replace(/^@+/, "");
  const statusEl = $("proofileStatus");
  const cardEl = $("proofileResultCard");
  cardEl.classList.add("hidden");
  $("checkPhotoFromProofileBtn").dataset.handle = "";
  $("proofileHandleOut").textContent = "";
  $("proofileNameOut").textContent = "";

  if (!isValidHandleBody(clean)) {
    statusEl.textContent = "Enter a valid ProofCam @handle (2–32 letters, numbers, dots, underscores, or hyphens).";
    statusEl.classList.remove("hidden");
    return;
  }
  statusEl.textContent = `Checking @${clean}…`;
  statusEl.classList.remove("hidden");

  try {
    const data = await profileClient.fetchPublicCreatorProfile(clean, { signal: abortCtrl.signal });
    if (runId !== activeProofileRunId) return;
    if (!data || typeof data.handle !== "string") {
      statusEl.textContent = `No public Proofile found for @${clean}. Many users keep their Proofile private and share signed captures directly.`;
      return;
    }
    statusEl.classList.add("hidden");
    const canonHandle = normalizeHandleDisplay(data.handle) || `@${clean}`;
    const dispName = sanitizeDisplayText(data.display_name || "", 60);
    const avatarBase = dispName || canonHandle.slice(1);
    $("proofileAvatar").textContent = Array.from(avatarBase).slice(0, 2).join("").toUpperCase() || "PC";
    $("proofileHandleOut").textContent = canonHandle;
    $("proofileNameOut").textContent = dispName && dispName.toLowerCase() !== canonHandle.toLowerCase() ? dispName : "";

    const rawSocials = Array.isArray(data.verification?.social_accounts) ? data.verification.social_accounts : [];
    const confirmed = rawSocials.filter((a) => a && a.status === "confirmed");
    $("proofileBadge").textContent = confirmed.length > 0
      ? `✓ PROOFILE · ${confirmed.length} CONFIRMED`
      : "PROOFCAM PROOFILE";
    renderSocialPills($("proofileSocialGroup"), confirmed, {
      kickerText: "CONFIRMED ACCOUNTS",
      emptyText: "No connected social accounts are currently confirmed.",
      linkable: true,
    });
    $("checkPhotoFromProofileBtn").dataset.handle = canonHandle;
    cardEl.classList.remove("hidden");
    bridge.haptic("success");
  } catch (err) {
    if (abortCtrl.signal.aborted || runId !== activeProofileRunId) return;
    statusEl.textContent = sanitizeDisplayText(err?.message || "Could not load Proofile right now.", 120);
  }
}

function extractApiErrorMessage(body, fallback) {
  if (body && typeof body.error === "object" && body.error !== null) {
    return body.error.message || body.error.code || fallback;
  }
  if (typeof body?.message === "string" && body.message) return body.message;
  if (typeof body?.error === "string" && body.error) return body.error;
  return fallback;
}

async function loadIncomingLiveRequest(requestId) {
  if (!liveRequestsEnabled || !LIVE_REQ_ID_RE.test(requestId)) return;
  const runId = ++activeLiveReqRunId;
  if (activeLiveReqAbort) activeLiveReqAbort.abort();
  const ctrl = new AbortController();
  activeLiveReqAbort = ctrl;

  setMode("request");
  const fb = $("liveReqFeedback");
  fb.classList.add("hidden");
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    const res = await fetch(`/api/live-requests/${encodeURIComponent(requestId.toLowerCase())}`, {
      method: "GET",
      credentials: "omit",
      redirect: "error",
      headers: { Accept: "application/json" },
      signal: ctrl.signal,
    });
    const body = await res.json().catch(() => ({}));
    if (runId !== activeLiveReqRunId) return;
    if (!res.ok || !body.request_id || !LIVE_REQ_ID_RE.test(String(body.request_id))) {
      throw new Error(extractApiErrorMessage(body, "Live proof request not found or expired."));
    }
    activeLiveRequest = body;
    const shareUrl = `${publicWebOrigin}/live-request/${encodeURIComponent(body.request_id)}`;
    $("liveReqCardKicker").textContent = body.status === "expired"
      ? "LIVE PROOF REQUEST · EXPIRED"
      : (body.status === "fulfilled" ? "LIVE PROOF REQUEST · RESPONSE REGISTERED" : "LIVE PROOF REQUEST · WAITING FOR CAPTURE");
    $("liveReqPromptOut").textContent = sanitizeDisplayText(body.prompt_text || "Take a fresh live photo right now", 120);
    $("liveReqMetaOut").textContent = `Status: ${sanitizeDisplayText(body.status, 24)} · Expires ${sanitizeDisplayText(body.expires_at, 40)}${body.expected_handle ? ` · Expected ${sanitizeDisplayText(body.expected_handle, 40)}` : ""}`;
    $("liveReqLinkOut").textContent = shareUrl;
    $("liveReqComingSoonCard").classList.add("hidden");
    $("liveReqCreateCard").classList.add("hidden");
    $("liveReqActiveCard").classList.remove("hidden");
  } catch (err) {
    if (ctrl.signal.aborted || runId !== activeLiveReqRunId) return;
    fb.textContent = sanitizeDisplayText(err?.message || "Could not load live proof request.", 140);
    fb.classList.remove("hidden");
  } finally {
    clearTimeout(timer);
  }
}

async function createLiveProofRequest(ev) {
  ev.preventDefault();
  if (!liveRequestsEnabled) return;
  const feedback = $("liveReqFeedback");
  feedback.classList.add("hidden");
  const promptKey = $("liveReqPrompt").value;
  const rawInput = sanitizeDisplayText($("liveReqExpectedHandle").value || "", 40).trim();
  const rawExpected = rawInput.startsWith("@") ? rawInput.slice(1) : rawInput;
  if (rawExpected && !isValidHandleBody(rawExpected)) {
    feedback.textContent = "Expected @handle must be 2–32 valid characters (or leave blank).";
    feedback.classList.remove("hidden");
    return;
  }

  $("createLiveReqBtn").disabled = true;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 10000);
  try {
    const res = await fetch("/api/live-requests", {
      method: "POST",
      credentials: "omit",
      redirect: "error",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-ProofCam-Tg": "1",
      },
      body: JSON.stringify({
        media_kind: "photo",
        prompt_key: promptKey,
        expected_handle: rawExpected ? `@${rawExpected}` : null,
      }),
      signal: ctrl.signal,
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(extractApiErrorMessage(body, `HTTP ${res.status}`));
    }
    const reqId = String(body.request_id || "").toLowerCase();
    if (!LIVE_REQ_ID_RE.test(reqId)) {
      throw new Error("Server returned an invalid request identifier.");
    }
    activeLiveRequest = body;
    const shareUrl = `${publicWebOrigin}/live-request/${encodeURIComponent(reqId)}`;
    $("liveReqCardKicker").textContent = "LIVE PROOF REQUEST READY";
    $("liveReqPromptOut").textContent = sanitizeDisplayText(body.prompt_text || "Take a fresh live photo right now", 120);
    $("liveReqMetaOut").textContent = `Expires at ${sanitizeDisplayText(body.expires_at, 40)}${body.expected_handle ? ` · Expected ${sanitizeDisplayText(body.expected_handle, 40)}` : ""}`;
    $("liveReqLinkOut").textContent = shareUrl;
    $("liveReqCreateCard").classList.add("hidden");
    $("liveReqActiveCard").classList.remove("hidden");
    bridge.haptic("success");
  } catch (err) {
    feedback.textContent = sanitizeDisplayText(err?.message || "Could not create live proof request right now.", 140);
    feedback.classList.remove("hidden");
  } finally {
    clearTimeout(timer);
    $("createLiveReqBtn").disabled = false;
  }
}

async function copyTextSafe(txt) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    try {
      await navigator.clipboard.writeText(txt);
      return true;
    } catch {}
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = txt;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    document.body.append(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return Boolean(ok);
  } catch {
    return false;
  }
}

// Wire tab click + keyboard Arrow/Home/End roving tabindex navigation
const tabEls = Array.from(document.querySelectorAll(".tg-nav-tab"));
for (const tab of tabEls) {
  tab.addEventListener("click", () => setMode(tab.dataset.mode));
  tab.addEventListener("keydown", (ev) => {
    const idx = tabEls.indexOf(tab);
    let nextIdx = -1;
    if (ev.key === "ArrowRight") nextIdx = (idx + 1) % tabEls.length;
    else if (ev.key === "ArrowLeft") nextIdx = (idx - 1 + tabEls.length) % tabEls.length;
    else if (ev.key === "Home") nextIdx = 0;
    else if (ev.key === "End") nextIdx = tabEls.length - 1;
    if (nextIdx >= 0) {
      ev.preventDefault();
      const target = tabEls[nextIdx];
      setMode(target.dataset.mode);
      target.focus();
    }
  });
}

$("brandHomeBtn").addEventListener("click", () => {
  setMode("verify");
  resetVerifyView({ clearExpected: true });
});
$("chooseMediaBtn").addEventListener("click", () => $("mediaInput").click());
$("mediaInput").addEventListener("change", (ev) => {
  const f = ev.target.files?.[0];
  if (f) handleSelectedFile(f);
});
$("cancelVerifyBtn").addEventListener("click", () => resetVerifyView({ clearExpected: false }));
$("checkAnotherBtn").addEventListener("click", () => resetVerifyView({ clearExpected: false }));
$("clearExpectedBtn").addEventListener("click", () => setExpectedHandle(null));
$("previewImg").addEventListener("click", () => $("previewImg").classList.toggle("expanded"));
$("openCreatorProofileBtn").addEventListener("click", () => {
  if (!activeResultCreatorHandle) return;
  setMode("proofile");
  $("proofileHandleInput").value = activeResultCreatorHandle;
  lookupProofile(activeResultCreatorHandle);
});
$("proofileSearchForm").addEventListener("submit", (ev) => {
  ev.preventDefault();
  lookupProofile($("proofileHandleInput").value);
});
$("checkPhotoFromProofileBtn").addEventListener("click", () => {
  const h = $("checkPhotoFromProofileBtn").dataset.handle;
  setMode("verify");
  resetVerifyView({ clearExpected: true });
  if (h) setExpectedHandle(h);
});
$("liveReqForm").addEventListener("submit", createLiveProofRequest);
$("copyLiveReqBtn").addEventListener("click", async () => {
  const txt = $("liveReqLinkOut").textContent || "";
  if (!txt) return;
  const ok = await copyTextSafe(txt);
  const fb = $("liveReqCopyFeedback");
  clearTimeout(copyBtnTimer);
  if (ok) {
    $("copyLiveReqBtn").textContent = "✓ Link copied";
    fb.classList.add("hidden");
    copyBtnTimer = setTimeout(() => { $("copyLiveReqBtn").textContent = "Copy request link"; }, 2000);
  } else {
    fb.textContent = "Tap and hold the link box above to copy manually.";
    fb.classList.remove("hidden");
  }
});
$("shareLiveReqBtn").addEventListener("click", () => {
  if (!activeLiveRequest) return;
  const shareUrl = $("liveReqLinkOut").textContent || "";
  const promptText = $("liveReqPromptOut").textContent || "ProofCam live proof request";
  const ok = bridge.openShareUrl(`📸 ProofCam Live Proof Request: "${promptText}"`, shareUrl);
  if (!ok) $("copyLiveReqBtn").click();
});
$("newLiveReqBtn").addEventListener("click", () => {
  activeLiveRequest = null;
  $("liveReqActiveCard").classList.add("hidden");
  $("liveReqCreateCard").classList.remove("hidden");
});

// Clean up active decoders, timers, and object URLs on pagehide (WKWebView memory safety!)
window.addEventListener("pagehide", () => {
  if (activeVerifyAbort) activeVerifyAbort.abort();
  if (activeProofileAbort) activeProofileAbort.abort();
  if (activeLiveReqAbort) activeLiveReqAbort.abort();
  revokePreview();
});

// Fetch server capability config (so unfinished H85 stays honestly gated until enabled)
async function bootMiniApp() {
  const startIntent = parseStartIntent();
  try {
    const cfgRes = await globalThis.fetch("/api/config", { credentials: "omit", redirect: "error" });
    if (cfgRes.ok) {
      const cfg = await cfgRes.json();
      liveRequestsEnabled = Boolean(cfg?.live_requests_enabled);
      if (typeof cfg?.public_web_origin === "string" && cfg.public_web_origin.startsWith("https://")) {
        publicWebOrigin = cfg.public_web_origin.replace(/\/+$/, "");
      }
    }
  } catch {}

  $("tabRequest").textContent = liveRequestsEnabled ? "Live request" : "Live · Soon";
  $("liveReqComingSoonCard").classList.toggle("hidden", liveRequestsEnabled);
  $("liveReqCreateCard").classList.toggle("hidden", !liveRequestsEnabled);

  if (startIntent.kind === "profile") {
    setMode("proofile");
    $("proofileHandleInput").value = startIntent.handle;
    lookupProofile(startIntent.handle);
  } else if (startIntent.kind === "tab_proofile") {
    setMode("proofile");
  } else if (startIntent.kind === "expected") {
    setExpectedHandle(startIntent.handle);
  } else if (startIntent.kind === "live_request") {
    if (liveRequestsEnabled) {
      loadIncomingLiveRequest(startIntent.requestId);
    } else {
      setMode("request");
    }
  }
  globalThis.__proofcamTgReady = true;
}

bootMiniApp();
