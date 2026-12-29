/**
 * Independent L2 Reference App ("ProofCam Workbench" — Milestone H35.1).
 * Strict public SDK boundary: imports ONLY from `sdk/index.mjs` (zero internal verifier imports!).
 *
 * Security & Resource Invariants:
 * - One active verification generation (`activeController`); aborts stale runs cleanly (including on pagehide).
 * - Four-state Passport machine (`none` | `reading` | `ready` | `invalid`); invalid Passports
 *   never silently fall back to online verification.
 * - Strict creator attribution gating: displays/serializes creator ONLY when `findings.attribution === "verified"`.
 * - Single revocable Blob URL for local video preview; thumbnail canvas always cleared on invalidation &
 *   before every seek; pending seek listeners & timers explicitly cancelled when superseded.
 * - Interactive video timeline consumes SDK `result.timeline.segments` directly (never fabricates or
 *   recomputes classifications in L2!).
 */

import {
  MAX_PASSPORT_BYTES,
  MAX_PHOTO_BYTES,
  MAX_PHOTO_DIMENSION,
  MAX_PHOTO_PIXELS,
  MAX_VIDEO_BYTES,
  ProofCamL1Client,
  getTrustEnvironmentInfo,
  isVideoFile,
} from "../../index.mjs";

const envBadge = document.getElementById("envBadge");
const devBanner = document.getElementById("devBanner");
const unprovisionedBanner = document.getElementById("unprovisionedBanner");
const dropzone = document.getElementById("dropzone");
const mediaLimitsLine = document.getElementById("mediaLimitsLine");
const selectedFileLabel = document.getElementById("selectedFileLabel");
const envSelect = document.getElementById("envSelect");
const primaryUrlInput = document.getElementById("primaryUrl");
const mirrorUrlInput = document.getElementById("mirrorUrl");
const shareLinkInput = document.getElementById("shareLinkInput");
const passportInput = document.getElementById("passportInput");
const passportStateLine = document.getElementById("passportStateLine");
const clearPassportBtn = document.getElementById("clearPassportBtn");
const mediaInput = document.getElementById("mediaInput");
const verifyBtn = document.getElementById("verifyBtn");
const cancelBtn = document.getElementById("cancelBtn");
const mobileVerifyBar = document.getElementById("mobileVerifyBar");
const mobileBarMeta = document.getElementById("mobileBarMeta");
const mobileVerifyBtn = document.getElementById("mobileVerifyBtn");
const statusLine = document.getElementById("statusLine");
const resultSection = document.getElementById("resultSection");
const verdictDot = document.getElementById("verdictDot");
const verdictHeadline = document.getElementById("verdictHeadline");
const verdictPill = document.getElementById("verdictPill");
const resultEnvTag = document.getElementById("resultEnvTag");
const creatorLine = document.getElementById("creatorLine");
const summaryLine = document.getElementById("summaryLine");
const warningBox = document.getElementById("warningBox");
const sourceLine = document.getElementById("sourceLine");
const findingsGrid = document.getElementById("findingsGrid");
const devJsonPre = document.getElementById("devJsonPre");

// H35.3 Interactive Video Timeline DOM
const videoWorkbenchPanel = document.getElementById("videoWorkbenchPanel");
const previewVideo = document.getElementById("previewVideo");
const timelineHeading = document.getElementById("timelineHeading");
const timelineRangeLabel = document.getElementById("timelineRangeLabel");
const videoTimelineBar = document.getElementById("videoTimelineBar");
const videoTimelineLegend = document.getElementById("videoTimelineLegend");
const videoAudioNotice = document.getElementById("videoAudioNotice");
const timelineInspector = document.getElementById("timelineInspector");
const segmentThumbCanvas = document.getElementById("segmentThumbCanvas");
const inspectorThumbStatus = document.getElementById("inspectorThumbStatus");
const inspectorTitle = document.getElementById("inspectorTitle");
const inspectorBadge = document.getElementById("inspectorBadge");
const inspectorTimes = document.getElementById("inspectorTimes");
const inspectorMetricsBody = document.getElementById("inspectorMetricsBody");

// Derive displayed limits directly from public SDK constants (never drift!)
if (mediaLimitsLine) {
  const photoMiB = Math.round(MAX_PHOTO_BYTES / (1024 * 1024));
  const photoMP = Math.round(MAX_PHOTO_PIXELS / 1_000_000);
  const videoMiB = Math.round(MAX_VIDEO_BYTES / (1024 * 1024));
  mediaLimitsLine.textContent = `Photos ≤ ${photoMiB} MiB (${photoMP} MP) · Videos ≤ ${videoMiB} MiB`;
}

// Single authoritative selection & active-run state (never read stale DOM file inputs)
let activeFile = null;
let passportState = "none"; // "none" | "reading" | "ready" | "invalid"
let passportSelectionId = 0;
let activePassportText = null;
let activeController = null;
let currentEnvReady = true;

// Single revocable video preview URL + strict seek/thumbnail lifecycle cleanup
let activeVideoBlobUrl = null;
let seekCaptureGeneration = 0;
let activeSeekCleanup = null;

function clearThumbnailCanvas(statusText = "") {
  if (segmentThumbCanvas) {
    const ctx = segmentThumbCanvas.getContext("2d");
    if (ctx) {
      ctx.fillStyle = "#070914";
      ctx.fillRect(0, 0, segmentThumbCanvas.width, segmentThumbCanvas.height);
    }
  }
  if (inspectorThumbStatus) {
    inspectorThumbStatus.textContent = statusText;
    inspectorThumbStatus.classList.toggle("hidden", !statusText);
  }
}

function cancelPendingSeek() {
  seekCaptureGeneration += 1;
  if (typeof activeSeekCleanup === "function") {
    try { activeSeekCleanup(); } catch {}
    activeSeekCleanup = null;
  }
}

function revokeVideoPreview() {
  cancelPendingSeek();
  clearThumbnailCanvas("");
  if (previewVideo) {
    try { previewVideo.pause(); } catch {}
    previewVideo.removeAttribute("src");
    previewVideo.load();
  }
  if (activeVideoBlobUrl) {
    URL.revokeObjectURL(activeVideoBlobUrl);
    activeVideoBlobUrl = null;
  }
  videoWorkbenchPanel?.classList.add("hidden");
  timelineInspector?.classList.add("hidden");
  videoTimelineBar?.replaceChildren();
}

function handlePageTeardown() {
  if (activeController) {
    try { activeController.abort(); } catch {}
    activeController = null;
  }
  revokeVideoPreview();
}

window.addEventListener("pagehide", handlePageTeardown);
window.addEventListener("beforeunload", handlePageTeardown);

function canVerifyNow() {
  return (
    Boolean(activeFile) &&
    currentEnvReady &&
    !activeController &&
    (passportState === "none" || passportState === "ready")
  );
}

function syncMobileVerifyBar() {
  if (!mobileVerifyBar || !mobileVerifyBtn || !mobileBarMeta) return;
  const resultsVisible = resultSection && !resultSection.classList.contains("hidden");
  const show = canVerifyNow() && !resultsVisible;
  mobileVerifyBar.classList.toggle("hidden", !show);
  mobileVerifyBtn.disabled = !show;
  if (show) {
    mobileBarMeta.textContent =
      passportState === "ready"
        ? "Passport loaded · Offline"
        : `${activeFile?.name || "Media ready"} · Local`;
  }
}

if (primaryUrlInput && !primaryUrlInput.value) {
  primaryUrlInput.value = location.origin;
}

function setStatus(msg) {
  if (!statusLine) return;
  statusLine.textContent = msg;
  statusLine.classList.remove("hidden");
}

function setPassportBanner(text, cls = "") {
  if (!passportStateLine) return;
  passportStateLine.textContent = text;
  passportStateLine.className = cls ? `passport-state-line ${cls}` : "passport-state-line";
}

function redactError(err) {
  return String(err instanceof Error ? err.message : err)
    .replace(/#s=[A-Za-z0-9_-]+/g, "#s=[REDACTED]")
    .replace(/([?&]s=)[A-Za-z0-9_-]+/g, "$1[REDACTED]");
}

function formatTimecode(sec) {
  const s = Math.max(0, Math.floor(Number(sec) || 0));
  const mm = String(Math.floor(s / 60)).padStart(2, "0");
  const ss = String(s % 60).padStart(2, "0");
  return `${mm}:${ss}`;
}

function formatTimecodeMs(ms, { forceTenths = false } = {}) {
  const clamped = Math.max(0, Math.round(Number(ms) || 0));
  const wholeSec = Math.floor(clamped / 1000);
  const tenths = Math.floor((clamped % 1000) / 100);
  const mm = String(Math.floor(wholeSec / 60)).padStart(2, "0");
  const ss = String(wholeSec % 60).padStart(2, "0");
  return !forceTenths && tenths === 0 ? `${mm}:${ss}` : `${mm}:${ss}.${tenths}`;
}

function formatSegmentButtonLabel(seg) {
  if (typeof seg.startMs === "number" && typeof seg.endMs === "number") {
    const durMs = seg.endMs - seg.startMs;
    if (durMs !== 1000 || seg.startMs % 1000 !== 0) {
      return `${formatTimecodeMs(seg.startMs, { forceTenths: true })}–${formatTimecodeMs(seg.endMs, { forceTenths: true })}`;
    }
    return formatTimecode(seg.startMs / 1000);
  }
  return formatTimecode(seg.candSec);
}

function getCustomTrustRegistry() {
  return globalThis.__PROOFCAM_L2_TRUST_REGISTRY__ || null;
}

function updateEnvironmentUI() {
  const env = String(envSelect?.value || "development").toLowerCase();
  const info = getTrustEnvironmentInfo(env, getCustomTrustRegistry());
  currentEnvReady = info.ready;

  envBadge.textContent = env.toUpperCase();
  if (env === "development") {
    envBadge.className = "env-badge dev";
    devBanner.classList.remove("hidden");
    unprovisionedBanner.classList.add("hidden");
  } else if (info.ready) {
    envBadge.className = "env-badge prod";
    devBanner.classList.add("hidden");
    unprovisionedBanner.classList.add("hidden");
  } else {
    envBadge.className = "env-badge unprovisioned";
    devBanner.classList.add("hidden");
    unprovisionedBanner.classList.remove("hidden");
  }

  verifyBtn.disabled = !canVerifyNow();
  syncMobileVerifyBar();
}

function invalidateVerification({ clearFile = false, notice = null } = {}) {
  if (activeController) {
    activeController.abort();
    activeController = null;
  }
  revokeVideoPreview();
  if (clearFile) {
    activeFile = null;
    selectedFileLabel.classList.add("hidden");
    selectedFileLabel.textContent = "";
  }
  resultSection.classList.add("hidden");
  warningBox.classList.add("hidden");
  warningBox.textContent = "";
  devJsonPre.textContent = "";
  cancelBtn.classList.add("hidden");
  verifyBtn.disabled = !canVerifyNow();
  syncMobileVerifyBar();
  if (notice) {
    setStatus(notice);
  }
}

function selectMedia(file) {
  invalidateVerification({ clearFile: false });
  activeFile = file || null;
  verifyBtn.disabled = !canVerifyNow();
  syncMobileVerifyBar();

  if (activeFile) {
    const kb = Math.max(1, Math.round(activeFile.size / 1024));
    selectedFileLabel.textContent = `${activeFile.name || "pasted-media"} · ${kb} KB`;
    selectedFileLabel.classList.remove("hidden");
    setStatus(`Ready to verify "${activeFile.name || "pasted-media"}" locally.`);
  } else {
    selectedFileLabel.classList.add("hidden");
    selectedFileLabel.textContent = "";
  }
}

async function decodeImageFileToRgba(file, signal) {
  signal?.throwIfAborted?.();
  if (file.size > MAX_PHOTO_BYTES) {
    throw new Error(`Photo exceeds ${Math.round(MAX_PHOTO_BYTES / (1024 * 1024))} MiB local decoding limit`);
  }
  if (file.type && !file.type.startsWith("image/")) {
    throw new Error(`Unsupported file type: ${file.type}`);
  }
  let bmp;
  try {
    bmp = await createImageBitmap(file);
  } catch {
    throw new Error("Unsupported or unreadable image format");
  }
  try {
    signal?.throwIfAborted?.();
    if (bmp.width > MAX_PHOTO_DIMENSION || bmp.height > MAX_PHOTO_DIMENSION) {
      throw new Error(`Image dimensions (${bmp.width}x${bmp.height}) exceed ${MAX_PHOTO_DIMENSION}px safety limit`);
    }
    if (bmp.width * bmp.height > MAX_PHOTO_PIXELS) {
      throw new Error(`Image pixel count (${bmp.width * bmp.height}) exceeds 24 MP safety limit`);
    }
    const canvas = document.createElement("canvas");
    canvas.width = bmp.width;
    canvas.height = bmp.height;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    ctx.drawImage(bmp, 0, 0);
    const imgData = ctx.getImageData(0, 0, bmp.width, bmp.height);
    return { width: bmp.width, height: bmp.height, rgba: new Uint8Array(imgData.data.buffer) };
  } finally {
    bmp.close();
  }
}

function describeVerdict(verdict) {
  const v = String(verdict || "");
  switch (v) {
    case "green_exact_file_verified":
      return { tone: "green", headline: "Exact file verified", summary: "This file matches the signed original byte for byte." };
    case "green_exact_video_verified":
      return { tone: "green", headline: "Exact video verified", summary: "This video file matches the signed original byte for byte." };
    case "blue_strong_match":
      return { tone: "blue", headline: "Strong visual match", summary: "This copy visually matches a signed ProofCam photograph (likely recompressed or resized)." };
    case "blue_strong_video_match":
      return { tone: "blue", headline: "Strong video match", summary: "Sampled frames match a signed ProofCam video recording." };
    case "blue_partial_video_match":
      return { tone: "blue", headline: "Trimmed video match", summary: "This clip matches a continuous segment of a signed ProofCam recording." };
    case "blue_ambiguous_video_match":
      return { tone: "blue", headline: "Visual video match (ambiguous position)", summary: "Sampled frames visually match a signed recording, but the exact source offset could not be uniquely determined." };
    case "amber_visual_differences":
    case "amber_video_visual_differences":
      return { tone: "amber", headline: "Visual differences detected", summary: "A record was found, but this copy differs visually from the signed original. Creator attribution is withheld." };
    case "conflict_association":
      return { tone: "conflict", headline: "Conflicting record association", summary: "The embedded watermark disagrees with the supplied verification link." };
    case "gray_no_record":
      return { tone: "gray", headline: "No ProofCam record found", summary: "No matching ProofCam signature or embedded watermark was detected in this file." };
    default:
      return { tone: "gray", headline: "Verification inconclusive", summary: "Could not establish a clear match against a signed record." };
  }
}

function formatProgress(progress) {
  if (typeof progress === "string" && progress.trim()) {
    return progress;
  }
  if (progress && typeof progress.fraction === "number" && Number.isFinite(progress.fraction)) {
    return `Analyzing video locally: ${Math.round(progress.fraction * 100)}%`;
  }
  return "Analyzing video locally (zero uploads)...";
}

function drawSelectedFrameThumbnail(videoEl) {
  if (!segmentThumbCanvas || !videoEl || videoEl.readyState < 2 || !videoEl.videoWidth) return false;
  const ctx = segmentThumbCanvas.getContext("2d");
  if (!ctx) return false;
  ctx.fillStyle = "#070914";
  ctx.fillRect(0, 0, segmentThumbCanvas.width, segmentThumbCanvas.height);
  const scale = Math.min(segmentThumbCanvas.width / videoEl.videoWidth, segmentThumbCanvas.height / videoEl.videoHeight);
  const dw = Math.round(videoEl.videoWidth * scale);
  const dh = Math.round(videoEl.videoHeight * scale);
  const dx = Math.floor((segmentThumbCanvas.width - dw) / 2);
  const dy = Math.floor((segmentThumbCanvas.height - dh) / 2);
  try {
    ctx.drawImage(videoEl, dx, dy, dw, dh);
    return true;
  } catch {
    clearThumbnailCanvas("Frame preview unavailable");
    return false;
  }
}

/**
 * Bounded, generation-checked frame capture (P1-3):
 * - Always clears previous thumbnail pixels BEFORE seeking
 * - Explicitly removes all superseded listeners & timeout timers
 * - Never draws synchronously before `seeked` completes
 * - Handles decode errors and timeouts cleanly without disturbing the cryptographic verdict
 */
function seekVideoAndDraw(targetSec) {
  cancelPendingSeek();
  clearThumbnailCanvas("Loading sampled frame…");
  if (!previewVideo || !activeVideoBlobUrl) {
    clearThumbnailCanvas("Frame preview unavailable");
    return;
  }

  const gen = seekCaptureGeneration;
  const expectedUrl = activeVideoBlobUrl;
  let raf1 = null;
  let raf2 = null;
  let vfcHandle = null;
  let timeoutId = null;

  const isStale = () => gen !== seekCaptureGeneration || activeVideoBlobUrl !== expectedUrl || previewVideo.src !== expectedUrl;

  const cleanup = () => {
    previewVideo.removeEventListener("loadedmetadata", onMetadata);
    previewVideo.removeEventListener("seeked", onSeeked);
    previewVideo.removeEventListener("error", onError);
    if (timeoutId !== null) { clearTimeout(timeoutId); timeoutId = null; }
    if (raf1 !== null) { cancelAnimationFrame(raf1); raf1 = null; }
    if (raf2 !== null) { cancelAnimationFrame(raf2); raf2 = null; }
    if (vfcHandle !== null && typeof previewVideo.cancelVideoFrameCallback === "function") {
      try { previewVideo.cancelVideoFrameCallback(vfcHandle); } catch {}
      vfcHandle = null;
    }
    if (activeSeekCleanup === cleanup) activeSeekCleanup = null;
  };
  activeSeekCleanup = cleanup;

  const failPreview = () => {
    if (isStale()) return;
    cleanup();
    clearThumbnailCanvas("Frame preview unavailable");
  };

  const commitFrame = () => {
    if (isStale()) return;
    cleanup();
    const ok = drawSelectedFrameThumbnail(previewVideo);
    if (ok) {
      if (inspectorThumbStatus) {
        inspectorThumbStatus.textContent = "";
        inspectorThumbStatus.classList.add("hidden");
      }
    } else {
      clearThumbnailCanvas("Frame preview unavailable");
    }
  };

  const onError = () => failPreview();

  const onSeeked = () => {
    if (isStale()) return;
    previewVideo.removeEventListener("seeked", onSeeked);
    // Double-rAF after seeked ensures Chromium & Safari paint the decoded frame reliably for paused videos
    raf1 = requestAnimationFrame(() => {
      if (isStale()) return;
      raf2 = requestAnimationFrame(() => {
        if (isStale()) return;
        commitFrame();
      });
    });
  };

  const performSeek = () => {
    if (isStale()) return;
    const dur = Number.isFinite(previewVideo.duration) && previewVideo.duration > 0 ? previewVideo.duration : null;
    const maxT = dur !== null ? Math.max(0, dur - 0.04) : Math.max(0, Number(targetSec) || 0);
    const clamped = Math.max(0, Math.min(maxT, Number(targetSec) || 0));
    previewVideo.addEventListener("seeked", onSeeked, { once: true });
    try {
      previewVideo.pause();
      if (Math.abs(previewVideo.currentTime - clamped) < 0.005 && previewVideo.readyState >= 2) {
        // Already positioned on the exact target frame: still wait a paint tick cleanly
        previewVideo.removeEventListener("seeked", onSeeked);
        raf1 = requestAnimationFrame(() => commitFrame());
      } else {
        previewVideo.currentTime = clamped;
      }
    } catch {
      failPreview();
    }
  };

  const onMetadata = () => {
    if (isStale()) return;
    previewVideo.removeEventListener("loadedmetadata", onMetadata);
    performSeek();
  };

  previewVideo.addEventListener("error", onError, { once: true });
  timeoutId = setTimeout(failPreview, 3000);

  if (previewVideo.readyState >= 1) {
    performSeek();
  } else {
    previewVideo.addEventListener("loadedmetadata", onMetadata, { once: true });
  }
}

function renderVideoTimeline(res, file) {
  revokeVideoPreview();
  if (!file || !isVideoFile(file) || !res.timeline) return;

  const tl = res.timeline;
  const isExact = Boolean(res.exactFileMatch);
  const ambiguous = Boolean(tl.alignmentAmbiguous);
  const sourceDur = Number(tl.sourceDurationSec || 0);
  const candDur = Number(tl.candidateDurationSec || sourceDur || 0);

  activeVideoBlobUrl = URL.createObjectURL(file);
  previewVideo.src = activeVideoBlobUrl;
  videoWorkbenchPanel.classList.remove("hidden");

  timelineHeading.textContent = isExact ? "EXACT SIGNED VIDEO TIMELINE" : "SAMPLED VIDEO EVIDENCE TIMELINE";
  timelineRangeLabel.textContent = `${formatTimecodeMs(0)} — ${formatTimecodeMs(candDur * 1000)}`;

  // Consume verified segments directly from SDK `res.timeline.segments` (zero fabrication!)
  const displaySegments = Array.isArray(tl.segments) ? tl.segments : [];

  // P1-1 Honest audio disclosure using authoritative SDK status (`no_audio_track` vs `covered_by_exact_file`) + detail
  const audioStatus = res.findings?.audioIntegrity || "unverified";
  const audioDetail = res.findings?.audioIntegrityDetail || null;
  if (isExact) {
    videoAudioNotice.className = "video-audio-notice verified";
    if (audioStatus === "no_audio_track") {
      videoAudioNotice.textContent = "Exact file verified byte-for-byte. The signed recording contains no audio track.";
    } else if (audioDetail === "exact_with_audio") {
      videoAudioNotice.textContent = "Exact file verified byte-for-byte, including the signed audio track.";
    } else {
      videoAudioNotice.textContent = "Exact file verified byte-for-byte, including any audio present.";
    }
  } else {
    videoAudioNotice.className = "video-audio-notice";
    const alignNote = ambiguous
      ? " Source offset is ambiguous — exact source timestamps are intentionally omitted."
      : Number.isInteger(tl.sourceStartSec) && Number.isInteger(tl.sourceEndSec) && res.verdict === "blue_partial_video_match"
        ? ` Aligned to signed source ${formatTimecode(tl.sourceStartSec)}–${formatTimecode(tl.sourceEndSec)} of ${formatTimecodeMs(sourceDur * 1000)}.`
        : "";
    videoAudioNotice.textContent = `Audio authenticity is not verified on re-encoded, trimmed, or derivative copies.${alignNote}`;
  }

  const matchedCount = Number(tl.matchedCount || 0);
  const alteredCount = Array.isArray(tl.alteredSeconds) ? tl.alteredSeconds.length : 0;
  videoTimelineLegend.textContent = isExact
    ? `All ${displaySegments.length} signed segment(s) verified byte-for-byte. Select any segment to inspect.`
    : `${matchedCount} matched · ${alteredCount} differing sampled segment(s) out of ${displaySegments.length}. Select any segment to seek.`;

  const frag = document.createDocumentFragment();
  const buttons = [];

  const selectSegment = (seg, btnEl, { focusBtn = false } = {}) => {
    for (const b of buttons) {
      const active = b === btnEl;
      b.classList.toggle("active", active);
      b.setAttribute("aria-pressed", active ? "true" : "false");
    }
    btnEl.scrollIntoView?.({ inline: "nearest", block: "nearest" });
    if (focusBtn) btnEl.focus();

    const segLabel = formatSegmentButtonLabel(seg);
    inspectorTitle.textContent = `Candidate ${segLabel}`;

    const st = String(seg.status || "matched");
    if (st === "exact") {
      inspectorBadge.className = "inspector-badge exact";
      inspectorBadge.textContent = "Exact match";
    } else if (st === "matched") {
      inspectorBadge.className = "inspector-badge";
      inspectorBadge.textContent = "Visual match";
    } else if (st === "outside_source") {
      inspectorBadge.className = "inspector-badge altered";
      inspectorBadge.textContent = "Outside signed clip";
    } else {
      inspectorBadge.className = "inspector-badge altered";
      inspectorBadge.textContent = "Differences detected";
    }

    if (ambiguous) {
      inspectorTimes.textContent = `Candidate: ${segLabel} · Source position omitted (ambiguous alignment)`;
    } else if (st === "exact" && typeof seg.startMs === "number" && typeof seg.endMs === "number") {
      const fractional = (seg.endMs - seg.startMs) !== 1000 || seg.startMs % 1000 !== 0;
      const anchorSecText = typeof seg.anchorMs === "number" ? ` · Signed anchor: ${(seg.anchorMs / 1000).toFixed(2)}s` : "";
      inspectorTimes.textContent = `Signed segment ${formatTimecodeMs(seg.startMs, { forceTenths: fractional })}–${formatTimecodeMs(seg.endMs, { forceTenths: fractional })}${anchorSecText}`;
    } else if (Number.isInteger(seg.sourceSec)) {
      inspectorTimes.textContent = `Candidate: ${segLabel} → Signed source: ${formatTimecode(seg.sourceSec)}`;
    } else {
      inspectorTimes.textContent = `Candidate: ${segLabel} · No corresponding signed source second`;
    }

    const metricParts = [];
    if (st === "exact") {
      metricParts.push("SHA-256 byte-exact MP4 match (visual distance comparison not needed)");
      if (typeof seg.anchorMs === "number") metricParts.push(`signedAnchorMs: ${seg.anchorMs}`);
    } else {
      if (typeof seg.tileMean === "number") metricParts.push(`tileMean: ${seg.tileMean}`);
      if (typeof seg.top2TileMean === "number") metricParts.push(`top2TileMean: ${seg.top2TileMean}`);
      if (typeof seg.divergentTiles === "number") metricParts.push(`divergentTiles: ${seg.divergentTiles}`);
      if (typeof tl.fractionalShiftMs === "number" && tl.fractionalShiftMs !== 0) {
        metricParts.push(`coherentShiftMs: ${tl.fractionalShiftMs}`);
      }
    }
    inspectorMetricsBody.textContent = metricParts.join(" · ") || "No frame-level metrics reported.";
    timelineInspector.classList.remove("hidden");

    const seekTarget =
      typeof seg.anchorMs === "number"
        ? seg.anchorMs / 1000.0
        : Number.isFinite(seg.anchorSec)
          ? seg.anchorSec
          : (Number(seg.candSec) || 0) + 0.5;
    seekVideoAndDraw(seekTarget);
  };

  displaySegments.forEach((seg, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    const statusClass = ["exact", "matched", "altered", "outside_source"].includes(seg.status) ? seg.status : "altered";
    const label = formatSegmentButtonLabel(seg);
    const statusAria =
      statusClass === "exact"
        ? "exact match"
        : statusClass === "matched"
          ? "visual match"
          : statusClass === "outside_source"
            ? "outside signed recording"
            : "visual differences";
    btn.className = `tl-seg ${statusClass}`;
    btn.dataset.candSec = String(seg.candSec ?? idx);
    btn.dataset.status = statusClass;
    btn.setAttribute("aria-pressed", "false");
    btn.setAttribute("aria-label", `Segment ${label}, ${statusAria}`);
    btn.textContent = label;
    btn.addEventListener("click", () => selectSegment(seg, btn));
    btn.addEventListener("keydown", (e) => {
      let next = null;
      if (e.key === "ArrowRight") next = (idx + 1) % buttons.length;
      else if (e.key === "ArrowLeft") next = (idx + buttons.length - 1) % buttons.length;
      else if (e.key === "Home") next = 0;
      else if (e.key === "End") next = buttons.length - 1;
      if (next !== null) {
        e.preventDefault();
        selectSegment(displaySegments[next], buttons[next], { focusBtn: true });
      }
    });
    buttons.push(btn);
    frag.append(btn);
  });

  videoTimelineBar.replaceChildren(frag);
  if (buttons.length > 0) {
    const firstFlagIdx = displaySegments.findIndex((s) => s.status !== "exact" && s.status !== "matched");
    const defaultIdx = firstFlagIdx >= 0 ? firstFlagIdx : 0;
    selectSegment(displaySegments[defaultIdx], buttons[defaultIdx]);
  }
}

function renderResult(res, env, file) {
  const meta = describeVerdict(res.verdict);
  resultSection.classList.remove("hidden");
  syncMobileVerifyBar();
  verdictDot.className = `verdict-dot ${meta.tone}`;
  verdictHeadline.textContent = meta.headline;
  verdictPill.textContent = String(res.verdict || "unknown").toUpperCase();
  resultEnvTag.textContent = String(env || "development").toUpperCase();

  // Strict attribution safety gate: show creator ONLY when SDK confirms `findings.attribution === "verified"`!
  const attributionVerified = res.findings?.attribution === "verified";
  const safeCreator =
    attributionVerified && res.creator?.handle
      ? { handle: res.creator.handle, displayName: res.creator.displayName || null }
      : null;

  if (safeCreator) {
    creatorLine.className = "creator-line";
    creatorLine.textContent = `${safeCreator.handle}${safeCreator.displayName ? ` · ${safeCreator.displayName}` : ""}`;
  } else {
    creatorLine.className = "creator-line withheld";
    creatorLine.textContent = "No verified creator attribution";
  }
  summaryLine.textContent = meta.summary;

  renderVideoTimeline(res, file);

  const f = res.findings || {};
  const pairs = [
    ["Media Kind", f.mediaKind || "unknown"],
    ["File Integrity", f.integrity || "unknown"],
    ["Creator Record", f.attribution || "unknown"],
    ["Physical Evidence", f.physicalEvidence || "unavailable"],
    ["Device Status", f.deviceTrust || "unknown"],
    ["Transparency", f.transparency || "unavailable"],
    ["Timestamp", f.timestamp || "not_submitted"],
  ];
  if (f.audioIntegrity) {
    pairs.splice(2, 0, ["Audio Integrity", f.audioIntegrity]);
  }
  const frag = document.createDocumentFragment();
  for (const [k, v] of pairs) {
    const row = document.createElement("div");
    row.className = "finding-row";
    const kd = document.createElement("span");
    kd.className = "k";
    kd.textContent = k;
    const vd = document.createElement("span");
    vd.className = "v";
    vd.textContent = String(v);
    row.append(kd, vd);
    frag.append(row);
  }
  findingsGrid.replaceChildren(frag);

  if (res.deviceTrust?.warning) {
    warningBox.textContent = res.deviceTrust.warning;
    warningBox.classList.remove("hidden");
  } else {
    warningBox.classList.add("hidden");
    warningBox.textContent = "";
  }

  const srcParts = [];
  if (res.evidenceSource === "portable_bundle") {
    srcParts.push("Source: Offline ProofCam Passport (0 network requests)");
  } else if (res.servedFrom) {
    srcParts.push(`Source: ${res.servedFrom}${res.servedFromMirror ? " (Blind Mirror)" : ""}`);
  }
  if (res.timeline?.alteredRanges) {
    srcParts.push(`Flagged video ranges: ${res.timeline.alteredRanges}`);
  }
  sourceLine.textContent = srcParts.join(" · ");

  // Developer JSON (safe serializable subset — never leaks secretBytes or withheld Amber creator!)
  const devObj = {
    environment: env,
    verdict: res.verdict,
    exactFileMatch: Boolean(res.exactFileMatch),
    evidenceSource: res.evidenceSource || null,
    networkUsed: Boolean(res.networkUsed),
    lookupIdHex: res.lookupIdHex || null,
    servedFrom: res.servedFrom || null,
    servedFromMirror: Boolean(res.servedFromMirror),
    creator: safeCreator,
    deviceTrust: res.deviceTrust || null,
    findings: res.findings || null,
    timeline: res.timeline
      ? {
          verdict: res.timeline.verdict || null,
          sourceDurationSec: res.timeline.sourceDurationSec ?? null,
          candidateDurationSec: res.timeline.candidateDurationSec ?? null,
          matchedCount: res.timeline.matchedCount ?? null,
          segmentCount: Array.isArray(res.timeline.segments) ? res.timeline.segments.length : 0,
          alteredRanges: res.timeline.alteredRanges || "",
          alignmentAmbiguous: Boolean(res.timeline.alignmentAmbiguous),
        }
      : undefined,
  };
  devJsonPre.textContent = JSON.stringify(devObj, null, 2);
}

async function runVerification(file) {
  if (!file) {
    setStatus("Select, drop, or paste a photo or video file first.");
    return;
  }
  if (passportState === "reading") {
    setStatus("Still reading ProofCam Passport — please wait.");
    return;
  }
  if (passportState === "invalid") {
    setStatus("Selected ProofCam Passport is invalid. Choose a valid .proofcam.json file or click Remove Passport.");
    return;
  }
  const env = String(envSelect?.value || "development").toLowerCase();
  const customRegistry = getCustomTrustRegistry();
  if (!getTrustEnvironmentInfo(env, customRegistry).ready) {
    setStatus(`Verification disabled: no trust roots configured for ${env}.`);
    return;
  }

  if (activeController) {
    activeController.abort();
  }
  const controller = new AbortController();
  activeController = controller;

  verifyBtn.disabled = true;
  cancelBtn.classList.remove("hidden");
  revokeVideoPreview();
  resultSection.classList.add("hidden");
  syncMobileVerifyBar();

  try {
    const mirrors = mirrorUrlInput?.value?.trim() ? [mirrorUrlInput.value.trim()] : [];
    const client = new ProofCamL1Client({
      environment: env,
      baseUrl: primaryUrlInput?.value?.trim() || location.origin,
      mirrors,
      trustRegistry: customRegistry || undefined,
    });
    const shareLink = shareLinkInput?.value?.trim() || null;
    const offlineRequested = passportState !== "none";
    const portableBundle = offlineRequested ? activePassportText : null;
    const networkPolicy = offlineRequested ? "offline" : "online";

    if (isVideoFile(file)) {
      setStatus("Analyzing video keyframes locally (zero uploads)...");
      const res = await client.verifyVideoFile(file, {
        shareLink,
        portableBundle,
        networkPolicy,
        signal: controller.signal,
        onProgress: (progress) => {
          if (activeController !== controller) return;
          setStatus(formatProgress(progress));
        },
      });
      if (activeController !== controller || controller.signal.aborted) return;
      renderResult(res, env, file);
      setStatus(
        portableBundle
          ? "Done — verified 100% offline via ProofCam Passport (0 network requests)."
          : "Done — verified locally in browser with 0 video bytes uploaded."
      );
    } else {
      setStatus("Decoding photo and checking signatures locally (zero uploads)...");
      controller.signal.throwIfAborted?.();
      if (file.size > MAX_PHOTO_BYTES) {
        throw new Error(`Photo exceeds ${Math.round(MAX_PHOTO_BYTES / (1024 * 1024))} MiB local decoding limit`);
      }
      const fileBytes = new Uint8Array(await file.arrayBuffer());
      const { width, height, rgba } = await decodeImageFileToRgba(file, controller.signal);
      if (activeController !== controller || controller.signal.aborted) return;
      const res = await client.verifyPhotoPixels({
        rgba,
        width,
        height,
        fileBytes,
        shareLink,
        portableBundle,
        networkPolicy,
        signal: controller.signal,
      });
      if (activeController !== controller || controller.signal.aborted) return;
      renderResult(res, env, file);
      setStatus(
        portableBundle
          ? "Done — verified 100% offline via ProofCam Passport (0 network requests)."
          : "Done — verified locally in browser with 0 photo bytes uploaded."
      );
    }
  } catch (err) {
    if (activeController !== controller) return;
    if (err?.name === "AbortError" || controller.signal.aborted) {
      setStatus("Verification cancelled.");
    } else {
      setStatus(`Verification error: ${redactError(err)}`);
    }
  } finally {
    if (activeController === controller) {
      activeController = null;
      verifyBtn.disabled = !canVerifyNow();
      cancelBtn.classList.add("hidden");
      syncMobileVerifyBar();
    }
  }
}

envSelect?.addEventListener("change", () => {
  updateEnvironmentUI();
  invalidateVerification({
    clearFile: false,
    notice: activeFile
      ? "Trust environment changed — click Verify locally to re-verify under the new configuration."
      : null,
  });
});

for (const cfgInput of [primaryUrlInput, mirrorUrlInput, shareLinkInput]) {
  cfgInput?.addEventListener("change", () => {
    invalidateVerification({
      clearFile: false,
      notice: activeFile
        ? "Verification settings changed — click Verify locally to re-verify."
        : null,
    });
  });
}

function clearPassportSelection() {
  passportSelectionId += 1;
  passportState = "none";
  activePassportText = null;
  if (passportInput) passportInput.value = "";
  clearPassportBtn?.classList.add("hidden");
  setPassportBanner("Online mode — no Passport loaded.");
  invalidateVerification({
    clearFile: false,
    notice: "Removed offline ProofCam Passport — online verification is available again.",
  });
}

clearPassportBtn?.addEventListener("click", clearPassportSelection);

passportInput?.addEventListener("change", async () => {
  const pf = passportInput.files?.[0] || null;
  if (!pf) return;
  const selId = ++passportSelectionId;
  passportInput.value = "";
  invalidateVerification({ clearFile: false });

  clearPassportBtn?.classList.remove("hidden");
  if (pf.size <= 0) {
    passportState = "invalid";
    activePassportText = null;
    verifyBtn.disabled = true;
    syncMobileVerifyBar();
    setPassportBanner("Invalid Passport (empty file) — staying offline.", "invalid");
    setStatus("Invalid ProofCam Passport: file is empty (staying offline — 0 network requests).");
    return;
  }
  if (pf.size > MAX_PASSPORT_BYTES) {
    passportState = "invalid";
    activePassportText = null;
    verifyBtn.disabled = true;
    syncMobileVerifyBar();
    setPassportBanner(`Invalid Passport (> ${Math.round(MAX_PASSPORT_BYTES / 1024)} KiB) — staying offline.`, "invalid");
    setStatus(`Invalid ProofCam Passport: file exceeds ${Math.round(MAX_PASSPORT_BYTES / 1024)} KiB limit (staying offline).`);
    return;
  }

  passportState = "reading";
  activePassportText = null;
  verifyBtn.disabled = true;
  syncMobileVerifyBar();
  setPassportBanner(`Reading "${pf.name}"…`);
  setStatus(`Reading ProofCam Passport "${pf.name}" locally...`);

  try {
    const text = await pf.text();
    if (selId !== passportSelectionId) return;
    if (!text || text.trim().length === 0) {
      passportState = "invalid";
      activePassportText = null;
      verifyBtn.disabled = true;
      syncMobileVerifyBar();
      setPassportBanner("Invalid Passport (empty text) — staying offline.", "invalid");
      setStatus("Invalid ProofCam Passport: file is empty (staying offline — 0 network requests).");
      return;
    }
    passportState = "ready";
    activePassportText = text;
    verifyBtn.disabled = !canVerifyNow();
    syncMobileVerifyBar();
    setPassportBanner(`Offline Passport loaded: ${pf.name}`, "ready");
    setStatus(`Loaded offline ProofCam Passport "${pf.name}" — verification will run with 0 network requests.`);
  } catch {
    if (selId !== passportSelectionId) return;
    passportState = "invalid";
    activePassportText = null;
    verifyBtn.disabled = true;
    syncMobileVerifyBar();
    setPassportBanner("Failed to read Passport — staying offline.", "invalid");
    setStatus("Failed to read ProofCam Passport locally (staying offline — 0 network requests).");
  }
});

mediaInput?.addEventListener("change", () => {
  selectMedia(mediaInput.files?.[0] || null);
  mediaInput.value = "";
});

verifyBtn?.addEventListener("click", () => {
  runVerification(activeFile);
});

mobileVerifyBtn?.addEventListener("click", () => {
  runVerification(activeFile);
});

cancelBtn?.addEventListener("click", () => {
  if (activeController) {
    activeController.abort();
  }
});

dropzone?.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropzone.classList.add("drop-active");
});
dropzone?.addEventListener("dragleave", () => {
  dropzone.classList.remove("drop-active");
});
dropzone?.addEventListener("drop", (e) => {
  e.preventDefault();
  dropzone.classList.remove("drop-active");
  const file = e.dataTransfer?.files?.[0];
  if (file) {
    selectMedia(file);
    runVerification(activeFile);
  }
});

window.addEventListener("paste", (e) => {
  const active = document.activeElement;
  if (
    active &&
    active.offsetParent !== null &&
    (active.tagName === "INPUT" || active.tagName === "TEXTAREA" || active.isContentEditable) &&
    active.type !== "file"
  ) {
    return;
  }
  const cd = e.clipboardData;
  if (!cd) return;
  let pastedFile = null;
  for (const item of cd.items || []) {
    if (item.kind === "file") {
      pastedFile = item.getAsFile();
      if (pastedFile) break;
    }
  }
  if (!pastedFile && cd.files?.length) {
    pastedFile = cd.files[0];
  }
  if (pastedFile) {
    e.preventDefault();
    selectMedia(pastedFile);
    runVerification(activeFile);
  }
});

updateEnvironmentUI();
