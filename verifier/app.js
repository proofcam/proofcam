/**
 * ProofCam Fan Verifier UI Controller (`verifier/app.js`).
 * - Zero inline scripts (strict CSP compatible)
 * - Zero innerHTML (DOM created strictly via createElement / textContent / replaceChildren)
 * - Monotonic state machine (`activeRunId`) prevents stale results from overwriting newer selections
 * - Pinned trust-root verification via `verifyAnchoredBundle`
 */

import {
  b64uDecode,
  bytesEqual,
  bytesToHex,
  deriveCapabilityKeys,
  hexToBytes,
  sha256,
  verifyAnchoredBundle,
  verifyTransparencyProof,
} from "./cbor_cose.js";
import {
  decodeDctWatermarkSync,
  decodeTileWatermarkV2,
  evaluateCandidateImageV2,
} from "./dsp.js";
import {
  MAX_VIDEO_BYTES,
  MAX_VIDEO_DURATION_SECONDS,
  VIDEO_POLICY_V,
  alignAndEvaluateVideoTimeline,
  formatAlteredRanges,
  formatTimecode,
  isVideoFile,
  refineVideoAlignmentWithSignedAnchors,
  streamAnalyzeVideoFile,
  verifyVideoTimelineRoot,
} from "./video_verify.js";
import {
  buildExactPresentationSegments,
  createVideoEvidenceView,
} from "./video_evidence_view.js";
import {
  classifyAudioIntegrity,
  classifyDeviceTrust,
  classifyPhysicalEvidence,
  classifyTimestampEvidence,
} from "./verification_policy.js";
import {
  MAX_OUTER_JSON_BYTES,
  computePortableCoreId,
  decodePortableBundle,
  encodePortableBundle,
  verifyPortableEvidenceSet,
} from "./portable_bundle.js";
import {
  EmbeddedPassportError,
  MAX_EMBEDDED_PHOTO_FILE_BYTES,
  MAX_EMBEDDED_VIDEO_FILE_BYTES,
  extractEmbeddedPassport,
} from "./embedded_passport.js";

const MAX_FILE_BYTES = MAX_EMBEDDED_PHOTO_FILE_BYTES; // 25 MiB photo + up to 384 KiB embedded Passport
const MAX_DIMENSION = 6000;
const MAX_PIXELS = 24_000_000; // 24 MP cap prevents mobile browser OOM

const boothStage = document.getElementById("boothStage");
const inputCard = document.getElementById("inputCard");
const fileInput = document.getElementById("fileInput");
const choosePhotoBtn = document.getElementById("choosePhotoBtn");
const dropzone = document.getElementById("dropzone");
const dropzoneHeading = document.getElementById("dropzoneHeading");
const dropzoneSub = document.getElementById("dropzoneSub");
const windowDropOverlay = document.getElementById("windowDropOverlay");
const statusBar = document.getElementById("statusBar");
const resultCard = document.getElementById("resultCard");
const badgeBanner = document.getElementById("badgeBanner");
const badgeIcon = document.getElementById("badgeIcon");
const badgeTitle = document.getElementById("badgeTitle");
const badgeDesc = document.getElementById("badgeDesc");
const testBanner = document.getElementById("testBanner");
const previewImg = document.getElementById("previewImg");
const previewVideo = document.getElementById("previewVideo");
const videoTimelineBox = document.getElementById("videoTimelineBox");
const videoTimelineHdr = document.getElementById("videoTimelineHdr");
const videoTimelineBar = document.getElementById("videoTimelineBar");
const videoTimelineLegend = document.getElementById("videoTimelineLegend");
const videoAudioRow = document.getElementById("videoAudioRow");
const creatorBox = document.getElementById("creatorBox");
const creatorMismatchAlert = document.getElementById("creatorMismatchAlert");
const creatorHandle = document.getElementById("creatorHandle");
const creatorSocialGroup = document.getElementById("creatorSocialGroup");
const creatorCta = document.getElementById("creatorCta");
const captureEvidenceBox = document.getElementById("captureEvidenceBox");
const captureEvidenceHdr = document.getElementById("captureEvidenceHdr");
const captureEvidenceTitle = document.getElementById("captureEvidenceTitle");
const captureEvidenceDetail = document.getElementById("captureEvidenceDetail");
const captureEvidenceMeta = document.getElementById("captureEvidenceMeta");
const expectedCreatorBar = document.getElementById("expectedCreatorBar");
const expectedCreatorText = document.getElementById("expectedCreatorText");
const clearExpectedCreatorBtn = document.getElementById("clearExpectedCreatorBtn");
const bundleActions = document.getElementById("bundleActions");
const downloadBundleBtn = document.getElementById("downloadBundleBtn");
const copyDiagBtn = document.getElementById("copyDiagBtn");
const linkPreloadCard = document.getElementById("linkPreloadCard");
const linkPreloadHandle = document.getElementById("linkPreloadHandle");
const linkPreloadMeta = document.getElementById("linkPreloadMeta");
const linkPreloadCta = document.getElementById("linkPreloadCta");
const tabChoosePhoto = document.getElementById("tabChoosePhoto");
const tabPasteLink = document.getElementById("tabPasteLink");
const photoModePanel = document.getElementById("photoModePanel");
const linkModePanel = document.getElementById("linkModePanel");
const pasteLinkInput = document.getElementById("pasteLinkInput");
const checkLinkBtn = document.getElementById("checkLinkBtn");
const pasteLinkFeedback = document.getElementById("pasteLinkFeedback");
const checkAnotherBtn = document.getElementById("checkAnotherBtn");
const savePassportBtn = document.getElementById("savePassportBtn");
const tryAnotherCopyBtn = document.getElementById("tryAnotherCopyBtn");
const passportFileInput = document.getElementById("passportFileInput");
const choosePassportBtn = document.getElementById("choosePassportBtn");
const removePassportBtn = document.getElementById("removePassportBtn");
const passportStatus = document.getElementById("passportStatus");
const kvGrid = document.getElementById("kvGrid");
const netLog = document.getElementById("netLog");

let activeRunId = 0;
let activeObjectUrl = null;
let activeWorkerSession = null;
let activeFetchController = null;
let nextWorkerReqId = 0;
let lastDownloadableEvidence = null;
let lastSanitizedDiagnostics = null;
let lastPassportContext = null;
let passportState = "none"; // "none" | "reading" | "ready" | "invalid"
let passportSelectionId = 0;
let activePassportText = null;

function passportOfflineRequested() {
  return passportState !== "none";
}
let preloadedLinkContext = null;
let activePreloadController = null;
let activePreloadPromise = null;
let activePreloadLookupHex = null;
let preloadSeq = 0;
let expectedCreatorHandle = null;
let linkPreloadHasVisibleContent = false;
let currentBoothState = "input";

function setBoothState(state) {
  currentBoothState = state;
  if (boothStage) boothStage.dataset.state = state;
  if (inputCard) inputCard.classList.toggle("hidden", state !== "input");
  if (statusBar) statusBar.classList.toggle("hidden", state !== "working");
  if (resultCard) resultCard.classList.toggle("hidden", state !== "result");
  // Collapse preloaded link / expected creator banners while verifying or showing result so verdict is never pushed below the fold!
  if (linkPreloadCard) {
    linkPreloadCard.classList.toggle("hidden", state !== "input" || !linkPreloadHasVisibleContent);
  }
  if (expectedCreatorBar) {
    expectedCreatorBar.classList.toggle("hidden", state !== "input" || !expectedCreatorHandle);
  }
}

function bringBoothIntoViewIfNeeded() {
  const target = boothStage || resultCard;
  if (!target) return;
  const rect = target.getBoundingClientRect();
  const titleRect = badgeTitle && currentBoothState === "result" ? badgeTitle.getBoundingClientRect() : null;
  const vv = window.visualViewport;
  const vh = vv ? vv.height : window.innerHeight;
  const topOffset = vv ? vv.offsetTop : 0;
  const visibleTop = rect.top - topOffset;
  const titleObscured = titleRect ? (titleRect.top - topOffset < 8 || titleRect.bottom - topOffset > vh - 16) : false;
  if (visibleTop < 8 || visibleTop > vh * 0.40 || titleObscured) {
    target.scrollIntoView({ behavior: "auto", block: "start" });
  }
}

function initExpectedCreatorFromQuery() {
  const raw = new URLSearchParams(location.search).get("expected");
  if (!raw) return;
  const trimmed = raw.trim();
  const normalized = trimmed.startsWith("@") ? trimmed : `@${trimmed}`;
  if (!/^@[A-Za-z0-9._-]{2,32}$/.test(normalized)) return;
  expectedCreatorHandle = normalized;
  if (expectedCreatorBar && expectedCreatorText) {
    expectedCreatorText.textContent = `Checking a photo attributed to ${expectedCreatorHandle}`;
    expectedCreatorBar.classList.remove("hidden");
  }
}

if (clearExpectedCreatorBtn) {
  clearExpectedCreatorBtn.addEventListener("click", () => {
    expectedCreatorHandle = null;
    expectedCreatorBar?.classList.add("hidden");
    creatorMismatchAlert?.classList.add("hidden");
    const u = new URL(location.href);
    u.searchParams.delete("expected");
    history.replaceState(null, "", u.pathname + u.search + u.hash);
  });
}

const WORKER_STAGE_TIMEOUT_MS = 15000;
const RECEIPT_FETCH_TIMEOUT_MS = 10000;

function cancelActiveNetwork() {
  if (activeFetchController) {
    activeFetchController.abort();
    activeFetchController = null;
  }
}

function cancelActiveWorker(reason = "cancelled") {
  if (!activeWorkerSession) return;
  const session = activeWorkerSession;
  activeWorkerSession = null;
  for (const [, pending] of session.pending) {
    clearTimeout(pending.timer);
    pending.reject(new Error(reason));
  }
  session.pending.clear();
  session.worker.terminate();
}

async function createDspSession(rgba, width, height, runId, { localOnly = false } = {}) {
  // In offline ProofCam Passport mode, ProofCam Inside embedded mode, or when browser is offline,
  // run using already-loaded in-memory `dsp.js` so ZERO `/worker.js` network requests occur!
  if (
    localOnly ||
    typeof Worker === "undefined" ||
    passportState !== "none" ||
    (typeof navigator !== "undefined" && navigator.onLine === false)
  ) {
    return {
      async decodeWm(fallbackV1) {
        const wmV2 = decodeTileWatermarkV2(rgba, width, height);
        if (wmV2.found || !fallbackV1) return { ...wmV2, trimFrac: 0 };
        const wmV1 = decodeDctWatermarkSync(rgba, width, height);
        return { ...wmV1, scheme: "proofcam-dct-norm512-v1", matchedPeriodPx: 0, pilotZ: 0 };
      },
      async evaluate(opts) {
        return evaluateCandidateImageV2({ ...opts, rgba, width, height });
      },
      dispose() {},
    };
  }

  if (runId !== activeRunId) throw new Error("cancelled");
  cancelActiveWorker("cancelled");

  const worker = new Worker("/worker.js", { type: "module" });
  const session = { worker, runId, pending: new Map() };
  activeWorkerSession = session;

  worker.addEventListener("message", (ev) => {
    const reqId = ev.data?.reqId;
    const entry = session.pending.get(reqId);
    if (!entry) return;
    session.pending.delete(reqId);
    clearTimeout(entry.timer);
    if (ev.data.ok) entry.resolve(ev.data.result);
    else entry.reject(new Error(ev.data.error || "Worker DSP error"));
  });

  worker.addEventListener("error", (err) => {
    const msg = err.message || "Web Worker execution error";
    if (activeWorkerSession === session) {
      cancelActiveWorker(msg);
    } else {
      for (const [, pending] of session.pending) {
        clearTimeout(pending.timer);
        pending.reject(new Error(msg));
      }
      session.pending.clear();
      worker.terminate();
    }
  });

  function send(msg, transferables = []) {
    return new Promise((resolve, reject) => {
      if (runId !== activeRunId || activeWorkerSession !== session) {
        reject(new Error("cancelled"));
        return;
      }
      const reqId = ++nextWorkerReqId;
      const timer = setTimeout(() => {
        if (!session.pending.has(reqId)) return;
        session.pending.delete(reqId);
        if (activeWorkerSession === session) cancelActiveWorker("DSP verification timed out");
        reject(new Error("DSP verification timed out"));
      }, WORKER_STAGE_TIMEOUT_MS);
      session.pending.set(reqId, { resolve, reject, timer });
      worker.postMessage({ ...msg, reqId }, transferables);
    });
  }

  // Zero-copy transfer of the decoded RGBA ArrayBuffer ONCE to the worker!
  await send({ action: "load_image", rgbaBuffer: rgba.buffer, width, height }, [rgba.buffer]);

  return {
    decodeWm(fallbackV1) {
      return send({ action: "decode_wm", fallbackV1 });
    },
    evaluate(opts) {
      return send({ action: "evaluate", ...opts });
    },
    dispose() {
      if (activeWorkerSession === session) {
        cancelActiveWorker("disposed");
      }
    },
  };
}

function setStatus(stateText, runId = null) {
  if (runId !== null && runId !== activeRunId) return;
  if (!stateText) {
    if (statusBar) statusBar.textContent = "";
    if (currentBoothState === "working") setBoothState("input");
  } else {
    if (statusBar) statusBar.textContent = stateText;
    setBoothState("working");
  }
}

function resetResult() {
  cancelActiveWorker();
  cancelActiveNetwork();
  lastDownloadableEvidence = null;
  lastSanitizedDiagnostics = null;
  if (copyDiagBtn) copyDiagBtn.textContent = "📋 Copy Sanitized Diagnostics";
  setBoothState("input");
  creatorBox.classList.add("hidden");
  if (captureEvidenceBox) captureEvidenceBox.classList.add("hidden");
  testBanner.classList.add("hidden");
  if (bundleActions) bundleActions.classList.add("hidden");
  if (tryAnotherCopyBtn) tryAnotherCopyBtn.classList.add("hidden");
  lastPassportContext = null;
  if (savePassportBtn) {
    savePassportBtn.classList.add("hidden");
    savePassportBtn.textContent = "⬇ Save ProofCam Passport";
  }
  kvGrid.replaceChildren();
  netLog.textContent = "";
  if (activeObjectUrl) {
    URL.revokeObjectURL(activeObjectUrl);
    activeObjectUrl = null;
  }
  previewImg.removeAttribute("src");
  previewImg.classList.remove("hidden");
  clearVideoPreview();
}

let activeVideoInspector = null;

function clearVideoPreview() {
  if (activeVideoInspector) {
    try { activeVideoInspector.destroy(); } catch {}
    activeVideoInspector = null;
  }
  if (previewVideo) {
    previewVideo.pause();
    previewVideo.removeAttribute("src");
    previewVideo.load();
    previewVideo.classList.add("hidden");
  }
  if (videoTimelineBox) {
    videoTimelineBox.classList.add("hidden");
    videoTimelineBox.replaceChildren();
  }
}

window.addEventListener("pagehide", () => {
  if (activeVideoInspector) {
    try { activeVideoInspector.destroy(); } catch {}
    activeVideoInspector = null;
  }
});

window.addEventListener("pageshow", (ev) => {
  if (ev.persisted && currentBoothState === "result" && previewVideo && !previewVideo.classList.contains("hidden") && !activeVideoInspector) {
    resetResult();
    setBoothState("input");
  }
});

function renderVideoTimeline(videoTimeline) {
  if (activeVideoInspector) {
    try { activeVideoInspector.destroy(); } catch {}
    activeVideoInspector = null;
  }
  if (!videoTimelineBox) return;
  if (!videoTimeline || !Array.isArray(videoTimeline.segments) || videoTimeline.segments.length === 0) {
    videoTimelineBox.classList.add("hidden");
    videoTimelineBox.replaceChildren();
    return;
  }
  activeVideoInspector = createVideoEvidenceView({
    container: videoTimelineBox,
    videoElement: previewVideo,
    timeline: videoTimeline,
    audioNote: videoTimeline.audioNote || "",
    exactFileMatch: Boolean(videoTimeline.isExact),
    alignmentAmbiguous: Boolean(videoTimeline.alignmentAmbiguous),
    headerId: "videoTimelineHdr",
    barId: "videoTimelineBar",
    legendId: "videoTimelineLegend",
    audioId: "videoAudioRow",
    segmentButtonClass: "vt-seg",
  });
}

function renderResult(runId, { tone, icon, title, desc, creator, physicalEvidence = null, videoTimeline = null, kvs, netSummary, downloadableEvidence = null, sanitizedDiagnostics = null, passportContext = null }) {
  if (runId !== activeRunId) return; // Stale run guard
  if (statusBar) statusBar.textContent = "";
  setBoothState("result");
  badgeBanner.className = `badge-banner ${tone}`;
  badgeIcon.textContent = icon;
  badgeTitle.textContent = title;
  badgeDesc.textContent = desc;
  if (tryAnotherCopyBtn) {
    tryAnotherCopyBtn.classList.toggle("hidden", !preloadedLinkContext);
  }
  bringBoothIntoViewIfNeeded();
  if (badgeTitle && typeof badgeTitle.focus === "function") {
    badgeTitle.focus({ preventScroll: true });
  }
  lastDownloadableEvidence = downloadableEvidence;
  lastSanitizedDiagnostics = sanitizedDiagnostics;
  lastPassportContext = passportContext;
  if (savePassportBtn) {
    savePassportBtn.textContent = "⬇ Save ProofCam Passport";
    savePassportBtn.classList.toggle("hidden", !passportContext);
  }
  if (bundleActions) {
    if (downloadableEvidence || sanitizedDiagnostics) bundleActions.classList.remove("hidden");
    else bundleActions.classList.add("hidden");
  }
  if (downloadBundleBtn) {
    if (downloadableEvidence) downloadBundleBtn.classList.remove("hidden");
    else downloadBundleBtn.classList.add("hidden");
  }
  if (copyDiagBtn) {
    if (sanitizedDiagnostics) copyDiagBtn.classList.remove("hidden");
    else copyDiagBtn.classList.add("hidden");
  }

  if (creator && creator.isTestFixture) {
    testBanner.className = "test-banner";
    testBanner.classList.remove("hidden");
    testBanner.textContent = `DEV / TEST FIXTURE ROOT: Signed under ${creator.trustRootLabel} (not a production creator).`;
  } else if (creator && creator.isHistoricalBeta) {
    testBanner.className = "ps-beta-archive-banner";
    testBanner.classList.remove("hidden");
    testBanner.replaceChildren();
    const titleEl = document.createElement("div");
    titleEl.className = "ps-beta-archive-title";
    titleEl.textContent = "◷ BETA CAPTURE · HISTORICAL ARCHIVE";
    const descEl = document.createElement("div");
    descEl.className = "ps-beta-archive-desc";
    descEl.textContent = "Registered during the ProofCam beta. Verified using preserved historical evidence. Current device status is unavailable.";
    testBanner.append(titleEl, descEl);
  } else {
    testBanner.className = "test-banner hidden";
    testBanner.textContent = "";
  }

  if (creator && creator.handle) {
    creatorBox.classList.remove("hidden");
    const creatorHdrEl = creatorBox.querySelector(".creator-hdr");
    const confirmedSocials = Array.isArray(creator.verifiedSocialAccounts) ? creator.verifiedSocialAccounts : [];
    if (creatorHdrEl) {
      creatorHdrEl.textContent = "SIGNED BY";
    }
    creatorHandle.textContent = `✓ ${creator.handle}${creator.displayName ? ` (${creator.displayName})` : ""}`;
    if (creatorSocialGroup) {
      creatorSocialGroup.replaceChildren();
      creatorSocialGroup.classList.remove("hidden");
      if (confirmedSocials.length > 0) {
        const kicker = document.createElement("div");
        kicker.className = "creator-social-kicker";
        kicker.textContent = "CONFIRMED AT REGISTRATION";
        const row = document.createElement("div");
        row.className = "creator-social-pills";
        for (const acct of confirmedSocials) {
          const pill = document.createElement("a");
          pill.className = acct.provider === "x" ? "creator-social-pill x" : "creator-social-pill bluesky";
          pill.href = acct.url;
          pill.target = "_blank";
          pill.rel = "noopener noreferrer";
          const provLabel = acct.provider === "x" ? "X" : "Bluesky";
          const displayUser = acct.username.startsWith("@") ? acct.username : `@${acct.username}`;
          pill.textContent = `✓ ${provLabel} · ${displayUser}`;
          row.append(pill);
        }
        creatorSocialGroup.append(kicker, row);
      } else {
        const neutral = document.createElement("span");
        neutral.className = "creator-social-pill neutral";
        neutral.textContent = "No social confirmation recorded for this capture.";
        creatorSocialGroup.append(neutral);
      }
    }
    if (creatorMismatchAlert) {
      if (expectedCreatorHandle && creator.handle.toLowerCase() !== expectedCreatorHandle.toLowerCase()) {
        creatorMismatchAlert.textContent = `Different creator found: You started checking a photo attributed to ${expectedCreatorHandle}. This signed capture is registered to ${creator.handle}.`;
        creatorMismatchAlert.classList.remove("hidden");
      } else {
        creatorMismatchAlert.classList.add("hidden");
        creatorMismatchAlert.textContent = "";
      }
    }
    if (creator.officialLinks && creator.officialLinks.length > 0) {
      creatorCta.classList.remove("hidden");
      creatorCta.href = creator.officialLinks[0];
    } else {
      creatorCta.classList.add("hidden");
      creatorCta.removeAttribute("href");
    }
  } else {
    creatorBox.classList.add("hidden");
    creatorHandle.textContent = "";
    if (creatorSocialGroup) {
      creatorSocialGroup.replaceChildren();
      creatorSocialGroup.classList.add("hidden");
    }
    creatorCta.classList.add("hidden");
    creatorCta.removeAttribute("href");
    if (creatorMismatchAlert) {
      creatorMismatchAlert.classList.add("hidden");
      creatorMismatchAlert.textContent = "";
    }
  }

  if (captureEvidenceBox) {
    if (physicalEvidence) {
      captureEvidenceBox.className = `capture-evidence-box ${physicalEvidence.tone || "neutral"}`;
      if (captureEvidenceHdr) captureEvidenceHdr.textContent = physicalEvidence.header || "PHYSICAL CAPTURE EVIDENCE";
      if (captureEvidenceTitle) captureEvidenceTitle.textContent = physicalEvidence.title || "";
      if (captureEvidenceDetail) captureEvidenceDetail.textContent = physicalEvidence.detail || "";
      if (captureEvidenceMeta) {
        if (physicalEvidence.meta) {
          captureEvidenceMeta.textContent = physicalEvidence.meta;
          captureEvidenceMeta.classList.remove("hidden");
        } else {
          captureEvidenceMeta.textContent = "";
          captureEvidenceMeta.classList.add("hidden");
        }
      }
      captureEvidenceBox.classList.remove("hidden");
    } else {
      captureEvidenceBox.classList.add("hidden");
    }
  }

  renderVideoTimeline(videoTimeline);

  const frag = document.createDocumentFragment();
  for (const [k, v] of kvs) {
    const dk = document.createElement("div");
    dk.className = "kv-k";
    dk.textContent = String(k);
    const dv = document.createElement("div");
    dv.className = "kv-v";
    dv.textContent = String(v);
    frag.appendChild(dk);
    frag.appendChild(dv);
  }
  kvGrid.replaceChildren(frag);
  netLog.textContent = netSummary;
}

async function decodeImagePixels(fileBytes, runId) {
  if (fileBytes.byteLength > MAX_FILE_BYTES) {
    throw new Error("Image exceeds 25 MB local safety limit");
  }
  const blob = new Blob([fileBytes]);
  const url = URL.createObjectURL(blob);
  const img = new Image();
  try {
    await new Promise((res, rej) => {
      img.onload = res;
      img.onerror = () => rej(new Error("Could not decode image file"));
      img.src = url;
    });
  } catch (err) {
    URL.revokeObjectURL(url);
    throw err;
  }
  if (runId !== activeRunId) {
    URL.revokeObjectURL(url);
    return null;
  }
  if (img.naturalWidth > MAX_DIMENSION || img.naturalHeight > MAX_DIMENSION || (img.naturalWidth * img.naturalHeight) > MAX_PIXELS) {
    URL.revokeObjectURL(url);
    throw new Error(`Image dimensions (${img.naturalWidth}×${img.naturalHeight}) exceed 24 MP local memory safety limit`);
  }
  if (activeObjectUrl && activeObjectUrl !== url) {
    try { URL.revokeObjectURL(activeObjectUrl); } catch {}
  }
  activeObjectUrl = url;
  previewImg.src = url;
  const canvas = document.createElement("canvas");
  canvas.width = img.naturalWidth;
  canvas.height = img.naturalHeight;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  ctx.drawImage(img, 0, 0);
  const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
  return { rgba: imgData.data, width: canvas.width, height: canvas.height };
}

async function verifyBytes(fileBytes, label, runId) {
  if (!globalThis.isSecureContext || !globalThis.crypto?.subtle) {
    renderResult(runId, {
      tone: "amber",
      icon: "⚠️",
      title: "HTTPS required for verification",
      desc: "ProofCam runs Web Crypto locally in your browser and requires a secure HTTPS connection (or localhost). Open this verifier over HTTPS (e.g. Tailscale Serve or a trusted TLS origin).",
      creator: null,
      kvs: [["Origin", location.origin], ["Secure Context", String(Boolean(globalThis.isSecureContext))]],
      netSummary: "LOCAL NETWORK LOG: 0 requests made (blocked before verification).",
    });
    return;
  }
  const tStart = performance.now();
  performance.clearMarks("proofcam:start");
  performance.clearMarks("proofcam:done");
  performance.clearMeasures("proofcam:verify");
  performance.mark("proofcam:start");
  const requests = [];
  let dspSession = null;

  try {
    setStatus("STATE: READING & DECODING IMAGE LOCALLY...", runId);
    let embeddedExtraction = null;
    try {
      embeddedExtraction = await extractEmbeddedPassport(fileBytes);
      if (runId !== activeRunId) return;
    } catch (embErr) {
      if (runId !== activeRunId) return;
      if (embErr instanceof EmbeddedPassportError && embErr.code !== "unsupported_container_profile") {
        const titleMap = {
          unsupported_proof_version: "Unsupported proof version",
          truncated_embedded_proof: "Incomplete embedded proof",
        };
        renderResult(runId, {
          tone: "amber",
          icon: "⚠️",
          title: titleMap[embErr.code] || "Cannot verify embedded proof",
          desc: embErr.message || "The embedded ProofCam proof inside this file could not be verified.",
          creator: null,
          kvs: [["File", label], ["Embedded Proof Status", embErr.code]],
          netSummary: "LOCAL NETWORK LOG: 0 requests made.",
        });
        return;
      }
      if (fileBytes.byteLength > 25 * 1024 * 1024) {
        throw new Error("Photo exceeds 25 MB local browser safety limit.");
      }
    }
    const hasEmbeddedPassport = Boolean(embeddedExtraction?.hasEmbeddedPassport);
    const effectiveMediaBytes = hasEmbeddedPassport ? embeddedExtraction.registeredMediaBytes : fileBytes;
    const embeddedPassportBytes = hasEmbeddedPassport ? embeddedExtraction.passportJsonBytes : null;

    const decoded = await decodeImagePixels(effectiveMediaBytes, runId);
    if (!decoded || runId !== activeRunId) return;
    const { rgba, width, height } = decoded;
    dspSession = await createDspSession(rgba, width, height, runId, { localOnly: hasEmbeddedPassport });
    if (runId !== activeRunId) return;
    const tDecode = performance.now();

    setStatus("STATE: DISCOVERING LOCAL CAPABILITY...", runId);
    let secretBytes = null;
    let discoveryMethod = "watermark";
    const parsedLink = await parseShareLink();
    if (parsedLink.state === "mismatch") {
      renderResult(runId, {
        tone: "amber",
        icon: "⚠️",
        title: "Verification link mismatch",
        desc: "The link path (/r/<id>) and the #s= capability fragment do not agree. Ask the creator for a fresh verification link.",
        creator: null,
        kvs: [
          ["File", label],
          ["Path Lookup ID", parsedLink.pathLookupHex],
          ["Fragment Lookup ID", parsedLink.lookupHex],
        ],
        netSummary: "LOCAL NETWORK LOG: 0 requests made (link mismatch rejected locally).",
      });
      return;
    }
    if (parsedLink.state === "valid") {
      secretBytes = parsedLink.secretBytes;
      discoveryMethod = "url_capability";
    }

    let wmInfo = { found: false, confidence: 0, trimFrac: 0, scheme: "none", matchedPeriodPx: 0, pilotZ: 0 };
    if (!secretBytes) {
      // Primary: off-main-thread zero-copy Web Worker self-sync TileWM v2.1 (with v1 fallback)
      wmInfo = await dspSession.decodeWm(true);
      if (wmInfo.found) secretBytes = wmInfo.payload;
    }
    const tWm = performance.now();
    if (runId !== activeRunId) return;

    if (!secretBytes) {
      renderResult(runId, {
        tone: "gray",
        icon: "⚪",
        title: "Unverified — No record found",
        desc: "We could not locate a ProofCam record for this photo. This does not mean the image is fake.",
        creator: null,
        kvs: [
          ["File", label],
          ["Dimensions", `${width}×${height}`],
          ["Local Scan Time", `${(tWm - tStart).toFixed(1)} ms`],
          ["WM Confidence", wmInfo.confidence.toFixed(2)],
        ],
        netSummary: "LOCAL NETWORK LOG: 0 requests made by verifier.",
      });
      return;
    }

    setStatus("STATE: RETRIEVING SIGNED RECEIPT (0 IMAGE BYTES)...");
    const { lookupId } = await deriveCapabilityKeys(secretBytes);
    const lookupHex = bytesToHex(lookupId);
    const apiUrl = `/api/receipts/${lookupHex}`;

    // Deduplicate against an in-flight preload for the exact same lookupHex!
    if (discoveryMethod === "url_capability" && activePreloadPromise && activePreloadLookupHex === lookupHex) {
      try { await activePreloadPromise; } catch {}
      if (runId !== activeRunId) return;
    }

    let bundle;
    let proxyEvidenceSource = null;
    let passportTransparencyAttachments = null;
    if (passportState !== "none" || embeddedPassportBytes) {
      if (passportState === "reading") {
        throw new Error("ProofCam Passport is still loading locally. Wait a moment and try again.");
      }
      if (passportState === "invalid" || (!activePassportText && !embeddedPassportBytes)) {
        throw new Error("The selected ProofCam Passport is invalid. Choose a valid .proofcam.json file or click Remove Passport.");
      }
      let unpacked;
      if (embeddedPassportBytes && passportState !== "none" && activePassportText) {
        const embObj = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(embeddedPassportBytes));
        const sepObj = JSON.parse(activePassportText);
        if (embObj.object_id_hex !== sepObj.object_id_hex) {
          throw new Error("Verification conflict: this file's embedded ProofCam Passport disagrees with the separate Passport file you attached.");
        }
        const embUnpacked = await decodePortableBundle(embeddedPassportBytes, { secretBytes, expectedPurpose: "portable" });
        const sepUnpacked = await decodePortableBundle(activePassportText, { secretBytes, expectedPurpose: "portable" });
        const [embCore, sepCore] = await Promise.all([
          computePortableCoreId(embUnpacked.receiptCose, embUnpacked.acceptanceCose, embUnpacked.creatorBindingCose),
          computePortableCoreId(sepUnpacked.receiptCose, sepUnpacked.acceptanceCose, sepUnpacked.creatorBindingCose),
        ]);
        if (!bytesEqual(embCore, sepCore)) {
          throw new Error("Verification conflict: embedded Passport and separate Passport contain different authenticated capture cores.");
        }
        unpacked = {
          ...embUnpacked,
          transparencyAttachments: [
            ...(embUnpacked.transparencyAttachments || []),
            ...(sepUnpacked.transparencyAttachments || []),
          ],
        };
      } else {
        unpacked = await decodePortableBundle(embeddedPassportBytes || activePassportText, {
          secretBytes,
          expectedPurpose: "portable",
        });
      }
      bundle = {
        lookup_id_hex: bytesToHex(unpacked.lookupId),
        receipt_cose_hex: bytesToHex(unpacked.receiptCose),
        acceptance_cose_hex: bytesToHex(unpacked.acceptanceCose),
        creator_binding_cose_hex: bytesToHex(unpacked.creatorBindingCose),
        device_key_status: "unknown",
        evidence_source: embeddedPassportBytes ? "embedded_passport" : "portable_bundle",
      };
      passportTransparencyAttachments = unpacked.transparencyAttachments;
      proxyEvidenceSource = "portable_bundle";
      requests.push(
        embeddedPassportBytes
          ? "PROOFCAM INSIDE Embedded Passport (0 network requests)"
          : "OFFLINE ProofCam Passport (0 network requests)"
      );
    } else if (
      discoveryMethod === "url_capability" &&
      preloadedLinkContext &&
      preloadedLinkContext.lookupHex === lookupHex
    ) {
      requests.push(`GET ${apiUrl} (preloaded)`);
      bundle = preloadedLinkContext.bundle;
      proxyEvidenceSource = preloadedLinkContext.proxyEvidenceSource || null;
    } else {
      requests.push(`GET ${apiUrl}`);
      let resp;
      cancelActiveNetwork();
      const controller = new AbortController();
      activeFetchController = controller;
      const fetchTimer = setTimeout(() => controller.abort(), RECEIPT_FETCH_TIMEOUT_MS);
      try {
        resp = await fetch(apiUrl, { method: "GET", credentials: "omit", signal: controller.signal });
      } catch (fetchErr) {
        if (runId !== activeRunId) return;
        const isTimeout = fetchErr?.name === "AbortError";
        renderResult(runId, {
          tone: "gray",
          icon: "⚠️",
          title: isTimeout ? "Verification service timed out" : "Verification service unavailable",
          desc: isTimeout
            ? "The receipt service did not respond in time. Try again when your connection stabilizes."
            : "A local candidate token was found, but the receipt service could not be reached.",
          creator: null,
          kvs: [["Lookup ID", lookupHex.slice(0, 16) + "..."]],
          netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")} (${isTimeout ? "timeout" : "failed"})`,
        });
        return;
      } finally {
        clearTimeout(fetchTimer);
        if (activeFetchController === controller) activeFetchController = null;
      }
      if (runId !== activeRunId) return;

      if (resp.status === 404) {
        renderResult(runId, {
          tone: "gray",
          icon: "⚪",
          title: "Unverified — Receipt not found",
          desc: "No signed receipt matched the discovered lookup identifier. This does not prove the image is fake.",
          creator: null,
          kvs: [["Lookup ID", lookupHex.slice(0, 16) + "..."]],
          netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")} (404)`,
        });
        return;
      }
      if (!resp.ok) throw new Error(`Receipt service returned HTTP ${resp.status}`);
      proxyEvidenceSource = resp.headers.get("X-ProofCam-Evidence-Source");
      bundle = await resp.json();
    }

    setStatus("STATE: VALIDATING PINNED TRUST ROOT & SIGNATURES...");
    const receiptCoseBytes = hexToBytes(bundle.receipt_cose_hex);
    const verified = await verifyAnchoredBundle({
      secretBytes,
      receiptCose: receiptCoseBytes,
      acceptanceCose: hexToBytes(bundle.acceptance_cose_hex),
      creatorBindingCose: hexToBytes(bundle.creator_binding_cose_hex),
    });
    if (runId !== activeRunId) return;

    let transparencySummary = "Registered by ProofCam (awaiting next transparency checkpoint)";
    if (Array.isArray(passportTransparencyAttachments) && passportTransparencyAttachments.length > 0) {
      const bestTp = await verifyPortableEvidenceSet({
        attachments: passportTransparencyAttachments,
        receiptCose: receiptCoseBytes,
        expectedDomain: verified.verificationDomain,
      });
      if (bestTp) {
        transparencySummary = `Included in signed checkpoint #${bestTp.checkpointSeq} (leaf ${bestTp.leafIndex + 1}/${bestTp.treeSize}) · Verified offline`;
      }
    } else if (bundle.transparency_proof) {
      const tp = await verifyTransparencyProof({
        proof: bundle.transparency_proof,
        receiptCose: receiptCoseBytes,
        expectedDomain: verified.verificationDomain,
      });
      if (tp) {
        const tsPolicy = classifyTimestampEvidence(tp);
        if (tsPolicy.status === "bitcoin_proof_available") {
          transparencySummary = `Included in signed checkpoint #${tp.checkpointSeq} (leaf ${tp.leafIndex + 1}/${tp.treeSize}) · Bitcoin timestamp proof available`;
        } else if (tsPolicy.status === "calendar_pending") {
          transparencySummary = `Included in signed checkpoint #${tp.checkpointSeq} (leaf ${tp.leafIndex + 1}/${tp.treeSize}) · Submitted for independent timestamping`;
        } else {
          transparencySummary = `Included in signed transparency checkpoint #${tp.checkpointSeq} (leaf ${tp.leafIndex + 1}/${tp.treeSize})`;
        }
      }
    }

    const {
      label: deviceStatusLabel,
      inCompromiseWindow,
    } = buildSharedDeviceTrustLabel(bundle, verified, proxyEvidenceSource);

    setStatus("STATE: COMPARING LOCAL IMAGE EVIDENCE...", runId);
    const cap = verified.receipt.get("capture");
    const mediaKind = cap?.get("media_kind");
    if (mediaKind === "video") {
      renderResult(runId, {
        tone: "gray",
        icon: "🎬",
        title: "This record is for a verified video",
        desc: "The opened verification link belongs to a ProofCam video clip. Select the video file (.mp4 / .mov) instead of a still photo to verify it locally.",
        creator: verified.verifiedCreator,
        kvs: [["Media Kind", "video (v" + String(cap.get("video_policy_v") ?? "?") + ")"]],
        netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")}`,
      });
      return;
    }
    if (mediaKind !== undefined && mediaKind !== "photo") {
      throw new Error(`Unsupported receipt media_kind: ${String(mediaKind)}`);
    }
    const fileSha = await sha256(effectiveMediaBytes);
    const refSha = verified.evidence.get("final_sha256");
    const physPolicy = classifyPhysicalEvidence(verified.receipt, verified.evidence);
    const depthPolicyV = physPolicy.depthPolicyV;
    const receiptDepthEvidence = physPolicy.rawDepthEvidence;
    const { hasValidV2Summary, v2Calibrated, hasConflictingV2Summary } = physPolicy;

    const visIdentity = verified.evidence.get("visible_identity_v1");
    let stampedHandleNote = "";
    if (visIdentity instanceof Map && visIdentity.get("included_handle") === true) {
      const claimedStampHandle = visIdentity.get("verified_handle");
      if (typeof claimedStampHandle === "string" && claimedStampHandle === verified.verifiedCreator.handle) {
        stampedHandleNote = `Account-locked handle stamp recorded in original export (${claimedStampHandle}).`;
      } else {
        stampedHandleNote = "Visible handle claim in encrypted metadata does not match the signed creator binding.";
      }
    }

    const buildPhysicalEvidence = (isDerivative) => {
      const header = isDerivative ? "ORIGINAL CAPTURE PHYSICAL EVIDENCE" : "PHYSICAL CAPTURE EVIDENCE";
      if (depthPolicyV !== 1 && depthPolicyV !== 2) {
        return {
          tone: "neutral",
          header,
          title: "○ Physical evidence policy unsupported",
          detail: "This capture uses a depth assessment version that this verifier cannot yet interpret. The file and creator signature remain independently valid.",
          meta: stampedHandleNote,
        };
      }
      if (hasConflictingV2Summary) {
        return {
          tone: "warn",
          header,
          title: "⚠ Physical evidence inconsistency",
          detail: "Public and private depth metadata did not agree on this record. Treat physical scene depth as unverified.",
          meta: stampedHandleNote,
        };
      }
      if (receiptDepthEvidence === "predominantlyPlanar") {
        if (depthPolicyV === 2 && !hasValidV2Summary) {
          return {
            tone: "neutral",
            header,
            title: "○ Physical evidence inconclusive",
            detail: "This capture did not include complete calibrated depth summary evidence.",
            meta: stampedHandleNote,
          };
        }
        return {
          tone: "warn",
          header,
          title: "⚠ Mostly flat surface detected",
          detail: isDerivative
            ? "On the registered original, the camera observed a mostly flat surface. This may be a screen, print, artwork, or another flat object. The signing account is confirmed, but the depicted scene is uncertain."
            : "The camera observed a mostly flat surface. This may be a screen, print, artwork, or another flat object. The signing account is confirmed, but the depicted scene is uncertain.",
          meta: stampedHandleNote,
        };
      }
      if (receiptDepthEvidence === "consistentWith3DScene") {
        if (depthPolicyV === 2) {
          if (v2Calibrated) {
            return {
              tone: isDerivative ? "neutral" : "good",
              header,
              title: isDerivative ? "✓ Original capture: depth supports a 3D scene" : "✓ Depth supports a 3D scene",
              detail: isDerivative
                ? "On the registered original, the camera recorded meaningful three-dimensional depth in this area (social sharing may still alter a copy)."
                : "The camera recorded meaningful three-dimensional depth in this area. This provides additional evidence about the capture environment.",
              meta: stampedHandleNote,
            };
          }
          return {
            tone: "neutral",
            header,
            title: "○ Physical evidence inconclusive",
            detail: "This capture did not provide complete calibrated depth evidence to confirm 3D surface geometry.",
            meta: stampedHandleNote,
          };
        }
        return {
          tone: "neutral",
          header,
          title: isDerivative ? "Original capture: basic depth variation detected" : "Basic depth variation detected",
          detail: "This earlier capture used ProofCam's original v1 depth measurement. Advanced surface analysis was unavailable.",
          meta: stampedHandleNote,
        };
      }
      return {
        tone: "neutral",
        header,
        title: "○ Physical evidence inconclusive",
        detail: "This capture did not provide enough reliable depth information to assess the scene. The signing account is still verified.",
        meta: stampedHandleNote,
      };
    };

    const buildDiscoveryLabel = (method, info) => {
      if (method === "url_capability") return "Verification link";
      if (info.scheme === "proofcam-tilewm-v2.1") {
        return `Embedded TileWM v2.1 identifier (Z=${info.pilotZ}, T=${info.matchedPeriodPx}px)`;
      }
      return `Embedded legacy identifier (trim=${(info.trimFrac * 100).toFixed(1)}%)`;
    };
    const buildDiagnosticsText = ({ verdictLabel, exactMatch, wmRecovered, discoveryText, totalMs }) => [
      "PROOFCAM VERIFIER DIAGNOSTICS",
      `Environment: ${verified.verifiedCreator.isTestFixture ? "Development/Test" : "Staging/Production"}`,
      "",
      "FILE",
      `Dimensions: ${width}x${height}`,
      `Selected byte count: ${fileBytes.byteLength}`,
      `Selected file integrity: ${exactMatch ? "Exact SHA-256 Match" : "Different from signed original"}`,
      "",
      "VERIFICATION",
      `Trust root: ${verified.verifiedCreator.trustRootLabel}`,
      `Camera mode: ${cap.get("camera_mode")}`,
      `Depth evidence: ${cap.get("depth_evidence")}`,
      `Receipt & acceptance: Valid (${verified.acceptance.get("attestation_environment")})`,
      `Discovery: ${discoveryText}`,
      `Watermark recovered: ${wmRecovered ? "Yes" : "No"}`,
      `Result: ${verdictLabel}`,
      `Local time: ${totalMs.toFixed(1)} ms`,
      "",
      "PRIVACY",
      "Image bytes uploaded: 0",
      "Secrets/LookupIDs included: 0",
    ].join("\n");

    const baseKvs = (info) => [
      ["Discovery", buildDiscoveryLabel(discoveryMethod, info)],
      ["Selected File", `${fileBytes.byteLength} bytes (${width}×${height})`],
      ["Trust Root", verified.verifiedCreator.trustRootLabel],
      ["Device Status", deviceStatusLabel],
      ["Transparency Log", transparencySummary],
      ["Camera Mode", cap.get("camera_mode")],
      ["Depth Evidence", `${receiptDepthEvidence} (policy v${depthPolicyV})`],
      ["Scope Note", "ProofCam verifies capture records and account attribution. Depth evidence cannot independently establish a person's identity or rule out every form of screen recapture or AI-generated content."],
      ["Registered At", verified.acceptance.get("registered_at")],
    ];

    const downloadableEvidence = {
      schema: "proofcam-browser-evidence-packet-v1",
      contains_photo_bytes: false,
      lookup_id_hex: lookupHex,
      verified_creator_handle: verified.verifiedCreator.handle,
      trust_root_label: verified.verifiedCreator.trustRootLabel,
      is_test_fixture: verified.verifiedCreator.isTestFixture,
      registered_at: verified.acceptance.get("registered_at"),
      signed_artifacts: {
        receipt_cose_hex: bundle.receipt_cose_hex,
        acceptance_cose_hex: bundle.acceptance_cose_hex,
        creator_binding_cose_hex: bundle.creator_binding_cose_hex,
      },
    };

    const passportContext = {
      secretBytes,
      lookupHex,
      receiptCose: receiptCoseBytes,
      acceptanceCose: hexToBytes(bundle.acceptance_cose_hex),
      creatorBindingCose: hexToBytes(bundle.creator_binding_cose_hex),
      transparencyAttachments:
        passportTransparencyAttachments ||
        (bundle.transparency_proof?.checkpoint_cose_hex
          ? [{
              checkpointCose: hexToBytes(bundle.transparency_proof.checkpoint_cose_hex),
              leafIndex: Number(bundle.transparency_proof.leaf_index),
              auditPath: (bundle.transparency_proof.audit_path_hex || []).map(hexToBytes),
              witnessCosignatures: (bundle.transparency_proof.witness_cosignatures_hex || []).map(hexToBytes),
              otsProof: bundle.transparency_proof.ots_proof_hex ? hexToBytes(bundle.transparency_proof.ots_proof_hex) : new Uint8Array(0),
            }]
          : []),
    };

    if (bytesEqual(fileSha, refSha)) {
      const totalMs = performance.now() - tStart;
      performance.mark("proofcam:done");
      performance.measure("proofcam:verify", "proofcam:start", "proofcam:done");
      const discText = buildDiscoveryLabel(discoveryMethod, wmInfo);
      const physEv = buildPhysicalEvidence(false);
      const isPlanarSurface = receiptDepthEvidence === "predominantlyPlanar" && physEv.tone === "warn";
      const isPhysicalInconsistency = Boolean(hasConflictingV2Summary);
      const isPhysicalCaution = isPlanarSurface || isPhysicalInconsistency;
      const compromiseDesc = inCompromiseWindow
        ? " Warning: the signing device key was reported compromised during this capture window. Do not rely on this capture without additional confirmation."
        : "";
      const heroTone = (inCompromiseWindow || isPhysicalCaution) ? "amber" : "green";
      const heroIcon = (inCompromiseWindow || isPhysicalCaution) ? "🟠" : "🟢";
      const heroTitle = inCompromiseWindow
        ? "Signing key reported compromised"
        : isPhysicalInconsistency
          ? "Physical evidence inconsistency"
          : isPlanarSurface
            ? "Flat surface detected"
            : (hasEmbeddedPassport ? "Original media verified" : "Exact file verified");
      const heroDesc = inCompromiseWindow
        ? ("This file matches a registered capture byte-for-byte, but the signing device key was reported compromised during this capture window. Creator attribution is withheld.")
        : isPhysicalInconsistency
          ? `The file matches its signed capture by ${verified.verifiedCreator.handle}, but public and private depth metadata did not agree. Treat physical scene depth as unverified.`
          : isPlanarSurface
            ? `The file matches its signed capture by ${verified.verifiedCreator.handle}, but the camera observed a mostly flat surface (such as a computer screen, printed photo, or flat object).`
            : (hasEmbeddedPassport
                ? `This photo matches the registered original by ${verified.verifiedCreator.handle} exactly. ✓ Proof included in this file — verified locally with zero uploads.`
                : `This file matches the signed export registered by ${verified.verifiedCreator.handle} byte-for-byte.`);
      renderResult(runId, {
        tone: heroTone,
        icon: heroIcon,
        title: heroTitle,
        desc: heroDesc,
        creator: inCompromiseWindow ? null : verified.verifiedCreator,
        physicalEvidence: physEv,
        kvs: [
          ...baseKvs(wmInfo),
          ["Watermark", wmInfo.found ? `Recovered (${wmInfo.scheme})` : "Not needed (verified via link + exact SHA-256)"],
          ["File Integrity", hasEmbeddedPassport ? "Exact Registered Media SHA-256 Match (ProofCam Inside)" : "Exact SHA-256 Match"],
          ["Local Time", `${totalMs.toFixed(1)} ms (WM ${(tWm - tDecode).toFixed(1)} ms)`],
        ],
        netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")}`,
        downloadableEvidence,
        passportContext,
        sanitizedDiagnostics: buildDiagnosticsText({
          verdictLabel: inCompromiseWindow
            ? "Signing key reported compromised (Amber)"
            : isPhysicalInconsistency
              ? "Exact file · Physical evidence inconsistency (Amber)"
              : isPlanarSurface
                ? "Exact file · Flat surface detected (Amber)"
                : (hasEmbeddedPassport ? "Original media verified (ProofCam Inside)" : "Exact file verified (Green)"),
          exactMatch: true,
          wmRecovered: Boolean(wmInfo.found),
          discoveryText: discText,
          totalMs,
        }),
      });
      return;
    }

    // Round 7 P0: Discovery-independent geometry & association-conflict check (zero-copy worker!)
    let geometryWm = wmInfo;
    if (discoveryMethod === "url_capability") {
      const linkWm = await dspSession.decodeWm(false);
      if (runId !== activeRunId) return;
      if (linkWm.found) {
        if (!bytesEqual(linkWm.payload, secretBytes)) {
          const totalMs = performance.now() - tStart;
          performance.mark("proofcam:done");
          performance.measure("proofcam:verify", "proofcam:start", "proofcam:done");
          renderResult(runId, {
            tone: "amber",
            icon: "🟠",
            title: "Association conflict",
            desc: "This image carries a different ProofCam origin identifier than the verification link you opened. Treat this pairing as mismatched.",
            creator: null,
            kvs: [
              ...baseKvs(wmInfo),
              ["File Integrity", "Changed since signing"],
              ["Conflict", "Embedded watermark capability differs from URL link capability"],
              ["Local Time", `${totalMs.toFixed(1)} ms`],
            ],
            netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")}`,
          });
          return;
        }
        geometryWm = linkWm;
      }
    }

    const visDescObj = verified.evidence.get("visual_descriptor");
    const visAlg = visDescObj.get("alg");
    if (visAlg !== "proofcam-msgrid-v2.2" && visAlg !== "proofcam-msgrid-v2") {
      throw new Error(`Unsupported visual descriptor algorithm: ${visAlg}`);
    }
    const refDesc = visDescObj.get("bytes");
    const origW = verified.evidence.get("width") ?? null;
    const origH = verified.evidence.get("height") ?? null;
    const cropRefs = verified.evidence.get("crop_refs") ?? null;
    const ev = await dspSession.evaluate({
      refBytes: refDesc,
      origWidth: origW,
      origHeight: origH,
      cropRefs,
      wmPeriodPx: geometryWm.matchedPeriodPx || null,
    });
    if (runId !== activeRunId) return;
    const totalMs = performance.now() - tStart;
    performance.mark("proofcam:done");
    performance.measure("proofcam:verify", "proofcam:start", "proofcam:done");

    const wmRecovered = Boolean(geometryWm.found);
    const discText = buildDiscoveryLabel(discoveryMethod, geometryWm);
    const extraKvs = [
      ...baseKvs(geometryWm),
      ["Watermark", wmRecovered ? `Recovered (${geometryWm.scheme}, Z=${geometryWm.pilotZ})` : "Not recovered in candidate pixels"],
      ["File Integrity", "Changed since signing"],
      ["Framing", `${ev.framingMode} (frame=${Math.round(ev.contentFractionOfCandidate * 100)}%, src=${Math.round(ev.estimatedSourceCoverage * 100)}%)`],
      ["Visual Score", `tile=${ev.tileMean} · top2=${ev.top2TileMean} · div=${ev.divergentTiles}`],
      ["Local Time", `${totalMs.toFixed(1)} ms (WM ${(tWm - tDecode).toFixed(1)} ms)`],
    ];

    if (ev.verdict === "blue_strong_match") {
      const sourceHint = wmRecovered
        ? "Embedded ProofCam identifier recovered."
        : "Signed receipt located using the verification link.";
      const compromiseDesc = inCompromiseWindow
        ? " Warning: the signing device key was reported compromised during this capture window. Do not rely on this capture without additional confirmation."
        : "";
      renderResult(runId, {
        tone: inCompromiseWindow ? "amber" : "blue",
        icon: inCompromiseWindow ? "🟠" : "🔵",
        title: inCompromiseWindow ? "Signing key reported compromised" : "Strong visual match",
        desc: inCompromiseWindow
          ? "This image visually matches a registered capture, but the signing device key was reported compromised during this capture window. Creator attribution is withheld."
          : `This image closely matches a photograph registered by ${verified.verifiedCreator.handle}. ${sourceHint} Sharing apps, social platforms, and iPhone's Photo Library picker commonly re-encode JPEGs, so Strong visual match is the normal result for shared photos. To verify exact unmodified bytes (🟢), choose the original file from Files.`,
        creator: inCompromiseWindow ? null : verified.verifiedCreator,
        physicalEvidence: buildPhysicalEvidence(true),
        kvs: extraKvs,
        netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")}`,
        downloadableEvidence,
        passportContext,
        sanitizedDiagnostics: buildDiagnosticsText({
          verdictLabel: inCompromiseWindow ? "Signing key reported compromised (Amber)" : "Strong visual match (Blue)",
          exactMatch: false,
          wmRecovered,
          discoveryText: discText,
          totalMs,
        }),
      });
    } else if (ev.verdict === "amber_visual_differences") {
      renderResult(runId, {
        tone: "amber",
        icon: "🟠",
        title: "Visual differences detected",
        desc: "Parts of this image differ from the registered capture. Creator attribution is withheld when visual differences are detected.",
        creator: null,
        physicalEvidence: null,
        kvs: extraKvs,
        netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")}`,
        sanitizedDiagnostics: buildDiagnosticsText({
          verdictLabel: "Visual differences detected (Amber)",
          exactMatch: false,
          wmRecovered,
          discoveryText: discText,
          totalMs,
        }),
      });
    } else if (ev.verdict === "amber_mismatch") {
      renderResult(runId, {
        tone: "amber",
        icon: "🟠",
        title: "Image mismatch",
        desc: "The selected image does not match the associated capture record. Treat this image as unverified.",
        creator: null,
        physicalEvidence: null,
        kvs: extraKvs,
        netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")}`,
      });
    } else {
      renderResult(runId, {
        tone: "gray",
        icon: "⚪",
        title: "Inconclusive",
        desc: "A signed receipt was found, but visual comparison was inconclusive. Creator attribution is withheld until a reliable match is established.",
        creator: null,
        physicalEvidence: null,
        kvs: extraKvs,
        netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")}`,
        sanitizedDiagnostics: buildDiagnosticsText({
          verdictLabel: "Inconclusive (Gray)",
          exactMatch: false,
          wmRecovered,
          discoveryText: discText,
          totalMs,
        }),
      });
    }
  } catch (err) {
    if (runId !== activeRunId || (err instanceof Error && (err.message === "cancelled" || err.message === "disposed"))) return;
    renderResult(runId, {
      tone: "amber",
      icon: "⚠️",
      title: "Verification failed",
      desc: err instanceof Error ? err.message : "Unexpected cryptographic or decoding error.",
      creator: null,
      kvs: [["File", label]],
      netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ") || "none"}`,
    });
  } finally {
    if (dspSession) dspSession.dispose();
  }
}

function buildSharedDeviceTrustLabel(bundle, verified, proxyEvidenceSource) {
  const isMirrorSource =
    bundle.evidence_source === "blind_availability_mirror" ||
    proxyEvidenceSource === "mirror";
  const policy = classifyDeviceTrust({
    evidenceSource: isMirrorSource ? "blind_availability_mirror" : (bundle.evidence_source || null),
    servedFromMirror: isMirrorSource,
    deviceStatus: bundle.device_key_status ?? null,
    registeredAt: verified.acceptance.get("registered_at") || null,
    effectiveAt: bundle.device_status_effective_at || null,
    suspectedCompromiseFrom: bundle.suspected_compromise_from || null,
  });

  let label;
  switch (policy.status) {
    case "historical_only":
      label =
        policy.reason === "portable_bundle_offline"
          ? "Historical evidence verified offline via ProofCam Passport (live device status unavailable offline)"
          : "Historical evidence verified (mirror — current device status could not be confirmed)";
      break;
    case "active":
      label = "Active";
      break;
    case "retired_historical":
      label = "Retired (historical capture preserved)";
      break;
    case "lost_historical":
      label = `Reported lost${policy.effectiveAt ? ` (${policy.effectiveAt})` : ""} — historical capture preserved`;
      break;
    case "compromised_window_warning":
      label = `⚠️ ${policy.rawStatus === "lost" ? "REPORTED LOST / COMPROMISED" : "COMPROMISED"} (capture falls within reported compromise window)`;
      break;
    case "historical_pre_compromise":
      label = `Compromised after capture (registered before ${policy.suspectedCompromiseFrom})`;
      break;
    default:
      label = "Unavailable (current device status could not be confirmed)";
      break;
  }
  return { label, inCompromiseWindow: policy.inCompromiseWindow, isMirrorSource, policy };
}

function buildHonestVideoAudioNote({ isExact, origAudioKnown, origAudioPresent, candidateAudio }) {
  const audio = classifyAudioIntegrity({
    exactFileMatch: Boolean(isExact),
    origAudioKnown: Boolean(origAudioKnown),
    origAudioPresent: Boolean(origAudioPresent),
    candidateAudio: candidateAudio || "unknown",
  });
  switch (audio.detail) {
    case "exact_audio_metadata_unavailable":
      return "🔊 Audio: Original file is byte-exact (audio metadata unavailable)";
    case "exact_with_audio":
      return "🔊 Audio: Original file, including embedded audio, is byte-exact";
    case "exact_no_audio":
      return "🔇 Audio: Original recording had no audio track (byte-exact MP4)";
    case "derivative_audio_metadata_unavailable":
      return "🔊 Audio: Audio evidence unavailable";
    case "unexpected_audio_added":
      return "⚠️ Audio: Additional audio may be present (original recording had no audio track)";
    case "orig_had_no_audio":
      return "🔇 Audio: Original recording had no audio track";
    case "audio_stripped_or_muted":
      return "🔇 Audio: Missing in this copy (original recording included audio)";
    default:
      return "🔊 Audio: Audio integrity has not been verified (re-encoded copy)";
  }
}

async function verifyVideoFile(file, runId) {
  const requests = [];
  const tStart = performance.now();
  try {
    if (!globalThis.isSecureContext || !globalThis.crypto?.subtle) {
      renderResult(runId, {
        tone: "amber",
        icon: "⚠️",
        title: "HTTPS required for verification",
        desc: "Web Crypto requires HTTPS or localhost to verify ProofCam signatures locally.",
        creator: null,
        kvs: [["Origin", location.origin]],
        netSummary: "LOCAL NETWORK LOG: 0 requests made.",
      });
      return;
    }

    if (file.size > MAX_EMBEDDED_VIDEO_FILE_BYTES) {
      renderResult(runId, {
        tone: "amber",
        icon: "⚠️",
        title: "Video file too large",
        desc: `Selected video (${(file.size / (1024 * 1024)).toFixed(1)} MB) exceeds the 128 MB local browser safety limit.`,
        creator: null,
        kvs: [["File", file.name]],
        netSummary: "LOCAL NETWORK LOG: 0 requests made.",
      });
      return;
    }

    // H18.5 P0-5: Enforce authoritative share-link grammar BEFORE any network call or video decode!
    const linkParsed = await parseShareLink();
    if (runId !== activeRunId) return;
    if (linkParsed.state === "mismatch") {
      renderResult(runId, {
        tone: "amber",
        icon: "⚠️",
        title: "Verification link mismatch",
        desc: "The link path and capability fragment do not agree. Ask the creator for a fresh link.",
        creator: null,
        kvs: [["File", file.name]],
        netSummary: "LOCAL NETWORK LOG: 0 requests made (link mismatch blocked).",
      });
      return;
    }

    setStatus("STATE: READING VIDEO FILE LOCALLY...", runId);
    const fileBytes = new Uint8Array(await file.arrayBuffer());
    if (runId !== activeRunId) return;

    let embeddedExtraction = null;
    try {
      embeddedExtraction = await extractEmbeddedPassport(fileBytes);
      if (runId !== activeRunId) return;
    } catch (embErr) {
      if (runId !== activeRunId) return;
      if (embErr instanceof EmbeddedPassportError && embErr.code !== "unsupported_container_profile") {
        const titleMap = {
          unsupported_proof_version: "Unsupported proof version",
          truncated_embedded_proof: "Incomplete embedded proof",
        };
        renderResult(runId, {
          tone: "amber",
          icon: "⚠️",
          title: titleMap[embErr.code] || "Cannot verify embedded proof",
          desc: embErr.message || "The embedded ProofCam proof inside this video could not be verified.",
          creator: null,
          kvs: [["File", file.name], ["Embedded Proof Status", embErr.code]],
          netSummary: "LOCAL NETWORK LOG: 0 requests made.",
        });
        return;
      }
      if (fileBytes.byteLength > MAX_VIDEO_BYTES) {
        throw new Error("Video exceeds 128 MB local browser safety limit.");
      }
    }
    const hasEmbeddedPassport = Boolean(embeddedExtraction?.hasEmbeddedPassport);
    const effectiveMediaBytes = hasEmbeddedPassport ? embeddedExtraction.registeredMediaBytes : fileBytes;
    const embeddedPassportBytes = hasEmbeddedPassport ? embeddedExtraction.passportJsonBytes : null;
    const effectiveVideoBlob = hasEmbeddedPassport
      ? new Blob([effectiveMediaBytes], { type: "video/mp4" })
      : file;

    // Bind local blob URL to `<video>` preview (Astra Boundary #3: render recovered registered media bytes!)
    if (activeObjectUrl) {
      try { URL.revokeObjectURL(activeObjectUrl); } catch {}
    }
    activeObjectUrl = URL.createObjectURL(effectiveVideoBlob);
    previewImg.classList.add("hidden");
    if (previewVideo) {
      previewVideo.src = activeObjectUrl;
      previewVideo.classList.remove("hidden");
    }

    const fileSha = await sha256(effectiveMediaBytes);
    if (runId !== activeRunId) return;

    let secretBytes = null;
    let discoveryMethod = "video_watermark";
    let wmInfo = { found: false };
    let analyzed = null;

    if (linkParsed.state === "valid" && linkParsed.secretBytes) {
      secretBytes = linkParsed.secretBytes;
      discoveryMethod = "url_capability";
    } else {
      // Streaming bounded-memory extraction + watermark recovery (1 frame at a time!)
      analyzed = await streamAnalyzeVideoFile(effectiveVideoBlob, {
        needWatermark: true,
        onProgress: (msg) => setStatus(`STATE: ${msg.toUpperCase()}`, runId),
        isCancelled: () => runId !== activeRunId,
      });
      if (runId !== activeRunId) return;
      wmInfo = analyzed.wmResult;
      if (wmInfo.found) {
        secretBytes = wmInfo.payload;
        discoveryMethod = "video_watermark";
      }
    }

    if (!secretBytes) {
      renderResult(runId, {
        tone: "gray",
        icon: "⚪",
        title: "No ProofCam record found",
        desc: "No ProofCam signature was detected in this video. This does not prove the video is fake — it only means no ProofCam record was found.",
        creator: null,
        kvs: [
          ["File", `${file.name} (${(fileBytes.byteLength / (1024 * 1024)).toFixed(2)} MB)`],
          ["Duration", `${analyzed.durationSec.toFixed(1)}s (${analyzed.naturalWidth}×${analyzed.naturalHeight})`],
          ["Keyframes Checked", String(analyzed.descriptors.length)],
        ],
        netSummary: "LOCAL NETWORK LOG: 0 requests made (0 video bytes uploaded).",
      });
      return;
    }

    const { lookupId } = await deriveCapabilityKeys(secretBytes);
    const lookupHex = bytesToHex(lookupId);
    if (runId !== activeRunId) return;

    setStatus("STATE: FETCHING SIGNED VIDEO RECEIPT (0 VIDEO BYTES UPLOADED)...", runId);
    let bundle = null;
    let proxyEvidenceSource = null;
    let passportTransparencyAttachments = null;
    if (passportState !== "none" || embeddedPassportBytes) {
      if (passportState === "reading") {
        throw new Error("ProofCam Passport is still loading locally. Wait a moment and try again.");
      }
      if (passportState === "invalid" || (!activePassportText && !embeddedPassportBytes)) {
        throw new Error("The selected ProofCam Passport is invalid. Choose a valid .proofcam.json file or click Remove Passport.");
      }
      let unpacked;
      if (embeddedPassportBytes && passportState !== "none" && activePassportText) {
        const embObj = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(embeddedPassportBytes));
        const sepObj = JSON.parse(activePassportText);
        if (embObj.object_id_hex !== sepObj.object_id_hex) {
          throw new Error("Verification conflict: this video's embedded ProofCam Passport disagrees with the separate Passport file you attached.");
        }
        const embUnpacked = await decodePortableBundle(embeddedPassportBytes, { secretBytes, expectedPurpose: "portable" });
        const sepUnpacked = await decodePortableBundle(activePassportText, { secretBytes, expectedPurpose: "portable" });
        const [embCore, sepCore] = await Promise.all([
          computePortableCoreId(embUnpacked.receiptCose, embUnpacked.acceptanceCose, embUnpacked.creatorBindingCose),
          computePortableCoreId(sepUnpacked.receiptCose, sepUnpacked.acceptanceCose, sepUnpacked.creatorBindingCose),
        ]);
        if (!bytesEqual(embCore, sepCore)) {
          throw new Error("Verification conflict: embedded Passport and separate Passport contain different authenticated capture cores.");
        }
        unpacked = {
          ...embUnpacked,
          transparencyAttachments: [
            ...(embUnpacked.transparencyAttachments || []),
            ...(sepUnpacked.transparencyAttachments || []),
          ],
        };
      } else {
        unpacked = await decodePortableBundle(embeddedPassportBytes || activePassportText, {
          secretBytes,
          expectedPurpose: "portable",
        });
      }
      bundle = {
        lookup_id_hex: bytesToHex(unpacked.lookupId),
        receipt_cose_hex: bytesToHex(unpacked.receiptCose),
        acceptance_cose_hex: bytesToHex(unpacked.acceptanceCose),
        creator_binding_cose_hex: bytesToHex(unpacked.creatorBindingCose),
        device_key_status: "unknown",
        evidence_source: embeddedPassportBytes ? "embedded_passport" : "portable_bundle",
      };
      passportTransparencyAttachments = unpacked.transparencyAttachments;
      proxyEvidenceSource = "portable_bundle";
      requests.push(
        embeddedPassportBytes
          ? "PROOFCAM INSIDE Embedded Passport (0 network requests)"
          : "OFFLINE ProofCam Passport (0 network requests)"
      );
    } else if (preloadedLinkContext && preloadedLinkContext.lookupHex === lookupHex) {
      bundle = preloadedLinkContext.bundle;
      proxyEvidenceSource = preloadedLinkContext.proxyEvidenceSource;
      requests.push(`GET /api/receipts/${lookupHex.slice(0, 8)}... (preloaded, 0 video bytes)`);
    } else {
      const controller = new AbortController();
      activeFetchController = controller;
      const timer = setTimeout(() => controller.abort(), RECEIPT_FETCH_TIMEOUT_MS);
      let resp;
      try {
        resp = await fetch(`/api/receipts/${lookupHex}`, {
          method: "GET",
          credentials: "omit",
          signal: controller.signal,
        });
      } catch (fetchErr) {
        if (runId !== activeRunId) return;
        if (fetchErr?.name === "AbortError") {
          throw new Error("Timed out waiting for the signed video receipt (network timeout). Check your connection and try again.");
        }
        throw fetchErr;
      } finally {
        clearTimeout(timer);
        if (activeFetchController === controller) activeFetchController = null;
      }
      if (runId !== activeRunId) return;
      requests.push(`GET /api/receipts/${lookupHex.slice(0, 8)}... (0 video bytes)`);
      if (resp.status === 404) {
        renderResult(runId, {
          tone: "gray",
          icon: "⚪",
          title: "No ProofCam record found",
          desc: "No signed receipt matched this video's lookup identifier. This does not prove the video is fake.",
          creator: null,
          kvs: [["Lookup ID", lookupHex.slice(0, 16) + "..."]],
          netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")} (404)`,
        });
        return;
      }
      if (!resp.ok) throw new Error(`Receipt service returned HTTP ${resp.status}`);
      proxyEvidenceSource = resp.headers.get("X-ProofCam-Evidence-Source");
      bundle = await resp.json();
    }

    setStatus("STATE: VALIDATING SIGNATURES & VIDEO MERKLE TIMELINE...", runId);
    const receiptCoseBytes = hexToBytes(bundle.receipt_cose_hex);
    const verified = await verifyAnchoredBundle({
      secretBytes,
      receiptCose: receiptCoseBytes,
      acceptanceCose: hexToBytes(bundle.acceptance_cose_hex),
      creatorBindingCose: hexToBytes(bundle.creator_binding_cose_hex),
    });
    if (runId !== activeRunId) return;

    const cap = verified.receipt.get("capture");
    const mediaKind = cap?.get("media_kind");
    const videoPolicyV = cap?.get("video_policy_v");
    if (mediaKind !== "video") {
      renderResult(runId, {
        tone: "gray",
        icon: "📷",
        title: "This record is for a still photo",
        desc: "The opened verification link belongs to a ProofCam photograph, not a video clip.",
        creator: null,
        physicalEvidence: null,
        kvs: [["Media Kind", String(mediaKind || "photo")]],
        netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")}`,
      });
      return;
    }
    if (videoPolicyV !== VIDEO_POLICY_V) {
      throw new Error(`Unsupported video_policy_v (${String(videoPolicyV)}); update verifier to read this video receipt.`);
    }

    // Recompute and validate contiguous monotonic timeline Merkle root!
    const refSegments = await verifyVideoTimelineRoot(verified.evidence);
    const refSha = verified.evidence.get("final_sha256");
    const origAudioKnown = typeof verified.evidence.get("audio_present") === "boolean";
    const origAudioPresent = verified.evidence.get("audio_present") === true;
    const origDurationMs = Number(verified.evidence.get("duration_ms") || refSegments.length * 1000);
    const trustInfo = buildSharedDeviceTrustLabel(bundle, verified, proxyEvidenceSource);

    let transparencySummary = "Registered by ProofCam (awaiting next transparency checkpoint)";
    if (Array.isArray(passportTransparencyAttachments) && passportTransparencyAttachments.length > 0) {
      const bestTp = await verifyPortableEvidenceSet({
        attachments: passportTransparencyAttachments,
        receiptCose: receiptCoseBytes,
        expectedDomain: verified.verificationDomain,
      });
      if (bestTp) {
        transparencySummary = `Included in signed checkpoint #${bestTp.checkpointSeq} (leaf ${bestTp.leafIndex + 1}/${bestTp.treeSize}) · Verified offline`;
      }
    } else if (bundle.transparency_proof) {
      const tp = await verifyTransparencyProof({
        proof: bundle.transparency_proof,
        receiptCose: receiptCoseBytes,
        expectedDomain: verified.verificationDomain,
      });
      if (tp) {
        const tsPolicy = classifyTimestampEvidence(tp);
        if (tsPolicy.status === "bitcoin_proof_available") {
          transparencySummary = `Included in signed checkpoint #${tp.checkpointSeq} (leaf ${tp.leafIndex + 1}/${tp.treeSize}) · Bitcoin timestamp proof available`;
        } else if (tsPolicy.status === "calendar_pending") {
          transparencySummary = `Included in signed checkpoint #${tp.checkpointSeq} (leaf ${tp.leafIndex + 1}/${tp.treeSize}) · Submitted for independent timestamping`;
        } else {
          transparencySummary = `Included in signed checkpoint #${tp.checkpointSeq} (leaf ${tp.leafIndex + 1}/${tp.treeSize})`;
        }
      }
    }

    const videoPassportContext = {
      secretBytes,
      lookupHex,
      receiptCose: receiptCoseBytes,
      acceptanceCose: hexToBytes(bundle.acceptance_cose_hex),
      creatorBindingCose: hexToBytes(bundle.creator_binding_cose_hex),
      transparencyAttachments:
        passportTransparencyAttachments ||
        (bundle.transparency_proof?.checkpoint_cose_hex
          ? [{
              checkpointCose: hexToBytes(bundle.transparency_proof.checkpoint_cose_hex),
              leafIndex: Number(bundle.transparency_proof.leaf_index),
              auditPath: (bundle.transparency_proof.audit_path_hex || []).map(hexToBytes),
              witnessCosignatures: (bundle.transparency_proof.witness_cosignatures_hex || []).map(hexToBytes),
              otsProof: bundle.transparency_proof.ots_proof_hex ? hexToBytes(bundle.transparency_proof.ots_proof_hex) : new Uint8Array(0),
            }]
          : []),
    };

    const downloadableEvidence = {
      schema: "proofcam-browser-evidence-packet-v1",
      media_kind: "video",
      contains_video_bytes: false,
      lookup_id_hex: lookupHex,
      verified_creator_handle: verified.verifiedCreator.handle,
      trust_root_label: verified.verifiedCreator.trustRootLabel,
      registered_at: verified.acceptance.get("registered_at"),
      signed_artifacts: {
        receipt_cose_hex: bundle.receipt_cose_hex,
        acceptance_cose_hex: bundle.acceptance_cose_hex,
        creator_binding_cose_hex: bundle.creator_binding_cose_hex,
      },
    };

    const buildBaseKvs = (meta) => [
      ["Media", meta ? `Verified Video v${videoPolicyV} (${meta.naturalWidth}×${meta.naturalHeight}, ${meta.durationSec.toFixed(1)}s)` : `Verified Video v${videoPolicyV} (${(origDurationMs / 1000).toFixed(1)}s)`],
      ["Signed Source", `${refSegments.length} anchor(s) (${(origDurationMs / 1000).toFixed(1)}s) · ${origAudioKnown ? (origAudioPresent ? "with audio" : "silent") : "audio unknown"}`],
      ["Discovery", discoveryMethod === "url_capability" ? "Verification link" : `TileWM v2.1 Video (${wmInfo.recoveryMode}, Z=${wmInfo.pilotZ})`],
      ["Trust Root", verified.verifiedCreator.trustRootLabel],
      ["Device Status", trustInfo.label],
      ["Transparency Log", transparencySummary],
      ["Registered At", verified.acceptance.get("registered_at")],
    ];

    // H18.5 P1-6 Exact SHA-256 Fast Path (runs BEFORE decoding frames when link capability was provided!)
    if (refSha instanceof Uint8Array && bytesEqual(fileSha, refSha)) {
      const totalMs = performance.now() - tStart;
      const exactSegments = buildExactPresentationSegments(refSegments);
      const compromiseNote = trustInfo.inCompromiseWindow
        ? " Warning: the signing device key was later reported compromised for this time window."
        : "";
      renderResult(runId, {
        tone: trustInfo.inCompromiseWindow ? "amber" : "green",
        icon: trustInfo.inCompromiseWindow ? "⚠️" : "🟢",
        title: trustInfo.inCompromiseWindow
          ? "Signing key reported compromised"
          : (hasEmbeddedPassport ? "Original media verified" : "Exact video file verified"),
        desc: trustInfo.inCompromiseWindow
          ? "This MP4 matches a registered capture, but the signing device key was reported compromised for this time window. Creator attribution is withheld."
          : (hasEmbeddedPassport
            ? `This video matches the registered original by ${verified.verifiedCreator.handle} exactly. ✓ Proof included in this file — verified locally with zero uploads.`
            : `This MP4 matches the signed video registered by ${verified.verifiedCreator.handle} byte-for-byte.`),
        creator: trustInfo.inCompromiseWindow ? null : verified.verifiedCreator,
        videoTimeline: {
          isExact: true,
          header: `EXACT VIDEO TIMELINE · ${refSegments.length}/${refSegments.length} SIGNED SEGMENTS`,
          segments: exactSegments,
          sourceStartMs: 0,
          sourceEndMs: origDurationMs,
          sourceDurationMs: origDurationMs,
          matchedCount: refSegments.length,
          alignmentAmbiguous: false,
          legend: hasEmbeddedPassport
            ? "All segments match the registered original MP4 exactly (ProofCam Inside). Select any segment to inspect."
            : "All segments match the signed original MP4 byte-for-byte. Select any segment to inspect.",
          audioNote: buildHonestVideoAudioNote({ isExact: true, origAudioKnown, origAudioPresent, candidateAudio: "unknown" }),
        },
        kvs: [
          ...buildBaseKvs(analyzed),
          ["File Integrity", hasEmbeddedPassport ? "Exact Registered MP4 SHA-256 Match (ProofCam Inside)" : "Exact MP4 SHA-256 Match"],
          ["Local Time", `${totalMs.toFixed(0)} ms`],
        ],
        netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")} (0 video bytes uploaded)`,
        downloadableEvidence,
        passportContext: videoPassportContext,
      });
      return;
    }

    // Derivative / re-encoded / trimmed / spliced clip: stream-decode anchors if not already decoded
    if (!analyzed) {
      analyzed = await streamAnalyzeVideoFile(effectiveVideoBlob, {
        needWatermark: discoveryMethod === "url_capability",
        onProgress: (msg) => setStatus(`STATE: ${msg.toUpperCase()}`, runId),
        isCancelled: () => runId !== activeRunId,
      });
      if (runId !== activeRunId) return;
    }

    // Association conflict check when discovered via link
    if (discoveryMethod === "url_capability" && analyzed.wmResult?.found) {
      if (!bytesEqual(analyzed.wmResult.payload, secretBytes)) {
        renderResult(runId, {
          tone: "amber",
          icon: "🟠",
          title: "Association conflict",
          desc: "This video carries a different ProofCam origin identifier than the verification link you opened.",
          creator: null,
          kvs: [...buildBaseKvs(analyzed), ["Conflict", "Embedded video watermark differs from URL capability"]],
          netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")}`,
        });
        return;
      }
    }

    setStatus("STATE: ALIGNING SAMPLED VIDEO ANCHORS LOCALLY...", runId);
    const coarseEval = alignAndEvaluateVideoTimeline(
      analyzed.descriptors,
      refSegments,
      analyzed.anchorsSec,
      analyzed.frameDiagnostics
    );
    const evalRes = await refineVideoAlignmentWithSignedAnchors({
      fileOrBlob: effectiveVideoBlob,
      coarseEval,
      refSegments,
      onProgress: (msg) => setStatus(`STATE: ${msg.toUpperCase()}`, runId),
      isCancelled: () => runId !== activeRunId,
    });
    if (runId !== activeRunId) return;
    const totalMs = performance.now() - tStart;

    const audioNote = buildHonestVideoAudioNote({
      isExact: false,
      origAudioKnown,
      origAudioPresent,
      candidateAudio: analyzed.candidateAudio,
    });
    const compromiseNote = trustInfo.inCompromiseWindow
      ? " Warning: the signing device key was reported compromised during this capture window."
      : "";

    const perAnchorLines = evalRes.segments.map((seg) => {
      const d = seg.diag || {};
      const lumaStr = typeof d.lumaMean === "number" ? ` luma=${d.lumaMean}±${d.lumaStd} a0=${d.transparentFrac}` : "";
      const retryStr = d.retries ? ` retries=${d.retries}` : "";
      const repStr = d.repeatCheckMismatch ? " repeatFix=yes" : "";
      return `s${seg.candSec}(@${Number(seg.anchorSec).toFixed(2)}s->ref:${seg.sourceSec ?? "-"}): tile=${seg.tileMean} top2=${seg.top2TileMean ?? "-"} div=${seg.divergentTiles}${lumaStr}${retryStr}${repStr} [${seg.status}]`;
    });

    const buildVideoDiagnosticsText = (verdictLabel) => [
      "PROOFCAM VIDEO VERIFIER DIAGNOSTICS (H18.7)",
      `Result: ${verdictLabel}`,
      `Source: ${refSegments.length} anchors (${(origDurationMs / 1000).toFixed(2)}s)`,
      `Candidate: ${analyzed.descriptors.length} anchors (${analyzed.durationSec.toFixed(2)}s, ${analyzed.naturalWidth}x${analyzed.naturalHeight})`,
      `Alignment: offset=${evalRes.offsetSeconds ?? "ambiguous"}s shift=${evalRes.fractionalShiftMs ?? 0}ms matched=${evalRes.matchedCount}/${evalRes.candidateDurationSec} margin=${evalRes.uniquenessMargin}`,
      `Discovery: ${discoveryMethod === "url_capability" ? "url_capability" : `${wmInfo.recoveryMode} (Z=${wmInfo.pilotZ})`}`,
      `Local time: ${totalMs.toFixed(0)} ms`,
      "",
      "PER-ANCHOR SCORES (NO SECRETS, NO PIXELS, NO LOOKUP IDS)",
      ...perAnchorLines,
      "",
      "PRIVACY",
      "Video bytes uploaded: 0",
      "Secrets/LookupIDs included: 0",
    ].join("\n");

    const extraKvs = [
      ...buildBaseKvs(analyzed),
      ["File Integrity", "Re-encoded / modified since signing"],
      ["Timeline Alignment", evalRes.alignmentAmbiguous
        ? `${evalRes.matchedCount}/${evalRes.candidateDurationSec} sampled anchors similar (position ambiguous; margin=${evalRes.uniquenessMargin})`
        : `${evalRes.matchedCount}/${evalRes.candidateDurationSec} sampled anchors matched (offset ${evalRes.offsetSeconds >= 0 ? "+" : ""}${evalRes.offsetSeconds}s, shift ${evalRes.fractionalShiftMs >= 0 ? "+" : ""}${evalRes.fractionalShiftMs || 0}ms)`],
      ["Sampled Anchors", perAnchorLines.join(" | ")],
      ["Local Time", `${totalMs.toFixed(0)} ms`],
    ];

    if (evalRes.verdict === "blue_strong_match") {
      renderResult(runId, {
        tone: trustInfo.inCompromiseWindow ? "amber" : "blue",
        icon: trustInfo.inCompromiseWindow ? "⚠️" : "🔵",
        title: trustInfo.inCompromiseWindow ? "Signing key reported compromised" : "Strong video visual match",
        desc: trustInfo.inCompromiseWindow
          ? "Sampled frames match a registered recording, but the signing device key was reported compromised for this time window. Creator attribution is withheld."
          : `All ${evalRes.matchedCount} sampled frames closely match a video registered by ${verified.verifiedCreator.handle}. Social apps routinely re-encode MP4s; audio and frames between samples are not independently verified.`,
        creator: trustInfo.inCompromiseWindow ? null : verified.verifiedCreator,
        videoTimeline: {
          ...evalRes,
          isExact: false,
          sourceDurationMs: origDurationMs,
          header: `SAMPLED FRAME TIMELINE · ${evalRes.matchedCount}/${evalRes.candidateDurationSec} MATCHED`,
          legend: "Blue markers closely match sampled frames from the signed video. Select any marker to inspect.",
          audioNote,
        },
        kvs: extraKvs,
        netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")} (0 video bytes uploaded)`,
        downloadableEvidence,
        passportContext: videoPassportContext,
        sanitizedDiagnostics: buildVideoDiagnosticsText("Strong video visual match (Blue)"),
      });
    } else if (evalRes.verdict === "blue_partial_match") {
      const winLabel = `${formatTimecode(evalRes.sourceStartSec)}–${formatTimecode(evalRes.sourceEndSec)}`;
      const srcLenLabel = formatTimecode(evalRes.sourceDurationSec);
      renderResult(runId, {
        tone: trustInfo.inCompromiseWindow ? "amber" : "blue",
        icon: trustInfo.inCompromiseWindow ? "⚠️" : "🔵",
        title: trustInfo.inCompromiseWindow ? "Signing key reported compromised" : "Partial video match",
        desc: trustInfo.inCompromiseWindow
          ? "Sampled frames match a trimmed segment of a registered recording, but the signing device key was reported compromised for this time window. Creator attribution is withheld."
          : `Sampled frames match ${winLabel} of a ${srcLenLabel} video registered by ${verified.verifiedCreator.handle}. Original context before or after this trimmed clip may be missing.`,
        creator: trustInfo.inCompromiseWindow ? null : verified.verifiedCreator,
        videoTimeline: {
          ...evalRes,
          isExact: false,
          sourceDurationMs: origDurationMs,
          header: `TRIMMED CLIP · MATCHES SOURCE ${winLabel} OF ${srcLenLabel}`,
          legend: "Original context outside this trimmed window may be missing. Select any marker to inspect.",
          audioNote,
        },
        kvs: extraKvs,
        netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")} (0 video bytes uploaded)`,
        downloadableEvidence,
        passportContext: videoPassportContext,
        sanitizedDiagnostics: buildVideoDiagnosticsText(`Partial video match (${winLabel} of ${srcLenLabel})`),
      });
    } else if (evalRes.verdict === "blue_ambiguous_match") {
      renderResult(runId, {
        tone: trustInfo.inCompromiseWindow ? "amber" : "blue",
        icon: trustInfo.inCompromiseWindow ? "⚠️" : "🔵",
        title: trustInfo.inCompromiseWindow ? "Signing key reported compromised" : "Visual similarity detected",
        desc: trustInfo.inCompromiseWindow
          ? "This clip resembles a registered recording, but the signing device key was reported compromised for this time window. Creator attribution is withheld."
          : `This clip resembles a video registered by ${verified.verifiedCreator.handle}, but its exact position in the original recording could not be uniquely established (for example, static or repetitive framing). Original context may be missing.`,
        creator: trustInfo.inCompromiseWindow ? null : verified.verifiedCreator,
        videoTimeline: {
          ...evalRes,
          isExact: false,
          sourceDurationMs: origDurationMs,
          header: `SAMPLED FRAME SIMILARITY · EXACT POSITION AMBIGUOUS`,
          legend: "Visual similarity detected across sampled frames, but multiple timestamps matched equally well.",
          audioNote,
        },
        kvs: extraKvs,
        netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")} (0 video bytes uploaded)`,
        downloadableEvidence,
        passportContext: videoPassportContext,
        sanitizedDiagnostics: buildVideoDiagnosticsText("Visual similarity detected (Ambiguous)"),
      });
    } else if (evalRes.verdict === "amber_visual_differences") {
      const alteredText = formatAlteredRanges(evalRes.alteredSeconds);
      renderResult(runId, {
        tone: "amber",
        icon: "🟠",
        title: alteredText ? `Visual differences detected at sampled frames (${alteredText})` : "Visual differences detected at sampled frames",
        desc: `Differences were observed near ${alteredText || "the highlighted markers"} compared to the signed recording. Creator attribution is withheld when visual differences are detected. Other frames between samples may also differ.`,
        creator: null,
        videoTimeline: {
          ...evalRes,
          isExact: false,
          sourceDurationMs: origDurationMs,
          header: `SAMPLED FRAME TIMELINE · ${evalRes.alteredSeconds.length} DIFFERENCE(S) OBSERVED`,
          legend: `Blue = sampled frame matches · Amber = visual difference observed near ${alteredText || "highlighted markers"}. Other frames may also differ.`,
          audioNote,
        },
        kvs: [
          ...extraKvs,
          ["Sampled Differences", alteredText || "outside source window"],
        ],
        netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")} (0 video bytes uploaded)`,
        sanitizedDiagnostics: buildVideoDiagnosticsText(`Visual differences detected (${alteredText || "sampled"})`),
      });
    } else if (evalRes.verdict === "gray_inconclusive") {
      renderResult(runId, {
        tone: "gray",
        icon: "⚪",
        title: evalRes.limitedEvidence ? "Limited video evidence" : "Inconclusive video comparison",
        desc: evalRes.limitedEvidence
          ? "The recording is too short or visually uniform to establish a reliable visual match. Choose the original file for an exact check."
          : "A signed video receipt was found, but visual alignment was inconclusive. This does not prove the video is fake.",
        creator: null,
        physicalEvidence: null,
        videoTimeline: {
          ...evalRes,
          isExact: false,
          sourceDurationMs: origDurationMs,
          header: evalRes.limitedEvidence ? "SAMPLED FRAME TIMELINE · LIMITED EVIDENCE" : "SAMPLED FRAME TIMELINE · INCONCLUSIVE",
          legend: "Not enough distinct sampled frames could be aligned reliably.",
          audioNote,
        },
        kvs: extraKvs,
        netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")} (0 video bytes uploaded)`,
        sanitizedDiagnostics: buildVideoDiagnosticsText(evalRes.limitedEvidence ? "Limited video evidence (Gray)" : "Inconclusive (Gray)"),
      });
    } else {
      renderResult(runId, {
        tone: "amber",
        icon: "🟠",
        title: "Video mismatch",
        desc: "The sampled frames in this video do not match the associated ProofCam capture record. Treat this video as unverified.",
        creator: null,
        videoTimeline: {
          isExact: false,
          header: "SAMPLED FRAME TIMELINE · NO MATCHING ANCHORS",
          segments: evalRes.segments,
          legend: "None of the sampled frames matched the signed video timeline.",
          audioNote,
        },
        kvs: extraKvs,
        netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ")} (0 video bytes uploaded)`,
        sanitizedDiagnostics: buildVideoDiagnosticsText("Video mismatch (Amber)"),
      });
    }
  } catch (err) {
    if (runId !== activeRunId || (err instanceof Error && (err.message === "cancelled" || err.message === "disposed"))) return;
    renderResult(runId, {
      tone: "amber",
      icon: "⚠️",
      title: "Video verification failed",
      desc: err instanceof Error ? err.message : "Could not decode or verify this video locally.",
      creator: null,
      kvs: [["File", file.name]],
      netSummary: `LOCAL NETWORK LOG: ${requests.join(" | ") || "0 requests made"}`,
    });
  }
}

async function handleFileSelection(file) {
  const runId = ++activeRunId;
  resetResult();
  if (isVideoFile(file)) {
    await verifyVideoFile(file, runId);
    return;
  }
  if (file.size > MAX_FILE_BYTES) {
    renderResult(runId, {
      tone: "amber",
      icon: "⚠️",
      title: "File too large",
      desc: `Selected file (${(file.size / (1024 * 1024)).toFixed(1)} MB) exceeds the 25 MB local safety limit.`,
      creator: null,
      kvs: [["File", file.name]],
      netSummary: "LOCAL NETWORK LOG: 0 requests made.",
    });
    return;
  }
  setStatus("STATE: READING FILE LOCALLY...");
  let bytes;
  try {
    bytes = new Uint8Array(await file.arrayBuffer());
  } catch {
    if (runId !== activeRunId) return;
    renderResult(runId, {
      tone: "amber",
      icon: "⚠️",
      title: "Couldn't open this photo",
      desc: "Try downloading it from iCloud or choosing another copy.",
      creator: null,
      kvs: [["File", file.name]],
      netSummary: "LOCAL NETWORK LOG: 0 requests made (local file read failed).",
    });
    return;
  }
  if (runId !== activeRunId) return;
  await verifyBytes(bytes, file.name, runId);
}

if (downloadBundleBtn) {
  downloadBundleBtn.addEventListener("click", () => {
    if (!lastDownloadableEvidence) return;
    const blob = new Blob([JSON.stringify(lastDownloadableEvidence, null, 2) + "\n"], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `proofcam-evidence-${lastDownloadableEvidence.lookup_id_hex.slice(0, 12)}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
}

if (savePassportBtn) {
  savePassportBtn.addEventListener("click", async () => {
    if (!lastPassportContext) return;
    try {
      const ctx = lastPassportContext;
      const passport = await encodePortableBundle({
        secretBytes: ctx.secretBytes,
        receiptCose: ctx.receiptCose,
        acceptanceCose: ctx.acceptanceCose,
        creatorBindingCose: ctx.creatorBindingCose,
        transparencyAttachments: ctx.transparencyAttachments || [],
        purpose: "portable",
      });
      // Full archival round-trip self-verification (decrypt + COSE chain + transparency attachments)!
      const unpacked = await decodePortableBundle(passport, {
        secretBytes: ctx.secretBytes,
        expectedPurpose: "portable",
      });
      const rtVerified = await verifyAnchoredBundle({
        secretBytes: ctx.secretBytes,
        receiptCose: unpacked.receiptCose,
        acceptanceCose: unpacked.acceptanceCose,
        creatorBindingCose: unpacked.creatorBindingCose,
      });
      if (unpacked.transparencyAttachments.length > 0) {
        await verifyPortableEvidenceSet({
          attachments: unpacked.transparencyAttachments,
          receiptCose: unpacked.receiptCose,
          expectedDomain: rtVerified.verificationDomain,
        });
      }
      const jsonText = JSON.stringify(passport, null, 2) + "\n";
      const randBytes = new Uint8Array(4);
      globalThis.crypto.getRandomValues(randBytes);
      const randSuffix = bytesToHex(randBytes);
      const blob = new Blob([jsonText], { type: "application/vnd.proofcam.passport+json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `proofcam-passport-${randSuffix}.proofcam.json`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      savePassportBtn.textContent = "✓ Passport download started";
    } catch {
      savePassportBtn.textContent = "Export failed";
    }
  });
}

function setPassportFeedback(msg, isSuccess = false) {
  if (!passportStatus) return;
  if (!msg) {
    passportStatus.textContent = "";
    passportStatus.className = "link-feedback hidden";
    return;
  }
  passportStatus.textContent = msg;
  passportStatus.className = `link-feedback ${isSuccess ? "success" : "info"}`;
}

function clearWebsitePassport() {
  passportSelectionId += 1;
  passportState = "none";
  activePassportText = null;
  if (passportFileInput) passportFileInput.value = "";
  removePassportBtn?.classList.add("hidden");
  setPassportFeedback("Removed ProofCam Passport — online verification restored.", false);
}

choosePassportBtn?.addEventListener("click", () => passportFileInput?.click());
removePassportBtn?.addEventListener("click", clearWebsitePassport);
passportFileInput?.addEventListener("change", async () => {
  const pf = passportFileInput.files?.[0] || null;
  if (!pf) return;
  passportFileInput.value = "";
  const selId = ++passportSelectionId;
  ++activeRunId;
  ++preloadSeq;
  cancelActiveNetwork();
  cancelActiveWorker("cancelled");
  clearPreloadedLinkState();
  removePassportBtn?.classList.remove("hidden");
  if (pf.size <= 0) {
    passportState = "invalid";
    activePassportText = null;
    setPassportFeedback("Invalid ProofCam Passport: file is empty (staying offline — 0 network requests).", false);
    return;
  }
  if (pf.size > MAX_OUTER_JSON_BYTES) {
    passportState = "invalid";
    activePassportText = null;
    setPassportFeedback("Invalid ProofCam Passport: file exceeds 512 KiB safety limit (staying offline).", false);
    return;
  }
  passportState = "reading";
  activePassportText = null;
  setPassportFeedback(`Loading ProofCam Passport "${pf.name}" locally...`, false);
  try {
    const txt = await pf.text();
    if (selId !== passportSelectionId) return;
    if (!txt || txt.trim().length === 0) {
      passportState = "invalid";
      activePassportText = null;
      setPassportFeedback("Invalid ProofCam Passport: file is empty (staying offline).", false);
      return;
    }
    passportState = "ready";
    activePassportText = txt;
    setPassportFeedback(`✓ Offline Passport "${pf.name}" loaded — choose a photo or video to verify with 0 network requests.`, true);
  } catch {
    if (selId !== passportSelectionId) return;
    passportState = "invalid";
    activePassportText = null;
    setPassportFeedback("Could not read ProofCam Passport locally (staying offline).", false);
  }
});

if (copyDiagBtn) {
  copyDiagBtn.addEventListener("click", async () => {
    if (!lastSanitizedDiagnostics) return;
    try {
      await navigator.clipboard.writeText(lastSanitizedDiagnostics);
      copyDiagBtn.textContent = "✓ Copied Sanitized Diagnostics";
    } catch {
      copyDiagBtn.textContent = "Clipboard unavailable";
    }
  });
}

fileInput.addEventListener("change", async (e) => {
  const f = e.target.files?.[0];
  e.target.value = "";
  if (!f) return;
  await handleFileSelection(f);
});

if (choosePhotoBtn) {
  choosePhotoBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    fileInput.click();
  });
}

dropzone.addEventListener("click", (e) => {
  if (e.target === fileInput || e.target === choosePhotoBtn) return;
  fileInput.click();
});

dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("drag"); });
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag"));
dropzone.addEventListener("drop", async (e) => {
  e.preventDefault();
  e.stopPropagation();
  windowDragDepth = 0;
  dropzone.classList.remove("drag");
  windowDropOverlay?.classList.add("hidden");
  const f = e.dataTransfer.files?.[0];
  if (!f) return;
  await handleFileSelection(f);
});

// H19.4 Full-Window Drag-and-Drop (ignores non-file text drags cleanly!)
let windowDragDepth = 0;
function isFileDragEvent(e) {
  const types = e.dataTransfer?.types;
  return Boolean(types && Array.from(types).includes("Files"));
}
window.addEventListener("dragenter", (e) => {
  if (!isFileDragEvent(e)) return;
  e.preventDefault();
  windowDragDepth += 1;
  windowDropOverlay?.classList.remove("hidden");
});
window.addEventListener("dragover", (e) => {
  if (!isFileDragEvent(e)) return;
  e.preventDefault();
});
window.addEventListener("dragleave", (e) => {
  if (!isFileDragEvent(e)) return;
  windowDragDepth = Math.max(0, windowDragDepth - 1);
  if (windowDragDepth === 0) windowDropOverlay?.classList.add("hidden");
});
window.addEventListener("drop", async (e) => {
  if (!isFileDragEvent(e)) return;
  e.preventDefault();
  windowDragDepth = 0;
  windowDropOverlay?.classList.add("hidden");
  dropzone.classList.remove("drag");
  const f = e.dataTransfer?.files?.[0];
  if (!f) return;
  await handleFileSelection(f);
});

// H19.4 Zero-Click Global Clipboard Paste (Cmd+V / Ctrl+V anywhere outside text inputs!)
window.addEventListener("paste", async (e) => {
  const active = document.activeElement;
  if (
    active &&
    active.offsetParent !== null &&
    (active.tagName === "INPUT" ||
      active.tagName === "TEXTAREA" ||
      active.isContentEditable)
  ) {
    return;
  }
  const cd = e.clipboardData;
  if (!cd) return;
  // 1. Check pasted image/video file items first (supports both DataTransfer.items and .files)
  const candidateFiles = [];
  if (cd.items && cd.items.length > 0) {
    for (const item of Array.from(cd.items)) {
      if (item.kind === "file") {
        const f = item.getAsFile();
        if (f) candidateFiles.push(f);
      }
    }
  }
  if (candidateFiles.length === 0 && cd.files && cd.files.length > 0) {
    for (const f of Array.from(cd.files)) candidateFiles.push(f);
  }
  for (const f of candidateFiles) {
    if (String(f.type || "").startsWith("image/") || isVideoFile(f)) {
      e.preventDefault();
      await handleFileSelection(f);
      return;
    }
  }
  // 2. Check pasted ProofCam share URL
  const pastedText = (cd.getData("text/plain") || "").trim();
  if (pastedText && /^https?:\/\/[^/\s]+\/r\/[0-9a-f]{32}(#s=[A-Za-z0-9_-]{22})?$/i.test(pastedText)) {
    e.preventDefault();
    setVerifierTab("link");
    if (pasteLinkInput) pasteLinkInput.value = pastedText;
    checkLinkBtn?.click();
  }
});

document.querySelectorAll("[data-sample]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const runId = ++activeRunId;
    resetResult();
    const name = btn.dataset.sample;
    setStatus(`STATE: LOADING LOCAL GOLDEN FIXTURE (${name})...`);
    try {
      const res = await fetch(`/samples/${name}`);
      if (!res.ok) throw new Error(`Fixture HTTP ${res.status}`);
      const bytes = new Uint8Array(await res.arrayBuffer());
      if (runId !== activeRunId) return;
      await verifyBytes(bytes, name, runId);
    } catch (err) {
      renderResult(runId, {
        tone: "amber",
        icon: "⚠️",
        title: "Fixture load failed",
        desc: err instanceof Error ? err.message : "Could not load sample fixture.",
        creator: null,
        kvs: [["Fixture", name]],
        netSummary: "LOCAL NETWORK LOG: sample load failed",
      });
    }
  });
});

/**
 * Single authoritative verification link parser shared by both page-load preload AND file verification!
 * Enforces strict fragment grammar (exact single canonical 22-char base64url `s` parameter = 16 bytes)
 * and returns `{ state: "valid" | "incomplete" | "mismatch" | "absent", lookupHex, secretBytes, pathLookupHex }`.
 */
async function parseShareLink() {
  const pathMatch = location.pathname.match(/^\/r\/([0-9a-f]{32})$/i);
  const pathLookupHex = pathMatch ? pathMatch[1].toLowerCase() : null;
  const rawHash = location.hash.startsWith("#") ? location.hash.slice(1) : "";
  if (!rawHash) {
    return {
      state: pathLookupHex ? "incomplete" : "absent",
      lookupHex: pathLookupHex,
      secretBytes: null,
      pathLookupHex,
    };
  }
  const params = new URLSearchParams(rawHash);
  const sValues = params.getAll("s");
  if (sValues.length === 0) {
    return {
      state: pathLookupHex ? "incomplete" : "absent",
      lookupHex: pathLookupHex,
      secretBytes: null,
      pathLookupHex,
    };
  }
  if (sValues.length > 1 || !/^[A-Za-z0-9_-]{21}[AQgw]$/.test(sValues[0])) {
    return { state: pathLookupHex ? "mismatch" : "incomplete", lookupHex: null, secretBytes: null, pathLookupHex };
  }
  try {
    const secretBytes = b64uDecode(sValues[0]);
    if (secretBytes.length !== 16) {
      return { state: pathLookupHex ? "mismatch" : "incomplete", lookupHex: null, secretBytes: null, pathLookupHex };
    }
    const { lookupId } = await deriveCapabilityKeys(secretBytes);
    const lookupHex = bytesToHex(lookupId);
    if (pathLookupHex && pathLookupHex !== lookupHex) {
      return { state: "mismatch", lookupHex, secretBytes: null, pathLookupHex };
    }
    return { state: "valid", lookupHex, secretBytes, pathLookupHex };
  } catch {
    return { state: pathLookupHex ? "mismatch" : "incomplete", lookupHex: null, secretBytes: null, pathLookupHex };
  }
}

function clearPreloadedLinkState() {
  if (activePreloadController) {
    activePreloadController.abort();
    activePreloadController = null;
  }
  activePreloadPromise = null;
  activePreloadLookupHex = null;
  preloadedLinkContext = null;
  linkPreloadHasVisibleContent = false;
  if (linkPreloadCard) linkPreloadCard.classList.add("hidden");
  if (linkPreloadCta) linkPreloadCta.classList.add("hidden");
  if (dropzoneHeading) dropzoneHeading.textContent = "Drop a photo or video right here.";
  if (dropzoneSub) {
    const hint = document.createElement("span");
    hint.className = "desktop-only-hint";
    hint.textContent = " — or drop / paste (⌘V / Ctrl+V) anywhere";
    dropzoneSub.replaceChildren("Choose a saved photo, screenshot, or video up to 30 seconds", hint, ".");
  }
}

async function preloadVerificationLinkIfPresent() {
  const seq = ++preloadSeq;
  clearPreloadedLinkState();
  if (!linkPreloadCard || !globalThis.isSecureContext || !globalThis.crypto?.subtle) {
    return { status: "unavailable" };
  }

  const parsed = await parseShareLink();
  if (seq !== preloadSeq) return { status: "cancelled" };

  if (parsed.state === "absent") return { status: "absent" };
  if (parsed.state === "incomplete") {
    linkPreloadHasVisibleContent = true;
    if (currentBoothState === "input") linkPreloadCard.classList.remove("hidden");
    linkPreloadHandle.textContent = "Verification link incomplete";
    linkPreloadMeta.textContent = "This link is missing its #s= verification key (some apps strip URL fragments). Choose the photo below — ProofCam will read its embedded watermark locally.";
    return { status: "incomplete" };
  }
  if (parsed.state === "mismatch") {
    linkPreloadHasVisibleContent = true;
    if (currentBoothState === "input") linkPreloadCard.classList.remove("hidden");
    linkPreloadHandle.textContent = "⚠️ Verification link mismatch";
    linkPreloadMeta.textContent = "The link path and capability fragment do not agree. Ask the creator for a fresh link.";
    return { status: "mismatch" };
  }

  const { lookupHex, secretBytes } = parsed;
  // P0 offline-intent guard: NEVER hit /api/receipts/ while ProofCam Passport offline mode is active!
  if (passportOfflineRequested()) {
    linkPreloadHasVisibleContent = true;
    if (currentBoothState === "input") linkPreloadCard.classList.remove("hidden");
    linkPreloadHandle.textContent = "Verification key loaded locally";
    linkPreloadMeta.textContent = "Offline Passport mode is active (0 network requests). Choose the matching photo or video below to check it against your Passport.";
    return { status: "offline_capability_ready", lookupHex };
  }
  const controller = new AbortController();
  activePreloadController = controller;
  activePreloadLookupHex = lookupHex;
  const timer = setTimeout(() => controller.abort(), RECEIPT_FETCH_TIMEOUT_MS);

  let outcome = { status: "error" };
  const task = (async () => {
    try {
      const resp = await fetch(`/api/receipts/${lookupHex}`, {
        method: "GET",
        credentials: "omit",
        signal: controller.signal,
      });
      if (seq !== preloadSeq) { outcome = { status: "cancelled" }; return; }
      if (!resp.ok) { outcome = { status: resp.status === 404 ? "not_found" : "error" }; return; }
      const proxySource = resp.headers.get("X-ProofCam-Evidence-Source");
      const bundle = await resp.json();
      if (seq !== preloadSeq) { outcome = { status: "cancelled" }; return; }
      const receiptCoseBytes = hexToBytes(bundle.receipt_cose_hex);
      const verified = await verifyAnchoredBundle({
        secretBytes,
        receiptCose: receiptCoseBytes,
        acceptanceCose: hexToBytes(bundle.acceptance_cose_hex),
        creatorBindingCose: hexToBytes(bundle.creator_binding_cose_hex),
      });
      if (seq !== preloadSeq) { outcome = { status: "cancelled" }; return; }
      preloadedLinkContext = { lookupHex, bundle, proxyEvidenceSource: proxySource };

      const regAt = String(verified.acceptance.get("registered_at") || "");
      const capMode = String(verified.receipt.get("capture")?.get("camera_mode") || "camera");
      const preloadTrust = buildSharedDeviceTrustLabel(bundle, verified, proxySource);
      if (preloadTrust.inCompromiseWindow) {
        linkPreloadHandle.textContent = "⚠️ Signing key reported compromised";
        linkPreloadMeta.textContent = `Registered ${regAt} · ${capMode} · Creator attribution withheld`;
        linkPreloadCta.classList.add("hidden");
        linkPreloadHasVisibleContent = true;
        if (currentBoothState === "input") linkPreloadCard.classList.remove("hidden");
        if (dropzoneHeading) dropzoneHeading.textContent = "Check this file locally";
      } else {
        linkPreloadHandle.textContent = `✓ ${verified.verifiedCreator.handle}${verified.verifiedCreator.displayName ? ` (${verified.verifiedCreator.displayName})` : ""}`;
        linkPreloadMeta.textContent = `Registered ${regAt} · ${capMode} · Pinned trust root: ${verified.verifiedCreator.trustRootLabel}`;
        const firstLink = verified.verifiedCreator.officialLinks?.[0];
        if (typeof firstLink === "string" && firstLink.startsWith("https://")) {
          linkPreloadCta.href = firstLink;
          linkPreloadCta.classList.remove("hidden");
        }
        linkPreloadHasVisibleContent = true;
        if (currentBoothState === "input") linkPreloadCard.classList.remove("hidden");
        if (dropzoneHeading) dropzoneHeading.textContent = `Does this belong to ${verified.verifiedCreator.handle}?`;
      }
      if (dropzoneSub) {
        const hint = document.createElement("span");
        hint.className = "desktop-only-hint";
        hint.textContent = ", drop it here, or paste (⌘V / Ctrl+V)";
        dropzoneSub.replaceChildren("Choose it from your device", hint, " to verify locally.");
      }
      outcome = { status: "verified", handle: verified.verifiedCreator.handle };
    } catch {
      outcome = { status: "error" };
    } finally {
      clearTimeout(timer);
      if (activePreloadController === controller) {
        activePreloadController = null;
        activePreloadPromise = null;
        activePreloadLookupHex = null;
      }
    }
  })();

  activePreloadPromise = task;
  await task;
  return outcome;
}

window.addEventListener("hashchange", () => {
  // Invalidate any prior creator's result card and active verification work when navigating between links!
  ++activeRunId;
  resetResult();
  initExpectedCreatorFromQuery();
preloadVerificationLinkIfPresent();
});

if (checkAnotherBtn) {
  checkAnotherBtn.addEventListener("click", () => {
    ++activeRunId;
    clearPreloadedLinkState();
    expectedCreatorHandle = null;
    if (location.pathname.startsWith("/r/") || location.hash || location.search) {
      history.replaceState(null, "", "/");
    }
    resetResult();
    if (fileInput) fileInput.value = "";
    if (pasteLinkInput) pasteLinkInput.value = "";
    if (pasteLinkFeedback) pasteLinkFeedback.classList.add("hidden");
    setVerifierTab("photo");
    bringBoothIntoViewIfNeeded();
  });
}

if (tryAnotherCopyBtn) {
  tryAnotherCopyBtn.addEventListener("click", () => {
    ++activeRunId;
    resetResult();
    if (fileInput) fileInput.value = "";
    setVerifierTab("photo");
    if (fileInput) fileInput.click();
  });
}

function setVerifierTab(mode) {
  const isPhoto = mode === "photo";
  if (tabChoosePhoto) {
    tabChoosePhoto.classList.toggle("active", isPhoto);
    tabChoosePhoto.setAttribute("aria-selected", isPhoto ? "true" : "false");
  }
  if (tabPasteLink) {
    tabPasteLink.classList.toggle("active", !isPhoto);
    tabPasteLink.setAttribute("aria-selected", isPhoto ? "false" : "true");
  }
  if (photoModePanel) photoModePanel.classList.toggle("hidden", !isPhoto);
  if (linkModePanel) linkModePanel.classList.toggle("hidden", isPhoto);
}

if (tabChoosePhoto && tabPasteLink) {
  tabChoosePhoto.addEventListener("click", () => setVerifierTab("photo"));
  tabPasteLink.addEventListener("click", () => setVerifierTab("link"));
}

function renderPasteFeedback(lines, tone = "", showChoosePhotoBtn = false) {
  if (!pasteLinkFeedback) return;
  pasteLinkFeedback.className = `link-feedback ${tone}`.trim();
  const frag = document.createDocumentFragment();
  for (const text of lines) {
    const div = document.createElement("div");
    div.textContent = text;
    frag.append(div);
  }
  if (showChoosePhotoBtn) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "action-secondary";
    btn.textContent = "Choose a photo instead";
    btn.addEventListener("click", () => {
      setVerifierTab("photo");
      if (fileInput) fileInput.click();
    });
    frag.append(btn);
  }
  pasteLinkFeedback.replaceChildren(frag);
  pasteLinkFeedback.classList.remove("hidden");
}

if (checkLinkBtn && pasteLinkInput) {
  checkLinkBtn.addEventListener("click", async () => {
    const raw = pasteLinkInput.value.trim();
    if (!raw) {
      renderPasteFeedback(["Paste a ProofCam verification link or social post URL first."], "");
      return;
    }
    let parsedUrl;
    try {
      parsedUrl = new URL(raw);
    } catch {
      renderPasteFeedback(["That doesn't look like a valid https:// link."], "");
      return;
    }
    const isLoopback = parsedUrl.hostname === "127.0.0.1" || parsedUrl.hostname === "localhost";
    if (parsedUrl.protocol !== "https:" && !(parsedUrl.protocol === "http:" && isLoopback)) {
      renderPasteFeedback(["HTTPS is required — paste an https:// link."], "");
      return;
    }

    const host = parsedUrl.hostname.toLowerCase();
    const allowedProofCamHosts = new Set([
      location.hostname.toLowerCase(),
      "proofcam.me",
      "www.proofcam.me",
      "staging.devzane.ai",
    ]);

    // 1. Native ProofCam verification link ONLY on recognized ProofCam hosts (`/r/<32hex>#s=<22-char-b64url>`)
    const pathMatch = parsedUrl.pathname.match(/^\/r\/([0-9a-f]{32})$/i);
    const hashParams = new URLSearchParams(parsedUrl.hash.startsWith("#") ? parsedUrl.hash.slice(1) : "");
    const sVals = hashParams.getAll("s");
    if (allowedProofCamHosts.has(host) && (pathMatch || sVals.length > 0)) {
      // Clear any previous creator's image verdict and stale expected-creator context since replaceState() does not fire hashchange!
      ++activeRunId;
      resetResult();
      expectedCreatorHandle = null;
      expectedCreatorBar?.classList.add("hidden");
      creatorMismatchAlert?.classList.add("hidden");
      const targetPath = pathMatch ? `/r/${pathMatch[1].toLowerCase()}` : "/";
      const targetHash = parsedUrl.hash || "";
      history.replaceState(null, "", `${targetPath}${targetHash}`);
      const outcome = await preloadVerificationLinkIfPresent();
      if (outcome?.status === "verified") {
        setVerifierTab("photo");
        renderPasteFeedback(
          [`✓ Signed record verified for ${outcome.handle}! Choose the photo to check whether it matches.`],
          "success"
        );
      } else if (outcome?.status === "offline_capability_ready") {
        setVerifierTab("photo");
        renderPasteFeedback(
          ["✓ Verification key loaded locally. Choose the matching photo or video to check it against your Passport (0 network requests)."],
          "success"
        );
      } else if (outcome.status === "mismatch") {
        renderPasteFeedback(["⚠️ Verification link mismatch: the link path and #s= capability key do not agree."], "");
      } else if (outcome.status === "incomplete") {
        renderPasteFeedback(["This ProofCam link is incomplete (missing or malformed #s= key). Choose the photo directly to scan its embedded watermark."], "", true);
      } else if (outcome.status === "not_found") {
        renderPasteFeedback(["No signed ProofCam record was found for that link."], "");
      } else {
        renderPasteFeedback(["Could not verify that ProofCam link right now. Ask the creator for a fresh link or pick the photo locally."], "", true);
      }
      return;
    }

    // 2. Social media post URLs or external image links:
    const socialHints = [
      ["instagram.com", "Instagram"],
      ["tiktok.com", "TikTok"],
      ["x.com", "X"],
      ["twitter.com", "X / Twitter"],
      ["reddit.com", "Reddit"],
      ["bsky.app", "Bluesky"],
      ["threads.net", "Threads"],
      ["facebook.com", "Facebook"],
    ];
    const matched = socialHints.find(([dom]) => host === dom || host.endsWith(`.${dom}`));
    const platformName = matched ? matched[1] : host;
    renderPasteFeedback(
      [
        `We couldn't fetch this ${platformName} post directly.`,
        `To protect your privacy (0 external requests and 0 photo uploads) and respect platform access limits, ProofCam checks photos strictly on your device.`,
        `Save the photo or take a screenshot, then tap below — ProofCam's invisible watermark works even on Instagram, X, and screenshot copies!`,
      ],
      "",
      true
    );
  });
}

// H34.2 / H75 ProofCam Stories — Featured Cinema Showcase Switcher + Optional 0:30 Launch Film (zero preload!)
const PROOFCAM_STORIES = Object.freeze({
  "promo-brand": Object.freeze({
    title: "Who Shot That?",
    meta: "0:15 · WITH SOUND",
    tagline: "See who signed the shot.",
    poster: "/assets/videos/promo-brand-poster.png?v=h75",
    webm: "/assets/videos/promo-brand.webm?v=h75",
    mp4: "/assets/videos/promo-brand.mp4?v=h75",
    vtt: "/assets/videos/promo-brand.en.vtt?v=h75",
    transcript: "[Upbeat 128 BPM club-pop beat and camera shutter snap.] “Who shot that?” “Me.” “ProofCam signs the shot. Share it. Check it. Keep the credit. ProofCam.” [PROOFCAM · Sign the shot. Keep the credit. · proofcam.me]",
  }),
  "offline-passport": Object.freeze({
    title: "No Bars. Still Proof.",
    meta: "0:15 · WITH SOUND",
    tagline: "One file. Proof you can check offline.",
    poster: "/assets/videos/offline-passport-poster.png?v=h75",
    webm: "/assets/videos/offline-passport.webm?v=h75",
    mp4: "/assets/videos/offline-passport.mp4?v=h75",
    vtt: "/assets/videos/offline-passport.en.vtt?v=h75",
    transcript: "[Upbeat 128 BPM beat with subway door slam and Airplane Mode drop.] “No signal?” “Seriously?” “One file. Proof inside. Check it offline. No bars. Still proof. ProofCam.” [PROOFCAM · Verify photos & video anywhere. · proofcam.me/offline]",
  }),
  "check-proofile": Object.freeze({
    title: "Check the Proofile.",
    meta: "0:15 · WITH SOUND",
    tagline: "Similar usernames. Different accounts. Check who signed it.",
    poster: "/assets/videos/check-proofile-poster.png?v=h77",
    webm: "/assets/videos/check-proofile.webm?v=h77",
    mp4: "/assets/videos/check-proofile.mp4?v=h77",
    vtt: "/assets/videos/check-proofile.en.vtt?v=h77",
    transcript: "[Warm upbeat groove over golden-hour café portrait.] “Is that actually them?” “Check their Proofile.” “Their what?” “Their Proofile. See their connected accounts. Check their signed photos.” “Oh. I like that.” “Check the Proofile. ProofCam.” [Account control confirmed. Identity isn’t guaranteed. · proofcam.me]",
  }),
  "tutorial-creator": Object.freeze({
    title: "Make it yours.",
    meta: "0:18 · IPHONE QUICKSTART · WITH SOUND",
    tagline: "Choose your handle, optionally connect a social account, and sign your first photo.",
    poster: "/assets/videos/tutorial-creator-poster.png?v=h83",
    webm: "/assets/videos/tutorial-creator.webm?v=h83",
    mp4: "/assets/videos/tutorial-creator.mp4?v=h83",
    vtt: "/assets/videos/tutorial-creator.en.vtt?v=h83",
    transcript: "[Upbeat 128 BPM D-major groove with soft keyboard ticks.] “Pick a handle. Add your name. That's your Proofile.” “Do I need socials?” “Nope. Connect X or Bluesky for a confirmed badge, or skip it. Open the camera. Take your first shot. Signed by you.” [PROOFCAM · Yours. Proven. · proofcam.me]",
  }),
  "launch-anthem": Object.freeze({
    title: "ProofCam — Proof Moves.",
    meta: "0:30 · WITH SOUND",
    tagline: "Your moments. Your proof.",
    poster: "/assets/videos/launch-anthem-poster.png?v=h75",
    webm: "/assets/videos/launch-anthem.webm?v=h75",
    mp4: "/assets/videos/launch-anthem.mp4?v=h75",
    vtt: "/assets/videos/launch-anthem.en.vtt?v=h75",
    transcript: "[Upbeat 128 BPM flagship launch score with 0:15 offline bass drop.] “Real… or a screen? Look again. Who shot that? Me. Find your angle. Sign the shot. Keep your media private. No signal? Still proof. Check the Proofile. Inspect the moment. Digital fingerprints. Public history. Bitcoin timestamps. Build something with it. Your moments. Your proof. ProofCam.” [proofcam.me]",
  }),
});

function initProofCamStories() {
  let videoEl = document.getElementById("storyFeaturedVideo");
  const panelEl = document.getElementById("storyPanel");
  const titleEl = document.getElementById("storyActiveTitle");
  const metaEl = document.getElementById("storyActiveMeta");
  const taglineEl = document.getElementById("storyActiveTagline");
  const transEl = document.getElementById("storyActiveTranscript");
  const anthemBtn = document.getElementById("storyWatchAnthemBtn");
  const tabs = Array.from(document.querySelectorAll(".story-pick[data-story]"));
  if (!videoEl || tabs.length === 0) return;

  let activeId = "promo-brand";
  let lastStoryTabId = "promo-brand";
  const selectStory = (storyId, { autoScroll = false } = {}) => {
    const story = PROOFCAM_STORIES[storyId];
    if (!story || storyId === activeId) return;
    activeId = storyId;
    const isAnthem = storyId === "launch-anthem";
    if (!isAnthem) lastStoryTabId = storyId;

    for (const btn of tabs) {
      const sel = !isAnthem && btn.dataset.story === storyId;
      btn.classList.toggle("active", sel);
      btn.setAttribute("aria-selected", sel ? "true" : "false");
      btn.tabIndex = sel ? 0 : (isAnthem && btn.dataset.story === lastStoryTabId ? 0 : -1);
      if (sel && panelEl && btn.id) {
        panelEl.setAttribute("aria-labelledby", btn.id);
      }
    }
    if (anthemBtn) {
      anthemBtn.classList.toggle("active", isAnthem);
      anthemBtn.setAttribute("aria-pressed", isAnthem ? "true" : "false");
      anthemBtn.textContent = isAnthem ? "← Back to 15s Stories" : "▶ Watch the launch film · 0:30";
      if (isAnthem && panelEl) {
        panelEl.setAttribute("aria-labelledby", anthemBtn.id);
      }
    }
    try { videoEl.pause(); } catch {}
    // Replace the <video> node cleanly instead of calling .load(), which causes Chromium
    // to fetch video bytes even when preload="none" is set!
    const nextVideo = document.createElement("video");
    nextVideo.className = "film-player";
    nextVideo.id = "storyFeaturedVideo";
    nextVideo.controls = true;
    nextVideo.playsInline = true;
    nextVideo.setAttribute("playsinline", "");
    nextVideo.setAttribute("preload", "none");
    nextVideo.width = 1280;
    nextVideo.height = 720;
    nextVideo.poster = story.poster;

    const nextWebm = document.createElement("source");
    nextWebm.id = "storySourceWebm";
    nextWebm.src = story.webm;
    nextWebm.type = "video/webm";

    const nextMp4 = document.createElement("source");
    nextMp4.id = "storySourceMp4";
    nextMp4.src = story.mp4;
    nextMp4.type = "video/mp4";

    const nextTrack = document.createElement("track");
    nextTrack.id = "storyTrackEn";
    nextTrack.kind = "captions";
    nextTrack.srclang = "en";
    nextTrack.label = "English";
    nextTrack.src = story.vtt;
    nextTrack.default = true;

    nextVideo.append(nextWebm, nextMp4, nextTrack);
    videoEl.replaceWith(nextVideo);
    videoEl = nextVideo;

    if (titleEl) titleEl.textContent = story.title;
    if (metaEl) metaEl.textContent = story.meta;
    if (taglineEl) taglineEl.textContent = story.tagline;
    if (transEl) transEl.textContent = story.transcript;
    if (autoScroll && panelEl) {
      panelEl.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  };

  if (anthemBtn) {
    anthemBtn.addEventListener("click", () => {
      if (activeId === "launch-anthem") {
        selectStory(lastStoryTabId);
      } else {
        selectStory("launch-anthem", { autoScroll: true });
      }
    });
  }

  tabs.forEach((btn, idx) => {
    btn.addEventListener("click", () => selectStory(btn.dataset.story));
    btn.addEventListener("keydown", (e) => {
      let nextIdx = null;
      if (e.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
      else if (e.key === "ArrowLeft") nextIdx = (idx + tabs.length - 1) % tabs.length;
      else if (e.key === "Home") nextIdx = 0;
      else if (e.key === "End") nextIdx = tabs.length - 1;
      if (nextIdx !== null) {
        e.preventDefault();
        selectStory(tabs[nextIdx].dataset.story);
        tabs[nextIdx].focus();
      }
    });
  });
}

function initBitcoinMagicAnimation() {
  const grid = document.getElementById("btcStageGrid");
  const replayBtn = document.getElementById("btcReplayBtn");
  if (!grid) return;
  const triggerPlay = () => {
    grid.classList.remove("is-playing");
    void grid.offsetWidth;
    grid.classList.add("is-playing");
  };
  if (typeof IntersectionObserver !== "undefined") {
    const obs = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            triggerPlay();
            obs.disconnect();
            break;
          }
        }
      },
      { threshold: 0.25 }
    );
    obs.observe(grid);
  } else {
    triggerPlay();
  }
  replayBtn?.addEventListener("click", triggerPlay);
}

initProofCamStories();
initBitcoinMagicAnimation();
initExpectedCreatorFromQuery();
preloadVerificationLinkIfPresent();
globalThis.__proofcamReady = true;
