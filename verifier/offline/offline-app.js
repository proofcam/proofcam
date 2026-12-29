/**
 * ProofCam Isolated Accountless Offline Verifier (`verifier/offline/offline-app.js`, Milestone H30).
 *
 * Security & Privacy Invariants (Astra Round 68):
 * - FIXED OFFLINE NETWORK POLICY: zero `fetch()` calls, zero `/api/*` or `/r/*` lookups, zero media uploads!
 * - Reuses the exact authoritative L1 verifier modules (`cbor_cose.js`, `dsp.js`, `video_verify.js`,
 *   `portable_bundle.js`, `verification_policy.js`, `trust.js`).
 * - Monotonic `selectionGeneration` + cancellation guard prevents stale results from appearing after
 *   input changes or cancellation.
 * - Transactional file intake: a bad file never clobbers an existing valid media or Passport selection.
 * - Service Worker readiness derived strictly from active worker `CHECK_READINESS` cache inventory check;
 *   deferred safe update banner waits until verification is idle before activating a new release!
 */

import {
  b64uDecode,
  bytesEqual,
  bytesToHex,
  deriveCapabilityKeys,
  sha256,
  verifyAnchoredBundle,
} from "/cbor_cose.js";
import {
  decodeDctWatermarkSync,
  decodeTileWatermarkV2,
  evaluateCandidateImageV2,
} from "/dsp.js";
import {
  MAX_OUTER_JSON_BYTES,
  PORTABLE_ENVELOPE_TYPE,
  computePortableCoreId,
  decodePortableBundle,
  verifyPortableEvidenceSet,
} from "/portable_bundle.js";
import {
  DEPLOYMENT_POLICY,
  PINNED_SERVICE_KEYS,
} from "/trust.js";
import {
  SUPPORTED_VISUAL_DESC_ALGS,
  assertMediaProfile,
  classifyAudioIntegrity,
  classifyCandidateAssociation,
  classifyDeviceTrust,
  classifyPhysicalEvidence,
  classifyTimestampEvidence,
  formatPhysicalEvidencePresentation,
} from "/verification_policy.js";
import {
  MAX_VIDEO_BYTES,
  alignAndEvaluateVideoTimeline,
  formatAlteredRanges,
  formatTimecode,
  isVideoFile,
  refineVideoAlignmentWithSignedAnchors,
  streamAnalyzeVideoFile,
  verifyVideoTimelineRoot,
} from "/video_verify.js";
import {
  buildExactPresentationSegments,
  createVideoEvidenceView,
} from "/video_evidence_view.js";
import {
  EmbeddedPassportError,
  MAX_EMBEDDED_PHOTO_FILE_BYTES,
  MAX_EMBEDDED_VIDEO_FILE_BYTES,
  extractEmbeddedPassport,
} from "/embedded_passport.js";

const MAX_PHOTO_BYTES = 25 * 1024 * 1024;
const MAX_LINK_LENGTH = 512;

const $ = (id) => document.getElementById(id);

const els = {
  readinessPill: $("readinessPill"),
  installPwaBtn: $("installPwaBtn"),
  repairCacheBtn: $("repairCacheBtn"),
  safariInstallBanner: $("safariInstallBanner"),
  dismissSafariBannerBtn: $("dismissSafariBannerBtn"),
  updateBanner: $("updateBanner"),
  updateNowBtn: $("updateNowBtn"),
  updateLaterBtn: $("updateLaterBtn"),
  evictedBanner: $("evictedBanner"),
  evictedBannerText: $("evictedBannerText"),
  pairFileInput: $("pairFileInput"),
  mediaFileInput: $("mediaFileInput"),
  passportFileInput: $("passportFileInput"),
  pairDropzone: $("pairDropzone"),
  intakeSection: $("intakeSection"),
  chooseMediaBtn: $("chooseMediaBtn"),
  clearMediaBtn: $("clearMediaBtn"),
  mediaEmptyState: $("mediaEmptyState"),
  mediaSelectedState: $("mediaSelectedState"),
  mediaThumbPreview: $("mediaThumbPreview"),
  mediaSelectedTitle: $("mediaSelectedTitle"),
  mediaSelectedMeta: $("mediaSelectedMeta"),
  choosePassportBtn: $("choosePassportBtn"),
  clearPassportBtn: $("clearPassportBtn"),
  separatePassportDisclosure: $("separatePassportDisclosure"),
  passportEmptyState: $("passportEmptyState"),
  passportSelectedState: $("passportSelectedState"),
  passportSelectedTitle: $("passportSelectedTitle"),
  passportSelectedMeta: $("passportSelectedMeta"),
  linkDisclosure: $("linkDisclosure"),
  linkInput: $("linkInput"),
  toggleLinkVisibilityBtn: $("toggleLinkVisibilityBtn"),
  verifyOfflineBtn: $("verifyOfflineBtn"),
  cancelVerifyBtn: $("cancelVerifyBtn"),
  errorBox: $("errorBox"),
  resultCard: $("resultCard"),
  ticketKicker: $("ticketKicker"),
  proofInsideBadge: $("proofInsideBadge"),
  resultPreviewImg: $("resultPreviewImg"),
  resultPreviewVideo: $("resultPreviewVideo"),
  resultTitle: $("resultTitle"),
  resultDesc: $("resultDesc"),
  creatorBox: $("creatorBox"),
  creatorKicker: $("creatorKicker"),
  creatorHandle: $("creatorHandle"),
  creatorNote: $("creatorNote"),
  timelineBox: $("timelineBox"),
  timelineRangeLabel: $("timelineRangeLabel"),
  timelineCountLabel: $("timelineCountLabel"),
  timelineBar: $("timelineBar"),
  timelineBarFill: $("timelineBarFill"),
  timelinePills: $("timelinePills"),
  timelineDetail: $("timelineDetail"),
  evidenceBullets: $("evidenceBullets"),
  techGrid: $("techGrid"),
  pasteLinkActionBtn: $("pasteLinkActionBtn"),
  verifyAnotherBtn: $("verifyAnotherBtn"),
};

const state = {
  selectionGeneration: 0,
  mediaImportGen: 0,
  passportImportGen: 0,
  activeImports: 0,
  selectedMedia: null,      // { file, kind: "photo"|"video", objectUrl, rawBytes, embeddedExtraction, embeddedError }
  selectedPassport: null,   // { file, rawBytes, envelope }
  isVerifying: false,
  deferredInstallPrompt: null,
  activePreviewUrls: [],
  selectedSegmentIdx: null,
};

function isEngineAllowed() {
  if (window.__proofcamOfflineBootstrap?.isReadyForVerification) {
    return window.__proofcamOfflineBootstrap.isReadyForVerification();
  }
  return true;
}

function getReadinessInfo() {
  if (window.__proofcamOfflineBootstrap?.getReadinessInfo) {
    return window.__proofcamOfflineBootstrap.getReadinessInfo();
  }
  return {
    ready: false,
    releaseId: null,
    environment: DEPLOYMENT_POLICY.environment || "development",
    verifierVersion: "H30.1.1",
    installedAtISO: null,
    assetCount: 0,
    missingPaths: [],
    corruptedPaths: [],
  };
}

function formatTimecodeMs(ms) {
  const totalMs = Math.max(0, Math.round(Number(ms) || 0));
  const totalSec = Math.floor(totalMs / 1000);
  const tenths = Math.floor((totalMs % 1000) / 100);
  const mm = String(Math.floor(totalSec / 60)).padStart(2, "0");
  const ss = String(totalSec % 60).padStart(2, "0");
  return tenths > 0 ? `${mm}:${ss}.${tenths}` : `${mm}:${ss}`;
}

function formatBytes(n) {
  if (!Number.isFinite(n) || n < 0) return "0 B";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function formatInstalledDate(iso) {
  if (!iso) return "Not yet installed";
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "Unknown";
    return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
  } catch {
    return iso;
  }
}

function showError(msg) {
  if (!msg) {
    els.errorBox.textContent = "";
    els.errorBox.classList.add("hidden");
    return;
  }
  els.errorBox.textContent = msg;
  els.errorBox.classList.remove("hidden");
}

let activeVideoInspector = null;

function revokeActiveResultPreviews() {
  if (activeVideoInspector) {
    try { activeVideoInspector.destroy(); } catch {}
    activeVideoInspector = null;
  }
  for (const u of state.activePreviewUrls) {
    try { URL.revokeObjectURL(u); } catch {}
  }
  state.activePreviewUrls = [];
}

window.addEventListener("pagehide", () => {
  if (activeVideoInspector) {
    try { activeVideoInspector.destroy(); } catch {}
    activeVideoInspector = null;
  }
});

window.addEventListener("pageshow", (ev) => {
  if (ev.persisted && els.resultCard && !els.resultCard.classList.contains("hidden") && els.resultPreviewVideo && !els.resultPreviewVideo.classList.contains("hidden") && !activeVideoInspector) {
    revokeActiveResultPreviews();
    els.resultCard.classList.add("hidden");
    els.intakeSection.classList.remove("hidden");
  }
});

function bumpGeneration({ cancelImports = false } = {}) {
  state.selectionGeneration += 1;
  if (cancelImports) {
    state.mediaImportGen += 1;
    state.passportImportGen += 1;
  }
  state.isVerifying = false;
  syncControls();
}

function syncControls() {
  const busy = state.isVerifying;
  const blocked = !isEngineAllowed();
  const locked = busy || blocked;
  els.chooseMediaBtn.disabled = locked;
  els.clearMediaBtn.disabled = locked;
  els.choosePassportBtn.disabled = locked;
  els.clearPassportBtn.disabled = locked;
  els.linkInput.disabled = locked;
  els.toggleLinkVisibilityBtn.disabled = locked;

  const hasEmbeddedEvidence = Boolean(
    state.selectedMedia?.embeddedExtraction?.hasEmbeddedPassport || state.selectedMedia?.embeddedError
  );
  const canVerify = Boolean(
    state.selectedMedia && (state.selectedPassport || hasEmbeddedEvidence) && !busy && state.activeImports === 0 && !blocked
  );
  els.verifyOfflineBtn.disabled = !canVerify;
  els.verifyOfflineBtn.classList.toggle("hidden", busy);
  els.cancelVerifyBtn.classList.toggle("hidden", !busy);

  // Media slot
  if (state.selectedMedia) {
    els.mediaEmptyState.classList.add("hidden");
    els.mediaSelectedState.classList.remove("hidden");
    els.clearMediaBtn.classList.remove("hidden");
    const kindLabel = state.selectedMedia.kind === "video" ? "Video" : "Photo";
    const insideTag = state.selectedMedia.embeddedExtraction?.hasEmbeddedPassport
      ? " · ✓ Proof included"
      : "";
    els.mediaSelectedTitle.textContent = `✓ ${kindLabel} ready${insideTag}`;
    els.mediaSelectedMeta.textContent = `${state.selectedMedia.file.name || kindLabel} · ${formatBytes(state.selectedMedia.file.size)}`;
    if (state.selectedMedia.kind === "photo" && state.selectedMedia.objectUrl) {
      els.mediaThumbPreview.src = state.selectedMedia.objectUrl;
      els.mediaThumbPreview.classList.remove("hidden");
    } else {
      els.mediaThumbPreview.removeAttribute("src");
      els.mediaThumbPreview.classList.add("hidden");
    }
  } else {
    els.mediaEmptyState.classList.remove("hidden");
    els.mediaSelectedState.classList.add("hidden");
    els.clearMediaBtn.classList.add("hidden");
    els.mediaThumbPreview.removeAttribute("src");
    els.mediaThumbPreview.classList.add("hidden");
  }

  // Passport slot
  if (state.selectedPassport) {
    els.passportEmptyState.classList.add("hidden");
    els.passportSelectedState.classList.remove("hidden");
    els.clearPassportBtn.classList.remove("hidden");
    els.passportSelectedTitle.textContent = "✓ Passport loaded";
    els.passportSelectedMeta.textContent = `${state.selectedPassport.file.name || "passport.proofcam.json"} · ${formatBytes(state.selectedPassport.rawBytes.length)}`;
  } else {
    els.passportEmptyState.classList.remove("hidden");
    els.passportSelectedState.classList.add("hidden");
    els.clearPassportBtn.classList.add("hidden");
  }

  // Show deferred update banner ONLY when idle (delegated to bootstrap.js)!
  window.__proofcamOfflineBootstrap?.syncUpdateBanner?.();
}

function isPassportFileCandidate(file) {
  const name = String(file?.name || "").toLowerCase();
  const type = String(file?.type || "").toLowerCase();
  return (
    name.endsWith(".proofcam.json") ||
    name.endsWith(".json") ||
    type === "application/json" ||
    type === "application/vnd.proofcam.passport+json"
  );
}

function isPhotoFileCandidate(file) {
  const name = String(file?.name || "").toLowerCase();
  const type = String(file?.type || "").toLowerCase();
  return type.startsWith("image/") || /\.(jpg|jpeg|png|webp|heic|heif)$/.test(name);
}

/**
 * Two-phase transactional file intake: validates ALL selected files BEFORE mutating state
 * so a failed replacement NEVER clobbers an existing valid media or Passport selection!
 */
async function importFilesTransactionally(fileList) {
  const files = Array.from(fileList || []).filter(Boolean);
  if (files.length === 0) return;
  if (files.length > 2) {
    showError("Select at most one photo or video and one ProofCam Passport (.proofcam.json).");
    return;
  }

  const hasPassportCandidate = files.some(isPassportFileCandidate);
  const hasMediaCandidate = files.some((f) => !isPassportFileCandidate(f));
  const myMediaGen = hasMediaCandidate ? ++state.mediaImportGen : state.mediaImportGen;
  const myPassportGen = hasPassportCandidate ? ++state.passportImportGen : state.passportImportGen;
  const isStaleImport = () =>
    (hasMediaCandidate && state.mediaImportGen !== myMediaGen) ||
    (hasPassportCandidate && state.passportImportGen !== myPassportGen);

  state.activeImports += 1;
  syncControls();
  let stagedMedia = null;
  let stagedPassport = null;

  try {
    for (const file of files) {
      if (isPassportFileCandidate(file)) {
        if (stagedPassport) {
          throw new Error("Multiple Passport files selected. Choose one photo or video and one Passport.");
        }
        if (file.size <= 0 || file.size > MAX_OUTER_JSON_BYTES) {
          throw new Error("Passport exceeds offline safety limit (max 512 KiB).");
        }
        const rawBytes = new Uint8Array(await file.arrayBuffer());
        if (isStaleImport()) {
          if (stagedMedia?.objectUrl) { try { URL.revokeObjectURL(stagedMedia.objectUrl); } catch {} }
          return;
        }
        if (rawBytes.length > MAX_OUTER_JSON_BYTES) {
          throw new Error("Passport exceeds offline safety limit (max 512 KiB).");
        }
        let parsed;
        try {
          parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(rawBytes));
        } catch {
          throw new Error("Selected JSON file is not valid UTF-8 JSON.");
        }
        if (!parsed || typeof parsed !== "object" || parsed.type !== PORTABLE_ENVELOPE_TYPE) {
          throw new Error("Selected JSON file is not a valid ProofCam Passport (.proofcam.json).");
        }
        stagedPassport = { file, rawBytes, envelope: parsed };
        continue;
      }

      if (isVideoFile(file)) {
        if (stagedMedia) {
          throw new Error("Multiple media files selected. Choose one photo or video and one Passport.");
        }
        if (file.size <= 0 || file.size > MAX_EMBEDDED_VIDEO_FILE_BYTES) {
          throw new Error("Video exceeds offline safety limit (max 128 MB + embedded proof).");
        }
        const rawBytes = new Uint8Array(await file.arrayBuffer());
        if (isStaleImport()) return;
        let embeddedExtraction = null;
        let embeddedError = null;
        try {
          embeddedExtraction = await extractEmbeddedPassport(rawBytes);
        } catch (err) {
          if (err instanceof EmbeddedPassportError && err.code !== "unsupported_container_profile") {
            embeddedError = err;
          } else if (rawBytes.length > MAX_VIDEO_BYTES) {
            throw new Error("Video exceeds offline safety limit (max 128 MB).");
          }
        }
        stagedMedia = { file, kind: "video", objectUrl: null, rawBytes, embeddedExtraction, embeddedError };
        continue;
      }

      if (isPhotoFileCandidate(file)) {
        if (stagedMedia) {
          throw new Error("Multiple media files selected. Choose one photo or video and one Passport.");
        }
        if (file.size <= 0 || file.size > MAX_EMBEDDED_PHOTO_FILE_BYTES) {
          throw new Error("Photo exceeds offline safety limit (max 25 MB + embedded proof).");
        }
        const rawBytes = new Uint8Array(await file.arrayBuffer());
        if (isStaleImport()) return;
        let embeddedExtraction = null;
        let embeddedError = null;
        try {
          embeddedExtraction = await extractEmbeddedPassport(rawBytes);
        } catch (err) {
          if (err instanceof EmbeddedPassportError && err.code !== "unsupported_container_profile") {
            embeddedError = err;
          } else if (rawBytes.length > MAX_PHOTO_BYTES) {
            throw new Error("Photo exceeds offline safety limit (max 25 MB).");
          }
        }
        const previewBlob = embeddedExtraction?.hasEmbeddedPassport
          ? new Blob([embeddedExtraction.registeredMediaBytes], { type: "image/jpeg" })
          : file;
        stagedMedia = {
          file,
          kind: "photo",
          objectUrl: URL.createObjectURL(previewBlob),
          rawBytes,
          embeddedExtraction,
          embeddedError,
        };
        continue;
      }

      throw new Error("Choose a JPEG/PNG/WebP photo, an MP4/MOV/WebM video, or a ProofCam Passport (.proofcam.json).");
    }

    if (isStaleImport()) {
      if (stagedMedia?.objectUrl) { try { URL.revokeObjectURL(stagedMedia.objectUrl); } catch {} }
      return;
    }

    // Commit atomically!
    showError(null);
    els.resultCard.classList.add("hidden");
    els.intakeSection.classList.remove("hidden");
    revokeActiveResultPreviews();
    state.selectionGeneration += 1;
    state.isVerifying = false;

    if (stagedMedia) {
      if (state.selectedMedia?.objectUrl) {
        try { URL.revokeObjectURL(state.selectedMedia.objectUrl); } catch {}
      }
      state.selectedMedia = stagedMedia;
    }
    if (stagedPassport) {
      state.selectedPassport = stagedPassport;
      if (els.separatePassportDisclosure) {
        els.separatePassportDisclosure.classList.remove("hidden");
        els.separatePassportDisclosure.removeAttribute("aria-hidden");
        els.separatePassportDisclosure.open = true;
      }
    }

    // Single-file ProofCam Inside ergonomics:
    // Only auto-run or show missing-Passport notice if NO other slot import is still in flight!
    const singleMediaOnly = Boolean(
      stagedMedia && !stagedPassport && !state.selectedPassport && state.activeImports === 1
    );
    const autoGen = state.selectionGeneration;
    if (singleMediaOnly) {
      if (stagedMedia.embeddedExtraction?.hasEmbeddedPassport || stagedMedia.embeddedError) {
        queueMicrotask(() => {
          if (state.selectionGeneration === autoGen && !state.isVerifying && state.activeImports === 0) {
            runVerification();
          }
        });
      } else {
        if (els.separatePassportDisclosure) {
          els.separatePassportDisclosure.classList.remove("hidden");
          els.separatePassportDisclosure.removeAttribute("aria-hidden");
          els.separatePassportDisclosure.open = true;
        }
        showError(
          "This copy doesn't contain an offline Passport. Try the original file saved with ProofCam, attach a separate Passport below, or check online when connected."
        );
      }
    }
  } catch (err) {
    if (stagedMedia?.objectUrl) {
      try { URL.revokeObjectURL(stagedMedia.objectUrl); } catch {}
    }
    if (!isStaleImport()) {
      showError(err?.message || "Could not load selected file(s).");
    }
  } finally {
    state.activeImports = Math.max(0, state.activeImports - 1);
    syncControls();
  }
}

/**
 * Strict local-only verification link parser (matches native Swift H29.4.1 P1-4!).
 * Extracts `#s=<b64url>` and mandatory `/r/<32 lowercase hex>` without ANY network call.
 */
function parseStrictVerificationLink(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed || trimmed.length > MAX_LINK_LENGTH || /\s/.test(trimmed)) return null;
  let u;
  try {
    u = new URL(trimmed);
  } catch {
    return null;
  }
  const allowLocalHttp = DEPLOYMENT_POLICY.environment === "development" &&
    u.protocol === "http:" &&
    (u.hostname === "127.0.0.1" || u.hostname === "localhost");
  if (u.protocol !== "https:" && !allowLocalHttp) return null;
  if (u.username || u.password || u.search) return null;

  const allowedOrigins = new Set([
    self.location.origin.toLowerCase(),
    "https://proofcam.me",
    "https://staging.devzane.ai",
  ]);
  const originLower = u.origin.toLowerCase();
  if (!allowedOrigins.has(originLower) && !allowLocalHttp) return null;

  const m = /^\/r\/([0-9a-f]{32})$/.exec(u.pathname);
  if (!m) return null;
  const lookupHex = m[1];

  const frag = u.hash.startsWith("#") ? u.hash.slice(1) : "";
  if (!frag) return null;
  const parts = frag.split("&");
  if (parts.length !== 1) return null;
  const kv = parts[0].split("=");
  if (kv.length !== 2 || kv[0] !== "s" || !kv[1] || !/^[A-Za-z0-9_-]{21}[AQgw]$/.test(kv[1])) return null;
  let secret;
  try {
    secret = b64uDecode(kv[1]);
  } catch {
    return null;
  }
  if (!(secret instanceof Uint8Array) || secret.length !== 16) return null;
  return { lookupHex, secret };
}

async function decodePhotoFileToRgba(file) {
  const url = URL.createObjectURL(file);
  try {
    const img = new Image();
    img.decoding = "async";
    await new Promise((resolve, reject) => {
      img.onload = () => resolve();
      img.onerror = () => reject(new Error("Could not decode the selected photo."));
      img.src = url;
    });
    const w = img.naturalWidth || 0;
    const h = img.naturalHeight || 0;
    if (w < 32 || h < 32 || w > 6000 || h > 6000 || w * h > 24_000_000) {
      throw new Error("Photo dimensions exceed offline verification limits (max 6000px / 24 MP).");
    }
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) throw new Error("Canvas 2D context unavailable.");
    ctx.drawImage(img, 0, 0, w, h);
    const imgData = ctx.getImageData(0, 0, w, h);
    return { rgba: imgData.data, width: w, height: h };
  } finally {
    URL.revokeObjectURL(url);
  }
}

function getPinnedPolicy() {
  const hasRealProdRoots = Object.values(PINNED_SERVICE_KEYS).some((k) => k.status === "active" && !k.isTestRoot);
  if (DEPLOYMENT_POLICY.environment === "production" && !hasRealProdRoots) {
    throw new Error("Offline verifier trust roots are not provisioned for production.");
  }
  return {
    trustRegistry: PINNED_SERVICE_KEYS,
    allowDevelopmentRoots: Boolean(DEPLOYMENT_POLICY.allowDevelopmentRoots),
    allowedAttestationEnvironments: DEPLOYMENT_POLICY.allowedAttestationEnvironments,
  };
}

async function verifyPassportOffline(passportBytes, secretBytes, expectedKind) {
  const policy = getPinnedPolicy();
  let decoded;
  try {
    decoded = await decodePortableBundle(passportBytes, {
      secretBytes,
      expectedPurpose: "portable",
    });
  } catch (err) {
    const msg = String(err?.message || "");
    if (/decrypt|aead|capability|tag|lookup|object_id/i.test(msg)) {
      const e = new Error("This Passport belongs to another capture.");
      e.code = "association_conflict";
      throw e;
    }
    const e = new Error(msg || "Passport could not be authenticated.");
    e.code = "invalid_passport";
    throw e;
  }

  let anchored;
  try {
    anchored = await verifyAnchoredBundle({
      receiptCose: decoded.receiptCose,
      acceptanceCose: decoded.acceptanceCose,
      creatorBindingCose: decoded.creatorBindingCose,
      secretBytes,
      trustRegistry: policy.trustRegistry,
      policy: DEPLOYMENT_POLICY,
    });
  } catch (err) {
    const e = new Error(err?.message || "Passport cryptographic signature verification failed.");
    e.code = "invalid_passport";
    throw e;
  }

  const profile = assertMediaProfile(anchored.receipt, { expectedKind: null });
  if (expectedKind && profile.mediaKind !== expectedKind) {
    const e = new Error(
      expectedKind === "photo"
        ? "You selected a photo, but this ProofCam Passport is for a video capture."
        : "You selected a video, but this ProofCam Passport is for a photo capture."
    );
    e.code = "association_conflict";
    throw e;
  }

  let transparency = null;
  if (decoded.transparencyAttachments && decoded.transparencyAttachments.length > 0) {
    try {
      transparency = await verifyPortableEvidenceSet({
        attachments: decoded.transparencyAttachments,
        receiptCose: decoded.receiptCose,
        trustRegistry: policy.trustRegistry,
        policy: DEPLOYMENT_POLICY,
        expectedDomain: anchored.verificationDomain,
      });
    } catch (err) {
      const e = new Error(err?.message || "Transparency proof inside Passport failed verification.");
      e.code = "invalid_passport";
      throw e;
    }
  }

  const deviceTrust = classifyDeviceTrust({
    evidenceSource: "portable_bundle",
    acceptance: anchored.acceptance,
    creatorBinding: anchored.binding,
    apiDeviceStatus: null,
  });
  const physical = formatPhysicalEvidencePresentation(
    classifyPhysicalEvidence(anchored.receipt, anchored.evidence)
  );
  const timestamp = classifyTimestampEvidence(transparency);

  return { decoded, anchored, profile, transparency, deviceTrust, physical, timestamp };
}

async function verifyAndReconcilePassportsOffline(embeddedPassportBytes, separatePassportBytes, secretBytes, expectedKind) {
  if (embeddedPassportBytes && separatePassportBytes) {
    const embVerified = await verifyPassportOffline(embeddedPassportBytes, secretBytes, expectedKind);
    let sepVerified;
    try {
      sepVerified = await verifyPassportOffline(separatePassportBytes, secretBytes, expectedKind);
    } catch (sepErr) {
      const e = new Error(sepErr?.message || "Attached separate Passport failed cryptographic authentication.");
      e.code = sepErr?.code || "invalid_passport";
      throw e;
    }
    const [embCore, sepCore] = await Promise.all([
      computePortableCoreId(
        embVerified.decoded.receiptCose,
        embVerified.decoded.acceptanceCose,
        embVerified.decoded.creatorBindingCose
      ),
      computePortableCoreId(
        sepVerified.decoded.receiptCose,
        sepVerified.decoded.acceptanceCose,
        sepVerified.decoded.creatorBindingCose
      ),
    ]);
    if (!bytesEqual(embCore, sepCore)) {
      const e = new Error("Verification conflict: embedded Passport and attached separate Passport have different authenticated capture cores.");
      e.code = "association_conflict";
      throw e;
    }
    // Red-Team P1-3: Validate the UNION of transparency attachments across both Passports to catch split-view equivocation
    // and adopt the highest-ranked consolidated checkpoint (quorum > seq > witnessCount)!
    const combinedAtts = [
      ...(embVerified.decoded.transparencyAttachments || []),
      ...(sepVerified.decoded.transparencyAttachments || []),
    ];
    if (combinedAtts.length > 0) {
      const policy = getPinnedPolicy();
      try {
        const reconciledTp = await verifyPortableEvidenceSet({
          attachments: combinedAtts,
          receiptCose: embVerified.decoded.receiptCose,
          trustRegistry: policy.trustRegistry,
          policy: DEPLOYMENT_POLICY,
        });
        return {
          ...embVerified,
          transparency: reconciledTp,
          timestamp: classifyTimestampEvidence(reconciledTp),
        };
      } catch (err) {
        const e = new Error(err?.message || "Conflicting transparency evidence across embedded and separate Passports.");
        e.code = "association_conflict";
        throw e;
      }
    }
    return embVerified;
  }
  return verifyPassportOffline(embeddedPassportBytes || separatePassportBytes, secretBytes, expectedKind);
}
function blueFramingCopy(framingMode) {
  if (String(framingMode || "").startsWith("crop_preset:")) {
    return {
      title: "Matching crop",
      desc: "The visible portion matches a signed crop of the original. Areas outside this crop were not verified.",
    };
  }
  if (framingMode === "letterbox_trimmed") {
    return {
      title: "Matching screenshot",
      desc: "The photograph inside this screenshot matches the signed capture.",
    };
  }
  return {
    title: "Strong visual match",
    desc: "This copy visually matches the signed photograph.",
  };
}

function formatEmbeddedErrorOutcome(err) {
  const code = err?.code || "malformed_embedded_passport";
  if (code === "unsupported_proof_version") {
    return {
      tone: "warning",
      verdict: "unsupported_proof_version",
      title: "Unsupported proof version",
      desc: "This file contains a newer ProofCam proof format. Update your ProofCam verifier and try again.",
      showCreator: false,
      evidenceSource: "embedded_passport",
    };
  }
  if (code === "truncated_embedded_proof") {
    return {
      tone: "warning",
      verdict: "truncated_embedded_proof",
      title: "Incomplete embedded proof",
      desc: "The embedded ProofCam proof inside this file appears truncated or incomplete. Try the original file saved with ProofCam.",
      showCreator: false,
      evidenceSource: "embedded_passport",
    };
  }
  return {
    tone: "neutral",
    verdict: "malformed_embedded_passport",
    title: "Cannot verify embedded proof",
    desc: err?.message || "The embedded ProofCam proof inside this file is malformed and could not be verified.",
    showCreator: false,
    evidenceSource: "embedded_passport",
  };
}

async function runOfflinePhotoVerification(mediaSlot, separatePassportBytes, linkRaw, isCancelled) {
  if (mediaSlot.embeddedError) {
    return formatEmbeddedErrorOutcome(mediaSlot.embeddedError);
  }
  const hasEmbedded = Boolean(mediaSlot.embeddedExtraction?.hasEmbeddedPassport);
  const embeddedPassportBytes = hasEmbedded ? mediaSlot.embeddedExtraction.passportJsonBytes : null;
  const passportBytes = embeddedPassportBytes || separatePassportBytes;
  if (!passportBytes) {
    return {
      tone: "neutral",
      verdict: "no_embedded_passport",
      title: "This copy needs an internet connection",
      desc: "The original may have included proof that was removed when this file was shared. Open proofcam.me when connected to check it via ProofCam's invisible watermark.",
      showCreator: false,
    };
  }
  // If BOTH embedded and separate Passports were supplied, require consistency!
  if (embeddedPassportBytes && separatePassportBytes) {
    try {
      const embEnv = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(embeddedPassportBytes));
      const sepEnv = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(separatePassportBytes));
      if (embEnv.object_id_hex !== sepEnv.object_id_hex) {
        return {
          tone: "danger",
          verdict: "association_conflict",
          title: "Verification conflict",
          desc: "This file's embedded ProofCam Passport conflicts with the separate Passport file you attached.",
          showCreator: false,
        };
      }
    } catch {
      return {
        tone: "danger",
        verdict: "association_conflict",
        title: "Verification conflict",
        desc: "Could not reconcile the embedded Passport with the separate Passport file.",
        showCreator: false,
      };
    }
  }

  const fileBytes = mediaSlot.rawBytes || new Uint8Array(await mediaSlot.file.arrayBuffer());
  if (isCancelled()) return null;
  const candidateMediaBytes = hasEmbedded ? mediaSlot.embeddedExtraction.registeredMediaBytes : fileBytes;
  const candidateMediaSha = await sha256(candidateMediaBytes);
  if (isCancelled()) return null;
  const decodeBlob = hasEmbedded
    ? new Blob([candidateMediaBytes], { type: "image/jpeg" })
    : mediaSlot.file;
  const { rgba, width, height } = await decodePhotoFileToRgba(decodeBlob);
  if (isCancelled()) return null;

  let secret = null;
  let wmResult = null;

  if (linkRaw) {
    const parsed = parseStrictVerificationLink(linkRaw);
    if (!parsed) {
      return {
        tone: "warning",
        verdict: "capability_required",
        title: "Invalid verification link",
        desc: "Paste a valid HTTPS ProofCam verification link (https://proofcam.me/r/…#s=…).",
        showCreator: false,
      };
    }
    const derived = await deriveCapabilityKeys(parsed.secret);
    if (bytesToHex(derived.lookupId) !== parsed.lookupHex) {
      return {
        tone: "danger",
        verdict: "association_conflict",
        title: "Verification link mismatch",
        desc: "The verification link's identifier does not match its embedded key.",
        showCreator: false,
      };
    }
    secret = parsed.secret;
  } else {
    wmResult = decodeTileWatermarkV2(rgba, width, height);
    if (isCancelled()) return null;
    if (wmResult.found && wmResult.payload?.length === 16) {
      secret = wmResult.payload;
    } else {
      const legacy = decodeDctWatermarkSync(rgba, width, height);
      if (legacy.found && legacy.payload?.length === 16) {
        wmResult = legacy;
        secret = legacy.payload;
      }
    }
  }

  if (!secret) {
    return {
      tone: "warning",
      verdict: "capability_required",
      title: "Verification key needed",
      desc: "No ProofCam watermark was detected in this photo. Paste the creator's verification link to check it against this Passport.",
      showCreator: false,
      offerLinkAction: true,
    };
  }

  let verified;
  try {
    verified = await verifyAndReconcilePassportsOffline(embeddedPassportBytes, separatePassportBytes, secret, "photo");
  } catch (err) {
    return {
      tone: "danger",
      verdict: err.code || "invalid_passport",
      title: err.code === "association_conflict" ? "Verification conflict" : "Passport couldn't be verified",
      desc: err.message,
      showCreator: false,
    };
  }
  if (isCancelled()) return null;

  const ev = verified.anchored.evidence;
  const expectedSha = ev.get("final_sha256");
  if (expectedSha instanceof Uint8Array && bytesEqual(candidateMediaSha, expectedSha)) {
    if (hasEmbedded) {
      return {
        tone: "exact",
        verdict: "exact_original_media",
        integrityScope: "registered_media_bytes",
        evidenceSource: "embedded_passport",
        outerFileExact: false,
        proofInside: true,
        verifiedPreviewBlob: new Blob([candidateMediaBytes], { type: "image/jpeg" }),
        title: "Original media verified",
        desc: "This photo matches the registered original exactly. Its embedded ProofCam Passport was verified on this device.",
        showCreator: true,
        verified,
      };
    }
    return {
      tone: "exact",
      verdict: "exact_file",
      integrityScope: "outer_file_bytes",
      evidenceSource: "portable_bundle",
      outerFileExact: true,
      title: "Exact file verified",
      desc: "This photo matches the creator's original signed file byte-for-byte.",
      showCreator: true,
      verified,
    };
  }

  // Non-exact candidate: probe embedded watermark if capability came from a link to detect conflict!
  if (!wmResult) {
    const probed = decodeTileWatermarkV2(rgba, width, height);
    if (isCancelled()) return null;
    if (probed.found && probed.payload?.length === 16 && !bytesEqual(probed.payload, secret)) {
      return {
        tone: "danger",
        verdict: "association_conflict",
        title: "This Passport belongs to another capture",
        desc: "This photo carries an embedded ProofCam watermark from a different capture than the supplied Passport.",
        showCreator: false,
      };
    }
    wmResult = probed;
  }

  const vdMap = ev.get("visual_descriptor");
  const vdAlg = vdMap instanceof Map ? vdMap.get("alg") : vdMap?.alg;
  const refBytes = vdMap instanceof Map ? vdMap.get("bytes") : vdMap?.bytes;
  if (!SUPPORTED_VISUAL_DESC_ALGS.has(String(vdAlg || "")) || !(refBytes instanceof Uint8Array) || refBytes.length !== 136) {
    return {
      tone: "danger",
      verdict: "invalid_passport",
      title: "Unsupported visual descriptor",
      desc: "This Passport uses an unrecognized or malformed visual descriptor algorithm.",
      showCreator: false,
    };
  }
  const cropRefs = ev.get("crop_refs") || null;
  const match = evaluateCandidateImageV2({
    rgba,
    width,
    height,
    refBytes,
    origWidth: ev.get("width"),
    origHeight: ev.get("height"),
    cropRefs,
    wmPeriodPx: wmResult?.found ? wmResult.matchedPeriodPx : null,
  });

  const assoc = classifyCandidateAssociation(match.verdict);
  const evSrc = hasEmbedded ? "embedded_passport" : "portable_bundle";
  if (match.verdict === "blue_strong_match") {
    const copy = blueFramingCopy(match.framingMode);
    return {
      tone: "match",
      verdict: "strong_visual_match",
      evidenceSource: evSrc,
      title: copy.title,
      desc: copy.desc,
      showCreator: assoc === "verified",
      verified,
    };
  }
  if (match.verdict === "amber_visual_differences" || match.verdict === "amber_mismatch") {
    return {
      tone: "warning",
      verdict: "visual_differences",
      evidenceSource: evSrc,
      title: "Visual differences detected",
      desc: "This photo differs from the original signed capture in this Passport.",
      showCreator: false,
      verified,
    };
  }
  return {
    tone: "neutral",
    verdict: "inconclusive",
    evidenceSource: evSrc,
    title: "Couldn't establish a match",
    desc: "Heavy cropping or framing changes prevented a conclusive visual comparison.",
    showCreator: false,
    verified,
  };
}

function humanAudioCopy(audioObj) {
  if (!audioObj) return "";
  if (audioObj.detail === "exact_with_audio") return "Original video and audio bytes verified.";
  if (audioObj.detail === "exact_no_audio") return "Original video bytes verified (recording contains no audio).";
  if (audioObj.detail === "exact_audio_metadata_unavailable") {
    return "Original file bytes verified (audio track presence not recorded in receipt).";
  }
  if (audioObj.status === "covered_by_exact_file") return "Original file bytes verified.";
  return "Audio has not been independently verified.";
}

async function runOfflineVideoVerification(mediaSlot, separatePassportBytes, linkRaw, isCancelled) {
  if (mediaSlot.embeddedError) {
    return formatEmbeddedErrorOutcome(mediaSlot.embeddedError);
  }
  const hasEmbedded = Boolean(mediaSlot.embeddedExtraction?.hasEmbeddedPassport);
  const embeddedPassportBytes = hasEmbedded ? mediaSlot.embeddedExtraction.passportJsonBytes : null;
  const passportBytes = embeddedPassportBytes || separatePassportBytes;
  if (!passportBytes) {
    return {
      tone: "neutral",
      verdict: "no_embedded_passport",
      title: "This copy needs an internet connection",
      desc: "The original may have included proof that was removed when this file was shared. Open proofcam.me when connected to check it via ProofCam's invisible watermark.",
      showCreator: false,
    };
  }
  if (embeddedPassportBytes && separatePassportBytes) {
    try {
      const embEnv = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(embeddedPassportBytes));
      const sepEnv = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(separatePassportBytes));
      if (embEnv.object_id_hex !== sepEnv.object_id_hex) {
        return {
          tone: "danger",
          verdict: "association_conflict",
          title: "Verification conflict",
          desc: "This video's embedded ProofCam Passport conflicts with the separate Passport file you attached.",
          showCreator: false,
        };
      }
    } catch {
      return {
        tone: "danger",
        verdict: "association_conflict",
        title: "Verification conflict",
        desc: "Could not reconcile the embedded Passport with the separate Passport file.",
        showCreator: false,
      };
    }
  }

  const fileBytes = mediaSlot.rawBytes || new Uint8Array(await mediaSlot.file.arrayBuffer());
  if (isCancelled()) return null;
  const candidateMediaBytes = hasEmbedded ? mediaSlot.embeddedExtraction.registeredMediaBytes : fileBytes;
  const candidateMediaSha = await sha256(candidateMediaBytes);
  if (isCancelled()) return null;
  const mediaBlob = hasEmbedded
    ? new Blob([candidateMediaBytes], { type: "video/mp4" })
    : mediaSlot.file;

  let suppliedSecret = null;
  if (linkRaw) {
    const parsed = parseStrictVerificationLink(linkRaw);
    if (!parsed) {
      return {
        tone: "warning",
        verdict: "capability_required",
        title: "Invalid verification link",
        desc: "Paste a valid HTTPS ProofCam verification link (https://proofcam.me/r/…#s=…).",
        showCreator: false,
      };
    }
    const derived = await deriveCapabilityKeys(parsed.secret);
    if (bytesToHex(derived.lookupId) !== parsed.lookupHex) {
      return {
        tone: "danger",
        verdict: "association_conflict",
        title: "Verification link mismatch",
        desc: "The verification link's identifier does not match its embedded key.",
        showCreator: false,
      };
    }
    suppliedSecret = parsed.secret;
  }

  // Fast path if link supplied and exact registered media SHA matches
  let preVerified = null;
  if (suppliedSecret) {
    try {
      preVerified = await verifyAndReconcilePassportsOffline(embeddedPassportBytes, separatePassportBytes, suppliedSecret, "video");
      const ev = preVerified.anchored.evidence;
      const refSegments = await verifyVideoTimelineRoot(ev);
      const expectedSha = ev.get("final_sha256");
      if (expectedSha instanceof Uint8Array && bytesEqual(candidateMediaSha, expectedSha)) {
        const audio = classifyAudioIntegrity({
          exactFileMatch: true,
          origAudioKnown: ev.has("audio_present"),
          origAudioPresent: Boolean(ev.get("audio_present")),
        });
        const audioCopy = humanAudioCopy(audio);
        const durMs = Number(ev.get("duration_ms")) || refSegments.length * 1000;
        return {
          tone: "exact",
          verdict: hasEmbedded ? "exact_original_media" : "exact_file",
          integrityScope: hasEmbedded ? "registered_media_bytes" : "outer_file_bytes",
          evidenceSource: hasEmbedded ? "embedded_passport" : "portable_bundle",
          outerFileExact: !hasEmbedded,
          proofInside: hasEmbedded,
          verifiedPreviewBlob: hasEmbedded ? mediaBlob : null,
          title: hasEmbedded ? "Original media verified" : "Exact video file verified",
          desc: hasEmbedded
            ? `This video matches the registered original exactly. Its embedded ProofCam Passport was verified on this device. ${audioCopy}`
            : audioCopy,
          showCreator: true,
          verified: preVerified,
          audioIntegrity: { ...audio, humanText: audioCopy },
          timeline: {
            verdict: "exact_file",
            alignmentAmbiguous: false,
            sourceStartMs: 0,
            sourceEndMs: durMs,
            sourceDurationMs: durMs,
            candidateDurationSec: durMs / 1000,
            matchedCount: refSegments.length,
            segments: buildExactPresentationSegments(refSegments),
          },
        };
      }
    } catch (err) {
      return {
        tone: "danger",
        verdict: err.code || "invalid_passport",
        title: err.code === "association_conflict" ? "Verification conflict" : "Passport couldn't be verified",
        desc: err.message,
        showCreator: false,
      };
    }
  }

  // Extract bounded streaming video anchors & watermark locally (zero network!)
  let extracted;
  try {
    extracted = await streamAnalyzeVideoFile(mediaBlob, {
      needWatermark: true,
      isCancelled,
    });
  } catch (err) {
    if (err?.message === "cancelled" || isCancelled()) return null;
    return {
      tone: "warning",
      verdict: "unsupported_media",
      title: "Unsupported or unreadable video",
      desc: err?.message || "This browser could not decode the selected video file.",
      showCreator: false,
    };
  }
  if (isCancelled()) return null;

  const wmSecret = extracted.wmResult?.found && extracted.wmResult.payload?.length === 16
    ? extracted.wmResult.payload
    : null;

  const effectiveSecret = suppliedSecret || wmSecret;
  if (!effectiveSecret) {
    return {
      tone: "warning",
      verdict: "capability_required",
      title: "Verification key needed",
      desc: "No ProofCam watermark was recovered from the video frames. Paste the creator's verification link to verify this video offline.",
      showCreator: false,
      offerLinkAction: true,
    };
  }

  let verified = preVerified;
  if (!verified) {
    try {
      verified = await verifyAndReconcilePassportsOffline(embeddedPassportBytes, separatePassportBytes, effectiveSecret, "video");
    } catch (err) {
      return {
        tone: "danger",
        verdict: err.code || "invalid_passport",
        title: err.code === "association_conflict" ? "Verification conflict" : "Passport couldn't be verified",
        desc: err.message,
        showCreator: false,
      };
    }
  }

  const ev = verified.anchored.evidence;
  let refSegments;
  try {
    refSegments = await verifyVideoTimelineRoot(ev);
  } catch (err) {
    return {
      tone: "danger",
      verdict: "invalid_passport",
      title: "Passport couldn't be verified",
      desc: err?.message || "Video timeline Merkle root failed verification.",
      showCreator: false,
    };
  }

  const expectedSha = ev.get("final_sha256");
  if (expectedSha instanceof Uint8Array && bytesEqual(candidateMediaSha, expectedSha)) {
    const audio = classifyAudioIntegrity({
      exactFileMatch: true,
      origAudioKnown: ev.has("audio_present"),
      origAudioPresent: Boolean(ev.get("audio_present")),
    });
    const audioCopy = humanAudioCopy(audio);
    const durMs = Number(ev.get("duration_ms")) || refSegments.length * 1000;
    return {
      tone: "exact",
      verdict: hasEmbedded ? "exact_original_media" : "exact_file",
      integrityScope: hasEmbedded ? "registered_media_bytes" : "outer_file_bytes",
      evidenceSource: hasEmbedded ? "embedded_passport" : "portable_bundle",
      outerFileExact: !hasEmbedded,
      proofInside: hasEmbedded,
      verifiedPreviewBlob: hasEmbedded ? mediaBlob : null,
      title: hasEmbedded ? "Original media verified" : "Exact video file verified",
      desc: hasEmbedded
        ? `This video matches the registered original exactly. Its embedded ProofCam Passport was verified on this device. ${audioCopy}`
        : audioCopy,
      showCreator: true,
      verified,
      audioIntegrity: { ...audio, humanText: audioCopy },
      timeline: {
        verdict: "exact_file",
        alignmentAmbiguous: false,
        sourceStartMs: 0,
        sourceEndMs: durMs,
        sourceDurationMs: durMs,
        candidateDurationSec: durMs / 1000,
        matchedCount: refSegments.length,
        segments: buildExactPresentationSegments(refSegments),
      },
    };
  }

  // Association conflict on derivative if embedded watermark disagrees with supplied link secret
  if (suppliedSecret && wmSecret && !bytesEqual(wmSecret, suppliedSecret)) {
    return {
      tone: "danger",
      verdict: "association_conflict",
      title: "This Passport belongs to another capture",
      desc: "This video carries an embedded ProofCam watermark from a different capture than the supplied Passport.",
      showCreator: false,
    };
  }

  let timeline = alignAndEvaluateVideoTimeline(
    extracted.descriptors,
    refSegments,
    extracted.anchorsSec,
    extracted.frameDiagnostics
  );
  try {
    timeline = await refineVideoAlignmentWithSignedAnchors({
      fileOrBlob: mediaBlob,
      coarseEval: timeline,
      refSegments,
      isCancelled,
    });
  } catch (err) {
    if (err?.message === "cancelled" || isCancelled()) return null;
  }
  if (isCancelled()) return null;

  if (Number(ev.get("duration_ms")) > 0) {
    timeline.sourceDurationMs = Number(ev.get("duration_ms"));
  }
  const rawAudio = classifyAudioIntegrity({
    exactFileMatch: false,
    origAudioKnown: ev.has("audio_present"),
    origAudioPresent: Boolean(ev.get("audio_present")),
    candidateAudio: extracted.candidateAudio || "unknown",
  });
  const audio = { ...rawAudio, humanText: humanAudioCopy(rawAudio) };

  if (timeline.verdict === "blue_strong_match") {
    return {
      tone: "match",
      verdict: "strong_visual_match",
      title: "Strong video match",
      desc: "Sampled video frames match the signed recording. Audio has not been independently verified.",
      showCreator: true,
      verified,
      audioIntegrity: audio,
      timeline,
    };
  }
  if (timeline.verdict === "blue_partial_match") {
    const range = `${formatTimecode(timeline.sourceStartSec)}–${formatTimecode(timeline.sourceEndSec)}`;
    return {
      tone: "match",
      verdict: "partial_video_match",
      title: "Partial video match",
      desc: `This clip matches approximately ${range} of the original recording. Earlier or later context may be missing. Audio has not been independently verified.`,
      showCreator: true,
      verified,
      audioIntegrity: audio,
      timeline,
    };
  }
  if (timeline.verdict === "blue_ambiguous_match") {
    return {
      tone: "match",
      verdict: "ambiguous_video_match",
      title: "Visual similarity detected",
      desc: "Sampled video frames resemble the signed recording, but repetitive motion prevented pinning an exact timestamp range. Audio has not been independently verified.",
      showCreator: true,
      ambiguousAttribution: true,
      verified,
      audioIntegrity: audio,
      timeline,
    };
  }
  if (timeline.verdict === "gray_inconclusive") {
    return {
      tone: "neutral",
      verdict: "inconclusive",
      title: "Limited video evidence",
      desc: "This short re-encoded clip has fewer than two sampled anchors. Use the original signed MP4 for exact verification.",
      showCreator: false,
      verified,
      audioIntegrity: audio,
      timeline,
    };
  }
  const alteredStr = formatAlteredRanges(timeline.alteredSeconds);
  return {
    tone: "warning",
    verdict: "visual_differences",
    title: "Visual differences detected",
    desc: alteredStr
      ? `Visual differences were detected in sampled frames around ${alteredStr}. Other frames between samples may also differ.`
      : "Sampled frames in this video do not match the signed recording in this Passport.",
    showCreator: false,
    verified,
    audioIntegrity: audio,
    timeline,
  };
}

function renderTimeline(timeline, audioIntegrity = null) {
  if (activeVideoInspector) {
    try { activeVideoInspector.destroy(); } catch {}
    activeVideoInspector = null;
  }
  if (!timeline || !Array.isArray(timeline.segments) || timeline.segments.length === 0) {
    els.timelineBox.classList.add("hidden");
    els.timelineBox.replaceChildren();
    return;
  }
  const isExact = timeline.verdict === "exact_file";
  activeVideoInspector = createVideoEvidenceView({
    container: els.timelineBox,
    videoElement: els.resultPreviewVideo,
    timeline: {
      ...timeline,
      isExact,
      header: isExact ? "EXACT SIGNED VIDEO TIMELINE" : "SAMPLED VIDEO TIMELINE",
    },
    audioNote: audioIntegrity?.humanText || "",
    exactFileMatch: isExact,
    alignmentAmbiguous: Boolean(timeline.alignmentAmbiguous),
    barId: "timelinePills",
    segmentButtonClass: "timeline-pill",
  });
}

function renderResult(outcome, mediaFile, mediaKind) {
  const isExactVerdict = outcome.verdict === "exact_file" || outcome.verdict === "exact_original_media";
  const physicalCode = outcome.verified?.physical?.code || null;
  const isPhysicalConflict = isExactVerdict && physicalCode === "conflict";
  const isFlatSurfaceCaution = isExactVerdict && !isPhysicalConflict && outcome.verified?.physical?.tone === "warning";
  const isPhysicalWarning = isPhysicalConflict || isFlatSurfaceCaution;
  els.intakeSection.classList.add("hidden");
  els.resultCard.classList.remove("hidden");
  els.resultCard.dataset.tone = isPhysicalWarning ? "warning" : (outcome.tone || "neutral");
  els.resultCard.dataset.verdict = outcome.verdict || "unknown";
  if (outcome.integrityScope) {
    els.resultCard.dataset.integrityScope = outcome.integrityScope;
  } else {
    delete els.resultCard.dataset.integrityScope;
  }
  if (els.proofInsideBadge) {
    els.proofInsideBadge.classList.toggle("hidden", !outcome.proofInside);
  }
  if (els.ticketKicker) {
    const isHistBeta = Boolean(outcome.verified?.anchored?.verificationDomain?.historicalOnly);
    els.ticketKicker.textContent = isHistBeta
      ? "◷ BETA CAPTURE · HISTORICAL ARCHIVE"
      : (outcome.proofInside ? "🛡 PROOFCAM INSIDE" : "🛡 PROOFCAM PASSPORT");
  }

  revokeActiveResultPreviews();
  // Astra Boundary #3: For embedded exact-media results, render ONLY the verified recovered registered bytes!
  const previewSource = outcome.verifiedPreviewBlob || mediaFile;
  const previewUrl = URL.createObjectURL(previewSource);
  state.activePreviewUrls.push(previewUrl);
  if (mediaKind === "video") {
    els.resultPreviewImg.classList.add("hidden");
    els.resultPreviewImg.removeAttribute("src");
    els.resultPreviewVideo.src = previewUrl;
    els.resultPreviewVideo.classList.remove("hidden");
  } else {
    els.resultPreviewVideo.classList.add("hidden");
    els.resultPreviewVideo.removeAttribute("src");
    els.resultPreviewImg.src = previewUrl;
    els.resultPreviewImg.classList.remove("hidden");
  }

  els.resultTitle.textContent = isPhysicalConflict
    ? "Physical evidence inconsistency"
    : (isFlatSurfaceCaution ? "Flat surface detected" : outcome.title);
  els.resultDesc.textContent = isPhysicalConflict
    ? "The file matches its signed capture, but its public and encrypted depth metadata disagree."
    : (isFlatSurfaceCaution
      ? "The file matches its signed capture, but the camera observed a mostly flat surface (such as a screen, printed photo, or flat object)."
      : outcome.desc);

  if (outcome.showCreator && outcome.verified?.anchored?.verifiedCreator) {
    const handle = outcome.verified.anchored.verifiedCreator.handle || "@unknown";
    els.creatorBox.classList.remove("hidden");
    if (outcome.ambiguousAttribution) {
      els.creatorKicker.textContent = "VISUAL SIMILARITY";
      els.creatorHandle.textContent = handle;
      els.creatorNote.textContent = `These sampled frames resemble a recording registered by ${handle}. The exact position in that recording could not be established.`;
    } else {
      els.creatorKicker.textContent = "VERIFIED CREATOR";
      els.creatorHandle.textContent = handle;
      els.creatorNote.textContent = "Historical registration verified. Current device and account status could not be checked offline.";
    }
  } else {
    els.creatorBox.classList.add("hidden");
  }

  renderTimeline(outcome.timeline || null, outcome.audioIntegrity || null);

  els.evidenceBullets.textContent = "";
  const addBullet = (text, warn = false) => {
    const li = document.createElement("li");
    li.textContent = text;
    if (warn) li.classList.add("warn");
    els.evidenceBullets.appendChild(li);
  };

  if (outcome.showCreator && outcome.verified) {
    addBullet("Passport verified locally. No media or Passport uploaded.");
    if (outcome.verified.transparency) {
      const tp = outcome.verified.transparency;
      addBullet(`Included in transparency checkpoint #${tp.checkpointSeq} (tree size ${tp.treeSize})`);
      if (tp.witnessEvidence?.trustedQuorumSatisfied) {
        addBullet(`Independently witnessed by ${tp.witnessEvidence.recognizedWitnessCount} trusted nodes`);
      }
    } else {
      addBullet("Core signed registration verified (no transparency checkpoint attached)");
    }
    if (outcome.verified.physical?.label) {
      addBullet(outcome.verified.physical.label, outcome.verified.physical.tone === "warning");
    }
    if (outcome.audioIntegrity?.humanText) {
      const isExactVerdict = outcome.verdict === "exact_file" || outcome.verdict === "exact_original_media";
      addBullet(outcome.audioIntegrity.humanText, !isExactVerdict);
    }
  }

  // Collapsed Technical Details (Astra Round 68–69 exact disclosure table!)
  const readiness = getReadinessInfo();
  els.techGrid.textContent = "";
  const addTech = (k, v) => {
    const dt = document.createElement("dt");
    dt.textContent = k;
    const dd = document.createElement("dd");
    dd.textContent = v;
    els.techGrid.appendChild(dt);
    els.techGrid.appendChild(dd);
  };
  addTech(
    "Verification source",
    outcome.evidenceSource === "embedded_passport" ? "ProofCam Inside (Embedded Passport)" : "ProofCam Passport"
  );
  if (outcome.integrityScope) {
    addTech(
      "Integrity scope",
      outcome.integrityScope === "registered_media_bytes"
        ? "Registered original media bytes (embedded Passport stripped)"
        : "Complete outer file bytes"
    );
  }
  addTech("Network used", "None");
  if (readiness.environment === "staging" || DEPLOYMENT_POLICY.environment === "staging") {
    addTech("Verification network", "ProofCam Beta (Staging)");
  }
  addTech("Trust registry", `Installed ${formatInstalledDate(readiness.installedAtISO)}`);
  addTech("Current device status", outcome.verified?.deviceTrust?.status === "historical_only"
    ? "Unavailable offline (historical proof verified)"
    : "Unavailable offline");
  addTech("Verifier version", `${readiness.verifierVersion || "H30.1.1"}${readiness.releaseId ? ` (${readiness.releaseId})` : ""}`);
  if (outcome.verified?.timestamp?.status) {
    addTech("External timestamp", outcome.verified.timestamp.status === "not_submitted" ? "Not included" : outcome.verified.timestamp.status);
  }

  els.pasteLinkActionBtn.classList.toggle("hidden", !outcome.offerLinkAction);
  els.resultTitle.focus();
}

async function runVerification() {
  const hasEmbedded = Boolean(
    state.selectedMedia?.embeddedExtraction?.hasEmbeddedPassport || state.selectedMedia?.embeddedError
  );
  if (!state.selectedMedia || (!state.selectedPassport && !hasEmbedded) || state.isVerifying || state.activeImports > 0 || !isEngineAllowed()) {
    return;
  }

  const frozenGen = state.selectionGeneration;
  const frozenMedia = state.selectedMedia;
  const frozenPassportBytes = state.selectedPassport ? state.selectedPassport.rawBytes : null;
  const frozenLink = els.linkInput.value.trim();
  const isCancelled = () => state.selectionGeneration !== frozenGen;

  state.isVerifying = true;
  showError(null);
  syncControls();

  try {
    const outcome = frozenMedia.kind === "video"
      ? await runOfflineVideoVerification(frozenMedia, frozenPassportBytes, frozenLink, isCancelled)
      : await runOfflinePhotoVerification(frozenMedia, frozenPassportBytes, frozenLink, isCancelled);
    if (isCancelled() || !outcome) return;
    state.isVerifying = false;
    syncControls();
    renderResult(outcome, frozenMedia.file, frozenMedia.kind);
  } catch (err) {
    if (isCancelled()) return;
    state.isVerifying = false;
    syncControls();
    showError(err?.message || "Offline verification failed.");
  }
}

// --- Install Guidance (Service Worker lifecycle & repair owned by cold-start-safe bootstrap.js!) ---

function initInstallGuidance() {
  window.addEventListener("beforeinstallprompt", (ev) => {
    ev.preventDefault();
    state.deferredInstallPrompt = ev;
    els.installPwaBtn.classList.remove("hidden");
  });
  els.installPwaBtn.addEventListener("click", async () => {
    if (!state.deferredInstallPrompt) return;
    state.deferredInstallPrompt.prompt();
    try { await state.deferredInstallPrompt.userChoice; } catch {}
    state.deferredInstallPrompt = null;
    els.installPwaBtn.classList.add("hidden");
  });

  const isIOS = /iPad|iPhone|iPod/.test(navigator.userAgent) && !window.MSStream;
  const isStandalone = window.matchMedia?.("(display-mode: standalone)")?.matches || window.navigator.standalone === true;
  if (isIOS && !isStandalone) {
    els.safariInstallBanner.classList.remove("hidden");
  }
  els.dismissSafariBannerBtn.addEventListener("click", () => {
    els.safariInstallBanner.classList.add("hidden");
  });
}

// --- Event Wiring ---

els.pairDropzone.addEventListener("click", () => {
  if (!state.isVerifying && isEngineAllowed()) els.pairFileInput.click();
});
els.pairDropzone.addEventListener("keydown", (e) => {
  if ((e.key === "Enter" || e.key === " ") && !state.isVerifying && isEngineAllowed()) {
    e.preventDefault();
    els.pairFileInput.click();
  }
});
els.chooseMediaBtn.addEventListener("click", () => {
  if (isEngineAllowed()) els.mediaFileInput.click();
});
els.choosePassportBtn.addEventListener("click", () => {
  if (isEngineAllowed()) els.passportFileInput.click();
});

els.pairFileInput.addEventListener("change", (e) => {
  if (isEngineAllowed()) importFilesTransactionally(e.target.files);
  e.target.value = "";
});
els.mediaFileInput.addEventListener("change", (e) => {
  if (isEngineAllowed()) importFilesTransactionally(e.target.files);
  e.target.value = "";
});
els.passportFileInput.addEventListener("change", (e) => {
  if (isEngineAllowed()) importFilesTransactionally(e.target.files);
  e.target.value = "";
});

els.clearMediaBtn.addEventListener("click", () => {
  if (state.isVerifying) return;
  if (state.selectedMedia?.objectUrl) {
    try { URL.revokeObjectURL(state.selectedMedia.objectUrl); } catch {}
  }
  state.selectedMedia = null;
  bumpGeneration({ cancelImports: true });
});

els.clearPassportBtn.addEventListener("click", () => {
  if (state.isVerifying) return;
  state.selectedPassport = null;
  bumpGeneration({ cancelImports: true });
});

els.toggleLinkVisibilityBtn.addEventListener("click", () => {
  const hidden = els.linkInput.type === "password";
  els.linkInput.type = hidden ? "text" : "password";
  els.toggleLinkVisibilityBtn.textContent = hidden ? "Hide" : "Show";
});

els.linkInput.addEventListener("input", () => {
  if (!state.isVerifying) bumpGeneration();
});

els.verifyOfflineBtn.addEventListener("click", () => runVerification());
els.cancelVerifyBtn.addEventListener("click", () => bumpGeneration());

els.pasteLinkActionBtn.addEventListener("click", () => {
  els.resultCard.classList.add("hidden");
  els.intakeSection.classList.remove("hidden");
  els.linkDisclosure.open = true;
  els.linkInput.focus();
});

els.verifyAnotherBtn.addEventListener("click", () => {
  if (state.selectedMedia?.objectUrl) {
    try { URL.revokeObjectURL(state.selectedMedia.objectUrl); } catch {}
  }
  state.selectedMedia = null;
  state.selectedPassport = null;
  els.linkInput.value = "";
  els.resultCard.classList.add("hidden");
  els.intakeSection.classList.remove("hidden");
  revokeActiveResultPreviews();
  showError(null);
  bumpGeneration({ cancelImports: true });
});

// Drag-and-drop & global paste (two-file symmetrical support!)
window.addEventListener("dragover", (e) => {
  e.preventDefault();
  if (!state.isVerifying && isEngineAllowed()) els.pairDropzone.classList.add("drag-active");
});
window.addEventListener("dragleave", (e) => {
  if (e.relatedTarget === null) els.pairDropzone.classList.remove("drag-active");
});
window.addEventListener("drop", (e) => {
  e.preventDefault();
  els.pairDropzone.classList.remove("drag-active");
  if (!state.isVerifying && isEngineAllowed() && e.dataTransfer?.files?.length) {
    importFilesTransactionally(e.dataTransfer.files);
  }
});
window.addEventListener("paste", (e) => {
  if (state.isVerifying || !isEngineAllowed()) return;
  const activeTag = document.activeElement?.tagName;
  if (activeTag === "INPUT" || activeTag === "TEXTAREA") return;
  const files = Array.from(e.clipboardData?.files || []);
  if (files.length > 0) {
    e.preventDefault();
    importFilesTransactionally(files);
  }
});

window.__proofcamOfflineBootstrap?.setVerifyingProvider?.(() => state.isVerifying);
window.__proofcamOfflineBootstrap?.onReadinessChange?.(() => {
  if (!isEngineAllowed()) bumpGeneration();
  else syncControls();
});
syncControls();
initInstallGuidance();
