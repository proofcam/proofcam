/**
 * ProofCam Creator Studio controller (`verifier/creator/studio.js`).
 * - Strict CSP compatible (zero inline scripts, zero innerHTML)
 * - Explicit StudioState login/polling state machine with AbortController, monotonic attemptId,
 *   visible countdown, terminal HTTP error termination, and `X-ProofCam-Studio: 1` guard header
 * - Confirmed server-side logout (never hides authenticated UI on failed revocation)
 * - Self-service DNS TXT creator onboarding wizard & downloadable SVG creator badge
 */

import {
  buildCanonicalProfileUrl,
  buildCreatorCardSvg,
  renderCreatorCardToCanvas,
} from "/creator/creator_card.js";
import { encodeQrMatrix } from "/creator/qr_local.js";

function renderLocalQrCanvas(payload, pixelSize = 168) {
  try {
    const qr = encodeQrMatrix(payload);
    const totalMods = qr.size + qr.quietZone * 2;
    const scale = Math.max(3, Math.floor(pixelSize / totalMods));
    const dim = totalMods * scale;
    const canvas = document.createElement("canvas");
    canvas.width = dim;
    canvas.height = dim;
    canvas.className = "studio-qr-canvas";
    canvas.style.width = `${dim}px`;
    canvas.style.height = `${dim}px`;
    canvas.style.borderRadius = "12px";
    canvas.style.border = "2px solid #201C32";
    canvas.style.background = "#FFFFFF";
    canvas.style.display = "block";
    canvas.style.margin = "8px 0";
    canvas.setAttribute("aria-label", "Scannable ProofCam QR code");
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    ctx.fillStyle = "#FFFFFF";
    ctx.fillRect(0, 0, dim, dim);
    ctx.fillStyle = "#151226";
    for (let r = 0; r < qr.size; r++) {
      for (let c = 0; c < qr.size; c++) {
        if (qr.modules[r][c]) {
          ctx.fillRect((c + qr.quietZone) * scale, (r + qr.quietZone) * scale, scale, scale);
        }
      }
    }
    return canvas;
  } catch {
    return null;
  }
}

const StudioState = Object.freeze({
  IDLE: "idle",
  STARTING: "starting",
  PENDING: "pending",
  AUTHENTICATED: "authenticated",
  EXPIRED: "expired",
  CANCELLED: "cancelled",
  FAILED: "failed",
});

const studioAuthedSection = document.getElementById("studioAuthedSection");
const studioUnauthedSection = document.getElementById("studioUnauthedSection");
const studioHandleHeading = document.getElementById("studioHandleHeading");
const studioDisplaySub = document.getElementById("studioDisplaySub");
const studioHeaderVerifiedBadges = document.getElementById("studioHeaderVerifiedBadges");
const studioProfilePathLabel = document.getElementById("studioProfilePathLabel");
const studioPublicToggle = document.getElementById("studioPublicToggle");
const saveVisibilityBtn = document.getElementById("saveVisibilityBtn");
const copyPublicProfileLinkBtn = document.getElementById("copyPublicProfileLinkBtn");
const openPublicProfileLink = document.getElementById("openPublicProfileLink");
const studioVisibilityFeedback = document.getElementById("studioVisibilityFeedback");
const studioLogoutFeedback = document.getElementById("studioLogoutFeedback");
const studioPreviewStatusPill = document.getElementById("studioPreviewStatusPill");
const studioPreviewUrlHint = document.getElementById("studioPreviewUrlHint");
const studioPreviewHandle = document.getElementById("studioPreviewHandle");
const studioPreviewDisplayName = document.getElementById("studioPreviewDisplayName");
const studioPreviewBadges = document.getElementById("studioPreviewBadges");
const creatorCardGateNote = document.getElementById("creatorCardGateNote");
const creatorCardControls = document.getElementById("creatorCardControls");
const creatorCardCanvas = document.getElementById("creatorCardCanvas");
const shareCreatorCardBtn = document.getElementById("shareCreatorCardBtn");
const downloadCreatorCardPngBtn = document.getElementById("downloadCreatorCardPngBtn");
const downloadCreatorCardSvgBtn = document.getElementById("downloadCreatorCardSvgBtn");
const creatorCardFeedback = document.getElementById("creatorCardFeedback");
const cardEditionButtons = Array.from(document.querySelectorAll("[data-card-edition]"));
const cardFormatButtons = Array.from(document.querySelectorAll("[data-card-format]"));
const studioRecoverySummary = document.getElementById("studioRecoverySummary");
const studioDevicesList = document.getElementById("studioDevicesList");
const studioEventsList = document.getElementById("studioEventsList");
const studioLinkedAccountsList = document.getElementById("studioLinkedAccountsList");
const tabStudioLinkX = document.getElementById("tabStudioLinkX");
const tabStudioLinkBluesky = document.getElementById("tabStudioLinkBluesky");
const studioLinkProviderNotice = document.getElementById("studioLinkProviderNotice");
const studioLinkUsernameLabel = document.getElementById("studioLinkUsernameLabel");
const studioLinkUsername = document.getElementById("studioLinkUsername");
const startStudioLinkBtn = document.getElementById("startStudioLinkBtn");
const studioLinkBox = document.getElementById("studioLinkBox");
const studioLinkCompleteBlock = document.getElementById("studioLinkCompleteBlock");
const copyStudioLinkPostBtn = document.getElementById("copyStudioLinkPostBtn");
const openStudioLinkIntent = document.getElementById("openStudioLinkIntent");
const cancelStudioLinkBtn = document.getElementById("cancelStudioLinkBtn");
const studioLinkPostUrlLabel = document.getElementById("studioLinkPostUrlLabel");
const studioLinkPostUrl = document.getElementById("studioLinkPostUrl");
const completeStudioLinkBtn = document.getElementById("completeStudioLinkBtn");
const studioLinkCompleteError = document.getElementById("studioLinkCompleteError");
const studioLogoutBtn = document.getElementById("studioLogoutBtn");

const startStudioLoginBtn = document.getElementById("startStudioLoginBtn");
const studioLoginBox = document.getElementById("studioLoginBox");
const studioPairingActions = document.getElementById("studioPairingActions");
const openProofCamSignInBtn = document.getElementById("openProofCamSignInBtn");
const copyPairingCodeBtn = document.getElementById("copyPairingCodeBtn");
const cancelStudioLoginBtn = document.getElementById("cancelStudioLoginBtn");

function isCompactMobileDevice() {
  try {
    return (
      (typeof window.matchMedia === "function" && window.matchMedia("(max-width: 768px)").matches) ||
      /iPhone|iPad|iPod|Android/i.test(navigator.userAgent || "")
    );
  } catch {
    return false;
  }
}

function buildSafeStudioSignInDeepLink(pairingCode) {
  const raw = String(pairingCode || "");
  if (!/^PCS1\.stl-[0-9a-f]{24}\.[0-9a-f]{32}$/.test(raw)) return "";
  return `proofcam://studio-signin?code=${encodeURIComponent(raw)}`;
}

const tabPathNew = document.getElementById("tabPathNew");
const tabPathReturning = document.getElementById("tabPathReturning");
const studioNewCreatorPanel = document.getElementById("studioNewCreatorPanel");
const studioReturningPanel = document.getElementById("studioReturningPanel");
const journeyStep1 = document.getElementById("journeyStep1");
const journeyStep2 = document.getElementById("journeyStep2");
const journeyStep3 = document.getElementById("journeyStep3");

const tabOnboardX = document.getElementById("tabOnboardX");
const tabOnboardBluesky = document.getElementById("tabOnboardBluesky");
const tabOnboardDns = document.getElementById("tabOnboardDns");
const socialOnboardPanel = document.getElementById("socialOnboardPanel");
const dnsOnboardPanel = document.getElementById("dnsOnboardPanel");
const socialProviderNotice = document.getElementById("socialProviderNotice");
const socialInputStepWrap = document.getElementById("socialInputStepWrap");
const socialUsernameLabel = document.getElementById("socialUsernameLabel");
const socialUsername = document.getElementById("socialUsername");
const socialRequestedHandle = document.getElementById("socialRequestedHandle");
const socialHandleStatus = document.getElementById("socialHandleStatus");
const socialHandleSuggestions = document.getElementById("socialHandleSuggestions");
const socialDisplayName = document.getElementById("socialDisplayName");
const startSocialBtn = document.getElementById("startSocialBtn");
const socialChallengeBox = document.getElementById("socialChallengeBox");
const socialCompleteBlock = document.getElementById("socialCompleteBlock");
const copySocialPostBtn = document.getElementById("copySocialPostBtn");
const openSocialIntentLink = document.getElementById("openSocialIntentLink");
const cancelSocialBtn = document.getElementById("cancelSocialBtn");
const socialPostUrlLabel = document.getElementById("socialPostUrlLabel");
const socialPostUrlInput = document.getElementById("socialPostUrlInput");
const completeSocialBtn = document.getElementById("completeSocialBtn");
const socialCompleteError = document.getElementById("socialCompleteError");
const socialInviteActions = document.getElementById("socialInviteActions");
const copySocialInviteBtn = document.getElementById("copySocialInviteBtn");
const resumeSocialInviteBtn = document.getElementById("resumeSocialInviteBtn");
const socialSignInAfterEnrollBtn = document.getElementById("socialSignInAfterEnrollBtn");

const dnsHandle = document.getElementById("dnsHandle");
const dnsDisplayName = document.getElementById("dnsDisplayName");
const dnsDomain = document.getElementById("dnsDomain");
const startDnsBtn = document.getElementById("startDnsBtn");
const dnsChallengeBox = document.getElementById("dnsChallengeBox");
const completeDnsBtn = document.getElementById("completeDnsBtn");
const dnsCompleteError = document.getElementById("dnsCompleteError");
const dnsInviteActions = document.getElementById("dnsInviteActions");
const copyDnsInviteBtn = document.getElementById("copyDnsInviteBtn");
const dnsSignInAfterEnrollBtn = document.getElementById("dnsSignInAfterEnrollBtn");
const downloadBadgeSvgBtn = document.getElementById("downloadBadgeSvgBtn");
const downloadBadgePngBtn = document.getElementById("downloadBadgePngBtn");
const copyBadgeHtmlBtn = document.getElementById("copyBadgeHtmlBtn");
const badgeOpenPublicProfileLink = document.getElementById("badgeOpenPublicProfileLink");
const badgeEmbedDestinationHint = document.getElementById("badgeEmbedDestinationHint");
const badgeLivePreview = document.getElementById("badgeLivePreview");
const badgeCopyFeedback = document.getElementById("badgeCopyFeedback");
const badgeThemeButtons = Array.from(document.querySelectorAll("[data-badge-theme]"));
let activeBadgeTheme = "butter";
let activeCreatorPublicUrl = null;

function setStudioPathTab(path) {
  const isNew = path !== "returning";
  if (isNew && (studioState === StudioState.STARTING || studioState === StudioState.PENDING)) {
    ++loginAttemptId;
    stopStudioPolling(StudioState.CANCELLED);
    studioLoginBox?.replaceChildren();
    studioLoginBox?.classList.add("hidden");
    studioPairingActions?.classList.add("hidden");
  }
  tabPathNew?.classList.toggle("active", isNew);
  tabPathNew?.setAttribute("aria-selected", isNew ? "true" : "false");
  tabPathReturning?.classList.toggle("active", !isNew);
  tabPathReturning?.setAttribute("aria-selected", !isNew ? "true" : "false");
  studioNewCreatorPanel?.classList.toggle("hidden", !isNew);
  studioReturningPanel?.classList.toggle("hidden", isNew);
}

tabPathNew?.addEventListener("click", () => setStudioPathTab("new"));
tabPathReturning?.addEventListener("click", () => setStudioPathTab("returning"));

function setJourneyStep(stepNum) {
  const steps = [journeyStep1, journeyStep2, journeyStep3];
  steps.forEach((el, idx) => {
    if (!el) return;
    const n = idx + 1;
    el.classList.toggle("done", n < stepNum);
    el.classList.toggle("active", n === stepNum);
  });
}

function escapeHtmlAttr(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function syncBadgeEmbedState() {
  const ready = Boolean(creatorCardState.published === true && activeCreatorPublicUrl);
  if (copyBadgeHtmlBtn) {
    copyBadgeHtmlBtn.disabled = !ready;
  }
  if (badgeOpenPublicProfileLink) {
    if (ready && activeCreatorPublicUrl) {
      badgeOpenPublicProfileLink.href = activeCreatorPublicUrl;
      badgeOpenPublicProfileLink.classList.remove("hidden");
    } else {
      badgeOpenPublicProfileLink.href = "/";
      badgeOpenPublicProfileLink.classList.add("hidden");
    }
  }
  if (badgeEmbedDestinationHint) {
    if (ready && activeCreatorPublicUrl) {
      badgeEmbedDestinationHint.textContent = `Personalized badge link destination: ${activeCreatorPublicUrl}`;
    } else {
      badgeEmbedDestinationHint.textContent = "Sign in and enable your public profile above to unlock a personalized HTML embed snippet linking directly to your proofcam.me/@handle page.";
    }
  }
}

// H32.1 Creator Card & Authenticated Session State (monotonic generation guards close all async races!)
let studioSessionGeneration = 0;
let isSavingVisibility = false;

const creatorCardState = {
  handle: null,
  published: false,
  edition: "butter",
  format: "story",
  preparedPngBlob: null,
  preparedGeneration: 0,
};

function syncCreatorCardActionButtons() {
  const readyForExport = Boolean(
    creatorCardState.published === true &&
    creatorCardState.handle &&
    !isSavingVisibility
  );
  if (downloadCreatorCardPngBtn) downloadCreatorCardPngBtn.disabled = !readyForExport;
  if (downloadCreatorCardSvgBtn) downloadCreatorCardSvgBtn.disabled = !readyForExport;
  // Keep Share disabled until prepared PNG is ready so iOS Safari preserves transient user activation!
  if (shareCreatorCardBtn) {
    shareCreatorCardBtn.disabled = !(readyForExport && creatorCardState.preparedPngBlob);
  }
}

function clearCreatorCardArtwork() {
  creatorCardState.handle = null;
  creatorCardState.published = false;
  creatorCardState.preparedPngBlob = null;
  creatorCardState.preparedGeneration += 1;
  if (creatorCardCanvas) {
    const ctx = creatorCardCanvas.getContext("2d");
    if (ctx) ctx.clearRect(0, 0, creatorCardCanvas.width, creatorCardCanvas.height);
    creatorCardCanvas.width = 1;
    creatorCardCanvas.height = 1;
  }
  creatorCardControls?.classList.add("hidden");
  creatorCardGateNote?.classList.remove("hidden");
  creatorCardFeedback?.classList.add("hidden");
  syncCreatorCardActionButtons();
}

function refreshCreatorCardPreview() {
  if (creatorCardState.published !== true || !creatorCardState.handle || !creatorCardCanvas) {
    creatorCardState.preparedPngBlob = null;
    creatorCardState.preparedGeneration += 1;
    if (creatorCardCanvas) {
      const ctx = creatorCardCanvas.getContext("2d");
      if (ctx) ctx.clearRect(0, 0, creatorCardCanvas.width, creatorCardCanvas.height);
    }
    creatorCardControls?.classList.add("hidden");
    creatorCardGateNote?.classList.remove("hidden");
    syncCreatorCardActionButtons();
    return;
  }

  creatorCardGateNote?.classList.add("hidden");
  creatorCardControls?.classList.remove("hidden");
  const snapSessionGen = studioSessionGeneration;
  const snapHandle = creatorCardState.handle;
  const snapEdition = creatorCardState.edition;
  const snapFormat = creatorCardState.format;
  const gen = ++creatorCardState.preparedGeneration;
  creatorCardState.preparedPngBlob = null;
  syncCreatorCardActionButtons();

  try {
    renderCreatorCardToCanvas(creatorCardCanvas, {
      handle: snapHandle,
      edition: snapEdition,
      format: snapFormat,
      profileOrigin: "https://proofcam.me",
    });
    // Pre-generate PNG Blob ahead of user tap; revalidate EVERY guard inside async callback!
    creatorCardCanvas.toBlob((blob) => {
      if (
        snapSessionGen !== studioSessionGeneration ||
        gen !== creatorCardState.preparedGeneration ||
        creatorCardState.published !== true ||
        creatorCardState.handle !== snapHandle ||
        creatorCardState.edition !== snapEdition ||
        creatorCardState.format !== snapFormat ||
        !blob
      ) {
        return;
      }
      creatorCardState.preparedPngBlob = blob;
      syncCreatorCardActionButtons();
    }, "image/png");
  } catch (err) {
    setBoxLines(creatorCardFeedback, [err instanceof Error ? err.message : "Could not render Creator Card."], "");
  }
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

for (const btn of cardEditionButtons) {
  btn.addEventListener("click", () => {
    creatorCardState.edition = btn.dataset.cardEdition || "butter";
    for (const b of cardEditionButtons) {
      const sel = b === btn;
      b.classList.toggle("active", sel);
      b.setAttribute("aria-selected", sel ? "true" : "false");
    }
    creatorCardFeedback?.classList.add("hidden");
    refreshCreatorCardPreview();
  });
}

for (const btn of cardFormatButtons) {
  btn.addEventListener("click", () => {
    creatorCardState.format = btn.dataset.cardFormat || "story";
    for (const b of cardFormatButtons) {
      const sel = b === btn;
      b.classList.toggle("active", sel);
      b.setAttribute("aria-selected", sel ? "true" : "false");
    }
    creatorCardFeedback?.classList.add("hidden");
    refreshCreatorCardPreview();
  });
}

if (downloadCreatorCardPngBtn) {
  downloadCreatorCardPngBtn.addEventListener("click", () => {
    if (isSavingVisibility || creatorCardState.published !== true || !creatorCardState.handle || !creatorCardCanvas) return;
    const snapSessionGen = studioSessionGeneration;
    const snapCardGen = creatorCardState.preparedGeneration;
    const snapHandle = creatorCardState.handle;
    const snapEdition = creatorCardState.edition;
    const snapFormat = creatorCardState.format;
    const bare = snapHandle.replace(/^@+/, "");
    const fname = `proofcam-card-${bare}-${snapEdition}-${snapFormat}.png`;
    if (creatorCardState.preparedPngBlob) {
      downloadBlob(creatorCardState.preparedPngBlob, fname);
      setBoxLines(creatorCardFeedback, [`Downloaded ${fname} (${creatorCardCanvas.width}×${creatorCardCanvas.height}px).`], "success");
      return;
    }
    creatorCardCanvas.toBlob((blob) => {
      if (
        !blob ||
        isSavingVisibility ||
        snapSessionGen !== studioSessionGeneration ||
        snapCardGen !== creatorCardState.preparedGeneration ||
        creatorCardState.published !== true ||
        creatorCardState.handle !== snapHandle ||
        creatorCardState.edition !== snapEdition ||
        creatorCardState.format !== snapFormat
      ) {
        return;
      }
      downloadBlob(blob, fname);
      setBoxLines(creatorCardFeedback, [`Downloaded ${fname} (${creatorCardCanvas.width}×${creatorCardCanvas.height}px).`], "success");
    }, "image/png");
  });
}

if (shareCreatorCardBtn) {
  shareCreatorCardBtn.addEventListener("click", async () => {
    if (
      isSavingVisibility ||
      creatorCardState.published !== true ||
      !creatorCardState.handle ||
      !creatorCardState.preparedPngBlob
    ) {
      return;
    }
    const snapSessionGen = studioSessionGeneration;
    const snapCardGen = creatorCardState.preparedGeneration;
    const snapHandle = creatorCardState.handle;
    const snapEdition = creatorCardState.edition;
    const snapFormat = creatorCardState.format;
    const blob = creatorCardState.preparedPngBlob;
    const bare = snapHandle.replace(/^@+/, "");
    const fname = `proofcam-card-${bare}-${snapEdition}-${snapFormat}.png`;
    const canonicalUrl = buildCanonicalProfileUrl(snapHandle, "https://proofcam.me");

    try {
      const file = new File([blob], fname, { type: "image/png" });
      if (typeof navigator.canShare === "function" && navigator.canShare({ files: [file] })) {
        await navigator.share({
          files: [file],
          title: `${snapHandle} on ProofCam`,
          text: `Check my photos & videos on ProofCam: ${canonicalUrl}`,
        });
        if (
          snapSessionGen === studioSessionGeneration &&
          snapCardGen === creatorCardState.preparedGeneration &&
          creatorCardState.published === true
        ) {
          setBoxLines(creatorCardFeedback, ["Shared your ProofCam Creator Card!"], "success");
        }
        return;
      }
    } catch (err) {
      if (err?.name === "AbortError") return;
    }
    if (
      isSavingVisibility ||
      snapSessionGen !== studioSessionGeneration ||
      snapCardGen !== creatorCardState.preparedGeneration ||
      creatorCardState.published !== true ||
      creatorCardState.handle !== snapHandle
    ) {
      return;
    }
    downloadBlob(blob, fname);
    setBoxLines(creatorCardFeedback, [`Saved ${fname} — ready to post to Stories, X, or print!`], "success");
  });
}

if (downloadCreatorCardSvgBtn) {
  downloadCreatorCardSvgBtn.addEventListener("click", () => {
    if (isSavingVisibility || creatorCardState.published !== true || !creatorCardState.handle) return;
    const bare = creatorCardState.handle.replace(/^@+/, "");
    const svg = buildCreatorCardSvg({
      handle: creatorCardState.handle,
      edition: creatorCardState.edition,
      format: creatorCardState.format,
      profileOrigin: "https://proofcam.me",
    });
    const fname = `proofcam-card-${bare}-${creatorCardState.edition}-${creatorCardState.format}.svg`;
    downloadBlob(new Blob([svg], { type: "image/svg+xml;charset=utf-8" }), fname);
    setBoxLines(creatorCardFeedback, [`Downloaded vector SVG (${fname}).`], "success");
  });
}

let providerStatusMap = { x: { available: true }, bluesky: { available: true }, dns: { available: true } };
let pairingRenderGen = 0;
let inviteRenderGen = 0;

const socialSession = {
  provider: "x",
  attemptId: 0,
  challengeId: null,
  postText: null,
  inviteCode: null,
  resumableChallengeId: null,
  resumablePostUrl: null,
  inviteCountdownTimer: null,
  controller: null,
  busy: false,
};

const dnsSession = {
  attemptId: 0,
  challengeId: null,
  inviteCode: null,
  inviteCountdownTimer: null,
  controller: null,
  busy: false,
};

function resetSocialSessionState(clearChallengeBanner = true, clearResumable = true) {
  socialSession.attemptId += 1;
  if (socialSession.controller) {
    socialSession.controller.abort();
    socialSession.controller = null;
  }
  socialSession.challengeId = null;
  socialSession.postText = null;
  socialSession.inviteCode = null;
  socialSession.busy = false;
  if (clearResumable) {
    socialSession.resumableChallengeId = null;
    socialSession.resumablePostUrl = null;
  }
  if (socialSession.inviteCountdownTimer) {
    clearInterval(socialSession.inviteCountdownTimer);
    socialSession.inviteCountdownTimer = null;
  }
  socialCompleteBlock?.classList.add("hidden");
  socialInviteActions?.classList.add("hidden");
  socialInputStepWrap?.classList.remove("hidden");
  if (copySocialInviteBtn) {
    copySocialInviteBtn.classList.remove("hidden");
    copySocialInviteBtn.disabled = false;
    copySocialInviteBtn.textContent = "Copy my iPhone invite";
  }
  resumeSocialInviteBtn?.classList.add("hidden");
  if (clearChallengeBanner) {
    socialChallengeBox?.replaceChildren();
    socialChallengeBox?.classList.add("hidden");
    if (socialChallengeBox) delete socialChallengeBox.dataset.inviteRenderGen;
    setJourneyStep(1);
  }
  if (startSocialBtn) startSocialBtn.disabled = false;
  if (completeSocialBtn) completeSocialBtn.disabled = false;
}

function resetDnsSessionState(clearChallengeBanner = true) {
  dnsSession.attemptId += 1;
  if (dnsSession.controller) {
    dnsSession.controller.abort();
    dnsSession.controller = null;
  }
  dnsSession.challengeId = null;
  dnsSession.inviteCode = null;
  dnsSession.busy = false;
  if (dnsSession.inviteCountdownTimer) {
    clearInterval(dnsSession.inviteCountdownTimer);
    dnsSession.inviteCountdownTimer = null;
  }
  completeDnsBtn?.classList.add("hidden");
  dnsInviteActions?.classList.add("hidden");
  if (copyDnsInviteBtn) {
    copyDnsInviteBtn.classList.remove("hidden");
    copyDnsInviteBtn.disabled = false;
    copyDnsInviteBtn.textContent = "Copy my iPhone invite";
  }
  if (clearChallengeBanner) {
    dnsChallengeBox?.replaceChildren();
    dnsChallengeBox?.classList.add("hidden");
    if (dnsChallengeBox) delete dnsChallengeBox.dataset.inviteRenderGen;
    setJourneyStep(1);
  }
  if (startDnsBtn) startDnsBtn.disabled = false;
  if (completeDnsBtn) completeDnsBtn.disabled = false;
}

function clearTransientStudioCredentials() {
  resetSocialSessionState(true, true);
  resetDnsSessionState(true);
  studioLoginBox?.replaceChildren();
  studioLoginBox?.classList.add("hidden");
  if (studioLoginBox) delete studioLoginBox.dataset.pairingRenderGen;
  studioPairingActions?.classList.add("hidden");
  setJourneyStep(1);
}
let studioState = StudioState.IDLE;
let loginAttemptId = 0;
let activePollTimer = null;
let activeCountdownTimer = null;
let activeAbortController = null;
let activePairingCode = null;
let activePhrase = null;
let activeDeadlineMs = 0;

async function readProofCamResponse(response, fallbackMsg = "Request could not be completed.") {
  const status = response.status;
  const reqId = response.headers.get("X-ProofCam-Request-Id") || "";
  const refSuffix = reqId ? ` (Ref: ${reqId})` : "";
  const contentType = (response.headers.get("content-type") || "").toLowerCase();
  if (!contentType.includes("application/json")) {
    throw new Error(`Service returned an unexpected response (HTTP ${status})${refSuffix}. Please try again shortly.`);
  }
  let data;
  try {
    data = await response.json();
  } catch {
    throw new Error(`Service response was incomplete (HTTP ${status})${refSuffix}. Please try again.`);
  }
  if (!response.ok) {
    const msg = data?.error?.message || (typeof data?.error === "string" ? data.error : "") || `${fallbackMsg} (HTTP ${status})`;
    const err = new Error(`${msg}${refSuffix}`);
    err.status = status;
    err.code = data?.error?.code || "";
    throw err;
  }
  return data;
}

function setBoxLines(box, lines, tone = "info", opts = {}) {
  if (!box) return;
  box.className = `link-feedback ${tone}`.trim();
  const frag = document.createDocumentFragment();
  for (const line of lines) {
    if (line && typeof line === "object" && line.codeBlock) {
      const code = document.createElement("div");
      code.className = "studio-code-block";
      code.textContent = String(line.codeBlock);
      frag.append(code);
    } else if (line && typeof line === "object" && line.kicker) {
      const k = document.createElement("div");
      k.className = "studio-pairing-kicker";
      k.textContent = String(line.kicker);
      frag.append(k);
    } else if (line && typeof line === "object" && line.disclosureSummary) {
      const det = document.createElement("details");
      det.className = "studio-code-disclosure";
      const sum = document.createElement("summary");
      sum.textContent = String(line.disclosureSummary);
      const code = document.createElement("div");
      code.className = "studio-code-block";
      code.textContent = String(line.disclosureCode || "");
      det.append(sum, code);
      frag.append(det);
    } else {
      const p = document.createElement("div");
      p.textContent = String(line ?? "");
      frag.append(p);
    }
  }
  if (opts.clear !== false) {
    box.replaceChildren(frag);
  } else {
    box.append(frag);
  }
  box.classList.remove("hidden");
}

let activeVisibilityHandler = null;

function stopStudioPolling(nextState = StudioState.IDLE) {
  studioState = nextState;
  if (activePollTimer) {
    clearTimeout(activePollTimer);
    activePollTimer = null;
  }
  if (activeCountdownTimer) {
    clearInterval(activeCountdownTimer);
    activeCountdownTimer = null;
  }
  if (activeVisibilityHandler) {
    document.removeEventListener("visibilitychange", activeVisibilityHandler);
    activeVisibilityHandler = null;
  }
  if (activeAbortController) {
    activeAbortController.abort();
    activeAbortController = null;
  }
  activePairingCode = null;
  activePhrase = null;
  activeDeadlineMs = 0;
  if (openProofCamSignInBtn) {
    openProofCamSignInBtn.href = "proofcam://open";
    openProofCamSignInBtn.classList.add("hidden");
  }
  if (studioLoginBox) delete studioLoginBox.dataset.pairingRenderGen;
}

const studioLinkSession = {
  provider: "x",
  attemptId: 0,
  challengeId: null,
  postText: null,
  controller: null,
  busy: false,
};

function resetStudioLinkState(clearBanner = true) {
  studioLinkSession.attemptId += 1;
  if (studioLinkSession.controller) {
    studioLinkSession.controller.abort();
    studioLinkSession.controller = null;
  }
  studioLinkSession.challengeId = null;
  studioLinkSession.postText = null;
  studioLinkSession.busy = false;
  studioLinkCompleteBlock?.classList.add("hidden");
  if (clearBanner) studioLinkBox?.classList.add("hidden");
  if (startStudioLinkBtn) startStudioLinkBtn.disabled = false;
  if (completeStudioLinkBtn) completeStudioLinkBtn.disabled = false;
}

function setStudioLinkTab(mode) {
  const switched = mode !== studioLinkSession.provider;
  if (switched) resetStudioLinkState(true);
  studioLinkSession.provider = mode;
  const isX = mode === "x";
  tabStudioLinkX?.classList.toggle("active", isX);
  tabStudioLinkX?.setAttribute("aria-selected", isX ? "true" : "false");
  tabStudioLinkBluesky?.classList.toggle("active", !isX);
  tabStudioLinkBluesky?.setAttribute("aria-selected", !isX ? "true" : "false");
  if (studioLinkUsernameLabel) studioLinkUsernameLabel.textContent = isX ? "Your X username" : "Your Bluesky handle";
  if (studioLinkUsername) studioLinkUsername.placeholder = isX ? "@yourname" : "yourname.bsky.social";
  if (studioLinkPostUrlLabel) studioLinkPostUrlLabel.textContent = isX ? "Paste your X post link" : "Paste your Bluesky post link";
  if (studioLinkPostUrl) studioLinkPostUrl.placeholder = isX ? "https://x.com/yourname/status/..." : "https://bsky.app/profile/yourname.bsky.social/post/...";
  if (openStudioLinkIntent) openStudioLinkIntent.textContent = isX ? "Open X to post ↗" : "Open Bluesky to post ↗";
  const info = providerStatusMap[mode];
  if (info && info.available === false) {
    setBoxLines(studioLinkProviderNotice, [info.reason || `${mode.toUpperCase()} verification is temporarily unavailable.`], "");
    if (startStudioLinkBtn) startStudioLinkBtn.disabled = true;
  } else {
    studioLinkProviderNotice?.classList.add("hidden");
    if (startStudioLinkBtn) startStudioLinkBtn.disabled = false;
  }
}

tabStudioLinkX?.addEventListener("click", () => setStudioLinkTab("x"));
tabStudioLinkBluesky?.addEventListener("click", () => setStudioLinkTab("bluesky"));

if (startStudioLinkBtn && studioLinkBox && studioLinkCompleteBlock) {
  startStudioLinkBtn.addEventListener("click", async () => {
    if (studioLinkSession.busy) return;
    const username = (studioLinkUsername?.value || "").trim();
    if (!username) {
      setBoxLines(studioLinkBox, [`Enter your ${studioLinkSession.provider === "x" ? "X username" : "Bluesky handle"} first.`], "");
      return;
    }
    resetStudioLinkState(false);
    const attempt = studioLinkSession.attemptId;
    studioLinkSession.busy = true;
    startStudioLinkBtn.disabled = true;
    const controller = new AbortController();
    studioLinkSession.controller = controller;
    setBoxLines(studioLinkBox, ["Generating single-use verification post for your account…"], "info");
    try {
      const resp = await fetch("/v1/studio/social/start", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-ProofCam-Studio": "1" },
        body: JSON.stringify({ provider: studioLinkSession.provider, username }),
        signal: controller.signal,
      });
      if (attempt !== studioLinkSession.attemptId) return;
      const data = await readProofCamResponse(resp, "Could not start account verification.");
      studioLinkSession.challengeId = data.link_challenge_id;
      studioLinkSession.postText = data.post_text;
      if (openStudioLinkIntent && typeof data.post_intent_url === "string" && data.post_intent_url.startsWith("https://")) {
        openStudioLinkIntent.href = data.post_intent_url;
      }
      if (copyStudioLinkPostBtn) copyStudioLinkPostBtn.textContent = "Copy post";
      setBoxLines(
        studioLinkBox,
        [
          { kicker: "PUBLIC VERIFICATION POST" },
          `Publish this exact standalone post from @${data.username} (valid ${Math.round((data.expires_in_seconds || 600) / 60)} min):`,
          { codeBlock: data.post_text },
          "Then paste the link to your published post below.",
        ],
        "info"
      );
      studioLinkCompleteBlock.classList.remove("hidden");
    } catch (err) {
      if (attempt !== studioLinkSession.attemptId || err?.name === "AbortError") return;
      setBoxLines(studioLinkBox, [err instanceof Error ? err.message : "Could not start account verification."], "");
    } finally {
      if (attempt === studioLinkSession.attemptId) {
        studioLinkSession.busy = false;
        if (studioLinkSession.controller === controller) studioLinkSession.controller = null;
        startStudioLinkBtn.disabled = false;
      }
    }
  });

  copyStudioLinkPostBtn?.addEventListener("click", async () => {
    if (!studioLinkSession.postText) return;
    try {
      await navigator.clipboard.writeText(studioLinkSession.postText);
      copyStudioLinkPostBtn.textContent = "✓ Post copied!";
    } catch {
      copyStudioLinkPostBtn.textContent = "Clipboard unavailable";
    }
  });

  cancelStudioLinkBtn?.addEventListener("click", async () => {
    const cid = studioLinkSession.challengeId;
    resetStudioLinkState(false);
    if (cid) {
      try {
        await fetch("/v1/studio/social/cancel", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json", "X-ProofCam-Studio": "1" },
          body: JSON.stringify({ link_challenge_id: cid }),
        });
      } catch {}
    }
    setBoxLines(studioLinkBox, ["Verification cancelled."], "info");
  });

  completeStudioLinkBtn?.addEventListener("click", async () => {
    if (!studioLinkSession.challengeId || studioLinkSession.busy) return;
    const postUrl = (studioLinkPostUrl?.value || "").trim();
    if (!postUrl) {
      setBoxLines(studioLinkCompleteError || studioLinkBox, ["Paste the full https:// link to your published post first."], "");
      return;
    }
    const attempt = studioLinkSession.attemptId;
    const cid = studioLinkSession.challengeId;
    studioLinkSession.busy = true;
    completeStudioLinkBtn.disabled = true;
    const controller = new AbortController();
    studioLinkSession.controller = controller;
    setBoxLines(studioLinkCompleteError || studioLinkBox, ["Confirming your post via official API…"], "info");
    try {
      const resp = await fetch("/v1/studio/social/complete", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-ProofCam-Studio": "1" },
        body: JSON.stringify({ link_challenge_id: cid, post_url: postUrl }),
        signal: controller.signal,
      });
      if (attempt !== studioLinkSession.attemptId) return;
      const data = await readProofCamResponse(resp, "Could not confirm your verification post.");
      if (!data.linked || !data.verified_username) {
        throw new Error("Verification response was incomplete. Please try again.");
      }
      studioLinkSession.challengeId = null;
      studioLinkSession.postText = null;
      studioLinkCompleteBlock.classList.add("hidden");
      studioLinkCompleteError?.classList.add("hidden");
      if (studioLinkPostUrl) studioLinkPostUrl.value = "";
      const provName = data.provider === "x" ? "X" : "Bluesky";
      setBoxLines(
        studioLinkBox,
        [`✓ ${provName} account @${data.verified_username} confirmed and linked to ${data.verified_handle}!`],
        "success"
      );
      await checkExistingSession();
    } catch (err) {
      if (attempt !== studioLinkSession.attemptId || err?.name === "AbortError") return;
      setBoxLines(studioLinkCompleteError || studioLinkBox, [err instanceof Error ? err.message : "Could not confirm post yet."], "");
    } finally {
      if (attempt === studioLinkSession.attemptId) {
        studioLinkSession.busy = false;
        if (studioLinkSession.controller === controller) studioLinkSession.controller = null;
        completeStudioLinkBtn.disabled = false;
      }
    }
  });
}

const SOCIAL_PROVIDER_LABELS = Object.freeze({ x: "X", bluesky: "Bluesky" });

function formatSocialProvider(provider) {
  const key = String(provider || "").toLowerCase();
  return SOCIAL_PROVIDER_LABELS[key] || (key ? key.toUpperCase() : "Social");
}

function renderProfileVisibility({ public_profile_enabled, public_profile_path, verified_handle }) {
  const enabled = public_profile_enabled === true;
  const effectiveHandle = verified_handle || creatorCardState.handle || "";
  const path = public_profile_path || `/@${String(effectiveHandle).replace(/^@+/, "")}`;
  if (studioProfilePathLabel) studioProfilePathLabel.textContent = `${location.host}${path}`;
  if (studioPublicToggle) studioPublicToggle.checked = enabled;
  if (openPublicProfileLink) {
    openPublicProfileLink.href = path;
    openPublicProfileLink.classList.toggle("hidden", !enabled);
  }
  if (copyPublicProfileLinkBtn) {
    copyPublicProfileLinkBtn.dataset.profileUrl = `${location.origin}${path}`;
    copyPublicProfileLinkBtn.textContent = "Copy profile link";
    copyPublicProfileLinkBtn.classList.toggle("hidden", !enabled);
  }
  activeCreatorPublicUrl = enabled ? buildCanonicalProfileUrl(effectiveHandle, location.origin) : null;
  if (studioPreviewStatusPill) {
    studioPreviewStatusPill.textContent = enabled ? "LIVE PUBLIC PROFILE" : "PRIVATE PREVIEW · NOT PUBLIC";
    studioPreviewStatusPill.classList.toggle("live", enabled);
  }
  if (studioPreviewUrlHint) studioPreviewUrlHint.textContent = `${location.host}${path}`;
  if (verified_handle && verified_handle !== creatorCardState.handle) {
    studioSessionGeneration += 1;
    creatorCardState.handle = verified_handle;
  } else if (verified_handle) {
    creatorCardState.handle = verified_handle;
  }
  if (creatorCardState.published === true && !enabled) {
    studioSessionGeneration += 1;
  }
  creatorCardState.published = enabled;
  refreshCreatorCardPreview();
  syncBadgeEmbedState();
}

function clearPrivateAccountDom() {
  clearCreatorCardArtwork();
  if (studioHandleHeading) studioHandleHeading.textContent = "";
  if (studioDisplaySub) studioDisplaySub.textContent = "";
  studioHeaderVerifiedBadges?.replaceChildren();
  if (studioProfilePathLabel) studioProfilePathLabel.textContent = "";
  if (studioRecoverySummary) studioRecoverySummary.textContent = "";
  if (studioPreviewHandle) studioPreviewHandle.textContent = "@creator";
  if (studioPreviewDisplayName) studioPreviewDisplayName.textContent = "";
  if (studioPreviewUrlHint) studioPreviewUrlHint.textContent = "proofcam.me/@handle";
  if (studioPreviewStatusPill) {
    studioPreviewStatusPill.textContent = "PRIVATE PREVIEW";
    studioPreviewStatusPill.classList.remove("live");
  }
  studioPreviewBadges?.replaceChildren();
  activeCreatorPublicUrl = null;
  badgeCopyFeedback?.classList.add("hidden");
  syncBadgeEmbedState();
  studioDevicesList?.replaceChildren();
  studioEventsList?.replaceChildren();
  studioLinkedAccountsList?.replaceChildren();
  resetStudioLinkState(true);
  studioVisibilityFeedback?.classList.add("hidden");
  studioLogoutFeedback?.classList.add("hidden");
}

function formatMmSs(totalSec) {
  const s = Math.max(0, Math.floor(Number(totalSec) || 0));
  const m = Math.floor(s / 60);
  const rem = String(s % 60).padStart(2, "0");
  return `${m}:${rem}`;
}

function renderPendingStatus() {
  if (studioState !== StudioState.PENDING || !activePairingCode || !activePhrase) return;
  const remainingSec = Math.max(0, Math.ceil((activeDeadlineMs - Date.now()) / 1000));
  if (remainingSec <= 0) {
    stopStudioPolling(StudioState.EXPIRED);
    studioPairingActions?.classList.add("hidden");
    setBoxLines(studioLoginBox, ["Sign-in session expired. Click 'Sign in with ProofCam' to start a fresh one."], "");
    return;
  }
  if (!studioLoginBox) return;
  // Preserve open/closed state of full pairing code disclosure across 1s countdown ticks using an opaque generation ID!
  const existingCountdown = studioLoginBox.querySelector("[data-pairing-countdown='1']");
  if (existingCountdown && studioLoginBox.dataset.pairingRenderGen === String(pairingRenderGen)) {
    existingCountdown.textContent = `Expires in ${formatMmSs(remainingSec)}`;
    return;
  }
  studioLoginBox.className = "link-feedback success";
  studioLoginBox.dataset.pairingRenderGen = String(pairingRenderGen);
  const frag = document.createDocumentFragment();

  const kicker = document.createElement("div");
  kicker.className = "studio-pairing-kicker";
  kicker.textContent = "APPROVE THIS BROWSER";

  const sub = document.createElement("div");
  sub.textContent = "Match these words on your iPhone:";

  const phrase = document.createElement("div");
  phrase.className = "studio-phrase-pill";
  phrase.textContent = activePhrase.toUpperCase().replace(/\s+/g, "  ·  ");

  const meta = document.createElement("div");
  meta.className = "studio-expiry-row";
  const countdown = document.createElement("span");
  countdown.dataset.pairingCountdown = "1";
  countdown.textContent = `Expires in ${formatMmSs(remainingSec)}`;
  const hint = document.createElement("span");
  hint.textContent = "Waiting for Face ID approval on iPhone…";
  meta.append(countdown, hint);

  const det = document.createElement("details");
  det.className = "studio-code-disclosure";
  const sum = document.createElement("summary");
  sum.textContent = "Show full pairing code ▾";
  const codeBlock = document.createElement("div");
  codeBlock.className = "studio-code-block";
  codeBlock.textContent = activePairingCode;
  det.append(sum, codeBlock);

  const qrCanvas = renderLocalQrCanvas(activePairingCode, 176);
  const compactMobile = isCompactMobileDevice();
  if (openProofCamSignInBtn) {
    const deepLink = buildSafeStudioSignInDeepLink(activePairingCode);
    if (deepLink) {
      openProofCamSignInBtn.href = deepLink;
      openProofCamSignInBtn.classList.remove("hidden");
    } else {
      openProofCamSignInBtn.href = "proofcam://open";
      openProofCamSignInBtn.classList.add("hidden");
    }
  }
  if (qrCanvas) {
    if (compactMobile) {
      const qrDet = document.createElement("details");
      qrDet.className = "studio-mobile-qr-details";
      const qrSum = document.createElement("summary");
      qrSum.textContent = "Signing in on another device? Show QR code ▾";
      qrDet.append(qrSum, qrCanvas);
      frag.append(kicker, sub, phrase, meta, det, qrDet);
    } else {
      frag.append(kicker, sub, phrase, qrCanvas, meta, det);
    }
  } else {
    frag.append(kicker, sub, phrase, meta, det);
  }
  studioLoginBox.replaceChildren(frag);
  studioLoginBox.classList.remove("hidden");
}

function renderAuthenticatedDashboard(me) {
  stopStudioPolling(StudioState.AUTHENTICATED);
  clearTransientStudioCredentials();
  studioUnauthedSection?.classList.add("hidden");
  studioAuthedSection?.classList.remove("hidden");
  studioLogoutFeedback?.classList.add("hidden");

  if (studioHandleHeading) studioHandleHeading.textContent = me.verified_handle || "@handle";
  if (studioDisplaySub) {
    const linksText = Array.isArray(me.official_links) && me.official_links.length ? ` · ${me.official_links.join(" · ")}` : "";
    studioDisplaySub.textContent = `${me.display_name || ""}${linksText}`;
  }
  if (studioHeaderVerifiedBadges) {
    const hFrag = document.createDocumentFragment();
    const accts = Array.isArray(me.social_accounts) ? me.social_accounts : [];
    for (const a of accts) {
      if (!a || a.status !== "confirmed" || !a.username) continue;
      const prov = String(a.provider || "").toLowerCase();
      const cleanU = String(a.username).replace(/^@+/, "");
      const chip = document.createElement("span");
      chip.className = `verified-social-badge ${prov === "x" ? "is-x" : (prov === "bluesky" ? "is-bluesky" : "is-domain")}`;
      const iconLabel = prov === "x" ? "𝕏" : formatSocialProvider(prov);
      chip.textContent = `✓ ${iconLabel} · @${cleanU}`;
      hFrag.append(chip);
    }
    studioHeaderVerifiedBadges.replaceChildren(hFrag);
  }
  renderProfileVisibility({
    public_profile_enabled: me.public_profile_enabled,
    public_profile_path: me.public_profile_path,
    verified_handle: me.verified_handle,
  });
  if (studioPreviewHandle) studioPreviewHandle.textContent = me.verified_handle || "@creator";
  if (studioPreviewDisplayName) studioPreviewDisplayName.textContent = me.display_name || "ProofCam Creator";
  if (studioPreviewBadges) {
    const pFrag = document.createDocumentFragment();
    for (const a of (Array.isArray(me.social_accounts) ? me.social_accounts : [])) {
      const chip = document.createElement("span");
      chip.className = "assurance-pill verified";
      chip.textContent = `✓ ${formatSocialProvider(a.provider)} · @${a.username}`;
      pFrag.append(chip);
    }
    for (const rawUrl of (Array.isArray(me.official_links) ? me.official_links : []).slice(0, 2)) {
      const chip = document.createElement("span");
      chip.className = "assurance-pill supplied";
      try {
        chip.textContent = `${new URL(rawUrl).hostname} ↗`;
      } catch {
        chip.textContent = "Official link ↗";
      }
      pFrag.append(chip);
    }
    studioPreviewBadges.replaceChildren(pFrag);
  }
  if (studioRecoverySummary) {
    studioRecoverySummary.textContent = `Offline Recovery Kits active: ${me.active_recovery_key_count ?? 0}`;
  }
  if (studioDevicesList) {
    const frag = document.createDocumentFragment();
    for (const d of (me.devices || [])) {
      const row = document.createElement("div");
      row.className = "profile-link-row";
      const label = document.createElement("span");
      label.textContent = `${d.device_label || "iPhone"}${d.is_approving_device ? " (Signed this browser)" : ""} · ${String(d.device_key_id_hex || "").slice(0, 10)}…`;
      const pill = document.createElement("span");
      pill.className = d.status === "active" ? "assurance-pill verified" : "assurance-pill supplied";
      pill.textContent = String(d.status || "unknown").toUpperCase();
      row.append(label, pill);
      frag.append(row);
    }
    studioDevicesList.replaceChildren(frag);
  }
  if (studioEventsList) {
    const frag = document.createDocumentFragment();
    for (const ev of (me.recent_security_events || [])) {
      const item = document.createElement("div");
      item.className = "creator-hint";
      item.textContent = `${ev.created_at} — ${ev.event_type}`;
      frag.append(item);
    }
    studioEventsList.replaceChildren(frag);
  }
  if (studioLinkedAccountsList) {
    const frag = document.createDocumentFragment();
    const accts = Array.isArray(me.social_accounts) ? me.social_accounts : [];
    if (accts.length === 0) {
      const empty = document.createElement("div");
      empty.className = "creator-hint";
      empty.textContent = "No social accounts confirmed yet. Connect X or Bluesky below.";
      frag.append(empty);
    } else {
      for (const a of accts) {
        const row = document.createElement("div");
        row.className = "profile-link-row";
        const link = document.createElement("a");
        link.className = "profile-link-anchor";
        const safeUrl = typeof a.url === "string" && a.url.startsWith("https://") ? a.url : "#";
        link.href = safeUrl;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        const pLabel = a.provider === "x" ? "X" : "Bluesky";
        link.textContent = `${pLabel}: @${String(a.username || "").replace(/^@+/, "")} ↗`;
        const pill = document.createElement("span");
        pill.className = a.status === "confirmed" ? "assurance-pill verified" : "assurance-pill supplied";
        const dStr = typeof a.verified_at === "string" ? a.verified_at.slice(0, 10) : "";
        pill.textContent = a.status === "confirmed" ? `✓ Confirmed ${dStr}` : "Recheck due";
        row.append(link, pill);
        frag.append(row);
      }
    }
    studioLinkedAccountsList.replaceChildren(frag);
  }
  setStudioLinkTab(studioLinkSession.provider);
}

async function checkExistingSession() {
  const checkGen = ++studioSessionGeneration;
  try {
    const resp = await fetch("/v1/studio/me", { method: "GET", credentials: "same-origin" });
    if (checkGen !== studioSessionGeneration) return false;
    if (resp.ok) {
      const me = await resp.json();
      if (checkGen !== studioSessionGeneration) return false;
      if (me && me.authenticated === true) {
        renderAuthenticatedDashboard(me);
        return true;
      }
    }
  } catch {
    if (checkGen !== studioSessionGeneration) return false;
  }
  clearPrivateAccountDom();
  studioAuthedSection?.classList.add("hidden");
  studioUnauthedSection?.classList.remove("hidden");
  return false;
}

if (saveVisibilityBtn) {
  saveVisibilityBtn.addEventListener("click", async () => {
    if (isSavingVisibility) return;
    isSavingVisibility = true;
    saveVisibilityBtn.disabled = true;
    const snapSessionGen = studioSessionGeneration;
    syncCreatorCardActionButtons();
    setBoxLines(studioVisibilityFeedback, ["Updating public profile visibility…"], "info");
    try {
      const resp = await fetch("/v1/studio/profile-visibility", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-ProofCam-Studio": "1" },
        body: JSON.stringify({
          public_profile_enabled: studioPublicToggle?.checked === true,
          public_profile_indexable: false,
        }),
      });
      const data = await readProofCamResponse(resp, "Could not update profile visibility.");
      if (snapSessionGen !== studioSessionGeneration) return;
      renderProfileVisibility({
        public_profile_enabled: data.public_profile_enabled === true,
        public_profile_path: data.public_profile_path,
      });
      setBoxLines(
        studioVisibilityFeedback,
        [data.public_profile_enabled === true ? `✓ Public profile is live at ${data.public_profile_path} (noindex)` : "✓ Public profile disabled (returns 404)."],
        "success"
      );
    } catch (err) {
      if (snapSessionGen === studioSessionGeneration) {
        setBoxLines(studioVisibilityFeedback, [err instanceof Error ? err.message : "Could not save visibility."], "");
      }
    } finally {
      isSavingVisibility = false;
      saveVisibilityBtn.disabled = false;
      syncCreatorCardActionButtons();
    }
  });
}

if (copyPublicProfileLinkBtn) {
  copyPublicProfileLinkBtn.addEventListener("click", async () => {
    const url = copyPublicProfileLinkBtn.dataset.profileUrl;
    if (!url) return;
    try {
      await navigator.clipboard.writeText(url);
      copyPublicProfileLinkBtn.textContent = "✓ Profile link copied!";
    } catch {
      copyPublicProfileLinkBtn.textContent = "Clipboard unavailable";
    }
  });
}

if (studioLogoutBtn) {
  studioLogoutBtn.addEventListener("click", async () => {
    studioLogoutBtn.disabled = true;
    try {
      const resp = await fetch("/v1/studio/logout", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-ProofCam-Studio": "1" },
        body: JSON.stringify({}),
      });
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      ++loginAttemptId;
      ++studioSessionGeneration;
      stopStudioPolling(StudioState.IDLE);
      clearPrivateAccountDom();
      clearTransientStudioCredentials();
      studioAuthedSection?.classList.add("hidden");
      studioUnauthedSection?.classList.remove("hidden");
    } catch {
      setBoxLines(
        studioLogoutFeedback,
        ["Sign-out could not be confirmed with the server. Check your connection and try signing out again."],
        ""
      );
    } finally {
      studioLogoutBtn.disabled = false;
    }
  });
}

if (copyPairingCodeBtn) {
  copyPairingCodeBtn.addEventListener("click", async () => {
    if (!activePairingCode) return;
    try {
      await navigator.clipboard.writeText(activePairingCode);
      copyPairingCodeBtn.textContent = "✓ Pairing code copied!";
    } catch {
      copyPairingCodeBtn.textContent = "Clipboard unavailable";
    }
  });
}

if (cancelStudioLoginBtn) {
  cancelStudioLoginBtn.addEventListener("click", () => {
    ++loginAttemptId;
    stopStudioPolling(StudioState.CANCELLED);
    studioPairingActions?.classList.add("hidden");
    setBoxLines(studioLoginBox, ["Sign-in attempt cancelled."], "info");
  });
}

if (startStudioLoginBtn && studioLoginBox) {
  startStudioLoginBtn.addEventListener("click", async () => {
    const attempt = ++loginAttemptId;
    stopStudioPolling(StudioState.STARTING);
    studioPairingActions?.classList.add("hidden");
    setBoxLines(studioLoginBox, ["Starting short-lived cryptographic sign-in session…"], "info");

    const controller = new AbortController();
    activeAbortController = controller;
    try {
      const resp = await fetch("/v1/studio/login/start", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-ProofCam-Studio": "1" },
        body: JSON.stringify({}),
        signal: controller.signal,
      });
      if (attempt !== loginAttemptId) return;
      const data = await readProofCamResponse(resp, "Could not start sign-in session.");
      if (attempt !== loginAttemptId) return;

      studioState = StudioState.PENDING;
      activePairingCode = data.pairing_code;
      activePhrase = data.confirmation_phrase;
      activeDeadlineMs = Date.now() + Number(data.expires_in_seconds || 180) * 1000;
      pairingRenderGen += 1;
      if (copyPairingCodeBtn) copyPairingCodeBtn.textContent = "Copy pairing code";
      studioPairingActions?.classList.remove("hidden");
      if (studioLoginBox) delete studioLoginBox.dataset.pairingRenderGen;
      renderPendingStatus();
      activeCountdownTimer = setInterval(renderPendingStatus, 1000);

      let consecutiveNetworkErrors = 0;
      let pollInFlight = false;
      const pollOnce = async () => {
        if (pollInFlight) return;
        if (attempt !== loginAttemptId || studioState !== StudioState.PENDING) return;
        if (Date.now() >= activeDeadlineMs) {
          stopStudioPolling(StudioState.EXPIRED);
          studioPairingActions?.classList.add("hidden");
          setBoxLines(studioLoginBox, ["Sign-in session expired. Click 'Sign in with ProofCam' to start a fresh one."], "");
          return;
        }
        pollInFlight = true;
        const pollCtrl = new AbortController();
        activeAbortController = pollCtrl;
        try {
          const pr = await fetch("/v1/studio/login/poll", {
            method: "POST",
            credentials: "same-origin",
            headers: { "Content-Type": "application/json", "X-ProofCam-Studio": "1" },
            body: JSON.stringify({
              login_id: data.login_id,
              browser_poll_token: data.browser_poll_token,
            }),
            signal: pollCtrl.signal,
          });
          if (attempt !== loginAttemptId) return;

          // Terminal HTTP responses stop polling immediately!
          if (pr.status === 410) {
            stopStudioPolling(StudioState.EXPIRED);
            studioPairingActions?.classList.add("hidden");
            setBoxLines(studioLoginBox, ["Sign-in session expired. Click 'Sign in with ProofCam' to start a fresh one."], "");
            return;
          }
          if (pr.status === 401 || pr.status === 403) {
            stopStudioPolling(StudioState.FAILED);
            studioPairingActions?.classList.add("hidden");
            setBoxLines(studioLoginBox, ["Sign-in session was rejected. Start a fresh sign-in session."], "");
            return;
          }
          if (pr.status === 409) {
            // Reconcile in case a previous poll succeeded before a network interruption!
            const authed = await checkExistingSession();
            if (!authed) {
              stopStudioPolling(StudioState.FAILED);
              studioPairingActions?.classList.add("hidden");
              setBoxLines(studioLoginBox, ["This sign-in code was already consumed. Start a fresh sign-in session."], "");
            }
            return;
          }
          if (pr.status === 400) {
            stopStudioPolling(StudioState.FAILED);
            studioPairingActions?.classList.add("hidden");
            setBoxLines(studioLoginBox, ["Sign-in session was invalid. Click 'Sign in with ProofCam' to start a fresh one."], "");
            return;
          }
          if (pr.status === 429) {
            stopStudioPolling(StudioState.FAILED);
            studioPairingActions?.classList.add("hidden");
            setBoxLines(studioLoginBox, ["Too many requests — wait a moment and click 'Sign in with ProofCam' again."], "");
            return;
          }
          if (pr.status >= 500) {
            consecutiveNetworkErrors += 1;
            if (consecutiveNetworkErrors >= 5) {
              stopStudioPolling(StudioState.FAILED);
              studioPairingActions?.classList.add("hidden");
              setBoxLines(studioLoginBox, ["The sign-in service is temporarily unavailable. Click 'Sign in with ProofCam' to retry."], "");
              return;
            }
          } else if (pr.ok) {
            consecutiveNetworkErrors = 0;
            const pd = await pr.json();
            if (pd.status === "authenticated") {
              await checkExistingSession();
              return;
            }
          }
        } catch (err) {
          if (attempt !== loginAttemptId || err?.name === "AbortError") return;
          consecutiveNetworkErrors += 1;
          if (consecutiveNetworkErrors >= 5) {
            stopStudioPolling(StudioState.FAILED);
            studioPairingActions?.classList.add("hidden");
            setBoxLines(studioLoginBox, ["Connection lost while waiting for approval. Click 'Sign in with ProofCam' to retry."], "");
            return;
          }
        } finally {
          pollInFlight = false;
        }
        if (attempt === loginAttemptId && studioState === StudioState.PENDING) {
          if (activePollTimer) clearTimeout(activePollTimer);
          activePollTimer = setTimeout(pollOnce, 2000);
        }
      };
      activePollTimer = setTimeout(pollOnce, 2000);
      // H19.5 (Astra Round 48 P0 fix): Register exactly ONE visibilitychange listener per login attempt,
      // removed cleanly in stopStudioPolling(), guarded by pollInFlight so foregrounding fires at most 1 poll!
      const onVis = () => {
        if (attempt !== loginAttemptId || studioState !== StudioState.PENDING) {
          document.removeEventListener("visibilitychange", onVis);
          if (activeVisibilityHandler === onVis) activeVisibilityHandler = null;
          return;
        }
        if (document.visibilityState === "visible" && !pollInFlight) {
          if (activePollTimer) {
            clearTimeout(activePollTimer);
            activePollTimer = null;
          }
          pollOnce();
        }
      };
      activeVisibilityHandler = onVis;
      document.addEventListener("visibilitychange", onVis);
    } catch (err) {
      if (attempt !== loginAttemptId || err?.name === "AbortError") return;
      stopStudioPolling(StudioState.FAILED);
      setBoxLines(
        studioLoginBox,
        [
          `Could not start sign-in session (${err instanceof Error ? err.message : "offline"}).`,
          "Manage your profile, devices, and Offline Recovery Kit anytime directly inside the ProofCam iOS app.",
        ],
        ""
      );
    }
  });
}

let activeOnboardingTab = "x";

function setOnboardingTab(mode) {
  const isDns = mode === "dns";
  const switched = mode !== activeOnboardingTab;
  activeOnboardingTab = mode;
  if (switched) {
    resetSocialSessionState(true, true);
    resetDnsSessionState(true);
  }
  if (!isDns) socialSession.provider = mode;
  tabOnboardX?.classList.toggle("active", mode === "x");
  tabOnboardX?.setAttribute("aria-selected", mode === "x" ? "true" : "false");
  tabOnboardBluesky?.classList.toggle("active", mode === "bluesky");
  tabOnboardBluesky?.setAttribute("aria-selected", mode === "bluesky" ? "true" : "false");
  tabOnboardDns?.classList.toggle("active", isDns);
  tabOnboardDns?.setAttribute("aria-selected", isDns ? "true" : "false");

  socialOnboardPanel?.classList.toggle("hidden", isDns);
  dnsOnboardPanel?.classList.toggle("hidden", !isDns);

  if (!isDns) {
    const isX = mode === "x";
    if (socialUsernameLabel) socialUsernameLabel.textContent = isX ? "Your X username" : "Your Bluesky handle";
    if (socialUsername) socialUsername.placeholder = isX ? "@yourname" : "yourname.bsky.social";
    if (socialPostUrlLabel) socialPostUrlLabel.textContent = isX ? "Paste your X post link" : "Paste your Bluesky post link";
    if (socialPostUrlInput) socialPostUrlInput.placeholder = isX ? "https://x.com/yourname/status/..." : "https://bsky.app/profile/yourname.bsky.social/post/...";
    if (openSocialIntentLink) openSocialIntentLink.textContent = isX ? "Open X to post ↗" : "Open Bluesky to post ↗";

    const info = providerStatusMap[mode];
    if (info && info.available === false) {
      setBoxLines(
        socialProviderNotice,
        [info.reason || `${mode.toUpperCase()} verification is temporarily unavailable. Switch to Bluesky or Website DNS.`],
        ""
      );
      if (startSocialBtn) startSocialBtn.disabled = true;
    } else {
      socialProviderNotice?.classList.add("hidden");
      if (startSocialBtn) startSocialBtn.disabled = false;
    }
  }
}

tabOnboardX?.addEventListener("click", () => setOnboardingTab("x"));
tabOnboardBluesky?.addEventListener("click", () => setOnboardingTab("bluesky"));
tabOnboardDns?.addEventListener("click", () => setOnboardingTab("dns"));

async function loadOnboardingProviders() {
  try {
    const resp = await fetch("/v1/onboarding/providers", { method: "GET", credentials: "omit" });
    if (!resp.ok) return;
    const data = await resp.json();
    if (data && data.providers) {
      providerStatusMap = data.providers;
      if (activeOnboardingTab !== "dns") {
        if (activeOnboardingTab === "x" && providerStatusMap.x?.available === false && providerStatusMap.bluesky?.available) {
          setOnboardingTab("bluesky");
        } else {
          setOnboardingTab(activeOnboardingTab);
        }
      }
      if (studioLinkSession.provider === "x" && providerStatusMap.x?.available === false && providerStatusMap.bluesky?.available) {
        setStudioLinkTab("bluesky");
      } else {
        setStudioLinkTab(studioLinkSession.provider);
      }
    }
  } catch {}
}

function renderEnrollmentInvite({
  box,
  actionsRow,
  copyBtn,
  resumeBtn = null,
  providerLabel,
  verifiedHandle,
  inviteCode,
  expiresInSeconds,
  isStillValid,
  onClearSecret,
  setTimer,
}) {
  const myRenderGen = String(++inviteRenderGen);
  const deadlineMs = Date.now() + Math.max(1, Number(expiresInSeconds || 900)) * 1000;
  setJourneyStep(2);
  if (copyBtn) {
    copyBtn.classList.remove("hidden");
    copyBtn.disabled = false;
    copyBtn.textContent = "Copy my iPhone invite";
  }
  if (resumeBtn) resumeBtn.classList.add("hidden");
  actionsRow?.classList.remove("hidden");
  if (box) delete box.dataset.inviteRenderGen;

  const renderTick = () => {
    if (!isStillValid()) {
      setTimer(null);
      return;
    }
    const rem = Math.max(0, Math.ceil((deadlineMs - Date.now()) / 1000));
    if (rem <= 0) {
      setTimer(null);
      onClearSecret();
      if (box) delete box.dataset.inviteRenderGen;
      if (copyBtn) {
        copyBtn.disabled = true;
        copyBtn.classList.add("hidden");
      }
      if (resumeBtn) {
        resumeBtn.classList.remove("hidden");
        resumeBtn.disabled = false;
      }
      setBoxLines(
        box,
        [
          { kicker: "INVITE EXPIRED" },
          "Your invite expired.",
          resumeBtn
            ? "Get a fresh invite to finish connecting your iPhone."
            : "Generate a fresh challenge above to get a new private iPhone invite.",
        ],
        ""
      );
      return;
    }
    const existingCd = box?.querySelector("[data-invite-countdown='1']");
    if (existingCd && box?.dataset.inviteRenderGen === myRenderGen) {
      existingCd.textContent = `Invite expires in ${formatMmSs(rem)}`;
      return;
    }
    if (box) box.dataset.inviteRenderGen = myRenderGen;
    setBoxLines(
      box,
      [
        { kicker: "STEP 2 · PRIVATE IPHONE SETUP CODE (KEEP PRIVATE)" },
        `✓ ${providerLabel} confirmed — your handle ${verifiedHandle} is reserved!`,
        "Open ProofCam on your iPhone → Connect this iPhone, then scan this QR code or paste your private single-use setup code. Never share this code publicly.",
        { disclosureSummary: "Show full setup code ▾", disclosureCode: inviteCode },
      ],
      "success"
    );
    if (box) {
      const qrCanvas = renderLocalQrCanvas(inviteCode, 168);
      if (qrCanvas) {
        const disc = box.querySelector("details");
        if (isCompactMobileDevice()) {
          const qrDet = document.createElement("details");
          qrDet.className = "studio-mobile-qr-details";
          const qrSum = document.createElement("summary");
          qrSum.textContent = "Connecting another iPhone? Show QR code ▾";
          qrDet.append(qrSum, qrCanvas);
          box.append(qrDet);
        } else if (disc) {
          box.insertBefore(qrCanvas, disc);
        } else {
          box.append(qrCanvas);
        }
      }
      const cd = document.createElement("div");
      cd.className = "studio-expiry-row";
      const span = document.createElement("span");
      span.dataset.inviteCountdown = "1";
      span.textContent = `Invite expires in ${formatMmSs(rem)}`;
      cd.append(span);
      box.append(cd);
    }
  };

  renderTick();
  const handle = setInterval(renderTick, 1000);
  setTimer(handle);
}

socialSignInAfterEnrollBtn?.addEventListener("click", () => {
  setStudioPathTab("returning");
  startStudioLoginBtn?.focus();
});

dnsSignInAfterEnrollBtn?.addEventListener("click", () => {
  setStudioPathTab("returning");
  startStudioLoginBtn?.focus();
});

async function submitSocialCompletion(cid, postUrl, isResume = false) {
  if (!cid || !postUrl || socialSession.busy) return;
  const attempt = socialSession.attemptId;
  socialSession.busy = true;
  if (completeSocialBtn) completeSocialBtn.disabled = true;
  if (resumeSocialInviteBtn) resumeSocialInviteBtn.disabled = true;
  const controller = new AbortController();
  socialSession.controller = controller;
  setBoxLines(
    socialCompleteError || socialChallengeBox,
    [isResume ? "Requesting a fresh private setup code for your confirmed account…" : "Checking your published post via official API…"],
    "info"
  );
  try {
    const resp = await fetch("/v1/onboarding/social/complete", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-ProofCam-Studio": "1" },
      body: JSON.stringify({
        onboarding_challenge_id: cid,
        post_url: postUrl,
      }),
      signal: controller.signal,
    });
    if (attempt !== socialSession.attemptId) return;
    let data;
    try {
      data = await readProofCamResponse(resp, "Could not confirm verification post.");
    } catch (readErr) {
      if (readErr?.status === 403 && readErr?.code === "onboarding_session_mismatch") {
        throw new Error("Another browser tab started a newer verification session. Click 'Get my verification post →' to restart here.");
      }
      throw readErr;
    }
    socialSession.challengeId = null;
    socialSession.postText = null;
    socialCompleteBlock?.classList.add("hidden");
    socialCompleteError?.classList.add("hidden");
    if (data.status === "already_enrolled") {
      socialSession.inviteCode = null;
      socialSession.resumableChallengeId = null;
      socialSession.resumablePostUrl = null;
      if (copySocialInviteBtn) {
        copySocialInviteBtn.disabled = true;
        copySocialInviteBtn.classList.add("hidden");
      }
      resumeSocialInviteBtn?.classList.add("hidden");
      socialInviteActions?.classList.remove("hidden");
      setJourneyStep(3);
      setBoxLines(
        socialChallengeBox,
        [
          { kicker: "STEP 3 · READY" },
          `✓ ${data.verified_handle} is already enrolled on your iPhone! Tap below to sign in to Creator Studio.`,
        ],
        "success"
      );
      return;
    }
    socialSession.inviteCode = data.invite_code;
    socialSession.resumableChallengeId = cid;
    socialSession.resumablePostUrl = postUrl;
    const provLabel = data.provider === "x" ? "X account" : "Bluesky account";
    renderEnrollmentInvite({
      box: socialChallengeBox,
      actionsRow: socialInviteActions,
      copyBtn: copySocialInviteBtn,
      resumeBtn: resumeSocialInviteBtn,
      providerLabel: provLabel,
      verifiedHandle: data.verified_handle,
      inviteCode: data.invite_code,
      expiresInSeconds: data.expires_in_seconds || 900,
      isStillValid: () => attempt === socialSession.attemptId,
      onClearSecret: () => {
        if (attempt === socialSession.attemptId) socialSession.inviteCode = null;
      },
      setTimer: (t) => {
        if (socialSession.inviteCountdownTimer) clearInterval(socialSession.inviteCountdownTimer);
        socialSession.inviteCountdownTimer = t;
      },
    });
  } catch (err) {
    if (attempt !== socialSession.attemptId || err?.name === "AbortError") return;
    const msg = err instanceof Error ? err.message : "Could not confirm verification post yet. Make sure the post is public and try again.";
    setBoxLines(socialCompleteError || socialChallengeBox, [msg], "");
  } finally {
    if (attempt === socialSession.attemptId) {
      socialSession.busy = false;
      if (socialSession.controller === controller) socialSession.controller = null;
      if (completeSocialBtn) completeSocialBtn.disabled = false;
      if (resumeSocialInviteBtn) resumeSocialInviteBtn.disabled = false;
    }
  }
}

let handleCheckTimer = null;
let handleCheckGen = 0;

function deriveDefaultHandleFromInput() {
  const raw = (socialUsername?.value || "").trim().replace(/^@+/, "");
  if (!raw) return "";
  if (socialSession.provider === "bluesky" && raw.toLowerCase().endsWith(".bsky.social")) {
    return "@" + raw.slice(0, -".bsky.social".length);
  }
  return "@" + raw;
}

async function runLiveHandleCheck(rawHandle) {
  if (!socialHandleStatus || !socialHandleSuggestions) return;
  const target = (rawHandle || "").trim();
  if (!target || target.replace(/^@+/, "").length < 2) {
    socialHandleStatus.classList.add("hidden");
    socialHandleSuggestions.classList.add("hidden");
    socialHandleSuggestions.replaceChildren();
    return;
  }
  const gen = ++handleCheckGen;
  try {
    const resp = await fetch(
      `/v1/onboarding/handle-check?handle=${encodeURIComponent(target)}&provider=${encodeURIComponent(socialSession.provider)}`,
      { method: "GET", credentials: "omit" }
    );
    if (!resp.ok || gen !== handleCheckGen) return;
    const info = await resp.json();
    if (gen !== handleCheckGen) return;
    if (info.available) {
      setBoxLines(socialHandleStatus, [`✓ ${info.handle} is available on ProofCam.`], "success");
      socialHandleSuggestions.classList.add("hidden");
      socialHandleSuggestions.replaceChildren();
    } else {
      setBoxLines(socialHandleStatus, [info.reason || `${info.handle} is already taken on ProofCam.`], "");
      socialHandleSuggestions.replaceChildren();
      if (Array.isArray(info.suggestions) && info.suggestions.length > 0) {
        for (const cand of info.suggestions) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "action-secondary";
          btn.textContent = `Use ${cand}`;
          btn.addEventListener("click", () => {
            if (socialRequestedHandle) socialRequestedHandle.value = cand;
            runLiveHandleCheck(cand);
          });
          socialHandleSuggestions.append(btn);
        }
        socialHandleSuggestions.classList.remove("hidden");
      } else {
        socialHandleSuggestions.classList.add("hidden");
      }
    }
  } catch {}
}

function scheduleLiveHandleCheck() {
  if (handleCheckTimer) clearTimeout(handleCheckTimer);
  const effective = (socialRequestedHandle?.value || "").trim() || deriveDefaultHandleFromInput();
  handleCheckTimer = setTimeout(() => runLiveHandleCheck(effective), 350);
}

socialUsername?.addEventListener("input", () => {
  if (!(socialRequestedHandle?.value || "").trim()) scheduleLiveHandleCheck();
});
socialRequestedHandle?.addEventListener("input", scheduleLiveHandleCheck);

if (startSocialBtn && socialChallengeBox && socialCompleteBlock) {
  startSocialBtn.addEventListener("click", async () => {
    if (socialSession.busy) return;
    const username = (socialUsername?.value || "").trim();
    const requestedHandle = (socialRequestedHandle?.value || "").trim();
    const displayName = (socialDisplayName?.value || "").trim();
    if (!username) {
      setBoxLines(socialChallengeBox, [`Enter your ${socialSession.provider === "x" ? "X username" : "Bluesky handle"} first.`], "");
      return;
    }
    resetSocialSessionState(false, true);
    socialCompleteError?.classList.add("hidden");
    const attempt = socialSession.attemptId;
    socialSession.busy = true;
    startSocialBtn.disabled = true;
    const controller = new AbortController();
    socialSession.controller = controller;
    setBoxLines(socialChallengeBox, ["Generating single-use cryptographic verification post…"], "info");
    try {
      const resp = await fetch("/v1/onboarding/social/start", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-ProofCam-Studio": "1" },
        body: JSON.stringify({
          provider: socialSession.provider,
          username,
          requested_handle: requestedHandle,
          display_name: displayName,
        }),
        signal: controller.signal,
      });
      if (attempt !== socialSession.attemptId) return;
      const data = await readProofCamResponse(resp, "Could not start social verification.");
      socialSession.challengeId = data.onboarding_challenge_id;
      socialSession.postText = data.post_text;
      if (openSocialIntentLink && typeof data.post_intent_url === "string" && data.post_intent_url.startsWith("https://")) {
        openSocialIntentLink.href = data.post_intent_url;
      }
      if (copySocialPostBtn) copySocialPostBtn.textContent = "Copy post";
      setBoxLines(
        socialChallengeBox,
        [
          { kicker: "STEP 1 · PUBLIC VERIFICATION POST" },
          `Claiming ProofCam handle ${data.requested_handle} via @${data.username}. Publish this exact standalone post (valid ${Math.round((data.expires_in_seconds || 600) / 60)} min):`,
          { codeBlock: data.post_text },
          "Then paste the link to your published post below.",
        ],
        "info"
      );
      socialInputStepWrap?.classList.add("hidden");
      socialCompleteBlock.classList.remove("hidden");
      socialPostUrlInput?.focus();
    } catch (err) {
      if (attempt !== socialSession.attemptId || err?.name === "AbortError") return;
      setBoxLines(socialChallengeBox, [err instanceof Error ? err.message : "Could not start social verification."], "");
    } finally {
      if (attempt === socialSession.attemptId) {
        socialSession.busy = false;
        if (socialSession.controller === controller) socialSession.controller = null;
        startSocialBtn.disabled = false;
      }
    }
  });

  copySocialPostBtn?.addEventListener("click", async () => {
    if (!socialSession.postText) return;
    try {
      await navigator.clipboard.writeText(socialSession.postText);
      copySocialPostBtn.textContent = "✓ Post copied!";
    } catch {
      copySocialPostBtn.textContent = "Clipboard unavailable";
    }
  });

  cancelSocialBtn?.addEventListener("click", async () => {
    const cid = socialSession.challengeId;
    resetSocialSessionState(false, true);
    if (cid) {
      try {
        await fetch("/v1/onboarding/social/cancel", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json", "X-ProofCam-Studio": "1" },
          body: JSON.stringify({ onboarding_challenge_id: cid }),
        });
      } catch {}
    }
    setBoxLines(socialChallengeBox, ["Verification cancelled."], "info");
  });

  completeSocialBtn?.addEventListener("click", async () => {
    if (!socialSession.challengeId || socialSession.busy) return;
    const postUrl = (socialPostUrlInput?.value || "").trim();
    if (!postUrl) {
      setBoxLines(socialCompleteError || socialChallengeBox, ["Paste the full https:// link to your published verification post first."], "");
      return;
    }
    await submitSocialCompletion(socialSession.challengeId, postUrl, false);
  });

  resumeSocialInviteBtn?.addEventListener("click", async () => {
    if (!socialSession.resumableChallengeId || !socialSession.resumablePostUrl || socialSession.busy) return;
    await submitSocialCompletion(socialSession.resumableChallengeId, socialSession.resumablePostUrl, true);
  });

  copySocialInviteBtn?.addEventListener("click", async () => {
    if (!socialSession.inviteCode || copySocialInviteBtn.disabled) return;
    try {
      await navigator.clipboard.writeText(socialSession.inviteCode);
      copySocialInviteBtn.textContent = "✓ Invite copied!";
    } catch {
      copySocialInviteBtn.textContent = "Clipboard unavailable";
    }
  });
}

if (startDnsBtn && dnsChallengeBox && completeDnsBtn) {
  startDnsBtn.addEventListener("click", async () => {
    if (dnsSession.busy) return;
    const handle = (dnsHandle?.value || "").trim();
    const display = (dnsDisplayName?.value || "").trim();
    const domain = (dnsDomain?.value || "").trim();
    if (!handle || !display || !domain) {
      setBoxLines(dnsChallengeBox, ["Enter a handle (@...), display name, and domain you control."], "");
      return;
    }
    resetDnsSessionState(false);
    const attempt = dnsSession.attemptId;
    dnsSession.busy = true;
    startDnsBtn.disabled = true;
    const controller = new AbortController();
    dnsSession.controller = controller;
    setBoxLines(dnsChallengeBox, ["Creating DNS TXT verification challenge…"], "info");
    try {
      const resp = await fetch("/v1/onboarding/dns/start", {
        method: "POST",
        credentials: "omit",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          verified_handle: handle,
          display_name: display,
          domain,
        }),
        signal: controller.signal,
      });
      if (attempt !== dnsSession.attemptId) return;
      const data = await readProofCamResponse(resp, "Could not create DNS onboarding challenge.");
      dnsSession.challengeId = data.onboarding_challenge_id;
      setBoxLines(
        dnsChallengeBox,
        [
          { kicker: "STEP 1 · DNS TXT RECORD" },
          "Add this DNS TXT record at your domain registrar:",
          { codeBlock: `Host / Name: ${data.txt_record_name}\nValue: ${data.expected_txt_value}` },
          `Expires in ${Math.round((data.expires_in_seconds || 1800) / 60)} minutes.`,
        ],
        "info"
      );
      completeDnsBtn.classList.remove("hidden");
    } catch (err) {
      if (attempt !== dnsSession.attemptId || err?.name === "AbortError") return;
      setBoxLines(
        dnsChallengeBox,
        [err instanceof Error ? err.message : "Could not create DNS onboarding challenge."],
        ""
      );
    } finally {
      if (attempt === dnsSession.attemptId) {
        dnsSession.busy = false;
        if (dnsSession.controller === controller) dnsSession.controller = null;
        startDnsBtn.disabled = false;
      }
    }
  });

  completeDnsBtn.addEventListener("click", async () => {
    if (!dnsSession.challengeId || dnsSession.busy) return;
    const attempt = dnsSession.attemptId;
    const cid = dnsSession.challengeId;
    dnsSession.busy = true;
    completeDnsBtn.disabled = true;
    const controller = new AbortController();
    dnsSession.controller = controller;
    setBoxLines(dnsCompleteError || dnsChallengeBox, ["Checking DNS TXT record…"], "info");
    try {
      const resp = await fetch("/v1/onboarding/dns/complete", {
        method: "POST",
        credentials: "omit",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ onboarding_challenge_id: cid }),
        signal: controller.signal,
      });
      if (attempt !== dnsSession.attemptId) return;
      const data = await readProofCamResponse(resp, "DNS TXT record not detected yet.");
      dnsSession.challengeId = null;
      completeDnsBtn.classList.add("hidden");
      dnsCompleteError?.classList.add("hidden");
      if (data.status === "already_enrolled") {
        dnsSession.inviteCode = null;
        if (copyDnsInviteBtn) {
          copyDnsInviteBtn.disabled = true;
          copyDnsInviteBtn.classList.add("hidden");
        }
        dnsInviteActions?.classList.remove("hidden");
        setJourneyStep(3);
        setBoxLines(
          dnsChallengeBox,
          [
            { kicker: "STEP 3 · READY" },
            `✓ ${data.verified_handle} is already enrolled on your iPhone! Tap below to sign in to Creator Studio.`,
          ],
          "success"
        );
        return;
      }
      dnsSession.inviteCode = data.invite_code;
      renderEnrollmentInvite({
        box: dnsChallengeBox,
        actionsRow: dnsInviteActions,
        copyBtn: copyDnsInviteBtn,
        providerLabel: "Website DNS",
        verifiedHandle: data.verified_handle,
        inviteCode: data.invite_code,
        expiresInSeconds: data.expires_in_seconds || 3600,
        isStillValid: () => attempt === dnsSession.attemptId,
        onClearSecret: () => {
          if (attempt === dnsSession.attemptId) dnsSession.inviteCode = null;
        },
        setTimer: (t) => {
          if (dnsSession.inviteCountdownTimer) clearInterval(dnsSession.inviteCountdownTimer);
          dnsSession.inviteCountdownTimer = t;
        },
      });
    } catch (err) {
      if (attempt !== dnsSession.attemptId || err?.name === "AbortError") return;
      setBoxLines(
        dnsCompleteError || dnsChallengeBox,
        [err instanceof Error ? err.message : "DNS TXT record not detected yet. Wait a minute for propagation and try again."],
        ""
      );
    } finally {
      if (attempt === dnsSession.attemptId) {
        dnsSession.busy = false;
        if (dnsSession.controller === controller) dnsSession.controller = null;
        completeDnsBtn.disabled = false;
      }
    }
  });

  copyDnsInviteBtn?.addEventListener("click", async () => {
    if (!dnsSession.inviteCode || copyDnsInviteBtn.disabled) return;
    try {
      await navigator.clipboard.writeText(dnsSession.inviteCode);
      copyDnsInviteBtn.textContent = "✓ Invite copied!";
    } catch {
      copyDnsInviteBtn.textContent = "Clipboard unavailable";
    }
  });
}

const BADGE_THEMES = {
  butter: { bg: "#FFD84A", border: "#201C32", text: "#151226", iconBg: "#201C32", iconFg: "#FFD84A", cls: "butter" },
  midnight: { bg: "#14182B", border: "#2E3554", text: "#F8F0DE", iconBg: "#FFD84A", iconFg: "#14182B", cls: "midnight" },
  frosted: { bg: "#FFFAEF", border: "#201C32", text: "#18142B", iconBg: "#FFD84A", iconFg: "#18142B", cls: "frosted" },
};

function buildCreatorBadgeSvg(themeKey = activeBadgeTheme) {
  const th = BADGE_THEMES[themeKey] || BADGE_THEMES.butter;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="296" height="52" viewBox="0 0 296 52" fill="none">
  <rect x="2" y="2" width="292" height="48" rx="24" fill="${th.bg}" stroke="${th.border}" stroke-width="3"/>
  <rect x="14" y="13" width="26" height="26" rx="7" fill="${th.iconBg}"/>
  <circle cx="27" cy="26" r="6" fill="${th.iconFg}"/>
  <text x="50" y="31" fill="${th.text}" font-family="system-ui, -apple-system, BlinkMacSystemFont, sans-serif" font-size="15.5" font-weight="800">Check my work on ProofCam ↗</text>
</svg>\n`;
}

for (const btn of badgeThemeButtons) {
  btn.addEventListener("click", () => {
    const key = btn.dataset.badgeTheme || "butter";
    activeBadgeTheme = BADGE_THEMES[key] ? key : "butter";
    for (const b of badgeThemeButtons) {
      const sel = b === btn;
      b.classList.toggle("active", sel);
      b.setAttribute("aria-selected", sel ? "true" : "false");
    }
    if (badgeLivePreview) {
      badgeLivePreview.className = `creator-badge-preview ${BADGE_THEMES[activeBadgeTheme].cls}`;
    }
  });
}

if (downloadBadgeSvgBtn) {
  downloadBadgeSvgBtn.addEventListener("click", () => {
    const svg = buildCreatorBadgeSvg(activeBadgeTheme);
    const blob = new Blob([svg], { type: "image/svg+xml" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `proofcam-badge-${activeBadgeTheme}.svg`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
}

if (downloadBadgePngBtn) {
  downloadBadgePngBtn.addEventListener("click", () => {
    const th = BADGE_THEMES[activeBadgeTheme] || BADGE_THEMES.butter;
    const scale = 2;
    const w = 296 * scale;
    const h = 52 * scale;
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    ctx.scale(scale, scale);
    ctx.beginPath();
    ctx.roundRect(2, 2, 292, 48, 24);
    ctx.fillStyle = th.bg;
    ctx.fill();
    ctx.lineWidth = 3;
    ctx.strokeStyle = th.border;
    ctx.stroke();

    ctx.beginPath();
    ctx.roundRect(14, 13, 26, 26, 7);
    ctx.fillStyle = th.iconBg;
    ctx.fill();
    ctx.beginPath();
    ctx.arc(27, 26, 6, 0, Math.PI * 2);
    ctx.fillStyle = th.iconFg;
    ctx.fill();

    ctx.fillStyle = th.text;
    ctx.font = "800 15.5px system-ui, -apple-system, BlinkMacSystemFont, sans-serif";
    ctx.textBaseline = "middle";
    ctx.fillText("Check my work on ProofCam ↗", 50, 26.5);

    canvas.toBlob((blob) => {
      if (!blob) return;
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `proofcam-badge-${activeBadgeTheme}.png`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }, "image/png");
  });
}

if (copyBadgeHtmlBtn) {
  copyBadgeHtmlBtn.addEventListener("click", async () => {
    if (creatorCardState.published !== true || !activeCreatorPublicUrl) {
      setBoxLines(
        badgeCopyFeedback,
        ["Sign in and enable your public profile above before copying a personalized embed snippet."],
        ""
      );
      return;
    }
    const safeHref = escapeHtmlAttr(activeCreatorPublicUrl);
    const th = BADGE_THEMES[activeBadgeTheme] || BADGE_THEMES.butter;
    const snippet = `<a href="${safeHref}" target="_blank" rel="noopener noreferrer" style="display:inline-flex;align-items:center;gap:8px;padding:10px 18px;border-radius:999px;background:${th.bg};color:${th.text};border:2px solid ${th.border};font:700 14px/1 system-ui,-apple-system,sans-serif;text-decoration:none;">Check my work on ProofCam ↗</a>`;
    try {
      await navigator.clipboard.writeText(snippet);
      setBoxLines(badgeCopyFeedback, [`Copied self-hosted HTML badge snippet linking to ${activeCreatorPublicUrl}!`], "success");
    } catch {
      setBoxLines(badgeCopyFeedback, [{ codeBlock: snippet }], "info");
    }
  });
}

// Revalidate session state on initial load AND browser Back/Forward cache restoration (`pageshow`)
window.addEventListener("pageshow", (ev) => {
  if (ev.persisted || !ev.isTrusted) checkExistingSession();
});
// Presentation-only `?intent=signin` from mobile onboarding "Connect X or Bluesky" CTA (Round 93 P1-2)
try {
  if (new URLSearchParams(location.search).get("intent") === "signin") {
    setStudioPathTab("returning");
  }
} catch {}
loadOnboardingProviders();
checkExistingSession();
