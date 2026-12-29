/**
 * ProofCam H31 "First Check" — Isolated Interactive Live Cryptographic Demo (`/demo/demo-app.js`).
 *
 * Security Boundaries (Astra Round 70):
 * - Runs the REAL client-side ProofCam verification modules (`cbor_cose.js`, `dsp.js`, `verification_policy.js`)
 *   on 3 versions of the same synthetic campaign portrait — NEVER hardcoded verdicts!
 * - Uses a dedicated, isolated synthetic demonstration trust root inside `/demo/demo-bundle.json`.
 *   NEVER modifies `verifier/trust.js`, NEVER leaks demo roots into the production verifier, and NEVER
 *   touches the H30 `/offline/` Service Worker cache!
 * - Zero media uploads, zero external requests, creator attribution strictly withheld on Step 3 (altered).
 */

import {
  bytesEqual,
  bytesToHex,
  hexToBytes,
  sha256,
  verifyAnchoredBundle,
} from "/cbor_cose.js";
import {
  decodeTileWatermarkV2,
  evaluateCandidateImageV2,
} from "/dsp.js";
import {
  SUPPORTED_VISUAL_DESC_ALGS,
  classifyCandidateAssociation,
  classifyPhysicalEvidence,
  formatPhysicalEvidencePresentation,
} from "/verification_policy.js";

const $ = (id) => document.getElementById(id);

// Isolated private policy ONLY for `/demo/` — NEVER touches `verifier/trust.js` or production policy!
const DEMO_EXPECTED_KID_HEX = "a00d65c9575cb1ab011618712cc13460";
const DEMO_EXPECTED_PUBKEY_SEC1_HEX =
  "041a662f098309289705bf887b62c7f8410ac90a84f91e8016023f0294fc5344c8cb2f886666d8216f6ba6feb2598a3c7379e4a2f022efbcb365062cac4e07459d";
const DEMO_EXPECTED_LOOKUP_ID_HEX = "277b8d18f38e555ae32c1f66e3f275ae";
const DEMO_POLICY = Object.freeze({
  environment: "interactive_demo",
  allowDevelopmentRoots: true,
  allowedAttestationEnvironments: Object.freeze(["development_simulation"]),
});

const els = {
  stageCard: $("demoStageCard"),
  stepCounter: $("stepCounter"),
  stepBtns: [ $("stepBtn1"), $("stepBtn2"), $("stepBtn3") ],
  singlePhotoFrame: $("singlePhotoFrame"),
  demoPhotoImg: $("demoPhotoImg"),
  photoCaptionChip: $("photoCaptionChip"),
  compareFrame: $("compareFrame"),
  compareStage: $("compareStage"),
  compareEditedImg: $("compareEditedImg"),
  compareOriginalImg: $("compareOriginalImg"),
  compareOverlay: $("compareOverlay"),
  compareDivider: $("compareDivider"),
  compareRange: $("compareRange"),
  comparePct: $("comparePct"),
  compareResetBtn: $("compareResetBtn"),
  verdictBanner: $("verdictBanner"),
  verdictDot: $("verdictDot"),
  verdictTitle: $("verdictTitle"),
  verdictDesc: $("verdictDesc"),
  demoCreatorCard: $("demoCreatorCard"),
  demoCreatorHandle: $("demoCreatorHandle"),
  demoCreatorNote: $("demoCreatorNote"),
  demoDeltaCard: $("demoDeltaCard"),
  deltaBytesVal: $("deltaBytesVal"),
  deltaShaVal: $("deltaShaVal"),
  deltaVisualVal: $("deltaVisualVal"),
  nextStepBtn: $("nextStepBtn"),
  retryStepBtn: $("retryStepBtn"),
  finalActions: $("finalActions"),
  demoTechGrid: $("demoTechGrid"),
};

const STEPS = [
  {
    step: 1,
    imageUrl: "/demo/assets/original.jpg",
    caption: "Signed original JPEG",
    nextLabel: "See what sharing changes →",
  },
  {
    step: 2,
    imageUrl: "/demo/assets/social-copy.jpg",
    caption: "Recompressed social media copy",
    nextLabel: "What if someone edits it? →",
  },
  {
    step: 3,
    imageUrl: "/demo/assets/altered-copy.jpg",
    caption: "Edited copy (object altered)",
    nextLabel: null,
  },
];

let demoBundle = null;
let isolatedTrustRegistry = null;
let currentStep = 1;
let runGeneration = 0;
const cachedResults = new Map();
let originalFileBytesLen = 0;

function formatBytes(n) {
  if (!Number.isFinite(n) || n < 0) return "0 B";
  if (n < 1024) return `${n} B`;
  return `${(n / 1024).toFixed(0)} KB`;
}

async function loadDemoBundleOnce() {
  if (demoBundle) return demoBundle;
  const resp = await fetch("/demo/demo-bundle.json", {
    cache: "no-store",
    credentials: "omit",
    referrerPolicy: "no-referrer",
  });
  if (!resp.ok) throw new Error(`Could not load demo bundle (HTTP ${resp.status})`);
  demoBundle = await resp.json();
  if (!demoBundle || demoBundle.schema !== "proofcam-interactive-demo-v1") {
    throw new Error("Invalid interactive demo bundle schema");
  }
  const root = demoBundle.demo_service_root;
  const kidHex = String(root?.kid_hex || "").toLowerCase();
  const pubHex = String(root?.pubkey_sec1_hex || "").toLowerCase();
  const lookupHex = String(demoBundle?.lookup_id_hex || "").toLowerCase();
  if (
    !root ||
    root.is_test_root !== true ||
    kidHex !== DEMO_EXPECTED_KID_HEX ||
    pubHex !== DEMO_EXPECTED_PUBKEY_SEC1_HEX ||
    lookupHex !== DEMO_EXPECTED_LOOKUP_ID_HEX
  ) {
    throw new Error("Interactive demo trust root failed pinned synthetic public key check");
  }
  isolatedTrustRegistry = Object.freeze({
    [kidHex]: Object.freeze({
      kidHex,
      label: root.label || "ProofCam Interactive Demo Root (Synthetic)",
      pubkeySec1: hexToBytes(root.pubkey_sec1_hex),
      status: "active",
      isTestRoot: true,
    }),
  });
  return demoBundle;
}

async function decodeImageBytesToRgba(bytes) {
  const blob = new Blob([bytes], { type: "image/jpeg" });
  const url = URL.createObjectURL(blob);
  try {
    const img = new Image();
    img.decoding = "async";
    await new Promise((resolve, reject) => {
      img.onload = () => resolve();
      img.onerror = () => reject(new Error("Could not decode demo photograph"));
      img.src = url;
    });
    const w = img.naturalWidth;
    const h = img.naturalHeight;
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    ctx.drawImage(img, 0, 0, w, h);
    return { rgba: ctx.getImageData(0, 0, w, h).data, width: w, height: h };
  } finally {
    URL.revokeObjectURL(url);
  }
}

/**
 * Runs ProofCam's REAL client-side watermark decoder, COSE/AEAD cryptographic verifier,
 * and multi-scale visual matcher on the requested demo variant!
 */
async function evaluateDemoStep(stepDef) {
  if (cachedResults.has(stepDef.step)) {
    return cachedResults.get(stepDef.step);
  }
  const bundle = await loadDemoBundleOnce();
  const resp = await fetch(stepDef.imageUrl, {
    cache: "no-store",
    credentials: "omit",
    referrerPolicy: "no-referrer",
  });
  if (!resp.ok) throw new Error(`Could not fetch demo sample (HTTP ${resp.status})`);
  const fileBytes = new Uint8Array(await resp.arrayBuffer());
  if (stepDef.step === 1) originalFileBytesLen = fileBytes.length;

  // Bind display directly to the EXACT verified bytes (no second fetch!)
  const displayBlobUrl = URL.createObjectURL(new Blob([fileBytes], { type: "image/jpeg" }));

  const tCompute = performance.now();
  const fileSha = await sha256(fileBytes);
  const { rgba, width, height } = await decodeImageBytesToRgba(fileBytes);

  // 1. REAL TileWM v2.1 blind watermark extraction
  const wm = decodeTileWatermarkV2(rgba, width, height);
  if (!wm.found || !(wm.payload instanceof Uint8Array) || wm.payload.length !== 16) {
    URL.revokeObjectURL(displayBlobUrl);
    throw new Error(`Demo watermark decode failed on step ${stepDef.step}`);
  }

  // 2. REAL COSE_Sign1 + AES-256-GCM verification under explicit isolated DEMO_POLICY (works on staging & prod!)
  let anchored;
  try {
    anchored = await verifyAnchoredBundle({
      secretBytes: wm.payload,
      receiptCose: hexToBytes(bundle.receipt_cose_hex),
      acceptanceCose: hexToBytes(bundle.acceptance_cose_hex),
      creatorBindingCose: hexToBytes(bundle.creator_binding_cose_hex),
      trustRegistry: isolatedTrustRegistry,
      policy: DEMO_POLICY,
    });
  } catch (err) {
    URL.revokeObjectURL(displayBlobUrl);
    throw err;
  }

  const ev = anchored.evidence;
  const expectedSha = ev.get("final_sha256");
  const exactMatch = expectedSha instanceof Uint8Array && bytesEqual(fileSha, expectedSha);
  const physical = formatPhysicalEvidencePresentation(classifyPhysicalEvidence(anchored.receipt, ev));

  let verdictCode = "green_exact_file_verified";
  let match = null;
  if (!exactMatch) {
    const vdMap = ev.get("visual_descriptor");
    const vdAlg = vdMap instanceof Map ? vdMap.get("alg") : vdMap?.alg;
    const refBytes = vdMap instanceof Map ? vdMap.get("bytes") : vdMap?.bytes;
    if (!SUPPORTED_VISUAL_DESC_ALGS.has(String(vdAlg || "")) || !(refBytes instanceof Uint8Array)) {
      URL.revokeObjectURL(displayBlobUrl);
      throw new Error("Unsupported visual descriptor in demo bundle");
    }
    match = evaluateCandidateImageV2({
      rgba,
      width,
      height,
      refBytes,
      origWidth: ev.get("width"),
      origHeight: ev.get("height"),
      cropRefs: ev.get("crop_refs") || null,
      wmPeriodPx: wm.matchedPeriodPx,
    });
    verdictCode = match.verdict;
  }

  const assoc = classifyCandidateAssociation(verdictCode);
  const computeMs = Math.max(1, Math.round(performance.now() - tCompute));
  const verifiedHandle = String(anchored.verifiedCreator?.handle || "").trim();
  const result = {
    step: stepDef.step,
    verdictCode,
    exactMatch,
    showCreator: assoc === "verified" && Boolean(verifiedHandle),
    creatorHandle: verifiedHandle,
    displayBlobUrl,
    fileSize: fileBytes.length,
    width,
    height,
    sha256Hex: bytesToHex(fileSha),
    expectedSha256Hex: expectedSha instanceof Uint8Array ? bytesToHex(expectedSha) : "",
    pilotZ: wm.pilotZ,
    match,
    physical,
    computeMs,
  };
  cachedResults.set(stepDef.step, result);
  return result;
}

function setComparisonSplit(pct) {
  const value = Number(pct);
  const clamped = Number.isFinite(value) ? Math.max(0, Math.min(100, Math.round(value))) : 50;
  els.compareOverlay.style.clipPath = `inset(0 ${100 - clamped}% 0 0)`;
  els.compareDivider.style.left = `${clamped}%`;
  els.compareRange.value = String(clamped);
  els.comparePct.textContent = `${clamped}%`;
}

function renderStepResult(stepDef, res, originalRes = null) {
  els.stageCard.dataset.step = String(stepDef.step);
  els.stepCounter.textContent = `${stepDef.step} / 3`;
  els.stepBtns.forEach((btn, idx) => {
    const active = idx + 1 === stepDef.step;
    btn.classList.toggle("active", active);
    if (active) btn.setAttribute("aria-current", "step");
    else btn.removeAttribute("aria-current");
  });

  if (stepDef.step === 3) {
    els.singlePhotoFrame.classList.add("hidden");
    els.compareFrame.classList.remove("hidden");
    els.compareOriginalImg.src = originalRes?.displayBlobUrl || "";
    els.compareEditedImg.src = res.displayBlobUrl;
    setComparisonSplit(50);
  } else {
    els.compareFrame.classList.add("hidden");
    els.singlePhotoFrame.classList.remove("hidden");
    els.demoPhotoImg.src = res.displayBlobUrl;
    els.photoCaptionChip.textContent = `${stepDef.caption} · ${res.width}×${res.height} · ${formatBytes(res.fileSize)}`;
  }

  let tone = "loading";
  let dot = "⏳";
  let title = "";
  let desc = "";
  if (res.verdictCode === "green_exact_file_verified") {
    tone = "exact";
    dot = "🟢";
    title = "Exact file verified";
    desc = "Every byte matches the signed original.";
  } else if (res.verdictCode === "blue_strong_match") {
    tone = "match";
    dot = "🔵";
    title = "Strong visual match";
    desc = "Sharing changed the file. The visual evidence still matches.";
  } else if (res.verdictCode === "amber_visual_differences" || res.verdictCode === "amber_mismatch") {
    tone = "warning";
    dot = "🟠";
    title = "Visual differences detected";
    desc = "This copy differs substantially from the signed photograph.";
  } else {
    tone = "danger";
    dot = "⚪";
    title = "Couldn't establish a match";
    desc = "Visual comparison was inconclusive.";
  }

  els.stageCard.dataset.tone = tone;
  els.stageCard.dataset.verdict = res.verdictCode;
  els.verdictBanner.dataset.tone = tone;
  els.verdictDot.textContent = dot;
  els.verdictTitle.textContent = title;
  els.verdictDesc.textContent = desc;

  // Creator attribution shown ONLY when verified (strictly withheld on Step 3 altered copy!)
  if (res.showCreator) {
    els.demoCreatorCard.classList.remove("hidden");
    els.demoCreatorHandle.textContent = res.creatorHandle;
    els.demoCreatorNote.textContent =
      "Synthetic interactive demo sample. Isolated demo trust key — never trusted by the real verifier.";
  } else {
    els.demoCreatorCard.classList.add("hidden");
  }

  // What-changed summary on Step 2
  if (stepDef.step === 2) {
    els.demoDeltaCard.classList.remove("hidden");
    els.deltaBytesVal.textContent = originalFileBytesLen > 0
      ? `${formatBytes(originalFileBytesLen)} → ${formatBytes(res.fileSize)}`
      : formatBytes(res.fileSize);
    els.deltaShaVal.textContent = "Different hash";
    els.deltaVisualVal.textContent = res.match ? `Tile delta ${res.match.tileMean}` : "Matched";
  } else {
    els.demoDeltaCard.classList.add("hidden");
  }

  if (stepDef.nextLabel) {
    els.nextStepBtn.textContent = stepDef.nextLabel;
    els.nextStepBtn.classList.remove("hidden");
    els.finalActions.classList.add("hidden");
  } else {
    els.nextStepBtn.classList.add("hidden");
    els.finalActions.classList.remove("hidden");
  }

  // Live computed proof details (clearer visitor-friendly labels!)
  els.demoTechGrid.replaceChildren();
  const addRow = (k, v) => {
    const dt = document.createElement("dt");
    dt.textContent = k;
    const dd = document.createElement("dd");
    dd.textContent = v;
    els.demoTechGrid.appendChild(dt);
    els.demoTechGrid.appendChild(dd);
  };
  addRow("Mode", "Interactive demo (synthetic trust root)");
  addRow("Verdict code", res.verdictCode);
  addRow("Invisible watermark detected", `TileWM v2.1 (signal ${res.pilotZ})`);
  addRow("File fingerprint", `${res.sha256Hex.slice(0, 16)}… (${res.exactMatch ? "exact match" : "differs from original"})`);
  if (res.match) {
    addRow("Visual difference score", `mean ${res.match.tileMean} · ${res.match.divergentTiles}/16 divergent regions`);
  }
  addRow("Checked on this device", `Check completed in ${res.computeMs} ms · 0 bytes uploaded`);
}

function clearStepPresentation() {
  els.demoCreatorCard.classList.add("hidden");
  els.demoCreatorHandle.textContent = "";
  els.demoDeltaCard.classList.add("hidden");
  els.demoTechGrid.replaceChildren();
  els.retryStepBtn.classList.add("hidden");
  els.finalActions.classList.add("hidden");
  els.stageCard.removeAttribute("data-verdict");
}

async function goToStep(stepNum) {
  const stepDef = STEPS.find((s) => s.step === stepNum) || STEPS[0];
  currentStep = stepDef.step;
  const gen = ++runGeneration;

  // Clear any prior attribution/findings BEFORE transitioning so failures never retain stale creator cards!
  clearStepPresentation();
  els.stageCard.dataset.step = String(stepDef.step);
  els.stageCard.dataset.tone = "loading";
  els.verdictBanner.dataset.tone = "loading";
  els.verdictDot.textContent = "⏳";
  els.verdictTitle.textContent = "Checking cryptographic signature…";
  els.verdictDesc.textContent = "Running ProofCam's real verification engine locally in your browser.";
  els.nextStepBtn.disabled = true;

  try {
    let originalRes = null;
    if (stepDef.step === 3) {
      originalRes = await evaluateDemoStep(STEPS[0]);
      if (gen !== runGeneration) return;
    }
    const res = await evaluateDemoStep(stepDef);
    if (gen !== runGeneration) return;
    els.nextStepBtn.disabled = false;
    renderStepResult(stepDef, res, originalRes);
  } catch (err) {
    if (gen !== runGeneration) return;
    clearStepPresentation();
    els.nextStepBtn.classList.add("hidden");
    els.retryStepBtn.classList.remove("hidden");
    els.stageCard.dataset.tone = "danger";
    els.verdictBanner.dataset.tone = "danger";
    els.verdictDot.textContent = "⚠️";
    els.verdictTitle.textContent = "Demo check failed";
    els.verdictDesc.textContent = err?.message || "Could not verify demo sample.";
  }
}

// Pointer drag & keyboard controls for the Original/Edited comparison slider
let draggingCompare = false;
function updateSplitFromPointer(clientX) {
  const rect = els.compareStage.getBoundingClientRect();
  if (rect.width <= 0) return;
  const pct = ((clientX - rect.left) / rect.width) * 100;
  setComparisonSplit(pct);
}
els.compareStage.addEventListener("pointerdown", (e) => {
  draggingCompare = true;
  try { els.compareStage.setPointerCapture(e.pointerId); } catch {}
  updateSplitFromPointer(e.clientX);
});
els.compareStage.addEventListener("pointermove", (e) => {
  if (!draggingCompare) return;
  updateSplitFromPointer(e.clientX);
});
els.compareStage.addEventListener("pointerup", () => { draggingCompare = false; });
els.compareStage.addEventListener("pointercancel", () => { draggingCompare = false; });
els.compareRange.addEventListener("input", (e) => setComparisonSplit(e.target.value));
els.compareResetBtn.addEventListener("click", () => setComparisonSplit(50));

els.stepBtns.forEach((btn) => {
  btn.addEventListener("click", () => {
    const target = Number(btn.dataset.stepTarget);
    if (target >= 1 && target <= 3) goToStep(target);
  });
});

els.nextStepBtn.addEventListener("click", () => {
  if (currentStep < 3) goToStep(currentStep + 1);
});

els.retryStepBtn.addEventListener("click", () => {
  cachedResults.delete(currentStep);
  goToStep(currentStep);
});

// Clean up Blob URLs when leaving the page (preserving bfcache if persisted!)
window.addEventListener("pagehide", (ev) => {
  if (ev.persisted) return;
  for (const res of cachedResults.values()) {
    if (res?.displayBlobUrl) {
      try { URL.revokeObjectURL(res.displayBlobUrl); } catch {}
    }
  }
  cachedResults.clear();
});

goToStep(1);
