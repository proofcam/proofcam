/**
 * ProofCam H33 "Build on ProofCam" Developer Workbench Controller (`/developers/developers.js`).
 *
 * Security & Honesty Invariants (Astra Round 74):
 * - Actually executes the REAL public SDK (`ProofCamL1Client.verifyPhotoPixels()` from `/sdk/index.mjs`)!
 * - Uses an explicitly isolated synthetic demo trust registry (pinned H31 demo KID + `is_test_root: true`)
 *   and a fixture-only `fetchImpl` transport accepting ONLY the expected synthetic `lookup_id_hex`.
 * - NEVER modifies `verifier/trust.js`, NEVER calls live `/api/*` endpoints, NEVER persists secrets,
 *   and NEVER alters the SDK's genuine return object (preserves `networkUsed` & all independent findings!).
 */

import { ProofCamL1Client } from "/sdk/index.mjs";
import { hexToBytes } from "/verifier/cbor_cose.js";
import { DEVELOPER_SNIPPETS, SNIPPET_ORDER } from "/developers/snippets.js";

const DEMO_EXPECTED_KID_HEX = "a00d65c9575cb1ab011618712cc13460";
const DEMO_EXPECTED_PUBKEY_SEC1_HEX =
  "041a662f098309289705bf887b62c7f8410ac90a84f91e8016023f0294fc5344c8cb2f886666d8216f6ba6feb2598a3c7379e4a2f022efbcb365062cac4e07459d";
const DEMO_EXPECTED_LOOKUP_ID_HEX = "277b8d18f38e555ae32c1f66e3f275ae";
const DEMO_POLICY = Object.freeze({
  environment: "interactive_demo",
  allowDevelopmentRoots: true,
  allowedAttestationEnvironments: Object.freeze(["development_simulation"]),
});

const DEMO_SAMPLES = Object.freeze({
  original: Object.freeze({ id: "original", label: "Original signed JPEG", url: "/demo/assets/original.jpg" }),
  social: Object.freeze({ id: "social", label: "Social recompressed copy", url: "/demo/assets/social-copy.jpg" }),
  altered: Object.freeze({ id: "altered", label: "Edited copy", url: "/demo/assets/altered-copy.jpg" }),
});

const $ = (id) => document.getElementById(id);

const els = {
  heroRunLiveBtn: $("heroRunLiveBtn"),
  wbTabs: Array.from(document.querySelectorAll(".wb-tab")),
  sampleBtns: Array.from(document.querySelectorAll(".sample-btn")),
  snippetRuntimeBadge: $("snippetRuntimeBadge"),
  snippetTitle: $("snippetTitle"),
  snippetSummary: $("snippetSummary"),
  snippetCallout: $("snippetCallout"),
  snippetCode: $("snippetCode"),
  snippetSecondaryWrap: $("snippetSecondaryWrap"),
  snippetSecondaryLabel: $("snippetSecondaryLabel"),
  snippetSecondaryCode: $("snippetSecondaryCode"),
  copySecondaryBtn: $("copySecondaryBtn"),
  snippetSetupList: $("snippetSetupList"),
  copySnippetBtn: $("copySnippetBtn"),
  liveResultCard: $("liveResultCard"),
  liveSampleImg: $("liveSampleImg"),
  liveStageText: $("liveStageText"),
  liveVerdictTitle: $("liveVerdictTitle"),
  liveKvList: $("liveKvList"),
  runSdkBtn: $("runSdkBtn"),
  liveJsonOutput: $("liveJsonOutput"),
};

let activeTabId = "photo";
let activeSampleId = "original";
let runGeneration = 0;
let cachedDemoBundle = null;
const sampleBlobUrls = new Map();

function renderTab(tabId) {
  const sn = DEVELOPER_SNIPPETS[tabId] || DEVELOPER_SNIPPETS.photo;
  activeTabId = sn.id;
  for (const btn of els.wbTabs) {
    const sel = btn.dataset.tab === sn.id;
    btn.classList.toggle("active", sel);
    btn.setAttribute("aria-selected", sel ? "true" : "false");
  }
  els.snippetRuntimeBadge.textContent = sn.runtimeBadge;
  els.snippetTitle.textContent = sn.title;
  els.snippetSummary.textContent = sn.summary;
  els.snippetCode.textContent = sn.code;
  if (sn.secondaryCode) {
    els.snippetSecondaryLabel.textContent = sn.secondaryLabel || "Alternative";
    els.snippetSecondaryCode.textContent = sn.secondaryCode;
    els.copySecondaryBtn.textContent = "Copy code";
    els.snippetSecondaryWrap.classList.remove("hidden");
  } else {
    els.snippetSecondaryWrap.classList.add("hidden");
    els.snippetSecondaryCode.textContent = "";
  }
  if (sn.callout) {
    els.snippetCallout.textContent = sn.callout;
    els.snippetCallout.classList.remove("hidden");
  } else {
    els.snippetCallout.textContent = "";
    els.snippetCallout.classList.add("hidden");
  }
  const frag = document.createDocumentFragment();
  for (const note of sn.setupNotes) {
    const li = document.createElement("li");
    li.textContent = note;
    frag.appendChild(li);
  }
  els.snippetSetupList.replaceChildren(frag);
  els.copySnippetBtn.textContent = "Copy code";
}

async function loadDemoBundleOnce() {
  if (cachedDemoBundle) return cachedDemoBundle;
  const resp = await fetch("/demo/demo-bundle.json", {
    cache: "no-store",
    credentials: "omit",
    referrerPolicy: "no-referrer",
  });
  if (!resp.ok) throw new Error(`Could not load demo bundle (HTTP ${resp.status})`);
  const j = await resp.json();
  const root = j?.demo_service_root;
  const kidHex = String(root?.kid_hex || "").toLowerCase();
  const pubHex = String(root?.pubkey_sec1_hex || "").toLowerCase();
  const lookupHex = String(j?.lookup_id_hex || "").toLowerCase();
  if (
    !j ||
    j.schema !== "proofcam-interactive-demo-v1" ||
    root?.is_test_root !== true ||
    kidHex !== DEMO_EXPECTED_KID_HEX ||
    pubHex !== DEMO_EXPECTED_PUBKEY_SEC1_HEX ||
    lookupHex !== DEMO_EXPECTED_LOOKUP_ID_HEX
  ) {
    throw new Error("Synthetic demo bundle failed pinned demonstration public key & lookup validation");
  }
  cachedDemoBundle = j;
  return j;
}

function buildIsolatedDemoSdkClient(bundle) {
  const root = bundle.demo_service_root;
  const kidHex = String(root.kid_hex).toLowerCase();
  const expectedLookup = String(bundle.lookup_id_hex || "").toLowerCase();

  const isolatedRegistry = Object.freeze({
    [kidHex]: Object.freeze({
      kidHex,
      label: root.label || "ProofCam Interactive Demo Root (Synthetic)",
      pubkeySec1: hexToBytes(root.pubkey_sec1_hex),
      status: "active",
      isTestRoot: true,
    }),
  });

  // Strict fixture-only transport adapter: resolves ONLY the single pinned synthetic lookup ID!
  const fixtureFetchImpl = async (url) => {
    const u = new URL(String(url));
    const expectedPath = `/api/receipts/${expectedLookup}`;
    if (u.origin !== "https://demo-fixture.proofcam.invalid" || u.pathname !== expectedPath) {
      return new Response(JSON.stringify({ error: "not_found" }), {
        status: 404,
        headers: { "Content-Type": "application/json" },
      });
    }
    const body = JSON.stringify({
      lookup_id_hex: expectedLookup,
      receipt_cose_hex: bundle.receipt_cose_hex,
      acceptance_cose_hex: bundle.acceptance_cose_hex,
      creator_binding_cose_hex: bundle.creator_binding_cose_hex,
    });
    return new Response(body, {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  };

  return new ProofCamL1Client({
    environment: "development",
    baseUrl: "https://demo-fixture.proofcam.invalid",
    trustRegistry: isolatedRegistry,
    policy: DEMO_POLICY,
    fetchImpl: fixtureFetchImpl,
  });
}

async function decodeJpegBytesToRgba(bytes) {
  const blobUrl = URL.createObjectURL(new Blob([bytes], { type: "image/jpeg" }));
  try {
    const img = new Image();
    img.decoding = "async";
    await new Promise((resolve, reject) => {
      img.onload = () => resolve();
      img.onerror = () => reject(new Error("Could not decode sample JPEG"));
      img.src = blobUrl;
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
    URL.revokeObjectURL(blobUrl);
  }
}

function setLiveKv(rows) {
  const frag = document.createDocumentFragment();
  for (const [k, v] of rows) {
    const dt = document.createElement("dt");
    dt.textContent = k;
    const dd = document.createElement("dd");
    dd.textContent = v;
    frag.append(dt, dd);
  }
  els.liveKvList.replaceChildren(frag);
}

function clearLiveOutput() {
  els.liveResultCard.dataset.tone = "idle";
  els.liveResultCard.removeAttribute("data-verdict");
  els.liveKvList.replaceChildren();
  els.liveJsonOutput.textContent = "{}";
}

function verdictPresentation(result) {
  const v = String(result?.verdict || "");
  if (v === "green_exact_file_verified") return { tone: "exact", title: "✓ Exact file verified" };
  if (v === "blue_strong_match") return { tone: "match", title: "🔵 Strong visual match" };
  if (v === "amber_visual_differences" || v === "amber_mismatch") return { tone: "warning", title: "🟠 Visual differences detected" };
  if (v === "gray_inconclusive" || v === "gray_no_record") return { tone: "idle", title: "⚪ Inconclusive / No record" };
  return { tone: "danger", title: "⚠️ Verification failed" };
}

async function runLiveSdkExample(sampleId = activeSampleId) {
  const sample = DEMO_SAMPLES[sampleId] || DEMO_SAMPLES.original;
  activeSampleId = sample.id;
  for (const btn of els.sampleBtns) {
    const sel = btn.dataset.sample === sample.id;
    btn.classList.toggle("active", sel);
    btn.setAttribute("aria-pressed", sel ? "true" : "false");
  }

  const gen = ++runGeneration;
  clearLiveOutput();
  els.liveStageText.textContent = "1/3 · Loading synthetic sample…";
  els.liveVerdictTitle.textContent = "Running ProofCamL1Client…";
  els.runSdkBtn.disabled = true;

  try {
    const [bundle, imgResp] = await Promise.all([
      loadDemoBundleOnce(),
      fetch(sample.url, { cache: "no-store", credentials: "omit", referrerPolicy: "no-referrer" }),
    ]);
    if (gen !== runGeneration) return;
    if (!imgResp.ok) throw new Error(`Could not load sample image (HTTP ${imgResp.status})`);
    const fileBytes = new Uint8Array(await imgResp.arrayBuffer());
    if (gen !== runGeneration) return;

    // Bind displayed thumbnail directly to the exact verified bytes!
    if (sampleBlobUrls.has(sample.id)) {
      try { URL.revokeObjectURL(sampleBlobUrls.get(sample.id)); } catch {}
    }
    const displayUrl = URL.createObjectURL(new Blob([fileBytes], { type: "image/jpeg" }));
    sampleBlobUrls.set(sample.id, displayUrl);
    els.liveSampleImg.src = displayUrl;

    els.liveStageText.textContent = "2/3 · Decoding pixels locally…";
    const { rgba, width, height } = await decodeJpegBytesToRgba(fileBytes);
    if (gen !== runGeneration) return;

    els.liveStageText.textContent = "3/3 · Running ProofCamL1Client.verifyPhotoPixels()…";
    const t0 = performance.now();
    const client = buildIsolatedDemoSdkClient(bundle);
    const result = await client.verifyPhotoPixels({ rgba, width, height, fileBytes });
    const computeMs = Math.max(1, Math.round(performance.now() - t0));
    if (gen !== runGeneration) return;

    const pres = verdictPresentation(result);
    els.liveResultCard.dataset.tone = pres.tone;
    els.liveResultCard.dataset.verdict = String(result.verdict || "");
    els.liveStageText.textContent = `Complete in ${computeMs} ms (ProofCamL1Client)`;
    els.liveVerdictTitle.textContent = pres.title;

    const attributionStatus = String(result.findings?.attribution || "none");
    const creatorHandle = attributionStatus === "verified" && result.creator?.handle
      ? result.creator.handle
      : `Withheld (${attributionStatus})`;
    const rawPhys = result.findings?.physicalEvidence;
    const physicalCode = typeof rawPhys === "string" ? rawPhys : String(rawPhys?.code || "unavailable");
    setLiveKv([
      ["Creator", creatorHandle],
      ["Attribution", attributionStatus],
      ["Verdict code", String(result.verdict || "unknown")],
      ["Physical depth", physicalCode],
      ["SDK networkUsed", `${String(result.networkUsed)} (isolated fixture adapter)`],
    ]);

    // Explicitly allowlisted presentation object (NEVER leaks unverified creator metadata in JSON drawer!)
    const presented = {
      verdict: result.verdict,
      exactFileMatch: Boolean(result.exactFileMatch),
      evidenceSource: result.evidenceSource,
      networkUsed: Boolean(result.networkUsed),
      findings: result.findings,
      ...(attributionStatus === "verified" && result.creator?.handle
        ? { creatorHandle: result.creator.handle }
        : {}),
    };
    els.liveJsonOutput.textContent = JSON.stringify(presented, null, 2);
  } catch (err) {
    if (gen !== runGeneration) return;
    clearLiveOutput();
    els.liveResultCard.dataset.tone = "danger";
    els.liveStageText.textContent = "SDK execution error";
    els.liveVerdictTitle.textContent = "Demo check failed";
    setLiveKv([["Error", err?.message || "Unknown SDK error"]]);
  } finally {
    if (gen === runGeneration) {
      els.runSdkBtn.disabled = false;
    }
  }
}

// Accessible tab click & ArrowLeft/ArrowRight keyboard navigation
els.wbTabs.forEach((btn, idx) => {
  btn.addEventListener("click", () => renderTab(btn.dataset.tab));
  btn.addEventListener("keydown", (e) => {
    let nextIdx = null;
    if (e.key === "ArrowRight") nextIdx = (idx + 1) % SNIPPET_ORDER.length;
    else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + SNIPPET_ORDER.length) % SNIPPET_ORDER.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = SNIPPET_ORDER.length - 1;
    if (nextIdx !== null) {
      e.preventDefault();
      renderTab(SNIPPET_ORDER[nextIdx]);
      els.wbTabs[nextIdx]?.focus();
    }
  });
});

els.sampleBtns.forEach((btn) => {
  btn.addEventListener("click", () => runLiveSdkExample(btn.dataset.sample));
});

els.copySnippetBtn.addEventListener("click", async () => {
  const sn = DEVELOPER_SNIPPETS[activeTabId];
  if (!sn) return;
  try {
    await navigator.clipboard.writeText(sn.code);
    els.copySnippetBtn.textContent = "✓ Copied!";
  } catch {
    els.copySnippetBtn.textContent = "Copy unavailable";
  }
});

els.copySecondaryBtn?.addEventListener("click", async () => {
  const sn = DEVELOPER_SNIPPETS[activeTabId];
  if (!sn?.secondaryCode) return;
  try {
    await navigator.clipboard.writeText(sn.secondaryCode);
    els.copySecondaryBtn.textContent = "✓ Copied!";
  } catch {
    els.copySecondaryBtn.textContent = "Copy unavailable";
  }
});

els.runSdkBtn.addEventListener("click", () => runLiveSdkExample(activeSampleId));
els.heroRunLiveBtn.addEventListener("click", () => {
  document.getElementById("workbench")?.scrollIntoView({ behavior: "smooth", block: "start" });
  runLiveSdkExample(activeSampleId);
});

window.addEventListener("pagehide", (ev) => {
  if (ev.persisted) return;
  for (const url of sampleBlobUrls.values()) {
    try { URL.revokeObjectURL(url); } catch {}
  }
  sampleBlobUrls.clear();
});

renderTab("photo");
runLiveSdkExample("original");
