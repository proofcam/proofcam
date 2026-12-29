/**
 * ProofCam Observatory Loopback Dashboard (`node/dashboard.js`).
 * Strict CSP compatible: zero inline scripts, zero innerHTML.
 * Implements honest status copy distinguishing Witness checking, distinct witness keys,
 * opt-in Mirror availability, and local dashboard disconnection (H34.1).
 */

const modeTag = document.getElementById("modeTag");
const statusCard = document.getElementById("statusCard");
const headline = document.getElementById("headline");
const subline = document.getElementById("subline");
const privacyStatement = document.getElementById("privacyStatement");
const witnessedRecords = document.getElementById("witnessedRecords");
const witnessCheckpoints = document.getElementById("witnessCheckpoints");
const witnessSummary = document.getElementById("witnessSummary");
const mirrorRecords = document.getElementById("mirrorRecords");
const mirrorUnit = document.getElementById("mirrorUnit");
const mirrorDisk = document.getElementById("mirrorDisk");
const mirrorSummary = document.getElementById("mirrorSummary");
const mirrorShareCard = document.getElementById("mirrorShareCard");
const mirrorUrlText = document.getElementById("mirrorUrlText");
const copyMirrorBtn = document.getElementById("copyMirrorBtn");
const peerSummary = document.getElementById("peerSummary");
const peerCountBadge = document.getElementById("peerCountBadge");
const identityGrid = document.getElementById("identityGrid");
const storageGrid = document.getElementById("storageGrid");
const checkpointGrid = document.getElementById("checkpointGrid");
const peerList = document.getElementById("peerList");
const equivocationCard = document.getElementById("equivocationCard");
const equivocationList = document.getElementById("equivocationList");
const syncBtn = document.getElementById("syncBtn");
const pauseBtn = document.getElementById("pauseBtn");
const exportDiagBtn = document.getElementById("exportDiagBtn");

const FETCH_TIMEOUT_MS = 4500;

let currentPaused = false;
let currentMirrorUrl = null;
let latestSanitizedSnapshot = null;
let lastKnownStatusAt = null;
let requestSeq = 0;
let activeRefreshController = null;
let adminActionInFlight = false;

const HONEST_HEADLINES = {
  checking: "Checking the public record…",
  healthy: "You're helping protect ProofCam.",
  stale: "Your last verified checkpoint is still safe.",
  sync_offline: "Waiting for the network.",
  paused: "Your witness is paused.",
  warning_inconsistent: "This update could not be verified.",
  alert_equivocation: "Conflicting signed histories detected.",
  disconnected: "Your local node isn't responding.",
};

const SAFE_HEALTH_STATES = new Set([
  "checking",
  "healthy",
  "stale",
  "sync_offline",
  "paused",
  "warning_inconsistent",
  "alert_equivocation",
]);

const SAFE_OTS_STATUSES = new Set([
  "not_submitted",
  "calendar_pending",
  "proof_available",
  "confirmed",
  "bitcoin_confirmed",
  "bitcoin_anchored",
  "bitcoin_proof_available",
]);

const SAFE_MIRROR_STATES = new Set([
  "not_enabled",
  "ready",
  "empty",
  "offline",
  "capacity_reached",
  "error",
]);

function safeEnum(value, allowSet) {
  const str = typeof value === "string" ? value : "";
  return allowSet.has(str) ? str : "unknown";
}

function safeNonNegInt(value) {
  const num = Number(value);
  if (!Number.isFinite(num) || num < 0) return 0;
  return Math.min(Number.MAX_SAFE_INTEGER, Math.trunc(num));
}

function formatBytes(n) {
  const num = Number(n || 0);
  if (num < 1024) return `${num} B`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
  return `${(num / (1024 * 1024)).toFixed(2)} MB`;
}

function renderKV(container, entries) {
  const frag = document.createDocumentFragment();
  for (const [k, v] of entries) {
    const dk = document.createElement("div");
    dk.className = "kv-k";
    dk.textContent = k;
    const dv = document.createElement("div");
    dv.className = "kv-v";
    dv.textContent = String(v);
    frag.append(dk, dv);
  }
  container.replaceChildren(frag);
}

function renderDisconnected(reason) {
  statusCard.className = "status-card disconnected";
  headline.textContent = HONEST_HEADLINES.disconnected;
  const detail = lastKnownStatusAt
    ? `Showing the last available status (last checked: ${lastKnownStatusAt}). Check that ProofCam Node is running.`
    : "Check that ProofCam Node is running on this computer.";
  subline.textContent = reason ? `${detail} (${reason})` : detail;
  witnessSummary.textContent = "Local observatory disconnected";
  // Disable diagnostics export while disconnected so stale state is never exported as live.
  latestSanitizedSnapshot = null;
  if (exportDiagBtn) exportDiagBtn.disabled = true;
}

function renderStatus(s) {
  if (!s || typeof s !== "object") {
    renderDisconnected("Invalid status response");
    return;
  }
  currentPaused = Boolean(s.paused);
  const rawHealth = typeof s.health === "string" ? s.health : "checking";
  const isFirstSync = !s.last_sync_at && rawHealth === "healthy";
  const effectiveHealth = isFirstSync ? "checking" : rawHealth;
  const safeClassHealth = SAFE_HEALTH_STATES.has(effectiveHealth) ? effectiveHealth : "warning_inconsistent";

  statusCard.className = `status-card ${safeClassHealth}`;
  headline.textContent = HONEST_HEADLINES[safeClassHealth] || "Status updated";
  lastKnownStatusAt = new Date().toISOString();

  latestSanitizedSnapshot = {
    schema: "proofcam-observatory-diagnostics-v1",
    health: safeEnum(effectiveHealth, SAFE_HEALTH_STATES),
    paused: currentPaused,
    witnessed_records: safeNonNegInt(s.witnessed_records),
    verified_checkpoints_count: safeNonNegInt(s.verified_checkpoints_count),
    latest_checkpoint_seq: safeNonNegInt(s.latest_checkpoint_seq),
    latest_ots_status: safeEnum(s.latest_ots_status || "not_submitted", SAFE_OTS_STATUSES),
    peer_count: Array.isArray(s.peers) ? safeNonNegInt(s.peers.length) : 0,
    distinct_verified_witnesses: safeNonNegInt(s.distinct_verified_witnesses),
    mirror_enabled: Boolean(s.mirror?.enabled),
    mirror_state: safeEnum(s.mirror?.state || "not_enabled", SAFE_MIRROR_STATES),
    photos_or_videos_stored: 0,
  };
  if (exportDiagBtn) exportDiagBtn.disabled = false;

  subline.textContent = s.last_sync_error
    ? `Last notice: ${s.last_sync_error}`
    : `Last verified check: ${s.last_sync_at || "pending"} · Upstream: ${s.log_url}`;
  privacyStatement.textContent =
    s.privacy_statement ||
    "No photos or videos stored — only signed checkpoints and anonymous receipt commitments.";

  const recCount = safeNonNegInt(s.witnessed_records);
  const cpCount = safeNonNegInt(s.verified_checkpoints_count);
  witnessedRecords.textContent = recCount.toLocaleString();
  witnessCheckpoints.textContent = `${cpCount.toLocaleString()} checkpoints`;
  witnessSummary.textContent =
    safeClassHealth === "healthy"
      ? "History consistent"
      : HONEST_HEADLINES[safeClassHealth] || "Checking";
  pauseBtn.textContent = currentPaused ? "Resume" : "Pause";

  // Mirror tile (honest distinction: not enabled vs empty vs cached vs quota vs offline)
  const mirror = s.mirror || { enabled: false, state: "not_enabled" };
  if (mirror.enabled) {
    modeTag.textContent = "LOOPBACK · WITNESS + MIRROR";
    const mCnt = safeNonNegInt(mirror.mirrored_bundles_count);
    mirrorRecords.textContent = mCnt.toLocaleString();
    mirrorUnit.textContent = "records preserved";
    mirrorDisk.textContent =
      mirror.state === "offline" ? "Unreachable" : `${formatBytes(mirror.disk_bytes)} used`;
    mirrorSummary.textContent =
      mirror.state === "capacity_reached"
        ? "Your evidence cache is full."
        : (mirror.status_copy ||
          (mCnt === 0 ? "Ready to receive authorized records" : "Cached evidence available"));

    if (mirror.display_url) {
      currentMirrorUrl = mirror.display_url;
      mirrorUrlText.textContent = mirror.display_url;
      mirrorShareCard.classList.remove("hidden");
    } else {
      currentMirrorUrl = null;
      mirrorShareCard.classList.add("hidden");
    }
  } else {
    modeTag.textContent = "LOOPBACK · WITNESS";
    mirrorRecords.textContent = "Off";
    mirrorUnit.textContent = "opt-in evidence cache";
    mirrorDisk.textContent = "Not enabled";
    mirrorSummary.textContent = "Witness-only mode — stores zero creator receipts";
    currentMirrorUrl = null;
    mirrorShareCard.classList.add("hidden");
  }

  // Distinct witness key count separated from upstream health & operator independence
  const peerCount = Array.isArray(s.peers) ? s.peers.length : 0;
  const distinctWitnesses = safeNonNegInt(s.distinct_verified_witnesses);
  peerCountBadge.textContent = `${peerCount} ${peerCount === 1 ? "peer" : "peers"}`;
  if (peerCount === 0) {
    peerSummary.textContent =
      "Verifies observed history locally. Add peer witnesses to cross-check checkpoints.";
  } else {
    peerSummary.textContent = `${distinctWitnesses} distinct witness ${distinctWitnesses === 1 ? "key" : "keys"} confirmed matching history.`;
  }

  renderKV(identityGrid, [
    ["Audited Log ID", s.pinned_log_id || "(not yet pinned)"],
    ["Trust Source", s.trust_source || "experimental_tofu"],
    ["Pinned Log Key ID", s.pinned_log_kid_hex || "(pending)"],
    ["This Witness Key ID", s.witness_key_id_hex || ""],
    ["Upstream Log URL", s.log_url || ""],
    ["Leaf Verification Mode", s.verification_mode?.full_leaf_reconstruction || "unknown"],
  ]);

  renderKV(storageGrid, [
    ["Photos or Videos Stored", "0 (never stored)"],
    ["Witness Disk Used", formatBytes(s.disk_bytes || 0)],
    ["Verified Leaf Commitments", String(s.verified_leaves_count ?? 0)],
    ["Mirror Mode", mirror.enabled ? "Opt-in authorized evidence only" : "Disabled (Witness-only)"],
    ["Mirror Disk Used", mirror.enabled ? formatBytes(mirror.disk_bytes || 0) : "0 B"],
    ["Mirror Quota", mirror.enabled ? `${mirror.mirrored_bundles_count}/${mirror.max_records}` : "N/A"],
  ]);

  renderKV(checkpointGrid, [
    ["Latest Checkpoint", `#${s.latest_checkpoint_seq || 0}`],
    ["Witnessed Tree Size", String(recCount)],
    ["Latest Merkle Root", s.latest_root_hash_hex || "(empty log)"],
    ["Bitcoin OTS Status", String(s.latest_ots_status || "not_submitted")],
  ]);

  const peerFrag = document.createDocumentFragment();
  if (!s.peers || s.peers.length === 0) {
    const row = document.createElement("div");
    row.className = "list-row";
    row.textContent =
      "No peer witnesses configured. Pass --peer http://... to cross-check checkpoints for split-view attacks.";
    peerFrag.append(row);
  } else {
    for (const p of s.peers) {
      const row = document.createElement("div");
      row.className = "list-row";
      const line1 = document.createElement("div");
      line1.textContent = `[${p.status}] ${p.peer_url} (${p.identity_status || "unobserved"})`;
      const line2 = document.createElement("div");
      line2.textContent = `${p.detail} · checked ${p.last_checked_at}`;
      row.append(line1, line2);
      peerFrag.append(row);
    }
  }
  peerList.replaceChildren(peerFrag);

  if (s.equivocation_events && s.equivocation_events.length > 0) {
    equivocationCard.classList.remove("hidden");
    const eqFrag = document.createDocumentFragment();
    for (const ev of s.equivocation_events) {
      const row = document.createElement("div");
      row.className = "list-row";
      const t = document.createElement("div");
      t.textContent = `Evidence #${ev.evidence_id} (${ev.detected_at}) — ${ev.reason}`;
      const d = document.createElement("div");
      d.textContent = `A(size=${ev.tree_size_a}, root=${ev.root_a_hex.slice(0, 16)}...) vs B(size=${ev.tree_size_b}, root=${ev.root_b_hex.slice(0, 16)}...)`;
      row.append(t, d);
      eqFrag.append(row);
    }
    equivocationList.replaceChildren(eqFrag);
  } else {
    equivocationCard.classList.add("hidden");
    equivocationList.replaceChildren();
  }
}

async function fetchJsonBounded(url, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(url, { ...options, signal: controller.signal });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const data = await res.json();
    return data;
  } finally {
    clearTimeout(timer);
  }
}

async function refresh() {
  if (adminActionInFlight) return;
  if (activeRefreshController) {
    try { activeRefreshController.abort(); } catch {}
  }
  const seq = ++requestSeq;
  const controller = new AbortController();
  activeRefreshController = controller;
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch("/api/status", { credentials: "omit", signal: controller.signal });
    if (seq !== requestSeq) return;
    if (!res.ok) {
      renderDisconnected(`HTTP ${res.status}`);
      return;
    }
    const data = await res.json();
    if (seq !== requestSeq) return;
    renderStatus(data);
  } catch (err) {
    if (seq !== requestSeq) return;
    const msg = err?.name === "AbortError" ? "Request timed out" : "Connection failed";
    renderDisconnected(msg);
  } finally {
    clearTimeout(timer);
    if (activeRefreshController === controller) {
      activeRefreshController = null;
    }
  }
}

async function postAction(path, label) {
  if (activeRefreshController) {
    try { activeRefreshController.abort(); } catch {}
    activeRefreshController = null;
  }
  const seq = ++requestSeq;
  adminActionInFlight = true;
  if (syncBtn) syncBtn.disabled = true;
  if (pauseBtn) pauseBtn.disabled = true;
  try {
    const data = await fetchJsonBounded(path, {
      method: "POST",
      credentials: "omit",
      headers: { "X-ProofCam-Node": "1" },
    });
    if (seq !== requestSeq) return;
    renderStatus(data);
  } catch (err) {
    if (seq !== requestSeq) return;
    const reason = err?.name === "AbortError" ? `${label} timed out` : `${label} failed: ${err?.message || "network error"}`;
    renderDisconnected(reason);
  } finally {
    adminActionInFlight = false;
    if (syncBtn) syncBtn.disabled = false;
    if (pauseBtn) pauseBtn.disabled = false;
  }
}

syncBtn.addEventListener("click", () => postAction("/api/sync", "Sync"));
pauseBtn.addEventListener("click", () =>
  postAction(currentPaused ? "/api/resume" : "/api/pause", currentPaused ? "Resume" : "Pause")
);

copyMirrorBtn?.addEventListener("click", async () => {
  if (!currentMirrorUrl) return;
  try {
    await navigator.clipboard.writeText(currentMirrorUrl);
    copyMirrorBtn.textContent = "Copied";
    setTimeout(() => {
      copyMirrorBtn.textContent = "Copy local mirror address";
    }, 1800);
  } catch {
    copyMirrorBtn.textContent = "Copy failed";
  }
});

exportDiagBtn?.addEventListener("click", () => {
  if (!latestSanitizedSnapshot) return;
  const payload = {
    ...latestSanitizedSnapshot,
    exported_at: new Date().toISOString(),
  };
  const blob = new Blob([JSON.stringify(payload, null, 2) + "\n"], {
    type: "application/json;charset=utf-8",
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "proofcam-observatory-diagnostics.json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

refresh();
setInterval(refresh, 5000);
