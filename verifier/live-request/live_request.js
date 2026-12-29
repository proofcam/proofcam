/**
 * ProofCam Live Proof Request Landing Controller (`verifier/live-request/live_request.js` — Hardened H85.1).
 * Zero inline scripts, zero innerHTML, strict 32-hex ID validation, 8s fetch timeout,
 * safe interval lifecycle (zero TDZ ReferenceError), and foreground refresh.
 */

const $ = (id) => document.getElementById(id);
const REQ_ID_RE = /^\/live-request\/([0-9a-f]{32})\/?$/i;

let countdownTimer = null;

function stopTimer() {
  if (countdownTimer !== null) {
    clearInterval(countdownTimer);
    countdownTimer = null;
  }
}

function sanitizeText(raw, maxLen = 120) {
  if (typeof raw !== "string") return "";
  return Array.from(
    raw
      .replace(/[\u0000-\u001F\u007F-\u009F\u061C\u200B-\u200F\u2028-\u202E\u2060-\u206F\uFEFF]/gu, "")
      .trim()
  )
    .slice(0, maxLen)
    .join("");
}

function showError(title, desc) {
  stopTimer();
  $("lrLoadingCard").classList.add("hidden");
  $("lrDetailCard").classList.add("hidden");
  $("lrErrorTitle").textContent = title;
  $("lrErrorDesc").textContent = desc;
  $("lrErrorCard").classList.remove("hidden");
}

function formatRemaining(ms) {
  if (!Number.isFinite(ms) || ms <= 0) return "Expired";
  const totalSec = Math.ceil(ms / 1000);
  const m = Math.floor(totalSec / 60);
  const s = totalSec % 60;
  return `${m}:${String(s).padStart(2, "0")} left`;
}

async function loadRequest() {
  stopTimer();
  const m = location.pathname.match(REQ_ID_RE);
  if (!m) {
    showError("Invalid live proof request link", "Check the link and try again.");
    return;
  }
  const reqId = m[1].toLowerCase();
  const ctrl = new AbortController();
  const timeout = setTimeout(() => ctrl.abort(), 8000);
  try {
    const res = await fetch(`/api/live-requests/${reqId}`, {
      method: "GET",
      credentials: "omit",
      redirect: "error",
      headers: { Accept: "application/json" },
      signal: ctrl.signal,
    });
    if (res.status === 404) {
      showError("Live proof request not found", "This 5-minute request link does not exist or has already been cleaned up.");
      return;
    }
    if (!res.ok) {
      showError("Could not load request", `Server returned HTTP ${res.status}. Please try again.`);
      return;
    }
    const data = await res.json();
    const status = String(data.status || "expired");
    const promptText = sanitizeText(data.prompt_text || "Take a fresh live photo right now", 120);
    const expected = data.expected_handle ? sanitizeText(data.expected_handle, 40) : "";

    $("lrLoadingCard").classList.add("hidden");
    $("lrErrorCard").classList.add("hidden");
    $("lrDetailCard").classList.remove("hidden");
    $("lrPromptOut").textContent = promptText;

    const pill = $("lrStatusPill");
    pill.dataset.status = status;
    pill.textContent =
      status === "pending"
        ? "WAITING FOR CAPTURE"
        : status === "fulfilled"
          ? "RESPONSE REGISTERED"
          : "REQUEST EXPIRED";

    if (expected) {
      $("lrExpectedOut").textContent = `Requested from ${expected}`;
      $("lrExpectedOut").classList.remove("hidden");
      $("lrVerifyBtn").href = `/?expected=${encodeURIComponent(expected)}`;
    } else {
      $("lrExpectedOut").classList.add("hidden");
      $("lrVerifyBtn").href = "/";
    }

    const appBtn = $("lrOpenAppBtn");
    if (status === "pending") {
      appBtn.href = `proofcam://live-request/${reqId}`;
      appBtn.classList.remove("hidden");
    } else {
      appBtn.classList.add("hidden");
    }

    const meta = $("lrMetaList");
    meta.replaceChildren();
    const addRow = (k, v) => {
      const dt = document.createElement("dt");
      dt.textContent = k;
      const dd = document.createElement("dd");
      dd.textContent = v;
      meta.append(dt, dd);
    };
    addRow("Request ID", reqId.slice(0, 12) + "…");
    addRow("Issued", sanitizeText(data.issued_at || "", 40));
    addRow("Expires", sanitizeText(data.expires_at || "", 40));

    const expMs = Date.parse(String(data.expires_at || ""));
    if (status === "pending" && Number.isFinite(expMs)) {
      const tick = () => {
        const rem = expMs - Date.now();
        $("lrTimer").textContent = formatRemaining(rem);
        if (rem <= 0) {
          pill.dataset.status = "expired";
          pill.textContent = "REQUEST EXPIRED";
          appBtn.classList.add("hidden");
          stopTimer();
          return false;
        }
        return true;
      };
      if (tick()) {
        countdownTimer = setInterval(tick, 1000);
      }
    } else {
      $("lrTimer").textContent = status === "fulfilled" ? "Response registered" : "Expired";
    }
  } catch {
    showError("Network error", "Could not reach ProofCam right now. Check your connection and try again.");
  } finally {
    clearTimeout(timeout);
  }
}

window.addEventListener("pagehide", stopTimer);
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") {
    loadRequest();
  }
});

loadRequest();
