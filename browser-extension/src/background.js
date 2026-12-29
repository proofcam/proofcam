/**
 * ProofCam Browser Extension — MV3 Background Coordinator (`background.js` — H90.1 / H90.3).
 *
 * Security & Privacy Invariants (Red-Team Hardened):
 * - Zero browsing observation, zero content scripts, zero persistent history, zero background fetches.
 * - Cross-browser clean handling: Promise-based `browser.*` APIs on Firefox vs callback-safe `chrome.*` on Chromium.
 * - `sidePanel.open()` / `sidebarAction.open()` is invoked SYNCHRONOUSLY inside `contextMenus.onClicked`
 *   to preserve transient user activation.
 * - Pending right-click selections live strictly in volatile worker memory with a 30s TTL,
 *   keyed by windowId + `crypto.randomUUID()` jobId (resilient to MV3 worker restarts!),
 *   never broadcast `srcUrl` across windows (notifies only `{ jobId, windowId }` so ONLY the matching
 *   extension panel claims `srcUrl`), and validate `sender.url` strictly to `panel/`.
 */

const isBrowserPromiseApi = typeof browser !== "undefined";
const api = isBrowserPromiseApi ? browser : chrome;
const MENU_ID = "proofcam-check-image";
const PENDING_TTL_MS = 30_000;
const MAX_SRC_URL_CHARS = 40_000_000; // Caps oversized data: URIs before IPC/memory retention

/** @type {Map<number, { jobId: string, windowId: number, tabId: number | null, srcUrl: string, createdAt: number }>} */
const pendingByWindow = new Map();

function pruneExpired() {
  const now = Date.now();
  for (const [winId, job] of pendingByWindow.entries()) {
    if (now - job.createdAt > PENDING_TTL_MS) {
      pendingByWindow.delete(winId);
    }
  }
}

function openFallbackTab() {
  try {
    const res = api.tabs?.create?.({ url: api.runtime.getURL("panel/index.html") });
    if (res && typeof res.catch === "function") res.catch(() => {});
  } catch {}
}

function registerContextMenu() {
  const createProps = {
    id: MENU_ID,
    title: "Check with ProofCam",
    contexts: ["image"],
  };
  try {
    if (isBrowserPromiseApi) {
      Promise.resolve(api.contextMenus.removeAll())
        .then(() => api.contextMenus.create(createProps))
        .catch(() => {});
    } else {
      api.contextMenus.removeAll(() => {
        void api.runtime.lastError;
        api.contextMenus.create(createProps, () => {
          void api.runtime.lastError;
        });
      });
    }
  } catch {}
}

function configureSidePanelBehavior() {
  try {
    if (api.sidePanel && typeof api.sidePanel.setPanelBehavior === "function") {
      Promise.resolve(api.sidePanel.setPanelBehavior({ openPanelOnActionClick: true })).catch(() => {});
    }
  } catch {}
}

function notifyPanelsJobAvailable(jobId, windowId) {
  const payload = { type: "PROOFCAM_JOB_AVAILABLE", jobId, windowId };
  try {
    if (isBrowserPromiseApi) {
      Promise.resolve(api.runtime.sendMessage(payload)).catch(() => {});
    } else {
      api.runtime.sendMessage(payload, () => {
        void api.runtime.lastError;
      });
    }
  } catch {}
}

api.runtime.onInstalled.addListener(() => {
  registerContextMenu();
  configureSidePanelBehavior();
});

api.runtime.onStartup?.addListener(() => {
  registerContextMenu();
  configureSidePanelBehavior();
});

api.action?.onClicked?.addListener((tab) => {
  if (api.sidebarAction && typeof api.sidebarAction.open === "function") {
    try {
      Promise.resolve(api.sidebarAction.open()).catch(() => openFallbackTab());
      return;
    } catch {
      openFallbackTab();
      return;
    }
  }
  if (api.sidePanel && typeof api.sidePanel.open === "function" && typeof tab?.windowId === "number" && tab.windowId >= 0) {
    Promise.resolve(api.sidePanel.open({ windowId: tab.windowId })).catch(() => openFallbackTab());
    return;
  }
  openFallbackTab();
});

api.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId !== MENU_ID) return;
  if (!info.srcUrl || typeof info.srcUrl !== "string") return;

  const windowId = typeof tab?.windowId === "number" && tab.windowId >= 0 ? tab.windowId : -1;
  const tabId = typeof tab?.id === "number" && tab.id >= 0 ? tab.id : null;

  // 1. Open side panel / sidebar IMMEDIATELY inside the user-gesture callback (ZERO awaits before open!)
  if (api.sidePanel && typeof api.sidePanel.open === "function" && (tabId != null || windowId >= 0)) {
    const target = tabId != null ? { tabId } : { windowId };
    try {
      Promise.resolve(api.sidePanel.open(target)).catch(() => openFallbackTab());
    } catch {
      openFallbackTab();
    }
  } else if (api.sidebarAction && typeof api.sidebarAction.open === "function") {
    try {
      Promise.resolve(api.sidebarAction.open()).catch(() => openFallbackTab());
    } catch {
      openFallbackTab();
    }
  } else {
    openFallbackTab();
  }

  // 2. Reject oversized data: URIs immediately before retaining in memory
  const srcUrl = info.srcUrl.length > MAX_SRC_URL_CHARS ? "data:oversized" : info.srcUrl;

  pruneExpired();
  const jobId =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;

  pendingByWindow.set(windowId, {
    jobId,
    windowId,
    tabId,
    srcUrl,
    createdAt: Date.now(),
  });

  // 3. Notify already-open panels WITHOUT broadcasting srcUrl; only the matching window claims it!
  notifyPanelsJobAvailable(jobId, windowId);
});

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Strictly accept messages ONLY from our own packaged panel/ pages!
  const expectedPanelPrefix = api.runtime.getURL("panel/");
  if (!sender || sender.id !== api.runtime.id || !String(sender.url || "").startsWith(expectedPanelPrefix)) {
    return false;
  }
  if (!msg || typeof msg !== "object") return false;

  if (msg.type === "PROOFCAM_PANEL_READY") {
    pruneExpired();
    const senderWinId = typeof sender.tab?.windowId === "number" && sender.tab.windowId >= 0 ? sender.tab.windowId : null;
    const reqWinId = senderWinId != null ? senderWinId : typeof msg.windowId === "number" ? msg.windowId : -1;
    // Strict per-window ownership: never let windowId -1 steal a specific window's job!
    const job = pendingByWindow.get(reqWinId) || null;
    if (job) {
      pendingByWindow.delete(job.windowId);
      sendResponse({
        ok: true,
        job: { jobId: job.jobId, windowId: job.windowId, srcUrl: job.srcUrl },
      });
    } else {
      sendResponse({ ok: true, job: null });
    }
    return false;
  }

  return false;
});

api.windows?.onRemoved?.addListener((windowId) => {
  pendingByWindow.delete(windowId);
});
