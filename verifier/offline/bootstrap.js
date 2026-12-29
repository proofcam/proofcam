/**
 * ProofCam Cold-Start-Safe Offline Verifier Bootstrap (`/offline/bootstrap.js` — Milestone H30.1.1 P1-2).
 *
 * Zero-dependency entrypoint loaded by `/offline/index.html`:
 * - Registers `/offline/sw.js` (`scope: "/offline/"`, `updateViaCache: "none"`) with offline cold-boot fallback.
 * - Detects first-install failures explicitly so UI NEVER hangs on "Checking…".
 * - Runs active-worker `CHECK_READINESS` (including SHA-256 verification of cached security-critical modules).
 * - Wires safe repair (never deletes existing offline cache while offline or before replacement validates!).
 * - Dynamically imports `/offline/offline-app.js` inside `try/catch` so if `/dsp.js` or any module was
 *   evicted BEFORE cold start, the user STILL gets an immediate, actionable `"Needs repair"` UI!
 */

const $ = (id) => document.getElementById(id);

const bootEls = {
  readinessPill: $("readinessPill"),
  repairCacheBtn: $("repairCacheBtn"),
  updateBanner: $("updateBanner"),
  updateNowBtn: $("updateNowBtn"),
  updateLaterBtn: $("updateLaterBtn"),
  evictedBanner: $("evictedBanner"),
  evictedBannerText: $("evictedBannerText"),
  errorBox: $("errorBox"),
};

const bootState = {
  swRegistration: null,
  waitingWorker: null,
  dismissedWaitingWorker: null,
  pendingReloadForUpdate: false,
  isVerifyingProvider: () => false,
  readinessListeners: new Set(),
  appLoaded: false,
  appLoadPromise: null,
  readinessInfo: {
    ready: false,
    releaseId: null,
    environment: "development",
    verifierVersion: "H30.1.1",
    installedAtISO: null,
    assetCount: 0,
    missingPaths: [],
    corruptedPaths: [],
  },
};

function isReadyForVerification() {
  const st = bootState.readinessInfo;
  const missing = Array.isArray(st.missingPaths) ? st.missingPaths : [];
  const corrupted = Array.isArray(st.corruptedPaths) ? st.corruptedPaths : [];
  return Boolean(st.ready && missing.length === 0 && corrupted.length === 0);
}

function applyBlockedUIState(blocked) {
  window.__proofcamOfflineBlocked = Boolean(blocked);
  const ids = ["verifyOfflineBtn", "chooseMediaBtn", "choosePassportBtn", "linkInput"];
  for (const id of ids) {
    const el = $(id);
    if (el && blocked) el.disabled = true;
  }
}

function showBootError(msg) {
  if (!bootEls.errorBox) return;
  if (!msg) {
    bootEls.errorBox.textContent = "";
    bootEls.errorBox.classList.add("hidden");
    return;
  }
  bootEls.errorBox.textContent = msg;
  bootEls.errorBox.classList.remove("hidden");
}

function syncUpdateBanner() {
  if (!bootEls.updateBanner) return;
  const busy = Boolean(bootState.isVerifyingProvider());
  if (!busy && bootState.waitingWorker && bootState.waitingWorker !== bootState.dismissedWaitingWorker) {
    bootEls.updateBanner.classList.remove("hidden");
  } else {
    bootEls.updateBanner.classList.add("hidden");
  }
}

async function ensureOfflineAppLoaded() {
  if (bootState.appLoaded) return;
  if (bootState.appLoadPromise) return bootState.appLoadPromise;
  if (!isReadyForVerification()) return;
  bootState.appLoadPromise = (async () => {
    try {
      await import("/offline/offline-app.js");
      bootState.appLoaded = true;
      window.__proofcamOfflineAppLoaded = true;
      setReadinessUI(bootState.readinessInfo);
    } catch (err) {
      const missing = bootState.readinessInfo.missingPaths?.length
        ? bootState.readinessInfo.missingPaths
        : ["offline-app-module"];
      setReadinessUI({
        ...bootState.readinessInfo,
        ready: false,
        missingPaths: missing,
        coldImportFailed: true,
      });
      showBootError("A required offline verifier module is missing from cache. Reconnect once and tap Repair.");
    } finally {
      bootState.appLoadPromise = null;
    }
  })();
  return bootState.appLoadPromise;
}

function setReadinessUI(status) {
  bootState.readinessInfo = { ...bootState.readinessInfo, ...status };
  const missing = Array.isArray(status.missingPaths) ? status.missingPaths : [];
  const corrupted = Array.isArray(status.corruptedPaths) ? status.corruptedPaths : [];
  const readyOk = Boolean(status.ready && missing.length === 0 && corrupted.length === 0);

  applyBlockedUIState(!readyOk);
  for (const fn of bootState.readinessListeners) {
    try { fn(readyOk, bootState.readinessInfo); } catch {}
  }

  if (readyOk) {
    bootEls.readinessPill.dataset.state = "ready";
    bootEls.readinessPill.textContent = "Offline ready";
    bootEls.evictedBanner.classList.add("hidden");
    bootEls.repairCacheBtn.classList.add("hidden");
    return;
  }

  if (corrupted.length > 0) {
    bootEls.readinessPill.dataset.state = "evicted";
    bootEls.readinessPill.textContent = "Needs repair";
    bootEls.evictedBanner.classList.remove("hidden");
    bootEls.evictedBannerText.textContent =
      `Cached verifier integrity check failed (${corrupted.length} file(s)). Verification is disabled until repaired. Reconnect once and tap Repair.`;
    bootEls.repairCacheBtn.classList.remove("hidden");
    return;
  }

  if (missing.length > 0 && (navigator.serviceWorker?.controller || status.coldImportFailed)) {
    bootEls.readinessPill.dataset.state = "evicted";
    bootEls.readinessPill.textContent = "Needs repair";
    bootEls.evictedBanner.classList.remove("hidden");
    bootEls.evictedBannerText.textContent =
      `${missing.length} cached verifier file(s) missing. Verification is disabled until repaired. Reconnect once and tap Repair.`;
    bootEls.repairCacheBtn.classList.remove("hidden");
    return;
  }

  bootEls.readinessPill.dataset.state = "error";
  bootEls.readinessPill.textContent = status.label || "Not installed";
  bootEls.repairCacheBtn.classList.toggle("hidden", !navigator.onLine);
}

function queryWorkerReadiness(worker) {
  return new Promise((resolve) => {
    if (!worker) {
      resolve({ ready: false, missingPaths: [], corruptedPaths: [] });
      return;
    }
    const ch = new MessageChannel();
    const timer = setTimeout(() => resolve({ ready: false, missingPaths: ["timeout"], corruptedPaths: [] }), 4000);
    ch.port1.onmessage = (ev) => {
      clearTimeout(timer);
      resolve(ev.data || { ready: false, missingPaths: [], corruptedPaths: [] });
    };
    try {
      worker.postMessage({ type: "CHECK_READINESS" }, [ch.port2]);
    } catch {
      clearTimeout(timer);
      resolve({ ready: false, missingPaths: ["postMessage_failed"], corruptedPaths: [] });
    }
  });
}

function waitForWorkerSettled(worker, timeoutMs = 10000) {
  return new Promise((resolve) => {
    if (!worker || worker.state === "activated" || worker.state === "redundant") {
      resolve(worker?.state || "none");
      return;
    }
    const timer = setTimeout(() => resolve(worker.state), timeoutMs);
    const onChange = () => {
      if (worker.state === "installed" || worker.state === "activated" || worker.state === "redundant") {
        clearTimeout(timer);
        worker.removeEventListener("statechange", onChange);
        resolve(worker.state);
      }
    };
    worker.addEventListener("statechange", onChange);
  });
}

async function initServiceWorker() {
  if (!("serviceWorker" in navigator)) {
    setReadinessUI({ ready: false, label: "Browser unsupported" });
    return;
  }

  navigator.serviceWorker.addEventListener("controllerchange", () => {
    if (bootState.pendingReloadForUpdate) {
      window.location.reload();
    }
  });

  const attachRegistration = (reg) => {
    if (!reg) return;
    bootState.swRegistration = reg;
    const handleWaiting = (w) => {
      if (!w) return;
      bootState.waitingWorker = w;
      syncUpdateBanner();
    };
    if (reg.waiting) handleWaiting(reg.waiting);

    reg.addEventListener("updatefound", () => {
      const installing = reg.installing;
      if (!installing) return;
      installing.addEventListener("statechange", () => {
        if (installing.state === "installed") {
          if (navigator.serviceWorker.controller) {
            handleWaiting(installing);
          } else {
            queryWorkerReadiness(reg.active || installing).then((r) => {
              setReadinessUI(r);
              if (isReadyForVerification()) ensureOfflineAppLoaded();
            });
          }
        } else if (installing.state === "redundant" && !navigator.serviceWorker.controller && !reg.active) {
          setReadinessUI({ ready: false, label: "Install failed" });
          showBootError("Offline verifier failed integrity or trust validation and was not installed.");
        }
      });
    });
  };

  try {
    let reg = null;
    try {
      reg = await navigator.serviceWorker.register("/offline/sw.js", {
        scope: "/offline/",
        updateViaCache: "none",
      });
    } catch (regErr) {
      reg = await navigator.serviceWorker.getRegistration("/offline/");
      if (!reg) throw regErr;
    }
    attachRegistration(reg);

    // Wait for first-install worker to settle (explicitly catching install failure instead of hanging on .ready!)
    if (!navigator.serviceWorker.controller && !reg.active && reg.installing) {
      const finalState = await waitForWorkerSettled(reg.installing, 12000);
      if (finalState === "redundant") {
        setReadinessUI({ ready: false, label: "Install failed" });
        showBootError("Offline verifier installation was rejected by integrity or trust checks.");
        return;
      }
    }

    const active = navigator.serviceWorker.controller || reg.active || reg.waiting;
    if (!active) {
      setReadinessUI({ ready: false, label: "Not installed" });
      return;
    }
    const readiness = await queryWorkerReadiness(active);
    bootState.readinessInfo = readiness;
    if (!readiness.ready) {
      setReadinessUI(readiness);
    }
  } catch (err) {
    setReadinessUI({ ready: false, label: "Install failed" });
    showBootError(`Offline verifier could not install: ${err?.message || "unknown error"}`);
  }
}

bootEls.updateNowBtn?.addEventListener("click", async () => {
  if (bootState.isVerifyingProvider()) return;
  let target = bootState.waitingWorker || bootState.swRegistration?.waiting || null;
  if (!target && "serviceWorker" in navigator) {
    try {
      const reg = await navigator.serviceWorker.getRegistration("/offline/");
      target = reg?.waiting || null;
    } catch {}
  }
  if (!target) return;
  bootState.pendingReloadForUpdate = true;
  target.postMessage({ type: "SKIP_WAITING" });
});

bootEls.updateLaterBtn?.addEventListener("click", () => {
  bootState.dismissedWaitingWorker = bootState.waitingWorker;
  bootEls.updateBanner?.classList.add("hidden");
});

// Safe repair: NEVER destroys the existing cache while offline or before a replacement validates!
bootEls.repairCacheBtn?.addEventListener("click", async () => {
  if (bootState.isVerifyingProvider()) return;
  if (!navigator.onLine) {
    showBootError("Cannot repair offline. Reconnect to the internet first; your existing cached files were preserved.");
    return;
  }
  try {
    const reg = bootState.swRegistration || (await navigator.serviceWorker.getRegistration("/offline/"));
    if (reg) {
      await reg.update();
      const candidate = reg.installing || reg.waiting;
      if (candidate) {
        // Red-Team C P1-8: Arm pending reload BEFORE awaiting settle so auto-skipWaiting never misses controllerchange!
        bootState.pendingReloadForUpdate = true;
        const settled = await waitForWorkerSettled(candidate, 12000);
        if (settled === "redundant") {
          bootState.pendingReloadForUpdate = false;
          throw new Error("Replacement verifier failed integrity validation; existing installation preserved.");
        }
        if (settled === "activated") {
          window.location.reload();
          return;
        }
        candidate.postMessage({ type: "SKIP_WAITING" });
        return;
      }
      // If SW version is identical but local cache was evicted, ask active SW to re-install transactionally
      const active = navigator.serviceWorker.controller || reg.active;
      if (active) {
        const repairRes = await new Promise((resolve) => {
          const ch = new MessageChannel();
          const timer = setTimeout(() => resolve({ ok: false, error: "Repair timed out" }), 12000);
          ch.port1.onmessage = (ev) => {
            clearTimeout(timer);
            resolve(ev.data || { ok: false, error: "Invalid repair reply" });
          };
          active.postMessage({ type: "REPAIR_CACHE" }, [ch.port2]);
        });
        if (!repairRes.ok) {
          throw new Error(repairRes.error || "Repair failed while fetching verified files.");
        }
        window.location.reload();
        return;
      }
    }
    window.location.reload();
  } catch (err) {
    showBootError(`Repair did not complete: ${err?.message || "unknown error"}. Existing cache preserved.`);
  }
});

// Expose bootstrap bridge for offline-app.js + CDP audits (read-only status, zero secrets!)
window.__proofcamOfflineBootstrap = {
  getReadinessInfo: () => ({ ...bootState.readinessInfo }),
  isReadyForVerification,
  onReadinessChange: (fn) => {
    if (typeof fn === "function") bootState.readinessListeners.add(fn);
  },
  setVerifyingProvider: (fn) => {
    bootState.isVerifyingProvider = typeof fn === "function" ? fn : () => false;
  },
  syncUpdateBanner,
};

window.__proofcamOfflineStatus = async () => {
  const active = navigator.serviceWorker?.controller || bootState.swRegistration?.active || null;
  const readiness = await queryWorkerReadiness(active);
  setReadinessUI(readiness);
  return readiness;
};

async function start() {
  window.__proofcamOfflineAppLoaded = false;
  applyBlockedUIState(true);
  await initServiceWorker();
  // H30.1.1 Round 70 P0: NEVER load or execute the verification engine if integrity/readiness failed!
  if (!isReadyForVerification()) {
    applyBlockedUIState(true);
    return;
  }
  await ensureOfflineAppLoaded();
}

start();
