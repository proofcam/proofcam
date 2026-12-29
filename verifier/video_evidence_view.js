/**
 * ProofCam Shared Film Candy Video Evidence Inspector (`verifier/video_evidence_view.js` — Milestone H36.1).
 *
 * Pure first-party presentation component shared by BOTH `/` (online verifier) and `/offline/`
 * (installed Offline Verifier PWA).
 *
 * Strict architectural boundaries:
 * - ZERO receipt fetching, capability handling, trust-root selection, or verdict reclassification.
 * - Strictly renders the already-computed `timeline` & `audioNote` passed by the caller.
 * - Single shared `buildExactPresentationSegments(refSegments)` translator used by ALL exact paths
 *   (online watermark, online link, offline watermark, offline link).
 * - Strict millisecond-accurate Original Recording Context Bar (never mixes segment counts with durations,
 *   never inflates narrow matching windows!).
 * - Strict thumbnail lifecycle: clears canvas before every seek and on `destroy()`, cancels superseded
 *   listeners/timers, verifies `seeking === false` and observed `currentTime` before drawing, retains
 *   ZERO RGBA frame buffers, and restricts automatic selection scrolling strictly to the horizontal strip.
 * - Privacy honesty: never fabricates an original comparison image from visual descriptors.
 */

export function formatEvidenceTimecode(sec) {
  const s = Math.max(0, Math.floor(Number(sec) || 0));
  const mm = String(Math.floor(s / 60)).padStart(2, "0");
  const ss = String(s % 60).padStart(2, "0");
  return `${mm}:${ss}`;
}

export function formatEvidenceTimecodeMs(ms, { forceTenths = false } = {}) {
  const clamped = Math.max(0, Math.round(Number(ms) || 0));
  const wholeSec = Math.floor(clamped / 1000);
  const tenths = Math.floor((clamped % 1000) / 100);
  const mm = String(Math.floor(wholeSec / 60)).padStart(2, "0");
  const ss = String(wholeSec % 60).padStart(2, "0");
  return !forceTenths && tenths === 0 ? `${mm}:${ss}` : `${mm}:${ss}.${tenths}`;
}

/**
 * Preserves all significant millisecond digits (e.g. 6200 -> 00:06.2, 6250 -> 00:06.25, 6299 -> 00:06.299)
 * for technical evidence & exact duration readouts (Astra Round 79 P2-A).
 */
export function formatEvidenceTimecodePreciseMs(ms) {
  const clamped = Math.max(0, Math.round(Number(ms) || 0));
  const wholeSec = Math.floor(clamped / 1000);
  const remMs = clamped % 1000;
  const mm = String(Math.floor(wholeSec / 60)).padStart(2, "0");
  const ss = String(wholeSec % 60).padStart(2, "0");
  if (remMs === 0) return `${mm}:${ss}`;
  const frac = String(remMs).padStart(3, "0").replace(/0+$/, "");
  return `${mm}:${ss}.${frac}`;
}

/**
 * Translates already-verified signed CBOR `VideoSegmentV1` records into exact presentation segments.
 * Used identically across online watermark, online link, offline watermark, and offline link exact paths!
 */
export function buildExactPresentationSegments(refSegments) {
  if (!Array.isArray(refSegments)) return [];
  return refSegments.map((seg, i) => {
    const get = (k) => (seg instanceof Map ? seg.get(k) : seg?.[k]);
    const idx = Number(get("i") ?? i);
    const sMs = Number(get("s") ?? idx * 1000);
    const eMs = Number(get("e") ?? (idx + 1) * 1000);
    const aMs = Number(get("a") ?? Math.floor((sMs + eMs) / 2));
    return {
      index: idx,
      candSec: idx,
      startMs: sMs,
      endMs: eMs,
      anchorMs: aMs,
      anchorSec: aMs / 1000.0,
      sourceSec: idx,
      status: "exact",
    };
  });
}

function formatSegmentLabel(seg, idx) {
  if (typeof seg.startMs === "number" && typeof seg.endMs === "number") {
    const durMs = seg.endMs - seg.startMs;
    if (durMs !== 1000 || seg.startMs % 1000 !== 0) {
      return `${formatEvidenceTimecodeMs(seg.startMs, { forceTenths: true })}–${formatEvidenceTimecodeMs(seg.endMs, { forceTenths: true })}`;
    }
    return formatEvidenceTimecode(seg.startMs / 1000);
  }
  return formatEvidenceTimecode(seg.candSec ?? idx);
}

function normalizeSegmentStatus(seg, isExact) {
  if (isExact || seg.status === "exact") return "exact";
  if (seg.status === "matched") return "matched";
  if (seg.status === "outside_source") return "outside_source";
  return "altered";
}

function segmentStatusCopy(status) {
  switch (status) {
    case "exact":
      return { pill: "Exact match", aria: "exact match", icon: "✓" };
    case "matched":
      return { pill: "Visual match", aria: "visual match", icon: "✓" };
    case "outside_source":
      return { pill: "Outside original", aria: "outside signed recording", icon: "!" };
    default:
      return { pill: "Difference detected", aria: "visual difference detected", icon: "!" };
  }
}

function scrollSegmentStripHorizontally(stripEl, btnEl) {
  if (!stripEl || !btnEl) return;
  const targetLeft = Math.max(0, btnEl.offsetLeft - Math.max(0, (stripEl.clientWidth - btnEl.offsetWidth) / 2));
  try {
    stripEl.scrollLeft = targetLeft;
  } catch {}
}

export function createVideoEvidenceView({
  container,
  videoElement = null,
  timeline = null,
  audioNote = "",
  exactFileMatch = false,
  alignmentAmbiguous = false,
  headerId = "",
  barId = "",
  legendId = "",
  audioId = "",
  segmentButtonClass = "vt-seg",
} = {}) {
  if (!container) {
    return { selectSegment() {}, destroy() {} };
  }

  const segments = Array.isArray(timeline?.segments) ? timeline.segments : [];
  if (!timeline || segments.length === 0) {
    container.classList.add("hidden");
    container.replaceChildren();
    return { selectSegment() {}, destroy() {} };
  }

  const isExact = Boolean(exactFileMatch || timeline.isExact);
  const isAmbiguous = Boolean(alignmentAmbiguous || timeline.alignmentAmbiguous);
  let destroyed = false;
  let seekGen = 0;
  let activeSeekCleanup = null;

  container.classList.remove("hidden");

  const root = document.createElement("div");
  root.className = "vev-root";

  // 1. Header row
  const headerRow = document.createElement("div");
  headerRow.className = "vev-header";
  const hdrTitle = document.createElement("div");
  hdrTitle.className = "vev-kicker";
  if (headerId) hdrTitle.id = headerId;
  hdrTitle.textContent = timeline.header || (isExact ? "EXACT SIGNED VIDEO TIMELINE" : "SAMPLED VIDEO EVIDENCE TIMELINE");

  const hdrCount = document.createElement("span");
  hdrCount.className = "vev-count";
  const matchedCnt = Number.isFinite(timeline.matchedCount)
    ? timeline.matchedCount
    : segments.filter((s) => {
        const st = normalizeSegmentStatus(s, isExact);
        return st === "exact" || st === "matched";
      }).length;
  hdrCount.textContent = `${matchedCnt}/${segments.length} matched`;
  headerRow.append(hdrTitle, hdrCount);
  root.append(headerRow);

  // 2. Original Recording Context Bar (strictly millisecond-accurate, never inflates narrow windows!)
  const rawDurMs = Number(
    timeline.sourceDurationMs ||
      (Number.isFinite(timeline.sourceDurationSec) ? Math.round(timeline.sourceDurationSec * 1000) : 0)
  );
  const rawStartMs = Number.isFinite(timeline.sourceStartMs)
    ? timeline.sourceStartMs
    : Number.isFinite(timeline.sourceStartSec)
      ? Math.round(timeline.sourceStartSec * 1000)
      : null;
  const rawEndMs = Number.isFinite(timeline.sourceEndMs)
    ? timeline.sourceEndMs
    : Number.isFinite(timeline.sourceEndSec)
      ? Math.min(rawDurMs || Infinity, Math.round(timeline.sourceEndSec * 1000))
      : null;

  if (!isAmbiguous && rawDurMs > 0 && rawStartMs !== null && rawEndMs !== null && rawEndMs > rawStartMs) {
    const clampedStartMs = Math.max(0, Math.min(rawDurMs, rawStartMs));
    const clampedEndMs = Math.max(clampedStartMs, Math.min(rawDurMs, rawEndMs));

    const ctxWrap = document.createElement("div");
    ctxWrap.className = "vev-context-wrap";

    const ctxTop = document.createElement("div");
    ctxTop.className = "vev-context-top";
    const ctxLabel = document.createElement("span");
    ctxLabel.textContent = `ORIGINAL RECORDING · ${formatEvidenceTimecodePreciseMs(rawDurMs)}`;
    const ctxRange = document.createElement("span");
    ctxRange.className = "vev-context-range";
    ctxRange.textContent = `${formatEvidenceTimecodePreciseMs(clampedStartMs)}–${formatEvidenceTimecodePreciseMs(clampedEndMs)}`;
    ctxTop.append(ctxLabel, ctxRange);

    const track = document.createElement("div");
    track.className = "vev-context-track";
    track.setAttribute("aria-hidden", "true");
    const fill = document.createElement("div");
    const hasAltered = segments.some((s) => {
      const st = normalizeSegmentStatus(s, isExact);
      return st === "altered" || st === "outside_source";
    });
    fill.className = `vev-context-fill ${isExact ? "exact" : hasAltered ? "altered" : "matched"}`;
    const leftPct = (clampedStartMs / rawDurMs) * 100;
    const widthPct = Math.max(0, Math.min(100 - leftPct, ((clampedEndMs - clampedStartMs) / rawDurMs) * 100));
    fill.style.left = `${leftPct.toFixed(3)}%`;
    fill.style.width = `${widthPct.toFixed(3)}%`;
    track.append(fill);

    ctxWrap.append(ctxTop, track);
    root.append(ctxWrap);
  } else if (isAmbiguous) {
    const ambigNote = document.createElement("div");
    ambigNote.className = "vev-ambig-note";
    ambigNote.textContent = "Original position in the signed recording could not be uniquely pinned (repetitive or static framing).";
    root.append(ambigNote);
  }

  // 3. Interactive Segment Strip (>= 56x44 touch targets + keyboard Left/Right/Home/End + mobile swipe hint)
  const stripHeader = document.createElement("div");
  stripHeader.className = "vev-strip-header";
  const stripLabel = document.createElement("div");
  stripLabel.className = "vev-strip-label";
  stripLabel.textContent = "Explore sampled frames";
  stripHeader.append(stripLabel);
  if (segments.length > 4) {
    const swipeHint = document.createElement("span");
    swipeHint.className = "vev-swipe-hint";
    swipeHint.textContent = "Swipe to explore all sampled frames";
    stripHeader.append(swipeHint);
  }
  root.append(stripHeader);

  const bar = document.createElement("div");
  bar.className = "vev-bar";
  if (barId) bar.id = barId;
  bar.setAttribute("role", "group");
  bar.setAttribute("aria-label", "Sampled video evidence segments");
  root.append(bar);

  // 4. Selected-Frame Inspector Card (canvas thumbnail + honest timestamp & disclosure)
  const inspector = document.createElement("div");
  inspector.className = "vev-inspector";
  inspector.setAttribute("aria-live", "polite");

  const thumbCol = document.createElement("div");
  thumbCol.className = "vev-thumb-col";
  const canvas = document.createElement("canvas");
  canvas.className = "vev-thumb-canvas";
  canvas.width = 192;
  canvas.height = 108;
  canvas.setAttribute("aria-label", "Selected sampled video frame preview");
  const thumbStatus = document.createElement("div");
  thumbStatus.className = "vev-thumb-status";
  thumbStatus.textContent = "Loading sampled frame…";
  thumbCol.append(canvas, thumbStatus);

  const metaCol = document.createElement("div");
  metaCol.className = "vev-meta-col";
  const metaTop = document.createElement("div");
  metaTop.className = "vev-meta-top";
  const metaTitle = document.createElement("strong");
  metaTitle.className = "vev-meta-title";
  const metaBadge = document.createElement("span");
  metaBadge.className = "vev-meta-badge";
  metaTop.append(metaTitle, metaBadge);

  const metaTimes = document.createElement("div");
  metaTimes.className = "vev-meta-times";

  const metaNote = document.createElement("div");
  metaNote.className = "vev-meta-note";

  const techDetails = document.createElement("details");
  techDetails.className = "vev-tech-details";
  const techSummary = document.createElement("summary");
  techSummary.textContent = "Technical evidence";
  const techBody = document.createElement("div");
  techBody.className = "vev-tech-body";
  techDetails.append(techSummary, techBody);

  metaCol.append(metaTop, metaTimes, metaNote, techDetails);
  inspector.append(thumbCol, metaCol);
  root.append(inspector);

  // 5. Legend + Honest Audio Disclosure
  const legendEl = document.createElement("div");
  legendEl.className = "vev-legend";
  if (legendId) legendEl.id = legendId;
  legendEl.textContent = timeline.legend || "";
  if (legendEl.textContent) root.append(legendEl);

  if (audioNote) {
    const audioEl = document.createElement("div");
    audioEl.className = `vev-audio-note ${isExact ? "exact" : "derivative"}`;
    if (audioId) audioEl.id = audioId;
    audioEl.textContent = audioNote;
    root.append(audioEl);
  }

  container.replaceChildren(root);

  function clearCanvas(labelText) {
    const ctx = canvas.getContext("2d");
    if (ctx) {
      ctx.fillStyle = "#201C32";
      ctx.fillRect(0, 0, canvas.width, canvas.height);
    }
    thumbStatus.textContent = labelText || "";
    thumbStatus.classList.toggle("hidden", !labelText);
  }

  function cancelSeek() {
    seekGen += 1;
    if (typeof activeSeekCleanup === "function") {
      try { activeSeekCleanup(); } catch {}
      activeSeekCleanup = null;
    }
  }

  function drawFrame(vEl) {
    if (!vEl || vEl.readyState < 2 || !vEl.videoWidth) return false;
    const ctx = canvas.getContext("2d");
    if (!ctx) return false;
    ctx.fillStyle = "#201C32";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    const scale = Math.min(canvas.width / vEl.videoWidth, canvas.height / vEl.videoHeight);
    const dw = Math.round(vEl.videoWidth * scale);
    const dh = Math.round(vEl.videoHeight * scale);
    const dx = Math.floor((canvas.width - dw) / 2);
    const dy = Math.floor((canvas.height - dh) / 2);
    try {
      ctx.drawImage(vEl, dx, dy, dw, dh);
      return true;
    } catch {
      return false;
    }
  }

  function seekAndDraw(targetSec) {
    cancelSeek();
    clearCanvas("Loading sampled frame…");
    if (destroyed || !videoElement || !videoElement.src) {
      clearCanvas("Frame preview unavailable");
      return;
    }

    const gen = seekGen;
    const expectedSrc = videoElement.src;
    let clampedTarget = Math.max(0, Number(targetSec) || 0);
    let raf1 = null;
    let raf2 = null;
    let timer = null;

    const isStale = () => destroyed || gen !== seekGen || videoElement.src !== expectedSrc;

    const cleanup = () => {
      videoElement.removeEventListener("loadedmetadata", onMeta);
      videoElement.removeEventListener("seeked", onSeeked);
      videoElement.removeEventListener("error", onErr);
      if (timer !== null) { clearTimeout(timer); timer = null; }
      if (raf1 !== null) { cancelAnimationFrame(raf1); raf1 = null; }
      if (raf2 !== null) { cancelAnimationFrame(raf2); raf2 = null; }
      if (activeSeekCleanup === cleanup) activeSeekCleanup = null;
    };
    activeSeekCleanup = cleanup;

    const fail = () => {
      if (isStale()) return;
      cleanup();
      clearCanvas("Frame preview unavailable");
    };

    const commit = () => {
      if (isStale()) return;
      // P2-C: Confirm player is NOT mid-scrub and currentTime still matches the requested anchor!
      if (
        videoElement.seeking ||
        videoElement.readyState < 2 ||
        Math.abs(videoElement.currentTime - clampedTarget) > 0.45
      ) {
        fail();
        return;
      }
      cleanup();
      if (drawFrame(videoElement)) {
        thumbStatus.textContent = "";
        thumbStatus.classList.add("hidden");
      } else {
        clearCanvas("Frame preview unavailable");
      }
    };

    const onErr = () => fail();

    const onSeeked = () => {
      if (isStale()) return;
      videoElement.removeEventListener("seeked", onSeeked);
      raf1 = requestAnimationFrame(() => {
        if (isStale()) return;
        raf2 = requestAnimationFrame(() => {
          if (isStale()) return;
          commit();
        });
      });
    };

    const doSeek = () => {
      if (isStale()) return;
      const dur = Number.isFinite(videoElement.duration) && videoElement.duration > 0 ? videoElement.duration : null;
      const maxT = dur !== null ? Math.max(0, dur - 0.04) : Math.max(0, Number(targetSec) || 0);
      clampedTarget = Math.max(0, Math.min(maxT, Number(targetSec) || 0));
      videoElement.addEventListener("seeked", onSeeked, { once: true });
      try {
        videoElement.pause();
        if (Math.abs(videoElement.currentTime - clampedTarget) < 0.005 && videoElement.readyState >= 2 && !videoElement.seeking) {
          videoElement.removeEventListener("seeked", onSeeked);
          raf1 = requestAnimationFrame(() => commit());
        } else {
          videoElement.currentTime = clampedTarget;
        }
      } catch {
        fail();
      }
    };

    const onMeta = () => {
      if (isStale()) return;
      videoElement.removeEventListener("loadedmetadata", onMeta);
      doSeek();
    };

    videoElement.addEventListener("error", onErr, { once: true });
    timer = setTimeout(fail, 3000);

    if (videoElement.readyState >= 1) {
      doSeek();
    } else {
      videoElement.addEventListener("loadedmetadata", onMeta, { once: true });
    }
  }

  const buttons = [];

  function selectSegment(index, { focusBtn = false } = {}) {
    if (destroyed || index < 0 || index >= segments.length) return;
    const seg = segments[index];
    const btnEl = buttons[index];
    const status = normalizeSegmentStatus(seg, isExact);
    const copy = segmentStatusCopy(status);
    const label = formatSegmentLabel(seg, index);

    for (let i = 0; i < buttons.length; i++) {
      const active = i === index;
      buttons[i].classList.toggle("active", active);
      buttons[i].setAttribute("aria-pressed", active ? "true" : "false");
    }
    // P2-B: Scroll ONLY horizontally inside the strip (NEVER scroll the page vertically on auto-select!)
    scrollSegmentStripHorizontally(bar, btnEl);
    if (focusBtn) btnEl?.focus();

    metaTitle.textContent = `Your clip · ${label}`;
    metaBadge.className = `vev-meta-badge ${status}`;
    metaBadge.textContent = copy.pill;

    if (isAmbiguous) {
      metaTimes.textContent = "Original position omitted (ambiguous alignment)";
    } else if (status === "exact" && typeof seg.startMs === "number" && typeof seg.endMs === "number") {
      const fractional = (seg.endMs - seg.startMs) !== 1000 || seg.startMs % 1000 !== 0;
      const anchorStr = typeof seg.anchorMs === "number" ? ` · Signed anchor ${(seg.anchorMs / 1000).toFixed(2)}s` : "";
      metaTimes.textContent = `Original · ${formatEvidenceTimecodeMs(seg.startMs, { forceTenths: fractional })}–${formatEvidenceTimecodeMs(seg.endMs, { forceTenths: fractional })}${anchorStr}`;
    } else if (Number.isInteger(seg.sourceSec)) {
      metaTimes.textContent = `Original · ${formatEvidenceTimecode(seg.sourceSec)}`;
    } else {
      metaTimes.textContent = "No matching second in signed recording";
    }

    if (status === "altered" || status === "outside_source") {
      metaNote.textContent =
        "This sampled frame differs from the signed recording. Changes between sampled frames may be missed. ProofCam Passports never store or reconstruct original video frames.";
    } else if (status === "exact") {
      metaNote.textContent = "This recording matches the signed original file byte-for-byte.";
    } else {
      metaNote.textContent = "This sampled frame visually matches the signed recording. Frames between samples are not individually checked.";
    }

    const metrics = [];
    if (status === "exact") {
      metrics.push("SHA-256 byte-exact MP4 match");
      if (typeof seg.startMs === "number" && typeof seg.endMs === "number") {
        metrics.push(`signedWindow=${formatEvidenceTimecodePreciseMs(seg.startMs)}–${formatEvidenceTimecodePreciseMs(seg.endMs)}`);
      }
      if (typeof seg.anchorMs === "number") metrics.push(`signedAnchorMs=${seg.anchorMs}`);
    } else {
      if (typeof seg.tileMean === "number") metrics.push(`tileMean=${seg.tileMean}`);
      if (typeof seg.top2TileMean === "number") metrics.push(`top2TileMean=${seg.top2TileMean}`);
      if (typeof seg.divergentTiles === "number") metrics.push(`divergentTiles=${seg.divergentTiles}`);
    }
    techBody.textContent = metrics.join(" · ") || "No frame-level distance metrics reported.";

    const targetSec =
      typeof seg.anchorMs === "number"
        ? seg.anchorMs / 1000.0
        : Number.isFinite(seg.anchorSec)
          ? seg.anchorSec
          : (Number(seg.candSec ?? index)) + 0.5;
    seekAndDraw(targetSec);
  }

  const frag = document.createDocumentFragment();
  segments.forEach((seg, idx) => {
    const status = normalizeSegmentStatus(seg, isExact);
    const copy = segmentStatusCopy(status);
    const label = formatSegmentLabel(seg, idx);
    const btn = document.createElement("button");
    btn.type = "button";
    const compatClass = status === "outside_source" ? "outside" : status;
    btn.className = `vev-seg ${segmentButtonClass} ${compatClass}`;
    btn.dataset.candSec = String(seg.candSec ?? idx);
    btn.dataset.status = status;
    btn.setAttribute("aria-pressed", "false");
    btn.setAttribute("aria-label", `Jump to ${label}: ${copy.aria}`);
    btn.title = `${label} · ${copy.pill}`;

    const iconSpan = document.createElement("span");
    iconSpan.className = "vev-seg-icon";
    iconSpan.setAttribute("aria-hidden", "true");
    iconSpan.textContent = copy.icon;

    const timeSpan = document.createElement("span");
    timeSpan.className = "vev-seg-time";
    timeSpan.textContent = label;

    btn.append(iconSpan, timeSpan);
    btn.addEventListener("click", () => selectSegment(idx));
    btn.addEventListener("keydown", (e) => {
      let next = null;
      if (e.key === "ArrowRight") next = (idx + 1) % segments.length;
      else if (e.key === "ArrowLeft") next = (idx + segments.length - 1) % segments.length;
      else if (e.key === "Home") next = 0;
      else if (e.key === "End") next = segments.length - 1;
      if (next !== null) {
        e.preventDefault();
        selectSegment(next, { focusBtn: true });
      }
    });
    buttons.push(btn);
    frag.append(btn);
  });
  bar.replaceChildren(frag);

  // Flagship Amber UX: auto-select first differing sample, otherwise first sample!
  const firstFlagIdx = segments.findIndex((s) => {
    const st = normalizeSegmentStatus(s, isExact);
    return st === "altered" || st === "outside_source";
  });
  selectSegment(firstFlagIdx >= 0 ? firstFlagIdx : 0);

  return {
    selectSegment,
    destroy() {
      destroyed = true;
      cancelSeek();
      clearCanvas("");
      container.replaceChildren();
      container.classList.add("hidden");
    },
  };
}
