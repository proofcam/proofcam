/**
 * ProofCam Zero-Upload Browser Video Verifier (`verifier/video_verify.js`, Milestones H18.4–H18.7).
 *
 * Hardened H18.7 invariants (Astra Round 43–46 audits):
 * - Presentation-ready Mobile Safari frame extraction: mounts muted playsInline `<video>` in a
 *   1x1 visually hidden container, waits for `HAVE_CURRENT_DATA` (`readyState >= 2`), primes the
 *   decoder before anchor 0, waits for `requestVideoFrameCallback` / double-rAF paint completion,
 *   computes per-frame luma/alpha diagnostics, and retries unreliable transparent/stale reads once.
 * - Bounded-memory streaming extraction: decodes ONE anchor frame at a time (<= 960px long edge),
 *   uses single-channel luminance Float32 accumulators (~5.9 MiB combined), releases each RGBA immediately.
 * - Uses exact signed `anchorMs` (`seg.a`) from the encrypted `VideoReceiptV1` + bounded COHERENT
 *   global fractional-offset refinement (`sourceTime ≈ candidateTime + globalOffsetMs`) so iOS Photos
 *   Trim edit-list shifts and `AVAssetImageGenerator` tolerance never cause false amber flags on valid
 *   clips — while preserving strict single-offset tamper detection (never per-frame cherry-picking!).
 * - Strict zero-gap segment-plan validation, ambiguity uniqueness gate, and 1-anchor limited evidence gate.
 */

import { bytesEqual, sha256 } from "./cbor_cose.js";
import { computeMultiscaleV2, decodeTileWatermarkV2, evaluateMultiscaleV2 } from "./dsp.js";

export const MAX_VIDEO_BYTES = 128 * 1024 * 1024; // 128 MB local cap
export const MAX_VIDEO_DURATION_SECONDS = 30;
export const MAX_VIDEO_DIMENSION = 4096;
export const VIDEO_POLICY_V = 1;

const LEAF_DOMAIN = new TextEncoder().encode("proofcam-video-seg-v1");
const NODE_DOMAIN = new TextEncoder().encode("proofcam-video-node-v1");
const FRACTIONAL_OFFSETS_MS = [0, -83, 83, -167, 167, -250, 250];

export function isVideoFile(file) {
  if (!file) return false;
  const mime = String(file.type || "").toLowerCase();
  if (mime.startsWith("video/")) return true;
  const name = String(file.name || "").toLowerCase();
  return /\.(mp4|mov|m4v|webm)$/.test(name);
}

function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function cborHead(major, n) {
  if (n < 24) return Uint8Array.of((major << 5) | n);
  if (n < 0x100) return Uint8Array.of((major << 5) | 24, n);
  if (n < 0x10000) return Uint8Array.of((major << 5) | 25, (n >> 8) & 0xff, n & 0xff);
  return Uint8Array.of(
    (major << 5) | 26,
    (n >>> 24) & 0xff,
    (n >>> 16) & 0xff,
    (n >>> 8) & 0xff,
    n & 0xff
  );
}

function cborInt(v) {
  if (!Number.isSafeInteger(v)) throw new Error("Non-safe CBOR integer");
  return v >= 0 ? cborHead(0, v) : cborHead(1, -1 - v);
}

function cborText(s) {
  const b = new TextEncoder().encode(String(s));
  return concatBytes(cborHead(3, b.length), b);
}

function cborBytes(b) {
  const u8 = b instanceof Uint8Array ? b : new Uint8Array(b);
  return concatBytes(cborHead(2, u8.length), u8);
}

export function encodeCanonicalVideoSegmentCbor(seg) {
  const get = (k) => (seg instanceof Map ? seg.get(k) : seg[k]);
  const a = get("a");
  const e = get("e");
  const i = get("i");
  const s = get("s");
  const de = get("de");
  const vd = get("vd");
  if (
    typeof a !== "number" ||
    typeof e !== "number" ||
    typeof i !== "number" ||
    typeof s !== "number" ||
    typeof de !== "string" ||
    !(vd instanceof Uint8Array) ||
    vd.length !== 136
  ) {
    throw new Error("Malformed VideoSegmentV1 entry in video evidence");
  }
  return concatBytes(
    cborHead(5, 6),
    cborText("a"), cborInt(a),
    cborText("e"), cborInt(e),
    cborText("i"), cborInt(i),
    cborText("s"), cborInt(s),
    cborText("de"), cborText(de),
    cborText("vd"), cborBytes(vd)
  );
}

export async function computeVideoTimelineMerkleRoot(segments) {
  if (!Array.isArray(segments) || segments.length === 0) {
    return sha256(concatBytes(LEAF_DOMAIN, Uint8Array.of(0)));
  }
  let level = [];
  for (const seg of segments) {
    const segBytes = encodeCanonicalVideoSegmentCbor(seg);
    level.push(await sha256(concatBytes(LEAF_DOMAIN, segBytes)));
  }
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(await sha256(concatBytes(NODE_DOMAIN, left, right)));
    }
    level = next;
  }
  return level[0];
}

export function planVideoSegmentsMs(durationMs) {
  const clamped = Math.max(100, Math.min(MAX_VIDEO_DURATION_SECONDS * 1000, Math.round(durationMs)));
  const fullSecs = Math.floor(clamped / 1000);
  const remMs = clamped % 1000;
  const segCount = Math.max(1, Math.min(MAX_VIDEO_DURATION_SECONDS, fullSecs + (remMs >= 100 ? 1 : 0)));
  const plan = [];
  for (let i = 0; i < segCount; i++) {
    const startMs = i * 1000;
    const endMs = Math.min(clamped, (i + 1) * 1000);
    if (endMs <= startMs) break;
    const anchorMs = Math.floor((startMs + endMs) / 2);
    plan.push({ idx: i, startMs, endMs, anchorMs, anchorSec: anchorMs / 1000.0 });
  }
  return plan;
}

function waitForEvent(target, eventName, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error(`Timed out waiting for video ${eventName}`));
    }, timeoutMs);
    const onOk = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve();
    };
    const onErr = () => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error("This browser could not decode the selected video file (supported: H.264 MP4 / WebM)."));
    };
    function cleanup() {
      clearTimeout(timer);
      target.removeEventListener(eventName, onOk);
      target.removeEventListener("error", onErr);
    }
    target.addEventListener(eventName, onOk, { once: true });
    target.addEventListener("error", onErr, { once: true });
  });
}

function waitForPaintTurn(video, timeoutMs = 180) {
  return new Promise((resolve) => {
    let settled = false;
    let rvfcId = null;
    const finish = (mediaTime = null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (rvfcId !== null && typeof video.cancelVideoFrameCallback === "function") {
        try { video.cancelVideoFrameCallback(rvfcId); } catch {}
      }
      resolve(mediaTime);
    };
    const timer = setTimeout(() => finish(null), timeoutMs);
    if (typeof video.requestVideoFrameCallback === "function") {
      try {
        rvfcId = video.requestVideoFrameCallback((_now, meta) => {
          finish(typeof meta?.mediaTime === "number" ? meta.mediaTime : null);
        });
      } catch {
        // Fallback below
      }
    }
    // Always also resolve after two animation frames if video is paused and rVFC doesn't fire
    if (typeof requestAnimationFrame === "function") {
      requestAnimationFrame(() => requestAnimationFrame(() => finish(null)));
    } else {
      setTimeout(() => finish(null), 16);
    }
  });
}

function computeRgbaStats(rgba) {
  const pxCount = rgba.length >>> 2;
  if (pxCount === 0) return { lumaMean: 0, lumaStd: 0, transparentFrac: 1 };
  // Sample stride keeps stats O(<= 4096 pixels) -> <0.1ms per frame!
  const step = Math.max(1, Math.floor(pxCount / 4096));
  let sumY = 0;
  let sumY2 = 0;
  let transparent = 0;
  let n = 0;
  for (let px = 0; px < pxCount; px += step) {
    const p = px * 4;
    const y = 0.299 * rgba[p] + 0.587 * rgba[p + 1] + 0.114 * rgba[p + 2];
    sumY += y;
    sumY2 += y * y;
    if (rgba[p + 3] < 250) transparent++;
    n++;
  }
  const mean = sumY / n;
  const variance = Math.max(0, sumY2 / n - mean * mean);
  return {
    lumaMean: Number(mean.toFixed(1)),
    lumaStd: Number(Math.sqrt(variance).toFixed(1)),
    transparentFrac: Number((transparent / n).toFixed(3)),
  };
}

function finalizeLumaMeanToRgba(lumaSumBuf, count) {
  const n = lumaSumBuf.length;
  const out = new Uint8ClampedArray(n * 4);
  const inv = 1.0 / Math.max(1, count);
  for (let i = 0; i < n; i++) {
    const y = Math.max(0, Math.min(255, Math.round(lumaSumBuf[i] * inv)));
    const p = i * 4;
    out[p] = y;
    out[p + 1] = y;
    out[p + 2] = y;
    out[p + 3] = 255;
  }
  return out;
}

/**
 * Reusable presentation-safe local `<video>` frame decoder session (H18.7 P0):
 * - Mounts a 1x1 visually hidden `<video muted playsInline>` so iOS Safari WebKit reliably allocates
 *   its CoreMedia IOSurface before Canvas2D drawImage.
 * - Waits for `HAVE_CURRENT_DATA` (`readyState >= 2`) and primes the decoder before anchor 0.
 * - Clears canvas to transparent before every draw so an unpainted WebKit frame is IMMEDIATELY
 *   detected via `transparentFrac > 0.01` and retried cleanly (never silently corrupting anchor 0!).
 */
async function openVideoDecoderSession(fileOrBlob, isCancelled) {
  const blobUrl = URL.createObjectURL(fileOrBlob);
  const video = document.createElement("video");
  video.muted = true;
  video.playsInline = true;
  video.preload = "auto";
  video.crossOrigin = "anonymous";
  video.setAttribute("aria-hidden", "true");
  video.tabIndex = -1;
  // Mount 1x1 offscreen inside DOM so Mobile Safari reliably decodes video textures!
  let mountHost = null;
  if (typeof document !== "undefined" && document.body) {
    mountHost = document.createElement("div");
    mountHost.className = "sr-video-decoder-host";
    mountHost.appendChild(video);
    document.body.appendChild(mountHost);
  }

  function dispose() {
    try {
      video.pause();
      video.removeAttribute("src");
      video.load();
    } catch {}
    if (mountHost && mountHost.parentNode) {
      mountHost.parentNode.removeChild(mountHost);
    }
    URL.revokeObjectURL(blobUrl);
  }

  try {
    // Attach listeners BEFORE initiating load!
    const metaReady = video.readyState >= 1 ? Promise.resolve() : waitForEvent(video, "loadedmetadata", 15000);
    const dataReady = video.readyState >= 2 ? Promise.resolve() : waitForEvent(video, "loadeddata", 15000);
    video.src = blobUrl;
    video.load();
    await metaReady;
    if (isCancelled?.()) throw new Error("cancelled");

    const duration = Number(video.duration);
    if (!Number.isFinite(duration) || duration <= 0.1) {
      throw new Error("Could not read a valid video duration from this file.");
    }
    const durationMs = Math.round(duration * 1000);
    if (durationMs > MAX_VIDEO_DURATION_SECONDS * 1000 + 100) {
      throw new Error(
        `ProofCam Video V1 supports clips up to ${MAX_VIDEO_DURATION_SECONDS} seconds (selected clip is ${duration.toFixed(1)}s).`
      );
    }

    const natW = video.videoWidth || 0;
    const natH = video.videoHeight || 0;
    if (natW < 32 || natH < 32 || natW > MAX_VIDEO_DIMENSION || natH > MAX_VIDEO_DIMENSION) {
      throw new Error(`Unsupported video dimensions (${natW}×${natH}).`);
    }

    // Wait for HAVE_CURRENT_DATA (strictly required before seeking on iOS Safari!)
    await dataReady;
    if (isCancelled?.()) throw new Error("cancelled");

    const scale = Math.min(1.0, 960 / Math.max(natW, natH));
    const drawW = Math.max(32, Math.round(natW * scale));
    const drawH = Math.max(32, Math.round(natH * scale));
    const canvas = document.createElement("canvas");
    canvas.width = drawW;
    canvas.height = drawH;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    if (!ctx) throw new Error("Canvas 2D context unavailable.");

    // Warm up decoder once & discard warm-up pixels (prevents WebKit blank-first-draw race!)
    await waitForPaintTurn(video, 120);
    ctx.clearRect(0, 0, drawW, drawH);
    ctx.drawImage(video, 0, 0, drawW, drawH);

    async function seekAndCapture(targetSec, { maxRetries = 2 } = {}) {
      const clampedSec = Math.min(Math.max(0, duration - 0.025), Math.max(0, targetSec));
      let retries = 0;
      let lastResult = null;

      for (let attempt = 0; attempt <= maxRetries; attempt++) {
        if (isCancelled?.()) throw new Error("cancelled");
        const needsSeek = attempt > 0 || Math.abs(video.currentTime - clampedSec) > 0.008;
        if (needsSeek) {
          // On retry, nudge slightly away and back so WebKit actually re-presents the frame
          if (attempt > 0) {
            const nudge = clampedSec > 0.05 ? clampedSec - 0.02 : Math.min(duration - 0.025, clampedSec + 0.02);
            const nudgeDone = waitForEvent(video, "seeked", 8000);
            video.currentTime = nudge;
            await nudgeDone;
          }
          const seekDone = waitForEvent(video, "seeked", 10000);
          video.currentTime = clampedSec;
          await seekDone;
        }
        if (video.readyState < 2) {
          await waitForEvent(video, "loadeddata", 5000);
        }
        const cbMediaTime = await waitForPaintTurn(video, 140);
        ctx.clearRect(0, 0, drawW, drawH);
        ctx.drawImage(video, 0, 0, drawW, drawH);
        const imgData = ctx.getImageData(0, 0, drawW, drawH);
        const rgba = imgData.data;
        const stats = computeRgbaStats(rgba);
        const observedSec = Number.isFinite(cbMediaTime) ? cbMediaTime : video.currentTime;
        lastResult = {
          rgba,
          requestedSec: Number(clampedSec.toFixed(3)),
          observedSec: Number(observedSec.toFixed(3)),
          stats,
          retries,
        };
        // Transparent pixels prove Canvas2D drew an unready WebKit texture -> retry!
        if (stats.transparentFrac <= 0.01) {
          return lastResult;
        }
        retries++;
      }
      return lastResult;
    }

    let candidateAudio = "unknown";
    if (typeof video.mozHasAudio === "boolean") {
      candidateAudio = video.mozHasAudio ? "present" : "missing";
    } else if (video.audioTracks && typeof video.audioTracks.length === "number") {
      candidateAudio = video.audioTracks.length > 0 ? "present" : "missing";
    } else if (typeof video.webkitAudioDecodedByteCount === "number" && video.webkitAudioDecodedByteCount > 0) {
      candidateAudio = "present";
    }

    return {
      durationSec: duration,
      naturalWidth: natW,
      naturalHeight: natH,
      drawWidth: drawW,
      drawHeight: drawH,
      candidateAudio,
      seekAndCapture,
      dispose,
    };
  } catch (err) {
    dispose();
    throw err;
  }
}

/**
 * Bounded-memory streaming video analyzer (Pass A):
 * Decodes ONE anchor frame at a time with presentation-ready Safari safeguards, computes 136-byte
 * descriptors + per-frame luma/alpha diagnostics, probes TileWM v2.1, and accumulates single-channel
 * luminance temporal means (~5.9 MiB combined).
 *
 * Also performs Astra's Round 46 repeat-first-anchor confirmation check (`0.50 -> ... -> 0.50`):
 * if anchor 0 disagrees on re-read after the decoder is warm, takes a 3rd confirmation read and
 * adopts the consistent pair!
 */
export async function streamAnalyzeVideoFile(fileOrBlob, { needWatermark = true, onProgress, isCancelled } = {}) {
  const session = await openVideoDecoderSession(fileOrBlob, isCancelled);
  try {
    const { durationSec, drawWidth, drawHeight, seekAndCapture } = session;
    const plan = planVideoSegmentsMs(durationSec * 1000.0);
    const segCount = plan.length;
    const midSplit = Math.floor(segCount / 2);

    const descriptors = new Array(segCount);
    const anchorsSec = new Array(segCount);
    const frameDiagnostics = new Array(segCount);
    let wmResult = { found: false };

    const pixelCount = drawWidth * drawHeight;
    let sumAll = needWatermark ? new Float32Array(pixelCount) : null;
    let sumFirstHalf = needWatermark && segCount >= 4 ? new Float32Array(pixelCount) : null;
    let sumSecondHalf = needWatermark && segCount >= 4 ? new Float32Array(pixelCount) : null;
    let countAll = 0;
    let countFirst = 0;
    let countSecond = 0;
    const yieldFrame = () => new Promise((r) => setTimeout(r, 0));

    for (let i = 0; i < segCount; i++) {
      if (isCancelled?.()) throw new Error("cancelled");
      onProgress?.(`Analyzing local video anchor ${i + 1}/${segCount}...`);
      const cap = await seekAndCapture(plan[i].anchorSec);
      const rgba = cap.rgba;

      anchorsSec[i] = cap.requestedSec;
      descriptors[i] = computeMultiscaleV2(rgba, drawWidth, drawHeight);
      frameDiagnostics[i] = {
        requestedSec: cap.requestedSec,
        observedSec: cap.observedSec,
        lumaMean: cap.stats.lumaMean,
        lumaStd: cap.stats.lumaStd,
        transparentFrac: cap.stats.transparentFrac,
        retries: cap.retries,
        repeatCheckMismatch: false,
      };

      if (needWatermark && !wmResult.found) {
        if (sumAll) {
          const addFirst = sumFirstHalf && i < midSplit;
          const addSecond = sumSecondHalf && i >= midSplit;
          for (let px = 0; px < pixelCount; px++) {
            const p = px * 4;
            const y = 0.299 * rgba[p] + 0.587 * rgba[p + 1] + 0.114 * rgba[p + 2];
            sumAll[px] += y;
            if (addFirst) sumFirstHalf[px] += y;
            else if (addSecond) sumSecondHalf[px] += y;
          }
          countAll++;
          if (addFirst) countFirst++;
          else if (addSecond) countSecond++;
        }

        const shouldProbe = i === 0 || i === midSplit || i === segCount - 1 || i % 3 === 0;
        if (shouldProbe) {
          const decoded = decodeTileWatermarkV2(rgba, drawWidth, drawHeight);
          if (decoded.found && decoded.payload instanceof Uint8Array && decoded.payload.length === 16) {
            wmResult = {
              ...decoded,
              scheme: "proofcam-tilewm-v2.1-video",
              recoveryMode: "single_keyframe",
              frameIndex: i,
            };
            sumAll = null;
            sumFirstHalf = null;
            sumSecondHalf = null;
          }
        }
      }
      await yieldFrame();
    }

    // H18.7 Astra Repeat-First-Anchor Diagnostic & Recovery (`0.50 -> 1.50.. -> 0.50`):
    // Detects iOS Safari cold-decoder frame-0 paint instability deterministically without EVER
    // discarding a genuine black opening frame!
    if (segCount >= 2 && !isCancelled?.()) {
      const capRepeat = await seekAndCapture(plan[0].anchorSec);
      const descRepeat = computeMultiscaleV2(capRepeat.rgba, drawWidth, drawHeight);
      const cmp01 = evaluateMultiscaleV2(descriptors[0], descRepeat);
      if (cmp01.tileMean > 6.0 || Math.abs(frameDiagnostics[0].lumaMean - capRepeat.stats.lumaMean) > 5.0) {
        // First read disagreed with warm re-read! Take a 3rd read and adopt the warm consensus!
        const capConfirm = await seekAndCapture(plan[0].anchorSec);
        const descConfirm = computeMultiscaleV2(capConfirm.rgba, drawWidth, drawHeight);
        const cmp12 = evaluateMultiscaleV2(descRepeat, descConfirm);
        if (cmp12.tileMean <= cmp01.tileMean) {
          descriptors[0] = descConfirm;
          anchorsSec[0] = capConfirm.requestedSec;
          frameDiagnostics[0] = {
            requestedSec: capConfirm.requestedSec,
            observedSec: capConfirm.observedSec,
            lumaMean: capConfirm.stats.lumaMean,
            lumaStd: capConfirm.stats.lumaStd,
            transparentFrac: capConfirm.stats.transparentFrac,
            retries: frameDiagnostics[0].retries + 1,
            repeatCheckMismatch: true,
          };
        }
      }
    }

    if (needWatermark && !wmResult.found && sumAll && countAll >= 2) {
      if (isCancelled?.()) throw new Error("cancelled");
      onProgress?.("Running coherent multi-frame watermark recovery...");
      const candidates = [["temporal_mean_all", sumAll, countAll]];
      if (sumFirstHalf && countFirst >= 2) candidates.push(["temporal_mean_first_half", sumFirstHalf, countFirst]);
      if (sumSecondHalf && countSecond >= 2) candidates.push(["temporal_mean_second_half", sumSecondHalf, countSecond]);
      for (const [modeLabel, acc, cnt] of candidates) {
        const meanRgba = finalizeLumaMeanToRgba(acc, cnt);
        const decoded = decodeTileWatermarkV2(meanRgba, drawWidth, drawHeight);
        if (decoded.found && decoded.payload instanceof Uint8Array && decoded.payload.length === 16) {
          wmResult = {
            ...decoded,
            scheme: "proofcam-tilewm-v2.1-video",
            recoveryMode: modeLabel,
            frameCount: cnt,
          };
          break;
        }
      }
      sumAll = null;
      sumFirstHalf = null;
      sumSecondHalf = null;
    }

    return {
      durationSec: session.durationSec,
      naturalWidth: session.naturalWidth,
      naturalHeight: session.naturalHeight,
      drawWidth,
      drawHeight,
      candidateAudio: session.candidateAudio,
      segmentPlan: plan,
      anchorsSec,
      descriptors,
      frameDiagnostics,
      wmResult,
    };
  } finally {
    session.dispose();
  }
}

function getRefField(seg, key) {
  return seg instanceof Map ? seg.get(key) : seg[key];
}

function isStrongAnchorMatch(ev) {
  return ev.verdict === "blue_strong_match" || (ev.tileMean <= 18.0 && ev.divergentTiles <= 2 && ev.top2TileMean <= 25.0);
}

/**
 * Two-stage coarse global integer-offset alignment + ambiguity uniqueness gate + 1-anchor limited evidence gate.
 */
export function alignAndEvaluateVideoTimeline(candidateDescs, refSegments, candidateAnchorsSec = null, frameDiagnostics = null) {
  const m = candidateDescs.length;
  const n = refSegments.length;
  if (m === 0 || n === 0) {
    return {
      verdict: "gray_inconclusive",
      limitedEvidence: true,
      alignmentAmbiguous: true,
      uniquenessMargin: 0,
      offsetSeconds: null,
      fractionalShiftMs: 0,
      sourceStartSec: null,
      sourceEndSec: null,
      sourceDurationSec: n,
      candidateDurationSec: m,
      matchedCount: 0,
      alteredSeconds: [],
      segments: [],
    };
  }

  // Red-Team P2-1: Enforce strict observed-timestamp monotonicity when frame diagnostics are supplied
  // so broken/adversarial seek tables returning repeated identical frames cannot score as distinct anchors!
  if (Array.isArray(frameDiagnostics) && frameDiagnostics.length === m && m >= 2) {
    let prevObs = -Infinity;
    for (let i = 0; i < m; i++) {
      const obs = frameDiagnostics[i]?.observedSec;
      if (Number.isFinite(obs)) {
        if (obs <= prevObs) {
          return {
            verdict: "gray_inconclusive",
            limitedEvidence: true,
            alignmentAmbiguous: true,
            uniquenessMargin: 0,
            offsetSeconds: null,
            fractionalShiftMs: 0,
            sourceStartSec: null,
            sourceEndSec: null,
            sourceDurationSec: n,
            candidateDurationSec: m,
            matchedCount: 0,
            alteredSeconds: [],
            segments: [],
            nonMonotonicFrames: true,
          };
        }
        prevObs = obs;
      }
    }
  }

  const refDescs = refSegments.map((s) => getRefField(s, "vd"));
  const dists = Array.from({ length: m }, () => new Array(n).fill(100.0));
  const divs = Array.from({ length: m }, () => new Array(n).fill(16));
  const top2s = Array.from({ length: m }, () => new Array(n).fill(100.0));
  const verdicts = Array.from({ length: m }, () => new Array(n).fill("amber_mismatch"));

  for (let ci = 0; ci < m; ci++) {
    for (let ri = 0; ri < n; ri++) {
      const ev = evaluateMultiscaleV2(refDescs[ri], candidateDescs[ci]);
      dists[ci][ri] = ev.tileMean;
      divs[ci][ri] = ev.divergentTiles;
      top2s[ci][ri] = ev.top2TileMean;
      verdicts[ci][ri] = ev.verdict;
    }
  }

  const ranked = [];
  for (let b = -(m - 1); b < n; b++) {
    let overlap = 0;
    let strong = 0;
    let totalDist = 0;
    for (let ci = 0; ci < m; ci++) {
      const ri = ci + b;
      if (ri >= 0 && ri < n) {
        overlap++;
        const d = dists[ci][ri];
        totalDist += d;
        if (verdicts[ci][ri] === "blue_strong_match" || (d <= 18.0 && divs[ci][ri] <= 2 && top2s[ci][ri] <= 25.0)) {
          strong++;
        }
      }
    }
    if (overlap === 0) continue;
    ranked.push({ strong, meanDist: totalDist / overlap, offset: b });
  }

  ranked.sort((a, b) => {
    if (b.strong !== a.strong) return b.strong - a.strong;
    return a.meanDist - b.meanDist;
  });

  const best = ranked[0];
  const second = ranked.length > 1 ? ranked[1] : { strong: 0, meanDist: 100.0, offset: null };
  const bestOffset = best.offset;
  const uniquenessMargin = Number((second.meanDist - best.meanDist).toFixed(2));
  const isPartial = m < n || bestOffset !== 0;

  let alignmentAmbiguous = false;
  if (isPartial && best.strong > 0) {
    if (best.strong < 2) {
      alignmentAmbiguous = true;
    } else if (second.strong >= best.strong && (second.meanDist - best.meanDist) < 3.5) {
      alignmentAmbiguous = true;
    }
  }

  const segResults = [];
  let matchedCount = 0;
  const alteredSeconds = [];
  let outOfRange = 0;

  for (let ci = 0; ci < m; ci++) {
    const ri = ci + bestOffset;
    const anchorSec = candidateAnchorsSec && Number.isFinite(candidateAnchorsSec[ci])
      ? candidateAnchorsSec[ci]
      : ci + 0.5;
    const diag = frameDiagnostics ? frameDiagnostics[ci] : null;
    if (ri < 0 || ri >= n) {
      outOfRange++;
      segResults.push({
        candSec: ci,
        anchorSec,
        sourceSec: null,
        status: "outside_source",
        tileMean: 100.0,
        top2TileMean: 100.0,
        divergentTiles: 16,
        diag,
      });
      continue;
    }
    const d = dists[ci][ri];
    const dv = divs[ci][ri];
    const t2 = top2s[ci][ri];
    const v = verdicts[ci][ri];
    if (v === "blue_strong_match" || (d <= 18.0 && dv <= 2 && t2 <= 25.0)) {
      matchedCount++;
      segResults.push({
        candSec: ci,
        anchorSec,
        sourceSec: alignmentAmbiguous ? null : ri,
        status: "matched",
        tileMean: Number(d.toFixed(2)),
        top2TileMean: Number(t2.toFixed(2)),
        divergentTiles: dv,
        diag,
      });
    } else {
      alteredSeconds.push(ci);
      segResults.push({
        candSec: ci,
        anchorSec,
        sourceSec: alignmentAmbiguous ? null : ri,
        status: "altered",
        tileMean: Number(d.toFixed(2)),
        top2TileMean: Number(t2.toFixed(2)),
        divergentTiles: dv,
        diag,
      });
    }
  }

  let verdict;
  let limitedEvidence = false;
  if (matchedCount === 0) {
    verdict = "amber_mismatch";
  } else if (alteredSeconds.length > 0 || outOfRange > 0) {
    verdict = "amber_visual_differences";
  } else if (matchedCount < 2) {
    verdict = "gray_inconclusive";
    limitedEvidence = true;
    alignmentAmbiguous = true;
  } else if (isPartial) {
    verdict = alignmentAmbiguous ? "blue_ambiguous_match" : "blue_partial_match";
  } else {
    verdict = "blue_strong_match";
  }

  return {
    verdict,
    limitedEvidence,
    alignmentAmbiguous,
    uniquenessMargin,
    offsetSeconds: alignmentAmbiguous ? null : bestOffset,
    rawBestOffset: bestOffset,
    fractionalShiftMs: 0,
    sourceStartSec: alignmentAmbiguous ? null : Math.max(0, bestOffset),
    sourceEndSec: alignmentAmbiguous ? null : Math.min(n, bestOffset + m),
    sourceDurationSec: n,
    candidateDurationSec: m,
    matchedCount,
    alteredSeconds,
    segments: segResults,
  };
}

/**
 * H18.7 P0 Signed-Anchor + Coherent Global Fractional Alignment Refinement (Pass B):
 * Uses the EXACT signed `anchorMs` (`seg.a`) from `VideoReceiptV1` plus ONE coherent global
 * fractional shift (`sourceTime ≈ candidateTime + baseOffsetMs + deltaMs`) evaluated across
 * ALL segments simultaneously!
 *
 * Security invariant: NEVER cherry-picks independent best frames per altered second — one single
 * global offset applies to every segment, so genuine mid-clip splices stay 100% detected!
 */
export async function refineVideoAlignmentWithSignedAnchors({
  fileOrBlob,
  coarseEval,
  refSegments,
  onProgress,
  isCancelled,
}) {
  // Only run Pass B when coarse alignment found >= 1 match AND has isolated differences or trim shift!
  if (!coarseEval || coarseEval.matchedCount === 0) return coarseEval;
  if (coarseEval.verdict === "blue_strong_match") return coarseEval;
  if (coarseEval.verdict === "blue_partial_match" && coarseEval.alteredSeconds.length === 0) return coarseEval;

  const baseOffsetSec = Number.isInteger(coarseEval.rawBestOffset) ? coarseEval.rawBestOffset : 0;
  const n = refSegments.length;
  const m = coarseEval.candidateDurationSec;
  if (m < 2 || n < 2) return coarseEval;

  const session = await openVideoDecoderSession(fileOrBlob, isCancelled);
  try {
    const { durationSec, drawWidth, drawHeight, seekAndCapture } = session;
    const durationMs = Math.round(durationSec * 1000);

    // Select a small distributed probe set (up to 4 anchors: start, mid, end, plus first flagged)
    const probeIndices = [];
    const addProbe = (ci) => {
      const ri = ci + baseOffsetSec;
      if (ci >= 0 && ci < m && ri >= 0 && ri < n && !probeIndices.includes(ci)) {
        probeIndices.push(ci);
      }
    };
    addProbe(0);
    if (coarseEval.alteredSeconds.length > 0) addProbe(coarseEval.alteredSeconds[0]);
    addProbe(Math.floor(m / 2));
    addProbe(m - 1);
    if (probeIndices.length < 2) return coarseEval;

    let bestDeltaMs = 0;
    let bestProbeStrong = -1;
    let bestProbeMean = 1e9;

    onProgress?.("Refining alignment against exact signed anchor timestamps...");
    for (const deltaMs of FRACTIONAL_OFFSETS_MS) {
      if (isCancelled?.()) throw new Error("cancelled");
      const globalOffsetMs = baseOffsetSec * 1000 + deltaMs;
      let strong = 0;
      let sumDist = 0;
      let validProbes = 0;

      for (const ci of probeIndices) {
        const ri = ci + baseOffsetSec;
        const refAnchorMs = getRefField(refSegments[ri], "a");
        const refDesc = getRefField(refSegments[ri], "vd");
        const targetMs = refAnchorMs - globalOffsetMs;
        if (targetMs < 20 || targetMs > durationMs - 20) continue;
        const cap = await seekAndCapture(targetMs / 1000.0, { maxRetries: 1 });
        const desc = computeMultiscaleV2(cap.rgba, drawWidth, drawHeight);
        const ev = evaluateMultiscaleV2(refDesc, desc);
        validProbes++;
        sumDist += ev.tileMean;
        if (isStrongAnchorMatch(ev)) strong++;
      }
      if (validProbes === 0) continue;
      const meanDist = sumDist / validProbes;
      // Prefer deltaMs === 0 unless another coherent shift strictly improves strong count or lowers mean >= 1.8
      const better =
        strong > bestProbeStrong ||
        (strong === bestProbeStrong && (bestProbeStrong === -1 || meanDist < bestProbeMean - (bestDeltaMs === 0 && deltaMs !== 0 ? 1.8 : 0.01)));
      if (better) {
        bestProbeStrong = strong;
        bestProbeMean = meanDist;
        bestDeltaMs = deltaMs;
      }
    }

    // Validate the single winning coherent global offset across EVERY overlapping segment!
    const winningOffsetMs = baseOffsetSec * 1000 + bestDeltaMs;
    const refinedDescs = new Array(m);
    const refinedAnchors = new Array(m);
    const refinedDiags = new Array(m);

    for (let ci = 0; ci < m; ci++) {
      if (isCancelled?.()) throw new Error("cancelled");
      const ri = ci + baseOffsetSec;
      let targetMs = ci * 1000 + 500;
      if (ri >= 0 && ri < n) {
        const refAnchorMs = getRefField(refSegments[ri], "a");
        targetMs = Math.max(25, Math.min(durationMs - 25, refAnchorMs - winningOffsetMs));
      } else {
        targetMs = Math.max(25, Math.min(durationMs - 25, targetMs));
      }
      const cap = await seekAndCapture(targetMs / 1000.0, { maxRetries: 1 });
      refinedDescs[ci] = computeMultiscaleV2(cap.rgba, drawWidth, drawHeight);
      refinedAnchors[ci] = cap.requestedSec;
      refinedDiags[ci] = {
        requestedSec: cap.requestedSec,
        observedSec: cap.observedSec,
        lumaMean: cap.stats.lumaMean,
        lumaStd: cap.stats.lumaStd,
        transparentFrac: cap.stats.transparentFrac,
        retries: cap.retries,
        refinedGlobalShiftMs: bestDeltaMs,
      };
    }

    const refinedEval = alignAndEvaluateVideoTimeline(refinedDescs, refSegments, refinedAnchors, refinedDiags);
    refinedEval.fractionalShiftMs = bestDeltaMs;

    // Only adopt refined result if it strictly improves matched anchor count (or equals with lower mean distance!)
    const coarseMean = coarseEval.segments.reduce((s, x) => s + (x.tileMean || 0), 0) / Math.max(1, m);
    const refinedMean = refinedEval.segments.reduce((s, x) => s + (x.tileMean || 0), 0) / Math.max(1, m);
    if (
      refinedEval.matchedCount > coarseEval.matchedCount ||
      (refinedEval.matchedCount === coarseEval.matchedCount && refinedMean < coarseMean - 1.5)
    ) {
      return refinedEval;
    }
    return coarseEval;
  } finally {
    session.dispose();
  }
}

export function formatTimecode(sec) {
  const s = Math.max(0, Math.floor(sec));
  const mm = String(Math.floor(s / 60)).padStart(2, "0");
  const ss = String(s % 60).padStart(2, "0");
  return `${mm}:${ss}`;
}

export function formatAlteredRanges(seconds) {
  if (!seconds || seconds.length === 0) return "";
  const sorted = [...seconds].sort((a, b) => a - b);
  const ranges = [];
  let start = sorted[0];
  let end = sorted[0];
  for (let i = 1; i < sorted.length; i++) {
    if (sorted[i] === end + 1) {
      end = sorted[i];
    } else {
      ranges.push(`${formatTimecode(start)}–${formatTimecode(end + 1)}`);
      start = sorted[i];
      end = sorted[i];
    }
  }
  ranges.push(`${formatTimecode(start)}–${formatTimecode(end + 1)}`);
  return ranges.join(", ");
}

export async function verifyVideoTimelineRoot(evidenceMap) {
  const durationMs = evidenceMap.get("duration_ms");
  if (!Number.isSafeInteger(durationMs) || durationMs < 100 || durationMs > MAX_VIDEO_DURATION_SECONDS * 1000) {
    throw new Error(`Unsupported or malformed signed video duration_ms: ${String(durationMs)}`);
  }
  const expectedPlan = planVideoSegmentsMs(durationMs);
  const segments = evidenceMap.get("segments");
  const expectedRoot = evidenceMap.get("timeline_merkle_root");
  if (!Array.isArray(segments) || segments.length !== expectedPlan.length || !(expectedRoot instanceof Uint8Array) || expectedRoot.length !== 32) {
    throw new Error("Video evidence segment count does not match signed duration_ms plan or is missing Merkle root.");
  }
  for (let idx = 0; idx < segments.length; idx++) {
    const seg = segments[idx];
    const exp = expectedPlan[idx];
    const get = (k) => (seg instanceof Map ? seg.get(k) : seg[k]);
    const i = get("i"), s = get("s"), e = get("e"), a = get("a"), vd = get("vd");
    if (
      i !== exp.idx ||
      !Number.isSafeInteger(s) || s !== exp.startMs ||
      !Number.isSafeInteger(e) || e !== exp.endMs ||
      !Number.isSafeInteger(a) || a < s || a > e ||
      !(vd instanceof Uint8Array) || vd.length !== 136
    ) {
      throw new Error(`Video timeline gap or segment boundary mismatch at index ${idx}.`);
    }
  }
  const computed = await computeVideoTimelineMerkleRoot(segments);
  if (!bytesEqual(computed, expectedRoot)) {
    throw new Error("Video timeline Merkle root mismatch — video segment evidence failed integrity verification.");
  }
  return segments;
}
