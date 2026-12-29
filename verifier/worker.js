/**
 * ProofCam Off-Main-Thread Zero-Copy DSP Web Worker (`verifier/worker.js`).
 *
 * Receives the decoded RGBA pixel buffer ONCE via `load_image` (zero-copy Transferable),
 * retains it inside worker memory for subsequent `decode_wm` and `evaluate` stages without
 * ever duplicating the 48 MB 12MP buffer, and releases memory cleanly on `clear_image` or
 * worker termination.
 */

import {
  decodeDctWatermarkSync,
  decodeTileWatermarkV2,
  evaluateCandidateImageV2,
} from "./dsp.js";

let loadedRgba = null;
let loadedWidth = 0;
let loadedHeight = 0;

self.addEventListener("message", (ev) => {
  const { reqId, action } = ev.data;
  try {
    if (action === "load_image") {
      loadedRgba = new Uint8ClampedArray(ev.data.rgbaBuffer);
      loadedWidth = ev.data.width;
      loadedHeight = ev.data.height;
      self.postMessage({ reqId, ok: true, result: { loaded: true } });
      return;
    }

    if (action === "clear_image") {
      loadedRgba = null;
      loadedWidth = 0;
      loadedHeight = 0;
      self.postMessage({ reqId, ok: true, result: { cleared: true } });
      return;
    }

    if (!loadedRgba) {
      self.postMessage({ reqId, ok: false, error: "Worker has no loaded image buffer" });
      return;
    }

    if (action === "decode_wm") {
      const wmV2 = decodeTileWatermarkV2(loadedRgba, loadedWidth, loadedHeight);
      if (wmV2.found) {
        self.postMessage({ reqId, ok: true, result: { ...wmV2, trimFrac: 0 } });
        return;
      }
      if (ev.data.fallbackV1) {
        const wmV1 = decodeDctWatermarkSync(loadedRgba, loadedWidth, loadedHeight);
        self.postMessage({
          reqId,
          ok: true,
          result: { ...wmV1, scheme: "proofcam-dct-norm512-v1", matchedPeriodPx: 0, pilotZ: 0 },
        });
        return;
      }
      self.postMessage({ reqId, ok: true, result: { ...wmV2, trimFrac: 0 } });
      return;
    }

    if (action === "evaluate") {
      const res = evaluateCandidateImageV2({
        rgba: loadedRgba,
        width: loadedWidth,
        height: loadedHeight,
        refBytes: ev.data.refBytes,
        origWidth: ev.data.origWidth,
        origHeight: ev.data.origHeight,
        cropRefs: ev.data.cropRefs,
        wmPeriodPx: ev.data.wmPeriodPx,
      });
      self.postMessage({ reqId, ok: true, result: res });
      return;
    }

    self.postMessage({ reqId, ok: false, error: `Unknown worker action: ${action}` });
  } catch (err) {
    self.postMessage({ reqId, ok: false, error: err instanceof Error ? err.message : String(err) });
  }
});
