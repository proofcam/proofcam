/**
 * ProofCam Browser DSP Engine — Canonical Image Preprocessing v1 (Exact Python/Swift Parity!)
 * 1. Portable 128-bit DCT Watermark Decoder (`proofcam-dct-norm512-v1` + Sync-Aware Crop Search)
 * 2. Exact Separable Box-Area Downsampler + 136-byte `proofcam-msgrid-v2.2` Matcher
 */

const CANON_SIZE = 512;
const BLOCKS_PER_SIDE = 64;
const TOTAL_BLOCKS = 4096;
const WM_SEED = 0x50524f4f;

function buildDctTable(N) {
  const tbl = new Float64Array(N * N);
  const scale0 = Math.sqrt(1 / N);
  const scaleK = Math.sqrt(2 / N);
  for (let k = 0; k < N; k++) {
    const s = k === 0 ? scale0 : scaleK;
    for (let n = 0; n < N; n++) tbl[k * N + n] = s * Math.cos((Math.PI * (2 * n + 1) * k) / (2 * N));
  }
  return tbl;
}

const DCT8 = buildDctTable(8);
const DCT16 = buildDctTable(16);
const DCT32 = buildDctTable(32);

function dct2d(src, N, tbl) {
  const tmp = new Float64Array(N * N);
  const out = new Float64Array(N * N);
  for (let r = 0; r < N; r++) {
    const rowOff = r * N;
    for (let k = 0; k < N; k++) {
      let sum = 0;
      const tOff = k * N;
      for (let n = 0; n < N; n++) sum += src[rowOff + n] * tbl[tOff + n];
      tmp[rowOff + k] = sum;
    }
  }
  for (let c = 0; c < N; c++) {
    for (let k = 0; k < N; k++) {
      let sum = 0;
      const tOff = k * N;
      for (let n = 0; n < N; n++) sum += tmp[n * N + c] * tbl[tOff + n];
      out[k * N + c] = sum;
    }
  }
  return out;
}

const CRC32_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[i] = c >>> 0;
  }
  return t;
})();

export function crc32Low16(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = CRC32_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return ((c ^ 0xffffffff) >>> 0) & 0xffff;
}

const BLOCK_ORDER = (() => {
  const arr = new Int32Array(TOTAL_BLOCKS);
  for (let i = 0; i < TOTAL_BLOCKS; i++) arr[i] = i;
  let x = WM_SEED >>> 0;
  for (let i = TOTAL_BLOCKS - 1; i > 0; i--) {
    x = (Math.imul(1664525, x) + 1013904223) >>> 0;
    const j = x % (i + 1);
    const tmp = arr[i]; arr[i] = arr[j]; arr[j] = tmp;
  }
  return arr;
})();

export function rgbaToLumaF64(rgba, width, height) {
  const y = new Float64Array(width * height);
  for (let i = 0, p = 0; i < y.length; i++, p += 4) {
    y[i] = 0.299 * rgba[p] + 0.587 * rgba[p + 1] + 0.114 * rgba[p + 2];
  }
  return y;
}

/**
 * Exact separable box-area downsampler in Float64 (100% identical to Python `canonical_box_resize`).
 */
export function canonicalBoxResize(src, sw, sh, dw, dh) {
  if (sw === dw && sh === dh) return Float64Array.from(src);

  // Horizontal pass: (sh, sw) -> (sh, dw)
  const tmp = new Float64Array(sh * dw);
  const scaleX = sw / dw;
  for (let dx = 0; dx < dw; dx++) {
    const s0 = dx * scaleX;
    const s1 = (dx + 1) * scaleX;
    const i0 = Math.max(0, Math.floor(s0));
    const i1 = Math.min(sw, Math.ceil(s1));
    let total = 0;
    const wLen = i1 - i0;
    const weights = new Float64Array(wLen);
    for (let s = i0; s < i1; s++) {
      const ov = Math.min(s1, s + 1) - Math.max(s0, s);
      if (ov > 0) { weights[s - i0] = ov; total += ov; }
    }
    const inv = total > 0 ? 1 / total : 0;
    for (let y = 0; y < sh; y++) {
      const rowOff = y * sw;
      let acc = 0;
      for (let k = 0; k < wLen; k++) acc += src[rowOff + i0 + k] * weights[k];
      tmp[y * dw + dx] = acc * inv;
    }
  }

  // Vertical pass: (sh, dw) -> (dh, dw)
  const dst = new Float64Array(dh * dw);
  const scaleY = sh / dh;
  for (let dy = 0; dy < dh; dy++) {
    const s0 = dy * scaleY;
    const s1 = (dy + 1) * scaleY;
    const i0 = Math.max(0, Math.floor(s0));
    const i1 = Math.min(sh, Math.ceil(s1));
    let total = 0;
    const wLen = i1 - i0;
    const weights = new Float64Array(wLen);
    for (let s = i0; s < i1; s++) {
      const ov = Math.min(s1, s + 1) - Math.max(s0, s);
      if (ov > 0) { weights[s - i0] = ov; total += ov; }
    }
    const inv = total > 0 ? 1 / total : 0;
    const dstOff = dy * dw;
    for (let x = 0; x < dw; x++) {
      let acc = 0;
      for (let k = 0; k < wLen; k++) acc += tmp[(i0 + k) * dw + x] * weights[k];
      dst[dstOff + x] = acc * inv;
    }
  }
  return dst;
}

function dct8Coeff(y512, bx, by, u, v) {
  const rBase = by * 8;
  const cBase = bx * 8;
  const tu = u * 8;
  const tv = v * 8;
  let sum = 0;
  for (let r = 0; r < 8; r++) {
    const cu = DCT8[tu + r];
    const rowOff = (rBase + r) * CANON_SIZE + cBase;
    let rsum = 0;
    for (let c = 0; c < 8; c++) rsum += y512[rowOff + c] * DCT8[tv + c];
    sum += cu * rsum;
  }
  return sum;
}

function decodeFromCanonY(y512, payloadBits = 128) {
  const totalBits = payloadBits + 16;
  const accum = new Float64Array(totalBits);
  const counts = new Float64Array(totalBits);

  for (let idx = 0; idx < TOTAL_BLOCKS; idx++) {
    const blkId = BLOCK_ORDER[idx];
    const by = (blkId / BLOCKS_PER_SIDE) | 0;
    const bx = blkId % BLOCKS_PER_SIDE;
    const c23 = dct8Coeff(y512, bx, by, 2, 3);
    const c32 = dct8Coeff(y512, bx, by, 3, 2);
    const c14 = dct8Coeff(y512, bx, by, 1, 4);
    const c41 = dct8Coeff(y512, bx, by, 4, 1);
    let score = ((c23 - c32) + (c14 - c41)) * 0.5;
    if (score > 40) score = 40;
    else if (score < -40) score = -40;
    const bIdx = idx % totalBits;
    accum[bIdx] += score;
    counts[bIdx] += 1;
  }

  const nbytes = payloadBits / 8;
  const frameBytes = new Uint8Array(nbytes + 2);
  let confSum = 0;
  for (let i = 0; i < totalBits; i++) {
    const mean = accum[i] / Math.max(1, counts[i]);
    confSum += Math.abs(mean);
    if (mean > 0) frameBytes[i >> 3] |= (1 << (7 - (i & 7)));
  }

  const payload = frameBytes.slice(0, nbytes);
  const crcGot = (frameBytes[nbytes] << 8) | frameBytes[nbytes + 1];
  const crcOk = crc32Low16(payload) === crcGot;
  return { payload, crcOk, confidence: confSum / totalBits };
}

export function decodeDctWatermarkSync(rgba, width, height, minConfidence = 3.2) {
  const yNat = rgbaToLumaF64(rgba, width, height);
  const yBase = canonicalBoxResize(yNat, width, height, CANON_SIZE, CANON_SIZE);
  const base = decodeFromCanonY(yBase, 128);
  if (base.crcOk && base.confidence >= minConfidence) {
    return { ...base, found: true, trimFrac: 0 };
  }
  let best = { ...base, found: false, trimFrac: 0 };
  for (let step = 1; step <= 12; step++) {
    const frac = step * 0.005;
    const inner = Math.round(CANON_SIZE * (1 - frac));
    const pad = ((CANON_SIZE - inner) / 2) | 0;
    const resized = canonicalBoxResize(yNat, width, height, inner, inner);
    let mean = 0;
    for (let i = 0; i < resized.length; i++) mean += resized[i];
    mean /= resized.length;
    const canvas = new Float64Array(CANON_SIZE * CANON_SIZE).fill(mean);
    for (let r = 0; r < inner; r++) {
      canvas.set(resized.subarray(r * inner, (r + 1) * inner), (pad + r) * CANON_SIZE + pad);
    }
    const res = decodeFromCanonY(canvas, 128);
    if (res.crcOk && res.confidence >= minConfidence) {
      return { ...res, found: true, trimFrac: frac };
    }
    if (res.confidence > best.confidence) best = { ...res, found: false, trimFrac: frac };
  }
  return best;
}

// --- Exact 136-byte `proofcam-msgrid-v2.2` Descriptor (Matches Python Byte-for-Byte) ---
function gradEnergy(buf, w, h) {
  let gx = 0, gy = 0;
  for (let r = 0; r < h; r++) {
    for (let c = 0; c < w - 1; c++) gx += Math.abs(buf[r * w + c + 1] - buf[r * w + c]);
  }
  for (let r = 0; r < h - 1; r++) {
    for (let c = 0; c < w; c++) gy += Math.abs(buf[(r + 1) * w + c] - buf[r * w + c]);
  }
  return gx / (h * (w - 1)) + gy / ((h - 1) * w);
}

function dctHashF64(luma, w, h, size, k) {
  const arr = canonicalBoxResize(luma, w, h, size, size);
  const quality = Math.min(100, Math.round(gradEnergy(arr, size, size) * 4.0));
  const tbl = size === 32 ? DCT32 : DCT16;
  const coeff = dct2d(arr, size, tbl);
  const vals = new Float64Array(k * k);
  let idx = 0;
  for (let r = 1; r <= k; r++) {
    for (let c = 1; c <= k; c++) vals[idx++] = coeff[r * size + c];
  }
  const sorted = Float64Array.from(vals).sort();
  const mid = sorted.length >> 1;
  const med = (sorted[mid - 1] + sorted[mid]) * 0.5;
  const out = new Uint8Array((k * k) / 8);
  for (let i = 0; i < vals.length; i++) {
    if (vals[i] > med + 1e-9) out[i >> 3] |= (1 << (7 - (i & 7)));
  }
  return { digest: out, quality };
}

function cropLuma(luma, w, x0, y0, x1, y1) {
  const cw = x1 - x0, ch = y1 - y0;
  const out = new Float64Array(cw * ch);
  for (let r = 0; r < ch; r++) {
    out.set(luma.subarray((y0 + r) * w + x0, (y0 + r) * w + x1), r * cw);
  }
  return { buf: out, w: cw, h: ch };
}

function quantByte(val, lo, hi) {
  const t = (val - lo) / (hi - lo);
  return Math.max(0, Math.min(255, Math.floor(t * 255.0 + 0.5)));
}

function dequantByte(q, lo, hi) {
  return lo + (q / 255.0) * (hi - lo);
}

export function computeMultiscaleV2(rgba, width, height) {
  const lumaNat = rgbaToLumaF64(rgba, width, height);
  const g256 = canonicalBoxResize(lumaNat, width, height, 256, 256);

  let gMean = 0;
  for (let i = 0; i < g256.length; i++) gMean += g256[i];
  gMean /= g256.length;
  let varSum = 0;
  for (let i = 0; i < g256.length; i++) { const d = g256[i] - gMean; varSum += d * d; }
  const gStd = Math.max(4.0, Math.sqrt(varSum / g256.length));
  const gGrad = Math.max(1.0, gradEnergy(g256, 256, 256));

  const out = new Uint8Array(136);
  out.set(dctHashF64(g256, 256, 256, 32, 8).digest, 0);

  let qIdx = 0;
  for (let r = 0; r < 2; r++) {
    for (let c = 0; c < 2; c++) {
      const p = cropLuma(g256, 256, c * 128, r * 128, (c + 1) * 128, (r + 1) * 128);
      out.set(dctHashF64(p.buf, 128, 128, 32, 8).digest, 8 + qIdx * 8);
      qIdx++;
    }
  }

  let tIdx = 0;
  for (let r = 0; r < 4; r++) {
    for (let c = 0; c < 4; c++) {
      const p = cropLuma(g256, 256, c * 64, r * 64, (c + 1) * 64, (r + 1) * 64);
      const { digest, quality } = dctHashF64(p.buf, 64, 64, 16, 4);
      let m = 0;
      for (let i = 0; i < p.buf.length; i++) m += p.buf[i];
      m /= p.buf.length;
      let vs = 0;
      for (let i = 0; i < p.buf.length; i++) { const d = p.buf[i] - m; vs += d * d; }
      const s = Math.sqrt(vs / p.buf.length);
      const gr = gradEnergy(p.buf, 64, 64);

      const off = 40 + tIdx * 6;
      out.set(digest, off);
      out[off + 2] = quantByte((m - gMean) / gStd, -3.0, 3.0);
      out[off + 3] = quantByte(s / gStd, 0.0, 3.0);
      out[off + 4] = quantByte(gr / gGrad, 0.0, 4.0);
      out[off + 5] = Math.min(100, quality);
      tIdx++;
    }
  }
  return out;
}

function popcount8(x) {
  let c = 0;
  while (x) { x &= x - 1; c++; }
  return c;
}

function hammingSlice(a, aOff, b, bOff, len) {
  let d = 0;
  for (let i = 0; i < len; i++) d += popcount8(a[aOff + i] ^ b[bOff + i]);
  return d;
}

export function evaluateMultiscaleV2(refBytes, candBytes) {
  if (refBytes.length !== 136 || candBytes.length !== 136) {
    throw new Error("Expected 136-byte proofcam-msgrid-v2.2 descriptors");
  }
  const gDist64 = hammingSlice(refBytes, 0, candBytes, 0, 8);
  let qSum = 0;
  for (let i = 0; i < 4; i++) qSum += hammingSlice(refBytes, 8 + i * 8, candBytes, 8 + i * 8, 8);
  const quadMean = qSum / 4;

  const scores = [];
  let reliableTiles = 0;
  for (let i = 0; i < 16; i++) {
    const off = 40 + i * 6;
    const rzm = dequantByte(refBytes[off + 2], -3.0, 3.0);
    const czm = dequantByte(candBytes[off + 2], -3.0, 3.0);
    const rzs = dequantByte(refBytes[off + 3], 0.0, 3.0);
    const czs = dequantByte(candBytes[off + 3], 0.0, 3.0);
    const rgr = dequantByte(refBytes[off + 4], 0.0, 4.0);
    const cgr = dequantByte(candBytes[off + 4], 0.0, 4.0);
    const minQ = Math.min(refBytes[off + 5], candBytes[off + 5]);

    const momentErr = Math.abs(rzm - czm) * 38.0 + Math.abs(rzs - czs) * 34.0 + Math.abs(rgr - cgr) * 10.0;
    let dct16Err = 0;
    if (minQ >= 14) {
      reliableTiles++;
      dct16Err = (hammingSlice(refBytes, off, candBytes, off, 2) / 16.0) * 28.0;
    }
    scores.push(momentErr + dct16Err);
  }

  const tileMean = scores.reduce((a, b) => a + b, 0) / 16;
  const sorted = [...scores].sort((a, b) => b - a);
  const top2Mean = (sorted[0] + sorted[1]) / 2;
  const divergentTiles = scores.filter((s) => s >= 22.0).length;

  let verdict = "gray_inconclusive";
  if (tileMean >= 26.0 || (gDist64 >= 24 && quadMean >= 22.0)) verdict = "amber_mismatch";
  else if (divergentTiles >= 2 && top2Mean >= 24.0) verdict = "amber_visual_differences";
  else if (tileMean <= 14.0 && top2Mean <= 23.0 && (gDist64 <= 14 || quadMean <= 14.0)) verdict = "blue_strong_match";

  return {
    verdict,
    globalDist: gDist64,
    quadMean: Number(quadMean.toFixed(2)),
    tileMean: Number(tileMean.toFixed(2)),
    top2TileMean: Number(top2Mean.toFixed(2)),
    reliableTiles,
    divergentTiles,
    framingMode: "full_frame",
    contentFractionOfCandidate: 1.0,
    estimatedSourceCoverage: 1.0,
    registrationConfidence: 1.0,
  };
}

// ============================================================================
// ProofCam Self-Sync Tile Watermark Decoder v2.1 (`proofcam-tilewm-v2.1`)
// Exact cross-platform parity with Python `tile_sync_wm.py` & Swift `ProofCamTileWatermarkV2`
// ============================================================================
const TILE_SIZE = 128;
const TILE_BLOCKS_SIDE = 16;
const TILE_TOTAL_BLOCKS = 256;
const PILOT_BLOCK_COUNT = 56;
const DATA_BLOCK_COUNT = 200;
const TILE_SEED = 0x54494c45; // "TILE"

export function crc24(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = CRC32_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return ((c ^ 0xffffffff) >>> 0) & 0xffffff;
}

const TILE_ORDER = (() => {
  const arr = new Int32Array(TILE_TOTAL_BLOCKS);
  for (let i = 0; i < TILE_TOTAL_BLOCKS; i++) arr[i] = i;
  let x = TILE_SEED >>> 0;
  for (let i = TILE_TOTAL_BLOCKS - 1; i > 0; i--) {
    x = (Math.imul(1664525, x) + 1013904223) >>> 0;
    const j = x % (i + 1);
    const tmp = arr[i]; arr[i] = arr[j]; arr[j] = tmp;
  }
  return arr;
})();

const PILOT_BITS = (() => {
  const bits = new Float64Array(PILOT_BLOCK_COUNT);
  let x = (TILE_SEED ^ 0xa5a55a5a) >>> 0;
  for (let i = 0; i < PILOT_BLOCK_COUNT; i++) {
    x = (Math.imul(1664525, x) + 1013904223) >>> 0;
    bits[i] = ((x >>> 16) & 1) ? 1.0 : -1.0;
  }
  return bits;
})();

function fft1d(re, im, inverse) {
  const n = re.length;
  for (let i = 1, j = 0; i < n; i++) {
    let bit = n >> 1;
    for (; j & bit; bit >>= 1) j ^= bit;
    j ^= bit;
    if (i < j) {
      let t = re[i]; re[i] = re[j]; re[j] = t;
      t = im[i]; im[i] = im[j]; im[j] = t;
    }
  }
  const sign = inverse ? 1 : -1;
  for (let len = 2; len <= n; len <<= 1) {
    const ang = (sign * 2 * Math.PI) / len;
    const wlenRe = Math.cos(ang);
    const wlenIm = Math.sin(ang);
    const half = len >> 1;
    for (let i = 0; i < n; i += len) {
      let wRe = 1.0, wIm = 0.0;
      for (let j = 0; j < half; j++) {
        const uRe = re[i + j], uIm = im[i + j];
        const vRe = re[i + j + half] * wRe - im[i + j + half] * wIm;
        const vIm = re[i + j + half] * wIm + im[i + j + half] * wRe;
        re[i + j] = uRe + vRe;
        im[i + j] = uIm + vIm;
        re[i + j + half] = uRe - vRe;
        im[i + j + half] = uIm - vIm;
        const nwRe = wRe * wlenRe - wIm * wlenIm;
        wIm = wRe * wlenIm + wIm * wlenRe;
        wRe = nwRe;
      }
    }
  }
  if (inverse) {
    const inv = 1 / n;
    for (let i = 0; i < n; i++) { re[i] *= inv; im[i] *= inv; }
  }
}

function fft2d(re, im, N, inverse) {
  const rowRe = new Float64Array(N);
  const rowIm = new Float64Array(N);
  for (let r = 0; r < N; r++) {
    const off = r * N;
    for (let c = 0; c < N; c++) { rowRe[c] = re[off + c]; rowIm[c] = im[off + c]; }
    fft1d(rowRe, rowIm, inverse);
    for (let c = 0; c < N; c++) { re[off + c] = rowRe[c]; im[off + c] = rowIm[c]; }
  }
  for (let c = 0; c < N; c++) {
    for (let r = 0; r < N; r++) { rowRe[r] = re[r * N + c]; rowIm[r] = im[r * N + c]; }
    fft1d(rowRe, rowIm, inverse);
    for (let r = 0; r < N; r++) { re[r * N + c] = rowRe[r]; im[r * N + c] = rowIm[r]; }
  }
}

function idct8Block(coeff) {
  const tmp = new Float64Array(64);
  const out = new Float64Array(64);
  for (let r = 0; r < 8; r++) {
    for (let n = 0; n < 8; n++) {
      let s = 0;
      for (let k = 0; k < 8; k++) s += coeff[r * 8 + k] * DCT8[k * 8 + n];
      tmp[r * 8 + n] = s;
    }
  }
  for (let c = 0; c < 8; c++) {
    for (let n = 0; n < 8; n++) {
      let s = 0;
      for (let k = 0; k < 8; k++) s += tmp[k * 8 + c] * DCT8[k * 8 + n];
      out[n * 8 + c] = s;
    }
  }
  return out;
}

const PILOT_FFT_CONJ = (() => {
  const tmpl = new Float64Array(TILE_SIZE * TILE_SIZE);
  const pairs = [[1 * 8 + 2, 2 * 8 + 1], [1 * 8 + 3, 3 * 8 + 1], [2 * 8 + 3, 3 * 8 + 2]];
  for (let i = 0; i < PILOT_BLOCK_COUNT; i++) {
    const bId = TILE_ORDER[i];
    const sgn = PILOT_BITS[i];
    const coeff = new Float64Array(64);
    for (const [i1, i2] of pairs) { coeff[i1] = sgn; coeff[i2] = -sgn; }
    const sp = idct8Block(coeff);
    const by = (bId / TILE_BLOCKS_SIDE) | 0;
    const bx = bId % TILE_BLOCKS_SIDE;
    for (let r = 0; r < 8; r++) {
      const rowOff = (by * 8 + r) * TILE_SIZE + bx * 8;
      for (let c = 0; c < 8; c++) tmpl[rowOff + c] = sp[r * 8 + c];
    }
  }
  let mean = 0;
  for (let i = 0; i < tmpl.length; i++) mean += tmpl[i];
  mean /= tmpl.length;
  let normSq = 0;
  for (let i = 0; i < tmpl.length; i++) { tmpl[i] -= mean; normSq += tmpl[i] * tmpl[i]; }
  const invNorm = normSq > 0 ? 1 / Math.sqrt(normSq) : 1;
  const re = new Float64Array(TILE_SIZE * TILE_SIZE);
  const im = new Float64Array(TILE_SIZE * TILE_SIZE);
  for (let i = 0; i < tmpl.length; i++) re[i] = tmpl[i] * invNorm;
  fft2d(re, im, TILE_SIZE, false);
  for (let i = 0; i < im.length; i++) im[i] = -im[i]; // complex conjugate
  return { re, im };
})();

function bilinearResizeLuma(src, sw, sh, dw, dh) {
  const dst = new Float64Array(dw * dh);
  const scaleX = sw / dw;
  const scaleY = sh / dh;
  for (let y = 0; y < dh; y++) {
    const sy = (y + 0.5) * scaleY - 0.5;
    const y0 = Math.max(0, Math.min(sh - 1, Math.floor(sy)));
    const y1 = Math.min(sh - 1, y0 + 1);
    const wy = Math.max(0, Math.min(1, sy - y0));
    const r0 = y0 * sw, r1 = y1 * sw, dOff = y * dw;
    for (let x = 0; x < dw; x++) {
      const sx = (x + 0.5) * scaleX - 0.5;
      const x0 = Math.max(0, Math.min(sw - 1, Math.floor(sx)));
      const x1 = Math.min(sw - 1, x0 + 1);
      const wx = Math.max(0, Math.min(1, sx - x0));
      const v0 = src[r0 + x0] * (1 - wx) + src[r0 + x1] * wx;
      const v1 = src[r1 + x0] * (1 - wx) + src[r1 + x1] * wx;
      dst[dOff + x] = v0 * (1 - wy) + v1 * wy;
    }
  }
  return dst;
}

function highpassResidual(y, w, h) {
  const out = new Float64Array(w * h);
  for (let r = 0; r < h; r++) {
    const rPrev = r > 0 ? r - 1 : 0;
    const rNext = r + 1 < h ? r + 1 : h - 1;
    const oP = rPrev * w, oC = r * w, oN = rNext * w;
    for (let c = 0; c < w; c++) {
      const cPrev = c > 0 ? c - 1 : 0;
      const cNext = c + 1 < w ? c + 1 : w - 1;
      const m = (
        y[oP + cPrev] + y[oP + c] + y[oP + cNext] +
        y[oC + cPrev] + y[oC + c] + y[oC + cNext] +
        y[oN + cPrev] + y[oN + c] + y[oN + cNext]
      ) / 9.0;
      let v = y[oC + c] - m;
      if (v > 18) v = 18;
      else if (v < -18) v = -18;
      out[oC + c] = v;
    }
  }
  return out;
}

function estimateTilePeriodsFromFft(yNat, w, h) {
  const N = (Math.max(w, h) > 512) ? 1024 : 512;
  const fh = Math.min(h, N);
  const fw = Math.min(w, N);
  const y0 = ((h - fh) / 2) | 0;
  const x0 = ((w - fw) / 2) | 0;

  // Red-Team P1-6: Compute 3x3 highpass ONLY on the <= 1024x1024 center crop instead of allocating
  // a full 192 MiB Float64Array on 24 MP mobile photos (parity with Swift TileWatermarkDecoderV2)!
  const cropW = Math.min(w, fw + 2);
  const cropH = Math.min(h, fh + 2);
  const cy0 = Math.max(0, y0 - 1);
  const cx0 = Math.max(0, x0 - 1);
  const crop = new Float64Array(cropW * cropH);
  for (let r = 0; r < cropH; r++) {
    const srcOff = (cy0 + r) * w + cx0;
    const dstOff = r * cropW;
    for (let c = 0; c < cropW; c++) crop[dstOff + c] = yNat[srcOff + c];
  }
  const cropHp = highpassResidual(crop, cropW, cropH);
  const dr0 = y0 - cy0;
  const dc0 = x0 - cx0;

  const re = new Float64Array(N * N);
  const im = new Float64Array(N * N);
  for (let r = 0; r < fh; r++) {
    const srcOff = (dr0 + r) * cropW + dc0;
    const dstOff = r * N;
    for (let c = 0; c < fw; c++) re[dstOff + c] = cropHp[srcOff + c];
  }
  fft2d(re, im, N, false);
  for (let i = 0; i < re.length; i++) {
    const p = re[i] * re[i] + im[i] * im[i];
    const mag = Math.sqrt(p);
    re[i] = p / (Math.pow(mag, 1.4) + 1e-6);
    im[i] = 0;
  }
  fft2d(re, im, N, true);

  const minLag = 56;
  const maxLag = Math.min(320, (fh >> 1) - 4, (fw >> 1) - 4);
  if (maxLag <= minLag) return [];

  const len = maxLag - minLag;
  const combined = new Float64Array(len);
  for (let i = 0; i < len; i++) {
    const lag = minLag + i;
    const hPeak = Math.max(re[lag], re[N + lag], re[(N - 1) * N + lag]);
    const vPeak = Math.max(re[lag * N], re[lag * N + 1], re[lag * N + (N - 1)]);
    combined[i] = hPeak + vPeak;
  }
  const indices = Array.from({ length: len }, (_, i) => i).sort((a, b) => combined[b] - combined[a]);
  const used = [];
  const periods = [];
  for (const idx of indices) {
    if (used.length >= 6) break;
    if (used.some((u) => Math.abs(idx - u) < 4)) continue;
    used.push(idx);
    let lag = minLag + idx;
    if (idx > 0 && idx < len - 1) {
      const yl = combined[idx - 1], yc = combined[idx], yr = combined[idx + 1];
      const denom = yl - 2 * yc + yr;
      if (Math.abs(denom) > 1e-9) {
        lag += Math.max(-0.5, Math.min(0.5, 0.5 * (yl - yr) / denom));
      }
    }
    periods.push(lag);
  }
  return periods;
}

function dct8CoeffTile(tile128, bx, by, u, v) {
  const rBase = by * 8, cBase = bx * 8, tu = u * 8, tv = v * 8;
  let sum = 0;
  for (let r = 0; r < 8; r++) {
    const cu = DCT8[tu + r];
    const rowOff = (rBase + r) * TILE_SIZE + cBase;
    let rsum = 0;
    for (let c = 0; c < 8; c++) rsum += tile128[rowOff + c] * DCT8[tv + c];
    sum += cu * rsum;
  }
  return sum;
}

const MAX_FOLD_RESAMPLED_DIM = 2048; // Parity with native Swift H29.4.1 bounded 256-tile cap!
const MAX_VISUAL_WORK_DIM = 1024;    // Parity with native Swift H29.4.1 bounded <= 1024px visual matcher!

function foldAndDecodeTileForPeriod(yNat, w, h, tObs) {
  const scale = TILE_SIZE / tObs;
  const fullNw = Math.max(TILE_SIZE, Math.round(w * scale));
  const fullNh = Math.max(TILE_SIZE, Math.round(h * scale));
  // Bound resampled window to a centered <= 2048x2048 region so 24 MP mobile photos never OOM!
  let src = yNat;
  let sw = w;
  let sh = h;
  let nw = fullNw;
  let nh = fullNh;
  if (fullNw > MAX_FOLD_RESAMPLED_DIM || fullNh > MAX_FOLD_RESAMPLED_DIM) {
    nw = Math.min(fullNw, MAX_FOLD_RESAMPLED_DIM);
    nh = Math.min(fullNh, MAX_FOLD_RESAMPLED_DIM);
    const cropW = Math.max(TILE_SIZE, Math.min(w, Math.round(nw / scale)));
    const cropH = Math.max(TILE_SIZE, Math.min(h, Math.round(nh / scale)));
    const x0 = ((w - cropW) / 2) | 0;
    const y0 = ((h - cropH) / 2) | 0;
    const cropped = cropLuma(yNat, w, x0, y0, x0 + cropW, y0 + cropH);
    src = cropped.buf;
    sw = cropped.w;
    sh = cropped.h;
  }
  const yRes = bilinearResizeLuma(src, sw, sh, nw, nh);
  const yHp = highpassResidual(yRes, nw, nh);

  const accum = new Float64Array(TILE_SIZE * TILE_SIZE);
  const counts = new Float64Array(TILE_SIZE * TILE_SIZE);

  const tilesY = (nh / TILE_SIZE) | 0;
  const tilesX = (nw / TILE_SIZE) | 0;
  let validTiles = 0;
  const totalFullTiles = tilesY * tilesX;

  for (let ty = 0; ty < tilesY; ty++) {
    for (let tx = 0; tx < tilesX; tx++) {
      const yBase = ty * TILE_SIZE, xBase = tx * TILE_SIZE;
      let sum = 0, sumSq = 0;
      for (let r = 0; r < TILE_SIZE; r++) {
        const off = (yBase + r) * nw + xBase;
        for (let c = 0; c < TILE_SIZE; c++) {
          const v = yHp[off + c];
          sum += v;
          sumSq += v * v;
        }
      }
      const mean = sum / (TILE_SIZE * TILE_SIZE);
      const variance = (sumSq / (TILE_SIZE * TILE_SIZE)) - mean * mean;
      if (variance > 0.02) {
        validTiles++;
        for (let r = 0; r < TILE_SIZE; r++) {
          const srcOff = (yBase + r) * nw + xBase;
          const dstOff = r * TILE_SIZE;
          for (let c = 0; c < TILE_SIZE; c++) {
            accum[dstOff + c] += yHp[srcOff + c];
            counts[dstOff + c] += 1;
          }
        }
      }
    }
  }

  // Partial bottom / right strips
  const fullY = tilesY * TILE_SIZE;
  const fullX = tilesX * TILE_SIZE;
  if (fullY < nh && tilesX > 0) {
    const remH = nh - fullY;
    for (let ty = 0; ty < remH; ty++) {
      const srcRow = (fullY + ty) * nw;
      const dstRow = ty * TILE_SIZE;
      for (let tx = 0; tx < tilesX; tx++) {
        const xBase = tx * TILE_SIZE;
        for (let c = 0; c < TILE_SIZE; c++) {
          accum[dstRow + c] += yHp[srcRow + xBase + c];
          counts[dstRow + c] += 1;
        }
      }
    }
  }
  if (fullX < nw && tilesY > 0) {
    const remW = nw - fullX;
    for (let ty = 0; ty < tilesY; ty++) {
      const yBase = ty * TILE_SIZE;
      for (let r = 0; r < TILE_SIZE; r++) {
        const srcOff = (yBase + r) * nw + fullX;
        const dstOff = r * TILE_SIZE;
        for (let c = 0; c < remW; c++) {
          accum[dstOff + c] += yHp[srcOff + c];
          counts[dstOff + c] += 1;
        }
      }
    }
  }

  const folded = new Float64Array(TILE_SIZE * TILE_SIZE);
  let fMean = 0;
  for (let i = 0; i < folded.length; i++) {
    folded[i] = accum[i] / Math.max(1, counts[i]);
    fMean += folded[i];
  }
  fMean /= folded.length;
  for (let i = 0; i < folded.length; i++) folded[i] -= fMean;

  const re = Float64Array.from(folded);
  const im = new Float64Array(TILE_SIZE * TILE_SIZE);
  fft2d(re, im, TILE_SIZE, false);
  for (let i = 0; i < re.length; i++) {
    const ar = re[i], ai = im[i], br = PILOT_FFT_CONJ.re[i], bi = PILOT_FFT_CONJ.im[i];
    re[i] = ar * br - ai * bi;
    im[i] = ar * bi + ai * br;
  }
  fft2d(re, im, TILE_SIZE, true);

  let peakIdx = 0, peakVal = -Infinity, sumX = 0, sumXSq = 0;
  for (let i = 0; i < re.length; i++) {
    const v = re[i];
    if (v > peakVal) { peakVal = v; peakIdx = i; }
    sumX += v;
    sumXSq += v * v;
  }
  const dy = (peakIdx / TILE_SIZE) | 0;
  const dx = peakIdx % TILE_SIZE;
  const meanXc = sumX / re.length;
  const stdXc = Math.max(1e-9, Math.sqrt(Math.max(0, sumXSq / re.length - meanXc * meanXc)));
  const pilotZ = (peakVal - meanXc) / stdXc;

  // Circular roll by (-dy, -dx)
  const aligned = new Float64Array(TILE_SIZE * TILE_SIZE);
  for (let r = 0; r < TILE_SIZE; r++) {
    const sr = (r + dy) & (TILE_SIZE - 1);
    const dstOff = r * TILE_SIZE, srcOff = sr * TILE_SIZE;
    for (let c = 0; c < TILE_SIZE; c++) {
      aligned[dstOff + c] = folded[srcOff + ((c + dx) & (TILE_SIZE - 1))];
    }
  }

  const totalBits = 152; // 128 payload + 24 CRC
  const bitAcc = new Float64Array(totalBits);
  const bitCnt = new Float64Array(totalBits);
  for (let i = 0; i < DATA_BLOCK_COUNT; i++) {
    const bId = TILE_ORDER[PILOT_BLOCK_COUNT + i];
    const by = (bId / TILE_BLOCKS_SIDE) | 0;
    const bx = bId % TILE_BLOCKS_SIDE;
    const s = (
      (dct8CoeffTile(aligned, bx, by, 1, 2) - dct8CoeffTile(aligned, bx, by, 2, 1)) +
      (dct8CoeffTile(aligned, bx, by, 1, 3) - dct8CoeffTile(aligned, bx, by, 3, 1)) +
      (dct8CoeffTile(aligned, bx, by, 2, 3) - dct8CoeffTile(aligned, bx, by, 3, 2))
    ) / 3.0;
    const bIdx = i % totalBits;
    bitAcc[bIdx] += s;
    bitCnt[bIdx] += 1;
  }

  const means = new Float64Array(totalBits);
  const bits = new Uint8Array(totalBits);
  let confSum = 0;
  for (let i = 0; i < totalBits; i++) {
    means[i] = bitAcc[i] / Math.max(1, bitCnt[i]);
    bits[i] = means[i] > 0 ? 1 : 0;
    confSum += Math.abs(means[i]);
  }

  function checkBits(bArr) {
    const raw = new Uint8Array(19);
    for (let i = 0; i < totalBits; i++) {
      if (bArr[i]) raw[i >> 3] |= (1 << (7 - (i & 7)));
    }
    const payload = raw.slice(0, 16);
    const gotCrc = (raw[16] << 16) | (raw[17] << 8) | raw[18];
    return { payload, crcOk: crc24(payload) === gotCrc };
  }

  let { payload, crcOk } = checkBits(bits);
  if (!crcOk && pilotZ >= 7.5) {
    const weakest = Array.from({ length: totalBits }, (_, i) => i)
      .sort((a, b) => Math.abs(means[a]) - Math.abs(means[b]))
      .slice(0, 10);
    for (const i1 of weakest) {
      bits[i1] ^= 1;
      const tr = checkBits(bits);
      if (tr.crcOk) { payload = tr.payload; crcOk = true; break; }
      bits[i1] ^= 1;
    }
    if (!crcOk) {
      const w8 = weakest.slice(0, 8);
      outer: for (let a = 0; a < w8.length; a++) {
        for (let b = a + 1; b < w8.length; b++) {
          bits[w8[a]] ^= 1; bits[w8[b]] ^= 1;
          const tr = checkBits(bits);
          if (tr.crcOk) { payload = tr.payload; crcOk = true; break outer; }
          bits[w8[a]] ^= 1; bits[w8[b]] ^= 1;
        }
      }
    }
  }

  return {
    payload,
    crcOk,
    pilotZ: Number(pilotZ.toFixed(3)),
    matchedPeriodPx: Number(tObs.toFixed(2)),
    phaseDx: dx,
    phaseDy: dy,
    estimatedScale: Number((TILE_SIZE / tObs).toFixed(4)),
    validTileFraction: totalFullTiles > 0 ? Number((validTiles / totalFullTiles).toFixed(3)) : 1.0,
    confidence: Number((confSum / totalBits).toFixed(3)),
  };
}

export function decodeTileWatermarkV2(rgba, width, height, minPilotZ = 5.5) {
  const yNat = rgbaToLumaF64(rgba, width, height);
  let best = {
    payload: new Uint8Array(16),
    found: false,
    scheme: "proofcam-tilewm-v2.1",
    pilotZ: 0,
    matchedPeriodPx: 0,
    phaseDx: 0,
    phaseDy: 0,
    estimatedScale: 1,
    validTileFraction: 0,
    confidence: 0,
  };

  const tryPeriod = (tObs) => {
    for (const mult of [1.0, 0.996, 1.004]) {
      const tTry = tObs * mult;
      if (tTry < 44.0) continue;
      const r = foldAndDecodeTileForPeriod(yNat, width, height, tTry);
      const found = Boolean(r.crcOk && r.pilotZ >= minPilotZ);
      const cand = { ...r, found, scheme: "proofcam-tilewm-v2.1" };
      if (found) return cand;
      if (cand.pilotZ > best.pilotZ) best = cand;
    }
    return null;
  };

  // Fast path: uncropped canonical short_edge / 8 hypothesis (~5ms!)
  const canonicalT = Math.min(width, height) / 8.0;
  if (canonicalT >= 48.0 && canonicalT <= 420.0) {
    const hit = tryPeriod(canonicalT);
    if (hit) return hit;
  }

  // Slow path: blind 2D FFT PHAT autocorrelation period search for cropped/letterboxed photos
  const periods = estimateTilePeriodsFromFft(yNat, width, height);
  for (const tObs of periods) {
    if (Math.abs(tObs - canonicalT) < 0.8) continue;
    const hit = tryPeriod(tObs);
    if (hit) return hit;
  }
  return best;
}

// ============================================================================
// Geometry-Aware Letterbox Detection & Crop-Aware Verification (Round 6 P0)
// ============================================================================
export function detectLetterboxContentRect(luma, w, h, origWidth = null, origHeight = null) {
  const full = { x0: 0, y0: 0, x1: w, y1: h, visibleFraction: 1.0, framingMode: "full_frame", confidence: 1.0 };
  if (w < 64 || h < 64) return full;

  const origAr = (origWidth && origHeight && origHeight > 0) ? (origWidth / origHeight) : null;
  const candAr = w / h;
  if (origAr !== null && Math.abs(candAr - origAr) / origAr <= 0.03) return full;

  const rowMedian = (r) => {
    const arr = new Float64Array(w);
    const off = r * w;
    for (let c = 0; c < w; c++) arr[c] = luma[off + c];
    arr.sort();
    return arr[w >> 1];
  };
  const colMedian = (c, y0, y1) => {
    const len = y1 - y0;
    const arr = new Float64Array(len);
    for (let r = 0; r < len; r++) arr[r] = luma[(y0 + r) * w + c];
    arr.sort();
    return arr[len >> 1];
  };
  const isBarRow = (r, refM) => {
    if (!(refM < 24.0 || refM > 235.0)) return false;
    const off = r * w;
    let cnt = 0;
    for (let c = 0; c < w; c++) if (Math.abs(luma[off + c] - refM) <= 10.0) cnt++;
    return (cnt / w) >= 0.62;
  };
  const isBarCol = (c, y0, y1, refM) => {
    if (!(refM < 24.0 || refM > 235.0)) return false;
    const len = y1 - y0;
    let cnt = 0;
    for (let r = y0; r < y1; r++) if (Math.abs(luma[r * w + c] - refM) <= 10.0) cnt++;
    return (cnt / len) >= 0.62;
  };

  let top = 0;
  const topRef = rowMedian(0);
  while (top < (((2 * h) / 5) | 0) && isBarRow(top, topRef)) top++;

  let bottom = h;
  const botRef = rowMedian(h - 1);
  while (bottom > (((3 * h) / 5) | 0) && isBarRow(bottom - 1, botRef)) bottom--;

  let left = 0;
  const leftRef = colMedian(0, top, bottom);
  while (left < (((2 * w) / 5) | 0) && isBarCol(left, top, bottom, leftRef)) left++;

  let right = w;
  const rightRef = colMedian(w - 1, top, bottom);
  while (right > (((3 * w) / 5) | 0) && isBarCol(right - 1, top, bottom, rightRef)) right--;

  const trimmedV = top + (h - bottom);
  const trimmedH = left + (w - right);
  if (trimmedV < Math.floor(0.03 * h) && trimmedH < Math.floor(0.03 * w)) return full;

  const innerW = right - left, innerH = bottom - top;
  if (innerW < 64 || innerH < 64) return full;
  const areaFrac = (innerW * innerH) / (w * h);
  if (areaFrac < 0.30) return full;

  const innerAr = innerW / innerH;
  let conf = 0.75;
  if (origAr !== null) {
    const innerErr = Math.abs(innerAr - origAr) / origAr;
    const origErr = Math.abs(candAr - origAr) / origAr;
    if (innerErr > 0.045 || innerErr >= origErr * 0.5) return full;
    conf = Math.max(0.5, Math.min(1.0, 1.0 - innerErr * 10.0));
  }
  return {
    x0: left, y0: top, x1: right, y1: bottom,
    visibleFraction: Number(areaFrac.toFixed(3)),
    framingMode: "letterbox_trimmed",
    confidence: Number(conf.toFixed(3)),
  };
}

function computeMultiscaleV2FromLuma(lumaNat, width, height) {
  const g256 = canonicalBoxResize(lumaNat, width, height, 256, 256);
  let gMean = 0;
  for (let i = 0; i < g256.length; i++) gMean += g256[i];
  gMean /= g256.length;
  let varSum = 0;
  for (let i = 0; i < g256.length; i++) { const d = g256[i] - gMean; varSum += d * d; }
  const gStd = Math.max(4.0, Math.sqrt(varSum / g256.length));
  const gGrad = Math.max(1.0, gradEnergy(g256, 256, 256));

  const out = new Uint8Array(136);
  out.set(dctHashF64(g256, 256, 256, 32, 8).digest, 0);
  let qIdx = 0;
  for (let r = 0; r < 2; r++) {
    for (let c = 0; c < 2; c++) {
      const p = cropLuma(g256, 256, c * 128, r * 128, (c + 1) * 128, (r + 1) * 128);
      out.set(dctHashF64(p.buf, 128, 128, 32, 8).digest, 8 + qIdx * 8);
      qIdx++;
    }
  }
  let tIdx = 0;
  for (let r = 0; r < 4; r++) {
    for (let c = 0; c < 4; c++) {
      const p = cropLuma(g256, 256, c * 64, r * 64, (c + 1) * 64, (r + 1) * 64);
      const { digest, quality } = dctHashF64(p.buf, 64, 64, 16, 4);
      let m = 0;
      for (let i = 0; i < p.buf.length; i++) m += p.buf[i];
      m /= p.buf.length;
      let vs = 0;
      for (let i = 0; i < p.buf.length; i++) { const d = p.buf[i] - m; vs += d * d; }
      const s = Math.sqrt(vs / p.buf.length);
      const gr = gradEnergy(p.buf, 64, 64);
      const off = 40 + tIdx * 6;
      out.set(digest, off);
      out[off + 2] = quantByte((m - gMean) / gStd, -3.0, 3.0);
      out[off + 3] = quantByte(s / gStd, 0.0, 3.0);
      out[off + 4] = quantByte(gr / gGrad, 0.0, 4.0);
      out[off + 5] = Math.min(100, quality);
      tIdx++;
    }
  }
  return out;
}

export function evaluateCandidateImageV2({
  rgba,
  width,
  height,
  refBytes,
  origWidth = null,
  origHeight = null,
  cropRefs = null,
  wmPeriodPx = null,
}) {
  let luma = rgbaToLumaF64(rgba, width, height);
  let lw = width;
  let lh = height;
  let workScale = 1.0;
  // Cap working luma to <= 1024px long edge so 24 MP mobile photos stay bounded & fast (H30.1.1 P1-5)!
  if (Math.max(lw, lh) > MAX_VISUAL_WORK_DIM) {
    const s = MAX_VISUAL_WORK_DIM / Math.max(lw, lh);
    const dw = Math.max(64, Math.round(lw * s));
    const dh = Math.max(64, Math.round(lh * s));
    workScale = dw / lw;
    luma = canonicalBoxResize(luma, lw, lh, dw, dh);
    lw = dw;
    lh = dh;
  }
  const scaledWmPeriodPx = wmPeriodPx && wmPeriodPx > 0 ? wmPeriodPx * workScale : null;
  const reg = detectLetterboxContentRect(luma, lw, lh, origWidth, origHeight);
  let workLuma = luma, ww = lw, wh = lh;
  if (reg.framingMode === "letterbox_trimmed") {
    const cropped = cropLuma(luma, lw, reg.x0, reg.y0, reg.x1, reg.y1);
    workLuma = cropped.buf;
    ww = cropped.w;
    wh = cropped.h;
  }

  const candDesc = computeMultiscaleV2FromLuma(workLuma, ww, wh);
  const primary = {
    ...evaluateMultiscaleV2(refBytes, candDesc),
    framingMode: reg.framingMode,
    contentFractionOfCandidate: reg.visibleFraction,
    estimatedSourceCoverage: 1.0,
    registrationConfidence: reg.confidence,
  };
  if (primary.verdict === "blue_strong_match") return primary;

  const candAr = ww / wh;
  const origAr = (origWidth && origHeight && origHeight > 0) ? (origWidth / origHeight) : null;
  const arMismatch = origAr !== null ? Math.abs(candAr - origAr) / origAr : 0;

  if (cropRefs && (origAr === null || arMismatch > 0.04)) {
    let bestPreset = null;
    const entries = cropRefs instanceof Map ? Array.from(cropRefs.entries()) : Object.entries(cropRefs);
    for (const [presetName, entry] of entries) {
      const getVal = (k) => (entry instanceof Map ? entry.get(k) : entry?.[k]);
      const alg = getVal("alg");
      if (alg && alg !== "proofcam-msgrid-v2.2") continue;
      const aspect = getVal("aspect");
      const rawBytes = getVal("bytes");
      if (!Array.isArray(aspect) || aspect.length !== 2 || !(rawBytes instanceof Uint8Array)) continue;
      const presetAr = aspect[0] / aspect[1];
      if (Math.abs(candAr - presetAr) / presetAr > 0.05) continue;
      const permille = getVal("visible_permille");
      const srcCov = typeof permille === "number" ? Number((permille / 1000).toFixed(3)) : Number(getVal("visible_fraction") ?? 0.75);
      const evP = {
        ...evaluateMultiscaleV2(rawBytes, candDesc),
        framingMode: `crop_preset:${presetName}`,
        contentFractionOfCandidate: reg.visibleFraction,
        estimatedSourceCoverage: srcCov,
        registrationConfidence: 0.9,
      };
      if (evP.verdict === "blue_strong_match" && (!bestPreset || evP.tileMean < bestPreset.tileMean)) {
        bestPreset = evP;
      }
    }
    if (bestPreset) return bestPreset;
  }

  let cropZoomDetected = false;
  if (scaledWmPeriodPx && scaledWmPeriodPx > 0) {
    const expectedUncropped = Math.min(ww, wh) / 8.0;
    if (expectedUncropped > 0 && (scaledWmPeriodPx / expectedUncropped) >= 1.12) cropZoomDetected = true;
  }

  const severeUnrelated = primary.tileMean >= 60.0 && primary.divergentTiles >= 14;
  if ((arMismatch > 0.06 || cropZoomDetected) && !severeUnrelated && (primary.verdict === "amber_mismatch" || primary.verdict === "amber_visual_differences")) {
    const srcCov = cropZoomDetected && scaledWmPeriodPx
      ? Number(Math.min(1.0, Math.pow(Math.min(ww, wh) / (8.0 * scaledWmPeriodPx), 2)).toFixed(3))
      : origAr ? Number(Math.min(candAr / origAr, origAr / candAr).toFixed(3)) : 0.5;
    return {
      ...primary,
      verdict: "gray_inconclusive",
      framingMode: "framing_unresolved",
      contentFractionOfCandidate: reg.visibleFraction,
      estimatedSourceCoverage: srcCov,
      registrationConfidence: 0.3,
    };
  }
  return primary;
}
