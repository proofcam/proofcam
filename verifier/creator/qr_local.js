/**
 * ProofCam Self-Hosted Local QR Code Encoder (`verifier/creator/qr_local.js` — Milestone H32.1).
 *
 * Pure zero-dependency ISO/IEC 18004 Byte-Mode QR Code encoder (Versions 1–6, EC Level M,
 * Reed-Solomon over GF(256) with polynomial 0x11D, all 8 ISO mask patterns with penalty scoring).
 * Supports up to 106 UTF-8 bytes — plenty for any canonical `https://proofcam.me/@<handle>` URL.
 * Zero external requests, zero third-party CDNs, strict CSP compatible.
 */

// GF(256) tables with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(ecCount) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < ecCount; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecCount - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecCount; j++) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

// ISO/IEC 18004 Level M tables for Versions 1–6:
// [version, size, dataCodewords, ecPerBlock, numBlocks, alignCenters]
const QR_LEVEL_M_VERSIONS = [
  { version: 1, size: 21, totalData: 16, ecPerBlock: 10, blocks: [16], align: [] },
  { version: 2, size: 25, totalData: 28, ecPerBlock: 16, blocks: [28], align: [6, 18] },
  { version: 3, size: 29, totalData: 44, ecPerBlock: 26, blocks: [44], align: [6, 22] },
  { version: 4, size: 33, totalData: 64, ecPerBlock: 18, blocks: [32, 32], align: [6, 26] },
  { version: 5, size: 37, totalData: 86, ecPerBlock: 24, blocks: [43, 43], align: [6, 30] },
  { version: 6, size: 41, totalData: 108, ecPerBlock: 16, blocks: [27, 27, 27, 27], align: [6, 34] },
];

function computeFormatBits(ecLevelBits, maskPattern) {
  const data = (ecLevelBits << 3) | maskPattern;
  let rem = data << 10;
  const poly = 0b10100110111;
  for (let i = 14; i >= 10; i--) {
    if ((rem >>> i) & 1) rem ^= poly << (i - 10);
  }
  return ((data << 10) | rem) ^ 0b101010000010010;
}

function buildDataCodewords(bytes, spec) {
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  // Byte mode indicator (0100) + 8-bit character count (Versions 1–9)
  pushBits(0b0100, 4);
  pushBits(bytes.length, 8);
  for (const b of bytes) pushBits(b, 8);

  const capacityBits = spec.totalData * 8;
  const term = Math.min(4, capacityBits - bits.length);
  for (let i = 0; i < term; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);

  const out = new Uint8Array(spec.totalData);
  let idx = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    out[idx++] = b;
  }
  const padBytes = [0xec, 0x11];
  let padIdx = 0;
  while (idx < spec.totalData) {
    out[idx++] = padBytes[padIdx & 1];
    padIdx++;
  }

  // Split into RS blocks & interleave data + EC codewords
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  for (const bLen of spec.blocks) {
    const chunk = out.subarray(offset, offset + bLen);
    offset += bLen;
    dataBlocks.push(chunk);
    ecBlocks.push(rsRemainder(chunk, spec.ecPerBlock));
  }

  const finalBytes = [];
  const maxDataLen = Math.max(...spec.blocks);
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) {
      if (i < blk.length) finalBytes.push(blk[i]);
    }
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (const ec of ecBlocks) finalBytes.push(ec[i]);
  }
  return Uint8Array.from(finalBytes);
}

function buildBaseMatrix(spec) {
  const n = spec.size;
  const modules = Array.from({ length: n }, () => new Int8Array(n)); // 0=white, 1=black
  const isFunc = Array.from({ length: n }, () => new Uint8Array(n));

  const setFunc = (r, c, dark) => {
    if (r < 0 || r >= n || c < 0 || c >= n) return;
    modules[r][c] = dark ? 1 : 0;
    isFunc[r][c] = 1;
  };

  const drawFinder = (r0, c0) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = r0 + dr;
        const c = c0 + dc;
        if (r < 0 || r >= n || c < 0 || c >= n) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const dark =
          inOuter &&
          (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
        setFunc(r, c, dark);
      }
    }
  };

  drawFinder(0, 0);
  drawFinder(0, n - 7);
  drawFinder(n - 7, 0);

  // Timing patterns
  for (let i = 8; i < n - 8; i++) {
    setFunc(6, i, (i & 1) === 0);
    setFunc(i, 6, (i & 1) === 0);
  }

  // Alignment patterns
  for (const r of spec.align) {
    for (const c of spec.align) {
      if ((r === 6 && c === 6) || (r === 6 && c === n - 7) || (r === n - 7 && c === 6)) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFunc(r + dr, c + dc, dist === 2 || dist === 0);
        }
      }
    }
  }

  // Dark module + reserve format areas
  setFunc(n - 8, 8, true);
  for (let i = 0; i < 9; i++) {
    if (!isFunc[8][i]) isFunc[8][i] = 1;
    if (!isFunc[i][8]) isFunc[i][8] = 1;
  }
  for (let i = 0; i < 8; i++) {
    if (!isFunc[8][n - 1 - i]) isFunc[8][n - 1 - i] = 1;
    if (!isFunc[n - 1 - i][8]) isFunc[n - 1 - i][8] = 1;
  }

  return { modules, isFunc };
}

function placeDataBits(modules, isFunc, codewords) {
  const n = modules.length;
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  let upward = true;

  for (let right = n - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < n; step++) {
      const r = upward ? n - 1 - step : step;
      for (let dx = 0; dx < 2; dx++) {
        const c = right - dx;
        if (isFunc[r][c]) continue;
        let bit = 0;
        if (bitIdx < totalBits) {
          bit = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
        modules[r][c] = bit;
      }
    }
    upward = !upward;
  }
}

function maskBit(pattern, r, c) {
  switch (pattern) {
    case 0: return ((r + c) % 2) === 0;
    case 1: return (r % 2) === 0;
    case 2: return (c % 3) === 0;
    case 3: return ((r + c) % 3) === 0;
    case 4: return (((r >>> 1) + Math.floor(c / 3)) % 2) === 0;
    case 5: return (((r * c) % 2) + ((r * c) % 3)) === 0;
    case 6: return ((((r * c) % 2) + ((r * c) % 3)) % 2) === 0;
    case 7: return ((((r + c) % 2) + ((r * c) % 3)) % 2) === 0;
    default: return false;
  }
}

function applyFormatInfo(modules, maskPattern) {
  const n = modules.length;
  // Level M format indicator bits = 00
  const fmt = computeFormatBits(0b00, maskPattern);
  const bitAt = (i) => (fmt >>> i) & 1;

  // Around top-left finder
  const tlCoords = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ];
  for (let i = 0; i < 15; i++) {
    const [r, c] = tlCoords[i];
    modules[r][c] = bitAt(14 - i);
  }

  // Split across bottom-left and top-right finders
  for (let i = 0; i < 7; i++) {
    modules[n - 1 - i][8] = bitAt(14 - i);
  }
  for (let i = 0; i < 8; i++) {
    modules[8][n - 8 + i] = bitAt(7 - i);
  }
}

function penaltyScore(modules) {
  const n = modules.length;
  let score = 0;

  // Rule 1: runs of >= 5 same-color modules in rows/cols
  for (let r = 0; r < n; r++) {
    let runColor = modules[r][0], runLen = 1;
    for (let c = 1; c < n; c++) {
      if (modules[r][c] === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runColor = modules[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }
  for (let c = 0; c < n; c++) {
    let runColor = modules[0][c], runLen = 1;
    for (let r = 1; r < n; r++) {
      if (modules[r][c] === runColor) {
        runLen++;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runColor = modules[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }

  // Rule 2: 2x2 same-color blocks
  for (let r = 0; r < n - 1; r++) {
    for (let c = 0; c < n - 1; c++) {
      const v = modules[r][c];
      if (v === modules[r][c + 1] && v === modules[r + 1][c] && v === modules[r + 1][c + 1]) {
        score += 3;
      }
    }
  }

  // Rule 4: dark module balance
  let dark = 0;
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) dark += modules[r][c];
  }
  const pct = (dark * 100) / (n * n);
  score += Math.floor(Math.abs(pct - 50) / 5) * 10;
  return score;
}

/**
 * Encodes a UTF-8 string into a QR matrix (`size x size` Uint8Array rows of 0/1) with EC Level M.
 * Includes recommended `quietZone: 4` metadata for rendering.
 */
export function encodeQrMatrix(text) {
  const bytes = new TextEncoder().encode(String(text || ""));
  const spec = QR_LEVEL_M_VERSIONS.find((s) => bytes.length + 2 <= s.totalData);
  if (!spec) {
    throw new Error(`QR payload exceeds supported length (${bytes.length} bytes)`);
  }
  const codewords = buildDataCodewords(bytes, spec);
  const { modules: base, isFunc } = buildBaseMatrix(spec);
  placeDataBits(base, isFunc, codewords);

  let bestPenalty = Infinity;
  let bestMatrix = null;
  let bestMask = 0;
  for (let m = 0; m < 8; m++) {
    const cand = base.map((row) => Int8Array.from(row));
    for (let r = 0; r < spec.size; r++) {
      for (let c = 0; c < spec.size; c++) {
        if (!isFunc[r][c] && maskBit(m, r, c)) cand[r][c] ^= 1;
      }
    }
    applyFormatInfo(cand, m);
    const p = penaltyScore(cand);
    if (p < bestPenalty) {
      bestPenalty = p;
      bestMatrix = cand;
      bestMask = m;
    }
  }

  return {
    version: spec.version,
    size: spec.size,
    quietZone: 4,
    mask: bestMask,
    modules: bestMatrix,
  };
}
