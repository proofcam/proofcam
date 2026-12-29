/**
 * ProofCam Embedded Passport WebCrypto Engine (`EmbeddedPassportV1` — "ProofCam Inside")
 * (`verifier/embedded_passport.js`, Milestone H39.2).
 *
 * 100% byte-for-byte compatible with Python `protocol/embedded_passport_v1.py` and
 * Swift `ios/ProofCamCore/Sources/ProofCamCore/EmbeddedPassportV1.swift`:
 * - Pure WebCrypto ESM (identical in Browser, Offline PWA, SDK, and Node 20+)
 * - JPEG APP11 (0xFF 0xEB) contiguous chunk group immediately before first SOS (0xFF 0xDA)
 * - MP4 trailing top-level `uuid` box (UUIDv5 `833336d5-f6dc-5d2b-a2c8-85f41572f724`) at exact EOF
 * - Strict canonical PortableBundleV1 JSON validation (duplicate-key rejection, 8-key allowlist)
 * - Explicit separate resource limits enforced BEFORE allocation and AFTER extraction
 */

import { bytesEqual, bytesToHex, sha256 } from "./cbor_cose.js";

const TE = new TextEncoder();
const TD = new TextDecoder("utf-8", { fatal: true });

export const PROOFCAM_PASSPORT_MAGIC = new Uint8Array([
  0x50, 0x52, 0x4f, 0x4f, 0x46, 0x43, 0x41, 0x4d, 0x5f, 0x50, 0x41, 0x53, 0x53, 0x50, 0x4f, 0x52,
  0x54, 0x5f, 0x56, 0x31, 0x00,
]); // "PROOFCAM_PASSPORT_V1\0" (21 bytes)

export const FRAMING_VERSION_V1 = 0x01;
export const COMMON_HEADER_BYTES = 65;

export const JPEG_CHUNK_DATA_BYTES = 60 * 1024; // 61,440 bytes
export const MAX_EMBEDDED_PASSPORT_BYTES = 384 * 1024; // 393,216 bytes
export const MAX_JPEG_CHUNKS = Math.ceil(MAX_EMBEDDED_PASSPORT_BYTES / JPEG_CHUNK_DATA_BYTES); // 7
export const MAX_JPEG_FRAMING_OVERHEAD_BYTES = MAX_JPEG_CHUNKS * (2 + 2 + COMMON_HEADER_BYTES); // 483
export const MP4_FRAMING_OVERHEAD_BYTES = 4 + 4 + 16 + COMMON_HEADER_BYTES; // 89

export const MAX_REGISTERED_PHOTO_BYTES = 25 * 1024 * 1024; // 25 MiB
export const MAX_REGISTERED_VIDEO_BYTES = 128 * 1024 * 1024; // 128 MiB
export const MAX_EMBEDDED_PHOTO_FILE_BYTES =
  MAX_REGISTERED_PHOTO_BYTES + MAX_EMBEDDED_PASSPORT_BYTES + MAX_JPEG_FRAMING_OVERHEAD_BYTES;
export const MAX_EMBEDDED_VIDEO_FILE_BYTES =
  MAX_REGISTERED_VIDEO_BYTES + MAX_EMBEDDED_PASSPORT_BYTES + MP4_FRAMING_OVERHEAD_BYTES;

// Shared defensive parser complexity caps (Astra Round 84 P0)
export const MAX_MP4_CONTAINER_DEPTH = 12;
export const MAX_MP4_TOTAL_BOXES = 16384;
export const MAX_MP4_TOP_LEVEL_BOXES = 4096;
export const MAX_JPEG_MARKERS = 4096;

// UUIDv5(NAMESPACE_URL, "https://proofcam.me/spec/embedded-passport/v1")
// 833336d5-f6dc-5d2b-a2c8-85f41572f724
export const PROOFCAM_MP4_UUID_BYTES = new Uint8Array([
  0x83, 0x33, 0x36, 0xd5, 0xf6, 0xdc, 0x5d, 0x2b,
  0xa2, 0xc8, 0x85, 0xf4, 0x15, 0x72, 0xf7, 0x24,
]);

const CANONICAL_OUTER_KEYS = [
  "alg",
  "ciphertext_b64url",
  "kdf",
  "nonce_b64url",
  "object_id_hex",
  "purpose",
  "type",
  "v",
];
const ALLOWED_OUTER_KEY_SET = new Set(CANONICAL_OUTER_KEYS);
const HEX32_RE = /^[0-9a-f]{32}$/;
const B64U_STRICT_RE = /^[A-Za-z0-9_-]+$/;

export class EmbeddedPassportError extends Error {
  constructor(message, code = "malformed_embedded_passport") {
    super(message);
    this.name = "EmbeddedPassportError";
    this.code = code;
  }
}

function toU8(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  throw new EmbeddedPassportError("Expected binary Uint8Array/ArrayBuffer input");
}

function readUint16BE(buf, off) {
  return ((buf[off] << 8) | buf[off + 1]) >>> 0;
}

function readUint32BE(buf, off) {
  return (((buf[off] << 24) >>> 0) + ((buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3])) >>> 0;
}

function readUint64BEBigInt(buf, off) {
  const hi = BigInt(readUint32BE(buf, off));
  const lo = BigInt(readUint32BE(buf, off + 4));
  return (hi << 32n) | lo;
}

const MAX_CIPHERTEXT_B64U_LEN = 349547;

function isCanonicalBase64Url(s, expectedByteLen = null) {
  if (typeof s !== "string" || !B64U_STRICT_RE.test(s) || s.length % 4 === 1) return false;
  const rem = s.length % 4;
  if (rem === 2 || rem === 3) {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const lastVal = alphabet.indexOf(s[s.length - 1]);
    if (lastVal < 0) return false;
    const mask = rem === 2 ? 0x0f : 0x03;
    if ((lastVal & mask) !== 0) return false;
  }
  if (expectedByteLen !== null) {
    const byteLen = Math.floor((s.length * 3) / 4);
    if (byteLen !== expectedByteLen) return false;
  }
  return true;
}

function writeUint16BE(buf, off, val) {
  buf[off] = (val >>> 8) & 0xff;
  buf[off + 1] = val & 0xff;
}

function writeUint32BE(buf, off, val) {
  buf[off] = (val >>> 24) & 0xff;
  buf[off + 1] = (val >>> 16) & 0xff;
  buf[off + 2] = (val >>> 8) & 0xff;
  buf[off + 3] = val & 0xff;
}

function startsWithBytes(buf, offset, prefix) {
  if (offset + prefix.length > buf.length) return false;
  for (let i = 0; i < prefix.length; i += 1) {
    if (buf[offset + i] !== prefix[i]) return false;
  }
  return true;
}

function ascii4(buf, off) {
  return String.fromCharCode(buf[off], buf[off + 1], buf[off + 2], buf[off + 3]);
}

/**
 * Reject duplicate top-level keys in a JSON object before JSON.parse collapses them.
 */
function assertNoDuplicateTopLevelKeys(jsonText) {
  let i = 0;
  const n = jsonText.length;
  const skipWs = () => {
    while (i < n && (jsonText[i] === " " || jsonText[i] === "\t" || jsonText[i] === "\n" || jsonText[i] === "\r")) {
      i += 1;
    }
  };
  const readStr = () => {
    if (jsonText[i] !== '"') throw new EmbeddedPassportError("Expected JSON string key");
    let out = "";
    i += 1;
    while (i < n) {
      const ch = jsonText[i];
      if (ch === '"') {
        i += 1;
        return out;
      }
      if (ch === "\\") {
        if (i + 1 >= n) throw new EmbeddedPassportError("Unterminated escape in JSON string");
        const esc = jsonText[i + 1];
        if (esc === "u") {
          const hex = jsonText.slice(i + 2, i + 6);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw new EmbeddedPassportError("Invalid unicode escape");
          out += String.fromCharCode(parseInt(hex, 16));
          i += 6;
        } else {
          out += esc;
          i += 2;
        }
      } else {
        out += ch;
        i += 1;
      }
    }
    throw new EmbeddedPassportError("Unterminated JSON string");
  };
  const skipVal = () => {
    skipWs();
    if (i >= n) throw new EmbeddedPassportError("Unexpected end of JSON");
    const ch = jsonText[i];
    if (ch === '"') {
      readStr();
      return;
    }
    if (ch === "{" || ch === "[") {
      const close = ch === "{" ? "}" : "]";
      let depth = 1;
      i += 1;
      while (i < n && depth > 0) {
        if (jsonText[i] === '"') {
          readStr();
        } else if (jsonText[i] === ch) {
          depth += 1;
          i += 1;
        } else if (jsonText[i] === close) {
          depth -= 1;
          i += 1;
        } else {
          i += 1;
        }
      }
      return;
    }
    while (i < n && jsonText[i] !== "," && jsonText[i] !== "}" && jsonText[i] !== " " && jsonText[i] !== "\t" && jsonText[i] !== "\n" && jsonText[i] !== "\r") {
      i += 1;
    }
  };

  skipWs();
  if (jsonText[i] !== "{") throw new EmbeddedPassportError("Passport envelope must be a JSON object");
  i += 1;
  const seen = new Set();
  skipWs();
  if (jsonText[i] === "}") return;
  while (i < n) {
    skipWs();
    const key = readStr();
    if (seen.has(key)) throw new EmbeddedPassportError(`Duplicate JSON key in Passport envelope: ${key}`);
    seen.add(key);
    skipWs();
    if (jsonText[i] !== ":") throw new EmbeddedPassportError("Expected ':' after JSON key");
    i += 1;
    skipVal();
    skipWs();
    if (jsonText[i] === ",") {
      i += 1;
      continue;
    }
    if (jsonText[i] === "}") return;
    throw new EmbeddedPassportError("Malformed JSON object in Passport envelope");
  }
}

export function canonicalizePassportJson(passportJsonBytes, { requireAlreadyCanonical = false } = {}) {
  const raw = toU8(passportJsonBytes);
  if (raw.length === 0) {
    throw new EmbeddedPassportError("Passport payload is empty");
  }
  if (raw.length > MAX_EMBEDDED_PASSPORT_BYTES) {
    throw new EmbeddedPassportError(
      `Passport payload (${raw.length} bytes) exceeds ${MAX_EMBEDDED_PASSPORT_BYTES}-byte limit`,
      "resource_limit_exceeded"
    );
  }
  if (raw.length >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) {
    throw new EmbeddedPassportError("Passport payload must not contain a UTF-8 BOM");
  }
  let text;
  try {
    text = TD.decode(raw);
  } catch {
    throw new EmbeddedPassportError("Passport payload is not valid UTF-8");
  }
  if (requireAlreadyCanonical && (text.endsWith("\n") || text.endsWith("\r"))) {
    throw new EmbeddedPassportError("Embedded Passport JSON must not have trailing newline");
  }
  assertNoDuplicateTopLevelKeys(text);
  let obj;
  try {
    obj = JSON.parse(text);
  } catch {
    throw new EmbeddedPassportError("Passport payload is not valid JSON");
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    throw new EmbeddedPassportError("Passport envelope must be a JSON object");
  }
  const keys = Object.keys(obj);
  if (keys.length !== ALLOWED_OUTER_KEY_SET.size || keys.some((k) => !ALLOWED_OUTER_KEY_SET.has(k))) {
    throw new EmbeddedPassportError("Passport envelope keys do not match PortableBundleV1 allowlist");
  }
  if (obj.type !== "proofcam.portable_bundle.v1") {
    throw new EmbeddedPassportError(`Unsupported Passport type: ${String(obj.type)}`);
  }
  if (obj.v !== 1) {
    throw new EmbeddedPassportError(`Unsupported Passport version: ${String(obj.v)}`);
  }
  if (obj.purpose !== "portable") {
    throw new EmbeddedPassportError("Embedded Passport must have purpose='portable'");
  }
  if (obj.alg !== "A256GCM") {
    throw new EmbeddedPassportError(`Unsupported Passport alg: ${String(obj.alg)}`);
  }
  if (obj.kdf !== "HKDF-SHA256") {
    throw new EmbeddedPassportError(`Unsupported Passport kdf: ${String(obj.kdf)}`);
  }
  if (typeof obj.object_id_hex !== "string" || !HEX32_RE.test(obj.object_id_hex)) {
    throw new EmbeddedPassportError("Invalid object_id_hex in Passport envelope");
  }
  if (typeof obj.nonce_b64url !== "string" || obj.nonce_b64url.length !== 16 || !isCanonicalBase64Url(obj.nonce_b64url, 12)) {
    throw new EmbeddedPassportError("Invalid nonce_b64url in Passport envelope");
  }
  if (
    typeof obj.ciphertext_b64url !== "string" ||
    obj.ciphertext_b64url.length < 23 ||
    obj.ciphertext_b64url.length > MAX_CIPHERTEXT_B64U_LEN ||
    !isCanonicalBase64Url(obj.ciphertext_b64url)
  ) {
    throw new EmbeddedPassportError("Invalid ciphertext_b64url in Passport envelope");
  }

  const ordered = {};
  for (const k of CANONICAL_OUTER_KEYS) ordered[k] = obj[k];
  const canonical = TE.encode(JSON.stringify(ordered));
  if (canonical.length > MAX_EMBEDDED_PASSPORT_BYTES) {
    throw new EmbeddedPassportError(
      `Canonical Passport (${canonical.length} bytes) exceeds ${MAX_EMBEDDED_PASSPORT_BYTES}-byte limit`,
      "resource_limit_exceeded"
    );
  }
  if (requireAlreadyCanonical && !bytesEqual(raw, canonical)) {
    throw new EmbeddedPassportError("Embedded Passport JSON is not in canonical V1 serialization form");
  }
  return canonical;
}

function packCommonHeader({ chunkIndex, chunkCount, totalLength, chunkOffset, passportSha256 }) {
  const out = new Uint8Array(COMMON_HEADER_BYTES);
  out.set(PROOFCAM_PASSPORT_MAGIC, 0);
  out[21] = FRAMING_VERSION_V1;
  out[22] = 0x00;
  out[23] = chunkIndex & 0xff;
  out[24] = chunkCount & 0xff;
  writeUint32BE(out, 25, totalLength);
  writeUint32BE(out, 29, chunkOffset);
  out.set(passportSha256, 33);
  return out;
}

function parseCommonHeader(payload) {
  if (payload.length < COMMON_HEADER_BYTES) {
    throw new EmbeddedPassportError("Embedded Passport header is truncated", "truncated_embedded_proof");
  }
  if (!startsWithBytes(payload, 0, PROOFCAM_PASSPORT_MAGIC)) {
    throw new EmbeddedPassportError("Missing PROOFCAM_PASSPORT_V1 magic header");
  }
  const version = payload[21];
  const flags = payload[22];
  const chunkIndex = payload[23];
  const chunkCount = payload[24];
  const totalLength = readUint32BE(payload, 25);
  const chunkOffset = readUint32BE(payload, 29);
  const passportSha256 = payload.subarray(33, 65);
  const chunkData = payload.subarray(65);

  if (version !== FRAMING_VERSION_V1) {
    throw new EmbeddedPassportError(`Unsupported EmbeddedPassport framing version: ${version}`, "unsupported_proof_version");
  }
  if (flags !== 0) {
    throw new EmbeddedPassportError(`Non-zero EmbeddedPassport flags: ${flags}`);
  }
  if (totalLength === 0 || totalLength > MAX_EMBEDDED_PASSPORT_BYTES) {
    throw new EmbeddedPassportError(`Invalid total_passport_length: ${totalLength}`, "resource_limit_exceeded");
  }
  if (chunkCount === 0 || chunkCount > MAX_JPEG_CHUNKS) {
    throw new EmbeddedPassportError(`Invalid chunk_count: ${chunkCount}`);
  }
  if (chunkIndex >= chunkCount) {
    throw new EmbeddedPassportError(`chunk_index (${chunkIndex}) >= chunk_count (${chunkCount})`);
  }
  if (chunkData.length === 0) {
    throw new EmbeddedPassportError("Empty chunk_data in EmbeddedPassport segment");
  }
  return { version, flags, chunkIndex, chunkCount, totalLength, chunkOffset, passportSha256, chunkData };
}

function walkJpegStructure(data, { forEmbed = false } = {}) {
  const n = data.length;
  if (n < 4 || data[0] !== 0xff || data[1] !== 0xd8) {
    throw new EmbeddedPassportError("Not a valid JPEG file (missing SOI marker)", "unsupported_container_profile");
  }
  let pos = 2;
  let firstSosOffset = -1;
  const proofcamSegments = [];
  let sawEoi = false;
  let markerCount = 0;

  while (pos < n) {
    markerCount += 1;
    if (markerCount > MAX_JPEG_MARKERS) {
      throw new EmbeddedPassportError(`JPEG marker count exceeds limit (${MAX_JPEG_MARKERS})`, "resource_limit_exceeded");
    }
    if (data[pos] !== 0xff) {
      throw new EmbeddedPassportError(`Invalid JPEG marker alignment at byte ${pos}`);
    }
    const segStart = pos;
    while (pos < n && data[pos] === 0xff) pos += 1;
    if (pos >= n) {
      throw new EmbeddedPassportError("Truncated JPEG marker at EOF", "truncated_embedded_proof");
    }
    const marker = data[pos++];
    if (marker === 0x00) {
      throw new EmbeddedPassportError(`Unexpected stuffed byte 0xFF00 outside scan at ${segStart}`);
    }
    if (marker === 0xd8) {
      throw new EmbeddedPassportError(`Unexpected duplicate SOI marker at ${segStart}`);
    }
    if (marker === 0xd9) {
      sawEoi = true;
      if (pos !== n && (forEmbed || proofcamSegments.length > 0)) {
        throw new EmbeddedPassportError(`Trailing data (${n - pos} bytes) after JPEG EOI marker`);
      }
      break;
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      continue;
    }
    if (pos + 2 > n) {
      throw new EmbeddedPassportError(`Truncated JPEG marker 0xFF${marker.toString(16)} length`, "truncated_embedded_proof");
    }
    const segLen = readUint16BE(data, pos);
    if (segLen < 2) {
      throw new EmbeddedPassportError(`Invalid JPEG marker length ${segLen} at ${segStart}`);
    }
    const segEnd = pos + segLen;
    if (segEnd > n) {
      throw new EmbeddedPassportError(`JPEG marker extends past EOF`, "truncated_embedded_proof");
    }
    const payload = data.subarray(pos + 2, segEnd);
    pos = segEnd;

    if (marker === 0xeb && startsWithBytes(payload, 0, PROOFCAM_PASSPORT_MAGIC)) {
      proofcamSegments.push({ segStart, segEnd, isPreSos: firstSosOffset === -1, payload });
    }

    if (marker === 0xda) {
      if (firstSosOffset === -1) firstSosOffset = segStart;
      while (pos < n) {
        const ffIdx = data.indexOf(0xff, pos);
        if (ffIdx === -1) {
          throw new EmbeddedPassportError("JPEG entropy scan truncated before EOI", "truncated_embedded_proof");
        }
        let p = ffIdx + 1;
        while (p < n && data[p] === 0xff) p += 1;
        if (p >= n) {
          throw new EmbeddedPassportError("JPEG truncated inside marker after scan", "truncated_embedded_proof");
        }
        const nxt = data[p];
        if (nxt === 0x00 || (nxt >= 0xd0 && nxt <= 0xd7)) {
          pos = p + 1;
          continue;
        }
        pos = ffIdx;
        break;
      }
    }
  }

  if (!sawEoi) {
    throw new EmbeddedPassportError("JPEG stream missing EOI marker", "truncated_embedded_proof");
  }
  if (firstSosOffset === -1) {
    throw new EmbeddedPassportError("JPEG stream missing SOS marker", "unsupported_container_profile");
  }
  return { firstSosOffset, proofcamSegments };
}

export async function embedPassportInJpeg(jpegBytes, passportJsonBytes) {
  const rawJpeg = toU8(jpegBytes);
  if (rawJpeg.length > MAX_REGISTERED_PHOTO_BYTES) {
    throw new EmbeddedPassportError(
      `Registered JPEG (${rawJpeg.length} bytes) exceeds ${MAX_REGISTERED_PHOTO_BYTES}-byte limit`,
      "resource_limit_exceeded"
    );
  }
  const canonicalPassport = canonicalizePassportJson(passportJsonBytes, { requireAlreadyCanonical: false });
  const { firstSosOffset, proofcamSegments } = walkJpegStructure(rawJpeg, { forEmbed: true });
  if (proofcamSegments.length > 0) {
    throw new EmbeddedPassportError("JPEG already contains an embedded ProofCam Passport");
  }

  const totalLen = canonicalPassport.length;
  const passportSha256 = await sha256(canonicalPassport);
  const chunkCount = Math.ceil(totalLen / JPEG_CHUNK_DATA_BYTES);
  if (chunkCount < 1 || chunkCount > MAX_JPEG_CHUNKS) {
    throw new EmbeddedPassportError(`Unsupported JPEG chunk count: ${chunkCount}`, "resource_limit_exceeded");
  }

  const segments = [];
  let addedBytes = 0;
  for (let idx = 0; idx < chunkCount; idx += 1) {
    const offset = idx * JPEG_CHUNK_DATA_BYTES;
    const chunk = canonicalPassport.subarray(offset, Math.min(totalLen, offset + JPEG_CHUNK_DATA_BYTES));
    const header = packCommonHeader({
      chunkIndex: idx,
      chunkCount,
      totalLength: totalLen,
      chunkOffset: offset,
      passportSha256,
    });
    const segBodyLen = 2 + header.length + chunk.length;
    const seg = new Uint8Array(2 + segBodyLen);
    seg[0] = 0xff;
    seg[1] = 0xeb;
    writeUint16BE(seg, 2, segBodyLen);
    seg.set(header, 4);
    seg.set(chunk, 4 + header.length);
    segments.push(seg);
    addedBytes += seg.length;
  }

  const outLen = rawJpeg.length + addedBytes;
  if (outLen > MAX_EMBEDDED_PHOTO_FILE_BYTES) {
    throw new EmbeddedPassportError("Embedded JPEG exceeds maximum allowed file size", "resource_limit_exceeded");
  }
  const out = new Uint8Array(outLen);
  out.set(rawJpeg.subarray(0, firstSosOffset), 0);
  let cursor = firstSosOffset;
  for (const seg of segments) {
    out.set(seg, cursor);
    cursor += seg.length;
  }
  out.set(rawJpeg.subarray(firstSosOffset), cursor);
  return out;
}

export async function extractPassportFromJpeg(jpegBytes) {
  const raw = toU8(jpegBytes);
  if (raw.length > MAX_EMBEDDED_PHOTO_FILE_BYTES) {
    throw new EmbeddedPassportError(
      `JPEG file (${raw.length} bytes) exceeds maximum embedded photo size`,
      "resource_limit_exceeded"
    );
  }
  const { proofcamSegments } = walkJpegStructure(raw, { forEmbed: false });
  if (proofcamSegments.length === 0) {
    if (raw.length > MAX_REGISTERED_PHOTO_BYTES) {
      throw new EmbeddedPassportError(
        `JPEG file (${raw.length} bytes) exceeds ${MAX_REGISTERED_PHOTO_BYTES}-byte photo limit`,
        "resource_limit_exceeded"
      );
    }
    return {
      mediaKind: "photo",
      hasEmbeddedPassport: false,
      registeredMediaBytes: raw,
      passportJsonBytes: null,
      passportSha256Hex: null,
      chunkCount: 0,
    };
  }

  for (const seg of proofcamSegments) {
    if (!seg.isPreSos) {
      throw new EmbeddedPassportError(`ProofCam APP11 segment found after SOS at offset ${seg.segStart}`);
    }
  }
  for (let i = 1; i < proofcamSegments.length; i += 1) {
    if (proofcamSegments[i].segStart !== proofcamSegments[i - 1].segEnd) {
      throw new EmbeddedPassportError("ProofCam APP11 segments are not contiguous");
    }
  }

  let expectedCount = null;
  let expectedTotalLen = null;
  let expectedSha256 = null;
  const chunks = [];
  let assembledLen = 0;

  for (let expectedIdx = 0; expectedIdx < proofcamSegments.length; expectedIdx += 1) {
    const parsed = parseCommonHeader(proofcamSegments[expectedIdx].payload);
    if (expectedCount === null) {
      expectedCount = parsed.chunkCount;
      expectedTotalLen = parsed.totalLength;
      expectedSha256 = parsed.passportSha256;
    } else if (
      parsed.chunkCount !== expectedCount ||
      parsed.totalLength !== expectedTotalLen ||
      !bytesEqual(parsed.passportSha256, expectedSha256)
    ) {
      throw new EmbeddedPassportError("Inconsistent header metadata across ProofCam APP11 chunks");
    }
    if (parsed.chunkIndex !== expectedIdx) {
      throw new EmbeddedPassportError(
        `Out-of-order or duplicate ProofCam APP11 chunk index ${parsed.chunkIndex} (expected ${expectedIdx})`
      );
    }
    const expectedOffset = expectedIdx * JPEG_CHUNK_DATA_BYTES;
    if (parsed.chunkOffset !== expectedOffset) {
      throw new EmbeddedPassportError(
        `Invalid chunk_offset ${parsed.chunkOffset} for chunk ${expectedIdx} (expected ${expectedOffset})`
      );
    }
    if (expectedIdx < expectedCount - 1 && parsed.chunkData.length !== JPEG_CHUNK_DATA_BYTES) {
      throw new EmbeddedPassportError(
        `Non-final JPEG chunk ${expectedIdx} length ${parsed.chunkData.length} != ${JPEG_CHUNK_DATA_BYTES}`
      );
    }
    if (expectedIdx === expectedCount - 1 && parsed.chunkData.length > JPEG_CHUNK_DATA_BYTES) {
      throw new EmbeddedPassportError("Final JPEG chunk exceeds 60 KiB limit");
    }
    chunks.push(parsed.chunkData);
    assembledLen += parsed.chunkData.length;
  }

  if (chunks.length !== expectedCount) {
    throw new EmbeddedPassportError(
      `Incomplete ProofCam APP11 group: got ${chunks.length} of ${expectedCount} chunks`,
      "truncated_embedded_proof"
    );
  }
  if (assembledLen !== expectedTotalLen) {
    throw new EmbeddedPassportError(
      `Assembled Passport length (${assembledLen}) != declared total_length (${expectedTotalLen})`,
      "truncated_embedded_proof"
    );
  }

  const assembled = new Uint8Array(assembledLen);
  let pos = 0;
  for (const ch of chunks) {
    assembled.set(ch, pos);
    pos += ch.length;
  }
  const actualSha = await sha256(assembled);
  if (!bytesEqual(actualSha, expectedSha256)) {
    throw new EmbeddedPassportError("Embedded Passport SHA-256 digest mismatch");
  }

  const canonicalPassport = canonicalizePassportJson(assembled, { requireAlreadyCanonical: true });

  const groupStart = proofcamSegments[0].segStart;
  const groupEnd = proofcamSegments[proofcamSegments.length - 1].segEnd;
  const recoveredLen = groupStart + (raw.length - groupEnd);
  if (recoveredLen > MAX_REGISTERED_PHOTO_BYTES) {
    throw new EmbeddedPassportError(
      `Recovered registered JPEG (${recoveredLen} bytes) exceeds ${MAX_REGISTERED_PHOTO_BYTES}-byte limit`,
      "resource_limit_exceeded"
    );
  }
  const recovered = new Uint8Array(recoveredLen);
  recovered.set(raw.subarray(0, groupStart), 0);
  recovered.set(raw.subarray(groupEnd), groupStart);

  return {
    mediaKind: "photo",
    hasEmbeddedPassport: true,
    registeredMediaBytes: recovered,
    passportJsonBytes: canonicalPassport,
    passportSha256Hex: bytesToHex(actualSha),
    chunkCount: expectedCount,
  };
}

function checkMoovUnsupportedProfiles(moovBody, boxBudget, { checkProfiles }) {
  const containerTypes = new Set(["trak", "mdia", "minf", "dinf"]);
  const walk = (start, end, depth) => {
    if (depth > MAX_MP4_CONTAINER_DEPTH) {
      throw new EmbeddedPassportError(
        `MP4 container nesting exceeds maximum depth (${MAX_MP4_CONTAINER_DEPTH})`,
        "resource_limit_exceeded"
      );
    }
    let pos = start;
    while (pos < end) {
      boxBudget.count += 1;
      if (boxBudget.count > MAX_MP4_TOTAL_BOXES) {
        throw new EmbeddedPassportError(`Total MP4 box count exceeds limit (${MAX_MP4_TOTAL_BOXES})`, "resource_limit_exceeded");
      }
      if (pos + 8 > end) {
        if (checkProfiles) throw new EmbeddedPassportError("Truncated child box inside moov");
        return;
      }
      let bsize = readUint32BE(moovBody, pos);
      const btype = ascii4(moovBody, pos + 4);
      let hdr = 8;
      if (bsize === 1) {
        if (pos + 16 > end) {
          if (checkProfiles) throw new EmbeddedPassportError("Truncated 64-bit child box inside moov");
          return;
        }
        const bsizeBig = readUint64BEBigInt(moovBody, pos + 8);
        hdr = 16;
        if (bsizeBig < 16n || bsizeBig > BigInt(end - pos)) {
          if (checkProfiles) throw new EmbeddedPassportError("Invalid child box size inside moov");
          return;
        }
        bsize = Number(bsizeBig);
      } else if (bsize === 0) {
        bsize = end - pos;
      }
      if (bsize < hdr || pos + bsize > end) {
        if (checkProfiles) throw new EmbeddedPassportError("Invalid child box size inside moov");
        return;
      }
      if (checkProfiles && btype === "mvex") {
        throw new EmbeddedPassportError(
          "Fragmented MP4 (mvex) is not supported for V1 embedding",
          "unsupported_container_profile"
        );
      }
      if (checkProfiles && btype === "dref") {
        if (bsize < hdr + 8) throw new EmbeddedPassportError("Truncated dref box inside moov");
        const entryCount = readUint32BE(moovBody, pos + hdr + 4);
        if (entryCount > MAX_MP4_TOTAL_BOXES) {
          throw new EmbeddedPassportError("Excessive dref entry count inside moov", "resource_limit_exceeded");
        }
        let ep = pos + hdr + 8;
        const eEnd = pos + bsize;
        for (let k = 0; k < entryCount; k += 1) {
          boxBudget.count += 1;
          if (boxBudget.count > MAX_MP4_TOTAL_BOXES) {
            throw new EmbeddedPassportError(`Total MP4 box count exceeds limit (${MAX_MP4_TOTAL_BOXES})`, "resource_limit_exceeded");
          }
          if (ep + 12 > eEnd) throw new EmbeddedPassportError("Truncated dref entry inside moov");
          const esize = readUint32BE(moovBody, ep);
          if (esize < 12 || ep + esize > eEnd) throw new EmbeddedPassportError("Invalid dref entry size");
          const eflags = readUint32BE(moovBody, ep + 8) & 0x00ffffff;
          if ((eflags & 0x000001) === 0) {
            throw new EmbeddedPassportError(
              "MP4 with external non-self-contained data reference (dref) is unsupported",
              "unsupported_container_profile"
            );
          }
          ep += esize;
        }
      } else if (containerTypes.has(btype)) {
        walk(pos + hdr, pos + bsize, depth + 1);
      }
      pos += bsize;
    }
  };
  walk(0, moovBody.length, 1);
}

function walkMp4TopLevel(data, { forEmbed }) {
  const n = data.length;
  if (n < 16) {
    throw new EmbeddedPassportError("File too small to be a valid MP4 container", "unsupported_container_profile");
  }
  const boxes = [];
  const boxBudget = { count: 0 };
  let pos = 0;
  while (pos < n) {
    if (boxes.length >= MAX_MP4_TOP_LEVEL_BOXES) {
      throw new EmbeddedPassportError(`MP4 top-level box count exceeds limit (${MAX_MP4_TOP_LEVEL_BOXES})`, "resource_limit_exceeded");
    }
    boxBudget.count += 1;
    if (boxBudget.count > MAX_MP4_TOTAL_BOXES) {
      throw new EmbeddedPassportError(`Total MP4 box count exceeds limit (${MAX_MP4_TOTAL_BOXES})`, "resource_limit_exceeded");
    }
    if (pos + 8 > n) {
      throw new EmbeddedPassportError(`Truncated MP4 box header at offset ${pos}`, "truncated_embedded_proof");
    }
    const size32 = readUint32BE(data, pos);
    const btype = ascii4(data, pos + 4);
    let boxSize;
    let hdrLen;
    let is64 = false;
    let isZero = false;
    if (size32 === 1) {
      if (pos + 16 > n) {
        throw new EmbeddedPassportError(`Truncated 64-bit MP4 box header at offset ${pos}`, "truncated_embedded_proof");
      }
      const bsizeBig = readUint64BEBigInt(data, pos + 8);
      hdrLen = 16;
      is64 = true;
      if (bsizeBig < 16n) throw new EmbeddedPassportError(`Invalid 64-bit MP4 box size ${bsizeBig.toString()}`);
      if (bsizeBig > BigInt(n - pos)) {
        throw new EmbeddedPassportError(`MP4 box ${btype} extends past EOF`, "truncated_embedded_proof");
      }
      boxSize = Number(bsizeBig);
    } else if (size32 === 0) {
      if (forEmbed) {
        throw new EmbeddedPassportError(
          "MP4 with unbounded size=0 box extending to EOF cannot safely be embedded",
          "unsupported_container_profile"
        );
      }
      boxSize = n - pos;
      hdrLen = 8;
      isZero = true;
    } else {
      boxSize = size32;
      hdrLen = 8;
      if (boxSize < 8) throw new EmbeddedPassportError(`Invalid MP4 box size ${boxSize}`);
    }
    if (btype === "uuid" && boxSize < hdrLen + 16) {
      throw new EmbeddedPassportError(`Truncated MP4 uuid box (size ${boxSize}) at offset ${pos}`);
    }
    const boxEnd = pos + boxSize;
    if (boxEnd > n) {
      throw new EmbeddedPassportError(`MP4 box ${btype} extends past EOF`, "truncated_embedded_proof");
    }
    boxes.push({ start: pos, end: boxEnd, hdrLen, type: btype, is64, isZero });
    pos = boxEnd;
  }

  if (boxes.length === 0 || boxes[0].type !== "ftyp") {
    throw new EmbeddedPassportError("Not a valid MP4 container (must begin with ftyp)", "unsupported_container_profile");
  }
  const types = new Set(boxes.map((b) => b.type));
  if (!types.has("moov") || !types.has("mdat")) {
    throw new EmbeddedPassportError("MP4 container missing required moov or mdat box", "unsupported_container_profile");
  }
  if (forEmbed && types.has("moof")) {
    throw new EmbeddedPassportError("Fragmented MP4 (moof) is not supported for V1 embedding", "unsupported_container_profile");
  }
  for (const b of boxes) {
    if (b.type === "moov") {
      checkMoovUnsupportedProfiles(data.subarray(b.start + b.hdrLen, b.end), boxBudget, { checkProfiles: forEmbed });
    }
  }
  return boxes;
}

export async function embedPassportInMp4(mp4Bytes, passportJsonBytes) {
  const rawMp4 = toU8(mp4Bytes);
  if (rawMp4.length > MAX_REGISTERED_VIDEO_BYTES) {
    throw new EmbeddedPassportError(
      `Registered MP4 (${rawMp4.length} bytes) exceeds ${MAX_REGISTERED_VIDEO_BYTES}-byte limit`,
      "resource_limit_exceeded"
    );
  }
  const canonicalPassport = canonicalizePassportJson(passportJsonBytes, { requireAlreadyCanonical: false });
  const boxes = walkMp4TopLevel(rawMp4, { forEmbed: true });
  for (const b of boxes) {
    if (b.type === "uuid" && startsWithBytes(rawMp4, b.start + b.hdrLen, PROOFCAM_MP4_UUID_BYTES)) {
      throw new EmbeddedPassportError("MP4 already contains an embedded ProofCam Passport uuid box");
    }
  }

  const passportSha256 = await sha256(canonicalPassport);
  const header = packCommonHeader({
    chunkIndex: 0,
    chunkCount: 1,
    totalLength: canonicalPassport.length,
    chunkOffset: 0,
    passportSha256,
  });
  const boxSize = MP4_FRAMING_OVERHEAD_BYTES + canonicalPassport.length;
  const outLen = rawMp4.length + boxSize;
  if (outLen > MAX_EMBEDDED_VIDEO_FILE_BYTES) {
    throw new EmbeddedPassportError("Embedded MP4 exceeds maximum allowed file size", "resource_limit_exceeded");
  }
  const out = new Uint8Array(outLen);
  out.set(rawMp4, 0);
  const off = rawMp4.length;
  writeUint32BE(out, off, boxSize);
  out[off + 4] = 0x75; // u
  out[off + 5] = 0x75; // u
  out[off + 6] = 0x69; // i
  out[off + 7] = 0x64; // d
  out.set(PROOFCAM_MP4_UUID_BYTES, off + 8);
  out.set(header, off + 24);
  out.set(canonicalPassport, off + 24 + header.length);
  return out;
}

export async function extractPassportFromMp4(mp4Bytes) {
  const raw = toU8(mp4Bytes);
  if (raw.length > MAX_EMBEDDED_VIDEO_FILE_BYTES) {
    throw new EmbeddedPassportError(
      `MP4 file (${raw.length} bytes) exceeds maximum embedded video size`,
      "resource_limit_exceeded"
    );
  }
  const boxes = walkMp4TopLevel(raw, { forEmbed: false });
  const proofcamIndices = [];
  for (let i = 0; i < boxes.length; i += 1) {
    const b = boxes[i];
    if (b.type === "uuid" && startsWithBytes(raw, b.start + b.hdrLen, PROOFCAM_MP4_UUID_BYTES)) {
      proofcamIndices.push(i);
    }
  }

  if (proofcamIndices.length === 0) {
    if (raw.length > MAX_REGISTERED_VIDEO_BYTES) {
      throw new EmbeddedPassportError(
        `MP4 file (${raw.length} bytes) exceeds ${MAX_REGISTERED_VIDEO_BYTES}-byte video limit`,
        "resource_limit_exceeded"
      );
    }
    return {
      mediaKind: "video",
      hasEmbeddedPassport: false,
      registeredMediaBytes: raw,
      passportJsonBytes: null,
      passportSha256Hex: null,
      chunkCount: 0,
    };
  }

  if (proofcamIndices.length > 1) {
    throw new EmbeddedPassportError("MP4 contains duplicate ProofCam Passport uuid boxes");
  }
  const pcIdx = proofcamIndices[0];
  if (pcIdx !== boxes.length - 1) {
    throw new EmbeddedPassportError("ProofCam Passport uuid box MUST be the final top-level MP4 box at EOF");
  }
  const box = boxes[pcIdx];
  if (box.is64 || box.isZero) {
    throw new EmbeddedPassportError("ProofCam Passport uuid box must use explicit canonical 32-bit box size");
  }
  if (box.end !== raw.length) {
    throw new EmbeddedPassportError("Trailing data after ProofCam Passport uuid box");
  }

  const payload = raw.subarray(box.start + box.hdrLen + 16, box.end);
  const parsed = parseCommonHeader(payload);
  if (parsed.chunkCount !== 1 || parsed.chunkIndex !== 0 || parsed.chunkOffset !== 0) {
    throw new EmbeddedPassportError("MP4 ProofCam Passport uuid box must have chunk_index=0, chunk_count=1, offset=0");
  }
  if (parsed.chunkData.length !== parsed.totalLength) {
    throw new EmbeddedPassportError(
      `MP4 Passport payload length (${parsed.chunkData.length}) != declared total_length (${parsed.totalLength})`,
      "truncated_embedded_proof"
    );
  }
  const actualSha = await sha256(parsed.chunkData);
  if (!bytesEqual(actualSha, parsed.passportSha256)) {
    throw new EmbeddedPassportError("Embedded MP4 Passport SHA-256 digest mismatch");
  }

  const canonicalPassport = canonicalizePassportJson(parsed.chunkData, { requireAlreadyCanonical: true });
  const recovered = raw.slice(0, box.start);
  if (recovered.length > MAX_REGISTERED_VIDEO_BYTES) {
    throw new EmbeddedPassportError(
      `Recovered registered MP4 (${recovered.length} bytes) exceeds ${MAX_REGISTERED_VIDEO_BYTES}-byte limit`,
      "resource_limit_exceeded"
    );
  }
  return {
    mediaKind: "video",
    hasEmbeddedPassport: true,
    registeredMediaBytes: recovered,
    passportJsonBytes: canonicalPassport,
    passportSha256Hex: bytesToHex(actualSha),
    chunkCount: 1,
  };
}

export async function extractEmbeddedPassport(mediaBytes) {
  const raw = toU8(mediaBytes);
  if (raw.length >= 2 && raw[0] === 0xff && raw[1] === 0xd8) {
    return extractPassportFromJpeg(raw);
  }
  if (raw.length >= 12 && ascii4(raw, 4) === "ftyp") {
    return extractPassportFromMp4(raw);
  }
  throw new EmbeddedPassportError("Unsupported media container (expected JPEG or MP4)", "unsupported_container_profile");
}
