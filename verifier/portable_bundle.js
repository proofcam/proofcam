/**
 * ProofCam Passport (`PortableBundleV1`) & Encrypted Mirror Envelope WebCrypto Engine
 * (`verifier/portable_bundle.js`) — Milestone H28.2.
 *
 * 100% byte-for-byte compatible with `protocol/portable_bundle_v1.py`:
 * - Pure WebCrypto ESM (works identically in Browser and Node 20+)
 * - HKDF-SHA256 domain-separated key derivation from 16-byte capability `S`
 * - AES-256-GCM with canonical CBOR AAD `["proofcam-envelope-v1", 1, purpose, object_id, "A256GCM"]`
 * - Fixed-position canonical CBOR inner payload with coarse random padding buckets (8..256 KiB)
 * - Strict resource bounds, exact outer key allowlist, duplicate-key & trailing-byte rejection
 */

import {
  b64uDecode,
  bytesEqual,
  bytesToHex,
  cborDecode,
  cborEncodeCanonicalTuple,
  deriveCapabilityKeys,
  peekCoseProtectedKid,
  resolveVerificationDomain,
  sha256,
  verifyCoseSign1Es256,
  verifyTransparencyProof,
} from "./cbor_cose.js";
import * as trustModule from "./trust.js";

function _defaultTrustRegistry() {
  return trustModule.PINNED_SERVICE_KEYS || {};
}
function _defaultDeploymentPolicy() {
  return trustModule.DEPLOYMENT_POLICY || null;
}
function _defaultHistoricalRegistry() {
  return trustModule.HISTORICAL_BETA_KEYS || {};
}
function _defaultHistoricalPolicy() {
  return trustModule.HISTORICAL_BETA_POLICY || null;
}
function _resolveDomainCompat(kidHex, { activeRegistry, activePolicy, historicalRegistry, historicalPolicy }) {
  // Always delegate to cbor_cose.js's shared domain resolver (handles BOTH active/retired AND historical_beta
  // even when production trust.js only exports HISTORICAL_BETA_KEYS + HISTORICAL_BETA_POLICY!).
  return resolveVerificationDomain(kidHex, {
    activeRegistry,
    activePolicy,
    historicalRegistry,
    historicalPolicy,
  });
}

const TE = new TextEncoder();
const TD = new TextDecoder("utf-8", { fatal: true });

const CAPABILITY_SALT = TE.encode("ProofCam-v1-Capability-Salt");
const INFO_PORTABLE_KEY = TE.encode("proofcam-portable-bundle-v1");
const INFO_MIRROR_KEY = TE.encode("proofcam-mirror-bundle-v1");
const INFO_MIRROR_LOOKUP = TE.encode("proofcam-mirror-lookup-v1");

export const PORTABLE_ENVELOPE_TYPE = "proofcam.portable_bundle.v1";
export const MIRROR_ENVELOPE_TYPE = "proofcam.encrypted_mirror_bundle.v1";
export const PORTABLE_PAYLOAD_TYPE = "proofcam.portable_payload.v1";
export const TRANSPARENCY_ATTACHMENT_TYPE = "proofcam.transparency_attachment.v1";

export const MAX_OUTER_JSON_BYTES = 512 * 1024;
export const MAX_DECODED_PAYLOAD_BYTES = 256 * 1024;
export const MAX_RECEIPT_COSE_BYTES = 16 * 1024;
export const MAX_ACCEPTANCE_COSE_BYTES = 8 * 1024;
export const MAX_BINDING_COSE_BYTES = 16 * 1024;
export const MAX_CHECKPOINT_COSE_BYTES = 8 * 1024;
export const MAX_TRANSPARENCY_ATTACHMENTS = 4;
export const MAX_AUDIT_PATH_SIBLINGS = 64;
export const MAX_WITNESS_COSIGS = 16;
export const MAX_WITNESS_COSIG_BYTES = 4 * 1024;
export const MAX_OTS_PROOF_BYTES = 64 * 1024;
export const MAX_PORTABLE_LEAF_INDEX = Number.MAX_SAFE_INTEGER; // 9_007_199_254_740_991

const B64U_STRICT_RE = /^[A-Za-z0-9_-]+$/;
const MAX_CIPHERTEXT_BYTES = MAX_DECODED_PAYLOAD_BYTES + 16;
const MAX_CIPHERTEXT_B64U_LEN = Math.ceil((MAX_CIPHERTEXT_BYTES * 4) / 3);
const MIN_CIPHERTEXT_B64U_LEN = Math.ceil((17 * 4) / 3); // 23 chars for 17 bytes (1 byte PT + 16 byte GCM tag)

const PADDING_BUCKETS = [
  8 * 1024,
  16 * 1024,
  32 * 1024,
  64 * 1024,
  128 * 1024,
  256 * 1024,
];

const ALLOWED_OUTER_KEYS = new Set([
  "type",
  "v",
  "purpose",
  "alg",
  "kdf",
  "object_id_hex",
  "nonce_b64url",
  "ciphertext_b64url",
]);

const HEX32_RE = /^[0-9a-f]{32}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;

export function b64uEncode(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64uDecodeStrict(str, label) {
  if (typeof str !== "string" || str.length === 0 || (str.length % 4) === 1 || !B64U_STRICT_RE.test(str)) {
    throw new Error(`Non-canonical base64url in ${label}`);
  }
  const decoded = b64uDecode(str);
  if (b64uEncode(decoded) !== str) {
    throw new Error(`Non-canonical base64url encoding in ${label}`);
  }
  return decoded;
}

function randomBytes(n) {
  const out = new Uint8Array(n);
  // WebCrypto getRandomValues caps at 65536 bytes per call
  const step = 65536;
  for (let off = 0; off < n; off += step) {
    globalThis.crypto.getRandomValues(out.subarray(off, Math.min(n, off + step)));
  }
  return out;
}

export async function derivePortableKeys(secretBytes) {
  if (!(secretBytes instanceof Uint8Array) || secretBytes.length !== 16) {
    throw new Error("Capability secret S must be exactly 16 bytes");
  }
  const { lookupId, encKey } = await deriveCapabilityKeys(secretBytes);
  const subtle = globalThis.crypto.subtle;
  const ikm = await subtle.importKey("raw", secretBytes, "HKDF", false, ["deriveBits"]);
  const [portableBits, mirrorBits, mirrorLookupBits] = await Promise.all([
    subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: CAPABILITY_SALT, info: INFO_PORTABLE_KEY }, ikm, 256),
    subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: CAPABILITY_SALT, info: INFO_MIRROR_KEY }, ikm, 256),
    subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: CAPABILITY_SALT, info: INFO_MIRROR_LOOKUP }, ikm, 256),
  ]);
  return {
    lookupId,
    evidenceKey: encKey,
    portableKey: new Uint8Array(portableBits),
    mirrorKey: new Uint8Array(mirrorBits),
    mirrorLookupId: new Uint8Array(mirrorLookupBits),
  };
}

export async function computePortableCoreId(receiptCose, acceptanceCose, creatorBindingCose) {
  const cbor = cborEncodeCanonicalTuple([
    "proofcam-portable-core-v1",
    receiptCose,
    acceptanceCose,
    creatorBindingCose,
  ]);
  return sha256(cbor);
}

export function buildEnvelopeAad(purpose, objectId) {
  if (purpose === "portable") {
    if (!(objectId instanceof Uint8Array) || objectId.length !== 16) {
      throw new Error("Portable object_id must be 16 bytes");
    }
  } else if (purpose === "mirror") {
    if (!(objectId instanceof Uint8Array) || objectId.length !== 32) {
      throw new Error("Mirror object_id must be 32 bytes");
    }
  } else {
    throw new Error(`Unsupported envelope purpose: ${purpose}`);
  }
  return cborEncodeCanonicalTuple(["proofcam-envelope-v1", 1, purpose, objectId, "A256GCM"]);
}

function normalizeTransparencyAttachment(att) {
  const cpCose = att?.checkpointCose ?? att?.checkpoint_cose;
  if (!(cpCose instanceof Uint8Array) || cpCose.length === 0 || cpCose.length > MAX_CHECKPOINT_COSE_BYTES) {
    throw new Error("Invalid checkpoint_cose length in transparency attachment");
  }
  const rawLeaf = att?.leafIndex ?? att?.leaf_index;
  if (typeof rawLeaf !== "number" || !Number.isSafeInteger(rawLeaf) || rawLeaf < 0 || rawLeaf > MAX_PORTABLE_LEAF_INDEX) {
    throw new Error("Invalid leaf_index in transparency attachment");
  }
  const leafIndex = rawLeaf;
  const auditPath = att?.auditPath ?? att?.audit_path ?? [];
  if (!Array.isArray(auditPath) || auditPath.length > MAX_AUDIT_PATH_SIBLINGS) {
    throw new Error("Invalid audit_path in transparency attachment");
  }
  for (const s of auditPath) {
    if (!(s instanceof Uint8Array) || s.length !== 32) {
      throw new Error("Each audit_path sibling must be 32 bytes");
    }
  }
  const cosigs = att?.witnessCosignatures ?? att?.witness_cosignatures ?? [];
  if (!Array.isArray(cosigs) || cosigs.length > MAX_WITNESS_COSIGS) {
    throw new Error("Too many witness cosignatures in attachment");
  }
  for (const c of cosigs) {
    if (!(c instanceof Uint8Array) || c.length === 0 || c.length > MAX_WITNESS_COSIG_BYTES) {
      throw new Error("Invalid witness cosignature length");
    }
  }
  const otsProof = att?.otsProof ?? att?.ots_proof ?? new Uint8Array(0);
  if (!(otsProof instanceof Uint8Array) || otsProof.length > MAX_OTS_PROOF_BYTES) {
    throw new Error("OTS proof exceeds 64 KiB limit");
  }
  return [
    TRANSPARENCY_ATTACHMENT_TYPE,
    1,
    cpCose,
    leafIndex,
    auditPath,
    cosigs,
    otsProof,
  ];
}

function solveCanonicalPaddingLength(neededTotal) {
  if (neededTotal < 1) return null;
  const ranges = [
    [1, 0, 23],
    [2, 24, 255],
    [3, 256, 65535],
    [5, 65536, 0xffffffff],
  ];
  for (const [hdrBytes, minLen, maxLen] of ranges) {
    const candidate = neededTotal - hdrBytes;
    if (candidate >= minLen && candidate <= maxLen) return candidate;
  }
  return null;
}

function buildPaddedInnerPayload({
  lookupId,
  receiptCose,
  acceptanceCose,
  creatorBindingCose,
  transparencyAttachments,
  deterministicPaddingByte = null,
}) {
  const baseEncoded = cborEncodeCanonicalTuple([
    PORTABLE_PAYLOAD_TYPE,
    1,
    lookupId,
    receiptCose,
    acceptanceCose,
    creatorBindingCose,
    transparencyAttachments,
    new Uint8Array(0),
  ]);
  // Empty byte string b"" occupies 1 CBOR byte (0x40); prefixLen is the encoded payload excluding the padding element.
  const prefixLen = baseEncoded.length - 1;
  let targetBucket = null;
  let padLen = null;
  for (const bucket of PADDING_BUCKETS) {
    const solved = solveCanonicalPaddingLength(bucket - prefixLen);
    if (solved !== null) {
      targetBucket = bucket;
      padLen = solved;
      break;
    }
  }
  if (targetBucket === null || padLen === null) {
    throw new Error(`Inner payload (${baseEncoded.length} bytes) exceeds 256 KiB bucket limit`);
  }

  const pad =
    deterministicPaddingByte !== null && deterministicPaddingByte !== undefined
      ? new Uint8Array(padLen).fill(deterministicPaddingByte & 0xff)
      : randomBytes(padLen);
  const encoded = cborEncodeCanonicalTuple([
    PORTABLE_PAYLOAD_TYPE,
    1,
    lookupId,
    receiptCose,
    acceptanceCose,
    creatorBindingCose,
    transparencyAttachments,
    pad,
  ]);
  if (encoded.length !== targetBucket) {
    throw new Error(`Unable to satisfy exact Passport padding bucket (${encoded.length} != ${targetBucket})`);
  }
  return encoded;
}

export async function encodePortableBundle({
  secretBytes,
  receiptCose,
  acceptanceCose,
  creatorBindingCose,
  transparencyAttachments = [],
  purpose = "portable",
  nonce = null,
  deterministicPaddingByte = null,
}) {
  if (!(receiptCose instanceof Uint8Array) || receiptCose.length === 0 || receiptCose.length > MAX_RECEIPT_COSE_BYTES) {
    throw new Error("Invalid receiptCose size");
  }
  if (!(acceptanceCose instanceof Uint8Array) || acceptanceCose.length === 0 || acceptanceCose.length > MAX_ACCEPTANCE_COSE_BYTES) {
    throw new Error("Invalid acceptanceCose size");
  }
  if (!(creatorBindingCose instanceof Uint8Array) || creatorBindingCose.length === 0 || creatorBindingCose.length > MAX_BINDING_COSE_BYTES) {
    throw new Error("Invalid creatorBindingCose size");
  }
  if (!Array.isArray(transparencyAttachments) || transparencyAttachments.length > MAX_TRANSPARENCY_ATTACHMENTS) {
    throw new Error(`At most ${MAX_TRANSPARENCY_ATTACHMENTS} transparency attachments permitted`);
  }
  const normAtts = transparencyAttachments.map(normalizeTransparencyAttachment);

  const keys = await derivePortableKeys(secretBytes);
  let envType;
  let objectId;
  let encKeyBytes;
  if (purpose === "portable") {
    envType = PORTABLE_ENVELOPE_TYPE;
    objectId = keys.lookupId;
    encKeyBytes = keys.portableKey;
  } else if (purpose === "mirror") {
    envType = MIRROR_ENVELOPE_TYPE;
    objectId = keys.mirrorLookupId;
    encKeyBytes = keys.mirrorKey;
  } else {
    throw new Error(`Unsupported purpose: ${purpose}`);
  }

  const innerCbor = buildPaddedInnerPayload({
    lookupId: keys.lookupId,
    receiptCose,
    acceptanceCose,
    creatorBindingCose,
    transparencyAttachments: normAtts,
    deterministicPaddingByte,
  });

  const iv = nonce ? new Uint8Array(nonce) : randomBytes(12);
  if (iv.length !== 12) {
    throw new Error("AES-256-GCM nonce must be exactly 12 bytes");
  }
  const aad = buildEnvelopeAad(purpose, objectId);
  const cryptoKey = await globalThis.crypto.subtle.importKey("raw", encKeyBytes, "AES-GCM", false, ["encrypt"]);
  const ctBuf = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    cryptoKey,
    innerCbor
  );
  const envelope = {
    type: envType,
    v: 1,
    purpose,
    alg: "A256GCM",
    kdf: "HKDF-SHA256",
    object_id_hex: bytesToHex(objectId),
    nonce_b64url: b64uEncode(iv),
    ciphertext_b64url: b64uEncode(new Uint8Array(ctBuf)),
  };
  const jsonBytes = TE.encode(JSON.stringify(envelope));
  if (jsonBytes.length > MAX_OUTER_JSON_BYTES) {
    throw new Error("Serialized portable bundle exceeds 512 KiB outer JSON limit");
  }
  return envelope;
}

function parseOuterJsonStrict(rawText) {
  // V1 outer JSON envelope is strictly flat ASCII (hex, base64url, dots, hyphens, digits);
  // reject any backslash escape (prevents escaped duplicate-key smuggling like "\u0076":2).
  if (rawText.includes("\\")) {
    throw new Error("Escaped characters are not permitted in PortableBundleV1 outer JSON");
  }
  const keyRe = /"([^"]+)"\s*:/g;
  const seen = new Set();
  let m;
  while ((m = keyRe.exec(rawText)) !== null) {
    if (seen.has(m[1])) {
      throw new Error(`Duplicate JSON key in portable bundle: ${m[1]}`);
    }
    seen.add(m[1]);
  }
  const obj = JSON.parse(rawText);
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    throw new Error("Portable bundle must be a JSON object");
  }
  return obj;
}

export async function decodePortableBundle(envelopeOrBytes, { secretBytes, expectedPurpose = "portable" }) {
  let envelope;
  if (envelopeOrBytes instanceof Uint8Array) {
    if (envelopeOrBytes.length > MAX_OUTER_JSON_BYTES) {
      throw new Error("Portable bundle JSON exceeds 512 KiB safety limit");
    }
    envelope = parseOuterJsonStrict(TD.decode(envelopeOrBytes));
  } else if (typeof envelopeOrBytes === "string") {
    if (TE.encode(envelopeOrBytes).length > MAX_OUTER_JSON_BYTES) {
      throw new Error("Portable bundle JSON exceeds 512 KiB safety limit");
    }
    envelope = parseOuterJsonStrict(envelopeOrBytes);
  } else if (envelopeOrBytes && typeof envelopeOrBytes === "object" && !Array.isArray(envelopeOrBytes)) {
    envelope = envelopeOrBytes;
    if (TE.encode(JSON.stringify(envelope)).length > MAX_OUTER_JSON_BYTES) {
      throw new Error("Portable bundle object exceeds 512 KiB safety limit");
    }
  } else {
    throw new Error("Unsupported portable bundle input type");
  }

  const keysPresent = Object.keys(envelope);
  if (keysPresent.length !== ALLOWED_OUTER_KEYS.size || !keysPresent.every((k) => ALLOWED_OUTER_KEYS.has(k))) {
    throw new Error("Portable bundle outer JSON contains missing or unexpected fields");
  }
  if (envelope.purpose !== expectedPurpose) {
    throw new Error(`Envelope purpose mismatch: expected '${expectedPurpose}', got '${envelope.purpose}'`);
  }
  const expectedType = expectedPurpose === "portable" ? PORTABLE_ENVELOPE_TYPE : MIRROR_ENVELOPE_TYPE;
  if (envelope.type !== expectedType) {
    throw new Error(`Invalid envelope type: ${envelope.type}`);
  }
  if (envelope.v !== 1) {
    throw new Error(`Unsupported portable bundle version: ${String(envelope.v)}`);
  }
  if (envelope.alg !== "A256GCM" || envelope.kdf !== "HKDF-SHA256") {
    throw new Error("Unsupported portable bundle cipher or KDF");
  }

  if (typeof envelope.object_id_hex !== "string") {
    throw new Error("Invalid object_id_hex type");
  }
  const objHex = envelope.object_id_hex;
  if (expectedPurpose === "portable") {
    if (!HEX32_RE.test(objHex)) throw new Error("Invalid portable object_id_hex");
  } else {
    if (!HEX64_RE.test(objHex)) throw new Error("Invalid mirror object_id_hex");
  }

  const keys = await derivePortableKeys(secretBytes);
  const expectedObjId = expectedPurpose === "portable" ? keys.lookupId : keys.mirrorLookupId;
  const encKeyBytes = expectedPurpose === "portable" ? keys.portableKey : keys.mirrorKey;
  if (objHex !== bytesToHex(expectedObjId)) {
    throw new Error("Portable bundle object_id_hex does not match capability secret S");
  }

  if (typeof envelope.nonce_b64url !== "string" || envelope.nonce_b64url.length !== 16) {
    throw new Error("Invalid nonce_b64url length");
  }
  if (
    typeof envelope.ciphertext_b64url !== "string" ||
    envelope.ciphertext_b64url.length < MIN_CIPHERTEXT_B64U_LEN ||
    envelope.ciphertext_b64url.length > MAX_CIPHERTEXT_B64U_LEN
  ) {
    throw new Error("Invalid ciphertext_b64url length");
  }
  const iv = b64uDecodeStrict(envelope.nonce_b64url, "nonce_b64url");
  if (iv.length !== 12) throw new Error("Invalid AES-256-GCM nonce length");
  const ct = b64uDecodeStrict(envelope.ciphertext_b64url, "ciphertext_b64url");
  if (ct.length < 17 || ct.length - 16 > MAX_DECODED_PAYLOAD_BYTES) {
    throw new Error("Invalid ciphertext length");
  }

  const aad = buildEnvelopeAad(expectedPurpose, expectedObjId);
  const cryptoKey = await globalThis.crypto.subtle.importKey("raw", encKeyBytes, "AES-GCM", false, ["decrypt"]);
  let ptBuf;
  try {
    ptBuf = await globalThis.crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
      cryptoKey,
      ct
    );
  } catch {
    throw new Error("Portable bundle AEAD decryption failed (wrong capability or tampered envelope)");
  }
  const plaintext = new Uint8Array(ptBuf);
  if (plaintext.length > MAX_DECODED_PAYLOAD_BYTES) {
    throw new Error("Decrypted payload exceeds 256 KiB limit");
  }

  // P0-1 fix: decode using dedicated 256 KiB Passport CBOR profile while preserving 16 KiB default for receipts!
  const payload = cborDecode(plaintext, { maxBytes: MAX_DECODED_PAYLOAD_BYTES });
  if (!Array.isArray(payload) || payload.length !== 8) {
    throw new Error("Malformed portable payload tuple");
  }
  if (payload[0] !== PORTABLE_PAYLOAD_TYPE || payload[1] !== 1) {
    throw new Error("Unsupported portable payload header/version");
  }
  const [_, __, innerLookupId, receiptCose, acceptanceCose, bindingCose, rawAtts, padding] = payload;
  if (!(innerLookupId instanceof Uint8Array) || !bytesEqual(innerLookupId, keys.lookupId)) {
    throw new Error("Inner lookup_id does not match capability secret S");
  }
  if (!(receiptCose instanceof Uint8Array) || receiptCose.length === 0 || receiptCose.length > MAX_RECEIPT_COSE_BYTES) {
    throw new Error("Invalid inner receipt_cose");
  }
  if (!(acceptanceCose instanceof Uint8Array) || acceptanceCose.length === 0 || acceptanceCose.length > MAX_ACCEPTANCE_COSE_BYTES) {
    throw new Error("Invalid inner acceptance_cose");
  }
  if (!(bindingCose instanceof Uint8Array) || bindingCose.length === 0 || bindingCose.length > MAX_BINDING_COSE_BYTES) {
    throw new Error("Invalid inner creator_binding_cose");
  }
  if (!(padding instanceof Uint8Array)) {
    throw new Error("Invalid inner padding field");
  }
  if (!Array.isArray(rawAtts) || rawAtts.length > MAX_TRANSPARENCY_ATTACHMENTS) {
    throw new Error("Invalid transparency_attachments array");
  }

  const transparencyAttachments = [];
  for (const item of rawAtts) {
    if (!Array.isArray(item) || item.length !== 7) {
      throw new Error("Malformed transparency attachment tuple");
    }
    if (item[0] !== TRANSPARENCY_ATTACHMENT_TYPE || item[1] !== 1) {
      throw new Error("Unsupported transparency attachment header/version");
    }
    const [___, ____, checkpointCose, leafIndex, auditPath, witnessCosignatures, otsProof] = item;
    if (!(checkpointCose instanceof Uint8Array) || checkpointCose.length === 0 || checkpointCose.length > MAX_CHECKPOINT_COSE_BYTES) {
      throw new Error("Invalid checkpoint_cose in attachment");
    }
    if (typeof leafIndex !== "number" || !Number.isSafeInteger(leafIndex) || leafIndex < 0) {
      throw new Error("Invalid leaf_index in attachment");
    }
    if (!Array.isArray(auditPath) || auditPath.length > MAX_AUDIT_PATH_SIBLINGS) {
      throw new Error("Invalid audit_path in attachment");
    }
    for (const s of auditPath) {
      if (!(s instanceof Uint8Array) || s.length !== 32) {
        throw new Error("Invalid audit_path sibling");
      }
    }
    if (!Array.isArray(witnessCosignatures) || witnessCosignatures.length > MAX_WITNESS_COSIGS) {
      throw new Error("Invalid witness_cosignatures in attachment");
    }
    for (const c of witnessCosignatures) {
      if (!(c instanceof Uint8Array) || c.length === 0 || c.length > MAX_WITNESS_COSIG_BYTES) {
        throw new Error("Invalid witness cosignature");
      }
    }
    if (!(otsProof instanceof Uint8Array) || otsProof.length > MAX_OTS_PROOF_BYTES) {
      throw new Error("Invalid ots_proof in attachment");
    }
    transparencyAttachments.push({
      checkpointCose,
      leafIndex,
      auditPath,
      witnessCosignatures,
      otsProof,
    });
  }

  return {
    purpose: expectedPurpose,
    lookupId: innerLookupId,
    coreId: await computePortableCoreId(receiptCose, acceptanceCose, bindingCose),
    receiptCose,
    acceptanceCose,
    creatorBindingCose: bindingCose,
    transparencyAttachments,
    paddedPayloadBytes: plaintext.length,
  };
}

/**
 * Verify a portable transparency attachment strictly against pinned `trustRegistry`
 * (deriving treeSize, checkpointSeq, logId, and rootHash solely from the signed CheckpointV1).
 * Never upgrades unparsed OTS bytes into positive Bitcoin timestamp claims, and separates
 * self-contained valid witness signatures from independently recognized witnesses.
 */
export async function verifyPortableTransparencyAttachment({
  attachment,
  receiptCose,
  trustRegistry = _defaultTrustRegistry(),
  trustedWitnessRegistry = null,
  policy = _defaultDeploymentPolicy(),
  historicalRegistry = _defaultHistoricalRegistry(),
  historicalPolicy = _defaultHistoricalPolicy(),
  expectedDomain = null,
}) {
  const cpKidHex = peekCoseProtectedKid(attachment.checkpointCose);
  const cpResolved = _resolveDomainCompat(cpKidHex, {
    activeRegistry: trustRegistry,
    activePolicy: policy,
    historicalRegistry,
    historicalPolicy,
  });
  if (expectedDomain && cpResolved.domain.kind !== expectedDomain.kind) {
    throw new Error(
      `Cross-domain portable transparency proof rejected (receipt domain=${expectedDomain.kind}, checkpoint domain=${cpResolved.domain.kind})`
    );
  }
  const trustedKey = cpResolved.root;
  const effPolicy = cpResolved.policy;
  if (effPolicy && !effPolicy.allowDevelopmentRoots && trustedKey.isTestRoot) {
    throw new Error(`Development/test-fixture checkpoint root rejected by ${effPolicy.environment} deployment policy`);
  }
  const { payloadBytes } = await verifyCoseSign1Es256(attachment.checkpointCose, trustedKey.pubkeySec1);
  const cpMap = cborDecode(payloadBytes);
  if (!(cpMap instanceof Map) || cpMap.get("v") !== 1) {
    throw new Error("Invalid CheckpointV1 CBOR in portable transparency attachment");
  }
  const cpIssuedAt = cpMap.get("issued_at");
  if (typeof cpIssuedAt !== "string" || Number.isNaN(Date.parse(cpIssuedAt))) {
    throw new Error("Invalid or missing CheckpointV1 issued_at timestamp");
  }
  const cpRootHash = cpMap.get("merkle_root_sha256");
  const cpLogKeyId = cpMap.get("service_signing_key_id");
  if (!(cpRootHash instanceof Uint8Array) || cpRootHash.length !== 32) {
    throw new Error("Invalid CheckpointV1 merkle_root_sha256");
  }
  if (!(cpLogKeyId instanceof Uint8Array) || bytesToHex(cpLogKeyId) !== cpKidHex) {
    throw new Error("CheckpointV1 service_signing_key_id mismatch");
  }
  const treeSize = Number(cpMap.get("tree_size"));
  const receiptSha = await sha256(receiptCose);

  // P0-2 fix: NEVER award positive timestamp status for unvalidated OTS bytes!
  const honestOtsStatus = attachment.otsProof.length > 0 ? "unverified_attachment" : "not_included";

  // Reuse authoritative RFC 6962 verifier in cbor_cose.js with strict domain isolation
  const verifiedTp = await verifyTransparencyProof({
    proof: {
      checkpoint_cose_hex: bytesToHex(attachment.checkpointCose),
      leaf_index: attachment.leafIndex,
      tree_size: treeSize,
      receipt_cose_sha256_hex: bytesToHex(receiptSha),
      audit_path_hex: attachment.auditPath.map(bytesToHex),
      ots_status: honestOtsStatus,
    },
    receiptCose,
    trustRegistry,
    policy,
    historicalRegistry,
    historicalPolicy,
    expectedDomain: expectedDomain || cpResolved.domain,
  });

  // Verify attached WitnessCosignatureV1s semantically + deduplicate identical witness signatures!
  const cpSha = await sha256(attachment.checkpointCose);
  let validSignatureCount = 0;
  const distinctSigningKeyIds = new Set();
  const recognizedWitnessIds = new Set();

  for (const cosigBytes of attachment.witnessCosignatures) {
    const outer = cborDecode(cosigBytes);
    if (!outer || outer.tag !== 18 || !Array.isArray(outer.value) || outer.value.length !== 4) {
      throw new Error("Invalid WitnessCosignatureV1 COSE structure");
    }
    const rawPayload = cborDecode(outer.value[2]);
    if (!(rawPayload instanceof Map)) throw new Error("Malformed WitnessCosignatureV1 payload");
    const wPub = rawPayload.get("witness_pubkey_sec1");
    if (!(wPub instanceof Uint8Array) || wPub.length !== 65 || wPub[0] !== 0x04) {
      throw new Error("Invalid witness_pubkey_sec1 in WitnessCosignatureV1");
    }
    const { payloadBytes: verifiedCosigBytes, kid: protectedKid } = await verifyCoseSign1Es256(cosigBytes, wPub);
    const cosig = cborDecode(verifiedCosigBytes);
    if (cosig.get("v") !== 1 || cosig.get("type") !== "proofcam.witness_cosignature.v1") {
      throw new Error("Invalid WitnessCosignatureV1 header");
    }
    const derivedWkid = (await sha256(wPub)).subarray(0, 16);
    if (!bytesEqual(cosig.get("witness_key_id"), derivedWkid) || !bytesEqual(protectedKid, derivedWkid)) {
      throw new Error("WitnessCosignatureV1 key identity mismatch");
    }
    const cosignedAt = cosig.get("cosigned_at");
    if (typeof cosignedAt !== "string" || Number.isNaN(Date.parse(cosignedAt))) {
      throw new Error("Invalid or missing WitnessCosignatureV1 cosigned_at timestamp");
    }
    if (
      cosig.get("log_id") !== verifiedTp.logId ||
      Number(cosig.get("checkpoint_seq")) !== verifiedTp.checkpointSeq ||
      Number(cosig.get("tree_size")) !== verifiedTp.treeSize ||
      !bytesEqual(cosig.get("root_hash"), cpRootHash) ||
      !bytesEqual(cosig.get("log_key_id"), cpLogKeyId) ||
      !bytesEqual(cosig.get("checkpoint_cose_sha256"), cpSha)
    ) {
      throw new Error("WitnessCosignatureV1 does not match attached CheckpointV1");
    }
    const wkidHex = bytesToHex(derivedWkid);
    validSignatureCount += 1;
    distinctSigningKeyIds.add(wkidHex);
    if (trustedWitnessRegistry && trustedWitnessRegistry[wkidHex]) {
      const regPub = trustedWitnessRegistry[wkidHex].pubkeySec1;
      if (regPub instanceof Uint8Array && bytesEqual(regPub, wPub)) {
        recognizedWitnessIds.add(wkidHex);
      }
    }
  }

  return {
    ...verifiedTp,
    checkpointShaHex: bytesToHex(cpSha),
    otsStatus: honestOtsStatus,
    witnessEvidence: {
      validSignatureCount,
      distinctSigningKeys: distinctSigningKeyIds.size,
      recognizedWitnessCount: recognizedWitnessIds.size,
      trustedQuorumSatisfied: recognizedWitnessIds.size >= 2,
      distinctSigningKeyIds: [...distinctSigningKeyIds].sort(),
      recognizedWitnessIds: [...recognizedWitnessIds].sort(),
    },
    hasOtsProofBytes: attachment.otsProof.length > 0,
  };
}

/**
 * Shared authoritative verification & consolidation for a Passport's transparency attachment set.
 * Enforces cross-log consistency, rejects conflicting Merkle roots at identical tree sizes or
 * conflicting checkpoints sharing a sequence number, consolidates duplicate-checkpoint witness
 * evidence, and picks the highest-ranked checkpoint deterministically independent of order.
 */
export async function verifyPortableEvidenceSet({
  attachments,
  receiptCose,
  trustRegistry = _defaultTrustRegistry(),
  trustedWitnessRegistry = null,
  expectedLogId = null,
  policy = _defaultDeploymentPolicy(),
  historicalRegistry = _defaultHistoricalRegistry(),
  historicalPolicy = _defaultHistoricalPolicy(),
  expectedDomain = null,
}) {
  if (!Array.isArray(attachments) || attachments.length === 0) {
    return null;
  }
  const verifiedList = [];
  for (const att of attachments) {
    const res = await verifyPortableTransparencyAttachment({
      attachment: att,
      receiptCose,
      trustRegistry,
      trustedWitnessRegistry,
      policy,
      historicalRegistry,
      historicalPolicy,
      expectedDomain,
    });
    verifiedList.push(res);
  }
  const targetLogId = expectedLogId || verifiedList[0].logId;
  const rootsBySize = new Map();
  const digestBySeq = new Map();
  const byCheckpointSha = new Map();
  for (const item of verifiedList) {
    if (item.logId !== targetLogId) {
      throw new Error(`Conflicting or unexpected transparency log in portable bundle (${targetLogId} vs ${item.logId})`);
    }
    const prevRoot = rootsBySize.get(item.treeSize);
    if (prevRoot && prevRoot !== item.merkleRootHex) {
      throw new Error(`Conflicting Merkle roots at tree_size=${item.treeSize} inside portable bundle`);
    }
    rootsBySize.set(item.treeSize, item.merkleRootHex);

    const prevDigestForSeq = digestBySeq.get(item.checkpointSeq);
    if (prevDigestForSeq && prevDigestForSeq !== item.checkpointShaHex) {
      throw new Error(`Equivocating CheckpointV1 detected at checkpoint_seq=${item.checkpointSeq}`);
    }
    digestBySeq.set(item.checkpointSeq, item.checkpointShaHex);

    const existing = byCheckpointSha.get(item.checkpointShaHex);
    if (!existing) {
      byCheckpointSha.set(item.checkpointShaHex, {
        ...item,
        _validSigCount: item.witnessEvidence?.validSignatureCount || 0,
        _distinctKeys: new Set(item.witnessEvidence?.distinctSigningKeyIds || []),
        _recognizedKeys: new Set(item.witnessEvidence?.recognizedWitnessIds || []),
      });
    } else {
      if (existing.leafIndex !== item.leafIndex) {
        throw new Error(`Conflicting leaf_index (${existing.leafIndex} vs ${item.leafIndex}) for identical CheckpointV1`);
      }
      existing._validSigCount += item.witnessEvidence?.validSignatureCount || 0;
      for (const k of item.witnessEvidence?.distinctSigningKeyIds || []) existing._distinctKeys.add(k);
      for (const k of item.witnessEvidence?.recognizedWitnessIds || []) existing._recognizedKeys.add(k);
      if (item.hasOtsProofBytes && !existing.hasOtsProofBytes) {
        existing.hasOtsProofBytes = true;
        existing.otsStatus = item.otsStatus;
      }
    }
  }
  const consolidated = [...byCheckpointSha.values()].map((entry) => {
    const merged = {
      ...entry,
      witnessEvidence: {
        validSignatureCount: entry._validSigCount,
        distinctSigningKeys: entry._distinctKeys.size,
        recognizedWitnessCount: entry._recognizedKeys.size,
        trustedQuorumSatisfied: entry._recognizedKeys.size >= 2,
      },
    };
    delete merged._validSigCount;
    delete merged._distinctKeys;
    delete merged._recognizedKeys;
    return merged;
  });
  consolidated.sort((a, b) => {
    const qa = a.witnessEvidence?.trustedQuorumSatisfied ? 1 : 0;
    const qb = b.witnessEvidence?.trustedQuorumSatisfied ? 1 : 0;
    if (qb !== qa) return qb - qa;
    if (b.checkpointSeq !== a.checkpointSeq) return b.checkpointSeq - a.checkpointSeq;
    const ra = a.witnessEvidence?.recognizedWitnessCount || 0;
    const rb = b.witnessEvidence?.recognizedWitnessCount || 0;
    if (rb !== ra) return rb - ra;
    if (b.treeSize !== a.treeSize) return b.treeSize - a.treeSize;
    return String(b.merkleRootHex).localeCompare(String(a.merkleRootHex));
  });
  return consolidated[0];
}
