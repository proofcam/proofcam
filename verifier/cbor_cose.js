/**
 * ProofCam Browser/Node Crypto Engine — Bounded Deterministic CBOR + Strict COSE_Sign1 ES256
 * + Pinned Trust-Root Chain (`CreatorBindingV1` + `AcceptanceV1` + `ReceiptV1`)
 * + RFC 5869 HKDF-SHA256 + AES-256-GCM Private Evidence Decryptor.
 */

import * as TRUST_MOD from "./trust.js";

// Lazy ESM namespace accessors avoid Temporal Dead Zone errors when callers import `./trust.js` first
// (since `./trust.js` imports `hexToBytes` from `./cbor_cose.js`).
function getDefaultActivePolicy() {
  return TRUST_MOD.DEPLOYMENT_POLICY;
}
function getDefaultActiveKeys() {
  return TRUST_MOD.PINNED_SERVICE_KEYS;
}
function getDefaultHistoricalKeys() {
  return TRUST_MOD.HISTORICAL_BETA_KEYS || Object.freeze({});
}
function getDefaultHistoricalPolicy() {
  return TRUST_MOD.HISTORICAL_BETA_POLICY || null;
}

function resolveServiceKeyWithStatuses(kidHex, registry, allowedStatuses = ["active", "retired"]) {
  const norm = String(kidHex || "").toLowerCase();
  const entry = registry ? registry[norm] : null;
  if (!entry) {
    throw new Error(`Untrusted or unknown ProofCam service signing key: ${norm}`);
  }
  if (!allowedStatuses.includes(entry.status)) {
    throw new Error(`ProofCam service signing key ${norm} is not permitted (${entry.status})`);
  }
  return entry;
}

/**
 * Shared domain-isolation resolver: resolves a signing key strictly into ONE verification domain
 * (`production`, `staging`, `development`, or read-only `historical_beta`). Backwards-compatible
 * with previously generated staging `trust.js` modules that only export `PINNED_SERVICE_KEYS`.
 */
export function resolveVerificationDomain(
  kidHex,
  {
    activeRegistry = getDefaultActiveKeys(),
    activePolicy = getDefaultActivePolicy(),
    historicalRegistry = getDefaultHistoricalKeys(),
    historicalPolicy = getDefaultHistoricalPolicy(),
  } = {}
) {
  const norm = String(kidHex || "").toLowerCase();
  const activeEntry = activeRegistry ? activeRegistry[norm] : null;
  if (activeEntry) {
    if (activeEntry.status !== "active" && activeEntry.status !== "retired") {
      throw new Error(`ProofCam service signing key ${norm} is not trusted (${activeEntry.status})`);
    }
    const envKind = activePolicy?.environment === "development"
      ? "development"
      : (activePolicy?.trustDomain || activePolicy?.environment || "production");
    return {
      root: activeEntry,
      registry: activeRegistry,
      policy: activePolicy,
      allowedStatuses: ["active", "retired"],
      domain: Object.freeze({
        kind: envKind,
        logId: activePolicy?.expectedLogId || null,
        historicalOnly: false,
        currentDeviceStatusKnown: true,
      }),
    };
  }

  const histEntry = historicalRegistry ? historicalRegistry[norm] : null;
  if (histEntry && historicalPolicy && historicalPolicy.historicalOnly === true) {
    if (histEntry.status !== "historical_beta") {
      throw new Error(`Historical beta key ${norm} has invalid status (${histEntry.status})`);
    }
    if (histEntry.isTestRoot) {
      throw new Error(`Development fixture root ${norm} is forbidden in historical beta domain`);
    }
    return {
      root: histEntry,
      registry: historicalRegistry,
      policy: historicalPolicy,
      allowedStatuses: ["historical_beta"],
      domain: Object.freeze({
        kind: "historical_beta",
        logId: historicalPolicy.expectedLogId || "proofcam-staging-v1",
        historicalOnly: true,
        currentDeviceStatusKnown: false,
      }),
    };
  }

  throw new Error(`Untrusted or unknown ProofCam service signing key: ${norm}`);
}

const CAPABILITY_SALT = new TextEncoder().encode("ProofCam-v1-Capability-Salt");
const INFO_LOOKUP = new TextEncoder().encode("proofcam-lookup-v1");
const INFO_ENC = new TextEncoder().encode("proofcam-enc-v1");
const AAD_DOMAIN = "proofcam-private-evidence-v1";

const MAX_RECEIPT_BYTES = 16384;
const MAX_CBOR_DEPTH = 12;
const MAX_CBOR_ITEMS = 256;

export function hexToBytes(hex) {
  const clean = String(hex).replace(/\s+/g, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToHex(u8) {
  return Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function bytesEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function b64uDecode(str) {
  const norm = str.replace(/-/g, "+").replace(/_/g, "/");
  const pad = "=".repeat((4 - (norm.length % 4)) % 4);
  const bin = atob(norm + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export class CborTag {
  constructor(tag, value) {
    this.tag = tag;
    this.value = value;
  }
}

export function cborDecode(bytes, { maxBytes = MAX_RECEIPT_BYTES, rejectNonMinimal = true } = {}) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (u8.length > maxBytes) throw new Error("CBOR payload exceeds max size limit");
  let pos = 0;
  const utf8 = new TextDecoder("utf-8", { fatal: true });

  function readUint(ai) {
    if (ai < 24) return ai;
    if (ai === 24) {
      if (pos + 1 > u8.length) throw new Error("Truncated CBOR uint8");
      const v = u8[pos++];
      if (rejectNonMinimal && v < 24) throw new Error("Non-minimal CBOR uint8");
      return v;
    }
    if (ai === 25) {
      if (pos + 2 > u8.length) throw new Error("Truncated CBOR uint16");
      const v = (u8[pos] << 8) | u8[pos + 1];
      pos += 2;
      if (rejectNonMinimal && v < 0x100) throw new Error("Non-minimal CBOR uint16");
      return v;
    }
    if (ai === 26) {
      if (pos + 4 > u8.length) throw new Error("Truncated CBOR uint32");
      const v = ((u8[pos] << 24) >>> 0) + (u8[pos + 1] << 16) + (u8[pos + 2] << 8) + u8[pos + 3];
      pos += 4;
      if (rejectNonMinimal && v < 0x10000) throw new Error("Non-minimal CBOR uint32");
      return v;
    }
    if (ai === 27) {
      if (pos + 8 > u8.length) throw new Error("Truncated CBOR uint64");
      const view = new DataView(u8.buffer, u8.byteOffset + pos, 8);
      const bi = view.getBigUint64(0, false);
      pos += 8;
      if (rejectNonMinimal && bi <= 0xffffffffn) throw new Error("Non-minimal CBOR uint64");
      if (bi > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("CBOR uint64 exceeds JS safe integer range");
      return Number(bi);
    }
    throw new Error(`Unsupported CBOR additional info ${ai}`);
  }

  function decodeItem(depth) {
    if (depth > MAX_CBOR_DEPTH) throw new Error("CBOR nesting depth limit exceeded");
    if (pos >= u8.length) throw new Error("Unexpected end of CBOR");
    const ib = u8[pos++];
    const major = ib >> 5;
    const ai = ib & 0x1f;

    if (major === 0) return readUint(ai);
    if (major === 1) return -1 - readUint(ai);
    if (major === 2) {
      const len = readUint(ai);
      if (pos + len > u8.length) throw new Error("Truncated CBOR byte string");
      const slice = u8.slice(pos, pos + len);
      pos += len;
      return slice;
    }
    if (major === 3) {
      const len = readUint(ai);
      if (pos + len > u8.length) throw new Error("Truncated CBOR text string");
      const slice = u8.slice(pos, pos + len);
      pos += len;
      return utf8.decode(slice);
    }
    if (major === 4) {
      const len = readUint(ai);
      if (len > MAX_CBOR_ITEMS) throw new Error("CBOR array length limit exceeded");
      const arr = [];
      for (let i = 0; i < len; i++) arr.push(decodeItem(depth + 1));
      return arr;
    }
    if (major === 5) {
      const len = readUint(ai);
      if (len > MAX_CBOR_ITEMS) throw new Error("CBOR map length limit exceeded");
      const map = new Map();
      for (let i = 0; i < len; i++) {
        const k = decodeItem(depth + 1);
        if (map.has(k)) throw new Error(`Duplicate CBOR map key: ${String(k)}`);
        map.set(k, decodeItem(depth + 1));
      }
      return map;
    }
    if (major === 6) {
      const tag = readUint(ai);
      return new CborTag(tag, decodeItem(depth + 1));
    }
    if (major === 7) {
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22) return null;
      throw new Error(`Unsupported CBOR simple value ${ai}`);
    }
    throw new Error(`Unsupported CBOR major type ${major}`);
  }

  const val = decodeItem(0);
  if (pos !== u8.length) throw new Error("Trailing bytes after CBOR object");
  return val;
}

/**
 * Canonical CBOR encoder for ProofCam signing structures & AAD tuples (arrays + primitives).
 * Note: Intentionally limited to arrays/primitives (not general canonical map encoding).
 */
export function cborEncodeCanonicalTuple(val) {
  const chunks = [];
  function pushHead(major, n) {
    if (n < 24) chunks.push(Uint8Array.of((major << 5) | n));
    else if (n < 0x100) chunks.push(Uint8Array.of((major << 5) | 24, n));
    else if (n < 0x10000) chunks.push(Uint8Array.of((major << 5) | 25, n >> 8, n & 0xff));
    else if (n <= 0xffffffff) {
      chunks.push(Uint8Array.of((major << 5) | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff));
    } else {
      const buf = new Uint8Array(9);
      buf[0] = (major << 5) | 27;
      new DataView(buf.buffer).setBigUint64(1, BigInt(n), false);
      chunks.push(buf);
    }
  }
  function encode(v) {
    if (typeof v === "number") {
      if (!Number.isSafeInteger(v)) throw new Error("Non-safe integer");
      if (v >= 0) pushHead(0, v);
      else pushHead(1, -1 - v);
    } else if (v instanceof Uint8Array) {
      pushHead(2, v.length);
      chunks.push(v);
    } else if (typeof v === "string") {
      const b = new TextEncoder().encode(v);
      pushHead(3, b.length);
      chunks.push(b);
    } else if (Array.isArray(v)) {
      pushHead(4, v.length);
      for (const x of v) encode(x);
    } else {
      throw new Error(`Unsupported tuple CBOR type: ${typeof v}`);
    }
  }
  encode(val);
  const total = chunks.reduce((s, c) => s + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}

export async function sha256(bytes) {
  const buf = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(buf);
}

export async function deriveCapabilityKeys(secretBytes) {
  if (!(secretBytes instanceof Uint8Array) || secretBytes.length !== 16) {
    throw new Error("Capability secret must be 16 bytes (128 bits)");
  }
  const subtle = globalThis.crypto.subtle;
  const ikm = await subtle.importKey("raw", secretBytes, "HKDF", false, ["deriveBits"]);
  const lookupBits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: CAPABILITY_SALT, info: INFO_LOOKUP },
    ikm,
    128
  );
  const encBits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: CAPABILITY_SALT, info: INFO_ENC },
    ikm,
    256
  );
  return { lookupId: new Uint8Array(lookupBits), encKey: new Uint8Array(encBits) };
}

export function peekCoseProtectedKid(coseBytes) {
  const decoded = cborDecode(coseBytes);
  if (!(decoded instanceof CborTag) || decoded.tag !== 18) throw new Error("Expected COSE_Sign1 CBOR tag 18");
  const arr = decoded.value;
  if (!Array.isArray(arr) || arr.length !== 4) throw new Error("Malformed COSE_Sign1 array");
  const prot = cborDecode(arr[0]);
  if (!(prot instanceof Map)) throw new Error("Malformed COSE protected header");
  const kid = prot.get(4);
  if (!(kid instanceof Uint8Array) || kid.length !== 16) throw new Error("Missing 16-byte protected kid");
  return bytesToHex(kid);
}

export async function verifyCoseSign1Es256(coseBytes, pubkeySec1) {
  if (coseBytes.length > MAX_RECEIPT_BYTES) throw new Error("COSE object exceeds max size");
  const decoded = cborDecode(coseBytes);
  if (!(decoded instanceof CborTag) || decoded.tag !== 18) {
    throw new Error("Strict ProofCam COSE profile requires CBOR tag 18");
  }
  const arr = decoded.value;
  if (!Array.isArray(arr) || arr.length !== 4) throw new Error("Malformed COSE_Sign1 array");
  const [protectedBytes, unprotectedMap, payloadBytes, rawSig] = arr;
  if (!(protectedBytes instanceof Uint8Array) || !(payloadBytes instanceof Uint8Array) || !(rawSig instanceof Uint8Array)) {
    throw new Error("Invalid COSE_Sign1 element types");
  }
  if (rawSig.length !== 64) throw new Error("ES256 signature must be 64 raw bytes (r||s)");
  if (!(unprotectedMap instanceof Map) || unprotectedMap.size !== 0) {
    throw new Error("Strict ProofCam COSE profile requires empty unprotected header");
  }
  const prot = cborDecode(protectedBytes);
  if (!(prot instanceof Map) || prot.size !== 2 || prot.get(1) !== -7) {
    throw new Error("Invalid COSE protected header (expected {1: -7, 4: kid})");
  }
  const kid = prot.get(4);
  if (!(kid instanceof Uint8Array) || kid.length !== 16) throw new Error("Protected kid must be 16 bytes");

  const sigStructure = cborEncodeCanonicalTuple(["Signature1", protectedBytes, new Uint8Array(0), payloadBytes]);
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    pubkeySec1,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );
  const ok = await globalThis.crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, rawSig, sigStructure);
  if (!ok) throw new Error("COSE_Sign1 ES256 signature verification failed");
  return { payloadBytes, kid };
}

export async function decryptPrivateEvidence(nonce, ciphertext, encKey, lookupId, creatorId, deviceKeyId) {
  if (!(nonce instanceof Uint8Array) || nonce.length !== 12) {
    throw new Error("Invalid AES-256-GCM nonce length (expected 12 bytes)");
  }
  if (!(ciphertext instanceof Uint8Array) || ciphertext.length < 17) {
    throw new Error("Invalid AES-256-GCM ciphertext");
  }
  const aad = cborEncodeCanonicalTuple([AAD_DOMAIN, lookupId, creatorId, deviceKeyId]);
  const aesKey = await globalThis.crypto.subtle.importKey("raw", encKey, { name: "AES-GCM" }, false, ["decrypt"]);
  const ptBuf = await globalThis.crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
    aesKey,
    ciphertext
  );
  return cborDecode(new Uint8Array(ptBuf));
}

export function validateHttpsLinks(links) {
  if (!Array.isArray(links)) return [];
  const safe = [];
  for (const raw of links) {
    if (typeof raw !== "string") continue;
    try {
      const u = new URL(raw);
      if (u.protocol === "https:") safe.push(u.href);
    } catch {}
  }
  return safe;
}

/**
 * Full Trust-Anchored Verification Chain:
 * Pinned Service Trust Root -> CreatorBindingV1 + AcceptanceV1 -> Device Key -> ReceiptV1 -> Private Evidence.
 */
export async function verifyAnchoredBundle({
  secretBytes,
  receiptCose,
  acceptanceCose,
  creatorBindingCose,
  trustRegistry = getDefaultActiveKeys(),
  policy = getDefaultActivePolicy(),
  historicalRegistry = getDefaultHistoricalKeys(),
  historicalPolicy = getDefaultHistoricalPolicy(),
}) {
  const { lookupId, encKey } = await deriveCapabilityKeys(secretBytes);

  // 1. Resolve PINNED ProofCam Service Root Key strictly into ONE verification domain
  //    (Production / Staging / Development OR read-only Historical Beta — never mixed!)
  const bindingServiceKidHex = peekCoseProtectedKid(creatorBindingCose);
  const resolvedDomain = resolveVerificationDomain(bindingServiceKidHex, {
    activeRegistry: trustRegistry,
    activePolicy: policy,
    historicalRegistry,
    historicalPolicy,
  });
  const trustedBindingRoot = resolvedDomain.root;
  const domainRegistry = resolvedDomain.registry;
  const domainPolicy = resolvedDomain.policy;
  const domainAllowedStatuses = resolvedDomain.allowedStatuses;
  const verificationDomain = resolvedDomain.domain;

  const { payloadBytes: bBytes, kid: bKid } = await verifyCoseSign1Es256(
    creatorBindingCose,
    trustedBindingRoot.pubkeySec1
  );
  const binding = cborDecode(bBytes);
  if (!(binding instanceof Map) || binding.get("v") !== 1) throw new Error("Unsupported CreatorBindingV1");
  if (!bytesEqual(binding.get("service_signing_key_id"), bKid)) throw new Error("CreatorBindingV1 kid mismatch");

  const creatorId = binding.get("creator_id");
  const boundDeviceKeyId = binding.get("device_key_id");
  const boundDevicePubkey = binding.get("device_pubkey_sec1");
  if (!(boundDevicePubkey instanceof Uint8Array) || boundDevicePubkey.length !== 65 || boundDevicePubkey[0] !== 0x04) {
    throw new Error("Invalid device_pubkey_sec1 in CreatorBindingV1");
  }

  // 2. Verify Server AcceptanceV1 strictly within the SAME verification domain!
  //    (Supports legitimate key rotation within the same domain, while rejecting cross-domain mixing.)
  const accServiceKidHex = peekCoseProtectedKid(acceptanceCose);
  const trustedAccRoot = resolveServiceKeyWithStatuses(accServiceKidHex, domainRegistry, domainAllowedStatuses);
  const { payloadBytes: aBytes, kid: aKid } = await verifyCoseSign1Es256(
    acceptanceCose,
    trustedAccRoot.pubkeySec1
  );
  const acceptance = cborDecode(aBytes);
  if (!(acceptance instanceof Map) || acceptance.get("v") !== 1) throw new Error("Unsupported AcceptanceV1");
  if (!bytesEqual(acceptance.get("service_signing_key_id"), aKid)) throw new Error("AcceptanceV1 kid mismatch");
  if (acceptance.get("attestation_verified") !== true) throw new Error("Server acceptance indicates attestation failed");
  const attPolicyV = acceptance.get("attestation_policy_version");
  if (attPolicyV !== undefined && attPolicyV !== 1) {
    throw new Error(`Unsupported AcceptanceV1 attestation_policy_version: ${String(attPolicyV)}`);
  }
  if (domainPolicy && !domainPolicy.allowDevelopmentRoots) {
    if (trustedBindingRoot.isTestRoot || trustedAccRoot.isTestRoot || binding.get("is_test_fixture") === true) {
      throw new Error(`Development/test-fixture trust root rejected by ${domainPolicy.environment} deployment policy`);
    }
  }
  if (domainPolicy && Array.isArray(domainPolicy.allowedAttestationEnvironments)) {
    const attEnv = String(acceptance.get("attestation_environment") || "");
    if (!domainPolicy.allowedAttestationEnvironments.includes(attEnv)) {
      throw new Error(`Attestation environment '${attEnv}' rejected by ${domainPolicy.environment} deployment policy`);
    }
  }
  if (acceptance.get("creator_binding_id") !== binding.get("binding_id")) {
    throw new Error("AcceptanceV1 creator_binding_id does not match CreatorBindingV1");
  }
  const receiptHash = await sha256(receiptCose);
  if (!bytesEqual(acceptance.get("receipt_cose_sha256"), receiptHash)) {
    throw new Error("AcceptanceV1 receipt_cose_sha256 mismatch");
  }

  // Validate CreatorBindingV1 temporal validity at receipt registration time
  const regAtMs = Date.parse(String(acceptance.get("registered_at") || ""));
  const issuedMs = Date.parse(String(binding.get("issued_at") || ""));
  const validUntilMs = Date.parse(String(binding.get("valid_until") || ""));
  if (Number.isNaN(regAtMs) || Number.isNaN(issuedMs) || Number.isNaN(validUntilMs)) {
    throw new Error("Invalid timestamp in AcceptanceV1 or CreatorBindingV1");
  }
  if (regAtMs < issuedMs || regAtMs >= validUntilMs) {
    throw new Error("CreatorBindingV1 was not valid at receipt registration time");
  }

  // 3. Verify Device ReceiptV1 using ONLY the device_pubkey_sec1 bound inside CreatorBindingV1!
  const { payloadBytes: rBytes, kid: rKid } = await verifyCoseSign1Es256(receiptCose, boundDevicePubkey);
  const receipt = cborDecode(rBytes);
  if (!(receipt instanceof Map) || receipt.get("v") !== 1) throw new Error("Unsupported ReceiptV1");
  if (!bytesEqual(receipt.get("lookup_id"), lookupId)) throw new Error("Receipt lookup_id mismatch");
  if (!bytesEqual(receipt.get("device_key_id"), rKid) || !bytesEqual(rKid, boundDeviceKeyId)) {
    throw new Error("Receipt device_key_id does not match bound device key");
  }
  if (!bytesEqual(receipt.get("creator_id"), creatorId)) throw new Error("Receipt creator_id mismatch");

  const vis = receipt.get("visibility");
  const ev = receipt.get("evidence");
  if (!(ev instanceof Map)) throw new Error("Missing receipt evidence map");
  let evidence;
  if (vis === "private") {
    if (ev.get("mode") !== "encrypted_v1") throw new Error("Private receipt must use encrypted_v1");
    evidence = await decryptPrivateEvidence(
      ev.get("nonce"),
      ev.get("ciphertext"),
      encKey,
      lookupId,
      creatorId,
      rKid
    );
  } else if (vis === "public_promo") {
    if (ev.get("mode") !== "plaintext_v1") throw new Error("Public promo receipt must use plaintext_v1");
    evidence = ev.get("payload");
  } else {
    throw new Error(`Unknown receipt visibility: ${String(vis)}`);
  }

function validateVerifiedSocialAccounts(raw, registeredAtIso) {
  if (!Array.isArray(raw)) return [];
  const regMs = typeof registeredAtIso === "string" ? Date.parse(registeredAtIso) : NaN;
  const seenProviders = new Set();
  const out = [];
  for (const item of raw) {
    if (out.length >= 4) break;
    const get = (k) => (item instanceof Map ? item.get(k) : (item && typeof item === "object" ? item[k] : undefined));
    const provider = String(get("provider") || "").trim().toLowerCase();
    const username = String(get("username") || "").trim();
    const urlStr = String(get("url") || "").trim();
    const verifiedAt = String(get("verified_at") || "").trim();
    const assuranceExpiresAt = String(get("assurance_expires_at") || "").trim();
    if (!provider || (provider !== "x" && provider !== "bluesky")) continue;
    if (seenProviders.has(provider)) continue;

    // Strict canonical username & exact provider URL template checks (no query/fragment/credentials!)
    let expectedUrl = "";
    if (provider === "x") {
      if (!/^[A-Za-z0-9_]{1,15}$/.test(username)) continue;
      expectedUrl = `https://x.com/${username}`;
    } else if (provider === "bluesky") {
      const lowUser = username.toLowerCase();
      if (lowUser.length < 3 || lowUser.length > 253 || !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(lowUser)) continue;
      expectedUrl = `https://bsky.app/profile/${lowUser}`;
    }
    try {
      const parsed = new URL(urlStr);
      if (parsed.protocol !== "https:" || parsed.username || parsed.password || parsed.search || parsed.hash) continue;
      if (urlStr.toLowerCase() !== expectedUrl.toLowerCase()) continue;
    } catch {
      continue;
    }

    // Temporal honesty: verified_at <= registered_at < assurance_expires_at
    const verMs = Date.parse(verifiedAt);
    const expMs = Date.parse(assuranceExpiresAt);
    if (!Number.isFinite(verMs) || !Number.isFinite(expMs) || verMs >= expMs) continue;
    if (Number.isFinite(regMs) && (verMs > regMs || regMs >= expMs)) continue;

    seenProviders.add(provider);
    out.push({
      provider,
      username,
      url: expectedUrl,
      verifiedAt,
      assuranceExpiresAt,
      confirmedAtRegistration: true,
    });
  }
  out.sort((a, b) => a.provider.localeCompare(b.provider));
  return out;
}

  // 4. Construct verified creator attribution strictly from signed CreatorBindingV1
  const verifiedCreator = {
    handle: String(binding.get("verified_handle") || ""),
    displayName: String(binding.get("display_name") || ""),
    officialLinks: validateHttpsLinks(binding.get("verified_official_links")),
    verifiedSocialAccounts: validateVerifiedSocialAccounts(
      binding.get("verified_social_accounts"),
      acceptance.get("registered_at")
    ),
    verificationMethod: String(binding.get("verification_method") || ""),
    isTestFixture: Boolean(
      binding.get("is_test_fixture") || trustedBindingRoot.isTestRoot || trustedAccRoot.isTestRoot
    ),
    isHistoricalBeta: Boolean(verificationDomain.historicalOnly),
    trustRootLabel: trustedBindingRoot.label,
  };

  return { lookupId, receipt, acceptance, binding, verifiedCreator, evidence, verificationDomain };
}

/**
 * Independently verifies an RFC 6962 Merkle inclusion proof and its signed `CheckpointV1`
 * COSE_Sign1 signature against our pinned service trust root using Web Crypto!
 * Enforces single-domain isolation when `expectedDomain` / `historicalRegistry` are supplied.
 */
export async function verifyTransparencyProof({
  proof,
  receiptCose,
  trustRegistry = getDefaultActiveKeys(),
  policy = getDefaultActivePolicy(),
  historicalRegistry = getDefaultHistoricalKeys(),
  historicalPolicy = getDefaultHistoricalPolicy(),
  expectedDomain = null,
}) {
  if (!proof || typeof proof !== "object") return null;
  const leafIndex = Number(proof.leaf_index);
  const treeSize = Number(proof.tree_size);
  if (
    !Number.isSafeInteger(leafIndex) ||
    !Number.isSafeInteger(treeSize) ||
    leafIndex < 0 ||
    treeSize <= 0 ||
    leafIndex >= treeSize
  ) {
    throw new Error("Invalid transparency proof leaf_index/tree_size");
  }
  const receiptSha = await sha256(receiptCose);
  const expectedLeafHex = String(proof.receipt_cose_sha256_hex || "").toLowerCase();
  if (bytesToHex(receiptSha) !== expectedLeafHex) {
    throw new Error("Transparency proof receipt_cose_sha256 mismatch");
  }

  // RFC 6962 leaf hash: SHA-256(0x00 || receipt_cose_sha256)
  const leafInput = new Uint8Array(1 + receiptSha.length);
  leafInput[0] = 0x00;
  leafInput.set(receiptSha, 1);
  let curHash = await sha256(leafInput);

  // RFC 6962 inclusion proof walk using safe integer arithmetic (never 32-bit signed bitwise shifts!)
  let fn = leafIndex;
  let sn = treeSize - 1;
  const auditPath = Array.isArray(proof.audit_path_hex) ? proof.audit_path_hex : [];
  if (auditPath.length > 64) {
    throw new Error("Transparency audit path exceeds maximum depth (64)");
  }
  for (const sibHex of auditPath) {
    if (sn === 0) throw new Error("Transparency audit path too long");
    const sib = hexToBytes(sibHex);
    if (sib.length !== 32) {
      throw new Error(`Transparency sibling hash must be 32 bytes, got ${sib.length}`);
    }
    const nodeInput = new Uint8Array(1 + 32 + 32);
    nodeInput[0] = 0x01;
    if ((fn % 2) === 1 || fn === sn) {
      nodeInput.set(sib, 1);
      nodeInput.set(curHash, 33);
      while ((fn % 2) === 0 && fn !== 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else {
      nodeInput.set(curHash, 1);
      nodeInput.set(sib, 33);
    }
    curHash = await sha256(nodeInput);
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  if (sn !== 0) throw new Error("Transparency audit path incomplete");

  // Verify signed CheckpointV1 COSE_Sign1 strictly inside its authorized verification domain!
  const cpCose = hexToBytes(proof.checkpoint_cose_hex);
  const cpKidHex = peekCoseProtectedKid(cpCose);
  const cpResolved = resolveVerificationDomain(cpKidHex, {
    activeRegistry: trustRegistry,
    activePolicy: policy,
    historicalRegistry,
    historicalPolicy,
  });
  const cpRootKey = cpResolved.root;
  const cpPolicy = cpResolved.policy;
  const cpDomain = cpResolved.domain;
  if (expectedDomain && cpDomain.kind !== expectedDomain.kind) {
    throw new Error(
      `Cross-domain checkpoint mismatch: evidence domain '${expectedDomain.kind}' cannot use '${cpDomain.kind}' checkpoint`
    );
  }
  if (cpPolicy && !cpPolicy.allowDevelopmentRoots && cpRootKey.isTestRoot) {
    throw new Error(`Development/test-fixture checkpoint root rejected by ${cpPolicy.environment} deployment policy`);
  }
  const { payloadBytes: cpBytes, kid: cpKidBytes } = await verifyCoseSign1Es256(cpCose, cpRootKey.pubkeySec1);
  const cpMap = cborDecode(cpBytes);
  if (!(cpMap instanceof Map) || cpMap.get("v") !== 1) {
    throw new Error("Unsupported CheckpointV1 schema");
  }
  const cpSvcKid = cpMap.get("service_signing_key_id");
  if (!(cpSvcKid instanceof Uint8Array) || !bytesEqual(cpSvcKid, cpKidBytes)) {
    throw new Error("CheckpointV1 service_signing_key_id mismatch");
  }
  const cpIssuedAt = cpMap.get("issued_at") ?? cpMap.get("published_at");
  if (typeof cpIssuedAt !== "string" || Number.isNaN(Date.parse(cpIssuedAt))) {
    throw new Error("CheckpointV1 missing or invalid issued_at");
  }
  if (Number(cpMap.get("tree_size")) !== treeSize) {
    throw new Error("CheckpointV1 tree_size mismatch");
  }
  const signedLogId = String(cpMap.get("log_id") || "");
  if (!signedLogId || (proof.log_id && signedLogId !== String(proof.log_id))) {
    throw new Error("CheckpointV1 log_id mismatch");
  }
  if (cpDomain.logId && signedLogId !== cpDomain.logId) {
    throw new Error(`CheckpointV1 log_id '${signedLogId}' does not match domain expected log_id '${cpDomain.logId}'`);
  }
  const signedSeq = Number(cpMap.get("checkpoint_seq") ?? cpMap.get("checkpoint_id") ?? 0);
  if (proof.checkpoint_seq !== undefined && proof.checkpoint_seq !== null && signedSeq !== Number(proof.checkpoint_seq)) {
    throw new Error("CheckpointV1 checkpoint_seq mismatch");
  }
  if (!bytesEqual(cpMap.get("merkle_root_sha256"), curHash)) {
    throw new Error("RFC 6962 Merkle inclusion root does not match signed CheckpointV1");
  }

  return {
    logId: signedLogId,
    checkpointSeq: signedSeq,
    treeSize,
    leafIndex,
    otsStatus: String(proof.ots_status || "not_submitted"),
    merkleRootHex: bytesToHex(curHash),
    verificationDomain: cpDomain,
  };
}
