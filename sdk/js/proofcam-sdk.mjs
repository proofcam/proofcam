/**
 * ProofCam Open-Source L1 Verification SDK (`sdk/js/proofcam-sdk.mjs`) — Hardened H23.0b
 *
 * Enables third-party L2 applications (social clients, marketplaces, creator tools,
 * journalistic archives, browsers, Node.js services) to verify ProofCam photographic
 * provenance locally with ZERO photo uploads and ZERO capability-secret disclosure.
 *
 * Security Invariants:
 * - Image bytes NEVER leave the caller's process/device.
 * - Raw 128-bit capability secret `S` NEVER crosses the network; only `HKDF(S, "proofcam-lookup-v1")` is queried.
 * - Defaults to `environment: "production"` (fail-closed against development/fixture roots).
 * - Verifies COSE_Sign1 (ES256), CreatorBindingV1, AcceptanceV1, and supplied RFC 6962 Merkle proofs
 *   locally via Web Crypto against pinned trust roots; malformed transparency proofs ALWAYS fail closed.
 * - Explicit primary (`/api/receipts/`) vs blind-mirror (`/v1/receipts/`) failover with per-endpoint
 *   timeouts, HTTPS enforcement, `credentials: "omit"`, `redirect: "error"`, stream-bounded 256 KiB reads,
 *   and mirror-precedence historical device-trust classification.
 */

import {
  b64uDecode,
  bytesEqual,
  bytesToHex,
  deriveCapabilityKeys,
  hexToBytes,
  sha256,
  verifyAnchoredBundle,
  verifyTransparencyProof,
} from "../../verifier/cbor_cose.js";
import {
  computeMultiscaleV2,
  decodeTileWatermarkV2,
  evaluateCandidateImageV2,
} from "../../verifier/dsp.js";
import {
  MAX_VIDEO_BYTES,
  MAX_VIDEO_DIMENSION,
  MAX_VIDEO_DURATION_SECONDS,
  alignAndEvaluateVideoTimeline,
  formatAlteredRanges,
  isVideoFile,
  refineVideoAlignmentWithSignedAnchors,
  streamAnalyzeVideoFile,
  verifyVideoTimelineRoot,
} from "../../verifier/video_verify.js";
export { isVideoFile, MAX_VIDEO_BYTES, MAX_VIDEO_DIMENSION, MAX_VIDEO_DURATION_SECONDS };
export const MAX_PHOTO_BYTES = 25 * 1024 * 1024;
export const MAX_PHOTO_PIXELS = 24_000_000;
export const MAX_PHOTO_DIMENSION = 6000;
import { TRUST_PROFILE as PROD_TRUST } from "../trust/production.mjs";
import { TRUST_PROFILE as STAGING_TRUST } from "../trust/staging.mjs";
import { TRUST_PROFILE as DEV_TRUST } from "../trust/development.mjs";

const MAX_RESPONSE_BYTES = 256 * 1024;
const SUPPORTED_VISUAL_ALGS = new Set(["proofcam-msgrid-v2.2", "proofcam-msgrid-v2"]);
import {
  assertMediaProfile,
  classifyAudioIntegrity,
  classifyCandidateAssociation,
  classifyDeviceTrust as classifyDeviceTrustPolicy,
  classifyPhysicalEvidence as classifyPhysicalEvidencePolicy,
  classifyTimestampEvidence,
} from "../../verifier/verification_policy.js";
import {
  MAX_OUTER_JSON_BYTES as MAX_PASSPORT_BYTES,
  decodePortableBundle,
  encodePortableBundle,
  verifyPortableEvidenceSet,
} from "../../verifier/portable_bundle.js";
import {
  EmbeddedPassportError,
  MAX_EMBEDDED_PASSPORT_BYTES,
  MAX_EMBEDDED_PHOTO_FILE_BYTES,
  MAX_EMBEDDED_VIDEO_FILE_BYTES,
  extractEmbeddedPassport,
} from "../../verifier/embedded_passport.js";
export {
  MAX_PASSPORT_BYTES,
  assertMediaProfile,
  classifyAudioIntegrity,
  classifyCandidateAssociation,
  classifyDeviceTrustPolicy,
  classifyPhysicalEvidencePolicy,
  classifyTimestampEvidence,
  decodePortableBundle,
  encodePortableBundle,
};

const BUILTIN_PROFILES = Object.freeze({
  production: PROD_TRUST,
  staging: STAGING_TRUST,
  development: DEV_TRUST,
});

export function getTrustEnvironmentInfo(environment = "production", customRegistry = null) {
  const env = String(environment || "production").toLowerCase();
  const profile = BUILTIN_PROFILES[env];
  if (!profile) {
    throw new Error(`Unsupported ProofCam trust environment: ${environment}`);
  }
  const merged = { ...(profile.pinnedKeys || {}), ...(customRegistry || {}) };
  const rootCount = Object.keys(merged).length;
  return {
    environment: env,
    rootCount,
    allowDevelopmentRoots: Boolean(profile.policy?.allowDevelopmentRoots),
    ready: rootCount > 0,
  };
}

function isLoopbackHost(hostname) {
  return hostname === "127.0.0.1" || hostname === "localhost" || hostname === "::1" || hostname === "[::1]";
}

function validateEndpointUrl(rawUrl, allowHttpLoopback = true) {
  let u;
  try {
    u = new URL(String(rawUrl || "").trim());
  } catch {
    throw new Error(`Invalid ProofCam endpoint URL: ${rawUrl}`);
  }
  const loopback = isLoopbackHost(u.hostname);
  if (u.protocol !== "https:" && !(allowHttpLoopback && loopback && u.protocol === "http:")) {
    throw new Error(`ProofCam endpoint must use HTTPS (got ${u.protocol}//${u.hostname})`);
  }
  return u.origin + u.pathname.replace(/\/+$/, "");
}

/**
 * Stream-bounded JSON reader: rejects oversized payloads BEFORE full memory allocation.
 */
async function readBoundedJson(res, maxBytes = MAX_RESPONSE_BYTES) {
  const cl = Number(res.headers?.get?.("content-length") || 0);
  if (Number.isFinite(cl) && cl > maxBytes) {
    throw new Error(`Response exceeds ${maxBytes}-byte safety limit`);
  }
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            throw new Error(`Response exceeds ${maxBytes}-byte safety limit`);
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.byteLength;
    }
    return JSON.parse(new TextDecoder().decode(merged));
  }
  const text = await res.text();
  if (new TextEncoder().encode(text).length > maxBytes) {
    throw new Error(`Response exceeds ${maxBytes}-byte safety limit`);
  }
  return JSON.parse(text);
}

/**
 * Parse and cryptographically pre-validate a ProofCam verification share link:
 *   https://proofcam.me/r/<32-hex-lookup-id>#s=<22-char-base64url-secret>
 */
export async function parseShareLink(urlString) {
  const trimmed = String(urlString || "").trim();
  if (!trimmed || trimmed.length > 512) {
    throw new Error("Invalid ProofCam share URL");
  }
  let u;
  try {
    u = new URL(trimmed);
  } catch {
    throw new Error("Invalid ProofCam share URL");
  }
  if (u.protocol !== "https:" && !(isLoopbackHost(u.hostname) && u.protocol === "http:")) {
    throw new Error("ProofCam share links must use HTTPS");
  }
  if (u.username || u.password || u.search) {
    throw new Error("ProofCam share link must not contain credentials or query parameters");
  }
  const pathMatch = u.pathname.match(/^\/r\/([0-9a-f]{32})$/i);
  if (!pathMatch) {
    throw new Error("URL is not a ProofCam /r/<lookupId> verification link");
  }
  const pathLookupIdHex = pathMatch[1].toLowerCase();
  const hashMatch = u.hash.match(/^#s=([A-Za-z0-9_-]{21}[AQgw])$/);
  if (!hashMatch) {
    throw new Error("Verification link is missing a valid canonical #s=<capability> fragment");
  }
  const secretBytes = b64uDecode(hashMatch[1]);
  if (secretBytes.length !== 16) {
    throw new Error("Capability secret must be a canonical 16-byte Base64URL value");
  }
  const { lookupId } = await deriveCapabilityKeys(secretBytes);
  const derivedHex = bytesToHex(lookupId);
  if (derivedHex !== pathLookupIdHex) {
    throw new Error("Verification link mismatch: URL path lookup ID does not match capability secret");
  }
  return {
    origin: u.origin,
    lookupIdHex: derivedHex,
    secretBytes,
  };
}

/**
 * Classify device trust via shared `verifier/verification_policy.js` and attach human-readable warning text.
 */
function classifyDeviceTrust(bundleJson, servedFromMirror, registeredAtISO) {
  const policy = classifyDeviceTrustPolicy({
    evidenceSource: bundleJson?.evidence_source || null,
    servedFromMirror: Boolean(servedFromMirror),
    deviceStatus: bundleJson?.device_key_status || null,
    registeredAt: registeredAtISO || null,
    effectiveAt: bundleJson?.device_status_effective_at || null,
    suspectedCompromiseFrom: bundleJson?.suspected_compromise_from || null,
  });

  let warning = null;
  if (policy.status === "historical_only") {
    warning =
      policy.reason === "portable_bundle_offline"
        ? "Verified offline from a ProofCam Passport; live device revocation status is unavailable offline."
        : "Served from blind availability mirror; current live device revocation status is unavailable.";
  } else if (policy.status === "compromised_window_warning") {
    warning = `Signing device was reported ${policy.rawStatus}${policy.suspectedCompromiseFrom ? ` (window from ${policy.suspectedCompromiseFrom})` : ""}; treat captures in this window with caution.`;
  } else if (policy.status === "historical_pre_compromise") {
    warning = `Signing device was later reported ${policy.rawStatus} (${policy.suspectedCompromiseFrom}); this capture was registered earlier (${registeredAtISO}).`;
  } else if (policy.status === "lost_historical") {
    warning = `Signing device was reported lost${policy.effectiveAt ? ` (${policy.effectiveAt})` : ""}; historical capture preserved.`;
  } else if (policy.status === "unknown") {
    warning = "Live device revocation status was not included in this response.";
  }

  return {
    ...policy,
    warning,
  };
}

function extractPhysicalEvidence(receipt, evidence = null) {
  return classifyPhysicalEvidencePolicy(receipt, evidence).code;
}

function assertPhotoReceipt(receipt) {
  assertMediaProfile(receipt, { expectedKind: "photo" });
}

function assertVideoReceipt(receipt) {
  assertMediaProfile(receipt, { expectedKind: "video" });
}

function buildExactVideoSegments(refSegments) {
  return refSegments.map((seg, idx) => {
    const get = (k) => (seg instanceof Map ? seg.get(k) : seg[k]);
    const i = Number(get("i") ?? idx);
    const startMs = Number(get("s") ?? i * 1000);
    const endMs = Number(get("e") ?? (i + 1) * 1000);
    const anchorMs = Number(get("a") ?? Math.floor((startMs + endMs) / 2));
    return {
      index: i,
      candSec: i,
      startMs,
      endMs,
      anchorMs,
      anchorSec: anchorMs / 1000.0,
      sourceSec: i,
      status: "exact",
    };
  });
}

function mapVideoTimelineVerdict(tl) {
  switch (tl.verdict) {
    case "blue_strong_match":
      return { verdict: "blue_strong_video_match", integrity: "strong_visual_match", attribution: "verified" };
    case "blue_partial_match":
      return { verdict: "blue_partial_video_match", integrity: "partial_visual_match", attribution: "verified" };
    case "blue_ambiguous_match":
      return { verdict: "blue_ambiguous_video_match", integrity: "ambiguous_visual_match", attribution: "verified" };
    case "amber_visual_differences":
    case "amber_mismatch":
      return { verdict: "amber_video_visual_differences", integrity: "visual_differences", attribution: "unconfirmed_association" };
    default:
      return { verdict: "gray_video_inconclusive", integrity: "inconclusive", attribution: "unconfirmed_association" };
  }
}

/**
 * Cross-browser composite AbortController supporting iOS < 17.4 WKWebView & older Android WebViews
 * where `AbortSignal.any` or `AbortSignal.timeout` may be absent.
 */
function createCompositeAbort(callerSignal, timeoutMs) {
  const ctrl = new AbortController();
  let timer = null;
  const onCallerAbort = () => {
    ctrl.abort(callerSignal?.reason || new DOMException("Aborted", "AbortError"));
  };
  if (callerSignal) {
    if (callerSignal.aborted) {
      onCallerAbort();
    } else {
      callerSignal.addEventListener("abort", onCallerAbort, { once: true });
    }
  }
  if (timeoutMs > 0) {
    timer = setTimeout(() => {
      ctrl.abort(new DOMException(`Request timed out after ${timeoutMs}ms`, "TimeoutError"));
    }, timeoutMs);
  }
  return {
    signal: ctrl.signal,
    cleanup() {
      if (timer !== null) clearTimeout(timer);
      if (callerSignal) {
        try { callerSignal.removeEventListener("abort", onCallerAbort); } catch {}
      }
    },
  };
}

export class ProofCamL1Client {
  constructor({
    environment = "production",
    baseUrl = "https://proofcam.me",
    primaryRoute = "/api/receipts/",
    mirrors = [],
    mirrorUrls = [],
    trustRegistry = null,
    historicalRegistry = {},
    historicalPolicy = null,
    trustedWitnessRegistry = null,
    policy = null,
    timeoutMs = 8000,
    fetchImpl = globalThis.fetch,
  } = {}) {
    const profile = BUILTIN_PROFILES[environment];
    if (!profile) {
      throw new Error(`Unknown ProofCam environment: ${String(environment)}`);
    }
    this.environment = environment;
    this.policy = policy ?? profile.policy;
    this.trustRegistry = trustRegistry ?? profile.pinnedKeys;
    this.historicalRegistry = historicalRegistry && typeof historicalRegistry === "object" ? historicalRegistry : {};
    this.historicalPolicy = historicalPolicy ?? null;
    this.timeoutMs = timeoutMs;
    // Bind globalThis.fetch cleanly so calling this.fetchImpl(...) NEVER throws "Illegal invocation" in browsers!
    this.fetchImpl =
      fetchImpl === globalThis.fetch && typeof globalThis.fetch === "function"
        ? (...args) => globalThis.fetch(...args)
        : fetchImpl;

    const cleanPrimary = validateEndpointUrl(baseUrl, true);
    const normRoute = (r) => {
      const s = String(r || "/v1/receipts/");
      return (s.startsWith("/") ? s : `/${s}`).replace(/\/?$/, "/");
    };
    this.primaryEndpoint = { baseUrl: cleanPrimary, route: normRoute(primaryRoute), isMirror: false };

    const allMirrors = [...mirrors, ...mirrorUrls];
    this.mirrorEndpoints = allMirrors.map((m) => {
      if (typeof m === "string") {
        return { baseUrl: validateEndpointUrl(m, true), route: "/v1/receipts/", isMirror: true };
      }
      return {
        baseUrl: validateEndpointUrl(m.baseUrl, true),
        route: normRoute(m.route || "/v1/receipts/"),
        isMirror: true,
      };
    });
    this.trustedWitnessRegistry = trustedWitnessRegistry || null;
  }

  /**
   * Shared transport helper used by both online verification and Passport export:
   * enforces per-endpoint timeouts, `credentials: "omit"`, `redirect: "error"`,
   * bounded reads, caller abort handling, and honest primary vs mirror provenance.
   */
  async fetchRawEvidenceRecord({ lookupIdHex, signal = null }) {
    const endpoints = [this.primaryEndpoint, ...this.mirrorEndpoints];
    let bundleJson = null;
    let servedFrom = null;
    let servedFromMirror = false;
    let sawNotFound = false;
    let lastUnavailableErr = null;

    for (const ep of endpoints) {
      signal?.throwIfAborted?.();
      const url = `${ep.baseUrl}${ep.route}${lookupIdHex}`;
      const comp = createCompositeAbort(signal, this.timeoutMs);

      try {
        const res = await this.fetchImpl(url, {
          method: "GET",
          credentials: "omit",
          redirect: "error",
          headers: { Accept: "application/json" },
          signal: comp.signal,
        });
        if (res.status === 410) {
          if (!ep.isMirror) {
            return {
              found: false,
              lookupIdHex,
              reason: "account_deleted",
              historicalEvidenceAvailable: false,
            };
          }
          continue;
        }
        if (res.status === 404) {
          sawNotFound = true;
          if (!ep.isMirror) {
            return { found: false, lookupIdHex };
          }
          continue;
        }
        if (res.ok) {
          bundleJson = await readBoundedJson(res);
          servedFrom = ep.baseUrl;
          servedFromMirror = ep.isMirror;
          break;
        }
        // Pass #3 P1-1: Only fail over to mirrors on primary 502/503/504 (never 4xx terminal responses!).
        const statusErr = new Error(`HTTP ${res.status} from ${ep.baseUrl}${ep.route}`);
        if (!ep.isMirror && ![502, 503, 504].includes(res.status)) {
          statusErr.code = "E_PRIMARY_HTTP";
          statusErr.status = res.status;
          throw statusErr;
        }
        lastUnavailableErr = statusErr;
      } catch (err) {
        // P1-B & Pass #3 P1-1: Never fail over to mirrors on caller abort or terminal primary 4xx!
        signal?.throwIfAborted?.();
        if (err && err.code === "E_PRIMARY_HTTP") {
          throw err;
        }
        lastUnavailableErr = err;
      } finally {
        comp.cleanup();
      }
    }

    if (!bundleJson) {
      if (sawNotFound && !lastUnavailableErr) {
        return { found: false, lookupIdHex };
      }
      const err = new Error(
        `ProofCam L1 endpoints unavailable: ${lastUnavailableErr instanceof Error ? lastUnavailableErr.message : String(lastUnavailableErr)}`
      );
      err.code = "E_UNAVAILABLE";
      throw err;
    }

    return { found: true, lookupIdHex, bundleJson, servedFrom, servedFromMirror };
  }

  async fetchAndVerifyByCapability(secretBytes, { signal = null } = {}) {
    if (!(secretBytes instanceof Uint8Array) || secretBytes.length !== 16) {
      throw new Error("secretBytes must be a 16-byte Uint8Array");
    }
    const { lookupId } = await deriveCapabilityKeys(secretBytes);
    const lookupIdHex = bytesToHex(lookupId);

    const fetched = await this.fetchRawEvidenceRecord({ lookupIdHex, signal });
    if (!fetched.found) {
      return {
        found: false,
        status: fetched.reason === "account_deleted" ? "account_deleted" : "not_found",
        lookupIdHex,
        ...(fetched.reason ? { reason: fetched.reason } : {}),
        ...(typeof fetched.historicalEvidenceAvailable === "boolean"
          ? { historicalEvidenceAvailable: fetched.historicalEvidenceAvailable }
          : {}),
      };
    }
    const { bundleJson, servedFrom, servedFromMirror } = fetched;
    const receiptCose = hexToBytes(bundleJson.receipt_cose_hex);
    const acceptanceCose = hexToBytes(bundleJson.acceptance_cose_hex);
    const creatorBindingCose = hexToBytes(bundleJson.creator_binding_cose_hex);

    return this._verifyEvidenceRecord({
      secretBytes,
      lookupIdHex,
      receiptCose,
      acceptanceCose,
      creatorBindingCose,
      bundleJson,
      transparencyAttachments: null,
      evidenceSource: servedFromMirror ? "blind_availability_mirror" : "primary",
      servedFrom,
      servedFromMirror,
      networkUsed: true,
    });
  }

  /**
   * Transport-independent verification core shared by online endpoints, blind mirrors,
   * and offline ProofCam Passports (`PortableBundleV1`).
   */
  async _verifyEvidenceRecord({
    secretBytes,
    lookupIdHex,
    receiptCose,
    acceptanceCose,
    creatorBindingCose,
    bundleJson = null,
    transparencyAttachments = null,
    evidenceSource = "primary",
    servedFrom = null,
    servedFromMirror = false,
    networkUsed = true,
  }) {
    const verified = await verifyAnchoredBundle({
      secretBytes,
      receiptCose,
      acceptanceCose,
      creatorBindingCose,
      trustRegistry: this.trustRegistry,
      policy: this.policy,
      historicalRegistry: this.historicalRegistry,
      historicalPolicy: this.historicalPolicy,
    });

    if (!this.policy.allowDevelopmentRoots && verified.verifiedCreator.isTestFixture) {
      throw new Error(`Development/fixture trust root rejected under ${this.environment} policy`);
    }

    const vDomain = verified.verificationDomain || null;
    const expectedLogId = vDomain?.logId ?? this.policy?.expectedLogId ?? null;

    let transparency = null;
    let transparencyStatus = "unavailable";
    if (Array.isArray(transparencyAttachments) && transparencyAttachments.length > 0) {
      transparency = await verifyPortableEvidenceSet({
        attachments: transparencyAttachments,
        receiptCose,
        trustRegistry: this.trustRegistry,
        historicalRegistry: this.historicalRegistry,
        historicalPolicy: this.historicalPolicy,
        trustedWitnessRegistry: this.trustedWitnessRegistry,
        expectedDomain: vDomain,
        expectedLogId,
        policy: this.policy,
      });
      transparencyStatus = "included";
    } else if (bundleJson && bundleJson.transparency_proof != null) {
      transparency = await verifyTransparencyProof({
        proof: bundleJson.transparency_proof,
        receiptCose,
        trustRegistry: this.trustRegistry,
        historicalRegistry: this.historicalRegistry,
        historicalPolicy: this.historicalPolicy,
        expectedDomain: vDomain,
        policy: this.policy,
      });
      if (!transparency || typeof transparency.merkleRootHex !== "string") {
        throw new Error("Supplied RFC 6962 transparency proof failed verification");
      }
      transparencyStatus = "included";
    }

    const registeredAtISO = verified.acceptance instanceof Map ? verified.acceptance.get("registered_at") : null;
    const isHistOnlyDomain = Boolean(vDomain?.historicalOnly);
    const effectiveBundle = isHistOnlyDomain
      ? { evidence_source: "blind_availability_mirror", device_key_status: "historical_only" }
      : (bundleJson || { evidence_source: evidenceSource, device_key_status: "unknown" });
    const deviceTrust = classifyDeviceTrust(effectiveBundle, servedFromMirror || isHistOnlyDomain, registeredAtISO);
    const timestampStatus = classifyTimestampEvidence(transparency).status;

    return {
      found: true,
      status: "verified",
      lookupIdHex,
      evidenceSource,
      networkUsed,
      servedFrom,
      servedFromMirror,
      verificationDomain: vDomain,
      receiptCose,
      acceptanceCose,
      creatorBindingCose,
      creator: verified.verifiedCreator,
      evidence: verified.evidence,
      receipt: verified.receipt,
      acceptance: verified.acceptance,
      transparency,
      transparencyStatus,
      deviceTrust,
      timestampStatus,
    };
  }

  /**
   * Authoritative evidence resolver enforcing `networkPolicy: "offline" | "online"`.
   * Supplying a `portableBundle` defaults to `"offline"` and NEVER triggers silent network fallback!
   */
  async resolveEvidence({ secretBytes, portableBundle = null, networkPolicy = null, signal = null }) {
    signal?.throwIfAborted?.();
    const effectivePolicy = networkPolicy ?? (portableBundle != null ? "offline" : "online");
    if (effectivePolicy !== "offline" && effectivePolicy !== "online") {
      throw new Error(`Unsupported networkPolicy: ${String(effectivePolicy)} (expected "offline" or "online")`);
    }

    if (portableBundle != null) {
      const unpacked = await decodePortableBundle(portableBundle, {
        secretBytes,
        expectedPurpose: "portable",
      });
      signal?.throwIfAborted?.();
      return this._verifyEvidenceRecord({
        secretBytes,
        lookupIdHex: bytesToHex(unpacked.lookupId),
        receiptCose: unpacked.receiptCose,
        acceptanceCose: unpacked.acceptanceCose,
        creatorBindingCose: unpacked.creatorBindingCose,
        bundleJson: { evidence_source: "portable_bundle", device_key_status: "unknown" },
        transparencyAttachments: unpacked.transparencyAttachments,
        evidenceSource: "portable_bundle",
        servedFrom: "portable_bundle",
        servedFromMirror: false,
        networkUsed: false,
      });
    }

    if (effectivePolicy === "offline") {
      const err = new Error("Offline verification requires a ProofCam Passport (portableBundle)");
      err.code = "E_OFFLINE_PASSPORT_REQUIRED";
      throw err;
    }

    return this.fetchAndVerifyByCapability(secretBytes, { signal });
  }

  /**
   * Export a capability-encrypted ProofCam Passport (`PortableBundleV1`) from verified signed records.
   */
  async exportPortableBundle({
    shareLink = null,
    secretBytes = null,
    includeTransparency = true,
    signal = null,
  } = {}) {
    let secret = secretBytes;
    if (shareLink) {
      const parsed = await parseShareLink(shareLink);
      secret = parsed.secretBytes;
    }
    if (!(secret instanceof Uint8Array) || secret.length !== 16) {
      throw new Error("exportPortableBundle requires a valid shareLink or 16-byte secretBytes");
    }
    const { lookupId } = await deriveCapabilityKeys(secret);
    const lookupIdHex = bytesToHex(lookupId);

    const fetched = await this.fetchRawEvidenceRecord({ lookupIdHex, signal });
    if (!fetched.found) {
      throw new Error("Unable to fetch signed ProofCam record for passport export");
    }
    const { bundleJson: rawBundle, servedFrom, servedFromMirror } = fetched;

    const receiptCose = hexToBytes(rawBundle.receipt_cose_hex);
    const acceptanceCose = hexToBytes(rawBundle.acceptance_cose_hex);
    const creatorBindingCose = hexToBytes(rawBundle.creator_binding_cose_hex);

    const transparencyAttachments = [];
    if (includeTransparency && rawBundle.transparency_proof?.checkpoint_cose_hex) {
      const tp = rawBundle.transparency_proof;
      transparencyAttachments.push({
        checkpointCose: hexToBytes(tp.checkpoint_cose_hex),
        leafIndex: Number(tp.leaf_index),
        auditPath: (tp.audit_path_hex || []).map(hexToBytes),
        witnessCosignatures: (tp.witness_cosignatures_hex || []).map(hexToBytes),
        otsProof: tp.ots_proof_hex ? hexToBytes(tp.ots_proof_hex) : new Uint8Array(0),
      });
    }

    await this._verifyEvidenceRecord({
      secretBytes: secret,
      lookupIdHex,
      receiptCose,
      acceptanceCose,
      creatorBindingCose,
      bundleJson: rawBundle,
      transparencyAttachments: transparencyAttachments.length > 0 ? transparencyAttachments : null,
      evidenceSource: servedFromMirror ? "blind_availability_mirror" : "primary",
      servedFrom,
      servedFromMirror,
      networkUsed: true,
    });

    const exported = await encodePortableBundle({
      secretBytes: secret,
      receiptCose,
      acceptanceCose,
      creatorBindingCose,
      transparencyAttachments,
      purpose: "portable",
    });

    // Archival durability guarantee: self-verify export -> decode -> verify round-trip before returning!
    await this.resolveEvidence({
      secretBytes: secret,
      portableBundle: exported,
      networkPolicy: "offline",
      signal,
    });
    return exported;
  }

  async verifyShareLink(urlString, opts = {}) {
    const parsed = await parseShareLink(urlString);
    return this.resolveEvidence({ secretBytes: parsed.secretBytes, ...opts });
  }

  async verifyPhotoPixels({
    rgba,
    width,
    height,
    fileBytes = null,
    shareLink = null,
    portableBundle = null,
    networkPolicy = null,
    signal = null,
  }) {
    if (!Number.isInteger(width) || !Number.isInteger(height) || width <= 0 || height <= 0) {
      throw new Error(`Invalid image dimensions: ${width}x${height}`);
    }
    if (!(rgba instanceof Uint8Array || rgba instanceof Uint8ClampedArray) || rgba.length !== width * height * 4) {
      throw new Error(`Invalid RGBA buffer length: expected ${width * height * 4}, got ${rgba?.length}`);
    }

    const wm = decodeTileWatermarkV2(rgba, width, height);
    let secretBytes = null;
    let source = "none";

    if (shareLink) {
      const parsed = await parseShareLink(shareLink);
      if (wm?.found && wm.payload && !bytesEqual(wm.payload, parsed.secretBytes)) {
        return {
          verdict: "conflict_association",
          exactFileMatch: false,
          evidenceSource: portableBundle != null ? "portable_bundle" : "none",
          networkUsed: false,
          creator: null,
          reason: "Photo watermark capability does not match the provided verification link",
          findings: {
            mediaKind: "photo",
            integrity: "conflict",
            attribution: "conflict",
            physicalEvidence: "unavailable",
            deviceTrust: "unknown",
            transparency: "unavailable",
            timestamp: "not_submitted",
          },
        };
      }
      secretBytes = parsed.secretBytes;
      source = wm?.found ? "watermark_and_link" : "link";
    } else if (wm?.found && wm.payload) {
      secretBytes = wm.payload;
      source = "watermark";
    }

    if (!secretBytes) {
      return {
        verdict: "gray_no_record",
        exactFileMatch: false,
        evidenceSource: portableBundle != null ? "portable_bundle" : "none",
        networkUsed: false,
        errorCode: portableBundle != null || networkPolicy === "offline" ? "E_CAPABILITY_REQUIRED" : undefined,
        creator: null,
        source,
        findings: {
          mediaKind: "photo",
          integrity: "no_record",
          attribution: "unverified",
          physicalEvidence: "unavailable",
          deviceTrust: "unknown",
          transparency: "unavailable",
          timestamp: "not_submitted",
        },
      };
    }

    const record = await this.resolveEvidence({ secretBytes, portableBundle, networkPolicy, signal });
    if (!record.found) {
      return {
        verdict: record.reason === "account_deleted" ? "account_deleted" : "gray_no_record",
        exactFileMatch: false,
        evidenceSource: "primary",
        networkUsed: true,
        creator: null,
        lookupIdHex: record.lookupIdHex,
        ...(record.reason ? { reason: record.reason } : {}),
        source,
        findings: {
          mediaKind: "photo",
          integrity: "no_record",
          attribution: "unverified",
          physicalEvidence: "unavailable",
          deviceTrust: "unknown",
          transparency: "unavailable",
          timestamp: "not_submitted",
        },
      };
    }

    // H23.0b P0-2: Validate photo media kind & watermark scheme BEFORE awarding exact-file verdict!
    assertPhotoReceipt(record.receipt);

    const ev = record.evidence;
    const expectedSha = ev instanceof Map ? ev.get("final_sha256") : null;
    const physicalEvidence = extractPhysicalEvidence(record.receipt, ev);

    let exactFileMatch = false;
    if (fileBytes && expectedSha instanceof Uint8Array) {
      const candSha = await sha256(fileBytes);
      exactFileMatch = bytesEqual(candSha, expectedSha);
    }

    if (exactFileMatch) {
      const compWindow = Boolean(record.deviceTrust?.inCompromiseWindow);
      return {
        verdict: "green_exact_file_verified",
        exactFileMatch: true,
        evidenceSource: record.evidenceSource,
        networkUsed: record.networkUsed,
        verificationDomain: record.verificationDomain || null,
        creator: compWindow ? null : record.creator,
        lookupIdHex: record.lookupIdHex,
        servedFrom: record.servedFrom,
        servedFromMirror: record.servedFromMirror,
        source,
        deviceTrust: record.deviceTrust,
        transparency: record.transparency,
        findings: {
          mediaKind: "photo",
          integrity: "exact",
          attribution: compWindow ? "unconfirmed_association" : "verified",
          physicalEvidence,
          deviceTrust: record.deviceTrust.status,
          transparency: record.transparencyStatus,
          timestamp: record.timestampStatus,
        },
      };
    }

    const visDescObj = ev instanceof Map ? ev.get("visual_descriptor") : null;
    const visAlg = visDescObj instanceof Map ? String(visDescObj.get("alg") || "") : "";
    if (!SUPPORTED_VISUAL_ALGS.has(visAlg)) {
      throw new Error(`Unsupported visual descriptor algorithm: ${visAlg || "missing"}`);
    }
    const refBytes = visDescObj.get("bytes");
    if (!(refBytes instanceof Uint8Array) || refBytes.length !== 136) {
      throw new Error("Malformed 136-byte visual_descriptor payload");
    }

    const cropRefs = ev instanceof Map ? (ev.get("crop_refs") ?? null) : null;
    const origW = ev instanceof Map ? (ev.get("width") ?? null) : null;
    const origH = ev instanceof Map ? (ev.get("height") ?? null) : null;
    const evalRes = evaluateCandidateImageV2({
      rgba,
      width,
      height,
      refBytes,
      origWidth: origW,
      origHeight: origH,
      cropRefs,
      wmPeriodPx: wm?.matchedPeriodPx || null,
    });

    let verdict = "gray_inconclusive";
    let integrity = "inconclusive";
    let attribution = "unconfirmed_association";
    if (evalRes.verdict === "blue_strong_match") {
      verdict = "blue_strong_match";
      integrity = "strong_visual_match";
      attribution = "verified";
    } else if (evalRes.verdict === "amber_visual_differences" || evalRes.verdict === "amber_mismatch") {
      verdict = "amber_visual_differences";
      integrity = "visual_differences";
      attribution = "unconfirmed_association";
    }

    const compWindow = Boolean(record.deviceTrust?.inCompromiseWindow);
    const effectiveAttribution = compWindow ? "unconfirmed_association" : attribution;
    return {
      verdict,
      exactFileMatch: false,
      evidenceSource: record.evidenceSource,
      networkUsed: record.networkUsed,
      verificationDomain: record.verificationDomain || null,
      creator: effectiveAttribution === "verified" ? record.creator : null,
      lookupIdHex: record.lookupIdHex,
      servedFrom: record.servedFrom,
      servedFromMirror: record.servedFromMirror,
      source,
      deviceTrust: record.deviceTrust,
      visualMetrics: evalRes,
      transparency: record.transparency,
      findings: {
        mediaKind: "photo",
        integrity,
        attribution: effectiveAttribution,
        physicalEvidence,
        deviceTrust: record.deviceTrust.status,
        transparency: record.transparencyStatus,
        timestamp: record.timestampStatus,
      },
    };
  }

  /**
   * Verify caller-supplied 1fps video anchor frames locally (Node.js or browser advanced API).
   *
   * Security invariants:
   * - Caller-supplied frames alone can NEVER earn `exact` MP4 integrity (`green_exact_video_verified`
   *   requires `fileBytes` matching signed `final_sha256` AND valid `timeline_merkle_root`).
   * - Enforces V1 bounds (<= 30 anchor frames, valid finite monotonic timestamps, <= MAX_VIDEO_DIMENSION,
   *   <= MAX_VIDEO_BYTES) and cancellation checks before expensive DSP!
   */
  async verifyVideoAnchors({
    frames,
    fileBytes = null,
    shareLink = null,
    portableBundle = null,
    networkPolicy = null,
    signal = null,
  }) {
    signal?.throwIfAborted?.();
    if (!Array.isArray(frames) || frames.length === 0 || frames.length > MAX_VIDEO_DURATION_SECONDS) {
      throw new RangeError(`frames must contain 1..${MAX_VIDEO_DURATION_SECONDS} sampled 1fps video anchors`);
    }
    if (fileBytes != null) {
      if (!(fileBytes instanceof Uint8Array)) {
        throw new TypeError("fileBytes must be a Uint8Array");
      }
      if (fileBytes.byteLength === 0 || fileBytes.byteLength > MAX_VIDEO_BYTES) {
        throw new RangeError(`fileBytes size must be 1..${MAX_VIDEO_BYTES} bytes`);
      }
    }

    const candidateDescs = [];
    const candidateAnchorsSec = [];
    let recoveredWmSecret = null;
    let prevAnchorSec = -1;

    for (let i = 0; i < frames.length; i++) {
      signal?.throwIfAborted?.();
      const f = frames[i];
      if (!f || typeof f !== "object") {
        throw new Error(`Invalid video frame entry at index ${i}`);
      }
      const anchorSec = f.anchorSec !== undefined ? f.anchorSec : i + 0.5;
      if (typeof anchorSec !== "number" || !Number.isFinite(anchorSec) || anchorSec < 0 || anchorSec <= prevAnchorSec) {
        throw new RangeError(`Invalid or non-monotonic anchorSec at index ${i}: ${String(anchorSec)}`);
      }
      prevAnchorSec = anchorSec;

      if (f.rgba != null) {
        if (
          !Number.isInteger(f.width) ||
          !Number.isInteger(f.height) ||
          f.width <= 0 ||
          f.height <= 0 ||
          f.width > MAX_VIDEO_DIMENSION ||
          f.height > MAX_VIDEO_DIMENSION
        ) {
          throw new RangeError(`Invalid video frame dimensions at index ${i}: ${f.width}x${f.height}`);
        }
        if (!(f.rgba instanceof Uint8Array || f.rgba instanceof Uint8ClampedArray) || f.rgba.length !== f.width * f.height * 4) {
          throw new Error(`Invalid video RGBA buffer length at index ${i}: expected ${f.width * f.height * 4}, got ${f.rgba?.length}`);
        }
        if (!recoveredWmSecret) {
          const wm = decodeTileWatermarkV2(f.rgba, f.width, f.height);
          if (wm?.found && wm.payload) {
            recoveredWmSecret = wm.payload;
          }
        }
        candidateDescs.push(computeMultiscaleV2(f.rgba, f.width, f.height));
      } else if (f.descriptor instanceof Uint8Array && f.descriptor.length === 136) {
        candidateDescs.push(f.descriptor);
      } else {
        throw new Error(`Frame ${i} must provide valid {rgba, width, height} or 136-byte descriptor`);
      }
      candidateAnchorsSec.push(anchorSec);
    }

    let secretBytes = null;
    let source = "none";
    if (shareLink) {
      const parsed = await parseShareLink(shareLink);
      if (recoveredWmSecret && !bytesEqual(recoveredWmSecret, parsed.secretBytes)) {
        return {
          verdict: "conflict_association",
          exactFileMatch: false,
          evidenceScope: "sampled_frames_only",
          creator: null,
          reason: "Video watermark capability does not match the provided verification link",
          findings: {
            mediaKind: "video",
            integrity: "conflict",
            attribution: "conflict",
            physicalEvidence: "unavailable",
            deviceTrust: "unknown",
            transparency: "unavailable",
            timestamp: "not_submitted",
          },
        };
      }
      secretBytes = parsed.secretBytes;
      source = recoveredWmSecret ? "watermark_and_link" : "link";
    } else if (recoveredWmSecret) {
      secretBytes = recoveredWmSecret;
      source = "watermark";
    }

    if (!secretBytes) {
      return {
        verdict: "gray_no_record",
        exactFileMatch: false,
        evidenceScope: "sampled_frames_only",
        evidenceSource: portableBundle != null ? "portable_bundle" : "none",
        networkUsed: false,
        errorCode: portableBundle != null || networkPolicy === "offline" ? "E_CAPABILITY_REQUIRED" : undefined,
        creator: null,
        source,
        findings: {
          mediaKind: "video",
          integrity: "no_record",
          attribution: "unverified",
          physicalEvidence: "unavailable",
          deviceTrust: "unknown",
          transparency: "unavailable",
          timestamp: "not_submitted",
        },
      };
    }

    const record = await this.resolveEvidence({ secretBytes, portableBundle, networkPolicy, signal });
    if (!record.found) {
      return {
        verdict: record.reason === "account_deleted" ? "account_deleted" : "gray_no_record",
        exactFileMatch: false,
        evidenceScope: "sampled_frames_only",
        creator: null,
        lookupIdHex: record.lookupIdHex,
        ...(record.reason ? { reason: record.reason } : {}),
        source,
        findings: {
          mediaKind: "video",
          integrity: "no_record",
          attribution: "unverified",
          physicalEvidence: "unavailable",
          deviceTrust: "unknown",
          transparency: "unavailable",
          timestamp: "not_submitted",
        },
      };
    }

    assertVideoReceipt(record.receipt);
    const ev = record.evidence;
    const refSegments = await verifyVideoTimelineRoot(ev);
    const physicalEvidence = extractPhysicalEvidence(record.receipt, ev);
    const signedDurationSec = Number(ev.get("duration_ms")) / 1000.0;
    const compWindow = Boolean(record.deviceTrust?.inCompromiseWindow);

    const expectedSha = ev instanceof Map ? ev.get("final_sha256") : null;
    if (fileBytes instanceof Uint8Array && expectedSha instanceof Uint8Array) {
      const candSha = await sha256(fileBytes);
      if (bytesEqual(candSha, expectedSha)) {
        const audioClass = classifyAudioIntegrity({
          exactFileMatch: true,
          origAudioKnown: ev instanceof Map && typeof ev.get("audio_present") === "boolean",
          origAudioPresent: Boolean(ev instanceof Map && ev.get("audio_present")),
        });
        return {
          verdict: "green_exact_video_verified",
          exactFileMatch: true,
          evidenceScope: "full_mp4_bytes",
          evidenceSource: record.evidenceSource,
          networkUsed: record.networkUsed,
          verificationDomain: record.verificationDomain || null,
          creator: compWindow ? null : record.creator,
          lookupIdHex: record.lookupIdHex,
          servedFrom: record.servedFrom,
          servedFromMirror: record.servedFromMirror,
          source,
          deviceTrust: record.deviceTrust,
          transparency: record.transparency,
          timeline: {
            sourceDurationSec: signedDurationSec,
            candidateDurationSec: signedDurationSec,
            matchedCount: refSegments.length,
            alteredSeconds: [],
            alteredRanges: "",
            segments: buildExactVideoSegments(refSegments),
          },
          findings: {
            mediaKind: "video",
            integrity: "exact",
            audioIntegrity: audioClass.status,
            audioIntegrityDetail: audioClass.detail,
            attribution: compWindow ? "unconfirmed_association" : classifyCandidateAssociation("green_exact_video_verified"),
            physicalEvidence,
            deviceTrust: record.deviceTrust.status,
            transparency: record.transparencyStatus,
            timestamp: record.timestampStatus,
          },
        };
      }
    }

    // Derivative findings based on caller-supplied frames retain `sampled_frames_only` scope!
    const tl = alignAndEvaluateVideoTimeline(candidateDescs, refSegments, candidateAnchorsSec);
    const mapped = mapVideoTimelineVerdict(tl);
    const effectiveAttr = compWindow ? "unconfirmed_association" : mapped.attribution;

    return {
      verdict: mapped.verdict,
      exactFileMatch: false,
      evidenceScope: "sampled_frames_only",
      evidenceSource: record.evidenceSource,
      networkUsed: record.networkUsed,
      verificationDomain: record.verificationDomain || null,
      creator: effectiveAttr === "verified" ? record.creator : null,
      lookupIdHex: record.lookupIdHex,
      servedFrom: record.servedFrom,
      servedFromMirror: record.servedFromMirror,
      source,
      deviceTrust: record.deviceTrust,
      transparency: record.transparency,
      timeline: {
        ...tl,
        sourceDurationSec: signedDurationSec,
        alteredRanges: formatAlteredRanges(tl.alteredSeconds || []),
      },
      findings: {
        mediaKind: "video",
        integrity: mapped.integrity,
        audioIntegrity: "unverified",
        attribution: effectiveAttr,
        physicalEvidence,
        deviceTrust: record.deviceTrust.status,
        transparency: record.transparencyStatus,
        timestamp: record.timestampStatus,
      },
    };
  }

  /**
   * Primary Browser Video Verification API (`verifyVideoFile`):
   * Enforces size bounds & cancellation BEFORE allocation, uses exact-file fast path when
   * `shareLink` matches signed SHA-256 (zero frame decoding!), decodes WITH watermark recovery
   * for independent link-vs-watermark conflict detection, and runs H18.7 signed-anchor refinement!
   */
  async verifyVideoFile(
    fileOrBlob,
    { shareLink = null, portableBundle = null, networkPolicy = null, onProgress = null, signal = null } = {}
  ) {
    if (typeof document === "undefined") {
      throw new Error("verifyVideoFile() requires a browser DOM/video decoder; in Node.js use verifyVideoAnchors() with decoded frames.");
    }
    if (!(fileOrBlob instanceof Blob)) {
      throw new TypeError("Expected a File or Blob");
    }
    if (fileOrBlob.size <= 0 || fileOrBlob.size > MAX_VIDEO_BYTES) {
      throw new RangeError(`Unsupported video file size (${fileOrBlob.size} bytes; max ${MAX_VIDEO_BYTES})`);
    }
    signal?.throwIfAborted?.();

    const fileBytes = new Uint8Array(await fileOrBlob.arrayBuffer());
    signal?.throwIfAborted?.();
    const fileSha = await sha256(fileBytes);
    signal?.throwIfAborted?.();

    let preloadedLink = null;
    let record = null;
    let refSegments = null;

    // Fast path when shareLink is provided: validate link + resolve record + check exact SHA-256
    // BEFORE decoding a single video frame!
    if (shareLink) {
      preloadedLink = await parseShareLink(shareLink);
      record = await this.resolveEvidence({
        secretBytes: preloadedLink.secretBytes,
        portableBundle,
        networkPolicy,
        signal,
      });
      if (!record.found) {
        return {
          verdict: record.reason === "account_deleted" ? "account_deleted" : "gray_no_record",
          exactFileMatch: false,
          evidenceScope: "full_mp4_bytes",
          evidenceSource: "primary",
          networkUsed: true,
          creator: null,
          lookupIdHex: record.lookupIdHex,
          ...(record.reason ? { reason: record.reason } : {}),
          source: "link",
          findings: {
            mediaKind: "video",
            integrity: "no_record",
            attribution: "unverified",
            physicalEvidence: "unavailable",
            deviceTrust: "unknown",
            transparency: "unavailable",
            timestamp: "not_submitted",
          },
        };
      }
      assertVideoReceipt(record.receipt);
      refSegments = await verifyVideoTimelineRoot(record.evidence);
      const expectedSha = record.evidence instanceof Map ? record.evidence.get("final_sha256") : null;
      if (expectedSha instanceof Uint8Array && bytesEqual(fileSha, expectedSha)) {
        const compWindow = Boolean(record.deviceTrust?.inCompromiseWindow);
        const signedDurationSec = Number(record.evidence.get("duration_ms")) / 1000.0;
        const audioClass = classifyAudioIntegrity({
          exactFileMatch: true,
          origAudioKnown: record.evidence instanceof Map && typeof record.evidence.get("audio_present") === "boolean",
          origAudioPresent: Boolean(record.evidence instanceof Map && record.evidence.get("audio_present")),
        });
        return {
          verdict: "green_exact_video_verified",
          exactFileMatch: true,
          evidenceScope: "full_mp4_bytes",
          evidenceSource: record.evidenceSource,
          networkUsed: record.networkUsed,
          verificationDomain: record.verificationDomain || null,
          fastPathSkippedDecode: true,
          creator: compWindow ? null : record.creator,
          lookupIdHex: record.lookupIdHex,
          servedFrom: record.servedFrom,
          servedFromMirror: record.servedFromMirror,
          source: "link",
          deviceTrust: record.deviceTrust,
          transparency: record.transparency,
          timeline: {
            sourceDurationSec: signedDurationSec,
            candidateDurationSec: signedDurationSec,
            matchedCount: refSegments.length,
            alteredSeconds: [],
            alteredRanges: "",
            segments: buildExactVideoSegments(refSegments),
          },
          findings: {
            mediaKind: "video",
            integrity: "exact",
            audioIntegrity: audioClass.status,
            audioIntegrityDetail: audioClass.detail,
            attribution: compWindow ? "unconfirmed_association" : classifyCandidateAssociation("green_exact_video_verified"),
            physicalEvidence: extractPhysicalEvidence(record.receipt, record.evidence),
            deviceTrust: record.deviceTrust.status,
            transparency: record.transparencyStatus,
            timestamp: record.timestampStatus,
          },
        };
      }
    }

    // Decode 1fps keyframes locally WITH watermark recovery ALWAYS enabled (H7/H24 conflict guard!)
    const analysis = await streamAnalyzeVideoFile(fileOrBlob, {
      needWatermark: true,
      onProgress,
      isCancelled: () => Boolean(signal?.aborted),
    });
    signal?.throwIfAborted?.();

    const wm = analysis.wmResult;
    let secretBytes = null;
    let source = "none";

    if (preloadedLink) {
      if (wm?.found && wm.payload && !bytesEqual(wm.payload, preloadedLink.secretBytes)) {
        return {
          verdict: "conflict_association",
          exactFileMatch: false,
          evidenceScope: "full_mp4_bytes",
          creator: null,
          reason: "Video watermark capability does not match the provided verification link",
          findings: {
            mediaKind: "video",
            integrity: "conflict",
            attribution: "conflict",
            physicalEvidence: "unavailable",
            deviceTrust: "unknown",
            transparency: "unavailable",
            timestamp: "not_submitted",
          },
        };
      }
      secretBytes = preloadedLink.secretBytes;
      source = wm?.found ? "watermark_and_link" : "link";
    } else if (wm?.found && wm.payload) {
      secretBytes = wm.payload;
      source = "watermark";
    }

    if (!secretBytes) {
      return {
        verdict: "gray_no_record",
        exactFileMatch: false,
        evidenceScope: "full_mp4_bytes",
        evidenceSource: portableBundle != null ? "portable_bundle" : "none",
        networkUsed: false,
        errorCode: portableBundle != null || networkPolicy === "offline" ? "E_CAPABILITY_REQUIRED" : undefined,
        creator: null,
        source,
        findings: {
          mediaKind: "video",
          integrity: "no_record",
          attribution: "unverified",
          physicalEvidence: "unavailable",
          deviceTrust: "unknown",
          transparency: "unavailable",
          timestamp: "not_submitted",
        },
      };
    }

    if (!record) {
      record = await this.resolveEvidence({ secretBytes, portableBundle, networkPolicy, signal });
      if (!record.found) {
        return {
          verdict: record.reason === "account_deleted" ? "account_deleted" : "gray_no_record",
          exactFileMatch: false,
          evidenceScope: "full_mp4_bytes",
          evidenceSource: "primary",
          networkUsed: true,
          creator: null,
          lookupIdHex: record.lookupIdHex,
          ...(record.reason ? { reason: record.reason } : {}),
          source,
          findings: {
            mediaKind: "video",
            integrity: "no_record",
            attribution: "unverified",
            physicalEvidence: "unavailable",
            deviceTrust: "unknown",
            transparency: "unavailable",
            timestamp: "not_submitted",
          },
        };
      }
      assertVideoReceipt(record.receipt);
      refSegments = await verifyVideoTimelineRoot(record.evidence);
    }

    const ev = record.evidence;
    const physicalEvidence = extractPhysicalEvidence(record.receipt, ev);
    const signedDurationSec = Number(ev.get("duration_ms")) / 1000.0;
    const compWindow = Boolean(record.deviceTrust?.inCompromiseWindow);

    // Exact SHA-256 check for watermark-discovered untouched MP4s
    const expectedSha = ev instanceof Map ? ev.get("final_sha256") : null;
    if (expectedSha instanceof Uint8Array && bytesEqual(fileSha, expectedSha)) {
      const audioClass = classifyAudioIntegrity({
        exactFileMatch: true,
        origAudioKnown: ev instanceof Map && typeof ev.get("audio_present") === "boolean",
        origAudioPresent: Boolean(ev instanceof Map && ev.get("audio_present")),
      });
      return {
        verdict: "green_exact_video_verified",
        exactFileMatch: true,
        evidenceScope: "full_mp4_bytes",
        evidenceSource: record.evidenceSource,
        networkUsed: record.networkUsed,
        verificationDomain: record.verificationDomain || null,
        creator: compWindow ? null : record.creator,
        lookupIdHex: record.lookupIdHex,
        servedFrom: record.servedFrom,
        servedFromMirror: record.servedFromMirror,
        source,
        deviceTrust: record.deviceTrust,
        transparency: record.transparency,
        timeline: {
          sourceDurationSec: signedDurationSec,
          candidateDurationSec: analysis.durationSec,
          matchedCount: refSegments.length,
          alteredSeconds: [],
          alteredRanges: "",
          segments: buildExactVideoSegments(refSegments),
        },
        findings: {
          mediaKind: "video",
          integrity: "exact",
          audioIntegrity: audioClass.status,
          audioIntegrityDetail: audioClass.detail,
          attribution: compWindow ? "unconfirmed_association" : classifyCandidateAssociation("green_exact_video_verified"),
          physicalEvidence,
          deviceTrust: record.deviceTrust.status,
          transparency: record.transparencyStatus,
          timestamp: record.timestampStatus,
        },
      };
    }

    // Two-stage coarse alignment + H18.7 signed-anchor coherent global fractional refinement!
    const coarseEval = alignAndEvaluateVideoTimeline(
      analysis.descriptors,
      refSegments,
      analysis.anchorsSec,
      analysis.frameDiagnostics
    );
    const tl = await refineVideoAlignmentWithSignedAnchors({
      fileOrBlob,
      coarseEval,
      refSegments,
      onProgress,
      isCancelled: () => Boolean(signal?.aborted),
    });
    signal?.throwIfAborted?.();

    const mapped = mapVideoTimelineVerdict(tl);
    const effectiveAttr = compWindow ? "unconfirmed_association" : mapped.attribution;
    return {
      verdict: mapped.verdict,
      exactFileMatch: false,
      evidenceScope: "full_mp4_bytes",
      evidenceSource: record.evidenceSource,
      networkUsed: record.networkUsed,
      verificationDomain: record.verificationDomain || null,
      creator: effectiveAttr === "verified" ? record.creator : null,
      lookupIdHex: record.lookupIdHex,
      servedFrom: record.servedFrom,
      servedFromMirror: record.servedFromMirror,
      source,
      deviceTrust: record.deviceTrust,
      transparency: record.transparency,
      timeline: {
        ...tl,
        sourceDurationSec: signedDurationSec,
        alteredRanges: formatAlteredRanges(tl.alteredSeconds || []),
      },
      findings: {
        mediaKind: "video",
        integrity: mapped.integrity,
        audioIntegrity: "unverified",
        attribution: effectiveAttr,
        physicalEvidence,
        deviceTrust: record.deviceTrust.status,
        transparency: record.transparencyStatus,
        timestamp: record.timestampStatus,
      },
    };
  }

  /**
   * Verify a single self-contained JPEG or MP4 containing an embedded ProofCam Passport ("ProofCam Inside")
   * completely offline (zero network calls). Works in both Node.js and Browsers!
   * Note: extracting an embedded Passport alone establishes NO authenticity or attribution until
   * pinned-root signature + registered-media digest verification succeeds inside this method.
   */
  async verifyEmbeddedMediaBytes({
    mediaBytes,
    preExtracted = null,
    rgba = null,
    width = 0,
    height = 0,
    capabilitySecret = null,
    link = null,
    signal = null,
  }) {
    signal?.throwIfAborted?.();
    let extracted = preExtracted;
    if (!extracted) {
      const raw = mediaBytes instanceof Uint8Array ? mediaBytes : new Uint8Array(mediaBytes);
      try {
        extracted = await extractEmbeddedPassport(raw);
      } catch (err) {
        if (err instanceof EmbeddedPassportError) {
          return {
            verdict: err.code === "unsupported_proof_version" ? "unsupported_proof_version" : "malformed_embedded_passport",
            integrity: "unverified",
            integrityScope: "registered_media_bytes",
            evidenceSource: "embedded_passport",
            outerFileExact: false,
            exactFileMatch: false,
            networkUsed: false,
            creator: null,
            errorCode: err.code,
            errorMessage: err.message,
          };
        }
        throw err;
      }
    }

    if (!extracted.hasEmbeddedPassport || !extracted.passportJsonBytes) {
      return {
        verdict: "no_embedded_passport",
        integrity: "unverified",
        integrityScope: "outer_file_bytes",
        evidenceSource: "none",
        outerFileExact: false,
        exactFileMatch: false,
        networkUsed: false,
        creator: null,
      };
    }

    let secretBytes = null;
    if (capabilitySecret instanceof Uint8Array && capabilitySecret.length === 16) {
      secretBytes = capabilitySecret;
    } else if (link) {
      const parsed = await parseShareLink(link);
      secretBytes = parsed.secretBytes;
    } else if (rgba && width > 0 && height > 0) {
      const wm = decodeTileWatermarkV2(rgba, width, height);
      if (wm.found && wm.payload?.length === 16) secretBytes = wm.payload;
    }
    if (!secretBytes) {
      return {
        verdict: "capability_required",
        integrity: "unverified",
        integrityScope: "registered_media_bytes",
        evidenceSource: "embedded_passport",
        outerFileExact: false,
        exactFileMatch: false,
        networkUsed: false,
        creator: null,
      };
    }

    const unpacked = await decodePortableBundle(extracted.passportJsonBytes, {
      secretBytes,
      expectedPurpose: "portable",
    });
    const verified = await verifyAnchoredBundle({
      receiptCose: unpacked.receiptCose,
      acceptanceCose: unpacked.acceptanceCose,
      creatorBindingCose: unpacked.creatorBindingCose,
      secretBytes,
      trustRegistry: this.trustRegistry,
      policy: this.policy,
      historicalRegistry: this.historicalRegistry,
      historicalPolicy: this.historicalPolicy,
    });
    if (!this.policy?.allowDevelopmentRoots && verified.verifiedCreator?.isTestFixture) {
      throw new Error("Development/test-fixture root rejected by SDK policy");
    }
    const vDomain = verified.verificationDomain || null;
    const expectedLogId = vDomain?.logId ?? this.policy?.expectedLogId ?? null;
    const profile = assertMediaProfile(verified.receipt, { expectedKind: extracted.mediaKind });
    if (profile.mediaKind === "video") {
      await verifyVideoTimelineRoot(verified.evidence);
    }
    const regSha = await sha256(extracted.registeredMediaBytes);
    const refSha = verified.evidence.get("final_sha256");
    let transparency = null;
    if (Array.isArray(unpacked.transparencyAttachments) && unpacked.transparencyAttachments.length > 0) {
      transparency = await verifyPortableEvidenceSet({
        attachments: unpacked.transparencyAttachments,
        receiptCose: unpacked.receiptCose,
        trustRegistry: this.trustRegistry,
        historicalRegistry: this.historicalRegistry,
        historicalPolicy: this.historicalPolicy,
        trustedWitnessRegistry: this.trustedWitnessRegistry,
        expectedDomain: vDomain,
        expectedLogId,
        policy: this.policy,
      });
    }
    const deviceTrust = classifyDeviceTrustPolicy({
      evidenceSource: "portable_bundle",
      acceptance: verified.acceptance,
      creatorBinding: verified.binding,
      apiDeviceStatus: null,
    });
    const physicalEvidence = classifyPhysicalEvidencePolicy(verified.receipt, verified.evidence);
    const timestamp = classifyTimestampEvidence(transparency);

    if (refSha instanceof Uint8Array && bytesEqual(regSha, refSha)) {
      const audioIntegrity =
        profile.mediaKind === "video"
          ? classifyAudioIntegrity({
              exactFileMatch: true,
              origAudioKnown: verified.evidence.has("audio_present"),
              origAudioPresent: Boolean(verified.evidence.get("audio_present")),
            })
          : null;
      return {
        verdict: "green_embedded_original_verified",
        integrity: "exact_original_media",
        integrityScope: "registered_media_bytes",
        evidenceSource: "embedded_passport",
        outerFileExact: false,
        exactFileMatch: true,
        networkUsed: false,
        verificationDomain: vDomain,
        creator: verified.verifiedCreator,
        lookupIdHex: bytesToHex(unpacked.lookupId),
        registeredMediaSha256Hex: bytesToHex(regSha),
        registeredMediaBytes: extracted.registeredMediaBytes,
        deviceTrust,
        transparency,
        findings: {
          mediaKind: profile.mediaKind,
          integrity: "exact_original_media",
          audioIntegrity: audioIntegrity ? audioIntegrity.status : undefined,
          audioIntegrityDetail: audioIntegrity ? audioIntegrity.detail : undefined,
          attribution: "verified",
          physicalEvidence,
          deviceTrust: deviceTrust.status,
          transparency: transparency ? "verified" : "unavailable",
          timestamp: timestamp.status,
        },
      };
    }

    return {
      verdict: "amber_visual_differences",
      integrity: "visual_differences",
      integrityScope: "registered_media_bytes",
      evidenceSource: "embedded_passport",
      outerFileExact: false,
      exactFileMatch: false,
      networkUsed: false,
      creator: null,
      lookupIdHex: bytesToHex(unpacked.lookupId),
      findings: {
        mediaKind: profile.mediaKind,
        integrity: "visual_differences",
        attribution: "withheld",
        physicalEvidence: null,
        deviceTrust: deviceTrust.status,
        transparency: transparency ? "verified" : "unavailable",
        timestamp: timestamp.status,
      },
    };
  }

  /**
   * High-level browser/File verification entry point supporting single-file "ProofCam Inside"
   * embedded Passports automatically with zero uploads.
   */
  async verifyMediaFile(file, { networkPolicy = "offline", link = null, onProgress = null, signal = null } = {}) {
    signal?.throwIfAborted?.();
    if (!file || typeof file.arrayBuffer !== "function" || typeof file.size !== "number") {
      throw new Error("verifyMediaFile requires a valid File or Blob");
    }
    if (file.size <= 0) {
      throw new Error("Media file is empty (0 bytes)");
    }
    const maxBytes = this.resourceLimits?.maxFileBytes ?? 256 * 1024 * 1024;
    if (file.size > maxBytes) {
      throw new Error(`Media file exceeds maximum allowed size (${file.size} > ${maxBytes} bytes)`);
    }
    const raw = new Uint8Array(await file.arrayBuffer());
    signal?.throwIfAborted?.();
    let extracted;
    try {
      extracted = await extractEmbeddedPassport(raw);
    } catch (err) {
      if (err instanceof EmbeddedPassportError && err.code === "unsupported_container_profile") {
        extracted = { hasEmbeddedPassport: false };
      } else {
        throw err;
      }
    }
    if (extracted.hasEmbeddedPassport) {
      if (extracted.mediaKind === "video") {
        let capSecret = null;
        if (!link) {
          const recoveredBlob = new Blob([extracted.registeredMediaBytes], { type: "video/mp4" });
          const analyzed = await streamAnalyzeVideoFile(recoveredBlob, {
            needWatermark: true,
            onProgress,
            isCancelled: () => Boolean(signal?.aborted),
          });
          if (analyzed.wmResult?.found && analyzed.wmResult.payload?.length === 16) {
            capSecret = analyzed.wmResult.payload;
          }
        }
        return this.verifyEmbeddedMediaBytes({
          mediaBytes: raw,
          preExtracted: extracted,
          capabilitySecret: capSecret,
          link,
          signal,
        });
      }
      let rgba = null;
      let width = 0;
      let height = 0;
      if (!link && typeof document !== "undefined" && typeof URL !== "undefined") {
        const blobUrl = URL.createObjectURL(new Blob([extracted.registeredMediaBytes], { type: "image/jpeg" }));
        const canvas = document.createElement("canvas");
        try {
          const img = new Image();
          await new Promise((res, rej) => {
            img.onload = res;
            img.onerror = () => rej(new Error("Could not decode recovered JPEG"));
            img.src = blobUrl;
          });
          const natW = img.naturalWidth;
          const natH = img.naturalHeight;
          if (natW < 32 || natH < 32 || natW > MAX_PHOTO_DIMENSION * 2 || natH > MAX_PHOTO_DIMENSION * 2 || natW * natH > MAX_PHOTO_PIXELS * 4) {
            throw new Error(`Recovered image dimensions (${natW}x${natH}) exceed safety bounds`);
          }
          width = natW;
          height = natH;
          const maxEdge = Math.max(width, height);
          if (maxEdge > MAX_PHOTO_DIMENSION) {
            const s = MAX_PHOTO_DIMENSION / maxEdge;
            width = Math.max(32, Math.round(width * s));
            height = Math.max(32, Math.round(height * s));
          }
          if (width * height > MAX_PHOTO_PIXELS) {
            const s = Math.sqrt(MAX_PHOTO_PIXELS / (width * height));
            width = Math.max(32, Math.round(width * s));
            height = Math.max(32, Math.round(height * s));
          }
          canvas.width = width;
          canvas.height = height;
          const ctx = canvas.getContext("2d", { willReadFrequently: true });
          if (!ctx) throw new Error("Could not allocate canvas decoding context");
          ctx.drawImage(img, 0, 0, width, height);
          rgba = ctx.getImageData(0, 0, width, height).data;
        } finally {
          canvas.width = 0;
          canvas.height = 0;
          URL.revokeObjectURL(blobUrl);
        }
      }
      return this.verifyEmbeddedMediaBytes({
        mediaBytes: raw,
        preExtracted: extracted,
        rgba,
        width,
        height,
        link,
        signal,
      });
    }
    if (networkPolicy === "offline") {
      return {
        verdict: "no_embedded_passport",
        integrity: "unverified",
        integrityScope: "outer_file_bytes",
        evidenceSource: "none",
        outerFileExact: false,
        exactFileMatch: false,
        networkUsed: false,
        creator: null,
      };
    }
    if (isVideoFile(file)) {
      return this.verifyVideoFile(file, { shareLink: link, networkPolicy, onProgress, signal });
    }
    throw new Error("Online photo verification requires decoded RGBA via verifyPhotoPixels()");
  }

  async fetchPublicCreatorProfile(handle, { signal = null } = {}) {
    const clean = String(handle || "").replace(/^@+/, "").trim();
    if (!clean) throw new Error("Creator handle is required");
    const comp = createCompositeAbort(signal, this.timeoutMs);
    try {
      const res = await this.fetchImpl(
        `${this.primaryEndpoint.baseUrl}/api/creators/public/${encodeURIComponent(clean)}`,
        {
          method: "GET",
          credentials: "omit",
          redirect: "error",
          headers: { Accept: "application/json" },
          signal: comp.signal,
        }
      );
      if (res.status === 404) return null;
      if (!res.ok) throw new Error(`HTTP ${res.status} fetching public profile`);
      return readBoundedJson(res);
    } finally {
      comp.cleanup();
    }
  }
}
