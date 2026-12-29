/**
 * ProofCam Independent Verifier Trust Root Registry (`verifier/trust.js`).
 *
 * Security invariant (P0): The verifier NEVER accepts a service public key, device public key,
 * or creator attribution directly from an untrusted API response. All trust chains MUST anchor
 * cryptographically to a pinned ProofCam service signing key listed in this registry.
 */

import { hexToBytes } from "./cbor_cose.js";

export const DEPLOYMENT_POLICY = Object.freeze({
  environment: "development",
  trustDomain: "development",
  expectedLogId: null, // local dev/CI fixtures may use custom test log IDs; production/staging configs pin expectedLogId!
  allowDevelopmentRoots: true,
  allowedAttestationEnvironments: null, // null = allow any attested env in local dev/CI
});

export const PINNED_SERVICE_KEYS = Object.freeze({
  // Development / Golden Test Fixture Root (explicitly marked isTestRoot: true)
  "55555555666677778888999999999999": Object.freeze({
    kidHex: "55555555666677778888999999999999",
    label: "ProofCam Dev/Fixture Root Key #1",
    isTestRoot: true,
    status: "active",
    trustDomain: "development",
    pubkeySec1: hexToBytes(
      "04e45054eb5b1abd976650f7f395bf51d0d8dd193e0174e7a14a1c8c127fbdf2dbaefe3293b0445f3f92bf8e108202e009415c899499620c71b7f6df9021132c9c"
    ),
  }),
});

/**
 * Separate read-only Historical Beta verification domain (empty in dev/staging; populated in
 * production deployments so preserved beta captures remain verifiable with an honest archival
 * disclosure while NEVER participating in production enrollment or registration!).
 */
export const HISTORICAL_BETA_POLICY = null;
export const HISTORICAL_BETA_KEYS = Object.freeze({});

export function resolveTrustedServiceKey(kidHex, registry = PINNED_SERVICE_KEYS, { allowedStatuses = ["active", "retired"] } = {}) {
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
 * Resolves a signing key ID strictly into ONE authoritative verification domain (`production`,
 * `staging`, `development`, or read-only `historical_beta`). Never allows a historical beta
 * root to masquerade as an active production root!
 */
export function resolveVerificationDomain(
  kidHex,
  {
    activeRegistry = PINNED_SERVICE_KEYS,
    activePolicy = DEPLOYMENT_POLICY,
    historicalRegistry = HISTORICAL_BETA_KEYS,
    historicalPolicy = HISTORICAL_BETA_POLICY,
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
