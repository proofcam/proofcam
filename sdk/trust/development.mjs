/**
 * ProofCam Development / Golden-Fixture Trust Profile (`sdk/trust/development.mjs`).
 *
 * Explicit opt-in ONLY for local testing, benchmarks, and golden fixture verification.
 * NEVER use in production L2 applications!
 */
import { PINNED_SERVICE_KEYS } from "../../verifier/trust.js";

export const TRUST_PROFILE = Object.freeze({
  environment: "development",
  policy: Object.freeze({
    environment: "development",
    allowDevelopmentRoots: true,
    allowedAttestationEnvironments: null,
  }),
  pinnedKeys: PINNED_SERVICE_KEYS,
});
