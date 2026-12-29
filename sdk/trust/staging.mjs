/**
 * ProofCam Staging Trust Profile (`sdk/trust/staging.mjs`).
 *
 * Rejects development fixture roots; accepts staging Apple App Attest environments
 * when paired with an operator-provisioned staging trust registry.
 */
export const TRUST_PROFILE = Object.freeze({
  environment: "staging",
  policy: Object.freeze({
    environment: "staging",
    allowDevelopmentRoots: false,
    allowedAttestationEnvironments: Object.freeze(["development", "production"]),
  }),
  pinnedKeys: Object.freeze({}),
});
