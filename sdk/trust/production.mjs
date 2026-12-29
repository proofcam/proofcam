/**
 * ProofCam Production Trust Profile (`sdk/trust/production.mjs`).
 *
 * Fails CLOSED by default: rejects development/fixture roots and requires
 * explicitly provisioned production service root keys.
 */
export const TRUST_PROFILE = Object.freeze({
  environment: "production",
  policy: Object.freeze({
    environment: "production",
    allowDevelopmentRoots: false,
    allowedAttestationEnvironments: Object.freeze(["production"]),
  }),
  // Intentionally empty until ProofCam Production Root Key #1 is provisioned.
  // Production callers fail closed unless configured with provisioned roots.
  pinnedKeys: Object.freeze({}),
});
