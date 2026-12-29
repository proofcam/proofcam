/**
 * ProofCam Community Treasury Configuration (`verifier/open-source/treasury.js` — Milestone H80).
 *
 * SAFE BY DEFAULT:
 * - Both currencies start disabled (`enabled: false`, `address: null`) until the maintainer
 *   completes a verified receiving wallet rehearsal (e.g. Sparrow 2-of-3 native SegWit multisig)
 *   and publishes the verified receiving address through signed releases.
 * - NEVER commit seed phrases, private keys, wallet files, or extended public keys (xpub/zpub/Zpub) here.
 * - Only verified public receiving addresses may be placed in `address`.
 */

export const TREASURY = Object.freeze({
  bitcoin: Object.freeze({
    enabled: true,
    network: "mainnet",
    address: "bc1qjwjm7ytmdp88ckvm6x3ennay62mmqs200yk8hs",
  }),
  monero: Object.freeze({
    enabled: false,
    network: "mainnet",
    address: null,
  }),
});
