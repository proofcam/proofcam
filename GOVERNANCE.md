# ProofCam Governance & Long-Term Continuity

ProofCam is built as an open Layer 1 media provenance protocol and public utility. Its design goal is simple: **photos and videos signed today should remain independently verifiable decades from now, regardless of whether any single server or maintainer is still online.**

## Core Design Principles

1. **Free & Open Protocol:** Verification libraries, schemas, test vectors, offline verifiers, and witness/mirror node software stay open under Apache-2.0 / CC BY 4.0.
2. **Protocol Survives the Operator:** Embedded Passports, the offline verifier, Bitcoin OpenTimestamps anchoring, and independent community witness nodes guarantee that historical verification does not depend on `proofcam.me`.
3. **Zero-Upload Privacy:** Verification never uploads candidate photos or videos, and never transmits raw 128-bit capability secrets (`S`) over the network.
4. **Honest Signals Only:** Cryptographic signature integrity, physical 3D depth evidence, transparency inclusion, and live revocation status are reported as independent dimensions.

## Project Stewardship

- **Maintainers:** The `github.com/proofcam` organization enforces 2FA for all maintainers and maintains redundant organization-owner access for continuity.
- **Public CI Isolation:** Pull requests on public repositories run exclusively on GitHub-hosted public runners, never on private maintainer hardware.
- **Federated Future:** While `proofcam.me` operates the initial primary transparency log, the protocol is designed for independently operated witnesses, blind availability mirrors, and future federated capture authorities with their own declared trust roots.

## Community Treasury & Address-Change Policy

ProofCam is free to use and funded voluntarily. Any public cryptocurrency receiving address published on `https://proofcam.me/open-source/`:

1. Must be backed by a self-custodial wallet (target: 2-of-3 native SegWit Bitcoin multisig with independent key backups and documented recovery drills).
2. Must be published alongside signed GitHub releases so no single compromised web server can silently swap a receiving address.
3. Unlocks zero paid features, zero special badges, and zero verification privileges.
4. Never appears inside the iOS application.
