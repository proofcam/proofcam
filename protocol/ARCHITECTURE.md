# ProofCam L1 / L2 Protocol Architecture

ProofCam is an open-source **Layer 1 (L1) media provenance and verification protocol** designed to serve as an independent, zero-media source of truth for **Layer 2 (L2) applications** (cameras, newsrooms, marketplaces, social clients, creator tools, and browser/mobile verifiers).

Our own **ProofCam Camera** iOS app (`ios/ProofCamApp`) is the first L2 reference client built on top of ProofCam L1.

---

## 1. Layer Separation

```text
+-------------------------------------------------------------------------+
|  LAYER 2 — Applications & Ecosystem                                     |
|  ProofCam Camera (iOS), third-party cameras, newsroom tools,            |
|  marketplaces, browser/mobile fan verifiers, creator portals            |
+-------------------------------------------------------------------------+
                                    |
        Canonical CBOR / COSE_Sign1 / HKDF-SHA256 / RFC 6962 / OTS
                                    v
+-------------------------------------------------------------------------+
|  LAYER 1 — Open Provenance & Verification Core                          |
|  - ReceiptV1, AcceptanceV1, CreatorBindingV1, CheckpointV1              |
|  - Capability-encrypted descriptors (AES-256-GCM; server blind)         |
|  - RFC 6962 append-only Merkle transparency log                         |
|  - OpenTimestamps (OTS) Bitcoin anchoring                               |
|  - Zero-upload local verification SDKs (`ProofCamCore`, `verifier/`)    |
+-------------------------------------------------------------------------+
                                    |
          Signed Checkpoints + Consistency Proofs + 32B Leaf Hashes
                                    v
+-------------------------------------------------------------------------+
|  DECENTRALIZED WITNESS LAYER — Lightweight Community Nodes              |
|  Anyone can run a 1-click ProofCam Witness Node (`node/`)               |
|  - Verifies append-only consistency independently                       |
|  - Co-signs checkpoints (`WitnessCosignatureV1`)                        |
|  - Exchanges checkpoints with peers to detect split-view equivocation   |
|  - Stores ZERO photographs and ZERO creator metadata                    |
+-------------------------------------------------------------------------+
```

### What Belongs in L1 (Core Protocol)
- Deterministic Canonical CBOR (RFC 8949) and COSE_Sign1 (RFC 9052, ES256 / P-256) schemas (`protocol/receipt-v1.md`, `protocol/publishing-sets-v1.md`).
- Blind capability-derived lookup IDs (`lookup_id = HKDF(S, "proofcam-lookup-v1")[0..16]`) and AEAD-encrypted private evidence (`AES-256-GCM`).
- Two-identity hardware provenance model (Secure Enclave receipt signing key + platform attestation key such as Apple App Attest).
- Append-only RFC 6962 Merkle transparency log, signed `CheckpointV1` records, and OpenTimestamps Bitcoin anchoring.
- Strictly defined verification verdicts (`protocol/verification-policy-v1.md`) and pinned trust-root rules.
- Privacy-preserving Witness Node protocol (`protocol/witness-v1.md`).

### What Belongs in L2 (Applications)
- Capture UX, camera controls, non-destructive editing sliders, publishing-set presets, and export flows.
- Creator onboarding policies, handle registries, social link verification (DNS TXT, OAuth, editorial credentials), and account recovery UIs.
- Domain-specific workflows (e.g., investigative journalism, creator authenticity, marketplace proof-of-possession, insurance documentation).

---

## 2. Explicit Non-Goals

1. **No custom blockchain and no cryptocurrency token.** ProofCam anchors Merkle roots to Bitcoin via OpenTimestamps (free public calendars + optional self-funded anchoring) and achieves tamper-evidence through RFC 6962 transparency logs and independent witness co-signing.
2. **No centralized photo storage.** L1 servers and Witness Nodes NEVER store user photographs, thumbnails, or raw pixels. Fan verification always runs locally in the user's browser or app with zero image uploads.
3. **No public creator surveillance feed.** Public transparency log endpoints expose ONLY signed checkpoints, RFC 6962 consistency proofs, and anonymous 32-byte `receipt_cose_sha256` leaf commitments — never enumerable creator handles, device rosters, or publishing schedules.

---

## 3. Decentralized Node Tiers

ProofCam separates decentralization into three opt-in tiers so everyday users can harden the network without running heavy infrastructure or handling sensitive metadata:

| Tier | Who Runs It | What It Stores | Privacy Exposure | Resource Footprint |
| :--- | :--- | :--- | :--- | :--- |
| **Witness Node** (`node/proofcam_node.py`) | Anyone ("normie 1-click") | Signed `CheckpointV1`, RFC 6962 consistency proofs, anonymous 32-byte leaf hashes, peer `WitnessCosignatureV1` records | **Zero photos, zero creator handles, zero receipts** | ~32 MB per 1,000,000 photos; outbound-only HTTP |
| **Availability Mirror** (Planned H12+) | Community operators, newsrooms, NGOs | Opaque ciphertext/signed receipt blobs addressed strictly by `lookup_id` | Blind to private descriptors & visual hashes (requires secret `S`) | Read-only failover for `/v1/receipts/<lookup_id>` |
| **Creator / L2 Archive Node** (Planned H12+) | Creators, agencies, L2 app operators | Creator's own encrypted `.proofcam-backup` archives + local receipts | Self-sovereign; survives any single server disappearing | Controlled solely by the creator |

---

## 4. Reference Implementations in This Repository

- `protocol/` — Normative specifications, Python reference crypto (`crypto_ref.py`), publishing-set validator (`publishing_set.py`), and frozen cross-language golden test vectors (`test-vectors/`).
- `ios/ProofCamCore/` — Zero-dependency Swift library (CryptoKit + Canonical CBOR/COSE + TileWM v2.1 + offline acceptance/binding verification).
- `ios/ProofCamApp/` — First-party L2 iOS camera app.
- `backend/` — Reference L1 registration server, RFC 6962 SQLite Merkle log, App Attest verifier, creator lifecycle & recovery engine, and OpenTimestamps upgrade worker.
- `verifier/` — Zero-upload strict-CSP browser verifier (WebCrypto + Web Worker DSP + RFC 6962 inclusion/checkpoint verification).
- `node/` — Standalone lightweight ProofCam Witness Node with local normie web dashboard, independent consistency verification, witness co-signing, and peer split-view detection.
