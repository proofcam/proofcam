# ProofCam (Open Layer 1)

**Open-source, zero-upload cryptographic media provenance for photos and video.**

Verify signed captures locally, carry proofs offline with embedded ProofCam Passports, build L2 verification into your own apps, or run an independent witness node.

[Live Verifier](https://proofcam.me/) · [Open Source & Community](https://proofcam.me/open-source/) · [Interactive Demo](https://proofcam.me/demo/) · [Offline App](https://proofcam.me/offline/) · [Developers](https://proofcam.me/developers/) · [SDK](sdk/README.md) · [Run a Node](node/README.md) · [Protocol](protocol/ARCHITECTURE.md)

---

## Licensing

- **Software, SDKs, Verifier, Backend, Witness/Mirror Nodes & `ProofCamCore`:** [Apache License 2.0](LICENSE)
- **Protocol Specifications (`protocol/*.md`):** [CC BY 4.0](LICENSES/CC-BY-4.0.txt)
- **Trademarks & Brand Assets:** Reserved under [TRADEMARK.md](TRADEMARK.md)
- **Note:** The native consumer iOS UI shell (`ProofCamApp`) and promotional campaign films are maintained separately while all trust-critical verification, protocol, and node layers are open in this repository. See [NOTICE](NOTICE).

---

## Core Architecture & Privacy Guarantees

1. **Zero-Upload Verification:** Photo and video bytes **never** leave the verifier's browser or device. Decoding, TileWM v2.1 watermark recovery, COSE_Sign1 (ES256) signature verification, visual descriptor matching, and video timeline alignment run 100% locally.
2. **Blind Capability Privacy:** Each capture carries a random 128-bit capability secret `S` embedded in its invisible TileWM v2.1 watermark (or `#s=` URL fragment). The secret `S` **never crosses the network** — clients locally derive `lookup_id = HKDF-SHA256(S, "proofcam-lookup-v1")` and decrypt `PrivateEvidenceV1` locally via AES-256-GCM.
3. **Offline Embedded Passports:** Exported JPEGs and MP4s can embed self-contained ProofCam Passports (`protocol/embedded-passport-v1.md`) so recipients can verify captures completely offline with zero network requests.
4. **Independent Structured Findings (`verifier/verification_policy.js`):** Media integrity, audio integrity, attribution, physical 3D depth evidence, live vs. historical device status, RFC 6962 transparency inclusion, and OpenTimestamps Bitcoin proof availability are reported independently — never collapsed into a single misleading badge.
5. **Decentralized Verification & Outage Survival (`node/`):** Anyone can run a zero-photo **Witness Node** (auditing signed checkpoints, RFC 6962 consistency proofs, and peer split-view detection) or an opt-in **Blind Availability Mirror** preserving cryptographically verified records during primary outages.

---

## Repository Map

| Directory | Description |
|---|---|
| `protocol/` | Open CBOR, COSE_Sign1, HKDF, TileWM v2.1, Video V1, Embedded Passport V1, and Publishing Set specifications, reference implementations & deterministic test vectors |
| `sdk/` | **ProofCam L1 JavaScript SDK** (`sdk/js/proofcam-sdk.mjs`), fail-closed trust profiles (`sdk/trust/`), CLI verifier (`sdk/examples/verify-cli.mjs`), and standalone L2 browser reference app (`sdk/examples/l2-demo-app/`) |
| `verifier/` | Zero-upload browser verifier, Offline Verifier PWA (`/offline/`), Interactive Demo (`/demo/`), Developer Sandbox (`/developers/`), Open-Source Community page (`/open-source/`), and pure policy engine (`verifier/verification_policy.js`) |
| `backend/` | Reference registration API, SQLite append-only transparency log, RFC 6962 Merkle checkpointing, OpenTimestamps worker, Apple App Attest validator, and social/DNS verification adapters |
| `node/` | **60-Second ProofCam Node**: Witness Node (`proofcam_node.py`), Blind Availability Mirror (`proofcam_mirror.py`), Observatory loopback UI, versioned trust manifests, Docker setup, and `./node/quickstart.sh` |
| `ios/ProofCamCore/` | Open-source Swift verification & protocol package (`Package.swift`, `Sources/`, `Tests/`) |
| `tools/verify_bundle.py` | Reference Python CLI bundle verifier |

---

## Quickstarts

### 1. Verify Media in JavaScript (`sdk/`)

```js
import { ProofCamL1Client } from "./sdk/js/proofcam-sdk.mjs";

const client = new ProofCamL1Client({
  environment: "production",            // fails closed until trustRegistry is provisioned
  baseUrl: "https://proofcam.me",
  mirrors: ["http://127.0.0.1:7445"],   // optional Blind Availability Mirror failover
  trustRegistry: PROVISIONED_ROOT_KEYS,
});

const photoResult = await client.verifyPhotoPixels({ rgba, width, height, fileBytes });
const videoResult = await client.verifyVideoFile(mp4File);
```

See [sdk/README.md](sdk/README.md) and `sdk/examples/l2-demo-app/`.

### 2. Run a Witness Node in 60 Seconds (`node/`)

```bash
# Interactive launcher (defaults to zero-photo Witness on http://127.0.0.1:7440)
./node/quickstart.sh

# Isolated non-root Docker deployment
docker compose -f node/docker-compose.yml up -d --build
```

See [node/README.md](node/README.md).

### 3. Run the Test Suites Locally

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt

# Node.js 20+ L1 SDK, policy parity, Passport interop & treasury checks
node sdk/test_policy_parity.mjs
node sdk/test_sdk.mjs
node protocol/test_portable_bundle.mjs
node protocol/test_passport_v1_interop.mjs
node protocol/test_embedded_passport_v1.mjs
node verifier/test_h80_open_source_treasury.mjs

# Python protocol, backend, Merkle/OTS, App Attest & Witness/Mirror tests
.venv/bin/python protocol/test_publishing_set.py
.venv/bin/python protocol/test_embedded_passport_v1.py
.venv/bin/python backend/test_merkle_ots.py
.venv/bin/python backend/test_app_attest.py
.venv/bin/python backend/test_ots_worker.py
.venv/bin/python backend/test_backend_e2e.py
.venv/bin/python node/test_witness_node.py
.venv/bin/python node/test_mirror_node.py
```

---

## Security & Community

- **Security disclosures:** See [SECURITY.md](SECURITY.md) (please report vulnerabilities privately via GitHub Security Advisories).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) and [GOVERNANCE.md](GOVERNANCE.md).
- **Community & voluntary support:** [proofcam.me/open-source/](https://proofcam.me/open-source/) — ProofCam is free to use with no paywalls, ads, or tracking.
