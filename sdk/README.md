# ProofCam Open-Source L1 Verification SDK

ProofCam is designed as an open-source **Layer-1 cryptographic media provenance protocol**. Third-party apps, social clients, marketplaces, creator platforms, and journalism tools ("L2 apps") can verify ProofCam photographs and creator profiles locally with **zero image uploads** and **zero central trust lock-in**.

## Architectural Guarantees

1. **Zero-Upload Verification:** Photo bytes never leave the user's device or your verifier process.
2. **Blind Capability Privacy:** The 128-bit capability secret `S` embedded in TileWM v2.1 or `#s=` link fragments is **never** sent over the network. Clients derive `lookup_id = HKDF-SHA256(S, "proofcam-lookup-v1")` locally and decrypt `PrivateEvidenceV1` locally via AES-256-GCM.
3. **Fail-Closed Trust Profiles (`sdk/trust/`):**
   - `environment: "production"` (default) — rejects development/fixture roots and requires explicitly provisioned production root keys.
   - `environment: "staging"` — rejects development fixture roots; pairs with operator-provisioned staging roots.
   - `environment: "development"` — explicit opt-in ONLY for local CI & golden fixture tests.
4. **Independent Structured Findings:** Every verification returns separate fields (`mediaKind`, `integrity`, `attribution`, `physicalEvidence`, `deviceTrust`, `transparency`, `timestamp`) so L2 apps never have to guess from a single color label.
5. **Decentralized Mirror Failover:** Pass community-operated ProofCam Blind Mirrors (`node/proofcam_mirror.py`, serving `/v1/receipts/<id>`) in `mirrors` for automatic outage failover with explicit `deviceTrust: "historical_only"` disclosure.

## Quickstart (JavaScript / Node 20+ / Browser ESM)

```js
import { ProofCamL1Client } from "./js/proofcam-sdk.mjs";

const client = new ProofCamL1Client({
  environment: "production",
  baseUrl: "https://proofcam.me",
  mirrors: ["https://mirror.example.org"], // optional blind mirror failover (/v1/receipts/)
  trustRegistry: MY_PINNED_ROOT_KEYS,      // provisioned public service root keys
});

// 1. Verify a share link (enforces HTTPS + path/secret HKDF binding locally)
const record = await client.verifyShareLink("https://proofcam.me/r/<lookupId>#s=<secret>");
console.log(record.creator.handle, record.deviceTrust.status, record.transparencyStatus);

// 2. Verify decoded photo pixels locally (ZERO image uploads!)
const result = await client.verifyPhotoPixels({
  rgba,      // Uint8ClampedArray / Uint8Array (width * height * 4)
  width,
  height,
  fileBytes, // optional raw JPEG Uint8Array for exact SHA-256 verification
});
console.log(result.verdict, result.findings);

// 3. Verify a video file locally in the browser (ZERO video uploads!)
const videoResult = await client.verifyVideoFile(mp4File);
console.log(videoResult.verdict, videoResult.timeline, videoResult.findings);

// 4. Verify a single-file "ProofCam Inside" photo or video (embedded Passport — ZERO network calls!)
const embeddedResult = await client.verifyMediaFile(embeddedFileOrBytes);
console.log(
  embeddedResult.verdict,          // "green_embedded_original_verified"
  embeddedResult.evidenceSource,   // "embedded_passport"
  embeddedResult.networkUsed,      // false
  embeddedResult.findings
);

// 5. Verify 100% OFFLINE with a separate ProofCam Passport (.proofcam.json — ZERO network calls!)
const offlineResult = await client.verifyPhotoPixels({
  rgba,
  width,
  height,
  fileBytes,
  portableBundle: passportJsonString,
  networkPolicy: "offline",
});
console.log(offlineResult.verdict, offlineResult.networkUsed, offlineResult.evidenceSource);
```

> **Note on Trust Provisioning:** `environment: "production"` ships with an empty default trust registry so unprovisioned deployments fail closed. Pass your independently provisioned public service root keys in `trustRegistry`, or use `environment: "development"` strictly for local fixture testing.

## Runnable CLI Example

```bash
# Against a local ProofCam fixture server (e.g. .venv/bin/python verifier/server.py --port 7359):
node sdk/examples/verify-cli.mjs \
  --env development \
  --base-url http://127.0.0.1:7359 \
  --photo protocol/test-vectors/tilewm-v2.1/private-exact/export.jpg
```

## Standalone Browser L2 Reference App (`sdk/examples/l2-demo-app/`)

A complete zero-upload browser L2 app built purely on `ProofCamL1Client` supporting photos, videos, blind mirror failover, `AbortController` cancellation, drag-and-drop, clipboard paste, and strict CSP (no `'unsafe-inline'`):

```bash
# Run the full real-Chromium E2E verification (exact Green + IG Blue + Blind Mirror failover):
node sdk/examples/l2-demo-app/test_l2_app_cdp.mjs
```

## Run the Adversarial SDK Release-Gate Suites

```bash
node sdk/test_sdk.mjs
.venv/bin/python sdk/test_video_browser_cdp.py
node sdk/examples/l2-demo-app/test_l2_app_cdp.mjs
```
