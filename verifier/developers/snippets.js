/**
 * Single authoritative source for H33 Developer Portal quickstart snippets (`verifier/developers/snippets.js`).
 * Imported by BOTH `/developers/developers.js` AND `verifier/test_h33_developers_cdp.mjs` so displayed
 * examples and tested examples never drift.
 */

export const DEVELOPER_SNIPPETS = Object.freeze({
  photo: Object.freeze({
    id: "photo",
    tabLabel: "Photo",
    runtimeBadge: "BROWSER · NODE.JS",
    title: "Verify a photograph locally",
    summary: "Decode pixels in your app and pass them to ProofCamL1Client. Photo bytes never leave the caller's device; include fileBytes to enable exact-file verification.",
    code: `import { ProofCamL1Client } from "./sdk/index.mjs";

const client = new ProofCamL1Client({
  environment: "production",
  baseUrl: "https://proofcam.me",
  trustRegistry: PROVISIONED_SERVICE_ROOTS,
});

const result = await client.verifyPhotoPixels({
  rgba, width, height, fileBytes,
});

console.log(result.verdict);
console.log(result.findings);`,
    setupNotes: [
      "Clone the repository and import directly from ./sdk/index.mjs (no npm registry package is published yet).",
      "rgba is a Uint8ClampedArray/Uint8Array of RGBA pixels; fileBytes is the original encoded JPEG/PNG bytes required for Exact Green SHA-256 verification.",
      "Production defaults fail closed until you supply provisioned public service root keys in trustRegistry.",
    ],
  }),
  passport: Object.freeze({
    id: "passport",
    tabLabel: "Passport",
    runtimeBadge: "BROWSER · NODE.JS · OFFLINE",
    title: "Verify offline with a ProofCam Passport",
    summary: "Verify a saved photo and its portable .proofcam.json Passport with zero network requests.",
    callout: "A Passport contains signed evidence. You still need the corresponding media and its recoverable verification capability. Current device revocation status is unavailable offline.",
    code: `import { ProofCamL1Client } from "./sdk/index.mjs";

const client = new ProofCamL1Client({
  environment: "production",
  trustRegistry: PROVISIONED_SERVICE_ROOTS,
});

const result = await client.verifyPhotoPixels({
  rgba, width, height, fileBytes,
  portableBundle: passportJson,
  networkPolicy: "offline",
});

console.log(result.verdict, result.networkUsed);`,
    setupNotes: [
      "Pass the parsed or raw .proofcam.json object as portableBundle with networkPolicy: \"offline\".",
      "If the photo's invisible TileWM watermark was stripped, pass shareLink (https://proofcam.me/r/...#s=...) so the SDK resolves the capability locally.",
      "Offline verification checks historical signatures and transparency attachments; live device revocation requires online connectivity.",
    ],
  }),
  video: Object.freeze({
    id: "video",
    tabLabel: "Video",
    runtimeBadge: "BROWSER · NODE.JS",
    title: "Verify video timelines and frame alignment",
    summary: "Verify MP4/MOV/WebM videos in the browser from a File, or pass pre-decoded anchor frames in Node.js. Audio authenticity is covered only by byte-exact file match.",
    code: `import { ProofCamL1Client } from "./sdk/index.mjs";

const client = new ProofCamL1Client({
  environment: "production",
  baseUrl: "https://proofcam.me",
  trustRegistry: PROVISIONED_SERVICE_ROOTS,
});

const result = await client.verifyVideoFile(videoFile);
console.log(result.verdict);
console.log(result.timeline);
console.log(result.findings?.audioIntegrity);`,
    secondaryLabel: "NODE.JS (PRE-DECODED ANCHOR FRAMES · OFFLINE)",
    secondaryCode: `import { ProofCamL1Client } from "./sdk/index.mjs";

const client = new ProofCamL1Client({
  environment: "production",
  trustRegistry: PROVISIONED_SERVICE_ROOTS,
});

const result = await client.verifyVideoAnchors({
  frames,
  fileBytes,
  portableBundle: passportJson,
  networkPolicy: "offline",
});
console.log(result.verdict, result.timeline);`,
    setupNotes: [
      "Browser callers pass a standard File or Blob to verifyVideoFile(); frames decode locally in bounded memory.",
      "Node.js callers decode video frames externally (e.g. FFmpeg) and pass RGBA anchor frames to verifyVideoAnchors().",
      "Frame-only evidence without original MP4 fileBytes can verify visual alignment, not byte-exact file or audio integrity.",
    ],
  }),
  node: Object.freeze({
    id: "node",
    tabLabel: "Run a node",
    runtimeBadge: "DOCKER · LOCALHOST",
    title: "Run an independent Witness or Blind Mirror",
    summary: "Audit ProofCam's append-only transparency log on your own hardware in 60 seconds, with a local dashboard at http://127.0.0.1:7440.",
    code: `./node/quickstart.sh --mode both --env staging --yes`,
    secondaryLabel: "OR ISOLATED WITNESS CONTAINER (DOCKER COMPOSE)",
    secondaryCode: `docker compose -f node/docker-compose.yml up -d --build`,
    setupNotes: [
      "Run from a repository checkout with Python 3.11+ (or Docker Engine + Compose plugin for container mode).",
      "The Docker Compose default starts the zero-photo Witness service; enable the optional mirror profile with --profile mirror.",
      "See node/README.md for storage footprints, mirror metadata visibility, pinned trust manifests, and uninstall steps.",
    ],
  }),
});

export const SNIPPET_ORDER = Object.freeze(["photo", "passport", "video", "node"]);
