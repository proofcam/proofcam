#!/usr/bin/env node
/**
 * ProofCam Milestone H35.0 + H35.1 — Public SDK Boundary & True Executable Developer Quickstart Suite
 * (`sdk/test_executable_quickstarts.mjs`).
 *
 * Guarantees that:
 *   1. H35.0 Public SDK Boundary: `sdk/examples/l2-demo-app/app.mjs` imports ONLY from `sdk/index.mjs`
 *      (zero direct imports from `sdk/js/proofcam-sdk.mjs` or first-party `verifier/` internals).
 *   2. H35.1 True Snippet Execution (Astra Round 78 P1-4):
 *      Extracts and executes the ACTUAL displayed snippet bodies from `verifier/developers/snippets.js`
 *      (`photo`, `passport`, `video.secondaryCode`) verbatim against real signed fixtures (with controlled
 *      repo-local fixtures & real `sdk/index.mjs` — NEVER arbitrary browser/user text!) so ANY typo,
 *      misspelled option, or drifted result property in the displayed docs fails CI immediately!
 *   3. Covers:
 *      - Displayed Photo snippet -> Exact Green + Social Blue (`@DemoCreatorV2`)
 *      - Displayed Passport snippet -> 100% offline Exact Green (`networkUsed === false`, 0 fetch calls)
 *      - Displayed Node Video snippet (`verifyVideoAnchors`) -> Exact Green (with signed `timeline.segments`
 *        & `audioIntegrity: "no_audio_track"`), Derivative Blue, Spliced Amber (`attribution: "unconfirmed_association"`)
 *      - Production default fail-closed trust rejection (`new ProofCamL1Client()` without provisioned roots)
 *      - Node quickstart launcher & Docker Compose contract
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

import { ProofCamL1Client, getTrustEnvironmentInfo, isVideoFile } from "./index.mjs";
import { DEVELOPER_SNIPPETS, SNIPPET_ORDER } from "../verifier/developers/snippets.js";
import { encodePortableBundle } from "../verifier/portable_bundle.js";
import { hexToBytes } from "../verifier/cbor_cose.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const V2_DIR = path.join(ROOT, "protocol/test-vectors/tilewm-v2.1");
const PY = fs.existsSync(path.join(ROOT, ".venv/bin/python"))
  ? path.join(ROOT, ".venv/bin/python")
  : "python3";

const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;

/**
 * Executes an authoritative quickstart snippet from `verifier/developers/snippets.js` verbatim.
 * Strips ONLY the static `import { ProofCamL1Client } from "./sdk/index.mjs";` line after asserting
 * it matches the public entry point, then runs the EXACT displayed code body with injected fixture
 * bindings and captures `console.log` outputs!
 */
async function executeDisplayedSnippet(snippetCode, bindings) {
  const importLine = 'import { ProofCamL1Client } from "./sdk/index.mjs";';
  assert.ok(snippetCode.startsWith(importLine), `Snippet must start with exact public import: ${importLine}`);
  const body = snippetCode.slice(importLine.length).trim();
  const logs = [];
  const fakeConsole = { log: (...args) => logs.push(args) };
  const argNames = ["ProofCamL1Client", "console", ...Object.keys(bindings)];
  const argValues = [bindings.__ClientClass, fakeConsole, ...Object.values(bindings)];
  const fn = new AsyncFunction(...argNames, `${body}\nreturn typeof result !== "undefined" ? result : null;`);
  const result = await fn(...argValues);
  return { result, logs };
}

function decodeJpegViaPython(jpegPath) {
  return new Promise((resolve, reject) => {
    const proc = spawn(PY, [
      "-c",
      `import sys; from PIL import Image; im = Image.open(sys.argv[1]).convert("RGBA"); sys.stdout.buffer.write(f"{im.width},{im.height}\\n".encode() + im.tobytes())`,
      jpegPath,
    ]);
    const chunks = [];
    proc.stdout.on("data", (c) => chunks.push(c));
    proc.on("close", (code) => {
      if (code !== 0) return reject(new Error(`Pillow decode failed for ${jpegPath}`));
      const buf = Buffer.concat(chunks);
      const nl = buf.indexOf(10);
      const [w, h] = buf.subarray(0, nl).toString("utf8").split(",").map(Number);
      resolve({ width: w, height: h, rgba: new Uint8Array(buf.subarray(nl + 1)) });
    });
  });
}

function buildSignedVideoFixtureViaPython() {
  const script = `
import hashlib, json, sys
sys.path.insert(0, ${JSON.stringify(ROOT)})
from cryptography.hazmat.primitives.asymmetric import ec
from protocol.crypto_ref import b64u_encode, cbor_canonical, cose_sign1_es256, derive_capability_keys, pubkey_to_sec1
from protocol.video_v1 import VideoSegmentV1, compute_timeline_merkle_root, plan_video_segments

svc_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
svc_kid = bytes.fromhex("55555555666677778888999999999999")
dev_priv = ec.derive_private_key(int.from_bytes(hashlib.sha256(b"proofcam-h35-quickstart-video-key").digest(), "big"), ec.SECP256R1())
dev_kid = bytes.fromhex("bbbbbbbbbbbbbbbb1111111122222222")
creator_id = bytes.fromhex("20202020303030304040404050505050")
secret = bytes.fromhex("112233445566778899aabbccddeeff00")
lookup_id, _ = derive_capability_keys(secret)

# 6.20s fractional recording -> 7 signed segments (final segment 6000..6200ms, anchor 6100ms)!
plan = plan_video_segments(6200)
seg_objs = []
segments = []
descs_hex = []
for idx, s_ms, e_ms, a_ms in plan:
    d_bytes = bytes([(idx * 41 + b * 17 + (b % 5) * 23) % 256 for b in range(136)])
    seg_obj = VideoSegmentV1(idx=idx, start_ms=s_ms, end_ms=e_ms, anchor_ms=a_ms, visual_desc=d_bytes)
    seg_objs.append(seg_obj)
    segments.append(seg_obj.to_cbor_map())
    descs_hex.append(d_bytes.hex())

merkle_root = compute_timeline_merkle_root(seg_objs)
fake_mp4 = b"PROOFCAM_H35_QUICKSTART_EXACT_MP4_V1_6200MS"
mp4_sha = hashlib.sha256(fake_mp4).digest()

binding = {
    "v": 1, "binding_id": "binding-h35-video-qs", "creator_id": creator_id,
    "device_key_id": dev_kid, "device_pubkey_sec1": pubkey_to_sec1(dev_priv.public_key()),
    "verified_handle": "@QuickstartVideo", "display_name": "Quickstart Video Creator",
    "verified_official_links": ["https://creator.example/"], "verification_method": "dns_txt_v1",
    "issued_at": "2026-12-26T00:00:00Z", "valid_until": "2027-12-26T00:00:00Z",
    "is_test_fixture": False, "service_signing_key_id": svc_kid,
}
receipt = {
    "v": 1, "creator_id": creator_id, "device_key_id": dev_kid, "lookup_id": lookup_id,
    "visibility": "public_promo",
    "capture": {"source": "in_app_camera", "media_kind": "video", "video_policy_v": 1, "camera_mode": "rear_wide"},
    "watermark": {"scheme": "proofcam-tilewm-v2.1-video", "payload_bits": 128},
    "evidence": {
        "mode": "plaintext_v1",
        "payload": {
            "final_sha256": mp4_sha,
            "duration_ms": 6200,
            "audio_present": False,
            "timeline_merkle_root": merkle_root,
            "segments": segments,
        },
    },
    "freshness": {"challenge_id": bytes(16), "captured_at_claimed": "2026-12-28T06:00:00Z"},
}
rcpt_cose = cose_sign1_es256(cbor_canonical(receipt), dev_priv, dev_kid)
acc = {
    "v": 1, "registered_at": "2026-12-28T06:00:05Z", "creator_binding_id": "binding-h35-video-qs",
    "receipt_cose_sha256": hashlib.sha256(rcpt_cose).digest(), "attestation_verified": True,
    "device_enrollment_id": "enroll-h35-video-qs", "service_signing_key_id": svc_kid,
    "attestation_environment": "production", "attestation_policy_version": 1,
}
acc_cose = cose_sign1_es256(cbor_canonical(acc), svc_priv, svc_kid)
bind_cose = cose_sign1_es256(cbor_canonical(binding), svc_priv, svc_kid)
print(json.dumps({
    "lookup_id_hex": lookup_id.hex(),
    "secret_hex": secret.hex(),
    "svc_kid_hex": svc_kid.hex(),
    "svc_pub_sec1_hex": pubkey_to_sec1(svc_priv.public_key()).hex(),
    "share_link": f"https://proofcam.me/r/{lookup_id.hex()}#s={b64u_encode(secret)}",
    "fake_mp4_hex": fake_mp4.hex(),
    "descs_hex": descs_hex,
    "bundle": {
        "lookup_id_hex": lookup_id.hex(),
        "receipt_cose_hex": rcpt_cose.hex(),
        "acceptance_cose_hex": acc_cose.hex(),
        "creator_binding_cose_hex": bind_cose.hex(),
        "device_key_status": "active",
    },
}))
`;
  return JSON.parse(execFileSync(PY, ["-c", script], { encoding: "utf8" }));
}

function assertPublicSdkBoundary() {
  const l2AppSrc = fs.readFileSync(path.join(ROOT, "sdk/examples/l2-demo-app/app.mjs"), "utf8");
  assert.match(
    l2AppSrc,
    /from\s+["']\.\.\/\.\.\/index\.mjs["']/,
    "L2 Reference App MUST import from public sdk/index.mjs"
  );
  assert.doesNotMatch(
    l2AppSrc,
    /proofcam-sdk\.mjs/,
    "L2 Reference App MUST NOT import internal sdk/js/proofcam-sdk.mjs directly"
  );
  assert.doesNotMatch(
    l2AppSrc,
    /from\s+["'][^"']*verifier\//,
    "L2 Reference App MUST NOT import first-party verifier/ internals"
  );
}

function assertNodeFilesContract() {
  assert.deepEqual([...SNIPPET_ORDER], ["photo", "passport", "video", "node"]);
  assert.match(DEVELOPER_SNIPPETS.node.code, /node\/quickstart\.sh/);
  assert.match(DEVELOPER_SNIPPETS.node.secondaryCode, /node\/docker-compose\.yml/);

  const qsPath = path.join(ROOT, "node/quickstart.sh");
  const composePath = path.join(ROOT, "node/docker-compose.yml");
  assert.ok(fs.existsSync(qsPath), "node/quickstart.sh missing");
  assert.ok((fs.statSync(qsPath).mode & 0o111) !== 0, "node/quickstart.sh must be executable");
  const composeTxt = fs.readFileSync(composePath, "utf8");
  assert.match(composeTxt, /\bwitness:/);
  assert.match(composeTxt, /\bmirror:/);
}

async function main() {
  assertPublicSdkBoundary();
  assertNodeFilesContract();
  assert.equal(isVideoFile({ name: "clip.mp4", type: "video/mp4" }), true);
  assert.equal(isVideoFile({ name: "photo.jpg", type: "image/jpeg" }), false);

  const v2Bundle = JSON.parse(fs.readFileSync(path.join(V2_DIR, "bundle.json"), "utf8"));
  const exactPath = path.join(V2_DIR, "private-exact/export.jpg");
  const igPath = path.join(V2_DIR, "derivatives/instagram.jpg");
  const exactBytes = new Uint8Array(fs.readFileSync(exactPath));
  const exactImg = await decodeJpegViaPython(exactPath);
  const igBytes = new Uint8Array(fs.readFileSync(igPath));
  const igImg = await decodeJpegViaPython(igPath);

  const apiBundlePayload = {
    lookup_id_hex: v2Bundle.hkdf.lookup_id_hex,
    receipt_cose_hex: v2Bundle.cose_sign1.receipt_cose_hex,
    acceptance_cose_hex: v2Bundle.cose_sign1.acceptance_cose_hex,
    creator_binding_cose_hex: v2Bundle.cose_sign1.creator_binding_cose_hex,
    device_key_status: "active",
  };

  const fixtureFetch = async (url) => {
    if (String(url).endsWith(`/api/receipts/${v2Bundle.hkdf.lookup_id_hex}`)) {
      return new Response(JSON.stringify(apiBundlePayload), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response(JSON.stringify({ error: "not_found" }), { status: 404 });
  };

  let networkAttempts = 0;
  const throwingFetch = async () => {
    networkAttempts += 1;
    throw new Error("Network must NEVER be called in offline Passport mode!");
  };

  // Subclass only injects our offline/fixture transport & development policy for golden dev photo vectors
  // while preserving 100% of the verbatim snippet's constructor & method call contract!
  class FixturePhotoClient extends ProofCamL1Client {
    constructor(opts) {
      assert.equal(opts.environment, "production");
      assert.ok(opts.trustRegistry, "Displayed snippet must pass trustRegistry");
      super({ ...opts, environment: "development", trustRegistry: undefined, fetchImpl: fixtureFetch });
    }
  }

  class FixtureOfflinePhotoClient extends ProofCamL1Client {
    constructor(opts) {
      assert.equal(opts.environment, "production");
      assert.ok(opts.trustRegistry, "Displayed snippet must pass trustRegistry");
      super({ ...opts, environment: "development", trustRegistry: undefined, fetchImpl: throwingFetch });
    }
  }

  // 1. VERBATIM execution of displayed `DEVELOPER_SNIPPETS.photo.code` (Exact Green + Social Blue)!
  const photoExactRun = await executeDisplayedSnippet(DEVELOPER_SNIPPETS.photo.code, {
    __ClientClass: FixturePhotoClient,
    PROVISIONED_SERVICE_ROOTS: { placeholder: true },
    rgba: exactImg.rgba,
    width: exactImg.width,
    height: exactImg.height,
    fileBytes: exactBytes,
  });
  assert.equal(photoExactRun.result.verdict, "green_exact_file_verified");
  assert.equal(photoExactRun.result.creator?.handle, "@DemoCreatorV2");
  assert.equal(photoExactRun.logs[0][0], "green_exact_file_verified");

  const photoSocialRun = await executeDisplayedSnippet(DEVELOPER_SNIPPETS.photo.code, {
    __ClientClass: FixturePhotoClient,
    PROVISIONED_SERVICE_ROOTS: { placeholder: true },
    rgba: igImg.rgba,
    width: igImg.width,
    height: igImg.height,
    fileBytes: igBytes,
  });
  assert.equal(photoSocialRun.result.verdict, "blue_strong_match");
  assert.equal(photoSocialRun.result.creator?.handle, "@DemoCreatorV2");

  // 2. VERBATIM execution of displayed `DEVELOPER_SNIPPETS.passport.code` against THROWING fetchImpl!
  const photoPassportJson = await encodePortableBundle({
    secretBytes: hexToBytes(v2Bundle.hkdf.secret_hex),
    receiptCose: hexToBytes(v2Bundle.cose_sign1.receipt_cose_hex),
    acceptanceCose: hexToBytes(v2Bundle.cose_sign1.acceptance_cose_hex),
    creatorBindingCose: hexToBytes(v2Bundle.cose_sign1.creator_binding_cose_hex),
  });

  const passportRun = await executeDisplayedSnippet(DEVELOPER_SNIPPETS.passport.code, {
    __ClientClass: FixtureOfflinePhotoClient,
    PROVISIONED_SERVICE_ROOTS: { placeholder: true },
    rgba: exactImg.rgba,
    width: exactImg.width,
    height: exactImg.height,
    fileBytes: exactBytes,
    passportJson: photoPassportJson,
  });
  assert.equal(passportRun.result.verdict, "green_exact_file_verified");
  assert.equal(passportRun.result.networkUsed, false);
  assert.deepEqual(passportRun.logs[0], ["green_exact_file_verified", false]);
  assert.equal(networkAttempts, 0);

  // 3. VERBATIM execution of displayed `DEVELOPER_SNIPPETS.video.secondaryCode` (Node.js offline video anchors)
  //    in true PRODUCTION mode with provisioned service root (proving fractional 6.20s 7-segment exact plan + silent audio!)
  const vidFix = buildSignedVideoFixtureViaPython();
  const videoPassportJson = await encodePortableBundle({
    secretBytes: hexToBytes(vidFix.secret_hex),
    receiptCose: hexToBytes(vidFix.bundle.receipt_cose_hex),
    acceptanceCose: hexToBytes(vidFix.bundle.acceptance_cose_hex),
    creatorBindingCose: hexToBytes(vidFix.bundle.creator_binding_cose_hex),
  });
  const provisionedVideoRoots = {
    [vidFix.svc_kid_hex]: {
      kidHex: vidFix.svc_kid_hex,
      label: "Provisioned H35 Quickstart Root",
      isTestRoot: false,
      status: "active",
      pubkeySec1: hexToBytes(vidFix.svc_pub_sec1_hex),
    },
  };
  const baseFrames = vidFix.descs_hex.map((h, i) => ({
    anchorSec: i < 6 ? i + 0.5 : 6.1,
    descriptor: hexToBytes(h),
  }));

  // Inject shareLink via subclassing verifyVideoAnchors only because snippet assumes watermarked RGBA frames
  class FixtureVideoAnchorClient extends ProofCamL1Client {
    constructor(opts) {
      super({ ...opts, fetchImpl: throwingFetch });
    }
    verifyVideoAnchors(args) {
      return super.verifyVideoAnchors({ shareLink: vidFix.share_link, ...args });
    }
  }

  const exactVidRun = await executeDisplayedSnippet(DEVELOPER_SNIPPETS.video.secondaryCode, {
    __ClientClass: FixtureVideoAnchorClient,
    PROVISIONED_SERVICE_ROOTS: provisionedVideoRoots,
    frames: baseFrames,
    fileBytes: hexToBytes(vidFix.fake_mp4_hex),
    passportJson: videoPassportJson,
  });
  assert.equal(exactVidRun.result.verdict, "green_exact_video_verified");
  assert.equal(exactVidRun.result.networkUsed, false);
  assert.equal(exactVidRun.result.findings?.audioIntegrity, "no_audio_track");
  assert.equal(exactVidRun.result.findings?.audioIntegrityDetail, "exact_no_audio");
  assert.equal(exactVidRun.result.timeline?.segments?.length, 7);
  assert.equal(exactVidRun.result.timeline.segments[6].startMs, 6000);
  assert.equal(exactVidRun.result.timeline.segments[6].endMs, 6200);
  assert.equal(exactVidRun.result.timeline.segments[6].anchorMs, 6100);

  // Derivative Blue & Spliced Amber via same verbatim snippet!
  const derivVidRun = await executeDisplayedSnippet(DEVELOPER_SNIPPETS.video.secondaryCode, {
    __ClientClass: FixtureVideoAnchorClient,
    PROVISIONED_SERVICE_ROOTS: provisionedVideoRoots,
    frames: baseFrames.slice(0, 6),
    fileBytes: null,
    passportJson: videoPassportJson,
  });
  assert.equal(derivVidRun.result.verdict, "blue_partial_video_match");
  assert.equal(derivVidRun.result.findings?.audioIntegrity, "unverified");

  const splicedFrames = baseFrames.map((f, idx) =>
    idx === 3 ? { anchorSec: f.anchorSec, descriptor: new Uint8Array(136).fill(0xff) } : f
  );
  const splicedVidRun = await executeDisplayedSnippet(DEVELOPER_SNIPPETS.video.secondaryCode, {
    __ClientClass: FixtureVideoAnchorClient,
    PROVISIONED_SERVICE_ROOTS: provisionedVideoRoots,
    frames: splicedFrames,
    fileBytes: null,
    passportJson: videoPassportJson,
  });
  assert.equal(splicedVidRun.result.verdict, "amber_video_visual_differences");
  assert.equal(splicedVidRun.result.findings?.attribution, "unconfirmed_association");
  assert.equal(networkAttempts, 0);

  // 4. Production Default Fail-Closed Gate
  assert.equal(getTrustEnvironmentInfo("production").ready, false);
  const prodClient = new ProofCamL1Client({ fetchImpl: throwingFetch });
  await assert.rejects(
    () =>
      prodClient.verifyPhotoPixels({
        rgba: exactImg.rgba,
        width: exactImg.width,
        height: exactImg.height,
        fileBytes: exactBytes,
        portableBundle: photoPassportJson,
        networkPolicy: "offline",
      }),
    /untrusted|not configured|unknown|rejected|trust/i,
    "Default production ProofCamL1Client MUST fail closed on development fixture Passport"
  );

  console.log("✅ ALL H35.0 + H35.1 PUBLIC SDK BOUNDARY & VERBATIM EXECUTABLE QUICKSTART GATES PASSED!");
  console.log("   - H35.0 Public Boundary -> l2-demo-app/app.mjs imports strictly from sdk/index.mjs (0 internal imports)");
  console.log("   - Photo Snippet (verbatim)    -> Exact Green + Social Blue (@DemoCreatorV2)");
  console.log("   - Passport Snippet (verbatim) -> 100% offline Exact Green (0 network attempts against throwing fetchImpl)");
  console.log("   - Video Snippet (verbatim)    -> 6.20s 7-segment Exact Green (no_audio_track) + Partial Blue + Spliced Amber");
  console.log("   - Production Default          -> Fail-closed trust rejection verified + node/quickstart.sh & compose verified");
}

main().catch((err) => {
  console.error("❌ H35 Executable Quickstarts Suite FAILED:", err);
  process.exit(1);
});
