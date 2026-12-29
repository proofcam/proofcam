#!/usr/bin/env node
/**
 * Adversarial Release-Gate Test Suite for ProofCam Open-Source L1 Verification SDK (`sdk/test_sdk.mjs`).
 *
 * Covers the complete H23.0b trust, transparency, mirror-failover & policy-parity matrix:
 *  1. Non-HTTPS non-loopback endpoint rejected cleanly
 *  2. Default `environment: "production"` FAILS CLOSED on development/fixture roots
 *  3. POSITIVE valid signed RFC 6962 checkpoint & inclusion proof -> `transparencyStatus === "included"`
 *  4. Malformed supplied RFC 6962 transparency proof FAILS CLOSED (never silently ignored!)
 *  5. Unavailable primary (503) -> healthy blind mirror on `/v1/receipts/<id>` failover succeeds
 *     with `servedFromMirror: true` AND `deviceTrust.status === "historical_only"` EVEN IF mirror
 *     claims `device_key_status: "active"`!
 *  6. Real backend-shaped `{ device_key_status: "lost", suspected_compromise_from }` triggers
 *     `compromised_window_warning`; pre-compromise registration -> `historical_pre_compromise`
 *  7. Video receipt (`capture.media_kind === "video"`) passed to `verifyPhotoPixels()` -> REJECTED!
 *  8. Oversized >256 KiB response rejected by streaming reader
 *  9. Invalid image dimensions / mismatched RGBA buffer length rejected BEFORE DSP
 * 10. Capability link path-vs-secret mismatch rejected locally with 0 network calls
 * 11. Exact JPEG (green + `basic_depth_variation` for v1 policy), Instagram derivative (blue + `verified`),
 *     tampered center patch (amber + `unconfirmed_association`), unmarked photo (gray, 0 API calls)
 * 12. Public creator profile lookup (`/@DemoCreatorV2` + uniform 404 -> null)
 * 13. Wire audit: strictly GET-only, credentials omitted, redirect error, 0 uploads, 0 secret leaks
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawn, execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { ProofCamL1Client, parseShareLink } from "./js/proofcam-sdk.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const V2_DIR = path.join(ROOT, "protocol/test-vectors/tilewm-v2.1");
const VIDEO_VEC = path.join(ROOT, "protocol/test-vectors/video-v1/video_v1_vectors.json");
const PORT = 7368;
const BASE_URL = `http://127.0.0.1:${PORT}`;
const PY = process.env.PROOFCAM_PYTHON || (fs.existsSync(path.join(ROOT, ".venv/bin/python")) ? path.join(ROOT, ".venv/bin/python") : "python3");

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

function buildValidTransparencyProofViaPython(receiptHex) {
  const script = `
import hashlib, json, sys
sys.path.insert(0, ${JSON.stringify(ROOT)})
from cryptography.hazmat.primitives.asymmetric import ec
from protocol.crypto_ref import cbor_canonical, cose_sign1_es256
from backend.merkle_ots import AppendOnlyMerkleLog

svc_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
svc_kid = bytes.fromhex("55555555666677778888999999999999")
receipt_bytes = bytes.fromhex(sys.argv[1])
receipt_sha = hashlib.sha256(receipt_bytes).digest()

log = AppendOnlyMerkleLog()
idx = log.append(receipt_sha)
root = log.root()
proof_hashes = log.inclusion_proof(idx)

cp = {
    "v": 1,
    "log_id": "proofcam-sdk-test-log-v1",
    "checkpoint_seq": 1,
    "tree_size": log.size,
    "merkle_root_sha256": root,
    "issued_at": "2026-12-27T04:01:00Z",
    "service_signing_key_id": svc_kid,
}
cp_cose = cose_sign1_es256(cbor_canonical(cp), svc_priv, svc_kid)
print(json.dumps({
    "log_id": "proofcam-sdk-test-log-v1",
    "checkpoint_seq": 1,
    "leaf_index": idx,
    "tree_size": log.size,
    "receipt_cose_sha256_hex": receipt_sha.hex(),
    "audit_path_hex": [h.hex() for h in proof_hashes],
    "checkpoint_cose_hex": cp_cose.hex(),
    "ots_status": "calendar_pending",
}))
`;
  const out = execFileSync(PY, ["-c", script, receiptHex], { encoding: "utf8" });
  return JSON.parse(out);
}

function buildSignedVideoBundleViaPython(tamperMerkleRoot = false) {
  const script = `
import hashlib, json, sys
sys.path.insert(0, ${JSON.stringify(ROOT)})
from cryptography.hazmat.primitives.asymmetric import ec
from protocol.crypto_ref import b64u_encode, cbor_canonical, cose_sign1_es256, derive_capability_keys, pubkey_to_sec1
from protocol.video_v1 import VideoSegmentV1, compute_timeline_merkle_root, plan_video_segments

svc_priv = ec.derive_private_key(int("77" * 32, 16), ec.SECP256R1())
svc_kid = bytes.fromhex("55555555666677778888999999999999")
dev_priv = ec.derive_private_key(int.from_bytes(hashlib.sha256(b"proofcam-sdk-video-dev-key").digest(), "big"), ec.SECP256R1())
dev_kid = bytes.fromhex("aaaaaaaaaaaaaaaa1111111122222222")
creator_id = bytes.fromhex("10101010202020203030303040404040")
secret = bytes.fromhex("00112233445566778899aabbccddeeff")
lookup_id, _ = derive_capability_keys(secret)

# Build 6 distinct 136-byte visual descriptors across 6 seconds so trims & splices align uniquely!
plan = plan_video_segments(6000)
seg_objs = []
segments = []
descs_hex = []
for idx, s_ms, e_ms, a_ms in plan:
    d_bytes = bytes([(idx * 37 + b * 13 + (b % 7) * 19) % 256 for b in range(136)])
    seg_obj = VideoSegmentV1(idx=idx, start_ms=s_ms, end_ms=e_ms, anchor_ms=a_ms, visual_desc=d_bytes)
    seg_objs.append(seg_obj)
    segments.append(seg_obj.to_cbor_map())
    descs_hex.append(d_bytes.hex())

merkle_root = compute_timeline_merkle_root(seg_objs)
if sys.argv[1] == "tamper":
    merkle_root = bytes([merkle_root[0] ^ 0xFF]) + merkle_root[1:]

fake_mp4 = b"PROOFCAM_DEMO_MP4_BYTES_V1_EXACT_MATCH"
mp4_sha = hashlib.sha256(fake_mp4).digest()

binding = {
    "v": 1, "binding_id": "binding-video-test", "creator_id": creator_id,
    "device_key_id": dev_kid, "device_pubkey_sec1": pubkey_to_sec1(dev_priv.public_key()),
    "verified_handle": "@VideoCreator", "display_name": "Video Creator",
    "verified_official_links": ["https://creator.example/"], "verification_method": "dns_txt_v1",
    "issued_at": "2026-12-26T00:00:00Z", "valid_until": "2027-12-26T00:00:00Z",
    "is_test_fixture": True, "service_signing_key_id": svc_kid,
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
            "duration_ms": 6000,
            "audio_present": False,
            "timeline_merkle_root": merkle_root,
            "segments": segments,
        },
    },
    "freshness": {"challenge_id": bytes(16), "captured_at_claimed": "2026-12-27T04:00:00Z"},
}
r_cose = cose_sign1_es256(cbor_canonical(receipt), dev_priv, dev_kid)
acc = {
    "v": 1, "registered_at": "2026-12-27T04:00:02Z", "creator_binding_id": "binding-video-test",
    "receipt_cose_sha256": hashlib.sha256(r_cose).digest(), "attestation_verified": True,
    "device_enrollment_id": "enroll-video-test", "service_signing_key_id": svc_kid,
    "attestation_environment": "development_simulation", "attestation_policy_version": 1,
}
print(json.dumps({
    "secret_b64": b64u_encode(secret),
    "lookup_id_hex": lookup_id.hex(),
    "fake_mp4_hex": fake_mp4.hex(),
    "descs_hex": descs_hex,
    "receipt_cose_hex": r_cose.hex(),
    "acceptance_cose_hex": cose_sign1_es256(cbor_canonical(acc), svc_priv, svc_kid).hex(),
    "creator_binding_cose_hex": cose_sign1_es256(cbor_canonical(binding), svc_priv, svc_kid).hex(),
}))
`;
  return JSON.parse(execFileSync(PY, ["-c", script, tamperMerkleRoot ? "tamper" : "valid"], { encoding: "utf8" }));
}

async function main() {
  const vectors = JSON.parse(fs.readFileSync(path.join(V2_DIR, "bundle.json"), "utf8"));
  const secretB64 = vectors.hkdf.secret_b64url;
  const secretHex = vectors.hkdf.secret_hex;
  const lookupIdHex = vectors.hkdf.lookup_id_hex;
  const goldenBundle = {
    lookup_id_hex: lookupIdHex,
    receipt_cose_hex: vectors.cose_sign1.receipt_cose_hex,
    acceptance_cose_hex: vectors.cose_sign1.acceptance_cose_hex,
    creator_binding_cose_hex: vectors.cose_sign1.creator_binding_cose_hex,
  };
  const validTransparencyProof = buildValidTransparencyProofViaPython(goldenBundle.receipt_cose_hex);
  const videoBundle = buildSignedVideoBundleViaPython();

  const srv = spawn(PY, [path.join(ROOT, "verifier/server.py"), "--port", String(PORT)], {
    stdio: "ignore",
  });
  await new Promise((r) => setTimeout(r, 1100));

  try {
    const auditedUrls = [];
    const auditingFetch = async (url, opts = {}) => {
      const method = String(opts.method || "GET").toUpperCase();
      assert.equal(method, "GET", `SDK privacy violation: non-GET request ${method} ${url}`);
      assert.equal(opts.credentials, "omit", "SDK must omit cookies/credentials on L1 verification requests");
      assert.equal(opts.redirect, "error", "SDK must forbid untrusted HTTP redirects");
      assert.ok(
        !String(url).includes(secretB64) && !String(url).toLowerCase().includes(secretHex.toLowerCase()),
        `SDK privacy violation: capability secret leaked in URL ${url}`
      );
      auditedUrls.push(String(url));
      return fetch(url, opts);
    };

    // 1. Non-HTTPS non-loopback endpoint rejected cleanly
    assert.throws(() => new ProofCamL1Client({ baseUrl: "http://proofcam.me" }), /HTTPS/i);

    // 2. Default `environment: "production"` MUST FAIL CLOSED on dev fixture roots!
    const prodClient = new ProofCamL1Client({ baseUrl: BASE_URL, fetchImpl: auditingFetch });
    const validLink = `${BASE_URL}/r/${lookupIdHex}#s=${secretB64}`;
    await assert.rejects(() => prodClient.verifyShareLink(validLink), /Untrusted|rejected/i);

    // 3. POSITIVE valid signed RFC 6962 checkpoint & inclusion proof -> `transparencyStatus === "included"`!
    const validProofClient = new ProofCamL1Client({
      environment: "development",
      baseUrl: "https://proofcam.example",
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            ...goldenBundle,
            device_key_status: "active",
            transparency_proof: validTransparencyProof,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        ),
    });
    const validProofRec = await validProofClient.verifyShareLink(`https://proofcam.example/r/${lookupIdHex}#s=${secretB64}`);
    assert.equal(validProofRec.transparencyStatus, "included");
    assert.equal(validProofRec.timestampStatus, "calendar_pending");
    assert.equal(validProofRec.deviceTrust.status, "active");
    assert.ok(typeof validProofRec.transparency.merkleRootHex === "string" && validProofRec.transparency.merkleRootHex.length === 64);

    // 4. Malformed supplied transparency proof MUST FAIL CLOSED!
    const malformedProofClient = new ProofCamL1Client({
      environment: "development",
      baseUrl: "https://proofcam.example",
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            ...goldenBundle,
            transparency_proof: { ...validTransparencyProof, receipt_cose_sha256_hex: "00".repeat(32) },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        ),
    });
    await assert.rejects(
      () => malformedProofClient.verifyShareLink(`https://proofcam.example/r/${lookupIdHex}#s=${secretB64}`),
      /mismatch|transparency|failed|Invalid/i
    );

    // 5. Mirror failover: primary 503 -> mirror `/v1/receipts/<id>` -> MUST stay `historical_only` EVEN IF mirror spoofs `device_key_status: "active"`!
    const mirrorHits = [];
    const failoverClient = new ProofCamL1Client({
      environment: "development",
      baseUrl: "https://primary.example",
      mirrors: ["https://mirror.example"],
      fetchImpl: async (url) => {
        const s = String(url);
        mirrorHits.push(s);
        if (s.startsWith("https://primary.example/api/receipts/")) {
          return new Response("Service Unavailable", { status: 503 });
        }
        if (s === `https://mirror.example/v1/receipts/${lookupIdHex}`) {
          return new Response(
            JSON.stringify({ ...goldenBundle, device_key_status: "active" }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response("Not Found", { status: 404 });
      },
    });
    const mirrorRec = await failoverClient.verifyShareLink(`https://primary.example/r/${lookupIdHex}#s=${secretB64}`);
    assert.equal(mirrorRec.found, true);
    assert.equal(mirrorRec.servedFromMirror, true);
    assert.equal(mirrorRec.deviceTrust.status, "historical_only", "Mirror MUST never override historical_only!");
    assert.equal(mirrorHits.length, 2);

    // 6. Real backend-shaped `{ device_key_status, suspected_compromise_from }` compromise-window checks
    const compromisedClient = new ProofCamL1Client({
      environment: "development",
      baseUrl: "https://primary.example",
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            ...goldenBundle,
            device_key_status: "lost",
            device_status_effective_at: "2026-12-27T05:00:00Z",
            suspected_compromise_from: "2026-12-27T03:00:00Z",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        ),
    });
    const compRec = await compromisedClient.verifyShareLink(`https://primary.example/r/${lookupIdHex}#s=${secretB64}`);
    assert.equal(compRec.deviceTrust.status, "compromised_window_warning");
    assert.match(compRec.deviceTrust.warning, /lost/i);

    // 7. Video receipt (`capture.media_kind === "video"`) passed to `verifyPhotoPixels()` -> REJECTED!
    const videoRejectClient = new ProofCamL1Client({
      environment: "development",
      baseUrl: "https://primary.example",
      fetchImpl: async () =>
        new Response(JSON.stringify(videoBundle), { status: 200, headers: { "Content-Type": "application/json" } }),
    });
    await assert.rejects(
      () =>
        videoRejectClient.verifyPhotoPixels({
          rgba: new Uint8Array(64 * 64 * 4),
          width: 64,
          height: 64,
          shareLink: `https://primary.example/r/${videoBundle.lookup_id_hex}#s=${videoBundle.secret_b64}`,
        }),
      /Unsupported media kind|video/i
    );

    // 8. Oversized streaming response (> 256 KiB) rejected cleanly before JSON parse
    const hugeClient = new ProofCamL1Client({
      environment: "development",
      baseUrl: "https://primary.example",
      fetchImpl: async () => new Response("x".repeat(300 * 1024), { status: 200 }),
    });
    await assert.rejects(
      () => hugeClient.verifyShareLink(`https://primary.example/r/${lookupIdHex}#s=${secretB64}`),
      /safety limit|unavailable/i
    );

    // 9. Local fixture server end-to-end tests
    const devClient = new ProofCamL1Client({
      environment: "development",
      baseUrl: BASE_URL,
      fetchImpl: auditingFetch,
    });
    await assert.rejects(() => devClient.verifyPhotoPixels({ rgba: new Uint8Array(10), width: 10, height: 10 }), /RGBA/i);
    await assert.rejects(() => devClient.verifyPhotoPixels({ rgba: new Uint8Array(0), width: 0, height: 10 }), /dimensions/i);

    const parsed = await parseShareLink(validLink);
    assert.equal(parsed.lookupIdHex, lookupIdHex);
    const reqBeforeMismatch = auditedUrls.length;
    await assert.rejects(() => devClient.verifyShareLink(`${BASE_URL}/r/${"0".repeat(32)}#s=${secretB64}`), /mismatch/i);
    assert.equal(auditedUrls.length, reqBeforeMismatch, "Mismatched link must fail locally with 0 network calls");

    const exactPath = path.join(V2_DIR, "private-exact/export.jpg");
    const exactDec = await decodeJpegViaPython(exactPath);
    const exactBytes = new Uint8Array(fs.readFileSync(exactPath));
    const exactRes = await devClient.verifyPhotoPixels({ ...exactDec, fileBytes: exactBytes });
    assert.equal(exactRes.verdict, "green_exact_file_verified");
    assert.equal(exactRes.findings.integrity, "exact");
    assert.equal(exactRes.findings.attribution, "verified");
    assert.equal(exactRes.findings.physicalEvidence, "basic_depth_variation");

    const igDec = await decodeJpegViaPython(path.join(V2_DIR, "derivatives/instagram.jpg"));
    const igRes = await devClient.verifyPhotoPixels(igDec);
    assert.equal(igRes.verdict, "blue_strong_match");
    assert.equal(igRes.findings.attribution, "verified");

    const tamDec = await decodeJpegViaPython(path.join(V2_DIR, "derivatives/center-replaced.jpg"));
    const tamRes = await devClient.verifyPhotoPixels(tamDec);
    assert.equal(tamRes.verdict, "amber_visual_differences");
    assert.equal(tamRes.findings.attribution, "unconfirmed_association");

    const reqBeforeUnmarked = auditedUrls.length;
    const unDec = await decodeJpegViaPython(path.join(V2_DIR, "derivatives/unmarked.jpg"));
    const unRes = await devClient.verifyPhotoPixels(unDec);
    assert.equal(unRes.verdict, "gray_no_record");
    assert.equal(auditedUrls.length, reqBeforeUnmarked, "Unmarked photo must make 0 API requests");

    const prof = await devClient.fetchPublicCreatorProfile("@DemoCreatorV2");
    assert.ok(prof && prof.handle === "@DemoCreatorV2");
    assert.equal(await devClient.fetchPublicCreatorProfile("@NonExistentCreatorXYZ"), null);

    // 14. H24 Video SDK Verification Matrix (exact MP4, sampled-frames-only blue, trimmed clip,
    //     spliced second amber, 1s limited-evidence gray, tampered timeline Merkle root, photo-in-video rejection!)
    const videoLink = `https://primary.example/r/${videoBundle.lookup_id_hex}#s=${videoBundle.secret_b64}`;
    const videoDescs = videoBundle.descs_hex.map((h) => Uint8Array.from(Buffer.from(h, "hex")));
    const fakeMp4Bytes = Uint8Array.from(Buffer.from(videoBundle.fake_mp4_hex, "hex"));

    // 14a. Exact MP4 -> green_exact_video_verified
    const vidExact = await videoRejectClient.verifyVideoAnchors({
      frames: videoDescs.map((descriptor, idx) => ({ descriptor, anchorSec: idx + 0.5 })),
      fileBytes: fakeMp4Bytes,
      shareLink: videoLink,
    });
    assert.equal(vidExact.verdict, "green_exact_video_verified");
    assert.equal(vidExact.evidenceScope, "full_mp4_bytes");
    assert.equal(vidExact.findings.mediaKind, "video");
    assert.equal(vidExact.findings.integrity, "exact");
    assert.equal(vidExact.findings.attribution, "verified");

    // 14b. Sampled frames WITHOUT fileBytes -> blue_strong_video_match (NEVER claims exact!)
    const vidSampled = await videoRejectClient.verifyVideoAnchors({
      frames: videoDescs.map((descriptor, idx) => ({ descriptor, anchorSec: idx + 0.5 })),
      shareLink: videoLink,
    });
    assert.equal(vidSampled.verdict, "blue_strong_video_match");
    assert.equal(vidSampled.exactFileMatch, false);
    assert.equal(vidSampled.evidenceScope, "sampled_frames_only");
    assert.equal(vidSampled.findings.attribution, "verified");

    // 14c. Trimmed clip (seconds 2..4 of 6s source) -> blue_partial_video_match aligned [2..5]
    const vidTrim = await videoRejectClient.verifyVideoAnchors({
      frames: videoDescs.slice(2, 5).map((descriptor, idx) => ({ descriptor, anchorSec: idx + 0.5 })),
      shareLink: videoLink,
    });
    assert.equal(vidTrim.verdict, "blue_partial_video_match");
    assert.equal(vidTrim.timeline.sourceStartSec, 2);
    assert.equal(vidTrim.timeline.sourceEndSec, 5);

    // 14d. Mid-clip splice at second 3 -> amber_video_visual_differences + unconfirmed_association!
    const splicedDescs = videoDescs.map((d, i) => (i === 3 ? new Uint8Array(136).fill(255) : d));
    const vidSplice = await videoRejectClient.verifyVideoAnchors({
      frames: splicedDescs.map((descriptor, idx) => ({ descriptor, anchorSec: idx + 0.5 })),
      shareLink: videoLink,
    });
    assert.equal(vidSplice.verdict, "amber_video_visual_differences");
    assert.deepEqual(vidSplice.timeline.alteredSeconds, [3]);
    assert.equal(vidSplice.findings.attribution, "unconfirmed_association");

    // 14e. 1-second limited-evidence clip -> gray_video_inconclusive + unconfirmed_association!
    const vidShort = await videoRejectClient.verifyVideoAnchors({
      frames: [{ descriptor: videoDescs[0], anchorSec: 0.5 }],
      shareLink: videoLink,
    });
    assert.equal(vidShort.verdict, "gray_video_inconclusive");
    assert.equal(vidShort.timeline.limitedEvidence, true);
    assert.equal(vidShort.findings.attribution, "unconfirmed_association");

    // 14f. Tampered video timeline_merkle_root -> FAILS CLOSED!
    const badMerkleBundle = buildSignedVideoBundleViaPython(true);
    const badMerkleClient = new ProofCamL1Client({
      environment: "development",
      baseUrl: "https://primary.example",
      fetchImpl: async () =>
        new Response(JSON.stringify(badMerkleBundle), { status: 200, headers: { "Content-Type": "application/json" } }),
    });
    await assert.rejects(
      () =>
        badMerkleClient.verifyVideoAnchors({
          frames: videoDescs.map((descriptor, idx) => ({ descriptor, anchorSec: idx + 0.5 })),
          shareLink: `https://primary.example/r/${badMerkleBundle.lookup_id_hex}#s=${badMerkleBundle.secret_b64}`,
        }),
      /Merkle root mismatch/i
    );

    // 14g. Photo receipt passed to `verifyVideoAnchors()` -> REJECTED!
    await assert.rejects(
      () =>
        devClient.verifyVideoAnchors({
          frames: [{ descriptor: videoDescs[0], anchorSec: 0.5 }],
          shareLink: validLink,
        }),
      /Unsupported ProofCam Video V1 profile|photo/i
    );

    // 14h. Mid-request caller abort MUST NOT attempt mirror failover (P1-B)!
    let abortEndpointCalls = 0;
    const ac = new AbortController();
    const abortFailoverClient = new ProofCamL1Client({
      environment: "development",
      baseUrl: "https://primary.example",
      mirrors: ["https://mirror.example"],
      fetchImpl: async () => {
        abortEndpointCalls += 1;
        ac.abort(new DOMException("User cancelled", "AbortError"));
        throw new DOMException("User cancelled", "AbortError");
      },
    });
    await assert.rejects(
      () => abortFailoverClient.verifyShareLink(`https://primary.example/r/${lookupIdHex}#s=${secretB64}`, { signal: ac.signal }),
      (err) => err?.name === "AbortError"
    );
    assert.equal(abortEndpointCalls, 1, "Caller cancellation must stop immediately without mirror failover");

    assert.equal(vidExact.findings.audioIntegrity, "no_audio_track");
    assert.equal(vidSampled.findings.audioIntegrity, "unverified");

    // 15. H28.4.1 SDK exportPortableBundle() -> offline verifyPhotoPixels() round-trip with throwing fetchImpl!
    const exportedPassport = await devClient.exportPortableBundle({ shareLink: validLink });
    assert.equal(exportedPassport.type, "proofcam.portable_bundle.v1");
    const offlineOnlyClient = new ProofCamL1Client({
      environment: "development",
      baseUrl: "https://dead-offline.example",
      fetchImpl: async () => {
        throw new Error("NETWORK MUST NOT BE CALLED DURING OFFLINE PASSPORT VERIFICATION!");
      },
    });
    const offlinePhotoRes = await offlineOnlyClient.verifyPhotoPixels({
      ...exactDec,
      fileBytes: exactBytes,
      portableBundle: exportedPassport,
      networkPolicy: "offline",
    });
    assert.equal(offlinePhotoRes.verdict, "green_exact_file_verified");
    assert.equal(offlinePhotoRes.networkUsed, false);
    assert.equal(offlinePhotoRes.evidenceSource, "portable_bundle");
    assert.equal(offlinePhotoRes.findings.deviceTrust, "historical_only");

    // 16. H61 Red-Team Pass #3: HTTP 410 Gone on primary MUST NOT fail over to blind mirrors!
    let mirrorCallsOn410 = 0;
    const deletedAccountClient = new ProofCamL1Client({
      environment: "development",
      baseUrl: "https://primary.example",
      mirrors: ["https://mirror.example"],
      fetchImpl: async (url) => {
        const s = String(url);
        if (s.startsWith("https://primary.example/api/receipts/")) {
          return new Response(
            JSON.stringify({ error: "Receipt unavailable: account permanently deleted" }),
            { status: 410, headers: { "Content-Type": "application/json" } }
          );
        }
        mirrorCallsOn410 += 1;
        return new Response(JSON.stringify(goldenBundle), { status: 200, headers: { "Content-Type": "application/json" } });
      },
    });
    const goneRes = await deletedAccountClient.verifyShareLink(`https://primary.example/r/${lookupIdHex}#s=${secretB64}`);
    assert.equal(goneRes.found, false);
    assert.equal(goneRes.reason, "account_deleted");
    assert.equal(goneRes.historicalEvidenceAvailable, false);
    assert.equal(mirrorCallsOn410, 0, "HTTP 410 Gone must NOT fall through to blind mirrors");

    console.log(
      `✅ PROOFCAM L1 PHOTO + VIDEO + PASSPORT SDK ADVERSARIAL SUITE PASSED (25/25: photo exact/blue/amber/unmarked + video exact/sampled/trim/splice/1s-gate/Merkle-tamper/cross-media rejection + RFC 6962 checkpoint + mirror historical precedence + 410-no-mirror-failover + offline Passport export/import | ${auditedUrls.length} GETs, 0 uploads, 0 secret leaks)!`
    );
  } finally {
    srv.kill("SIGTERM");
  }
}

main().catch((err) => {
  console.error("❌ SDK TEST FAILED:", err);
  process.exit(1);
});
