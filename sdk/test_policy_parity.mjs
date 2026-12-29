#!/usr/bin/env node
/**
 * ProofCam Milestone H26.4 — Shared Pure Verification Policy & Cross-Consumer Parity Suite.
 *
 * Tests `verifier/verification_policy.js` directly against independent expected outcomes across:
 *   1. Device trust precedence (mirror overriding misleading "active", compromised window,
 *      historical pre-compromise, lost with/without compromise window, retired, active, unknown)
 *   2. Media profile validation (legacy photo omitting media_kind, photo explicit, video v1 +
 *      tilewm-v2.1-video/128-bit, rejection of unsupported video_policy_v, unknown media_kind,
 *      cross-media photo<->video rejection)
 *   3. Physical evidence classification (v1 basic_depth_variation, v2 calibrated consistent_with_3d,
 *      v2 uncalibrated -> inconclusive, v2 conflict -> conflict, v2 predominantlyPlanar,
 *      unknown future depth_policy_v -> unsupported_policy)
 *   4. Audio integrity (exact with audio -> covered_by_exact_file, exact without audio -> no_audio_track,
 *      derivative -> unverified, unexpected added audio / stripped audio details)
 *   5. Candidate association separation (green/blue -> verified, amber/conflict -> unconfirmed_association,
 *      gray_no_record -> none)
 *   6. Timestamp honesty (not_submitted, calendar_pending, bitcoin_anchored -> bitcoin_proof_available
 *      with independentlyValidatedBitcoin === false)
 *   7. Live HTTP contract: `verifier/server.py` serves `/verification_policy.js` with HTTP 200 & JS MIME type!
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  assertMediaProfile,
  classifyAudioIntegrity,
  classifyCandidateAssociation,
  classifyDeviceTrust,
  classifyPhysicalEvidence,
  classifyTimestampEvidence,
} from "../verifier/verification_policy.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const PY = process.env.PROOFCAM_PYTHON || (fs.existsSync(path.join(ROOT, ".venv/bin/python")) ? path.join(ROOT, ".venv/bin/python") : "python3");

async function main() {
  let checks = 0;

  // 1. Device trust precedence matrix
  const dtCases = [
    {
      name: "Mirror with misleading active status MUST return historical_only",
      input: {
        evidenceSource: "blind_availability_mirror",
        servedFromMirror: false,
        deviceStatus: "active",
        registeredAt: "2026-12-27T10:00:00Z",
      },
      expect: { status: "historical_only", currentStatusKnown: false, requiresWarning: true, reason: "mirror_evidence" },
    },
    {
      name: "servedFromMirror=true with active status MUST return historical_only",
      input: {
        evidenceSource: "primary",
        servedFromMirror: true,
        deviceStatus: "active",
        registeredAt: "2026-12-27T10:00:00Z",
      },
      expect: { status: "historical_only", currentStatusKnown: false, requiresWarning: true, reason: "mirror_evidence" },
    },
    {
      name: "Compromised device inside compromise window -> compromised_window_warning",
      input: {
        deviceStatus: "compromised",
        registeredAt: "2026-12-27T12:00:00Z",
        suspectedCompromiseFrom: "2026-12-27T10:00:00Z",
      },
      expect: { status: "compromised_window_warning", inCompromiseWindow: true, severity: "danger" },
    },
    {
      name: "Compromised device registered strictly BEFORE compromise window -> historical_pre_compromise",
      input: {
        deviceStatus: "compromised",
        registeredAt: "2026-12-27T08:00:00Z",
        suspectedCompromiseFrom: "2026-12-27T10:00:00Z",
      },
      expect: { status: "historical_pre_compromise", inCompromiseWindow: false, severity: "notice" },
    },
    {
      name: "Lost device WITH compromise window covering capture -> compromised_window_warning",
      input: {
        deviceStatus: "lost",
        registeredAt: "2026-12-27T12:00:00Z",
        suspectedCompromiseFrom: "2026-12-27T10:00:00Z",
      },
      expect: { status: "compromised_window_warning", inCompromiseWindow: true },
    },
    {
      name: "Lost device WITHOUT compromise window -> lost_historical",
      input: {
        deviceStatus: "lost",
        registeredAt: "2026-12-27T08:00:00Z",
        effectiveAt: "2026-12-27T14:00:00Z",
      },
      expect: { status: "lost_historical", inCompromiseWindow: false, requiresWarning: true },
    },
    {
      name: "Retired device -> retired_historical",
      input: { deviceStatus: "retired", registeredAt: "2026-12-27T08:00:00Z" },
      expect: { status: "retired_historical", currentStatusKnown: true, requiresWarning: false },
    },
    {
      name: "Active device from primary -> active",
      input: { deviceStatus: "active", registeredAt: "2026-12-27T08:00:00Z" },
      expect: { status: "active", currentStatusKnown: true, requiresWarning: false },
    },
    {
      name: "Missing/unknown device status -> unknown",
      input: { deviceStatus: null },
      expect: { status: "unknown", currentStatusKnown: false, requiresWarning: true },
    },
  ];
  for (const tc of dtCases) {
    const out = classifyDeviceTrust(tc.input);
    for (const [k, v] of Object.entries(tc.expect)) {
      assert.equal(out[k], v, `${tc.name}: expected ${k}=${v}, got ${out[k]}`);
    }
    checks++;
  }

  // 2. Media profile checks
  const legacyPhoto = new Map([
    ["v", 1],
    ["capture", new Map([["camera_mode", "rear_lidar"], ["depth_evidence", "consistentWith3DScene"]])],
    ["watermark", new Map([["scheme", "proofcam-tilewm-v2.1"], ["payload_bits", 128]])],
  ]);
  assert.equal(assertMediaProfile(legacyPhoto, { expectedKind: "photo" }).mediaKind, "photo");
  checks++;

  const validVideo = new Map([
    ["v", 1],
    ["capture", new Map([["media_kind", "video"], ["video_policy_v", 1]])],
    ["watermark", new Map([["scheme", "proofcam-tilewm-v2.1-video"], ["payload_bits", 128]])],
  ]);
  assert.equal(assertMediaProfile(validVideo, { expectedKind: "video" }).mediaKind, "video");
  checks++;

  assert.throws(() => assertMediaProfile(validVideo, { expectedKind: "photo" }), /Unsupported media kind/);
  checks++;

  const badVideoPolicy = new Map([
    ["v", 1],
    ["capture", new Map([["media_kind", "video"], ["video_policy_v", 99]])],
    ["watermark", new Map([["scheme", "proofcam-tilewm-v2.1-video"], ["payload_bits", 128]])],
  ]);
  assert.throws(() => assertMediaProfile(badVideoPolicy, { expectedKind: "video" }), /video_policy_v/);
  checks++;

  const unknownKind = new Map([
    ["v", 1],
    ["capture", new Map([["media_kind", "hologram"]])],
  ]);
  assert.throws(() => assertMediaProfile(unknownKind), /media_kind/);
  checks++;

  // 3. Physical evidence policy checks
  const v1DepthReceipt = new Map([
    ["v", 1],
    ["capture", new Map([["depth_policy_v", 1], ["depth_evidence", "consistentWith3DScene"], ["camera_mode", "rear_lidar"]])],
  ]);
  assert.equal(classifyPhysicalEvidence(v1DepthReceipt).code, "basic_depth_variation");
  checks++;

  const v2DepthReceipt = new Map([
    ["v", 1],
    ["capture", new Map([["depth_policy_v", 2], ["depth_evidence", "consistentWith3DScene"], ["camera_mode", "rear_lidar"]])],
  ]);
  const v2GoodEvidence = new Map([
    ["depth_evidence_v2", new Map([
      ["policy_v", 2],
      ["sensor_mode", "rear_lidar"],
      ["export_region_depth_evidence", "consistentWith3DScene"],
      ["calibrated_intrinsics", true],
    ])],
  ]);
  assert.equal(classifyPhysicalEvidence(v2DepthReceipt, v2GoodEvidence).code, "consistent_with_3d");
  checks++;

  const v2Uncalibrated = new Map([
    ["depth_evidence_v2", new Map([
      ["policy_v", 2],
      ["sensor_mode", "rear_lidar"],
      ["export_region_depth_evidence", "consistentWith3DScene"],
      ["calibrated_intrinsics", false],
    ])],
  ]);
  assert.equal(classifyPhysicalEvidence(v2DepthReceipt, v2Uncalibrated).code, "inconclusive");
  checks++;

  const v2Conflict = new Map([
    ["depth_evidence_v2", new Map([
      ["policy_v", 2],
      ["sensor_mode", "front_truedepth"],
      ["export_region_depth_evidence", "predominantlyPlanar"],
      ["calibrated_intrinsics", true],
    ])],
  ]);
  assert.equal(classifyPhysicalEvidence(v2DepthReceipt, v2Conflict).code, "conflict");
  checks++;

  const futureDepthPolicy = new Map([
    ["v", 1],
    ["capture", new Map([["depth_policy_v", 99], ["depth_evidence", "consistentWith3DScene"]])],
  ]);
  assert.equal(classifyPhysicalEvidence(futureDepthPolicy).code, "unsupported_policy");
  checks++;

  // 4. Audio integrity checks
  assert.equal(classifyAudioIntegrity({ exactFileMatch: true, origAudioKnown: true, origAudioPresent: true }).status, "covered_by_exact_file");
  assert.equal(classifyAudioIntegrity({ exactFileMatch: true, origAudioKnown: true, origAudioPresent: false }).status, "no_audio_track");
  assert.equal(classifyAudioIntegrity({ exactFileMatch: false, origAudioKnown: true, origAudioPresent: true }).status, "unverified");
  assert.equal(
    classifyAudioIntegrity({ exactFileMatch: false, origAudioKnown: true, origAudioPresent: false, candidateAudio: "present" }).detail,
    "unexpected_audio_added"
  );
  assert.equal(
    classifyAudioIntegrity({ exactFileMatch: false, origAudioKnown: true, origAudioPresent: true, candidateAudio: "missing" }).detail,
    "audio_stripped_or_muted"
  );
  checks += 5;

  // 5. Candidate association separation (explicit allowlist — unknown blue_* must NOT upgrade!)
  assert.equal(classifyCandidateAssociation("green_exact_file_verified"), "verified");
  assert.equal(classifyCandidateAssociation("blue_partial_video_match"), "verified");
  assert.equal(classifyCandidateAssociation("blue_future_informational_note"), "unconfirmed_association");
  assert.equal(classifyCandidateAssociation("amber_video_visual_differences"), "unconfirmed_association");
  assert.equal(classifyCandidateAssociation("conflict_association"), "unconfirmed_association");
  assert.equal(classifyCandidateAssociation("gray_no_record"), "none");
  checks += 6;

  // 6. Timestamp honesty (including canonical backend `proof_available` and `bitcoin_confirmed`)
  assert.deepEqual(classifyTimestampEvidence(null), { status: "not_submitted", independentlyValidatedBitcoin: false });
  assert.deepEqual(classifyTimestampEvidence({ otsStatus: "calendar_pending" }), { status: "calendar_pending", independentlyValidatedBitcoin: false });
  assert.deepEqual(classifyTimestampEvidence({ otsStatus: "proof_available" }), { status: "bitcoin_proof_available", independentlyValidatedBitcoin: false });
  assert.deepEqual(classifyTimestampEvidence({ otsStatus: "bitcoin_confirmed" }), { status: "bitcoin_proof_available", independentlyValidatedBitcoin: false });
  assert.deepEqual(classifyTimestampEvidence({ otsStatus: "bitcoin_anchored" }), { status: "bitcoin_proof_available", independentlyValidatedBitcoin: false });
  checks += 5;

  // 7. Live HTTP serving check for `verifier/server.py` `/verification_policy.js`
  const port = 7373;
  const srv = spawn(PY, [path.join(ROOT, "verifier/server.py"), "--port", String(port)], { stdio: "ignore" });
  try {
    let ok = false;
    for (let i = 0; i < 40; i++) {
      try {
        const res = await fetch(`http://127.0.0.1:${port}/verification_policy.js`);
        if (res.ok) {
          const ct = res.headers.get("content-type") || "";
          const text = await res.text();
          assert.match(ct, /application\/javascript/i);
          assert.match(text, /export function classifyDeviceTrust/);
          ok = true;
          break;
        }
      } catch {}
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(ok, "verifier/server.py failed to serve /verification_policy.js with HTTP 200");
    checks++;
  } finally {
    srv.kill("SIGTERM");
  }

  console.log(`✅ H26 SHARED VERIFICATION POLICY PARITY SUITE PASSED (${checks}/${checks} checks across device trust, media profiles, depth v1/v2/future, audio, association, OTS & HTTP static serving)!`);
}

main().catch((err) => {
  console.error("❌ H26 POLICY PARITY TEST FAILED:", err);
  process.exit(1);
});
