#!/usr/bin/env node
/**
 * ProofCam Milestone H29.2.6 — WebCrypto Verification of Signed Passport V1 Three-Way Fixtures
 * (`protocol/test-vectors/passport-v1/`).
 *
 * Independently verifies the exact same Python-generated Photo & Video Passports that Native Swift
 * Apple CryptoKit (`ProofCamPassportVerifierTests`) verifies offline, proving full L1 parity!
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { bytesToHex, hexToBytes, verifyAnchoredBundle } from "../verifier/cbor_cose.js";
import { decodePortableBundle, verifyPortableEvidenceSet } from "../verifier/portable_bundle.js";
import { assertMediaProfile } from "../verifier/verification_policy.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURE_DIR = path.join(__dirname, "test-vectors/passport-v1");
const PROFILES = JSON.parse(fs.readFileSync(path.join(__dirname, "verification-profiles-v1.json"), "utf8"));

async function main() {
  const rootsDoc = JSON.parse(fs.readFileSync(path.join(FIXTURE_DIR, "trust/fixture-public-roots.json"), "utf8"));

  const trustRegistry = {};
  for (const [kid, r] of Object.entries(rootsDoc.service_roots)) {
    trustRegistry[kid.toLowerCase()] = {
      label: r.label,
      status: "active",
      isTestRoot: Boolean(r.is_development_root),
      pubkeySec1: hexToBytes(r.pubkey_sec1_hex),
    };
  }
  const trustedWitnessRegistry = {};
  for (const [wkid, w] of Object.entries(rootsDoc.trusted_witnesses)) {
    trustedWitnessRegistry[wkid.toLowerCase()] = {
      label: w.label,
      pubkeySec1: hexToBytes(w.pubkey_sec1_hex),
    };
  }
  const policy = {
    environment: "development",
    allowDevelopmentRoots: true,
    allowedAttestationEnvironments: ["production", "development", "development_simulation"],
  };
  const expectedLogId = rootsDoc.allowed_log_ids[0];

  for (const kind of ["photo", "video"]) {
    const rawJson = fs.readFileSync(path.join(FIXTURE_DIR, kind, "passport.proofcam.json"), "utf8");
    const exp = JSON.parse(fs.readFileSync(path.join(FIXTURE_DIR, kind, "expected-findings.json"), "utf8"));
    const secretBytes = hexToBytes(exp.capability_secret_hex);

    const decoded = await decodePortableBundle(rawJson, { secretBytes, expectedPurpose: "portable" });
    assert.equal(bytesToHex(decoded.lookupId), exp.lookup_id_hex, `${kind} lookup_id mismatch`);
    assert.equal(bytesToHex(decoded.coreId), exp.core_id_hex, `${kind} core_id mismatch`);

    const anchored = await verifyAnchoredBundle({
      secretBytes,
      receiptCose: decoded.receiptCose,
      acceptanceCose: decoded.acceptanceCose,
      creatorBindingCose: decoded.creatorBindingCose,
      trustRegistry,
      policy,
    });
    assert.equal(anchored.verifiedCreator.handle, exp.verified_handle, `${kind} handle mismatch`);
    assert.equal(anchored.verifiedCreator.displayName, exp.display_name, `${kind} displayName mismatch`);
    assert.equal(bytesToHex(anchored.evidence.get("final_sha256")), exp.final_sha256_hex, `${kind} final_sha256 mismatch`);
    assert.equal(anchored.evidence.get("width"), exp.width);
    assert.equal(anchored.evidence.get("height"), exp.height);

    if (kind === "photo") {
      assert.equal(anchored.evidence.get("crop_refs").size, exp.crop_ref_count);
    } else {
      assert.equal(anchored.evidence.get("duration_ms"), exp.duration_ms);
      assert.equal(anchored.evidence.get("segments").length, exp.segment_count);
      assert.equal(anchored.evidence.get("audio_present"), exp.audio_present);
      assert.equal(bytesToHex(anchored.evidence.get("timeline_merkle_root")), exp.timeline_merkle_root_hex);
    }

    const tp = await verifyPortableEvidenceSet({
      attachments: decoded.transparencyAttachments,
      receiptCose: decoded.receiptCose,
      trustRegistry,
      trustedWitnessRegistry,
      expectedLogId,
    });
    assert.ok(tp, `${kind} transparency evidence must verify`);
    assert.equal(tp.checkpointSeq, exp.checkpoint_seq);
    assert.equal(tp.treeSize, exp.tree_size);
    assert.equal(tp.leafIndex, exp.leaf_index);
    assert.equal(tp.merkleRootHex, exp.merkle_root_hex);
    assert.equal(tp.otsStatus, exp.timestamp);
    assert.equal(tp.witnessEvidence.validSignatureCount, exp.valid_witness_signatures);
    assert.equal(tp.witnessEvidence.distinctSigningKeys, exp.distinct_witness_keys);
    assert.equal(tp.witnessEvidence.recognizedWitnessCount, exp.recognized_witness_count);
    assert.equal(tp.witnessEvidence.trustedQuorumSatisfied, exp.trusted_quorum_satisfied);
  }

  // 2. Verify signed legacy-photo Passport (`proofcam-dct-norm512-v1` + `proofcam-msgrid-v2` + omitted media_kind)!
  const legJson = fs.readFileSync(path.join(FIXTURE_DIR, "legacy-photo/passport.proofcam.json"), "utf8");
  const legExp = JSON.parse(fs.readFileSync(path.join(FIXTURE_DIR, "legacy-photo/expected-findings.json"), "utf8"));
  const legSecret = hexToBytes(legExp.capability_secret_hex);
  const legDec = await decodePortableBundle(legJson, { secretBytes: legSecret, expectedPurpose: "portable" });
  assert.equal(bytesToHex(legDec.coreId), legExp.core_id_hex);
  const legAnchored = await verifyAnchoredBundle({
    secretBytes: legSecret,
    receiptCose: legDec.receiptCose,
    acceptanceCose: legDec.acceptanceCose,
    creatorBindingCose: legDec.creatorBindingCose,
    trustRegistry,
    policy,
  });
  assertMediaProfile(legAnchored.receipt, legAnchored.evidence);
  assert.equal(legAnchored.verifiedCreator.handle, legExp.verified_handle);
  assert.ok(PROFILES.photo_watermark_schemes.includes(legAnchored.receipt.get("watermark").get("scheme")));
  assert.ok(PROFILES.photo_descriptor_algorithms.includes(legAnchored.evidence.get("visual_descriptor").get("alg")));

  // 3. Exact-expiration negative fixture (`registered_at == valid_until`) MUST be rejected in WebCrypto (matching Swift)!
  const exactExpJson = fs.readFileSync(path.join(FIXTURE_DIR, "legacy-photo/exact-expiration-rejected.proofcam.json"), "utf8");
  const exactExpDec = await decodePortableBundle(exactExpJson, { secretBytes: legSecret, expectedPurpose: "portable" });
  await assert.rejects(
    () =>
      verifyAnchoredBundle({
        secretBytes: legSecret,
        receiptCose: exactExpDec.receiptCose,
        acceptanceCose: exactExpDec.acceptanceCose,
        creatorBindingCose: exactExpDec.creatorBindingCose,
        trustRegistry,
        policy,
      }),
    /not valid at receipt registration time/
  );

  console.log("✅ H29.2.6–H29.2.7 WEBCRYPTO SIGNED PASSPORT V1 FIXTURE INTEROP PASSED (Photo + Legacy Photo + Video + Exact-Expiration Rejection + Profile Contract)!");
}

main().catch((err) => {
  console.error("❌ H29.2.6 WEBCRYPTO PASSPORT INTEROP FAILED:", err);
  process.exit(1);
});
