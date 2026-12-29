#!/usr/bin/env node
/**
 * ProofCam Milestone H28.1 + H28.2 Cross-Language Python <-> WebCrypto Parity & Adversarial Test Suite
 * (`protocol/test_portable_bundle.mjs`).
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { bytesEqual, bytesToHex, cborDecode, hexToBytes } from "../verifier/cbor_cose.js";
import {
  decodePortableBundle,
  derivePortableKeys,
  encodePortableBundle,
} from "../verifier/portable_bundle.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const PY = process.env.PROOFCAM_PYTHON || (fs.existsSync(path.join(ROOT, ".venv/bin/python")) ? path.join(ROOT, ".venv/bin/python") : "python3");

function runPy(code, stdinObj = null) {
  return execFileSync(PY, ["-c", code], {
    cwd: ROOT,
    encoding: "utf-8",
    input: stdinObj !== null ? (typeof stdinObj === "string" ? stdinObj : JSON.stringify(stdinObj)) : undefined,
    maxBuffer: 10 * 1024 * 1024,
  }).trim();
}

async function main() {
  const secretHex = "0102030405060708090a0b0c0d0e0f10";
  const secret = hexToBytes(secretHex);
  const fixedNonceHex = "a1a2a3a4a5a6a7a8a9aaabac";
  const fixedNonce = hexToBytes(fixedNonceHex);

  const receipt = new TextEncoder().encode("SYNTHETIC_RECEIPT_COSE_BYTES_V1");
  const acceptance = new TextEncoder().encode("SYNTHETIC_ACCEPTANCE_COSE_BYTES_V1");
  const binding = new TextEncoder().encode("SYNTHETIC_CREATOR_BINDING_COSE_BYTES_V1");
  const checkpoint = new TextEncoder().encode("SYNTHETIC_CHECKPOINT_COSE_BYTES_V1");
  const sib = new Uint8Array(32).fill(0x5a);
  const cosig = new TextEncoder().encode("SYNTHETIC_WITNESS_COSIG_BYTES");
  const ots = new TextEncoder().encode("SYNTHETIC_OTS_PROOF_BYTES");

  // 1. Python deterministic portable + mirror vectors -> verify BYTE-FOR-BYTE match with WebCrypto!
  const pyOut = JSON.parse(
    runPy(
      `
import json
from protocol.portable_bundle_v1 import derive_portable_keys, encode_portable_bundle
secret = bytes.fromhex("${secretHex}")
nonce = bytes.fromhex("${fixedNonceHex}")
keys = derive_portable_keys(secret)
att = [{
    "checkpoint_cose": b"SYNTHETIC_CHECKPOINT_COSE_BYTES_V1",
    "leaf_index": 7,
    "audit_path": [bytes([0x5a]) * 32],
    "witness_cosignatures": [b"SYNTHETIC_WITNESS_COSIG_BYTES"],
    "ots_proof": b"SYNTHETIC_OTS_PROOF_BYTES",
}]
port = encode_portable_bundle(
    secret=secret,
    receipt_cose=b"SYNTHETIC_RECEIPT_COSE_BYTES_V1",
    acceptance_cose=b"SYNTHETIC_ACCEPTANCE_COSE_BYTES_V1",
    creator_binding_cose=b"SYNTHETIC_CREATOR_BINDING_COSE_BYTES_V1",
    transparency_attachments=att,
    purpose="portable",
    nonce=nonce,
    deterministic_padding_byte=0x42,
)
mir = encode_portable_bundle(
    secret=secret,
    receipt_cose=b"SYNTHETIC_RECEIPT_COSE_BYTES_V1",
    acceptance_cose=b"SYNTHETIC_ACCEPTANCE_COSE_BYTES_V1",
    creator_binding_cose=b"SYNTHETIC_CREATOR_BINDING_COSE_BYTES_V1",
    transparency_attachments=att,
    purpose="mirror",
    nonce=nonce,
    deterministic_padding_byte=0x42,
)
print(json.dumps({
    "keys": {k: v.hex() for k, v in keys.items()},
    "portable": port,
    "mirror": mir,
}))
`
    )
  );

  const jsKeys = await derivePortableKeys(secret);
  assert.equal(bytesToHex(jsKeys.lookupId), pyOut.keys.lookup_id);
  assert.equal(bytesToHex(jsKeys.evidenceKey), pyOut.keys.evidence_key);
  assert.equal(bytesToHex(jsKeys.portableKey), pyOut.keys.portable_key);
  assert.equal(bytesToHex(jsKeys.mirrorKey), pyOut.keys.mirror_key);
  assert.equal(bytesToHex(jsKeys.mirrorLookupId), pyOut.keys.mirror_lookup_id);

  const jsAtt = [{ checkpointCose: checkpoint, leafIndex: 7, auditPath: [sib], witnessCosignatures: [cosig], otsProof: ots }];
  const jsPort = await encodePortableBundle({
    secretBytes: secret,
    receiptCose: receipt,
    acceptanceCose: acceptance,
    creatorBindingCose: binding,
    transparencyAttachments: jsAtt,
    purpose: "portable",
    nonce: fixedNonce,
    deterministicPaddingByte: 0x42,
  });
  const jsMir = await encodePortableBundle({
    secretBytes: secret,
    receiptCose: receipt,
    acceptanceCose: acceptance,
    creatorBindingCose: binding,
    transparencyAttachments: jsAtt,
    purpose: "mirror",
    nonce: fixedNonce,
    deterministicPaddingByte: 0x42,
  });

  // BYTE-FOR-BYTE equality between Python and WebCrypto!
  assert.deepEqual(jsPort, pyOut.portable, "Portable envelope MUST match byte-for-byte between Python & WebCrypto!");
  assert.deepEqual(jsMir, pyOut.mirror, "Mirror envelope MUST match byte-for-byte between Python & WebCrypto!");

  // 2. Python encrypt -> WebCrypto decrypt (exact signed bytes + 8 KiB padded bucket!)
  const decJs = await decodePortableBundle(JSON.stringify(pyOut.portable), { secretBytes: secret, expectedPurpose: "portable" });
  assert.ok(bytesEqual(decJs.receiptCose, receipt));
  assert.ok(bytesEqual(decJs.acceptanceCose, acceptance));
  assert.ok(bytesEqual(decJs.creatorBindingCose, binding));
  assert.equal(decJs.paddedPayloadBytes, 8192, "Small bundle should pad to exact 8 KiB coarse bucket");
  assert.equal(decJs.transparencyAttachments.length, 1);
  assert.equal(decJs.transparencyAttachments[0].leafIndex, 7);

  // 3. WebCrypto random-nonce encrypt -> Python decrypt + verify two normal exports have fresh nonces & distinct ciphertexts!
  const jsRand1 = await encodePortableBundle({
    secretBytes: secret, receiptCose: receipt, acceptanceCose: acceptance, creatorBindingCose: binding,
  });
  const jsRand2 = await encodePortableBundle({
    secretBytes: secret, receiptCose: receipt, acceptanceCose: acceptance, creatorBindingCose: binding,
  });
  assert.notEqual(jsRand1.nonce_b64url, jsRand2.nonce_b64url, "Two exports MUST use fresh nonces!");
  assert.notEqual(jsRand1.ciphertext_b64url, jsRand2.ciphertext_b64url, "Two exports MUST produce distinct ciphertexts!");

  const pyDec = JSON.parse(
    runPy(
      `
import json, sys
from protocol.portable_bundle_v1 import decode_portable_bundle
env = json.load(sys.stdin)
out = decode_portable_bundle(env, secret=bytes.fromhex("${secretHex}"), expected_purpose="portable")
print(json.dumps({
    "receipt": out["receipt_cose"].decode("utf-8"),
    "acceptance": out["acceptance_cose"].decode("utf-8"),
    "binding": out["creator_binding_cose"].decode("utf-8"),
    "padded": out["padded_payload_bytes"],
}))
`,
      jsRand1
    )
  );
  assert.equal(pyDec.receipt, "SYNTHETIC_RECEIPT_COSE_BYTES_V1");
  assert.equal(pyDec.acceptance, "SYNTHETIC_ACCEPTANCE_COSE_BYTES_V1");
  assert.equal(pyDec.binding, "SYNTHETIC_CREATOR_BINDING_COSE_BYTES_V1");
  assert.equal(pyDec.padded, 8192);

  // 4. Adversarial rejection checks (wrong secret, wrong purpose, tampered ciphertext, tampered nonce, duplicate JSON key, unexpected field)
  const wrongSecret = hexToBytes("ffeeddccbbaa99887766554433221100");
  await assert.rejects(() => decodePortableBundle(jsPort, { secretBytes: wrongSecret, expectedPurpose: "portable" }), /object_id_hex/);
  await assert.rejects(() => decodePortableBundle(jsMir, { secretBytes: secret, expectedPurpose: "portable" }), /purpose mismatch/);
  await assert.rejects(() => decodePortableBundle(jsPort, { secretBytes: secret, expectedPurpose: "mirror" }), /purpose mismatch/);

  const badCt = { ...jsPort, ciphertext_b64url: (jsPort.ciphertext_b64url[0] === "A" ? "B" : "A") + jsPort.ciphertext_b64url.slice(1) };
  await assert.rejects(() => decodePortableBundle(badCt, { secretBytes: secret, expectedPurpose: "portable" }), /AEAD decryption failed/);

  const badNonce = { ...jsPort, nonce_b64url: (jsPort.nonce_b64url[0] === "A" ? "B" : "A") + jsPort.nonce_b64url.slice(1) };
  await assert.rejects(() => decodePortableBundle(badNonce, { secretBytes: secret, expectedPurpose: "portable" }), /AEAD decryption failed/);

  const extraField = { ...jsPort, creator_handle: "@leaked" };
  await assert.rejects(() => decodePortableBundle(extraField, { secretBytes: secret, expectedPurpose: "portable" }), /unexpected fields/);

  const dupJson = JSON.stringify(jsPort).replace('"v":1', '"v":1,"v":2');
  await assert.rejects(() => decodePortableBundle(dupJson, { secretBytes: secret, expectedPurpose: "portable" }), /Duplicate JSON key/);

  // Escaped duplicate JSON key MUST be rejected consistently in BOTH JS and Python!
  const escapedDupJson = JSON.stringify(jsPort).replace('"v":1', '"v":1,"\\u0076":2');
  await assert.rejects(() => decodePortableBundle(escapedDupJson, { secretBytes: secret, expectedPurpose: "portable" }), /Escaped|Duplicate/);
  const pyEscapedRejected = runPy(
    `
import sys
from protocol.portable_bundle_v1 import decode_portable_bundle
try:
    decode_portable_bundle(sys.stdin.read(), secret=bytes.fromhex("${secretHex}"), expected_purpose="portable")
    print("ACCEPTED")
except Exception:
    print("REJECTED")
`,
    escapedDupJson
  );
  assert.equal(pyEscapedRejected, "REJECTED", "Python must reject escaped duplicate JSON key");

  // 5. P0-1 regression: ALL SIX coarse buckets (8, 16, 32, 64, 128, 256 KiB) Python <-> WebCrypto round-trip!
  const bucketTargets = [
    { label: "8 KiB", otsSize: 0, expectBytes: 8192 },
    { label: "16 KiB", otsSize: 9000, expectBytes: 16384 },
    { label: "32 KiB", otsSize: 20000, expectBytes: 32768 },
    { label: "64 KiB", otsSize: 40000, expectBytes: 65536 },
    { label: "128 KiB", otsSize: 50000, attCount: 2, expectBytes: 131072 },
    { label: "256 KiB", otsSize: 65536, attCount: 3, expectBytes: 262144 },
  ];
  for (const b of bucketTargets) {
    const attCount = b.attCount || 1;
    const atts = Array.from({ length: attCount }, (_, idx) => ({
      checkpointCose: checkpoint,
      leafIndex: idx,
      auditPath: [sib],
      witnessCosignatures: [cosig],
      otsProof: new Uint8Array(b.otsSize).fill(0x33),
    }));
    const envJs = await encodePortableBundle({
      secretBytes: secret,
      receiptCose: receipt,
      acceptanceCose: acceptance,
      creatorBindingCose: binding,
      transparencyAttachments: atts,
      purpose: "portable",
    });
    const decJsBucket = await decodePortableBundle(envJs, { secretBytes: secret, expectedPurpose: "portable" });
    assert.equal(decJsBucket.paddedPayloadBytes, b.expectBytes, `JS ${b.label} bucket size mismatch`);
    const pyBucket = JSON.parse(
      runPy(
        `
import json, sys
from protocol.portable_bundle_v1 import decode_portable_bundle
out = decode_portable_bundle(json.load(sys.stdin), secret=bytes.fromhex("${secretHex}"), expected_purpose="portable")
print(json.dumps({"padded": out["padded_payload_bytes"], "atts": len(out["transparency_attachments"])}))
`,
        envJs
      )
    );
    assert.equal(pyBucket.padded, b.expectBytes, `Python ${b.label} bucket size mismatch`);
    assert.equal(pyBucket.atts, attCount);
  }

  // 6. Confirm existing 16 KiB default cborDecode() limit is STILL strictly preserved!
  assert.throws(() => cborDecode(new Uint8Array(16385)), /max size limit/i);

  // 7. Oversized parsed-object input (> 512 KiB) rejected before base64url decode!
  const hugeObj = { ...jsPort, ciphertext_b64url: "A".repeat(600000) };
  await assert.rejects(() => decodePortableBundle(hugeObj, { secretBytes: secret, expectedPurpose: "portable" }), /512 KiB/);

  // 8. H29.1.1 Exact Padding-Length Solver boundary regressions (Astra Round 62: 7877 B & 8110 B receipts + sweep!)
  const VALID_BUCKETS = new Set([8192, 16384, 32768, 65536, 131072, 262144]);
  for (const rSize of [7876, 7877, 7878, 8109, 8110, 8111, 8112]) {
    const synthR = new Uint8Array(rSize).fill(0x41);
    const synthA = new Uint8Array([0x42]);
    const synthB = new Uint8Array([0x43]);
    const envJs = await encodePortableBundle({
      secretBytes: secret,
      receiptCose: synthR,
      acceptanceCose: synthA,
      creatorBindingCose: synthB,
      nonce: fixedNonce,
      deterministicPaddingByte: 0x55,
    });
    const decJsB = await decodePortableBundle(envJs, { secretBytes: secret, expectedPurpose: "portable" });
    assert.ok(VALID_BUCKETS.has(decJsB.paddedPayloadBytes), `JS receipt ${rSize}B landed off-bucket: ${decJsB.paddedPayloadBytes}`);
    const pyEnv = JSON.parse(
      runPy(
        `
import json
from protocol.portable_bundle_v1 import encode_portable_bundle, decode_portable_bundle
secret = bytes.fromhex("${secretHex}")
nonce = bytes.fromhex("${fixedNonceHex}")
env = encode_portable_bundle(
    secret=secret,
    receipt_cose=bytes([0x41]) * ${rSize},
    acceptance_cose=bytes([0x42]),
    creator_binding_cose=bytes([0x43]),
    nonce=nonce,
    deterministic_padding_byte=0x55,
)
dec = decode_portable_bundle(env, secret=secret, expected_purpose="portable")
print(json.dumps({"env": env, "padded": dec["padded_payload_bytes"]}))
`
      )
    );
    assert.equal(pyEnv.padded, decJsB.paddedPayloadBytes, `Python vs JS bucket mismatch for receipt ${rSize}B`);
    assert.deepEqual(envJs, pyEnv.env, `Python vs JS byte-for-byte mismatch at padding boundary ${rSize}B`);
  }

  // 9. H29.1.1 Cross-language leaf_index boundary vectors (23..Number.MAX_SAFE_INTEGER) + rejection of 2^53!
  const leafBoundaries = [0, 23, 24, 255, 256, 65535, 65536, 4294967295, 4294967296, 9007199254740991];
  const { createHash } = await import("node:crypto");
  const leafHashes = {};
  for (const li of leafBoundaries) {
    const attJs = [{ checkpointCose: checkpoint, leafIndex: li, auditPath: [sib], witnessCosignatures: [cosig], otsProof: ots }];
    const envJs = await encodePortableBundle({
      secretBytes: secret,
      receiptCose: receipt,
      acceptanceCose: acceptance,
      creatorBindingCose: binding,
      transparencyAttachments: attJs,
      purpose: "portable",
      nonce: fixedNonce,
      deterministicPaddingByte: 0x42,
    });
    const decJsL = await decodePortableBundle(envJs, { secretBytes: secret, expectedPurpose: "portable" });
    assert.equal(decJsL.transparencyAttachments[0].leafIndex, li, `JS leafIndex roundtrip mismatch for ${li}`);
    const pyLeaf = JSON.parse(
      runPy(
        `
import json
from protocol.portable_bundle_v1 import encode_portable_bundle, decode_portable_bundle
secret = bytes.fromhex("${secretHex}")
nonce = bytes.fromhex("${fixedNonceHex}")
att = [{
    "checkpoint_cose": b"SYNTHETIC_CHECKPOINT_COSE_BYTES_V1",
    "leaf_index": ${li},
    "audit_path": [bytes([0x5a]) * 32],
    "witness_cosignatures": [b"SYNTHETIC_WITNESS_COSIG_BYTES"],
    "ots_proof": b"SYNTHETIC_OTS_PROOF_BYTES",
}]
env = encode_portable_bundle(
    secret=secret,
    receipt_cose=b"SYNTHETIC_RECEIPT_COSE_BYTES_V1",
    acceptance_cose=b"SYNTHETIC_ACCEPTANCE_COSE_BYTES_V1",
    creator_binding_cose=b"SYNTHETIC_CREATOR_BINDING_COSE_BYTES_V1",
    transparency_attachments=att,
    purpose="portable",
    nonce=nonce,
    deterministic_padding_byte=0x42,
)
dec = decode_portable_bundle(env, secret=secret, expected_purpose="portable")
print(json.dumps({"env": env, "leaf_index": dec["transparency_attachments"][0]["leaf_index"]}))
`
      )
    );
    assert.equal(pyLeaf.leaf_index, li, `Python leaf_index roundtrip mismatch for ${li}`);
    assert.deepEqual(envJs, pyLeaf.env, `Python vs JS ciphertext mismatch for leaf_index=${li}`);
    leafHashes[li] = createHash("sha256").update(envJs.ciphertext_b64url).digest("hex");
  }
  // Reject 2^53 (9007199254740992) in both JS and Python
  await assert.rejects(
    () =>
      encodePortableBundle({
        secretBytes: secret,
        receiptCose: receipt,
        acceptanceCose: acceptance,
        creatorBindingCose: binding,
        transparencyAttachments: [{ checkpointCose: checkpoint, leafIndex: 9007199254740992 }],
      }),
    /leaf_index/
  );
  const pyOverSafe = runPy(`
from protocol.portable_bundle_v1 import encode_portable_bundle
try:
    encode_portable_bundle(
        secret=bytes.fromhex("${secretHex}"),
        receipt_cose=b"R",
        acceptance_cose=b"A",
        creator_binding_cose=b"B",
        transparency_attachments=[{"checkpoint_cose": b"C", "leaf_index": 2**53}],
    )
    print("ACCEPTED")
except ValueError:
    print("REJECTED")
`);
  assert.equal(pyOverSafe, "REJECTED", "Python must reject leaf_index == 2^53");

  // 10. H29.1.1 Canonical Base64URL & Non-minimal CBOR rejection checks
  const paddedNonceEnv = { ...jsPort, nonce_b64url: jsPort.nonce_b64url + "==" };
  await assert.rejects(() => decodePortableBundle(paddedNonceEnv, { secretBytes: secret, expectedPurpose: "portable" }), /nonce_b64url/);
  const stdB64CtEnv = { ...jsPort, ciphertext_b64url: jsPort.ciphertext_b64url.replace(/-/g, "+").replace(/_/g, "/") };
  if (stdB64CtEnv.ciphertext_b64url !== jsPort.ciphertext_b64url) {
    await assert.rejects(() => decodePortableBundle(stdB64CtEnv, { secretBytes: secret, expectedPurpose: "portable" }), /Non-canonical/);
  }
  assert.throws(() => cborDecode(Uint8Array.of(0x18, 0x05)), /Non-minimal/);
  assert.throws(() => cborDecode(Uint8Array.of(0x19, 0x00, 0x20)), /Non-minimal/);
  assert.throws(() => cborDecode(Uint8Array.of(0x1b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00)), /Non-minimal/);

  console.log("  Leaf boundary SHA-256 (4294967296):", leafHashes[4294967296]);
  console.log("  Leaf boundary SHA-256 (9007199254740991):", leafHashes[9007199254740991]);
  console.log("✅ H28.1 + H28.2 + H29.1.1 PROOFCAM PASSPORT PYTHON <-> WEBCRYPTO PARITY & ADVERSARIAL SUITE PASSED (byte-for-byte vectors + ALL 6 buckets + exact padding solver + leaf_index 0..2^53-1 + canonical b64url/CBOR)!");
}

main().catch((err) => {
  console.error("❌ H28 PORTABLE BUNDLE TEST FAILED:", err);
  process.exit(1);
});
