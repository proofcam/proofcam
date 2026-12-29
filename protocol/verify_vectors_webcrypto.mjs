#!/usr/bin/env node
/**
 * ProofCam Protocol v1 — Web Crypto Parity Test.
 * Verifies `protocol/test-vectors/v1_vectors.json` using ONLY standard Web Crypto API
 * (`globalThis.crypto.subtle`), proving byte-for-byte parity between Python/Swift and Browsers!
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vec = JSON.parse(fs.readFileSync(path.join(__dirname, "test-vectors/v1_vectors.json"), "utf8"));

const hexToBytes = (hex) => Uint8Array.from(hex.match(/.{1,2}/g).map((b) => parseInt(b, 16)));
const bytesToHex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");

async function main() {
  const subtle = globalThis.crypto.subtle;
  const enc = new TextEncoder();

  // 1. HKDF-SHA256 key split parity
  const secret = hexToBytes(vec.hkdf.secret_hex);
  const salt = enc.encode(vec.hkdf.salt_utf8);
  const ikm = await subtle.importKey("raw", secret, "HKDF", false, ["deriveBits", "deriveKey"]);

  const lookupBits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info: enc.encode("proofcam-lookup-v1") },
    ikm,
    128
  );
  const lookupHex = bytesToHex(new Uint8Array(lookupBits));
  if (lookupHex !== vec.hkdf.lookup_id_hex) {
    throw new Error(`HKDF lookup_id mismatch: got ${lookupHex}, want ${vec.hkdf.lookup_id_hex}`);
  }

  const encKeyBits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info: enc.encode("proofcam-enc-v1") },
    ikm,
    256
  );
  const encKeyHex = bytesToHex(new Uint8Array(encKeyBits));
  if (encKeyHex !== vec.hkdf.receipt_enc_key_hex) {
    throw new Error(`HKDF enc_key mismatch: got ${encKeyHex}, want ${vec.hkdf.receipt_enc_key_hex}`);
  }

  // 2. AES-256-GCM decryption parity with AAD
  const aesKey = await subtle.importKey("raw", encKeyBits, { name: "AES-GCM" }, false, ["decrypt"]);
  const ptBuf = await subtle.decrypt(
    {
      name: "AES-GCM",
      iv: hexToBytes(vec.aead.nonce_hex),
      additionalData: hexToBytes(vec.aead.aad_hex),
      tagLength: 128,
    },
    aesKey,
    hexToBytes(vec.aead.ciphertext_hex)
  );
  const ptHex = bytesToHex(new Uint8Array(ptBuf));
  if (ptHex !== vec.aead.plaintext_cbor_hex) {
    throw new Error("AES-256-GCM decrypted CBOR bytes do not match test vector!");
  }

  // 3. Negative AAD tamper test (must reject!)
  let rejectedTamper = false;
  try {
    const badAad = hexToBytes(vec.aead.aad_hex);
    badAad[badAad.length - 1] ^= 0xff;
    await subtle.decrypt(
      { name: "AES-GCM", iv: hexToBytes(vec.aead.nonce_hex), additionalData: badAad, tagLength: 128 },
      aesKey,
      hexToBytes(vec.aead.ciphertext_hex)
    );
  } catch {
    rejectedTamper = true;
  }
  if (!rejectedTamper) {
    throw new Error("AES-GCM failed to reject tampered AAD!");
  }

  console.log("✅ Web Crypto parity PASSED:");
  console.log("   - HKDF lookup_id & receipt_enc_key match Python/RFC 5869 byte-for-byte");
  console.log("   - AES-256-GCM decryption & AAD tamper rejection match byte-for-byte");
}

main().catch((err) => {
  console.error("❌ Web Crypto parity FAILED:", err);
  process.exit(1);
});
