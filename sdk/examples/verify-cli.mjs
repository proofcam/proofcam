#!/usr/bin/env node
/**
 * ProofCam Open-Source L2 Developer Example CLI (`sdk/examples/verify-cli.mjs`)
 *
 * Demonstrates zero-upload local verification of a photo or ProofCam share link
 * using the ProofCam L1 Verification SDK.
 *
 * Security best practices:
 * - Reads capability-bearing share links via `--link-stdin` so `#s=<secret>` never enters shell history/argv!
 * - Supports `--trust-manifest <file.json>` for operator-provisioned public service root keys in production/staging.
 *
 * Usage:
 *   node sdk/examples/verify-cli.mjs --env development --base-url http://127.0.0.1:7359 --photo protocol/test-vectors/tilewm-v2.1/private-exact/export.jpg
 *   node sdk/examples/verify-cli.mjs --env development --base-url http://127.0.0.1:7359 --link-stdin < /path/to/protected-link.txt
 */

import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { ProofCamL1Client } from "../js/proofcam-sdk.mjs";
import { hexToBytes } from "../../verifier/cbor_cose.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");

function parseArgs(argv) {
  const out = { env: "production", baseUrl: "https://proofcam.me", mirrors: [], linkStdin: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--env") out.env = argv[++i];
    else if (a === "--base-url") out.baseUrl = argv[++i];
    else if (a === "--mirror") out.mirrors.push(argv[++i]);
    else if (a === "--photo") out.photo = argv[++i];
    else if (a === "--link-stdin") out.linkStdin = true;
    else if (a === "--trust-manifest") out.trustManifest = argv[++i];
  }
  return out;
}

function loadPublicTrustManifest(manifestPath) {
  const raw = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const keys = raw.keys || raw;
  const registry = {};
  for (const [kid, entry] of Object.entries(keys)) {
    if (entry.private_key_pem || entry.privateKey || entry.d) {
      throw new Error("Refusing trust manifest containing private key material; public keys only!");
    }
    const normKid = String(kid).toLowerCase();
    const sec1Hex = String(entry.pubkey_sec1_hex || entry.pubkeySec1Hex || "");
    if (!/^[0-9a-f]{130}$/i.test(sec1Hex) || !sec1Hex.startsWith("04")) {
      throw new Error(`Invalid uncompressed P-256 public key for kid ${normKid}`);
    }
    registry[normKid] = Object.freeze({
      kidHex: normKid,
      label: String(entry.label || `Provisioned Root ${normKid.slice(0, 8)}`),
      isTestRoot: Boolean(entry.is_test_root),
      status: String(entry.status || "active"),
      pubkeySec1: hexToBytes(sec1Hex),
    });
  }
  return Object.freeze(registry);
}

function decodeImageRgba(imagePath) {
  const py = fs.existsSync(path.join(ROOT, ".venv/bin/python")) ? path.join(ROOT, ".venv/bin/python") : "python3";
  const res = spawnSync(py, [
    "-c",
    `import sys; from PIL import Image; im = Image.open(sys.argv[1]).convert("RGBA"); sys.stdout.buffer.write(f"{im.width},{im.height}\\n".encode() + im.tobytes())`,
    imagePath,
  ], { maxBuffer: 64 * 1024 * 1024 });
  if (res.status !== 0) {
    throw new Error(`Failed to decode image ${imagePath}`);
  }
  const buf = res.stdout;
  const nl = buf.indexOf(10);
  const [width, height] = buf.subarray(0, nl).toString("utf8").split(",").map(Number);
  return { width, height, rgba: new Uint8Array(buf.subarray(nl + 1)) };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  let shareLink = null;
  if (args.linkStdin) {
    shareLink = fs.readFileSync(0, "utf8").trim();
  }
  if (!args.photo && !shareLink) {
    console.error("Usage: node sdk/examples/verify-cli.mjs [--env production|staging|development] [--base-url URL] [--mirror URL] [--trust-manifest FILE] (--photo FILE | --link-stdin)");
    process.exit(2);
  }

  const trustRegistry = args.trustManifest ? loadPublicTrustManifest(args.trustManifest) : null;
  const client = new ProofCamL1Client({
    environment: args.env,
    baseUrl: args.baseUrl,
    mirrors: args.mirrors,
    trustRegistry,
  });

  if (args.photo) {
    const fileBytes = new Uint8Array(fs.readFileSync(args.photo));
    const { width, height, rgba } = decodeImageRgba(args.photo);
    const res = await client.verifyPhotoPixels({ rgba, width, height, fileBytes, shareLink });
    console.log(JSON.stringify({
      verdict: res.verdict,
      exactFileMatch: res.exactFileMatch,
      creator: res.creator?.handle ?? null,
      findings: res.findings,
      servedFrom: res.servedFrom ?? null,
    }, null, 2));
  } else {
    const rec = await client.verifyShareLink(shareLink);
    console.log(JSON.stringify({
      found: rec.found,
      creator: rec.creator?.handle ?? null,
      officialLinks: rec.creator?.officialLinks ?? [],
      deviceTrust: rec.deviceTrust?.status ?? null,
      transparencyStatus: rec.transparencyStatus ?? null,
      timestampStatus: rec.timestampStatus ?? null,
    }, null, 2));
  }
}

main().catch((err) => {
  // Never echo raw capability secrets in stderr output
  const msg = String(err instanceof Error ? err.message : err).replace(/#s=[A-Za-z0-9_-]+/g, "#s=[REDACTED]");
  console.error("Verification failed:", msg);
  process.exit(1);
});
