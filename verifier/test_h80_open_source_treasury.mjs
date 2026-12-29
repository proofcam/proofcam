#!/usr/bin/env node
/**
 * ProofCam H80 Open-Source Treasury Fail-Closed & Address Checksum Unit Suite.
 */

import assert from "node:assert/strict";
import { TREASURY } from "./open-source/treasury.js";
import {
  resolveActiveTreasury,
  validateBitcoinMainnetAddress,
  validateMoneroMainnetAddress,
} from "./open-source/open-source.js";

// 1. Shipped TREASURY: Bitcoin mainnet enabled with valid Bech32 checksum; Monero disabled!
assert.equal(TREASURY.bitcoin.enabled, true, "Shipped bitcoin treasury must be enabled");
assert.equal(TREASURY.bitcoin.network, "mainnet", "Shipped bitcoin treasury must be mainnet");
assert.equal(
  validateBitcoinMainnetAddress(TREASURY.bitcoin.address),
  true,
  "Shipped bitcoin treasury address must pass BIP-173/350 checksum"
);
assert.equal(TREASURY.monero.enabled, false, "Monero treasury remains disabled until configured");
const shippedActive = resolveActiveTreasury(TREASURY);
assert.equal(shippedActive.length, 1, "Shipped treasury must resolve to 1 active currency (Bitcoin)");
assert.equal(shippedActive[0].address, TREASURY.bitcoin.address);
assert.equal(shippedActive[0].qrPayload, `bitcoin:${TREASURY.bitcoin.address}`);

// Disabled config MUST still fail closed to empty array!
assert.deepEqual(
  resolveActiveTreasury({
    bitcoin: { enabled: false, network: "mainnet", address: null },
    monero: { enabled: false, network: "mainnet", address: null },
  }),
  [],
  "Disabled treasury must resolve to empty array"
);

// 2. Bitcoin BIP-173 (Bech32 v0 P2WPKH & P2WSH 2-of-3 multisig) & BIP-350 (Bech32m v1 Taproot)
const VALID_P2WPKH = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
const VALID_P2WSH = "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3";
const VALID_TAPROOT = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";

assert.equal(validateBitcoinMainnetAddress(VALID_P2WPKH), true, "Valid mainnet P2WPKH rejected");
assert.equal(validateBitcoinMainnetAddress(VALID_P2WSH), true, "Valid mainnet P2WSH (multisig) rejected");
assert.equal(validateBitcoinMainnetAddress(VALID_TAPROOT), true, "Valid mainnet Taproot rejected");

// Bad checksum, testnet, legacy, mixed-case, wrong length -> MUST REJECT!
assert.equal(validateBitcoinMainnetAddress("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"), false, "Corrupted checksum accepted");
assert.equal(validateBitcoinMainnetAddress("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"), false, "Testnet address accepted");
assert.equal(validateBitcoinMainnetAddress("BC1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"), false, "Mixed-case Bech32 accepted");
assert.equal(validateBitcoinMainnetAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"), false, "Legacy address accepted");
assert.equal(validateBitcoinMainnetAddress(""), false, "Empty BTC accepted");
assert.equal(validateBitcoinMainnetAddress(null), false, "Null BTC accepted");

// 3. Monero mainnet standard (4...) and subaddress (8...) 95-char Base58
const VALID_XMR = "4" + "A".repeat(94);
const VALID_XMR_SUB = "8" + "B".repeat(94);
assert.equal(validateMoneroMainnetAddress(VALID_XMR), true, "Valid mainnet XMR standard rejected");
assert.equal(validateMoneroMainnetAddress(VALID_XMR_SUB), true, "Valid mainnet XMR subaddress rejected");
assert.equal(validateMoneroMainnetAddress("5" + "A".repeat(94)), false, "Stagenet XMR accepted");
assert.equal(validateMoneroMainnetAddress("9" + "A".repeat(94)), false, "Testnet XMR accepted");
assert.equal(validateMoneroMainnetAddress("4" + "0".repeat(94)), false, "Invalid Base58 char '0' accepted");
assert.equal(validateMoneroMainnetAddress("4" + "A".repeat(93)), false, "94-char XMR accepted");

// 4. Fail-closed resolveActiveTreasury: enabled=true with invalid/testnet/wrong network -> empty!
assert.deepEqual(
  resolveActiveTreasury({
    bitcoin: { enabled: true, network: "testnet", address: VALID_P2WSH },
    monero: { enabled: true, network: "mainnet", address: "invalid" },
  }),
  [],
  "Misconfigured treasury must produce zero payment destinations"
);

// 5. Valid enabled config resolves cleanly with QR payload <= 106 UTF-8 bytes!
const active = resolveActiveTreasury({
  bitcoin: { enabled: true, network: "mainnet", address: VALID_P2WSH },
  monero: { enabled: true, network: "mainnet", address: VALID_XMR },
});
assert.equal(active.length, 2);
assert.equal(active[0].id, "bitcoin");
assert.equal(active[0].qrPayload, `bitcoin:${VALID_P2WSH}`);
assert.ok(new TextEncoder().encode(active[0].qrPayload).length <= 106);
assert.ok(active[0].explorerUrl.includes("mempool.space/address/"));
assert.equal(active[1].id, "monero");
assert.equal(active[1].explorerUrl, null);
assert.ok(new TextEncoder().encode(active[1].qrPayload).length <= 106);

console.log("✅ H80 OPEN-SOURCE TREASURY VALIDATION & FAIL-CLOSED SUITE PASSED!");
