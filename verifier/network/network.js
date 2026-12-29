/**
 * ProofCam Open Network live checkpoint verifier (`verifier/network/network.js`).
 * Independently verifies the signed CheckpointV1 COSE_Sign1 in WebCrypto against our pinned
 * trust root in `trust.js` BEFORE displaying a verified checkpoint state!
 */

import {
  bytesToHex,
  cborDecode,
  hexToBytes,
  peekCoseProtectedKid,
  verifyCoseSign1Es256,
} from "/cbor_cose.js";
import { PINNED_SERVICE_KEYS, resolveTrustedServiceKey } from "/trust.js";

const treeSizeEl = document.getElementById("netTreeSize");
const logIdEl = document.getElementById("netLogId");
const cpSeqEl = document.getElementById("netCheckpointSeq");
const rootHashEl = document.getElementById("netRootHash");
const otsStatusEl = document.getElementById("netOtsStatus");
const copyBtn = document.getElementById("copyWitnessCmdBtn");
const cmdBox = document.getElementById("witnessCmdBox");

function formatOtsLabel(raw) {
  const s = String(raw || "not_submitted");
  if (s === "calendar_pending") return "Submitted";
  if (s === "proof_available") return "Proof ready";
  if (s === "bitcoin_confirmed" || s === "bitcoin_verified") return "Confirmed";
  if (s === "not_submitted") return "Pending";
  return s;
}

async function loadAndVerifyLiveCheckpoint() {
  try {
    const resp = await fetch("/api/log/checkpoint", { method: "GET", credentials: "omit" });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const cp = await resp.json();
    if (!cp.checkpoint_cose_hex) {
      treeSizeEl.textContent = "0";
      logIdEl.textContent = cp.log_id ? `${cp.log_id} (no signed checkpoints yet)` : "Empty log";
      cpSeqEl.textContent = "#0";
      rootHashEl.textContent = "Awaiting first signed checkpoint";
      otsStatusEl.textContent = formatOtsLabel(cp.ots_status);
      return;
    }

    // Independently verify CheckpointV1 COSE_Sign1 under our pinned trust root!
    const cpBytes = hexToBytes(cp.checkpoint_cose_hex);
    const kidHex = peekCoseProtectedKid(cpBytes);
    const trustedRoot = resolveTrustedServiceKey(kidHex, PINNED_SERVICE_KEYS);
    const { payloadBytes } = await verifyCoseSign1Es256(cpBytes, trustedRoot.pubkeySec1);
    const signedMap = cborDecode(payloadBytes);
    if (!(signedMap instanceof Map) || signedMap.get("v") !== 1) {
      throw new Error("Invalid signed CheckpointV1 payload");
    }
    const signedTreeSize = Number(signedMap.get("tree_size"));
    const signedSeq = Number(signedMap.get("checkpoint_seq") ?? signedMap.get("checkpoint_id"));
    const signedRootHex = bytesToHex(signedMap.get("merkle_root_sha256"));
    const signedLogId = String(signedMap.get("log_id") || "");

    treeSizeEl.textContent = String(signedTreeSize);
    logIdEl.textContent = `✓ Verified (${trustedRoot.label}) · ${signedLogId}`;
    cpSeqEl.textContent = `#${signedSeq}`;
    rootHashEl.textContent = `Signed root: ${signedRootHex.slice(0, 18)}…`;
    otsStatusEl.textContent = formatOtsLabel(cp.ots_status);
  } catch (err) {
    treeSizeEl.textContent = "—";
    logIdEl.textContent = `Checkpoint not verified (${err instanceof Error ? err.message : "unavailable"})`;
    cpSeqEl.textContent = "—";
    rootHashEl.textContent = "Signature verification failed or endpoint offline";
    otsStatusEl.textContent = "Unavailable";
  }
}

if (copyBtn && cmdBox) {
  copyBtn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(cmdBox.textContent.trim());
      copyBtn.textContent = "✓ Copied command";
    } catch {
      copyBtn.textContent = "Clipboard unavailable";
    }
  });
}

loadAndVerifyLiveCheckpoint();
