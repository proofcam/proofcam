/**
 * ProofCam Open-Source & Voluntary Community Treasury Controller (`verifier/open-source/open-source.js`).
 *
 * Strict CSP, zero external requests, zero `innerHTML`:
 * - Validates Bitcoin mainnet Bech32 (BIP-173) / Bech32m (BIP-350) checksums locally.
 * - Validates Monero mainnet standard/subaddress format locally.
 * - Renders 244x244 crisp local QR codes via `/creator/qr_local.js` (0 third-party CDNs).
 * - Fails closed: missing, disabled, testnet, or invalid addresses NEVER render a payment destination.
 */

import { TREASURY } from "./treasury.js";
import { encodeQrMatrix } from "../creator/qr_local.js";

const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function bech32Polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) chk ^= BECH32_GEN[i];
    }
  }
  return chk >>> 0;
}

function bech32HrpExpand(hrp) {
  const out = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >>> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

function convertBits(data, fromBits, toBits) {
  let acc = 0;
  let bits = 0;
  const ret = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    if (value < 0 || value >>> fromBits !== 0) return null;
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >>> bits) & maxv);
    }
  }
  if (bits >= fromBits) return null;
  if (((acc << (toBits - bits)) & maxv) !== 0) return null;
  return ret;
}

/**
 * Validates a Bitcoin mainnet SegWit/Taproot address (`bc1q...` or `bc1p...`) with full BIP-173/350 checksum.
 */
export function validateBitcoinMainnetAddress(raw) {
  if (typeof raw !== "string") return false;
  const s = raw.trim();
  if (s.length < 14 || s.length > 90) return false;
  // Reject mixed case
  if (s !== s.toLowerCase() && s !== s.toUpperCase()) return false;
  const lower = s.toLowerCase();
  const sep = lower.lastIndexOf("1");
  if (sep < 1 || sep + 7 > lower.length) return false;
  const hrp = lower.slice(0, sep);
  if (hrp !== "bc") return false;

  const data = [];
  for (let i = sep + 1; i < lower.length; i++) {
    const idx = BECH32_CHARSET.indexOf(lower[i]);
    if (idx === -1) return false;
    data.push(idx);
  }

  const checksum = bech32Polymod([...bech32HrpExpand(hrp), ...data]);
  const witnessVersion = data[0];
  if (witnessVersion > 16) return false;
  if (witnessVersion === 0 && checksum !== BECH32_CONST) return false;
  if (witnessVersion >= 1 && checksum !== BECH32M_CONST) return false;

  const program = convertBits(data.slice(1, -6), 5, 8);
  if (!program || program.length < 2 || program.length > 40) return false;
  if (witnessVersion === 0 && program.length !== 20 && program.length !== 32) return false;
  if (witnessVersion === 1 && program.length !== 32) return false;
  return true;
}

/**
 * Validates a Monero mainnet standard (prefix `4`) or subaddress (prefix `8`) 95-char Base58 string.
 */
export function validateMoneroMainnetAddress(raw) {
  if (typeof raw !== "string") return false;
  const s = raw.trim();
  if (s.length !== 95) return false;
  if (s[0] !== "4" && s[0] !== "8") return false;
  return /^[1-9A-HJ-NP-Za-km-z]{95}$/.test(s);
}

/**
 * Resolves only valid, enabled mainnet entries from a treasury config object.
 * Guarantees invalid/missing/testnet entries NEVER surface a payment destination.
 */
export function resolveActiveTreasury(cfg) {
  const active = [];
  if (!cfg || typeof cfg !== "object") return active;

  const btc = cfg.bitcoin;
  if (
    btc &&
    btc.enabled === true &&
    btc.network === "mainnet" &&
    validateBitcoinMainnetAddress(btc.address)
  ) {
    const addr = btc.address.trim();
    const uri = `bitcoin:${addr}`;
    active.push({
      id: "bitcoin",
      label: "Bitcoin (BTC)",
      networkLabel: "Bitcoin Mainnet (Native SegWit)",
      address: addr,
      qrPayload: new TextEncoder().encode(uri).length <= 106 ? uri : addr,
      explorerUrl: `https://mempool.space/address/${encodeURIComponent(addr)}`,
      explorerLabel: "View address on mempool.space ↗",
      auditNote: "This public link shows on-chain activity for this specific address only and may not represent the entire project treasury.",
    });
  }

  const xmr = cfg.monero;
  if (
    xmr &&
    xmr.enabled === true &&
    xmr.network === "mainnet" &&
    validateMoneroMainnetAddress(xmr.address)
  ) {
    const addr = xmr.address.trim();
    active.push({
      id: "monero",
      label: "Monero (XMR)",
      networkLabel: "Monero Mainnet",
      address: addr,
      qrPayload: addr,
      explorerUrl: null,
      explorerLabel: null,
      auditNote: "Monero transactions are private by design and are not publicly enumerable on a block explorer.",
    });
  }

  return active;
}

function drawQrCanvas(canvas, payload) {
  const qr = encodeQrMatrix(payload);
  const totalModules = qr.size + qr.quietZone * 2;
  const targetPx = 244;
  const scale = Math.max(2, Math.floor(targetPx / totalModules));
  const renderedSize = totalModules * scale;
  const offset = Math.floor((targetPx - renderedSize) / 2);

  canvas.width = targetPx;
  canvas.height = targetPx;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#FFFFFF";
  ctx.fillRect(0, 0, targetPx, targetPx);
  ctx.fillStyle = "#171929";

  for (let r = 0; r < qr.size; r++) {
    for (let c = 0; c < qr.size; c++) {
      if (qr.modules[r][c]) {
        ctx.fillRect(
          offset + (c + qr.quietZone) * scale,
          offset + (r + qr.quietZone) * scale,
          scale,
          scale
        );
      }
    }
  }
}

function renderTreasuryMount(mount, cfg) {
  if (!mount) return;
  mount.replaceChildren();
  const entries = resolveActiveTreasury(cfg);

  if (entries.length === 0) {
    const box = document.createElement("div");
    box.className = "treasury-pending";
    box.id = "treasuryPendingBox";

    const title = document.createElement("p");
    title.className = "treasury-pending-title";
    title.textContent = "Community treasury coming soon.";

    const body = document.createElement("p");
    body.className = "treasury-pending-copy";
    body.textContent = "We're finishing a secure receiving setup. No contributions are being accepted yet.";

    box.append(title, body);
    mount.append(box);
    return;
  }

  let selectedIdx = 0;
  const tabRow = document.createElement("div");
  tabRow.className = "treasury-tabs";
  tabRow.setAttribute("role", "tablist");
  tabRow.setAttribute("aria-label", "Choose cryptocurrency");

  const panel = document.createElement("div");
  panel.className = "treasury-active-panel";
  panel.id = "treasuryActivePanel";

  const renderPanel = () => {
    const entry = entries[selectedIdx];
    panel.replaceChildren();

    const qrFrame = document.createElement("div");
    qrFrame.className = "treasury-qr-frame";
    const canvas = document.createElement("canvas");
    canvas.className = "treasury-qr-canvas";
    canvas.setAttribute("role", "img");
    canvas.setAttribute("aria-label", `${entry.label} receiving QR code`);
    drawQrCanvas(canvas, entry.qrPayload);
    qrFrame.append(canvas);

    const details = document.createElement("div");
    details.className = "treasury-details";

    const netBadge = document.createElement("span");
    netBadge.className = "treasury-net-badge";
    netBadge.textContent = entry.networkLabel;

    const addrBox = document.createElement("code");
    addrBox.className = "treasury-address";
    addrBox.id = "treasuryAddressText";
    addrBox.textContent = entry.address;

    const actions = document.createElement("div");
    actions.className = "treasury-actions";

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "treasury-copy-btn";
    copyBtn.textContent = "Copy address";
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(entry.address);
        copyBtn.textContent = "✓ Address copied";
        setTimeout(() => { copyBtn.textContent = "Copy address"; }, 2200);
      } catch {
        copyBtn.textContent = "Select & copy above";
      }
    });
    actions.append(copyBtn);

    if (entry.explorerUrl) {
      const expLink = document.createElement("a");
      expLink.className = "treasury-explorer-link";
      expLink.href = entry.explorerUrl;
      expLink.target = "_blank";
      expLink.rel = "noopener noreferrer";
      expLink.textContent = entry.explorerLabel;
      actions.append(expLink);
    }

    const auditNote = document.createElement("p");
    auditNote.className = "treasury-footnote";
    auditNote.textContent = entry.auditNote;

    const warnNote = document.createElement("p");
    warnNote.className = "treasury-footnote";
    warnNote.textContent = "Cryptocurrency transfers are irreversible and non-refundable. ProofCam is not a tax-exempt charity and contributions are not tax-deductible.";

    details.append(netBadge, addrBox, actions, auditNote, warnNote);
    panel.append(qrFrame, details);
  };

  if (entries.length > 1) {
    entries.forEach((entry, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.role = "tab";
      btn.className = idx === 0 ? "treasury-tab active" : "treasury-tab";
      btn.setAttribute("aria-selected", idx === 0 ? "true" : "false");
      btn.textContent = entry.label;
      btn.addEventListener("click", () => {
        selectedIdx = idx;
        for (const [i, child] of Array.from(tabRow.children).entries()) {
          const on = i === idx;
          child.classList.toggle("active", on);
          child.setAttribute("aria-selected", on ? "true" : "false");
        }
        renderPanel();
      });
      tabRow.append(btn);
    });
    mount.append(tabRow);
  }

  mount.append(panel);
  renderPanel();
}

if (typeof document !== "undefined") {
  const mount = document.getElementById("treasuryMount");
  if (mount) {
    renderTreasuryMount(mount, TREASURY);
  }
}
