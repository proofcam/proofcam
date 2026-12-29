/**
 * ProofCam Collectible Creator Verification Card Renderer (`verifier/creator/creator_card.js` — Milestone H32.1).
 *
 * Designed to Astra Round 72 Film Candy specification:
 * - Three launch editions: `butter` (Butter Pop), `midnight` (Midnight Film), `raspberry` (Raspberry Soda)
 * - Four export formats: `story` (1080×1920 with 14% top / 22% bottom safe zones), `square` (1080×1080),
 *   `portrait` (1080×1350), and vector `svg`.
 * - Encodes ONLY canonical public profile URL (`https://proofcam.me/@<handle>`) via local ISO/IEC 18004 QR
 *   with a mandatory 4-module quiet zone on a high-contrast `#FFFAEF` panel.
 * - Security invariants: strict canonical handle validation, plain-text rendering ONLY (zero HTML/SVG injection),
 *   zero creator IDs, zero lookup IDs, zero secrets, never displays an unconditional "real person" seal.
 */

import { encodeQrMatrix } from "/creator/qr_local.js";

const CANONICAL_HANDLE_RE = /^@[A-Za-z0-9._-]{2,32}$/;

export const CARD_EDITIONS = Object.freeze({
  butter: Object.freeze({
    id: "butter",
    name: "Butter Pop",
    bg: "#FFD84A",
    cardBg: "#FFFAEF",
    ink: "#201C32",
    subInk: "#545066",
    accent: "#FA95C9",
    accentInk: "#201C32",
    ctaBg: "#5037CF",
    ctaInk: "#FFFAEF",
    sparkle: "#5037CF",
    border: "#201C32",
    qrTileBg: "#FFFAEF",
    qrDark: "#201C32",
    perforations: false,
  }),
  midnight: Object.freeze({
    id: "midnight",
    name: "Midnight Film",
    bg: "#171929",
    cardBg: "#262A43",
    ink: "#FFF8EA",
    subInk: "#C7C3D9",
    accent: "#AE9AFF",
    accentInk: "#171929",
    ctaBg: "#8DE8CA",
    ctaInk: "#171929",
    sparkle: "#8DE8CA",
    border: "#FFF8EA",
    qrTileBg: "#FFFAEF",
    qrDark: "#171929",
    perforations: true,
  }),
  raspberry: Object.freeze({
    id: "raspberry",
    name: "Raspberry Soda",
    bg: "#FA95C9",
    cardBg: "#FFF4EB",
    ink: "#201C32",
    subInk: "#545066",
    accent: "#5037CF",
    accentInk: "#FFFFFF",
    ctaBg: "#201C32",
    ctaInk: "#FFFAEF",
    sparkle: "#FFD84A",
    border: "#201C32",
    qrTileBg: "#FFFAEF",
    qrDark: "#201C32",
    perforations: false,
  }),
});

export const CARD_FORMATS = Object.freeze({
  story: Object.freeze({ id: "story", label: "Story 9:16", width: 1080, height: 1920 }),
  square: Object.freeze({ id: "square", label: "Square", width: 1080, height: 1080 }),
  portrait: Object.freeze({ id: "portrait", label: "Portrait", width: 1080, height: 1350 }),
});

export function normalizeCanonicalHandle(rawHandle) {
  const trimmed = String(rawHandle || "").trim();
  const withAt = trimmed.startsWith("@") ? trimmed : `@${trimmed}`;
  if (!CANONICAL_HANDLE_RE.test(withAt)) {
    throw new Error("Invalid canonical ProofCam creator handle");
  }
  return withAt;
}

export function buildCanonicalProfileUrl(handle, origin = "https://proofcam.me") {
  const canonical = normalizeCanonicalHandle(handle);
  const bare = canonical.slice(1);
  const base = String(origin || "https://proofcam.me").replace(/\/+$/, "");
  return `${base}/@${bare}`;
}

function escapeXml(text) {
  return String(text || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function getCardLayout(formatId) {
  const fmt = CARD_FORMATS[formatId] || CARD_FORMATS.story;
  const { width: W, height: H } = fmt;
  if (fmt.id === "story") {
    // Strictly outside top 14% (269px) and bottom 22% (422px) Story UI exclusion zones!
    const topSafe = Math.round(H * 0.145);
    const botSafe = Math.round(H * 0.225);
    const cardW = 860;
    const cardH = H - topSafe - botSafe; // ~1210px
    return {
      W, H,
      cardX: (W - cardW) / 2,
      cardY: topSafe,
      cardW,
      cardH,
      qrBoxSize: 430,
      headlineSize: 54,
      handleSize: 66,
      urlSize: 28,
      subSize: 27,
    };
  }
  if (fmt.id === "portrait") {
    const cardW = 880;
    const cardH = 1150;
    return {
      W, H,
      cardX: (W - cardW) / 2,
      cardY: (H - cardH) / 2,
      cardW,
      cardH,
      qrBoxSize: 410,
      headlineSize: 50,
      handleSize: 62,
      urlSize: 27,
      subSize: 26,
    };
  }
  // Square 1080×1080
  const cardW = 900;
  const cardH = 920;
  return {
    W, H,
    cardX: (W - cardW) / 2,
    cardY: (H - cardH) / 2,
    cardW,
    cardH,
    qrBoxSize: 330,
    headlineSize: 44,
    handleSize: 54,
    urlSize: 25,
    subSize: 24,
  };
}

function drawFourPointStarCanvas(ctx, cx, cy, outerR, innerR, color, strokeColor) {
  ctx.beginPath();
  for (let i = 0; i < 8; i++) {
    const ang = (i * Math.PI) / 4 - Math.PI / 2;
    const r = i % 2 === 0 ? outerR : innerR;
    const x = cx + Math.cos(ang) * r;
    const y = cy + Math.sin(ang) * r;
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  }
  ctx.closePath();
  ctx.fillStyle = color;
  ctx.fill();
  if (strokeColor) {
    ctx.lineWidth = 3;
    ctx.strokeStyle = strokeColor;
    ctx.stroke();
  }
}

function starPathSvg(cx, cy, outerR, innerR) {
  const pts = [];
  for (let i = 0; i < 8; i++) {
    const ang = (i * Math.PI) / 4 - Math.PI / 2;
    const r = i % 2 === 0 ? outerR : innerR;
    pts.push(`${(cx + Math.cos(ang) * r).toFixed(1)},${(cy + Math.sin(ang) * r).toFixed(1)}`);
  }
  return `M${pts.join(" L")} Z`;
}

/**
 * Renders the personalized ProofCam Creator Card onto an HTMLCanvasElement (at native export resolution!).
 */
export function renderCreatorCardToCanvas(canvas, {
  handle,
  edition = "butter",
  format = "story",
  profileOrigin = "https://proofcam.me",
}) {
  const canonical = normalizeCanonicalHandle(handle);
  const url = buildCanonicalProfileUrl(canonical, profileOrigin);
  const ed = CARD_EDITIONS[edition] || CARD_EDITIONS.butter;
  const L = getCardLayout(format);
  const qr = encodeQrMatrix(url);

  canvas.width = L.W;
  canvas.height = L.H;
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("Canvas 2D context unavailable");

  // 1. Background canvas
  ctx.fillStyle = ed.bg;
  ctx.fillRect(0, 0, L.W, L.H);

  // Subtle geometric accents / Midnight Film sprocket perforations
  if (ed.perforations) {
    ctx.fillStyle = "rgba(255, 248, 234, 0.14)";
    for (let y = 36; y < L.H - 36; y += 64) {
      ctx.beginPath();
      ctx.roundRect(22, y, 26, 38, 7);
      ctx.roundRect(L.W - 48, y, 26, 38, 7);
      ctx.fill();
    }
  } else {
    drawFourPointStarCanvas(ctx, 110, 110, 26, 10, ed.sparkle, ed.border);
    drawFourPointStarCanvas(ctx, L.W - 110, L.H - 110, 30, 12, ed.sparkle, ed.border);
  }

  // 2. Hard offset editorial shadow + collectible ticket card
  ctx.save();
  ctx.fillStyle = ed.id === "midnight" ? "rgba(0,0,0,0.55)" : "#201C32";
  ctx.beginPath();
  ctx.roundRect(L.cardX + 14, L.cardY + 14, L.cardW, L.cardH, 44);
  ctx.fill();

  ctx.fillStyle = ed.cardBg;
  ctx.beginPath();
  ctx.roundRect(L.cardX, L.cardY, L.cardW, L.cardH, 44);
  ctx.fill();
  ctx.lineWidth = 6;
  ctx.strokeStyle = ed.border;
  ctx.stroke();
  ctx.restore();

  const cx = L.cardX + L.cardW / 2;

  // 3. Header row inside ticket: ProofCam camera mark + wordmark + tilted edition stamp
  const hdrY = L.cardY + 78;
  ctx.save();
  ctx.beginPath();
  ctx.roundRect(L.cardX + 54, hdrY - 30, 56, 56, 16);
  ctx.fillStyle = "#FFD84A";
  ctx.fill();
  ctx.lineWidth = 4;
  ctx.strokeStyle = "#201C32";
  ctx.stroke();
  ctx.beginPath();
  ctx.arc(L.cardX + 82, hdrY - 2, 13, 0, Math.PI * 2);
  ctx.fillStyle = "#201C32";
  ctx.fill();
  ctx.beginPath();
  ctx.arc(L.cardX + 86, hdrY - 6, 4.5, 0, Math.PI * 2);
  ctx.fillStyle = "#FFFAEF";
  ctx.fill();

  ctx.fillStyle = ed.ink;
  ctx.font = '800 36px "Plus Jakarta Sans", system-ui, -apple-system, sans-serif';
  ctx.textAlign = "left";
  ctx.textBaseline = "middle";
  ctx.fillText("proofcam", L.cardX + 126, hdrY - 1);
  ctx.restore();

  // Tilted ticket stamp on right
  ctx.save();
  ctx.translate(L.cardX + L.cardW - 140, hdrY - 2);
  ctx.rotate(-0.07);
  ctx.beginPath();
  ctx.roundRect(-92, -22, 184, 44, 22);
  ctx.fillStyle = ed.accent;
  ctx.fill();
  ctx.lineWidth = 3.5;
  ctx.strokeStyle = ed.border;
  ctx.stroke();
  ctx.fillStyle = ed.accentInk;
  ctx.font = '800 18px ui-monospace, SFMono-Regular, Menlo, monospace';
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.fillText("PROOFILE CARD", 0, 1);
  ctx.restore();

  // 4. Headline & Canonical Handle (auto-fit font for long handles up to 32 chars)
  const headlineY = hdrY + (format === "square" ? 78 : 106);
  ctx.fillStyle = ed.ink;
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.font = `900 ${L.headlineSize}px "Plus Jakarta Sans", system-ui, -apple-system, sans-serif`;
  ctx.fillText("MY PROOFILE.", cx, headlineY);

  const handleY = headlineY + (format === "square" ? 64 : 80);
  let handlePx = L.handleSize;
  const maxTextW = L.cardW - 108;
  while (handlePx > 20) {
    ctx.font = `800 ${handlePx}px "Plus Jakarta Sans", system-ui, -apple-system, sans-serif`;
    if (ctx.measureText(canonical).width <= maxTextW) break;
    handlePx -= 2;
  }
  ctx.fillStyle = ed.id === "midnight" ? ed.accent : ed.ink;
  ctx.fillText(canonical, cx, handleY, maxTextW);

  // 5. High-contrast Cream QR Code Panel with guaranteed >= 4-module quiet zone!
  const qrTop = handleY + (format === "square" ? 42 : 60);
  const qrX = Math.round(cx - L.qrBoxSize / 2);
  ctx.save();
  ctx.beginPath();
  ctx.roundRect(qrX, qrTop, L.qrBoxSize, L.qrBoxSize, 28);
  ctx.fillStyle = ed.qrTileBg;
  ctx.fill();
  ctx.lineWidth = 5;
  ctx.strokeStyle = ed.border;
  ctx.stroke();

  const totalMods = qr.size + qr.quietZone * 2;
  const modPx = Math.floor((L.qrBoxSize - 24) / totalMods);
  const qrDrawSize = modPx * totalMods;
  const qOriginX = Math.round(cx - qrDrawSize / 2);
  const qOriginY = Math.round(qrTop + (L.qrBoxSize - qrDrawSize) / 2);

  ctx.fillStyle = ed.qrDark;
  for (let r = 0; r < qr.size; r++) {
    for (let c = 0; c < qr.size; c++) {
      if (qr.modules[r][c]) {
        ctx.fillRect(
          qOriginX + (c + qr.quietZone) * modPx,
          qOriginY + (r + qr.quietZone) * modPx,
          modPx,
          modPx
        );
      }
    }
  }
  ctx.restore();

  // 6. Canonical display URL beneath QR
  const displayUrl = url.replace(/^https?:\/\//, "");
  const urlY = qrTop + L.qrBoxSize + (format === "square" ? 38 : 50);
  ctx.fillStyle = ed.ink;
  let urlPx = L.urlSize;
  while (urlPx > 16) {
    ctx.font = `700 ${urlPx}px ui-monospace, SFMono-Regular, Menlo, monospace`;
    if (ctx.measureText(displayUrl).width <= maxTextW) break;
    urlPx -= 2;
  }
  ctx.fillText(displayUrl, cx, urlY);

  // 7. Perforated ticket tear line
  const tearY = urlY + (format === "square" ? 34 : 46);
  ctx.save();
  ctx.setLineDash([12, 14]);
  ctx.lineWidth = 4;
  ctx.strokeStyle = ed.id === "midnight" ? "rgba(255,248,234,0.32)" : "rgba(32,28,50,0.3)";
  ctx.beginPath();
  ctx.moveTo(L.cardX + 42, tearY);
  ctx.lineTo(L.cardX + L.cardW - 42, tearY);
  ctx.stroke();
  ctx.restore();

  // 8. Prominent proofcam.me CTA pill (H49.1) + honest Proofile footer
  const ctaPillW = Math.min(L.cardW - 108, format === "square" ? 720 : 736);
  const ctaPillH = format === "square" ? 74 : 84;
  const ctaPillX = Math.round(cx - ctaPillW / 2);
  const ctaPillY = tearY + (format === "square" ? 24 : 34);
  ctx.save();
  ctx.beginPath();
  ctx.roundRect(ctaPillX, ctaPillY, ctaPillW, ctaPillH, ctaPillH / 2);
  ctx.fillStyle = ed.ctaBg;
  ctx.fill();
  ctx.lineWidth = 4;
  ctx.strokeStyle = ed.border;
  ctx.stroke();
  ctx.fillStyle = ed.ctaInk;
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.font = `800 ${format === "square" ? 25 : 27}px "Plus Jakarta Sans", system-ui, -apple-system, sans-serif`;
  ctx.fillText("Check photos & videos at proofcam.me ↗", cx, ctaPillY + ctaPillH / 2 + 1, ctaPillW - 44);
  ctx.restore();

  const footY = L.cardY + L.cardH - (format === "square" ? 36 : 44);
  ctx.fillStyle = ed.ink;
  ctx.font = '800 20px ui-monospace, SFMono-Regular, Menlo, monospace';
  ctx.textAlign = "left";
  ctx.fillText("PROOFCAM PROOFILE", L.cardX + 56, footY);
  drawFourPointStarCanvas(ctx, L.cardX + L.cardW - 76, footY, 18, 7, ed.sparkle, ed.border);

  return { width: L.W, height: L.H, url, handle: canonical, edition: ed.id, format };
}

/**
 * Generates a pure self-contained vector SVG of the Creator Card (safe XML escaping, zero external resources).
 */
export function buildCreatorCardSvg({
  handle,
  edition = "butter",
  format = "portrait",
  profileOrigin = "https://proofcam.me",
}) {
  const canonical = normalizeCanonicalHandle(handle);
  const url = buildCanonicalProfileUrl(canonical, profileOrigin);
  const ed = CARD_EDITIONS[edition] || CARD_EDITIONS.butter;
  const L = getCardLayout(format);
  const qr = encodeQrMatrix(url);

  const cx = L.cardX + L.cardW / 2;
  const hdrY = L.cardY + 78;
  const headlineY = hdrY + (format === "square" ? 78 : 106);
  const handleY = headlineY + (format === "square" ? 64 : 80);
  const qrTop = handleY + (format === "square" ? 42 : 60);
  const qrX = Math.round(cx - L.qrBoxSize / 2);
  const totalMods = qr.size + qr.quietZone * 2;
  const modPx = Math.floor((L.qrBoxSize - 24) / totalMods);
  const qrDrawSize = modPx * totalMods;
  const qOriginX = Math.round(cx - qrDrawSize / 2);
  const qOriginY = Math.round(qrTop + (L.qrBoxSize - qrDrawSize) / 2);

  const qrRects = [];
  for (let r = 0; r < qr.size; r++) {
    for (let c = 0; c < qr.size; c++) {
      if (qr.modules[r][c]) {
        const x = qOriginX + (c + qr.quietZone) * modPx;
        const y = qOriginY + (r + qr.quietZone) * modPx;
        qrRects.push(`<rect x="${x}" y="${y}" width="${modPx}" height="${modPx}"/>`);
      }
    }
  }

  const displayUrl = url.replace(/^https?:\/\//, "");
  const urlY = qrTop + L.qrBoxSize + (format === "square" ? 38 : 50);
  const tearY = urlY + (format === "square" ? 34 : 46);
  const ctaPillW = Math.min(L.cardW - 108, format === "square" ? 720 : 736);
  const ctaPillH = format === "square" ? 74 : 84;
  const ctaPillX = Math.round(cx - ctaPillW / 2);
  const ctaPillY = tearY + (format === "square" ? 24 : 34);
  const ctaFontSize = format === "square" ? 25 : 27;
  const footY = L.cardY + L.cardH - (format === "square" ? 36 : 44);

  const perfSvg = ed.perforations
    ? Array.from({ length: Math.floor((L.H - 72) / 64) }, (_, i) => {
        const y = 36 + i * 64;
        return `<rect x="22" y="${y}" width="26" height="38" rx="7" fill="rgba(255,248,234,0.14)"/><rect x="${L.W - 48}" y="${y}" width="26" height="38" rx="7" fill="rgba(255,248,234,0.14)"/>`;
      }).join("")
    : `<path d="${starPathSvg(110, 110, 26, 10)}" fill="${ed.sparkle}" stroke="${ed.border}" stroke-width="3"/><path d="${starPathSvg(L.W - 110, L.H - 110, 30, 12)}" fill="${ed.sparkle}" stroke="${ed.border}" stroke-width="3"/>`;

  const maxSvgTextW = L.cardW - 108;
  const svgHandleFont = Math.min(L.handleSize, Math.max(22, Math.floor(maxSvgTextW / Math.max(8, canonical.length * 0.92))));
  const svgHandleFitAttr = canonical.length > 16 ? ` textLength="${Math.min(maxSvgTextW, Math.round(canonical.length * svgHandleFont * 0.68))}" lengthAdjust="spacingAndGlyphs"` : "";
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${L.W}" height="${L.H}" viewBox="0 0 ${L.W} ${L.H}" fill="none">
  <rect width="${L.W}" height="${L.H}" fill="${ed.bg}"/>
  ${perfSvg}
  <rect x="${L.cardX + 14}" y="${L.cardY + 14}" width="${L.cardW}" height="${L.cardH}" rx="44" fill="${ed.id === "midnight" ? "rgba(0,0,0,0.55)" : "#201C32"}"/>
  <rect x="${L.cardX}" y="${L.cardY}" width="${L.cardW}" height="${L.cardH}" rx="44" fill="${ed.cardBg}" stroke="${ed.border}" stroke-width="6"/>
  <rect x="${L.cardX + 54}" y="${hdrY - 30}" width="56" height="56" rx="16" fill="#FFD84A" stroke="#201C32" stroke-width="4"/>
  <circle cx="${L.cardX + 82}" cy="${hdrY - 2}" r="13" fill="#201C32"/>
  <circle cx="${L.cardX + 86}" cy="${hdrY - 6}" r="4.5" fill="#FFFAEF"/>
  <text x="${L.cardX + 126}" y="${hdrY + 11}" fill="${ed.ink}" font-family="system-ui,-apple-system,sans-serif" font-size="36" font-weight="800">proofcam</text>
  <g transform="translate(${L.cardX + L.cardW - 140} ${hdrY - 2}) rotate(-4)">
    <rect x="-92" y="-22" width="184" height="44" rx="22" fill="${ed.accent}" stroke="${ed.border}" stroke-width="3.5"/>
    <text x="0" y="7" text-anchor="middle" fill="${ed.accentInk}" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="18" font-weight="800">PROOFILE CARD</text>
  </g>
  <text x="${cx}" y="${headlineY + 16}" text-anchor="middle" fill="${ed.ink}" font-family="system-ui,-apple-system,sans-serif" font-size="${L.headlineSize}" font-weight="900">MY PROOFILE.</text>
  <text x="${cx}" y="${handleY + 18}" text-anchor="middle" fill="${ed.id === "midnight" ? ed.accent : ed.ink}" font-family="system-ui,-apple-system,sans-serif" font-size="${svgHandleFont}" font-weight="800"${svgHandleFitAttr}>${escapeXml(canonical)}</text>
  <rect x="${qrX}" y="${qrTop}" width="${L.qrBoxSize}" height="${L.qrBoxSize}" rx="28" fill="${ed.qrTileBg}" stroke="${ed.border}" stroke-width="5"/>
  <g fill="${ed.qrDark}">${qrRects.join("")}</g>
  <text x="${cx}" y="${urlY + 9}" text-anchor="middle" fill="${ed.ink}" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="${L.urlSize}" font-weight="700">${escapeXml(displayUrl)}</text>
  <line x1="${L.cardX + 42}" y1="${tearY}" x2="${L.cardX + L.cardW - 42}" y2="${tearY}" stroke="${ed.id === "midnight" ? "rgba(255,248,234,0.32)" : "rgba(32,28,50,0.3)"}" stroke-width="4" stroke-dasharray="12 14"/>
  <rect x="${ctaPillX}" y="${ctaPillY}" width="${ctaPillW}" height="${ctaPillH}" rx="${ctaPillH / 2}" fill="${ed.ctaBg}" stroke="${ed.border}" stroke-width="4"/>
  <text x="${cx}" y="${ctaPillY + ctaPillH / 2 + 9}" text-anchor="middle" fill="${ed.ctaInk}" font-family="system-ui,-apple-system,sans-serif" font-size="${ctaFontSize}" font-weight="800">Check photos &amp; videos at proofcam.me ↗</text>
  <text x="${L.cardX + 56}" y="${footY + 6}" fill="${ed.ink}" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="20" font-weight="800">PROOFCAM PROOFILE</text>
  <path d="${starPathSvg(L.cardX + L.cardW - 76, footY, 18, 7)}" fill="${ed.sparkle}" stroke="${ed.border}" stroke-width="3"/>
</svg>\n`;
}
