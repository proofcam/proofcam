/**
 * ProofCam H52 + H56 "The Proof Stream 2.0 (The Proof Factory)" — Live Interactive Merkle Checkpoint
 * & OpenTimestamps Explorer (`verifier/proof_stream.js`).
 *
 * Design & Honesty Invariants (Astra Round 94 + Round 96):
 * - Strict CSP compatible (zero inline scripts, zero innerHTML, pure DOM + inline SVG via createElementNS).
 * - Zero external network requests; polls ONLY same-origin `GET /api/log/blocks` with `credentials: "omit"` and ETag.
 * - Strictly separates ProofCam signed checkpoints from Bitcoin blocks (`independently_verified_on_chain: false`
 *   is always disclosed honestly; never fakes future Bitcoin blocks, txids, or confirmation counts).
 * - Actual-state-driven animations ONLY (pending arrival, new checkpoint seal pulse, proof_available halo);
 *   never replayed on steady polls, fully compliant with `prefers-reduced-motion`.
 * - Battery-safe lifecycle: IntersectionObserver + visibilitychange + pagehide/pageshow + AbortController + Pause toggle.
 * - Accessible keyboard navigation (real <button> cubes, Escape closes inspector & restores focus, 44px targets).
 */

const SVG_NS = "http://www.w3.org/2000/svg";

// Upgraded Film Candy material palette (Astra Round 96 §3.2)
const STATUS_META = Object.freeze({
  pending_batch: Object.freeze({
    short: "Collecting",
    title: "Waiting for next checkpoint",
    desc: "Anonymous receipt hashes collected since the last signed checkpoint.",
    top: "#FFF5B3",
    front: "#FFD84A",
    side: "#D89B19",
    glow: "rgba(255, 216, 74, 0.34)",
    ink: "#201C32",
    dashed: true,
    tone: "butter",
  }),
  not_submitted: Object.freeze({
    short: "Signed",
    title: "Checkpoint signed",
    desc: "Signed by ProofCam's append-only transparency log; awaiting OpenTimestamps calendar submission.",
    top: "#E4D9FF",
    front: "#AE9AFF",
    side: "#7655CE",
    glow: "rgba(174, 154, 255, 0.24)",
    ink: "#171929",
    dashed: false,
    tone: "lavender",
  }),
  submission_pending: Object.freeze({
    short: "Signed",
    title: "Timestamp submission pending",
    desc: "Signed by ProofCam's transparency log; queued for OpenTimestamps calendar submission.",
    top: "#E4D9FF",
    front: "#AE9AFF",
    side: "#7655CE",
    glow: "rgba(174, 154, 255, 0.24)",
    ink: "#171929",
    dashed: false,
    tone: "lavender",
  }),
  calendar_pending: Object.freeze({
    short: "Waiting for Bitcoin",
    title: "Waiting for Bitcoin proof",
    desc: "Submitted to an OpenTimestamps calendar; awaiting aggregation and inclusion in a Bitcoin block.",
    top: "#E1EEFF",
    front: "#B5CDFF",
    side: "#668FD8",
    glow: "rgba(181, 205, 255, 0.24)",
    ink: "#171929",
    dashed: false,
    tone: "sky",
  }),
  proof_available: Object.freeze({
    short: "Proof available",
    title: "Bitcoin proof available",
    desc: "OpenTimestamps Bitcoin proof attached. Independent Bitcoin block verification is still required.",
    top: "#FFD890",
    front: "#FF9F1C",
    side: "#D9690B",
    glow: "rgba(255, 159, 28, 0.42)",
    ink: "#171929",
    dashed: false,
    tone: "orange",
  }),
  development_fixture: Object.freeze({
    short: "Sample",
    title: "Demonstration data",
    desc: "Illustrative development fixture — not anchored on Bitcoin.",
    top: "#E0E2F0",
    front: "#C6C8DF",
    side: "#989BB8",
    glow: "rgba(198, 200, 223, 0.16)",
    ink: "#171929",
    dashed: false,
    tone: "muted",
  }),
  invalid: Object.freeze({
    short: "Evidence N/A",
    title: "Timestamp evidence unavailable",
    desc: "Attached timestamp bytes could not be validated against this checkpoint's Merkle root.",
    top: "#FFD8E8",
    front: "#FA95C9",
    side: "#CA497D",
    glow: "rgba(250, 149, 201, 0.28)",
    ink: "#201C32",
    dashed: false,
    tone: "raspberry",
  }),
});

let svgUidSeq = 0;

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  return el;
}

/**
 * Builds the upgraded H56 Film Candy 3D isometric proof cube SVG (112x112 viewBox):
 * 1. Soft elliptical ambient ground shadow + state-specific radial glow
 * 2. Shaded right face + 2x5 isometric engraved micro-lattice
 * 3. Front face + 4px embossed inner bevel highlight
 * 4. Top face + crisp specular rim highlight & lower bevel
 * 5. Miniature 4->2->1 recessed Merkle tree motif on the top face
 * 6. Optically centered tabular checkpoint label
 * 7. Optional 20px circular Bitcoin medallion (`proof_available`) or soft engraved clock (`calendar_pending`)
 */
function buildProofCubeSvg({ label, subLabel = "", statusKey = "not_submitted", isPending = false }) {
  const meta = STATUS_META[statusKey] || STATUS_META.not_submitted;
  const uid = `psg-${++svgUidSeq}`;
  const svg = svgEl("svg", {
    viewBox: "0 0 112 112",
    width: "100%",
    height: "100%",
    class: "ps-cube-svg",
    "aria-hidden": "true",
    focusable: "false",
  });

  // Locally-scoped SVG radial glow definition (never derived from untrusted feed text!)
  const defs = svgEl("defs");
  const glowGrad = svgEl("radialGradient", { id: uid, cx: "50%", cy: "50%", r: "50%" });
  glowGrad.append(
    svgEl("stop", { offset: "0%", "stop-color": meta.glow }),
    svgEl("stop", { offset: "100%", "stop-color": "rgba(9,10,24,0)" })
  );
  defs.append(glowGrad);
  svg.append(defs);

  // 1. State-specific soft radial halo behind the cube base
  if (statusKey === "proof_available" || isPending) {
    svg.append(
      svgEl("ellipse", {
        cx: "57",
        cy: "96",
        rx: "45",
        ry: "14",
        fill: `url(#${uid})`,
        class: "ps-cube-halo",
      })
    );
  }

  // Soft elliptical ambient shadow
  svg.append(
    svgEl("ellipse", {
      cx: "56",
      cy: "101",
      rx: "35",
      ry: "6.5",
      fill: "#090A18",
      "fill-opacity": "0.62",
    })
  );

  const strokeDash = meta.dashed ? "5 4" : "";
  const faceAttrs = (fill) => {
    const a = {
      fill,
      stroke: "#201C32",
      "stroke-width": "2.3",
      "stroke-linejoin": "round",
    };
    if (strokeDash) a["stroke-dasharray"] = strokeDash;
    return a;
  };

  // 2. Right-side shaded face: (74,36) -> (94,18) -> (94,72) -> (74,90)
  svg.append(svgEl("polygon", { points: "74,36 94,18 94,72 74,90", ...faceAttrs(meta.side) }));

  // Right-side 2x5 engraved micro-lattice (aligned to the -0.9 slope of the right isometric plane)
  const latticeGroup = svgEl("g", { class: "ps-side-lattice" });
  for (let row = 0; row < 5; row++) {
    for (let col = 0; col < 2; col++) {
      const x0 = 77.2 + col * 7.4;
      const x1 = x0 + 5.2;
      const yTop0 = 37.8 + row * 9.5 - col * 6.6;
      const yTop1 = yTop0 - 4.7;
      const yBot1 = yTop1 + 5.8;
      const yBot0 = yTop0 + 5.8;
      latticeGroup.append(
        svgEl("polygon", {
          points: `${x0.toFixed(1)},${yTop0.toFixed(1)} ${x1.toFixed(1)},${yTop1.toFixed(1)} ${x1.toFixed(1)},${yBot1.toFixed(1)} ${x0.toFixed(1)},${yBot0.toFixed(1)}`,
          fill: "rgba(32,28,50,0.16)",
        })
      );
      latticeGroup.append(
        svgEl("line", {
          x1: x0.toFixed(1),
          y1: yTop0.toFixed(1),
          x2: x1.toFixed(1),
          y2: yTop1.toFixed(1),
          stroke: "#FFFFFF",
          "stroke-opacity": "0.22",
          "stroke-width": "0.9",
        })
      );
    }
  }
  svg.append(latticeGroup);

  // 3. Front face: (20,36) -> (74,36) -> (74,90) -> (20,90)
  svg.append(svgEl("rect", { x: "20", y: "36", width: "54", height: "54", rx: "6", ...faceAttrs(meta.front) }));

  // Front 4px embossed inner bevel highlight
  svg.append(
    svgEl("rect", {
      x: "24",
      y: "40",
      width: "46",
      height: "46",
      rx: "5",
      fill: "none",
      stroke: "#FFFFFF",
      "stroke-opacity": "0.38",
      "stroke-width": "1.5",
    })
  );

  // 4. Top face: (20,36) -> (40,18) -> (94,18) -> (74,36)
  svg.append(svgEl("polygon", { points: "20,36 40,18 94,18 74,36", ...faceAttrs(meta.top) }));

  // Top-face specular rim highlight + subtle darker lower bevel
  svg.append(
    svgEl("path", {
      d: "M24 34 L42 20 H89",
      fill: "none",
      stroke: "#FFFFFF",
      "stroke-opacity": "0.72",
      "stroke-width": "1.8",
      "stroke-linecap": "round",
    })
  );
  svg.append(
    svgEl("path", {
      d: "M24 35 H73 L92 19",
      fill: "none",
      stroke: "#201C32",
      "stroke-opacity": "0.16",
      "stroke-width": "1.2",
    })
  );

  // 5. Recessed miniature 4->2->1 Merkle branching motif on the top face (Film 05 Merkle Machine DNA!)
  const merkleGroup = svgEl("g", { class: isPending ? "ps-merkle-top is-pending-tiles" : "ps-merkle-top" });
  const lineStroke = isPending ? "rgba(80,55,207,0.52)" : "rgba(32,28,50,0.34)";
  // Connecting tree branches: 4 leaves (near front edge) -> 2 mid nodes -> 1 root (near top-back)
  merkleGroup.append(
    svgEl("path", {
      d: "M35 32 L45 27 M47 32 L45 27 M59 32 L66 27 M71 32 L66 27 M45 27 L58 22 M66 27 L58 22",
      fill: "none",
      stroke: lineStroke,
      "stroke-width": "1.25",
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
    })
  );
  // 4 tiny leaf squares
  const leafFill = isPending ? "rgba(80,55,207,0.45)" : "rgba(32,28,50,0.24)";
  for (const lx of [33, 45, 57, 69]) {
    merkleGroup.append(
      svgEl("polygon", {
        points: `${lx},33 ${lx + 4.4},33 ${lx + 6.4},30.6 ${lx + 2},30.6`,
        fill: leafFill,
      })
    );
  }
  // 2 intermediate junctions
  for (const mx of [43, 64]) {
    merkleGroup.append(
      svgEl("polygon", {
        points: `${mx},28 ${mx + 4.4},28 ${mx + 6.4},25.8 ${mx + 2},25.8`,
        fill: isPending ? "rgba(80,55,207,0.68)" : "rgba(32,28,50,0.34)",
      })
    );
  }
  // 1 root accent gem (Violet on Collecting Butter cube, Warm Butter/Cream on signed cubes)
  merkleGroup.append(
    svgEl("polygon", {
      points: "55,23.2 61,23.2 63.4,20.8 57.4,20.8",
      fill: isPending ? "#5037CF" : (statusKey === "proof_available" ? "#FFF8EA" : "#201C32"),
      "fill-opacity": isPending ? "0.95" : "0.78",
    })
  );
  svg.append(merkleGroup);

  // Subtle corner motif on front face:
  // - Violet corner chip on Collecting cube
  // - Soft engraved clock icon on Waiting for Bitcoin (`calendar_pending`) cube
  if (isPending) {
    svg.append(
      svgEl("rect", {
        x: "26.5",
        y: "42.5",
        width: "8.5",
        height: "8.5",
        rx: "2.2",
        fill: "#5037CF",
      })
    );
  } else if (statusKey === "calendar_pending") {
    const clk = svgEl("g", { opacity: "0.52" });
    clk.append(
      svgEl("circle", {
        cx: "63",
        cy: "46.5",
        r: "4.6",
        fill: "none",
        stroke: "#171929",
        "stroke-width": "1.3",
      }),
      svgEl("path", {
        d: "M63 44.2 V46.7 L64.8 47.8",
        fill: "none",
        stroke: "#171929",
        "stroke-width": "1.3",
        "stroke-linecap": "round",
        "stroke-linejoin": "round",
      })
    );
    svg.append(clk);
  }

  // 6. Optically centered tabular front label (#seq or pending count)
  const strLabel = String(label);
  const fontSize = strLabel.length >= 6 ? 13 : (strLabel.length === 5 ? 15 : 18);
  const mainText = svgEl("text", {
    x: "47",
    y: subLabel ? "64" : "69.5",
    "text-anchor": "middle",
    fill: meta.ink,
    class: "ps-cube-label",
    "font-family": "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
    "font-size": String(fontSize),
    "font-weight": "800",
  });
  mainText.textContent = strLabel;
  svg.append(mainText);

  if (subLabel) {
    const subText = svgEl("text", {
      x: "47",
      y: "80.5",
      "text-anchor": "middle",
      fill: meta.ink,
      opacity: "0.78",
      "font-family": "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
      "font-size": "9.5",
      "font-weight": "700",
      "letter-spacing": "0.04em",
    });
    subText.textContent = subLabel;
    svg.append(subText);
  }

  // 7. 20px circular Bitcoin proof medallion anchored at (84, 78) on `proof_available` cubes!
  if (statusKey === "proof_available") {
    const medal = svgEl("g", { class: "ps-btc-medallion" });
    medal.append(
      svgEl("circle", {
        cx: "84",
        cy: "78",
        r: "11",
        fill: "#FF9F1C",
        stroke: "#201C32",
        "stroke-width": "2.1",
      }),
      svgEl("circle", {
        cx: "84",
        cy: "78",
        r: "8.4",
        fill: "none",
        stroke: "#FFE3A6",
        "stroke-width": "1.3",
      }),
      // Hand-drawn crisp Bitcoin emblem path (zero external font dependencies)
      svgEl("path", {
        d: "M82.4 72.2 V73.6 M85.1 72.2 V73.6 M82.4 82.4 V83.8 M85.1 82.4 V83.8 M80.8 73.8 H85.5 C86.9 73.8 87.8 74.6 87.8 75.7 C87.8 76.7 87.1 77.4 86.0 77.7 C87.3 78.0 88.2 78.8 88.2 80.0 C88.2 81.3 87.2 82.2 85.6 82.2 H80.8 Z M82.3 75.1 V77.2 H84.9 C85.7 77.2 86.2 76.7 86.2 76.1 C86.2 75.5 85.7 75.1 84.9 75.1 Z M82.3 78.4 V80.9 H85.2 C86.1 80.9 86.6 80.4 86.6 79.6 C86.6 78.9 86.1 78.4 85.2 78.4 Z",
        fill: "#FFF8EA",
        stroke: "#201C32",
        "stroke-width": "0.55",
        "stroke-linejoin": "round",
        "fill-rule": "evenodd",
      })
    );
    svg.append(medal);
  }

  return svg;
}

/**
 * Builds the 44px Conveyor Bridge seal icon between NEXT CHECKPOINT and SIGNED CHECKPOINTS.
 */
function buildConveyorBridge() {
  const wrap = document.createElement("div");
  wrap.className = "ps-divider";
  wrap.setAttribute("aria-hidden", "true");

  const railTop = document.createElement("span");
  railTop.className = "ps-bridge-line";

  const seal = document.createElement("div");
  seal.className = "ps-bridge-seal";
  const arrowSvg = svgEl("svg", {
    viewBox: "0 0 24 24",
    width: "16",
    height: "16",
    class: "ps-bridge-arrow",
    "aria-hidden": "true",
    focusable: "false",
  });
  arrowSvg.append(
    svgEl("path", {
      d: "M5 12 H18 M13.5 7.5 L18.5 12 L13.5 16.5",
      fill: "none",
      stroke: "#FFD84A",
      "stroke-width": "2.4",
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
    })
  );
  seal.append(arrowSvg);

  const railBottom = document.createElement("span");
  railBottom.className = "ps-bridge-line";

  wrap.append(railTop, seal, railBottom);
  return wrap;
}

function formatRelativeAge(msSince) {
  const sec = Math.max(0, Math.floor(msSince / 1000));
  if (sec < 5) return "just now";
  if (sec < 60) return `${sec}s ago`;
  const mins = Math.floor(sec / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ago`;
}

function formatTimestampPair(iso) {
  if (!iso || typeof iso !== "string") return { utc: "—", local: "" };
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return { utc: iso, local: "" };
  const utc = d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
  let local = "";
  try {
    local = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  } catch {}
  return { utc, local };
}

function checkpointDisplayStatus(cp) {
  if (!cp || cp.integrity_anomaly === true) return "invalid";
  const key = String(cp.ots_status || "");
  if (key === "pending_batch") return "invalid";
  return Object.prototype.hasOwnProperty.call(STATUS_META, key) ? key : "invalid";
}

function formatNumber(n) {
  if (typeof n !== "number" || !Number.isFinite(n)) return "—";
  try {
    return n.toLocaleString("en-US");
  } catch {
    return String(n);
  }
}

export function mountProofStream(rootEl, opts = {}) {
  if (!rootEl || rootEl.dataset.proofStreamMounted === "1") return null;
  rootEl.dataset.proofStreamMounted = "1";

  const compact = opts.compact ?? rootEl.dataset.proofStreamCompact === "true";
  const endpoint = opts.endpoint || "/api/log/blocks";
  const showExploreLink = opts.showExploreLink ?? rootEl.dataset.proofStreamExplore !== "false";

  const state = {
    data: null,
    etag: null,
    lastSuccessMs: 0,
    lastLogId: null,
    lastPendingCount: null,
    lastTopSeq: null,
    prevStatuses: new Map(), // `${log_id}:${seq}` -> statusKey for actual-state-driven arrival pulses
    stale: false,
    paused: false,
    inView: false,
    fetching: false,
    consecutiveErrors: 0,
    selectedKey: null, // `${log_id}:${checkpoint_seq}`
    selectedSnapshotJson: null,
    selectedTriggerBtn: null,
    suspended: false,
    observer: null,
    timerId: null,
    ageTimerId: null,
    controller: null,
    destroyed: false,
  };

  // Build static outer Midnight Film shell once (zero innerHTML!)
  const shell = document.createElement("div");
  shell.className = compact ? "ps-shell is-compact" : "ps-shell";
  shell.setAttribute("role", "region");
  shell.setAttribute("aria-label", "The Proof Stream — live ProofCam Merkle checkpoints");

  // Header row
  const header = document.createElement("div");
  header.className = "ps-header";

  const titleGroup = document.createElement("div");
  titleGroup.className = "ps-title-group";

  const liveBadge = document.createElement("span");
  liveBadge.className = "ps-live-pill";
  liveBadge.textContent = "● CONNECTING";

  const envBadge = document.createElement("span");
  envBadge.className = "ps-env-pill hidden";

  const heading = document.createElement("span");
  heading.className = "ps-heading";
  heading.textContent = "THE PROOF STREAM";

  titleGroup.append(liveBadge, envBadge, heading);

  const controls = document.createElement("div");
  controls.className = "ps-controls";

  const updatedLabel = document.createElement("span");
  updatedLabel.className = "ps-updated";
  updatedLabel.textContent = "Loading…";

  const refreshBtn = document.createElement("button");
  refreshBtn.type = "button";
  refreshBtn.className = "ps-icon-btn";
  refreshBtn.setAttribute("aria-label", "Refresh Proof Stream");
  refreshBtn.title = "Refresh now";
  refreshBtn.textContent = "↻";

  const pauseBtn = document.createElement("button");
  pauseBtn.type = "button";
  pauseBtn.className = "ps-icon-btn";
  pauseBtn.setAttribute("aria-label", "Pause automatic updates");
  pauseBtn.setAttribute("aria-pressed", "false");
  pauseBtn.title = "Pause auto-refresh";
  pauseBtn.textContent = "Ⅱ";

  controls.append(updatedLabel, refreshBtn, pauseBtn);
  header.append(titleGroup, controls);

  // Stale / demo notice strip
  const noticeBar = document.createElement("div");
  noticeBar.className = "ps-notice hidden";
  noticeBar.setAttribute("role", "status");
  noticeBar.setAttribute("aria-live", "polite");

  // Conveyor belt stage: Pending (left) | 44px Seal Bridge | Signed Checkpoints (right)
  const conveyor = document.createElement("div");
  conveyor.className = "ps-conveyor";

  const pendingCol = document.createElement("div");
  pendingCol.className = "ps-pending-col";
  const pendingHdr = document.createElement("div");
  pendingHdr.className = "ps-col-hdr";
  pendingHdr.textContent = "NEXT CHECKPOINT";
  const pendingSlot = document.createElement("div");
  pendingSlot.className = "ps-pending-slot";
  pendingCol.append(pendingHdr, pendingSlot);

  const divider = buildConveyorBridge();

  const historyCol = document.createElement("div");
  historyCol.className = "ps-history-col";
  const historyHdr = document.createElement("div");
  historyHdr.className = "ps-col-hdr";
  historyHdr.textContent = "SIGNED CHECKPOINTS";
  const rail = document.createElement("div");
  rail.className = "ps-rail";
  rail.setAttribute("role", "list");
  rail.setAttribute("aria-label", "Recent signed ProofCam checkpoints");
  historyCol.append(historyHdr, rail);

  conveyor.append(pendingCol, divider, historyCol);

  // 4-state tactile legend + plain-English note (Astra Round 96 §3.7)
  const legendWrap = document.createElement("div");
  legendWrap.className = "ps-legend-wrap";

  const legend = document.createElement("div");
  legend.className = "ps-legend";
  legend.setAttribute("aria-label", "Checkpoint status key");
  const legendItems = [
    { tone: "butter", label: "Collecting" },
    { tone: "lavender", label: "Signed" },
    { tone: "sky", label: "Waiting for Bitcoin" },
    { tone: "orange", label: "Proof available" },
  ];
  for (const li of legendItems) {
    const pill = document.createElement("span");
    pill.className = "ps-legend-item";
    const dot = document.createElement("span");
    dot.className = `ps-legend-dot tone-${li.tone}`;
    dot.setAttribute("aria-hidden", "true");
    const txt = document.createElement("span");
    txt.textContent = li.label;
    pill.append(dot, txt);
    legend.append(pill);
  }

  const legendCaption = document.createElement("div");
  legendCaption.className = "ps-legend-caption";
  legendCaption.textContent = "Each cube represents a signed ProofCam checkpoint. Bitcoin proofs can take time to become available.";

  legendWrap.append(legend, legendCaption);

  // Interactive Cream Ticket Inspector Drawer
  const inspector = document.createElement("div");
  inspector.className = "ps-inspector hidden";
  inspector.setAttribute("role", "region");
  inspector.setAttribute("aria-label", "Selected checkpoint details");

  // Footer strip
  const footer = document.createElement("div");
  footer.className = "ps-footer";

  const privacyNote = document.createElement("span");
  privacyNote.className = "ps-privacy";
  privacyNote.textContent = "🔒 Only cryptographic commitments are shown here. Your photos and videos are never posted to Bitcoin.";

  footer.append(privacyNote);
  if (showExploreLink) {
    const netLink = document.createElement("a");
    netLink.className = "ps-footer-link";
    netLink.href = "/network";
    netLink.textContent = "Explore the network →";
    footer.append(netLink);
  }

  shell.append(header, noticeBar, conveyor, legendWrap, inspector, footer);
  rootEl.replaceChildren(shell);

  function updateAgeText() {
    if (!state.lastSuccessMs) return;
    const age = formatRelativeAge(Date.now() - state.lastSuccessMs);
    if (state.stale) {
      updatedLabel.textContent = `Stale · ${age}`;
    } else if (state.paused) {
      updatedLabel.textContent = `Paused · ${age}`;
    } else {
      updatedLabel.textContent = age;
    }
  }

  function closeInspector(restoreFocus = false) {
    const prevBtn = state.selectedTriggerBtn;
    state.selectedKey = null;
    state.selectedSnapshotJson = null;
    state.selectedTriggerBtn = null;
    inspector.classList.add("hidden");
    inspector.replaceChildren();
    for (const b of rail.querySelectorAll(".ps-cube-btn")) {
      b.classList.remove("is-selected");
      b.setAttribute("aria-expanded", "false");
    }
    if (restoreFocus && prevBtn && prevBtn.isConnected) {
      prevBtn.focus();
    }
  }

  function renderInspector(cp, logId, feedMode) {
    const isDemo = feedMode === "demo_sample";
    const statusKey = checkpointDisplayStatus(cp);
    const meta = STATUS_META[statusKey] || STATUS_META.invalid;
    const ts = formatTimestampPair(cp.issued_at);
    const height = cp.claimed_bitcoin_block_height;
    const canExploreBitcoin =
      feedMode === "live" &&
      statusKey === "proof_available" &&
      cp.integrity_anomaly !== true &&
      Number.isSafeInteger(height) &&
      height > 0;

    const card = document.createElement("div");
    card.className = "ps-ticket";

    const top = document.createElement("div");
    top.className = "ps-ticket-top";

    const leftHdr = document.createElement("div");
    leftHdr.className = "ps-ticket-hdr-left";
    const seqBadge = document.createElement("span");
    seqBadge.className = "ps-ticket-seq";
    seqBadge.textContent = `CHECKPOINT #${cp.checkpoint_seq}`;
    const statusPill = document.createElement("span");
    statusPill.className = `ps-status-pill tone-${meta.tone}`;
    statusPill.textContent = meta.title;
    leftHdr.append(seqBadge, statusPill);

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "ps-ticket-close";
    closeBtn.setAttribute("aria-label", "Close checkpoint details");
    closeBtn.textContent = "Close ×";
    closeBtn.addEventListener("click", () => closeInspector(true));

    top.append(leftHdr, closeBtn);

    const statusDesc = document.createElement("p");
    statusDesc.className = "ps-ticket-desc";
    if (cp.integrity_anomaly === true) {
      statusDesc.textContent = "Integrity anomaly detected: checkpoint tree size decreased relative to the previous entry.";
    } else if (statusKey === "proof_available" && typeof cp.claimed_bitcoin_block_height === "number") {
      statusDesc.textContent = `References Bitcoin block #${formatNumber(cp.claimed_bitcoin_block_height)}. Independent block verification is still required.`;
    } else {
      statusDesc.textContent = meta.desc;
    }

    const metrics = document.createElement("div");
    metrics.className = "ps-ticket-metrics";
    const metricDefs = [
      {
        k: "NEW RECORDS",
        v: cp.batch_leaf_count === null || cp.batch_leaf_count === undefined ? "—" : `+${formatNumber(cp.batch_leaf_count)}`,
      },
      { k: "TOTAL RECORDS", v: formatNumber(cp.tree_size) },
      { k: "SIGNED", v: ts.local ? `${ts.utc} (${ts.local} local)` : ts.utc },
    ];
    for (const m of metricDefs) {
      const box = document.createElement("div");
      box.className = "ps-metric-cell";
      const kEl = document.createElement("div");
      kEl.className = "ps-metric-k";
      kEl.textContent = m.k;
      const vEl = document.createElement("div");
      vEl.className = "ps-metric-v";
      vEl.textContent = m.v;
      box.append(kEl, vEl);
      metrics.append(box);
    }

    const rootWrap = document.createElement("div");
    rootWrap.className = "ps-root-wrap";
    const rootTop = document.createElement("div");
    rootTop.className = "ps-root-top";
    const rootLbl = document.createElement("span");
    rootLbl.className = "ps-metric-k";
    rootLbl.textContent = "MERKLE ROOT (SHA-256 · 32 BYTES)";
    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "ps-copy-btn";
    copyBtn.textContent = "Copy root";
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(String(cp.merkle_root_sha256_hex || "").toLowerCase());
        copyBtn.textContent = "✓ Copied";
        setTimeout(() => { copyBtn.textContent = "Copy root"; }, 1800);
      } catch {
        copyBtn.textContent = "Clipboard unavailable";
      }
    });
    rootTop.append(rootLbl, copyBtn);

    const rootHex = document.createElement("code");
    rootHex.className = "ps-root-hex";
    rootHex.textContent = String(cp.merkle_root_sha256_hex || "—").toLowerCase();

    const rootHint = document.createElement("div");
    rootHint.className = "ps-ticket-hint";
    rootHint.textContent = `This fingerprint commits to all ${formatNumber(cp.tree_size)} anonymous record hashes in log "${logId}" through Checkpoint #${cp.checkpoint_seq}.`;

    rootWrap.append(rootTop, rootHex, rootHint);

    const actions = document.createElement("div");
    actions.className = "ps-ticket-actions";

    if (canExploreBitcoin) {
      const explorer = document.createElement("a");
      explorer.className = "ps-bitcoin-explorer";
      explorer.href = `https://mempool.space/block/${height}`;
      explorer.target = "_blank";
      explorer.rel = "noopener noreferrer";
      explorer.referrerPolicy = "no-referrer";
      explorer.setAttribute(
        "aria-label",
        `Explore Bitcoin block ${formatNumber(height)} on mempool.space, opens in a new tab`
      );

      const badgeSvg = svgEl("svg", {
        viewBox: "0 0 28 28",
        width: "28",
        height: "28",
        class: "ps-explorer-btc-icon",
        "aria-hidden": "true",
        focusable: "false",
      });
      badgeSvg.append(
        svgEl("circle", { cx: "14", cy: "14", r: "12.5", fill: "#FFF8EA", stroke: "#201C32", "stroke-width": "2" }),
        svgEl("path", {
          d: "M12.4 7.5 V9.1 M15.3 7.5 V9.1 M12.4 18.9 V20.5 M15.3 18.9 V20.5 M10.6 9.3 H15.8 C17.4 9.3 18.4 10.2 18.4 11.5 C18.4 12.6 17.6 13.4 16.4 13.7 C17.9 14.0 18.8 14.9 18.8 16.2 C18.8 17.7 17.7 18.7 15.9 18.7 H10.6 Z M12.3 10.7 V13.1 H15.1 C16.0 13.1 16.6 12.6 16.6 11.9 C16.6 11.2 16.0 10.7 15.1 10.7 Z M12.3 14.4 V17.2 H15.5 C16.5 17.2 17.1 16.6 17.1 15.8 C17.1 15.0 16.5 14.4 15.5 14.4 Z",
          fill: "#201C32",
          "fill-rule": "evenodd",
        })
      );

      const copyCol = document.createElement("span");
      copyCol.className = "ps-explorer-copy";
      const mainLine = document.createElement("span");
      mainLine.className = "ps-explorer-title";
      mainLine.textContent = `Explore Bitcoin block #${formatNumber(height)}`;
      const subLine = document.createElement("span");
      subLine.className = "ps-explorer-host";
      subLine.textContent = "mempool.space · external public Bitcoin block explorer";
      copyCol.append(mainLine, subLine);

      const arrow = document.createElement("span");
      arrow.className = "ps-explorer-arrow";
      arrow.setAttribute("aria-hidden", "true");
      arrow.textContent = "↗";

      explorer.append(badgeSvg, copyCol, arrow);
      card.append(top, statusDesc, explorer, metrics, rootWrap, actions);
    } else {
      card.append(top, statusDesc, metrics, rootWrap, actions);
    }

    if (!isDemo) {
      const jsonLink = document.createElement("a");
      jsonLink.className = "action-secondary ps-action-btn";
      jsonLink.href = `/api/log/checkpoints/${encodeURIComponent(String(cp.checkpoint_seq))}`;
      jsonLink.target = "_blank";
      jsonLink.rel = "noopener noreferrer";
      jsonLink.textContent = "View checkpoint JSON ↗";
      actions.append(jsonLink);
    }
    const howLink = document.createElement("a");
    howLink.className = "action-secondary ps-action-btn";
    howLink.href = "/how-it-works/#ch-07";
    howLink.textContent = "How to verify →";
    actions.append(howLink);

    inspector.replaceChildren(card);
    inspector.classList.remove("hidden");
  }

  function renderFeed(feed) {
    const feedMode = String(feed.mode || "");
    const isDemo = feedMode === "demo_sample";
    const envName = String(feed.environment || "").toLowerCase();
    const logId = String(feed.log_id || "proofcam-log");

    // Clear selection & transition history if log_id changed!
    if (state.lastLogId && state.lastLogId !== logId) {
      closeInspector(false);
      state.prevStatuses.clear();
      state.lastPendingCount = null;
      state.lastTopSeq = null;
    }
    state.lastLogId = logId;

    // Header badges
    if (isDemo) {
      liveBadge.textContent = "● SAMPLE DATA";
      liveBadge.className = "ps-live-pill is-demo";
    } else if (state.stale) {
      liveBadge.textContent = "● STALE";
      liveBadge.className = "ps-live-pill is-stale";
    } else if (state.paused) {
      liveBadge.textContent = "● PAUSED";
      liveBadge.className = "ps-live-pill is-paused";
    } else {
      liveBadge.textContent = "● LIVE";
      liveBadge.className = "ps-live-pill is-live";
    }

    if (isDemo) {
      envBadge.textContent = "ILLUSTRATIVE CHECKPOINTS";
      envBadge.classList.remove("hidden");
    } else if (envName === "staging" || envName === "development") {
      envBadge.textContent = envName === "staging" ? "STAGING BETA" : "LOCAL DEV";
      envBadge.classList.remove("hidden");
    } else {
      envBadge.classList.add("hidden");
    }

    // Notice banner for demo or stale outage
    if (state.stale) {
      const age = state.lastSuccessMs ? formatRelativeAge(Date.now() - state.lastSuccessMs) : "moments ago";
      noticeBar.textContent = `Live updates are temporarily unavailable. Showing last known checkpoint state (${age}).`;
      noticeBar.className = "ps-notice is-warn";
    } else if (isDemo) {
      noticeBar.textContent = "SAMPLE DATA · Standalone preview showing illustrative checkpoints. Live proofcam.me renders real signed Merkle checkpoints.";
      noticeBar.className = "ps-notice is-demo";
    } else {
      noticeBar.className = "ps-notice hidden";
    }

    // Left: Pending batch cube (honest aggregate anomaly guard + actual-state-driven arrival pulse!)
    const hasLogAnomaly = feed.log_integrity_anomaly === true || feed.pending_leaf_count === null;
    const pendingCount = hasLogAnomaly ? 0 : Math.max(0, Number(feed.pending_leaf_count) || 0);
    const pendingIncreased =
      !hasLogAnomaly &&
      state.lastPendingCount !== null &&
      pendingCount > state.lastPendingCount;
    state.lastPendingCount = hasLogAnomaly ? null : pendingCount;

    const pendingCard = document.createElement("div");
    pendingCard.className = pendingIncreased
      ? "ps-pending-card is-collecting-pulse"
      : (pendingCount === 0 && !hasLogAnomaly ? "ps-pending-card is-resting" : "ps-pending-card");

    const pendingCubeWrap = document.createElement("div");
    pendingCubeWrap.className = "ps-cube-wrap is-pending";
    pendingCubeWrap.append(
      buildProofCubeSvg({
        label: hasLogAnomaly ? "!" : (pendingCount > 0 ? `+${formatNumber(pendingCount)}` : "0"),
        subLabel: hasLogAnomaly ? "CHECK" : (pendingCount === 1 ? "RECORD" : "RECORDS"),
        statusKey: hasLogAnomaly ? "invalid" : "pending_batch",
        isPending: !hasLogAnomaly,
      })
    );

    const pendingMeta = document.createElement("div");
    pendingMeta.className = "ps-pending-meta";
    const pTitle = document.createElement("div");
    pTitle.className = "ps-cube-status tone-butter";
    pTitle.textContent = hasLogAnomaly
      ? "Log count inconsistency"
      : (pendingCount > 0 ? "Collecting" : "All caught up");
    const pSub = document.createElement("div");
    pSub.className = "ps-cube-delta";
    pSub.textContent = hasLogAnomaly
      ? "Committed tree size exceeds observed leaves"
      : (pendingCount > 0
        ? `${formatNumber(pendingCount)} new ${pendingCount === 1 ? "record" : "records"}`
        : "Every record is signed");
    pendingMeta.append(pTitle, pSub);

    pendingCard.append(pendingCubeWrap, pendingMeta);
    pendingSlot.replaceChildren(pendingCard);

    // Right: Signed checkpoints conveyor (preserve horizontal scroll & keyboard focus!)
    const prevScrollLeft = rail.scrollLeft;
    const focusedKey = document.activeElement?.dataset?.psKey || null;
    const list = Array.isArray(feed.checkpoints) ? feed.checkpoints : [];
    const topSeq = list.length > 0 ? Number(list[0].checkpoint_seq) : null;
    const newCheckpointArrived =
      topSeq !== null && state.lastTopSeq !== null && topSeq > state.lastTopSeq;
    state.lastTopSeq = topSeq;

    // Pulse the Conveyor Bridge seal ONLY when a genuinely newer signed checkpoint appears!
    if (newCheckpointArrived) {
      divider.classList.remove("is-sealing");
      // Force reflow once so CSS animation replays cleanly on real checkpoint increment
      void divider.offsetWidth;
      divider.classList.add("is-sealing");
    }

    const frag = document.createDocumentFragment();
    let matchedSelectedCp = null;
    let reboundSelectedBtn = null;
    let reboundFocusBtn = null;
    const nextStatuses = new Map();

    if (list.length === 0) {
      const emptyBox = document.createElement("div");
      emptyBox.className = "ps-empty";
      const eTitle = document.createElement("div");
      eTitle.className = "ps-empty-title";
      eTitle.textContent = "The first checkpoint is ahead.";
      const eSub = document.createElement("div");
      eSub.className = "ps-empty-sub";
      eSub.textContent = "New ProofCam registrations will appear here as the public transparency log grows.";
      emptyBox.append(eTitle, eSub);
      frag.append(emptyBox);
    } else {
      for (const cp of list) {
        const key = `${logId}:${cp.checkpoint_seq}`;
        const statusKey = checkpointDisplayStatus(cp);
        const prevStatus = state.prevStatuses.get(key);
        nextStatuses.set(key, statusKey);

        const justAnchored = prevStatus !== undefined && prevStatus !== "proof_available" && statusKey === "proof_available";
        const justCreated = newCheckpointArrived && Number(cp.checkpoint_seq) === topSeq;

        const meta = STATUS_META[statusKey] || STATUS_META.invalid;
        const isSelected = state.selectedKey === key;
        if (isSelected) matchedSelectedCp = cp;

        const item = document.createElement("div");
        item.className = "ps-rail-item";
        item.setAttribute("role", "listitem");

        const btn = document.createElement("button");
        btn.type = "button";
        btn.dataset.psKey = key;
        let btnClasses = "ps-cube-btn";
        if (isSelected) btnClasses += " is-selected";
        if (statusKey === "proof_available") btnClasses += " is-proof-available";
        if (justCreated) btnClasses += " is-fresh-checkpoint";
        if (justAnchored) btnClasses += " is-just-anchored";
        btn.className = btnClasses;
        btn.setAttribute("aria-expanded", isSelected ? "true" : "false");
        if (isSelected) reboundSelectedBtn = btn;
        if (focusedKey && focusedKey === key) reboundFocusBtn = btn;

        const hasBlockHeight = statusKey === "proof_available" && typeof cp.claimed_bitcoin_block_height === "number";
        const btcPart = hasBlockHeight
          ? `, references Bitcoin block #${formatNumber(cp.claimed_bitcoin_block_height)}`
          : "";
        btn.setAttribute(
          "aria-label",
          `Checkpoint #${cp.checkpoint_seq}, ${meta.title}${btcPart}, ${cp.batch_leaf_count ?? 0} new records`
        );

        const cubeWrap = document.createElement("div");
        cubeWrap.className = "ps-cube-wrap";
        // Keep sequence number optically centered on the cube face; display Bitcoin block height cleanly below!
        cubeWrap.append(
          buildProofCubeSvg({
            label: `#${cp.checkpoint_seq}`,
            subLabel: "",
            statusKey,
            isPending: false,
          })
        );

        const stLbl = document.createElement("span");
        stLbl.className = `ps-cube-status tone-${meta.tone}`;
        stLbl.textContent = meta.short;

        const subRow = document.createElement("span");
        subRow.className = hasBlockHeight ? "ps-cube-block" : "ps-cube-delta";
        if (hasBlockHeight) {
          subRow.textContent = `₿ Block ${formatNumber(cp.claimed_bitcoin_block_height)}`;
        } else {
          subRow.textContent = cp.batch_leaf_count === null || cp.batch_leaf_count === undefined
            ? "—"
            : `+${formatNumber(cp.batch_leaf_count)} rec`;
        }

        btn.append(cubeWrap, stLbl, subRow);

        if (hasBlockHeight) {
          const recLbl = document.createElement("span");
          recLbl.className = "ps-cube-delta";
          recLbl.textContent = cp.batch_leaf_count === null || cp.batch_leaf_count === undefined
            ? "—"
            : `+${formatNumber(cp.batch_leaf_count)} rec`;
          btn.append(recLbl);
        }

        btn.addEventListener("click", () => {
          if (state.selectedKey === key) {
            closeInspector(false);
            return;
          }
          state.selectedKey = key;
          state.selectedSnapshotJson = JSON.stringify(cp);
          state.selectedTriggerBtn = btn;
          for (const b of rail.querySelectorAll(".ps-cube-btn")) {
            const on = b === btn;
            b.classList.toggle("is-selected", on);
            b.setAttribute("aria-expanded", on ? "true" : "false");
          }
          renderInspector(cp, logId, feedMode);
        });

        item.append(btn);
        frag.append(item);
      }
    }
    state.prevStatuses = nextStatuses;

    rail.replaceChildren(frag);
    rail.scrollLeft = prevScrollLeft;
    if (reboundSelectedBtn) state.selectedTriggerBtn = reboundSelectedBtn;
    if (reboundFocusBtn) reboundFocusBtn.focus({ preventScroll: true });

    if (matchedSelectedCp) {
      const nextSnap = JSON.stringify(matchedSelectedCp);
      if (state.selectedSnapshotJson !== nextSnap || inspector.classList.contains("hidden")) {
        state.selectedSnapshotJson = nextSnap;
        renderInspector(matchedSelectedCp, logId, feedMode);
      }
    } else if (state.selectedKey) {
      closeInspector(false);
    }

    updateAgeText();
  }

  function clearScheduledPoll() {
    if (state.timerId) {
      clearTimeout(state.timerId);
      state.timerId = null;
    }
  }

  function scheduleNextPoll() {
    clearScheduledPoll();
    if (state.destroyed || state.suspended || state.paused || !state.inView || document.visibilityState === "hidden") {
      return;
    }
    const backoff = [30000, 60000, 120000, 300000];
    const delay = backoff[Math.min(state.consecutiveErrors, backoff.length - 1)];
    state.timerId = setTimeout(() => fetchFeed(false), delay);
  }

  async function fetchFeed(manual = false) {
    if (state.destroyed || state.suspended || state.fetching) return;
    if (!manual && (state.paused || !state.inView || document.visibilityState === "hidden")) return;
    clearScheduledPoll();
    state.fetching = true;
    refreshBtn.disabled = true;
    const ctrl = new AbortController();
    state.controller = ctrl;
    const timeoutId = setTimeout(() => ctrl.abort(), 8000);

    try {
      const headers = { Accept: "application/json" };
      if (state.etag) headers["If-None-Match"] = state.etag;
      const resp = await fetch(endpoint, {
        method: "GET",
        credentials: "omit",
        headers,
        signal: ctrl.signal,
      });
      if (state.destroyed || state.suspended) return;

      if (resp.status === 304 && state.data) {
        // P1-4B: Never rebuild DOM or clobber focus on unchanged 304!
        state.consecutiveErrors = 0;
        const wasStale = state.stale;
        state.stale = false;
        state.lastSuccessMs = Date.now();
        if (wasStale) {
          const isDemo = state.data.mode === "demo_sample";
          liveBadge.textContent = isDemo ? "● SAMPLE DATA" : (state.paused ? "● PAUSED" : "● LIVE");
          liveBadge.className = isDemo ? "ps-live-pill is-demo" : (state.paused ? "ps-live-pill is-paused" : "ps-live-pill is-live");
          if (!isDemo) noticeBar.className = "ps-notice hidden";
        }
        updateAgeText();
        return;
      }
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`);
      }
      const nextEtag = resp.headers.get("ETag");
      const json = await resp.json();
      if (!json || typeof json !== "object") {
        throw new Error("Invalid checkpoint feed response");
      }
      if (nextEtag) state.etag = nextEtag;
      state.data = json;
      state.consecutiveErrors = 0;
      state.stale = false;
      state.lastSuccessMs = Date.now();
      renderFeed(json);
    } catch (err) {
      if (err?.name === "AbortError" || state.destroyed || state.suspended) return;
      state.consecutiveErrors += 1;
      state.stale = true;
      if (state.data) {
        liveBadge.textContent = "● STALE";
        liveBadge.className = "ps-live-pill is-stale";
        const age = state.lastSuccessMs ? formatRelativeAge(Date.now() - state.lastSuccessMs) : "moments ago";
        noticeBar.textContent = `Live updates are temporarily unavailable. Showing last known checkpoint state (${age}).`;
        noticeBar.className = "ps-notice is-warn";
        updateAgeText();
      } else {
        liveBadge.textContent = "● UNAVAILABLE";
        liveBadge.className = "ps-live-pill is-stale";
        updatedLabel.textContent = "Offline";
        noticeBar.textContent = "Live transparency log updates are temporarily unavailable. Retrying automatically.";
        noticeBar.className = "ps-notice is-warn";
      }
    } finally {
      clearTimeout(timeoutId);
      state.fetching = false;
      if (state.controller === ctrl) state.controller = null;
      refreshBtn.disabled = false;
      scheduleNextPoll();
    }
  }

  refreshBtn.addEventListener("click", () => fetchFeed(true));
  pauseBtn.addEventListener("click", () => {
    state.paused = !state.paused;
    pauseBtn.setAttribute("aria-pressed", state.paused ? "true" : "false");
    pauseBtn.setAttribute("aria-label", state.paused ? "Resume automatic updates" : "Pause automatic updates");
    pauseBtn.title = state.paused ? "Resume auto-refresh" : "Pause auto-refresh";
    pauseBtn.textContent = state.paused ? "▶" : "Ⅱ";
    if (state.paused) {
      clearScheduledPoll();
      if (state.data) renderFeed(state.data);
    } else {
      fetchFeed(true);
    }
  });

  const onKeyDown = (ev) => {
    if (ev.key === "Escape" && state.selectedKey) {
      closeInspector(true);
    }
  };
  document.addEventListener("keydown", onKeyDown);

  const onVisibility = () => {
    if (document.visibilityState === "hidden") {
      clearScheduledPoll();
      if (state.controller) state.controller.abort();
    } else if (!state.paused && state.inView) {
      fetchFeed(false);
    }
  };
  document.addEventListener("visibilitychange", onVisibility);

  const onOnline = () => {
    if (!state.paused && state.inView && document.visibilityState !== "hidden") {
      fetchFeed(false);
    }
  };
  window.addEventListener("online", onOnline);

  // P1-4C: Suspend cleanly for BFCache (`ev.persisted`) and recover on `pageshow`!
  const onPageHide = (ev) => {
    state.suspended = true;
    clearScheduledPoll();
    if (state.controller) state.controller.abort();
    if (!ev || !ev.persisted) {
      if (state.ageTimerId) {
        clearInterval(state.ageTimerId);
        state.ageTimerId = null;
      }
    }
  };
  window.addEventListener("pagehide", onPageHide);

  const onPageShow = (ev) => {
    if (state.destroyed) return;
    if (ev && ev.persisted) {
      state.suspended = false;
      if (!state.ageTimerId) {
        state.ageTimerId = setInterval(updateAgeText, 10000);
      }
      if (!state.paused && state.inView && document.visibilityState !== "hidden") {
        fetchFeed(false);
      }
    }
  };
  window.addEventListener("pageshow", onPageShow);

  state.ageTimerId = setInterval(updateAgeText, 10000);

  if (typeof IntersectionObserver === "function") {
    const io = new IntersectionObserver(
      (entries) => {
        const visible = entries.some((e) => e.isIntersecting);
        state.inView = visible;
        if (visible) {
          if (!state.data && !state.paused && !state.suspended) {
            fetchFeed(false);
          } else {
            scheduleNextPoll();
          }
        } else {
          clearScheduledPoll();
        }
      },
      { rootMargin: "200px 0px" }
    );
    state.observer = io;
    io.observe(rootEl);
  } else {
    state.inView = true;
    fetchFeed(false);
  }

  return {
    refresh: () => fetchFeed(true),
    destroy: () => {
      state.destroyed = true;
      state.suspended = true;
      clearScheduledPoll();
      if (state.ageTimerId) {
        clearInterval(state.ageTimerId);
        state.ageTimerId = null;
      }
      if (state.controller) state.controller.abort();
      if (state.observer) {
        state.observer.disconnect();
        state.observer = null;
      }
      document.removeEventListener("keydown", onKeyDown);
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("online", onOnline);
      window.removeEventListener("pagehide", onPageHide);
      window.removeEventListener("pageshow", onPageShow);
    },
  };
}

export function autoMountProofStreams() {
  for (const el of document.querySelectorAll("[data-proof-stream]")) {
    mountProofStream(el);
  }
}

autoMountProofStreams();
