/**
 * ProofCam Shared Pure Verification Policy (`verifier/verification_policy.js`) — Milestone H26.
 *
 * Single authoritative pure-ESM classification module imported by:
 *   1. First-party consumer web verifier (`verifier/app.js`)
 *   2. Open-source L1 Verification SDK (`sdk/js/proofcam-sdk.mjs`)
 *   3. Independent L2 applications via `ProofCamL1Client`
 *
 * Security & Semantic Invariants:
 * - Zero DOM, zero network, zero Node-only APIs (100% pure deterministic ESM).
 * - Mirror provenance ALWAYS overrides unsigned live-status metadata (`historical_only`).
 * - Legacy still photographs may omit `capture.media_kind` (defaults to `"photo"`).
 * - Video requires `video_policy_v === 1` and a supported 128-bit watermark scheme.
 * - Unknown future `depth_policy_v` values degrade conservatively to `unsupported_policy`.
 * - Audio authenticity requires byte-exact file integrity; visual similarity NEVER proves untouched audio.
 * - Candidate association (`attribution`) and receipt integrity remain independent findings.
 * - Bitcoin proof availability (`bitcoin_proof_available`) is distinct from local Bitcoin block verification.
 */

export const SUPPORTED_PHOTO_WM_SCHEMES = Object.freeze(
  new Set(["proofcam-tilewm-v2.1", "proofcam-dct-norm512-v1"])
);
export const SUPPORTED_VIDEO_WM_SCHEMES = Object.freeze(
  new Set(["proofcam-tilewm-v2.1-video"])
);

/**
 * Pure deterministic device-trust classification.
 *
 * Precedence:
 *  1. Blind availability mirror -> `historical_only` (ALWAYS overrides unsigned `deviceStatus`!)
 *  2. `compromised` | `revoked` | `lost` ->
 *       - If `suspectedCompromiseFrom` is missing/unparseable or `registeredAt >= suspectedCompromiseFrom`:
 *         `compromised_window_warning` (severity: "danger")
 *       - Else (`registeredAt < suspectedCompromiseFrom`):
 *         `historical_pre_compromise` (severity: "notice")
 *  3. `retired` -> `retired_historical` (severity: "notice")
 *  4. `active` -> `active` (severity: "ok", reported by online primary)
 *  5. Anything else / missing -> `unknown` (severity: "notice")
 */
export function classifyDeviceTrust({
  evidenceSource = null,
  servedFromMirror = false,
  deviceStatus = null,
  registeredAt = null,
  effectiveAt = null,
  suspectedCompromiseFrom = null,
} = {}) {
  const normSource = String(evidenceSource || "").toLowerCase();
  if (normSource === "portable_bundle") {
    return {
      status: "historical_only",
      severity: "notice",
      currentStatusKnown: false,
      requiresWarning: true,
      reason: "portable_bundle_offline",
      rawStatus: "historical_only",
      inCompromiseWindow: false,
      effectiveAt: null,
      suspectedCompromiseFrom: null,
    };
  }

  const isMirror =
    Boolean(servedFromMirror) ||
    normSource === "blind_availability_mirror" ||
    normSource === "mirror";

  if (isMirror) {
    return {
      status: "historical_only",
      severity: "notice",
      currentStatusKnown: false,
      requiresWarning: true,
      reason: "mirror_evidence",
      rawStatus: "historical_only",
      inCompromiseWindow: false,
      effectiveAt: null,
      suspectedCompromiseFrom: null,
    };
  }

  const rawStatus = String(deviceStatus || "").toLowerCase();
  const compFrom = suspectedCompromiseFrom ? String(suspectedCompromiseFrom) : null;
  const effAt = effectiveAt ? String(effectiveAt) : null;

  if (rawStatus === "compromised" || rawStatus === "revoked" || rawStatus === "lost") {
    const regMs = registeredAt ? Date.parse(String(registeredAt)) : NaN;
    const compMs = compFrom ? Date.parse(compFrom) : NaN;
    const inCompromiseWindow = !Number.isFinite(compMs) || !Number.isFinite(regMs) || regMs >= compMs;

    if (rawStatus === "lost" && !compFrom) {
      return {
        status: "lost_historical",
        severity: "notice",
        currentStatusKnown: true,
        requiresWarning: true,
        reason: "device_lost",
        rawStatus,
        inCompromiseWindow: false,
        effectiveAt: effAt,
        suspectedCompromiseFrom: null,
      };
    }

    if (inCompromiseWindow) {
      return {
        status: "compromised_window_warning",
        severity: "danger",
        currentStatusKnown: true,
        requiresWarning: true,
        reason: "compromise_window",
        rawStatus,
        inCompromiseWindow: true,
        effectiveAt: effAt,
        suspectedCompromiseFrom: compFrom,
      };
    }

    return {
      status: "historical_pre_compromise",
      severity: "notice",
      currentStatusKnown: true,
      requiresWarning: true,
      reason: "pre_compromise_capture",
      rawStatus,
      inCompromiseWindow: false,
      effectiveAt: effAt,
      suspectedCompromiseFrom: compFrom,
    };
  }

  if (rawStatus === "retired") {
    return {
      status: "retired_historical",
      severity: "notice",
      currentStatusKnown: true,
      requiresWarning: false,
      reason: "device_retired",
      rawStatus,
      inCompromiseWindow: false,
      effectiveAt: effAt,
      suspectedCompromiseFrom: null,
    };
  }

  if (rawStatus === "active") {
    return {
      status: "active",
      severity: "ok",
      currentStatusKnown: true,
      requiresWarning: false,
      reason: "reported_active",
      rawStatus,
      inCompromiseWindow: false,
      effectiveAt: effAt,
      suspectedCompromiseFrom: null,
    };
  }

  return {
    status: "unknown",
    severity: "notice",
    currentStatusKnown: false,
    requiresWarning: true,
    reason: "status_unavailable",
    rawStatus: "unknown",
    inCompromiseWindow: false,
    effectiveAt: effAt,
    suspectedCompromiseFrom: null,
  };
}

/**
 * Validate ReceiptV1 media profile (`photo` vs `video`), policy version, and watermark scheme.
 * Legacy photo receipts may omit `capture.media_kind` (defaults to `"photo"`).
 * Throws an explicit Error on malformed receipts, unsupported media kinds, or unsupported policy versions.
 */
export function assertMediaProfile(receipt, { expectedKind = null } = {}) {
  if (!(receipt instanceof Map)) {
    throw new Error("Malformed ReceiptV1 payload");
  }
  if (receipt.get("v") !== 1) {
    throw new Error(`Unsupported ReceiptV1 version: ${String(receipt.get("v"))}`);
  }
  const cap = receipt.get("capture");
  if (!(cap instanceof Map)) {
    throw new Error("Missing capture metadata in ReceiptV1");
  }

  const rawMediaKind = cap.get("media_kind");
  const mediaKind =
    rawMediaKind === undefined || rawMediaKind === null
      ? "photo"
      : String(rawMediaKind).toLowerCase();

  if (mediaKind !== "photo" && mediaKind !== "video") {
    throw new Error(`Unsupported receipt media_kind: ${String(rawMediaKind)}`);
  }

  if (expectedKind && mediaKind !== expectedKind) {
    throw new Error(`Unsupported media kind for ${expectedKind} verifier: ${mediaKind}`);
  }

  const wm = receipt.get("watermark");
  const wmScheme = wm instanceof Map ? String(wm.get("scheme") || "") : "";
  const wmBits = wm instanceof Map ? wm.get("payload_bits") : null;

  if (mediaKind === "video") {
    const videoPolicyV = cap.get("video_policy_v");
    if (videoPolicyV !== 1) {
      throw new Error(`Unsupported video_policy_v: ${String(videoPolicyV ?? "missing")} (expected 1)`);
    }
    if (!(wm instanceof Map)) {
      throw new Error("Missing watermark metadata in VideoReceiptV1");
    }
    if (!SUPPORTED_VIDEO_WM_SCHEMES.has(wmScheme)) {
      throw new Error(`Unsupported video watermark scheme: ${wmScheme || "missing"}`);
    }
    if (wmBits !== 128) {
      throw new Error(`Unsupported video watermark payload_bits: ${String(wmBits)} (expected 128)`);
    }
    return { mediaKind: "video", videoPolicyV: 1, wmScheme };
  }

  if (wm instanceof Map && wmScheme && !SUPPORTED_PHOTO_WM_SCHEMES.has(wmScheme)) {
    throw new Error(`Unsupported photo watermark scheme: ${wmScheme}`);
  }
  return { mediaKind: "photo", videoPolicyV: null, wmScheme };
}

/**
 * Pure deterministic physical scene depth classification across v1, calibrated v2,
 * conflicting v2 summaries, and unknown future policy versions.
 */
export function classifyPhysicalEvidence(receipt, evidence = null) {
  const cap = receipt instanceof Map ? receipt.get("capture") : null;
  if (!(cap instanceof Map)) {
    return {
      code: "unavailable",
      depthPolicyV: -1,
      rawDepthEvidence: "unavailable",
      v2Calibrated: false,
      hasValidV2Summary: false,
      hasConflictingV2Summary: false,
    };
  }

  const rawPolicyV = cap.get("depth_policy_v");
  const depthPolicyV =
    typeof rawPolicyV === "number" && Number.isInteger(rawPolicyV)
      ? rawPolicyV
      : rawPolicyV === undefined || rawPolicyV === null
        ? 1
        : -1;

  const rawDepthEvidence =
    typeof cap.get("depth_evidence") === "string" ? cap.get("depth_evidence") : "unavailable";
  const receiptCamMode = typeof cap.get("camera_mode") === "string" ? cap.get("camera_mode") : "";
  const depthV2 = evidence instanceof Map ? evidence.get("depth_evidence_v2") : null;

  const hasValidV2Summary =
    depthPolicyV === 2 &&
    depthV2 instanceof Map &&
    depthV2.get("policy_v") === 2 &&
    depthV2.get("sensor_mode") === receiptCamMode &&
    depthV2.get("export_region_depth_evidence") === rawDepthEvidence &&
    typeof depthV2.get("calibrated_intrinsics") === "boolean";
  const v2Calibrated = hasValidV2Summary && depthV2.get("calibrated_intrinsics") === true;
  const hasConflictingV2Summary = depthPolicyV === 2 && depthV2 instanceof Map && !hasValidV2Summary;

  if (depthPolicyV !== 1 && depthPolicyV !== 2) {
    return {
      code: "unsupported_policy",
      depthPolicyV,
      rawDepthEvidence,
      v2Calibrated: false,
      hasValidV2Summary: false,
      hasConflictingV2Summary: false,
    };
  }

  if (hasConflictingV2Summary) {
    return {
      code: "conflict",
      depthPolicyV,
      rawDepthEvidence,
      v2Calibrated: false,
      hasValidV2Summary: false,
      hasConflictingV2Summary: true,
    };
  }

  if (rawDepthEvidence === "predominantlyPlanar") {
    if (depthPolicyV === 2 && !hasValidV2Summary) {
      return {
        code: "unavailable",
        depthPolicyV,
        rawDepthEvidence,
        v2Calibrated: false,
        hasValidV2Summary: false,
        hasConflictingV2Summary: false,
      };
    }
    return {
      code: "predominantly_planar",
      depthPolicyV,
      rawDepthEvidence,
      v2Calibrated,
      hasValidV2Summary,
      hasConflictingV2Summary: false,
    };
  }

  if (rawDepthEvidence === "consistentWith3DScene") {
    if (depthPolicyV === 2) {
      return {
        code: v2Calibrated ? "consistent_with_3d" : "inconclusive",
        depthPolicyV,
        rawDepthEvidence,
        v2Calibrated,
        hasValidV2Summary,
        hasConflictingV2Summary: false,
      };
    }
    return {
      code: "basic_depth_variation",
      depthPolicyV: 1,
      rawDepthEvidence,
      v2Calibrated: false,
      hasValidV2Summary: false,
      hasConflictingV2Summary: false,
    };
  }

  if (rawDepthEvidence === "inconclusive") {
    return {
      code: "inconclusive",
      depthPolicyV,
      rawDepthEvidence,
      v2Calibrated,
      hasValidV2Summary,
      hasConflictingV2Summary: false,
    };
  }

  return {
    code: "unavailable",
    depthPolicyV,
    rawDepthEvidence,
    v2Calibrated,
    hasValidV2Summary,
    hasConflictingV2Summary: false,
  };
}

export const SUPPORTED_VISUAL_DESC_ALGS = Object.freeze(new Set(["proofcam-msgrid-v2.2"]));

/**
 * Shared human presentation for all 7 physical-capture evidence states (mirrors native Swift
 * `PhysicalEvidencePresentation` from H29.4.1 so iOS, Online Verifier, and Offline PWA never drift!).
 */
export function formatPhysicalEvidencePresentation(physical) {
  const code = String(physical?.code || "unavailable");
  switch (code) {
    case "consistent_with_3d":
      return {
        code,
        tone: "positive",
        label: "3D scene depth verified (LiDAR / TrueDepth)",
        detail: "Calibrated depth sensor readings recorded a 3D scene during capture.",
      };
    case "basic_depth_variation":
      return {
        code,
        tone: "neutral",
        label: "Basic depth variation recorded",
        detail: "Legacy depth variation was recorded at capture time (pre-v2 calibration).",
      };
    case "predominantly_planar":
      return {
        code,
        tone: "warning",
        label: "Limited physical evidence · Flat surface detected",
        detail: "Depth readings looked mostly flat (for example, a screen, print, or flat wall).",
      };
    case "inconclusive":
      return {
        code,
        tone: "neutral",
        label: "Depth evidence inconclusive",
        detail: "Depth readings were recorded but could not establish 3D scene geometry.",
      };
    case "conflict":
      return {
        code,
        tone: "warning",
        label: "Depth evidence conflict",
        detail: "Signed depth metadata contained conflicting fields; treat physical depth as unverified.",
      };
    case "unsupported_policy":
      return {
        code,
        tone: "warning",
        label: "Unsupported depth policy (update verifier)",
        detail: "This capture uses a newer depth policy version than this verifier supports.",
      };
    case "unavailable":
    default:
      return {
        code: "unavailable",
        tone: "neutral",
        label: "No depth evidence recorded",
        detail: "This capture did not include calibrated depth sensor evidence.",
      };
  }
}

/**
 * Pure deterministic video audio integrity classification.
 * Audio authenticity is ONLY established by byte-exact file match.
 */
export function classifyAudioIntegrity({
  exactFileMatch = false,
  origAudioKnown = false,
  origAudioPresent = false,
  candidateAudio = "unknown",
} = {}) {
  if (exactFileMatch) {
    if (!origAudioKnown) {
      return { status: "covered_by_exact_file", detail: "exact_audio_metadata_unavailable" };
    }
    if (origAudioPresent) {
      return { status: "covered_by_exact_file", detail: "exact_with_audio" };
    }
    return { status: "no_audio_track", detail: "exact_no_audio" };
  }

  if (!origAudioKnown) {
    return { status: "unverified", detail: "derivative_audio_metadata_unavailable" };
  }
  if (!origAudioPresent) {
    return {
      status: "unverified",
      detail: candidateAudio === "present" ? "unexpected_audio_added" : "orig_had_no_audio",
    };
  }
  if (candidateAudio === "missing" || candidateAudio === "absent") {
    return { status: "unverified", detail: "audio_stripped_or_muted" };
  }
  return { status: "unverified", detail: "derivative_audio_unverified" };
}

const VERIFIED_ASSOCIATION_VERDICTS = Object.freeze(
  new Set([
    "green_exact_file_verified",
    "green_exact_video_verified",
    "blue_strong_match",
    "blue_strong_video_match",
    "blue_partial_video_match",
    "blue_ambiguous_video_match",
  ])
);

/**
 * Separate candidate attribution from cryptographic receipt validity.
 * Uses an explicit allowlist of verified verdicts so future informational verdicts
 * never accidentally upgrade to verified attribution.
 */
export function classifyCandidateAssociation(verdict) {
  const v = String(verdict || "");
  if (VERIFIED_ASSOCIATION_VERDICTS.has(v)) {
    return "verified";
  }
  if (v === "gray_no_record") {
    return "none";
  }
  return "unconfirmed_association";
}

/**
 * Honest independent timestamp evidence classification.
 * Recognizes canonical backend OTS statuses (`proof_available`, `bitcoin_confirmed`, etc.)
 * while keeping independently validated Bitcoin block confirmation strictly separate.
 */
export function classifyTimestampEvidence(transparency) {
  if (!transparency || typeof transparency !== "object") {
    return { status: "not_submitted", independentlyValidatedBitcoin: false };
  }
  const ots = String(transparency.otsStatus || "not_submitted").toLowerCase();
  if (ots === "not_included") {
    return { status: "not_included", independentlyValidatedBitcoin: false };
  }
  if (ots === "unverified_attachment") {
    return { status: "unverified_attachment", independentlyValidatedBitcoin: false };
  }
  if (
    ots === "proof_available" ||
    ots === "bitcoin_proof_available" ||
    ots === "bitcoin_anchored" ||
    ots === "bitcoin_confirmed"
  ) {
    return { status: "bitcoin_proof_available", independentlyValidatedBitcoin: false };
  }
  if (ots === "calendar_pending") {
    return { status: "calendar_pending", independentlyValidatedBitcoin: false };
  }
  return { status: "not_submitted", independentlyValidatedBitcoin: false };
}
