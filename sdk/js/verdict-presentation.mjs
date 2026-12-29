/**
 * ProofCam Shared L2 Verdict Presentation Adapter (`sdk/js/verdict-presentation.mjs` — Milestone H84.1).
 *
 * Authoritative pure-ESM presentation contract consumed by ProofCam for Telegram (`tg.proofcam.me`)
 * and third-party L2 applications so EVERY verifier presents ProofCam's cryptographic, physical,
 * device-trust, historical-beta, and timestamp findings with 100% policy parity!
 *
 * Security & Honesty Invariants:
 * - Zero DOM, zero network, zero Node-only APIs.
 * - Compromised device windows (`inCompromiseWindow` / `compromised_window_warning`) ALWAYS
 *   downgrade the banner to Apricot caution and withhold affirmative creator attribution (`showCreator: false`).
 * - Flat-surface (`predominantly_planar`) or depth-conflict (`conflict`) captures downgrade exact/strong
 *   banners to Apricot physical caution while preserving distinct cryptographic attribution metadata.
 * - Historical Beta captures (`isHistoricalBeta`) and Dev/Fixture roots (`isTestFixture`) ALWAYS
 *   emit explicit disclosure pills so archived/test records never masquerade as active production records.
 * - Never overstates `blue_ambiguous_video_match` as "Strong visual match" or transport errors as
 *   "Association conflict".
 */

import { formatPhysicalEvidencePresentation } from "../../verifier/verification_policy.js";

function extractPhysicalCode(res) {
  const raw = res?.findings?.physicalEvidence ?? res?.physicalEvidence;
  if (raw && typeof raw === "object" && typeof raw.code === "string") return raw.code;
  if (typeof raw === "string") return raw;
  return "unavailable";
}

export function formatDeviceTrustLabel(deviceTrust) {
  const status = String(deviceTrust?.status || deviceTrust || "unknown");
  switch (status) {
    case "active":
      return "Active attested device";
    case "historical_only":
      return deviceTrust?.reason === "portable_bundle_offline"
        ? "Offline check (live status unavailable)"
        : "Historical / mirror check (live status unavailable)";
    case "retired_historical":
      return "Retired device (historical capture)";
    case "lost_historical":
      return "Device later reported lost";
    case "historical_pre_compromise":
      return "Signed before later device compromise";
    case "compromised_window_warning":
      return "Signing key reported compromised";
    case "unknown":
    default:
      return "Live device status unavailable";
  }
}

export function formatTimestampLabel(timestampStatus) {
  const s = String(timestampStatus || "");
  switch (s) {
    case "bitcoin_proof_available":
      return "Bitcoin timestamp proof available";
    case "calendar_pending":
      return "Bitcoin timestamp pending";
    case "not_included":
      return "No timestamp proof included";
    case "unverified_attachment":
      return "Timestamp attachment unverified";
    case "not_submitted":
      return "No Bitcoin submission recorded";
    default:
      return "Timestamp status unavailable";
  }
}

export function formatEvidenceSourceLabel(res) {
  const v = String(res?.verdict || "");
  if (v === "verification_error") {
    return res?.errorCategory === "network" ? "Record lookup unavailable" : "Local validation";
  }
  const src = String(res?.evidenceSource || "");
  if (src === "embedded_passport") {
    return "Proof inside file";
  }
  if (src === "portable_bundle") {
    return "ProofCam Passport";
  }
  if (src === "blind_availability_mirror" || src === "mirror" || res?.servedFromMirror) {
    return "Mirrored evidence";
  }
  if (src === "primary") {
    return "Signed online record";
  }
  if (v === "gray_no_record" || v === "no_embedded_passport") {
    return "No record located";
  }
  return "Local validation";
}

/**
 * Translate a ProofCam L1 SDK result into a complete, policy-compliant presentation model.
 *
 * Returns:
 *   {
 *     tone: "mint" | "sky" | "apricot" | "raspberry" | "neutral",
 *     icon: string,
 *     title: string,
 *     desc: string,
 *     showCreator: boolean,
 *     haptic: "success" | "warning" | "error",
 *     physical: { code, tone, label, detail },
 *     sourceLabel: string,
 *     deviceTrustLabel: string | null,
 *     timestampLabel: string | null,
 *     disclosures: Array<{ kind: string, tone: "info" | "warning" | "danger", text: string }>,
 *     creator: object | null,
 *   }
 */
export function presentProofCamVerdict(res) {
  const v = String(res?.verdict || "");
  const physicalCode = extractPhysicalCode(res);
  const physical = formatPhysicalEvidencePresentation({ code: physicalCode });
  const deviceTrust = res?.deviceTrust && typeof res.deviceTrust === "object" ? res.deviceTrust : null;
  const deviceStatus = deviceTrust?.status || res?.findings?.deviceTrust || null;
  const inCompromiseWindow = Boolean(
    deviceTrust?.inCompromiseWindow || deviceStatus === "compromised_window_warning"
  );
  const attribution = res?.findings?.attribution || null;
  const sourceLabel = formatEvidenceSourceLabel(res);
  const timestampStatus = res?.findings?.timestamp || res?.timestampStatus || null;
  const disclosures = [];

  if (res?.creator?.isHistoricalBeta || res?.verificationDomain?.kind === "historical_beta") {
    disclosures.push({
      kind: "historical_beta",
      tone: "info",
      text: "BETA CAPTURE · HISTORICAL ARCHIVE — Signed under ProofCam's preserved beta archive; live device status is historical only.",
    });
  }
  if (res?.creator?.isTestFixture || res?.verificationDomain?.kind === "development") {
    disclosures.push({
      kind: "dev_fixture",
      tone: "warning",
      text: "DEV / TEST FIXTURE ROOT — Signed by a non-production development key.",
    });
  }
  if (deviceStatus === "lost_historical") {
    disclosures.push({
      kind: "lost_historical",
      tone: "warning",
      text: deviceTrust?.warning || "Signing device was later reported lost; historical capture preserved.",
    });
  } else if (deviceStatus === "historical_pre_compromise") {
    disclosures.push({
      kind: "historical_pre_compromise",
      tone: "warning",
      text: deviceTrust?.warning || "Signing device was later reported compromised; this capture was registered earlier.",
    });
  }

  // 1. Account deleted / unavailable
  if (v === "account_deleted" || res?.reason === "account_deleted" || res?.status === "account_deleted") {
    return {
      tone: "neutral",
      icon: "○",
      title: "Account unavailable",
      desc: "This ProofCam account was deleted, so its online capture record is no longer available.",
      showCreator: false,
      haptic: "warning",
      physical,
      sourceLabel: "Signed online record",
      deviceTrustLabel: null,
      timestampLabel: null,
      disclosures,
      creator: null,
    };
  }

  // 2. Local validation / transport / decode errors (NEVER mislabeled as "Association conflict"!)
  if (v === "verification_error") {
    return {
      tone: "apricot",
      icon: "!",
      title: "Could not complete check",
      desc: String(res?.errorDetail || res?.errorMessage || "Unable to verify this file right now."),
      showCreator: false,
      haptic: "warning",
      physical,
      sourceLabel,
      deviceTrustLabel: null,
      timestampLabel: null,
      disclosures,
      creator: null,
    };
  }

  // 3. Cryptographic conflicts & invalid embedded Passports (strictly fail-closed!)
  if (
    v === "conflict_association" ||
    v === "association_conflict" ||
    v === "embedded_passport_invalid" ||
    v === "malformed_embedded_passport" ||
    v === "unsupported_proof_version"
  ) {
    const isEmb =
      v === "embedded_passport_invalid" ||
      v === "malformed_embedded_passport" ||
      v === "unsupported_proof_version";
    return {
      tone: "raspberry",
      icon: "✕",
      title: isEmb ? "Embedded proof invalid" : "Association conflict",
      desc:
        String(res?.errorDetail || res?.errorMessage || res?.reason || "").trim() ||
        "The ProofCam cryptographic evidence failed validation.",
      showCreator: false,
      haptic: "error",
      physical,
      sourceLabel,
      deviceTrustLabel: null,
      timestampLabel: null,
      disclosures,
      creator: null,
    };
  }

  // 4. Embedded Passport needs capability link
  if (v === "capability_required") {
    return {
      tone: "apricot",
      icon: "🔑",
      title: "Verification link needed",
      desc: "A ProofCam Passport is embedded in this file, but no invisible watermark was decoded. Paste the ProofCam link (#s=...) to verify it offline.",
      showCreator: false,
      haptic: "warning",
      physical,
      sourceLabel: "Proof inside file",
      deviceTrustLabel: null,
      timestampLabel: null,
      disclosures,
      creator: null,
    };
  }

  // 5. Compromised device window ALWAYS overrides green/blue verdicts and withholds attribution!
  const isAffirmativeVerdict =
    v === "green_exact_file_verified" ||
    v === "green_exact_video_verified" ||
    v === "green_embedded_original_verified" ||
    v === "blue_strong_match" ||
    v === "blue_strong_video_match" ||
    v === "blue_partial_video_match" ||
    v === "blue_ambiguous_video_match";

  if (isAffirmativeVerdict && inCompromiseWindow) {
    disclosures.unshift({
      kind: "compromised_window",
      tone: "danger",
      text:
        deviceTrust?.warning ||
        "The signing device key was reported compromised during this capture window. Affirmative attribution is withheld.",
    });
    return {
      tone: "apricot",
      icon: "!",
      title: "Signing key reported compromised",
      desc: "This media matches a registered capture, but its signing key was reported compromised during this window. Creator attribution is withheld.",
      showCreator: false,
      haptic: "error",
      physical,
      sourceLabel,
      deviceTrustLabel: formatDeviceTrustLabel(deviceTrust),
      timestampLabel: timestampStatus ? formatTimestampLabel(timestampStatus) : null,
      disclosures,
      creator: null,
    };
  }

  // 6. Affirmative cryptographic matches (Exact, Embedded Original, Strong, Partial, Ambiguous)
  if (isAffirmativeVerdict) {
    // Strict P0-1 contract: NEVER display creator identity unless SDK explicitly affirms attribution === "verified"!
    const canShowCreator = Boolean(
      res?.creator?.handle &&
        !inCompromiseWindow &&
        attribution === "verified"
    );
    const hasPhysicalWarning = physical.code === "predominantly_planar" || physical.code === "conflict";

    if (hasPhysicalWarning) {
      disclosures.unshift({
        kind: physical.code === "predominantly_planar" ? "planar_surface" : "depth_conflict",
        tone: "warning",
        text:
          physical.code === "predominantly_planar"
            ? "Flat surface detected: depth readings looked mostly flat (such as a screen, printout, or wall)."
            : "Physical depth conflict: signed depth metadata contained inconsistent fields.",
      });
      return {
        tone: "apricot",
        icon: "!",
        title:
          physical.code === "predominantly_planar"
            ? "Flat surface detected"
            : "Physical evidence inconsistency",
        desc:
          v === "green_embedded_original_verified"
            ? "Registered media matches the embedded proof, but physical capture depth raised a caution."
            : "Media matches the signed capture, but physical capture depth raised a caution.",
        showCreator: canShowCreator,
        haptic: "warning",
        physical,
        sourceLabel,
        deviceTrustLabel: deviceStatus ? formatDeviceTrustLabel(deviceTrust || deviceStatus) : null,
        timestampLabel: timestampStatus ? formatTimestampLabel(timestampStatus) : null,
        disclosures,
        creator: canShowCreator ? res.creator : null,
      };
    }

    if (v === "green_embedded_original_verified") {
      return {
        tone: "mint",
        icon: "✓",
        title: "Original media verified",
        desc: "Registered media verified offline from the embedded ProofCam Passport.",
        showCreator: canShowCreator,
        haptic: "success",
        physical,
        sourceLabel: "Proof inside file",
        deviceTrustLabel: deviceStatus ? formatDeviceTrustLabel(deviceTrust || deviceStatus) : null,
        timestampLabel: timestampStatus ? formatTimestampLabel(timestampStatus) : null,
        disclosures,
        creator: canShowCreator ? res.creator : null,
      };
    }
    if (v === "green_exact_file_verified" || v === "green_exact_video_verified") {
      return {
        tone: "mint",
        icon: "✓",
        title: "Exact file verified",
        desc: "Matches the signed capture file byte-for-byte.",
        showCreator: canShowCreator,
        haptic: "success",
        physical,
        sourceLabel,
        deviceTrustLabel: deviceStatus ? formatDeviceTrustLabel(deviceTrust || deviceStatus) : null,
        timestampLabel: timestampStatus ? formatTimestampLabel(timestampStatus) : null,
        disclosures,
        creator: canShowCreator ? res.creator : null,
      };
    }
    if (v === "blue_ambiguous_video_match") {
      return {
        tone: "sky",
        icon: "✓",
        title: "Visual similarity detected",
        desc: "Frames visually match a signed video, though timeline alignment was ambiguous (for example, static or repetitive motion).",
        showCreator: canShowCreator,
        haptic: "success",
        physical,
        sourceLabel,
        deviceTrustLabel: deviceStatus ? formatDeviceTrustLabel(deviceTrust || deviceStatus) : null,
        timestampLabel: timestampStatus ? formatTimestampLabel(timestampStatus) : null,
        disclosures,
        creator: canShowCreator ? res.creator : null,
      };
    }
    if (v === "blue_partial_video_match") {
      return {
        tone: "sky",
        icon: "✓",
        title: "Partial visual match",
        desc: "Matches a trimmed clip from the signed video capture.",
        showCreator: canShowCreator,
        haptic: "success",
        physical,
        sourceLabel,
        deviceTrustLabel: deviceStatus ? formatDeviceTrustLabel(deviceTrust || deviceStatus) : null,
        timestampLabel: timestampStatus ? formatTimestampLabel(timestampStatus) : null,
        disclosures,
        creator: canShowCreator ? res.creator : null,
      };
    }
    return {
      tone: "sky",
      icon: "✓",
      title: "Strong visual match",
      desc: "Consistent with the signed capture after sharing or recompression.",
      showCreator: canShowCreator,
      haptic: "success",
      physical,
      sourceLabel,
      deviceTrustLabel: deviceStatus ? formatDeviceTrustLabel(deviceTrust || deviceStatus) : null,
      timestampLabel: timestampStatus ? formatTimestampLabel(timestampStatus) : null,
      disclosures,
      creator: canShowCreator ? res.creator : null,
    };
  }

  // 7. Visual differences detected (tampered/edited — attribution STRICTLY withheld!)
  if (v === "amber_visual_differences" || v === "amber_video_visual_differences") {
    return {
      tone: "apricot",
      icon: "!",
      title: "Visual differences detected",
      desc: "This copy differs from the signed capture. Attribution is withheld.",
      showCreator: false,
      haptic: "warning",
      physical,
      sourceLabel,
      deviceTrustLabel: null,
      timestampLabel: null,
      disclosures,
      creator: null,
    };
  }

  // 8. Inconclusive visual match (record existed, couldn't establish match)
  if (v === "gray_inconclusive" || v === "gray_video_inconclusive") {
    return {
      tone: "neutral",
      icon: "○",
      title: "Inconclusive visual match",
      desc: "A ProofCam record was checked, but visual similarity could not be confirmed for this copy.",
      showCreator: false,
      haptic: "warning",
      physical,
      sourceLabel,
      deviceTrustLabel: null,
      timestampLabel: null,
      disclosures,
      creator: null,
    };
  }

  // 9. No ProofCam record found
  return {
    tone: "neutral",
    icon: "○",
    title: "No ProofCam record found",
    desc: "No valid ProofCam signature was detected in this file. That does not prove it is fake.",
    showCreator: false,
    haptic: "warning",
    physical,
    sourceLabel: "No record located",
    deviceTrustLabel: null,
    timestampLabel: null,
    disclosures,
    creator: null,
  };
}
