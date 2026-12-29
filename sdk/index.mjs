/**
 * ProofCam Public L1 Verification SDK Entry Point (`sdk/index.mjs` — Milestone H33).
 *
 * Curated public surface for third-party L2 applications (browsers & Node.js).
 * Defaults to fail-closed `environment: "production"` until service roots are provisioned.
 */

export {
  ProofCamL1Client,
  parseShareLink,
  getTrustEnvironmentInfo,
  isVideoFile,
  MAX_PHOTO_BYTES,
  MAX_PHOTO_PIXELS,
  MAX_PHOTO_DIMENSION,
  MAX_VIDEO_BYTES,
  MAX_VIDEO_DIMENSION,
  MAX_VIDEO_DURATION_SECONDS,
  MAX_PASSPORT_BYTES,
} from "./js/proofcam-sdk.mjs";

export {
  EmbeddedPassportError,
  MAX_EMBEDDED_PASSPORT_BYTES,
  MAX_EMBEDDED_PHOTO_FILE_BYTES,
  MAX_EMBEDDED_VIDEO_FILE_BYTES,
  embedPassportInJpeg,
  embedPassportInMp4,
  extractEmbeddedPassport,
  extractPassportFromJpeg,
  extractPassportFromMp4,
} from "../verifier/embedded_passport.js";

export {
  formatDeviceTrustLabel,
  formatEvidenceSourceLabel,
  formatTimestampLabel,
  presentProofCamVerdict,
} from "./js/verdict-presentation.mjs";
