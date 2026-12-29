import Foundation
import CryptoKit

/// Native Swift Accountless Offline Media Verifier (`OfflineMediaVerifier`, Milestones H29.4.1–H29.4.4).
///
/// Zero network calls, zero active account, zero private signing key!
/// Combines:
/// 1. Strict local capability resolution (`discoverFromMedia` via bounded streaming TileWM v2.1
///    OR strict HTTPS `verificationLink` `#s=...` OR programmatic `suppliedSecret`)
/// 2. Authoritative offline `ProofCamPassportVerifier.verify(...)`
/// 3. Exact whole-file SHA-256 fast path (Green)
/// 4. Association-conflict protection when a supplied link disagrees with an embedded watermark
/// 5. Calibrated `ProofCamVisualMatcher.evaluateCandidateImageV2(...)` with framing-honest copy
public enum CapabilityInput: Equatable, Sendable {
    case discoverFromMedia
    case suppliedSecret(Data)
    case verificationLink(String)
}

public enum OfflineMediaVerdict: String, Equatable, Sendable {
    case exactFile = "exact_file"
    case exactOriginalMedia = "exact_original_media"
    case strongVisualMatch = "strong_visual_match"
    case partialVideoMatch = "partial_video_match"
    case ambiguousVideoMatch = "ambiguous_video_match"
    case visualDifferences = "visual_differences"
    case inconclusive = "inconclusive"
    case associationConflict = "association_conflict"
    case capabilityRequired = "capability_required"
    case invalidPassport = "invalid_passport"
    case unsupportedMedia = "unsupported_media"
}

public struct MediaIntegrityFinding: Equatable, Sendable {
    public let title: String
    public let detail: String
    public let exactFileMatch: Bool
    public let framingMode: String?
    public let visualMatch: ProofCamVisualMatcher.MatchResult?
}

public struct AttributionFinding: Equatable, Sendable {
    public let showCreatorAttribution: Bool
    public let creator: VerifiedPassportCreator?
    public let note: String
}

/// Standardized consumer-facing presentation of `PhysicalEvidenceFinding` (H29.4.1 P1-1).
/// Uses `DepthEvidence` directly (never mismatched snake_case strings!) and preserves the
/// inconsistency override so affirmative badges are NEVER shown on inconsistent receipts.
public struct PhysicalEvidencePresentation: Equatable, Sendable {
    public enum Tone: String, Equatable, Sendable {
        case positive
        case neutral
        case warning
    }

    public let text: String
    public let tone: Tone

    public static func from(_ finding: PhysicalEvidenceFinding) -> PhysicalEvidencePresentation {
        if finding.hasInconsistency {
            return PhysicalEvidencePresentation(
                text: "Physical evidence could not be confirmed",
                tone: .warning
            )
        }
        if !finding.isSupportedPolicy {
            return PhysicalEvidencePresentation(
                text: "Unsupported depth evidence version",
                tone: .neutral
            )
        }
        guard let parsed = DepthEvidence(rawValue: finding.depthEvidence) else {
            return PhysicalEvidencePresentation(
                text: "Physical evidence could not be confirmed",
                tone: .warning
            )
        }
        switch parsed {
        case .consistentWith3DScene:
            if finding.depthPolicyVersion == 2 {
                if finding.v2Calibrated {
                    return PhysicalEvidencePresentation(text: "Depth supports a 3D scene", tone: .positive)
                }
                return PhysicalEvidencePresentation(text: "Depth evidence was inconclusive", tone: .neutral)
            }
            return PhysicalEvidencePresentation(text: "Basic depth variation detected", tone: .neutral)
        case .predominantlyPlanar:
            return PhysicalEvidencePresentation(
                text: "Limited physical evidence · Flat surface detected",
                tone: .warning
            )
        case .inconclusive:
            return PhysicalEvidencePresentation(text: "Depth evidence was inconclusive", tone: .neutral)
        case .unavailable:
            return PhysicalEvidencePresentation(text: "Depth evidence unavailable", tone: .neutral)
        }
    }
}

public struct VerifiedMediaResult: Equatable, Sendable {
    public let verdict: OfflineMediaVerdict
    public let passport: VerifiedPassportEvidence?
    public let mediaIntegrity: MediaIntegrityFinding
    public let attribution: AttributionFinding
    public let physicalEvidence: PhysicalEvidenceFinding?
    public let videoTimeline: VideoTimelineFinding?
    public let networkUsed: Bool
    public let watermarkDiscovered: Bool
    public let isEmbeddedPassport: Bool
    public let errorMessage: String?

    internal init(
        verdict: OfflineMediaVerdict,
        passport: VerifiedPassportEvidence?,
        mediaIntegrity: MediaIntegrityFinding,
        attribution: AttributionFinding,
        physicalEvidence: PhysicalEvidenceFinding?,
        videoTimeline: VideoTimelineFinding? = nil,
        networkUsed: Bool = false,
        watermarkDiscovered: Bool,
        isEmbeddedPassport: Bool = false,
        errorMessage: String? = nil
    ) {
        self.verdict = verdict
        self.passport = passport
        self.mediaIntegrity = mediaIntegrity
        self.attribution = attribution
        self.physicalEvidence = physicalEvidence
        self.videoTimeline = videoTimeline
        self.networkUsed = networkUsed
        self.watermarkDiscovered = watermarkDiscovered
        self.isEmbeddedPassport = isEmbeddedPassport
        self.errorMessage = errorMessage
    }
}

public enum OfflineMediaVerifier {
    public static func unverified(
        title: String,
        detail: String,
        watermarkDiscovered: Bool = false,
        networkUsed: Bool = false
    ) -> VerifiedMediaResult {
        VerifiedMediaResult(
            verdict: .inconclusive,
            passport: nil,
            mediaIntegrity: MediaIntegrityFinding(title: title, detail: detail, exactFileMatch: false, framingMode: nil, visualMatch: nil),
            attribution: AttributionFinding(showCreatorAttribution: false, creator: nil, note: ""),
            physicalEvidence: nil,
            videoTimeline: nil,
            networkUsed: networkUsed,
            watermarkDiscovered: watermarkDiscovered,
            isEmbeddedPassport: false,
            errorMessage: nil
        )
    }

    public static func markingNetworkUsed(_ base: VerifiedMediaResult) -> VerifiedMediaResult {
        VerifiedMediaResult(
            verdict: base.verdict,
            passport: base.passport,
            mediaIntegrity: base.mediaIntegrity,
            attribution: base.attribution,
            physicalEvidence: base.physicalEvidence,
            videoTimeline: base.videoTimeline,
            networkUsed: true,
            watermarkDiscovered: base.watermarkDiscovered,
            isEmbeddedPassport: base.isEmbeddedPassport,
            errorMessage: base.errorMessage
        )
    }
    public static let maxVerificationLinkLength = 512

    public struct ParsedVerificationLink: Equatable, Sendable {
        public let origin: String
        public let lookupIDHex: String
        public let secret: Data
    }

    /// Strictly parses a canonical ProofCam share link (`https://<allowed-origin>/r/<32-lowercase-hex>#s=<b64url>`)
    /// with ZERO network requests (H29.4.1 P1-4):
    /// - Enforces length cap (<= 512 chars), HTTPS (or explicitly approved dev origin), no userinfo,
    ///   no query string (`?s=` rejected!), exact `/r/<32-lowercase-hex>` path, exactly ONE `#s=` fragment
    ///   containing canonical 16-byte unpadded Base64URL, and mandatory derived lookup-ID equality!
    public static func parseVerificationLink(
        _ rawLink: String,
        allowedOrigins: Set<String> = ["https://proofcam.me", "https://staging.devzane.ai"],
        allowHTTPInDev: Bool = false
    ) -> ParsedVerificationLink? {
        let trimmed = rawLink.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              trimmed.utf8.count <= maxVerificationLinkLength,
              !trimmed.contains(where: { $0.isWhitespace || $0.isNewline }),
              let comps = URLComponents(string: trimmed) else {
            return nil
        }

        guard let scheme = comps.scheme?.lowercased(),
              let host = comps.host?.lowercased(),
              !host.isEmpty else {
            return nil
        }
        if scheme != "https" {
            guard allowHTTPInDev && scheme == "http" && (host == "127.0.0.1" || host == "localhost") else {
                return nil
            }
        }
        // Reject userinfo (`user:pass@host`) and ANY query string (`?s=...`)
        guard comps.user == nil, comps.password == nil, comps.percentEncodedQuery == nil else {
            return nil
        }

        let originNoPort = "\(scheme)://\(host)"
        let originWithPort = comps.port.map { "\(scheme)://\(host):\($0)" } ?? originNoPort
        let normalizedAllowed = Set(allowedOrigins.map { $0.lowercased() })
        guard normalizedAllowed.contains(originWithPort) || (comps.port == nil && normalizedAllowed.contains(originNoPort)) ||
                (allowHTTPInDev && scheme == "http" && (host == "127.0.0.1" || host == "localhost") && normalizedAllowed.contains(originNoPort)) else {
            return nil
        }

        // Exact canonical path: /r/<32 lowercase hex>
        let rawPath = comps.path
        let pathParts = rawPath.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard pathParts.count == 3, pathParts[0].isEmpty, pathParts[1] == "r" else {
            return nil
        }
        let lookupHex = pathParts[2]
        guard lookupHex.utf8.count == 32,
              lookupHex.utf8.allSatisfy({ ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }) else {
            return nil
        }

        // Strict fragment: exactly one `s=<canonical 16-byte unpadded Base64URL>` field, no duplicates or extras
        guard let frag = comps.fragment, !frag.isEmpty else { return nil }
        let fragParts = frag.split(separator: "&", omittingEmptySubsequences: false)
        var secretB64: String? = nil
        var sCount = 0
        for part in fragParts {
            let kv = part.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard kv.count == 2, !kv[0].isEmpty, !kv[1].isEmpty else { return nil }
            if kv[0] == "s" {
                sCount += 1
                secretB64 = String(kv[1])
            } else {
                return nil
            }
        }
        guard sCount == 1,
              let secretB64,
              let secret = ProofCamPassportV1.base64URLDecodeStrict(secretB64),
              secret.count == 16 else {
            return nil
        }

        return ParsedVerificationLink(origin: originWithPort, lookupIDHex: lookupHex, secret: secret)
    }

    private static func blueFramingCopy(for framingMode: String) -> (title: String, detail: String) {
        if framingMode.hasPrefix("crop_preset:") {
            return (
                "Matching crop",
                "The visible portion matches a signed crop of the original. Areas outside this crop were not verified."
            )
        }
        if framingMode == "letterbox_trimmed" {
            return (
                "Matching screenshot",
                "The photograph inside this screenshot matches the signed capture."
            )
        }
        return (
            "Strong visual match",
            "This copy visually matches the signed photograph."
        )
    }

    private enum PassportReconciliation {
        case success(VerifiedPassportEvidence)
        case failure(VerifiedMediaResult)
    }

    /// Authenticates and reconciles an embedded Passport alongside an optional separate `.proofcam.json` Passport.
    /// Both Passports are verified independently against `secret` and `trustPolicy`:
    /// - If both authenticate, their authenticated `coreID` MUST match; otherwise fails closed with `.associationConflict`.
    /// - Cross-checks combined authenticated transparency attachments for equivocation/contradictions even when `coreID` matches!
    /// - Ranks ALL eligible checkpoints across both Passports by `(trustedQuorumSatisfied, checkpointSequence, recognizedWitnessCount)`.
    /// - If one authenticates and the other fails, fails closed (never silently ignores mismatch or corruption!).
    private static func authenticateAndReconcilePassports(
        primaryPassportJSON: Data,
        secondaryPassportJSON: Data?,
        capabilitySecret: Data,
        trustPolicy: PassportTrustPolicy
    ) -> PassportReconciliation {
        let primaryVerified: VerifiedPassportEvidence?
        let primaryErr: Error?
        do {
            primaryVerified = try ProofCamPassportVerifier.verify(
                passportJSON: primaryPassportJSON,
                capabilitySecret: capabilitySecret,
                trustPolicy: trustPolicy
            )
            primaryErr = nil
        } catch {
            primaryVerified = nil
            primaryErr = error
        }

        guard let secondaryPassportJSON else {
            if let pv = primaryVerified {
                return .success(pv)
            }
            if (primaryErr as? PassportVerificationError) == .capabilityMismatch {
                return .failure(failureResult(
                    verdict: .associationConflict,
                    title: "This Passport belongs to another capture",
                    detail: "The verification key does not match this ProofCam Passport."
                ))
            }
            return .failure(failureResult(
                verdict: .invalidPassport,
                title: "Passport couldn't be verified",
                detail: primaryErr?.localizedDescription ?? "Invalid ProofCam Passport."
            ))
        }

        let secondaryVerified: VerifiedPassportEvidence?
        let secondaryErr: Error?
        do {
            secondaryVerified = try ProofCamPassportVerifier.verify(
                passportJSON: secondaryPassportJSON,
                capabilitySecret: capabilitySecret,
                trustPolicy: trustPolicy
            )
            secondaryErr = nil
        } catch {
            secondaryVerified = nil
            secondaryErr = error
        }

        guard let pv = primaryVerified, let sv = secondaryVerified else {
            let isMismatch = (primaryErr as? PassportVerificationError) == .capabilityMismatch
                || (secondaryErr as? PassportVerificationError) == .capabilityMismatch
            if isMismatch {
                return .failure(failureResult(
                    verdict: .associationConflict,
                    title: "This Passport belongs to another capture",
                    detail: "The separate ProofCam Passport does not match the proof embedded inside this file."
                ))
            }
            return .failure(failureResult(
                verdict: .invalidPassport,
                title: "Passport couldn't be verified",
                detail: secondaryErr?.localizedDescription ?? primaryErr?.localizedDescription ?? "Invalid ProofCam Passport."
            ))
        }

        guard pv.coreID == sv.coreID else {
            return .failure(failureResult(
                verdict: .associationConflict,
                title: "This Passport belongs to another capture",
                detail: "The separate ProofCam Passport does not match the proof embedded inside this file."
            ))
        }

        // Cross-Passport transparency consistency gate (Astra Round 85 P1-6):
        // Verify that the union of authenticated attachment sets contains ZERO contradictory checkpoints!
        if let pDecoded = try? ProofCamPassportV1.decodeJSON(primaryPassportJSON, secret: capabilitySecret),
           let sDecoded = try? ProofCamPassportV1.decodeJSON(secondaryPassportJSON, secret: capabilitySecret) {
            let combinedAtts = pDecoded.transparencyAttachments + sDecoded.transparencyAttachments
            if !combinedAtts.isEmpty {
                do {
                    _ = try ProofCamTransparencyVerifier.verifyAttachments(
                        combinedAtts,
                        receiptCOSE: pDecoded.receiptCOSE,
                        trustPolicy: trustPolicy
                    )
                } catch {
                    return .failure(failureResult(
                        verdict: .associationConflict,
                        title: "Conflicting transparency evidence",
                        detail: "The embedded Passport and separate Passport contain contradictory transparency checkpoints."
                    ))
                }
            }
        }

        func bestCheckpointRank(_ ev: VerifiedPassportEvidence) -> (Int, UInt64, Int) {
            guard case .included(let cps) = ev.transparency, !cps.isEmpty else {
                return (-1, 0, 0)
            }
            var best: (Int, UInt64, Int) = (-1, 0, 0)
            for cp in cps {
                let rank = (
                    cp.witnesses.trustedQuorumSatisfied ? 1 : 0,
                    cp.checkpointSequence,
                    cp.witnesses.recognizedWitnessCount
                )
                if rank > best { best = rank }
            }
            return best
        }
        if bestCheckpointRank(sv) > bestCheckpointRank(pv) {
            return .success(sv)
        }
        return .success(pv)
    }

    /// Accountless, 100% offline Photo verification combining bounded streaming TileWM v2.1 discovery,
    /// `ProofCamPassportVerifier`, whole-file SHA-256, association-conflict checks, and
    /// calibrated multiscale visual + crop-reference matching!
    public static func verifyPhoto(
        fileSHA256: Data,
        rgba: [UInt8],
        width: Int,
        height: Int,
        passportJSON: Data,
        secondaryPassportJSON: Data? = nil,
        isEmbeddedPassport: Bool = false,
        capability: CapabilityInput = .discoverFromMedia,
        trustPolicy: PassportTrustPolicy,
        shouldCancel: (() -> Bool)? = nil
    ) -> VerifiedMediaResult {
        guard fileSHA256.count == 32,
              ProofCamDSPBounds.validateRGBA(count: rgba.count, width: width, height: height) else {
            return failureResult(verdict: .unsupportedMedia, title: "Unsupported image", detail: "Image dimensions or pixels exceeded offline safety limits.")
        }

        // Resolve capability secret from supplied input OR automatic bounded TileWM v2.1 extraction
        var suppliedSecret: Data? = nil
        var linkLookupHex: String? = nil
        var wmResult: ProofCamTileWatermarkDecoderV2.DecodeResult? = nil

        switch capability {
        case .discoverFromMedia:
            let decodedWM = ProofCamTileWatermarkDecoderV2.decodeTileWatermarkV2(
                rgba: rgba,
                width: width,
                height: height,
                shouldCancel: shouldCancel
            )
            wmResult = decodedWM
            if decodedWM.found {
                suppliedSecret = decodedWM.payload
            }
        case .suppliedSecret(let s):
            guard s.count == 16 else {
                return failureResult(verdict: .capabilityRequired, title: "Verification key needed", detail: "Supplied capability secret must be 16 bytes.")
            }
            suppliedSecret = s
        case .verificationLink(let link):
            guard let parsed = parseVerificationLink(
                link,
                allowedOrigins: trustPolicy.allowedVerificationOrigins,
                allowHTTPInDev: trustPolicy.environment == .development
            ) else {
                return failureResult(verdict: .capabilityRequired, title: "Invalid verification link", detail: "Paste a valid HTTPS ProofCam verification link (https://proofcam.me/r/…#s=…).")
            }
            suppliedSecret = parsed.secret
            linkLookupHex = parsed.lookupIDHex
        }

        guard let secret = suppliedSecret else {
            return failureResult(
                verdict: .capabilityRequired,
                title: "Verification key needed",
                detail: "No ProofCam watermark was detected in this photo. Paste the creator's verification link to check it against this Passport."
            )
        }

        // Mandatory lookup_id consistency check for canonical verification links
        if let linkLookupHex, let keys = try? ProofCamPassportV1.deriveKeys(from: secret) {
            let derivedHex = keys.lookupID.map { String(format: "%02x", $0) }.joined()
            if derivedHex != linkLookupHex {
                return failureResult(
                    verdict: .associationConflict,
                    title: "Verification link mismatch",
                    detail: "The verification link's identifier does not match its embedded key."
                )
            }
        }

        // Authenticate Passport cryptographically offline (with dual-Passport coreID reconciliation when both present!)
        let passport: VerifiedPassportEvidence
        switch authenticateAndReconcilePassports(
            primaryPassportJSON: passportJSON,
            secondaryPassportJSON: secondaryPassportJSON,
            capabilitySecret: secret,
            trustPolicy: trustPolicy
        ) {
        case .success(let reconciled):
            passport = reconciled
        case .failure(let failResult):
            return failResult
        }

        guard case .photo(let photoEv) = passport.mediaCommitment else {
            return failureResult(
                verdict: .associationConflict,
                title: "This Passport belongs to a video",
                detail: "You selected a photo, but this ProofCam Passport is for a video capture."
            )
        }

        // Fast path: EXACT byte-for-byte SHA-256 match (whole file OR recovered registered media bytes `M`) -> Green!
        if fileSHA256 == photoEv.finalSHA256 {
            return VerifiedMediaResult(
                verdict: isEmbeddedPassport ? .exactOriginalMedia : .exactFile,
                passport: passport,
                mediaIntegrity: MediaIntegrityFinding(
                    title: isEmbeddedPassport ? "Original media verified" : "Exact file verified",
                    detail: isEmbeddedPassport
                        ? "Embedded ProofCam Passport verified. The original signed photograph inside this file is intact."
                        : "This photo matches the creator's original signed file byte-for-byte.",
                    exactFileMatch: !isEmbeddedPassport,
                    framingMode: isEmbeddedPassport ? "exact_original_media" : "exact_file",
                    visualMatch: nil
                ),
                attribution: AttributionFinding(
                    showCreatorAttribution: true,
                    creator: passport.creator,
                    note: "Historical registration verified offline. Current device status is unavailable offline."
                ),
                physicalEvidence: passport.physicalEvidence,
                watermarkDiscovered: wmResult?.found == true,
                isEmbeddedPassport: isEmbeddedPassport
            )
        }

        // Non-exact candidate: if capability came from a link/secret, check for embedded watermark conflict!
        if wmResult == nil {
            let probedWM = ProofCamTileWatermarkDecoderV2.decodeTileWatermarkV2(
                rgba: rgba,
                width: width,
                height: height,
                shouldCancel: shouldCancel
            )
            wmResult = probedWM
            if probedWM.found && probedWM.payload != secret {
                return VerifiedMediaResult(
                    verdict: .associationConflict,
                    passport: nil,
                    mediaIntegrity: MediaIntegrityFinding(
                        title: "This Passport belongs to another capture",
                        detail: "This photo carries an embedded ProofCam watermark from a different capture than the supplied Passport.",
                        exactFileMatch: false,
                        framingMode: nil,
                        visualMatch: nil
                    ),
                    attribution: AttributionFinding(showCreatorAttribution: false, creator: nil, note: ""),
                    physicalEvidence: nil,
                    watermarkDiscovered: true
                )
            }
        }

        // Calibrated multiscale visual + crop-reference + letterbox comparison (exact parity with verifier/dsp.js!)
        let match = ProofCamVisualMatcher.evaluateCandidateImageV2(
            rgba: rgba,
            width: width,
            height: height,
            refBytes: photoEv.descriptorBytes,
            origWidth: photoEv.width,
            origHeight: photoEv.height,
            cropRefs: photoEv.cropReferences,
            wmPeriodPx: (wmResult?.found == true) ? wmResult?.matchedPeriodPx : nil
        )

        switch match.verdict {
        case .blueStrongMatch:
            let copy = blueFramingCopy(for: match.framingMode)
            return VerifiedMediaResult(
                verdict: .strongVisualMatch,
                passport: passport,
                mediaIntegrity: MediaIntegrityFinding(
                    title: copy.title,
                    detail: copy.detail,
                    exactFileMatch: false,
                    framingMode: match.framingMode,
                    visualMatch: match
                ),
                attribution: AttributionFinding(
                    showCreatorAttribution: true,
                    creator: passport.creator,
                    note: "Historical registration verified offline. Current device status is unavailable offline."
                ),
                physicalEvidence: passport.physicalEvidence,
                watermarkDiscovered: wmResult?.found == true,
                isEmbeddedPassport: isEmbeddedPassport
            )
        case .amberVisualDifferences, .amberMismatch:
            return VerifiedMediaResult(
                verdict: .visualDifferences,
                passport: passport,
                mediaIntegrity: MediaIntegrityFinding(
                    title: "Visual differences detected",
                    detail: "This photo differs from the original signed capture in this Passport.",
                    exactFileMatch: false,
                    framingMode: match.framingMode,
                    visualMatch: match
                ),
                attribution: AttributionFinding(
                    showCreatorAttribution: false,
                    creator: nil,
                    note: "Creator attribution is withheld because visual differences were detected."
                ),
                physicalEvidence: nil,
                watermarkDiscovered: wmResult?.found == true,
                isEmbeddedPassport: isEmbeddedPassport
            )
        case .grayInconclusive:
            return VerifiedMediaResult(
                verdict: .inconclusive,
                passport: passport,
                mediaIntegrity: MediaIntegrityFinding(
                    title: "Couldn't establish a match",
                    detail: "Heavy cropping or framing changes prevented a conclusive visual comparison.",
                    exactFileMatch: false,
                    framingMode: match.framingMode,
                    visualMatch: match
                ),
                attribution: AttributionFinding(
                    showCreatorAttribution: false,
                    creator: nil,
                    note: "Creator attribution is withheld when framing cannot be conclusively matched."
                ),
                physicalEvidence: nil,
                watermarkDiscovered: wmResult?.found == true,
                isEmbeddedPassport: isEmbeddedPassport
            )
        }
    }

    /// Accountless, 100% offline Exact Video verification (Phase A: whole-file streaming SHA-256 + Passport authentication,
    /// with optional sample-frame capability recovery when no link is supplied!).
    public static func verifyExactVideo(
        fileSHA256: Data,
        passportJSON: Data,
        capability: CapabilityInput,
        sampleFrameRGBA: (rgba: [UInt8], width: Int, height: Int)? = nil,
        trustPolicy: PassportTrustPolicy,
        shouldCancel: (() -> Bool)? = nil
    ) -> VerifiedMediaResult {
        guard fileSHA256.count == 32 else {
            return failureResult(verdict: .unsupportedMedia, title: "Unsupported video", detail: "Video digest could not be computed.")
        }

        if let frame = sampleFrameRGBA,
           !ProofCamDSPBounds.validateRGBA(count: frame.rgba.count, width: frame.width, height: frame.height) {
            return failureResult(verdict: .unsupportedMedia, title: "Unsupported video frame", detail: "Video frame dimensions exceeded offline safety limits.")
        }

        var secret: Data? = nil
        var linkLookupHex: String? = nil
        var wmDiscovered = false
        switch capability {
        case .discoverFromMedia:
            if let frame = sampleFrameRGBA {
                let wm = ProofCamTileWatermarkDecoderV2.decodeTileWatermarkV2(
                    rgba: frame.rgba,
                    width: frame.width,
                    height: frame.height,
                    shouldCancel: shouldCancel
                )
                if wm.found {
                    secret = wm.payload
                    wmDiscovered = true
                }
            }
        case .suppliedSecret(let s):
            if s.count == 16 { secret = s }
        case .verificationLink(let link):
            guard let parsed = parseVerificationLink(
                link,
                allowedOrigins: trustPolicy.allowedVerificationOrigins,
                allowHTTPInDev: trustPolicy.environment == .development
            ) else {
                return failureResult(
                    verdict: .capabilityRequired,
                    title: "Invalid verification link",
                    detail: "Paste a valid HTTPS ProofCam verification link (https://proofcam.me/r/…#s=…)."
                )
            }
            secret = parsed.secret
            linkLookupHex = parsed.lookupIDHex
        }

        guard let secret else {
            return failureResult(
                verdict: .capabilityRequired,
                title: "Verification key needed",
                detail: "No ProofCam watermark was recovered from the video frames. Paste the creator's verification link to verify this video offline."
            )
        }

        if let linkLookupHex, let keys = try? ProofCamPassportV1.deriveKeys(from: secret) {
            let derivedHex = keys.lookupID.map { String(format: "%02x", $0) }.joined()
            if derivedHex != linkLookupHex {
                return failureResult(
                    verdict: .associationConflict,
                    title: "Verification link mismatch",
                    detail: "The verification link's identifier does not match its embedded key."
                )
            }
        }

        let passport: VerifiedPassportEvidence
        do {
            passport = try ProofCamPassportVerifier.verify(
                passportJSON: passportJSON,
                capabilitySecret: secret,
                trustPolicy: trustPolicy
            )
        } catch PassportVerificationError.capabilityMismatch {
            return failureResult(
                verdict: .associationConflict,
                title: "This Passport belongs to another capture",
                detail: "The verification key does not match this ProofCam Passport."
            )
        } catch {
            return failureResult(
                verdict: .invalidPassport,
                title: "Passport couldn't be verified",
                detail: error.localizedDescription
            )
        }

        guard case .video(let videoEv) = passport.mediaCommitment else {
            return failureResult(
                verdict: .associationConflict,
                title: "This Passport belongs to a photo",
                detail: "You selected a video, but this ProofCam Passport is for a photo capture."
            )
        }

        if fileSHA256 == videoEv.finalSHA256 {
            let audioDetail = videoEv.audioPresent
                ? "Original video and audio bytes verified."
                : "Original video bytes verified (recording contains no audio)."
            return VerifiedMediaResult(
                verdict: .exactFile,
                passport: passport,
                mediaIntegrity: MediaIntegrityFinding(
                    title: "Exact video file verified",
                    detail: audioDetail,
                    exactFileMatch: true,
                    framingMode: "exact_file",
                    visualMatch: nil
                ),
                attribution: AttributionFinding(
                    showCreatorAttribution: true,
                    creator: passport.creator,
                    note: "Historical registration verified offline. Current device status is unavailable offline."
                ),
                physicalEvidence: passport.physicalEvidence,
                watermarkDiscovered: wmDiscovered
            )
        }

        return VerifiedMediaResult(
            verdict: .inconclusive,
            passport: passport,
            mediaIntegrity: MediaIntegrityFinding(
                title: "Re-encoded or modified video",
                detail: "This MP4 does not match the original signed file byte-for-byte. Use the original MP4 saved to Files for an exact offline check.",
                exactFileMatch: false,
                framingMode: "non_exact_video",
                visualMatch: nil
            ),
            attribution: AttributionFinding(
                showCreatorAttribution: false,
                creator: nil,
                note: "Creator attribution requires exact video match or full timeline alignment."
            ),
            physicalEvidence: nil,
            watermarkDiscovered: wmDiscovered
        )
    }

    /// Full Accountless Offline Video Verification (Milestone H29.5.1):
    /// 1. Resolves capability secret from discovered TileWM v2.1 watermark OR strict verification link / supplied secret.
    /// 2. Authenticates `ProofCamPassportVerifier` offline and enforces video media commitment.
    /// 3. Whole-file SHA-256 exact match fast path -> Green `.exactFile` ("Original video and audio bytes verified.").
    /// 4. Derivative association-conflict check when embedded watermark disagrees with supplied link/secret.
    /// 5. Two-stage global timeline alignment (`VideoTimelineMatcher.alignAndEvaluate` + optional H18.7
    ///    `refineWithSignedAnchors`) with honest audio & sampling disclosures!
    public static func verifyVideo(
        fileSHA256: Data,
        durationMs: Int,
        passportJSON: Data,
        secondaryPassportJSON: Data? = nil,
        isEmbeddedPassport: Bool = false,
        capability: CapabilityInput,
        trustPolicy: PassportTrustPolicy,
        candidateDescriptors: [Data],
        candidateAnchorsMs: [Int]? = nil,
        observedAnchorsMs: [Int]? = nil,
        discoveredWatermarkSecret: Data? = nil,
        sampleDescriptorAtMs: ((Int) async throws -> (descriptor: Data, observedMs: Int)?)? = nil,
        shouldCancel: (() -> Bool)? = nil
    ) async throws -> VerifiedMediaResult {
        guard fileSHA256.count == 32, durationMs > 0 else {
            return failureResult(verdict: .unsupportedMedia, title: "Unsupported video", detail: "Video digest or duration could not be validated.")
        }

        var secret: Data? = nil
        var linkLookupHex: String? = nil
        let wmDiscovered = (discoveredWatermarkSecret?.count == 16)

        switch capability {
        case .discoverFromMedia:
            if let wm = discoveredWatermarkSecret, wm.count == 16 {
                secret = wm
            }
        case .suppliedSecret(let s):
            if s.count == 16 { secret = s }
        case .verificationLink(let link):
            guard let parsed = parseVerificationLink(
                link,
                allowedOrigins: trustPolicy.allowedVerificationOrigins,
                allowHTTPInDev: trustPolicy.environment == .development
            ) else {
                return failureResult(
                    verdict: .capabilityRequired,
                    title: "Invalid verification link",
                    detail: "Paste a valid HTTPS ProofCam verification link (https://proofcam.me/r/…#s=…)."
                )
            }
            secret = parsed.secret
            linkLookupHex = parsed.lookupIDHex
        }

        guard let secret else {
            return failureResult(
                verdict: .capabilityRequired,
                title: "Verification key needed",
                detail: "No ProofCam watermark was recovered from the video frames. Paste the creator's verification link to verify this video offline."
            )
        }

        if let linkLookupHex, let keys = try? ProofCamPassportV1.deriveKeys(from: secret) {
            let derivedHex = keys.lookupID.map { String(format: "%02x", $0) }.joined()
            if derivedHex != linkLookupHex {
                return failureResult(
                    verdict: .associationConflict,
                    title: "Verification link mismatch",
                    detail: "The verification link's identifier does not match its embedded key."
                )
            }
        }

        let passport: VerifiedPassportEvidence
        switch authenticateAndReconcilePassports(
            primaryPassportJSON: passportJSON,
            secondaryPassportJSON: secondaryPassportJSON,
            capabilitySecret: secret,
            trustPolicy: trustPolicy
        ) {
        case .success(let reconciled):
            passport = reconciled
        case .failure(let failResult):
            return failResult
        }

        guard case .video(let videoEv) = passport.mediaCommitment else {
            return failureResult(
                verdict: .associationConflict,
                title: "This Passport belongs to a photo",
                detail: "You selected a video, but this ProofCam Passport is for a photo capture."
            )
        }

        // Exact SHA-256 fast path (whole file OR recovered registered media bytes `M`) -> Green!
        if fileSHA256 == videoEv.finalSHA256 {
            let audio = AudioIntegrity.exactVerified(audioPresent: videoEv.audioPresent)
            let exactVerdict: OfflineMediaVerdict = isEmbeddedPassport ? .exactOriginalMedia : .exactFile
            let exactTitle = isEmbeddedPassport ? "Original media verified" : "Exact video file verified"
            let exactDetail = isEmbeddedPassport
                ? (videoEv.audioPresent
                    ? "Embedded ProofCam Passport verified. The original signed video and audio bytes inside this file are intact."
                    : "Embedded ProofCam Passport verified. The original signed video bytes inside this file are intact (recording contains no audio).")
                : audio.disclosureText
            let exactTimeline = VideoTimelineFinding(
                verdict: exactVerdict,
                sourceStartMs: 0,
                sourceEndMs: videoEv.durationMs,
                sourceDurationMs: videoEv.durationMs,
                candidateDurationMs: durationMs,
                matchedCount: videoEv.segments.count,
                sampledCount: videoEv.segments.count,
                differingSegments: [],
                alignmentAmbiguous: false,
                limitedEvidence: false,
                uniquenessMargin: 100.0,
                rawBestOffset: 0,
                fractionalShiftMs: 0,
                audioIntegrity: audio,
                segments: videoEv.segments.map { seg in
                    VideoSegmentMatchFinding(
                        candidateIndex: seg.idx,
                        anchorMs: seg.anchorMs,
                        observedMs: seg.anchorMs,
                        sourceIndex: seg.idx,
                        status: .matched,
                        tileMean: 0.0,
                        top2TileMean: 0.0,
                        divergentTiles: 0
                    )
                },
                title: exactTitle,
                detail: exactDetail
            )
            return VerifiedMediaResult(
                verdict: exactVerdict,
                passport: passport,
                mediaIntegrity: MediaIntegrityFinding(
                    title: exactTitle,
                    detail: exactDetail,
                    exactFileMatch: !isEmbeddedPassport,
                    framingMode: isEmbeddedPassport ? "exact_original_video" : "exact_video_file",
                    visualMatch: nil
                ),
                attribution: AttributionFinding(
                    showCreatorAttribution: true,
                    creator: passport.creator,
                    note: "Historical registration verified offline. Current device status is unavailable offline."
                ),
                physicalEvidence: passport.physicalEvidence,
                videoTimeline: exactTimeline,
                watermarkDiscovered: wmDiscovered,
                isEmbeddedPassport: isEmbeddedPassport
            )
        }

        // Derivative association-conflict check: if an embedded watermark was discovered AND disagrees with secret!
        if let wmSecret = discoveredWatermarkSecret, wmSecret.count == 16, wmSecret != secret {
            return VerifiedMediaResult(
                verdict: .associationConflict,
                passport: nil,
                mediaIntegrity: MediaIntegrityFinding(
                    title: "This Passport belongs to another capture",
                    detail: "This video carries an embedded ProofCam watermark from a different capture than the supplied Passport.",
                    exactFileMatch: false,
                    framingMode: nil,
                    visualMatch: nil
                ),
                attribution: AttributionFinding(showCreatorAttribution: false, creator: nil, note: ""),
                physicalEvidence: nil,
                videoTimeline: nil,
                watermarkDiscovered: true
            )
        }

        // H29.5.1 P0: Enforce complete, valid derivative anchor evidence before running timeline alignment!
        guard (100...30_100).contains(durationMs) else {
            return failureResult(
                verdict: .inconclusive,
                title: "Incomplete video evidence",
                detail: "Video duration fell outside Video V1 supported offline bounds."
            )
        }
        let expectedPlan = VideoAnchorPlan.planSegments(durationMs: durationMs)
        guard candidateDescriptors.count == expectedPlan.count,
              (1...30).contains(candidateDescriptors.count),
              candidateDescriptors.allSatisfy({ $0.count == 136 }) else {
            return failureResult(
                verdict: .inconclusive,
                title: "Incomplete video evidence",
                detail: "The full recording could not be sampled reliably."
            )
        }
        if let candidateAnchorsMs {
            guard candidateAnchorsMs.count == expectedPlan.count else {
                return failureResult(
                    verdict: .inconclusive,
                    title: "Incomplete video evidence",
                    detail: "Sampled anchor timestamps did not cover the full recording."
                )
            }
            for i in 0..<candidateAnchorsMs.count {
                if candidateAnchorsMs[i] < 0 || candidateAnchorsMs[i] > durationMs + 250 ||
                    (i > 0 && candidateAnchorsMs[i] <= candidateAnchorsMs[i - 1]) {
                    return failureResult(
                        verdict: .inconclusive,
                        title: "Incomplete video evidence",
                        detail: "Sampled anchor timestamps were invalid or non-monotonic."
                    )
                }
            }
        }
        if let observedAnchorsMs {
            guard observedAnchorsMs.count == expectedPlan.count else {
                return failureResult(
                    verdict: .inconclusive,
                    title: "Incomplete video evidence",
                    detail: "Observed video frame timestamps did not cover the full recording."
                )
            }
            for i in 0..<observedAnchorsMs.count {
                if observedAnchorsMs[i] < 0 || observedAnchorsMs[i] > durationMs + 500 ||
                    (i > 0 && observedAnchorsMs[i] <= observedAnchorsMs[i - 1]) {
                    return failureResult(
                        verdict: .inconclusive,
                        title: "Incomplete video evidence",
                        detail: "Duplicate or non-progressing video frames were observed during sampling."
                    )
                }
            }
        }

        if shouldCancel?() == true { throw CancellationError() }

        // Stage 1: Coarse global timeline alignment
        var timeline = VideoTimelineMatcher.alignAndEvaluate(
            candidateDescriptors: candidateDescriptors,
            referenceSegments: videoEv.segments,
            candidateAnchorsMs: candidateAnchorsMs,
            observedAnchorsMs: observedAnchorsMs,
            sourceDurationMs: videoEv.durationMs,
            candidateDurationMs: durationMs,
            originalAudioPresent: videoEv.audioPresent
        )

        // Stage 2: H18.7 Signed-Anchor Coherent Global Fractional Refinement (when refinement sampler is provided)
        if let sampleDescriptorAtMs {
            timeline = try await VideoTimelineMatcher.refineWithSignedAnchors(
                coarse: timeline,
                referenceSegments: videoEv.segments,
                candidateDurationMs: durationMs,
                originalAudioPresent: videoEv.audioPresent,
                sampleDescriptorAtMs: sampleDescriptorAtMs,
                shouldCancel: shouldCancel
            )
        }

        if shouldCancel?() == true { throw CancellationError() }

        let showAttribution = (timeline.verdict == .strongVisualMatch || timeline.verdict == .partialVideoMatch || timeline.verdict == .ambiguousVideoMatch)
        let attrNote: String = {
            if !showAttribution {
                return "Creator attribution is withheld because sampled frames could not be conclusively verified."
            }
            return "Historical registration verified offline. Audio unverified; current device status is unavailable offline."
        }()

        return VerifiedMediaResult(
            verdict: timeline.verdict,
            passport: passport,
            mediaIntegrity: MediaIntegrityFinding(
                title: timeline.title,
                detail: timeline.detail,
                exactFileMatch: false,
                framingMode: timeline.verdict.rawValue,
                visualMatch: nil
            ),
            attribution: AttributionFinding(
                showCreatorAttribution: showAttribution,
                creator: showAttribution ? passport.creator : nil,
                note: attrNote
            ),
            physicalEvidence: showAttribution ? passport.physicalEvidence : nil,
            videoTimeline: timeline,
            watermarkDiscovered: wmDiscovered,
            isEmbeddedPassport: isEmbeddedPassport
        )
    }

    private static func failureResult(
        verdict: OfflineMediaVerdict,
        title: String,
        detail: String
    ) -> VerifiedMediaResult {
        VerifiedMediaResult(
            verdict: verdict,
            passport: nil,
            mediaIntegrity: MediaIntegrityFinding(
                title: title,
                detail: detail,
                exactFileMatch: false,
                framingMode: nil,
                visualMatch: nil
            ),
            attribution: AttributionFinding(showCreatorAttribution: false, creator: nil, note: ""),
            physicalEvidence: nil,
            watermarkDiscovered: false,
            errorMessage: detail
        )
    }
}
