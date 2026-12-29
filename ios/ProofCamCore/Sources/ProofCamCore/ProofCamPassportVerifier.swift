import Foundation
import CryptoKit

/// Authoritative Offline Native Swift ProofCam Passport Verifier (`ProofCamPassportVerifier`, H29.2).
///
/// Synchronous, deterministic, zero-network, zero-account, zero-private-key verification chain:
/// `Encrypted Passport JSON` -> `ProofCamPassportV1.DecodedPayload` -> `AcceptanceV1` ->
/// historical `CreatorBindingV1` -> `ReceiptV1` -> decrypted typed Photo/Video private evidence ->
/// `CheckpointV1` RFC 6962 inclusion & `WitnessCosignatureV1` -> immutable `VerifiedPassportEvidence`.
public enum PassportVerificationError: Error, LocalizedError, Equatable, Sendable {
    case trustPolicyUnavailable
    case unsupportedVersion
    case unsupportedMediaProfile

    case invalidEnvelope
    case capabilityMismatch
    case malformedEvidence

    case untrustedServiceRoot
    case invalidAcceptance
    case invalidCreatorBinding
    case historicalBindingInvalid
    case invalidReceiptSignature

    case creatorMismatch
    case deviceKeyMismatch
    case receiptDigestMismatch
    case attestationPolicyRejected

    case invalidPrivateEvidence
    case invalidVideoTimeline

    case unauthorizedLog
    case invalidCheckpoint
    case invalidInclusionProof
    case conflictingCheckpoints

    case invalidWitnessSignature
    case witnessQuorumRequired

    /// Sanitized UI-safe descriptions (never leak capabilities, private evidence, ciphertext, or untrusted display text).
    public var errorDescription: String? {
        switch self {
        case .trustPolicyUnavailable: return "Verification trust policy is not provisioned for this environment."
        case .unsupportedVersion: return "This Passport uses a protocol version not supported by this verifier."
        case .unsupportedMediaProfile: return "This Passport uses a media profile not supported by this verifier."
        case .invalidEnvelope: return "The ProofCam Passport file is malformed or corrupted."
        case .capabilityMismatch: return "This ProofCam Passport does not match the media capability."
        case .malformedEvidence: return "The signed evidence inside this Passport is structurally invalid."
        case .untrustedServiceRoot: return "The signing service key is not trusted by this verifier's policy."
        case .invalidAcceptance: return "The server registration acceptance signature is invalid."
        case .invalidCreatorBinding: return "The creator identity binding signature is invalid."
        case .historicalBindingInvalid: return "The creator identity binding was not valid when this capture was registered."
        case .invalidReceiptSignature: return "The device capture receipt signature is invalid."
        case .creatorMismatch: return "The receipt creator identity does not match the signed creator binding."
        case .deviceKeyMismatch: return "The receipt device key does not match the bound device key."
        case .receiptDigestMismatch: return "The registration acceptance digest does not match the signed receipt."
        case .attestationPolicyRejected: return "The device attestation policy does not satisfy this verifier's requirements."
        case .invalidPrivateEvidence: return "The encrypted private capture evidence could not be decrypted or validated."
        case .invalidVideoTimeline: return "The signed video timeline segments failed integrity verification."
        case .unauthorizedLog: return "The transparency checkpoint belongs to an unauthorized log."
        case .invalidCheckpoint: return "The transparency checkpoint signature or structure is invalid."
        case .invalidInclusionProof: return "The RFC 6962 transparency inclusion proof failed verification."
        case .conflictingCheckpoints: return "Conflicting transparency checkpoints were detected inside this Passport."
        case .invalidWitnessSignature: return "An attached witness cosignature failed verification."
        case .witnessQuorumRequired: return "The required trusted witness quorum was not satisfied."
        }
    }
}

public struct PassportTrustPolicy: Sendable {
    public let environment: ProofCamAcceptanceVerifier.DeploymentEnvironment
    public let serviceRoots: [String: ProofCamAcceptanceVerifier.PinnedServiceRoot]
    public let allowedLogIDs: Set<String>
    public let trustedWitnesses: [String: TrustedWitness]
    public let minimumTrustedWitnesses: Int
    public let allowedAttestationEnvironments: Set<String>
    public let acceptedAttestationPolicyVersions: Set<Int>
    public let requireDerivedDeviceKeyID: Bool
    public let allowedVerificationOrigins: Set<String>

    public init(
        environment: ProofCamAcceptanceVerifier.DeploymentEnvironment,
        serviceRoots: [String: ProofCamAcceptanceVerifier.PinnedServiceRoot],
        allowedLogIDs: Set<String> = [],
        trustedWitnesses: [String: TrustedWitness] = [:],
        minimumTrustedWitnesses: Int = 0,
        allowedAttestationEnvironments: Set<String>? = nil,
        acceptedAttestationPolicyVersions: Set<Int> = [1],
        requireDerivedDeviceKeyID: Bool? = nil,
        allowedVerificationOrigins: Set<String>? = nil
    ) {
        self.environment = environment
        self.serviceRoots = Dictionary(uniqueKeysWithValues: serviceRoots.map { ($0.key.lowercased(), $0.value) })
        self.allowedLogIDs = allowedLogIDs
        self.trustedWitnesses = Dictionary(uniqueKeysWithValues: trustedWitnesses.map { ($0.key.lowercased(), $0.value) })
        self.minimumTrustedWitnesses = minimumTrustedWitnesses
        if let allowedAttestationEnvironments {
            self.allowedAttestationEnvironments = allowedAttestationEnvironments
        } else {
            switch environment {
            case .development:
                self.allowedAttestationEnvironments = ["production", "development", "development_simulation"]
            case .staging, .production:
                self.allowedAttestationEnvironments = ["production"]
            }
        }
        self.acceptedAttestationPolicyVersions = acceptedAttestationPolicyVersions
        self.requireDerivedDeviceKeyID = requireDerivedDeviceKeyID ?? (environment != .development)
        if let allowedVerificationOrigins {
            self.allowedVerificationOrigins = Set(allowedVerificationOrigins.map { $0.lowercased() })
        } else {
            switch environment {
            case .production:
                self.allowedVerificationOrigins = ["https://proofcam.me"]
            case .staging:
                self.allowedVerificationOrigins = ["https://proofcam.me", "https://staging.devzane.ai"]
            case .development:
                self.allowedVerificationOrigins = [
                    "https://proofcam.me",
                    "https://staging.devzane.ai",
                    "https://verify.proofcam.example",
                    "http://127.0.0.1",
                    "http://localhost",
                ]
            }
        }
    }
}

public enum PassportMediaKind: String, Equatable, Sendable {
    case photo
    case video
}

public enum HistoricalDeviceTrust: String, Equatable, Sendable {
    case historicalOnly = "historical_only"
}

public enum EvidenceSource: String, Equatable, Sendable {
    case offlinePassport = "offline_passport"
}

public enum PassportWarning: String, Equatable, Sendable {
    case developmentTrustRoot = "development_trust_root"
    case testFixtureBinding = "test_fixture_binding"
    case visibleHandleClaimMismatch = "visible_handle_claim_mismatch"
    case unsupportedDepthPolicy = "unsupported_depth_policy"
    case physicalEvidenceInconsistency = "physical_evidence_inconsistency"
}

public struct VerifiedPassportCreator: Equatable, Sendable {
    public let creatorID: Data
    public let verifiedHandle: String
    public let displayName: String
    public let officialLinks: [String]
    public let verificationMethod: String
    public let bindingID: String
    public let bindingIssuedAt: Date
    public let bindingValidUntil: Date
    public let deviceKeyID: Data
    public let devicePublicKeySEC1: Data
    public let isTestFixture: Bool
    public let trustRootLabel: String

    internal init(
        creatorID: Data,
        verifiedHandle: String,
        displayName: String,
        officialLinks: [String],
        verificationMethod: String,
        bindingID: String,
        bindingIssuedAt: Date,
        bindingValidUntil: Date,
        deviceKeyID: Data,
        devicePublicKeySEC1: Data,
        isTestFixture: Bool,
        trustRootLabel: String
    ) {
        self.creatorID = creatorID
        self.verifiedHandle = verifiedHandle
        self.displayName = displayName
        self.officialLinks = officialLinks
        self.verificationMethod = verificationMethod
        self.bindingID = bindingID
        self.bindingIssuedAt = bindingIssuedAt
        self.bindingValidUntil = bindingValidUntil
        self.deviceKeyID = deviceKeyID
        self.devicePublicKeySEC1 = devicePublicKeySEC1
        self.isTestFixture = isTestFixture
        self.trustRootLabel = trustRootLabel
    }
}

public struct VerifiedRegistration: Equatable, Sendable {
    public let receiptSHA256: Data
    public let registeredAt: Date
    public let acceptanceSigningKeyID: Data
    public let bindingSigningKeyID: Data
    public let attestationVerified: Bool
    public let attestationEnvironment: String
    public let attestationPolicyVersion: Int
    public let deviceEnrollmentID: String

    internal init(
        receiptSHA256: Data,
        registeredAt: Date,
        acceptanceSigningKeyID: Data,
        bindingSigningKeyID: Data,
        attestationVerified: Bool,
        attestationEnvironment: String,
        attestationPolicyVersion: Int,
        deviceEnrollmentID: String
    ) {
        self.receiptSHA256 = receiptSHA256
        self.registeredAt = registeredAt
        self.acceptanceSigningKeyID = acceptanceSigningKeyID
        self.bindingSigningKeyID = bindingSigningKeyID
        self.attestationVerified = attestationVerified
        self.attestationEnvironment = attestationEnvironment
        self.attestationPolicyVersion = attestationPolicyVersion
        self.deviceEnrollmentID = deviceEnrollmentID
    }
}

public struct VerifiedCropReference: Equatable, Sendable {
    public let presetName: String
    public let algorithm: String
    public let descriptorBytes: Data
    public let aspectWidth: Int
    public let aspectHeight: Int
    public let visiblePermille: Int
}

public struct VerifiedVisibleIdentity: Equatable, Sendable {
    public let includedHandle: Bool
    public let claimedHandle: String?
    public let matchesSignedBinding: Bool
}

public struct VerifiedPhotoEvidence: Equatable, Sendable {
    public let finalSHA256: Data
    public let sourceCaptureSHA256: Data?
    public let width: Int
    public let height: Int
    public let descriptorAlgorithm: String
    public let descriptorBytes: Data
    public let cropReferences: [VerifiedCropReference]
    public let watermarkScheme: String
    public let depthPolicyVersion: Int
    public let localStatementCOSESha256: Data?
    public let visibleIdentity: VerifiedVisibleIdentity?
}

public struct VerifiedVideoEvidence: Equatable, Sendable {
    public let finalSHA256: Data
    public let width: Int
    public let height: Int
    public let durationMs: Int
    public let nominalFPS: Int
    public let codec: String
    public let audioPresent: Bool
    public let videoPolicyVersion: Int
    public let segmentDurationMs: Int
    public let timelineMerkleRoot: Data
    public let segments: [ProofCamVideoV1.Segment]
    public let watermarkScheme: String
    public let depthPolicyVersion: Int
    public let localStatementCOSESha256: Data?
}

public enum VerifiedMediaCommitment: Equatable, Sendable {
    case photo(VerifiedPhotoEvidence)
    case video(VerifiedVideoEvidence)
}

public struct PhysicalEvidenceFinding: Equatable, Sendable {
    public let cameraMode: String
    public let depthEvidence: String
    public let depthPolicyVersion: Int
    public let isSupportedPolicy: Bool
    public let hasInconsistency: Bool
    public let v2Calibrated: Bool

    public init(
        cameraMode: String,
        depthEvidence: String,
        depthPolicyVersion: Int,
        isSupportedPolicy: Bool,
        hasInconsistency: Bool,
        v2Calibrated: Bool = false
    ) {
        self.cameraMode = cameraMode
        self.depthEvidence = depthEvidence
        self.depthPolicyVersion = depthPolicyVersion
        self.isSupportedPolicy = isSupportedPolicy
        self.hasInconsistency = hasInconsistency
        self.v2Calibrated = v2Calibrated
    }
}

public struct VerifiedPassportEvidence: Equatable, Sendable {
    public let schemaVersion: Int
    public let coreID: Data
    public let lookupID: Data
    public let mediaKind: PassportMediaKind
    public let creator: VerifiedPassportCreator
    public let registration: VerifiedRegistration
    public let mediaCommitment: VerifiedMediaCommitment
    public let physicalEvidence: PhysicalEvidenceFinding
    public let deviceTrust: HistoricalDeviceTrust
    public let transparency: TransparencyEvidence
    public let timestamp: TimestampEvidence
    public let evidenceSource: EvidenceSource
    public let networkUsed: Bool
    public let warnings: [PassportWarning]

    internal init(
        schemaVersion: Int,
        coreID: Data,
        lookupID: Data,
        mediaKind: PassportMediaKind,
        creator: VerifiedPassportCreator,
        registration: VerifiedRegistration,
        mediaCommitment: VerifiedMediaCommitment,
        physicalEvidence: PhysicalEvidenceFinding,
        deviceTrust: HistoricalDeviceTrust,
        transparency: TransparencyEvidence,
        timestamp: TimestampEvidence,
        evidenceSource: EvidenceSource,
        networkUsed: Bool,
        warnings: [PassportWarning]
    ) {
        self.schemaVersion = schemaVersion
        self.coreID = coreID
        self.lookupID = lookupID
        self.mediaKind = mediaKind
        self.creator = creator
        self.registration = registration
        self.mediaCommitment = mediaCommitment
        self.physicalEvidence = physicalEvidence
        self.deviceTrust = deviceTrust
        self.transparency = transparency
        self.timestamp = timestamp
        self.evidenceSource = evidenceSource
        self.networkUsed = networkUsed
        self.warnings = warnings
    }
}

public enum ProofCamPassportVerifier {
    /// Canonical V1 media profiles aligned strictly with `protocol/verification-profiles-v1.json`
    /// and `verifier/verification_policy.js`.
    public static let supportedPhotoWatermarkSchemes: Set<String> = [
        "proofcam-dct-norm512-v1",
        "proofcam-tilewm-v2.1",
    ]
    public static let supportedDescriptorAlgorithms: Set<String> = [
        "proofcam-msgrid-v2",
        "proofcam-msgrid-v2.2",
    ]

    /// Authoritatively verify a ProofCam Passport JSON blob completely offline using capability secret `S`
    /// and an independently provisioned `PassportTrustPolicy`.
    public static func verify(
        passportJSON: Data,
        capabilitySecret: Data,
        trustPolicy: PassportTrustPolicy
    ) throws -> VerifiedPassportEvidence {
        // Stage 1 — Validate local trust policy (fail closed!)
        try validateTrustPolicy(trustPolicy)

        // Stage 2 — Open the Passport envelope & derive independent keys
        let decoded: ProofCamPassportV1.DecodedPayload
        do {
            decoded = try ProofCamPassportV1.decodeJSON(
                passportJSON,
                secret: capabilitySecret,
                expectedPurpose: .portable
            )
        } catch ProofCamPassportV1.PassportError.objectIDMismatch,
                ProofCamPassportV1.PassportError.decryptionFailed,
                ProofCamPassportV1.PassportError.invalidSecretLength {
            throw PassportVerificationError.capabilityMismatch
        } catch {
            throw PassportVerificationError.invalidEnvelope
        }

        let keys: ProofCamPassportV1.DerivedPassportKeys
        do {
            keys = try ProofCamPassportV1.deriveKeys(from: capabilitySecret)
        } catch {
            throw PassportVerificationError.capabilityMismatch
        }
        let coreID = ProofCamPassportV1.computeCoreID(
            receiptCOSE: decoded.receiptCOSE,
            acceptanceCOSE: decoded.acceptanceCOSE,
            creatorBindingCOSE: decoded.creatorBindingCOSE
        )

        var warnings: [PassportWarning] = []

        // Stage 3 — Verify AcceptanceV1 under pinned serviceRoots
        let (accInfo, accSigningKeyID, accIsDevRoot) = try verifyAcceptance(
            acceptanceCOSE: decoded.acceptanceCOSE,
            receiptCOSE: decoded.receiptCOSE,
            policy: trustPolicy
        )
        if accIsDevRoot {
            warnings.append(.developmentTrustRoot)
        }

        // Stage 4 — Verify historical CreatorBindingV1 at registration time (no active enrollment clock-skew inheritance!)
        let (creator, bindingSigningKeyID, bindingIsDevRoot) = try verifyHistoricalCreatorBinding(
            bindingCOSE: decoded.creatorBindingCOSE,
            expectedBindingID: accInfo.creatorBindingID,
            registeredAt: accInfo.registeredAt,
            policy: trustPolicy
        )
        if bindingIsDevRoot && !warnings.contains(.developmentTrustRoot) {
            warnings.append(.developmentTrustRoot)
        }
        if creator.isTestFixture {
            warnings.append(.testFixtureBinding)
        }

        // Stage 5 — Verify ReceiptV1 under authenticated device public key from CreatorBindingV1
        let verifiedReceipt: VerifiedCOSESign1
        do {
            verifiedReceipt = try COSESign1Verifier.verifyES256(
                decoded.receiptCOSE,
                publicKeySEC1: creator.devicePublicKeySEC1,
                expectedKeyID: creator.deviceKeyID
            )
        } catch COSESign1Error.keyIDMismatch {
            throw PassportVerificationError.deviceKeyMismatch
        } catch {
            throw PassportVerificationError.invalidReceiptSignature
        }

        guard let receiptMap = try? BoundedCBORDecoder.stringMap(verifiedReceipt.payload) else {
            throw PassportVerificationError.malformedEvidence
        }
        guard case .uint(let rv) = receiptMap["v"] else {
            throw PassportVerificationError.malformedEvidence
        }
        guard rv == 1 else {
            throw PassportVerificationError.unsupportedVersion
        }
        guard case .bytes(let rLookupID) = receiptMap["lookup_id"], rLookupID == keys.lookupID else {
            throw PassportVerificationError.capabilityMismatch
        }
        guard case .bytes(let rCreatorID) = receiptMap["creator_id"], rCreatorID == creator.creatorID else {
            throw PassportVerificationError.creatorMismatch
        }
        guard case .bytes(let rDeviceKeyID) = receiptMap["device_key_id"], rDeviceKeyID == creator.deviceKeyID else {
            throw PassportVerificationError.deviceKeyMismatch
        }

        guard let captureVal = receiptMap["capture"],
              let captureMap = try? BoundedCBORDecoder.stringMap(captureVal),
              let wmVal = receiptMap["watermark"],
              let wmMap = try? BoundedCBORDecoder.stringMap(wmVal),
              case .text(let wmScheme) = wmMap["scheme"] else {
            throw PassportVerificationError.malformedEvidence
        }

        let mediaKind: PassportMediaKind
        if let mkVal = captureMap["media_kind"] {
            guard case .text(let mkStr) = mkVal else {
                throw PassportVerificationError.unsupportedMediaProfile
            }
            if mkStr == "photo" {
                mediaKind = .photo
            } else if mkStr == "video" {
                mediaKind = .video
            } else {
                throw PassportVerificationError.unsupportedMediaProfile
            }
        } else {
            // Legacy photo receipts omit capture.media_kind
            mediaKind = .photo
        }

        switch mediaKind {
        case .photo:
            guard supportedPhotoWatermarkSchemes.contains(wmScheme) else {
                throw PassportVerificationError.unsupportedMediaProfile
            }
        case .video:
            guard case .uint(let vpU) = captureMap["video_policy_v"],
                  vpU == UInt64(ProofCamVideoV1.videoPolicyVersion),
                  wmScheme == ProofCamVideoV1.watermarkSchemeId else {
                throw PassportVerificationError.unsupportedMediaProfile
            }
        }

        // Stage 6 — Decrypt private evidence with independent `evidenceKey` + canonical AAD
        guard case .text(let visibility) = receiptMap["visibility"],
              let evVal = receiptMap["evidence"],
              let evOuterMap = try? BoundedCBORDecoder.stringMap(evVal),
              case .text(let evMode) = evOuterMap["mode"] else {
            throw PassportVerificationError.invalidPrivateEvidence
        }

        let evidenceMap: [String: CanonicalCBOR.Value]
        if visibility == ReceiptVisibility.private.rawValue {
            guard evMode == "encrypted_v1",
                  case .bytes(let nonce) = evOuterMap["nonce"], nonce.count == 12,
                  case .bytes(let ciphertext) = evOuterMap["ciphertext"], ciphertext.count >= 17 else {
                throw PassportVerificationError.invalidPrivateEvidence
            }
            let aad = CanonicalCBOR.encode(.array([
                .text(ProofCamCapability.aadDomain),
                .bytes(keys.lookupID),
                .bytes(creator.creatorID),
                .bytes(creator.deviceKeyID),
            ]))
            let plaintext: Data
            do {
                plaintext = try ProofCamCapability.decryptPrivateEvidence(
                    nonce: nonce,
                    ciphertextWithTag: ciphertext,
                    key: keys.evidenceKey,
                    aadCBOR: aad
                )
            } catch {
                throw PassportVerificationError.invalidPrivateEvidence
            }
            guard let evDecoded = try? BoundedCBORDecoder.decode(plaintext, profile: .privateEvidence),
                  let parsedMap = try? BoundedCBORDecoder.stringMap(evDecoded) else {
                throw PassportVerificationError.invalidPrivateEvidence
            }
            evidenceMap = parsedMap
        } else if visibility == ReceiptVisibility.publicPromo.rawValue {
            guard evMode == "plaintext_v1",
                  let payloadVal = evOuterMap["payload"],
                  let parsedMap = try? BoundedCBORDecoder.stringMap(payloadVal) else {
                throw PassportVerificationError.invalidPrivateEvidence
            }
            evidenceMap = parsedMap
        } else {
            throw PassportVerificationError.invalidPrivateEvidence
        }

        // Extract physical evidence & check policy version + v2 consistency
        let cameraMode: String
        if case .text(let cm) = captureMap["camera_mode"] { cameraMode = cm } else { cameraMode = "unknown" }
        let depthEvidenceStr: String
        if case .text(let de) = captureMap["depth_evidence"] { depthEvidenceStr = de } else { depthEvidenceStr = DepthEvidence.unavailable.rawValue }
        let depthPolicyV: Int
        if let dpVal = captureMap["depth_policy_v"] {
            guard case .uint(let dpU) = dpVal, let dpInt = Int(exactly: dpU) else {
                throw PassportVerificationError.malformedEvidence
            }
            depthPolicyV = dpInt
        } else {
            depthPolicyV = 1
        }
        let isSupportedDepthPolicy = (depthPolicyV == 1 || depthPolicyV == 2)
        if !isSupportedDepthPolicy {
            warnings.append(.unsupportedDepthPolicy)
        }
        var hasDepthInconsistency = false
        var v2Calibrated = false
        if depthPolicyV == 2 {
            // Mirror verifier/verification_policy.js:262-270:
            // v2 receipts MUST carry a well-formed `depth_evidence_v2` map matching policy_v=2,
            // sensor_mode == camera_mode, export_region_depth_evidence == capture.depth_evidence,
            // and boolean `calibrated_intrinsics`.
            if let dv2Val = evidenceMap["depth_evidence_v2"],
               let dv2Map = try? BoundedCBORDecoder.stringMap(dv2Val),
               case .uint(let pv) = dv2Map["policy_v"], pv == 2,
               case .text(let sm) = dv2Map["sensor_mode"], sm == cameraMode,
               case .text(let expEv) = dv2Map["export_region_depth_evidence"], expEv == depthEvidenceStr,
               case .bool(let cal) = dv2Map["calibrated_intrinsics"] {
                v2Calibrated = cal
            } else {
                hasDepthInconsistency = true
                warnings.append(.physicalEvidenceInconsistency)
            }
        }
        let physicalFinding = PhysicalEvidenceFinding(
            cameraMode: cameraMode,
            depthEvidence: depthEvidenceStr,
            depthPolicyVersion: depthPolicyV,
            isSupportedPolicy: isSupportedDepthPolicy,
            hasInconsistency: hasDepthInconsistency,
            v2Calibrated: v2Calibrated
        )

        // Parse strongly typed media commitment
        let commitment: VerifiedMediaCommitment
        switch mediaKind {
        case .photo:
            let photoEv = try parseVerifiedPhotoEvidence(
                evidenceMap: evidenceMap,
                watermarkScheme: wmScheme,
                depthPolicyVersion: depthPolicyV,
                signedHandle: creator.verifiedHandle,
                warnings: &warnings
            )
            commitment = .photo(photoEv)
        case .video:
            let videoEv = try parseVerifiedVideoEvidence(
                evidenceMap: evidenceMap,
                watermarkScheme: wmScheme,
                depthPolicyVersion: depthPolicyV
            )
            commitment = .video(videoEv)
        }

        // Stage 7 — Verify transparency attachments & witness cosignatures
        let (transparency, timestamp) = try ProofCamTransparencyVerifier.verifyAttachments(
            decoded.transparencyAttachments,
            receiptCOSE: decoded.receiptCOSE,
            trustPolicy: trustPolicy
        )

        let registration = VerifiedRegistration(
            receiptSHA256: accInfo.receiptSHA256,
            registeredAt: accInfo.registeredAt,
            acceptanceSigningKeyID: accSigningKeyID,
            bindingSigningKeyID: bindingSigningKeyID,
            attestationVerified: accInfo.attestationVerified,
            attestationEnvironment: accInfo.attestationEnvironment,
            attestationPolicyVersion: accInfo.attestationPolicyVersion,
            deviceEnrollmentID: accInfo.deviceEnrollmentID
        )

        return VerifiedPassportEvidence(
            schemaVersion: 1,
            coreID: coreID,
            lookupID: keys.lookupID,
            mediaKind: mediaKind,
            creator: creator,
            registration: registration,
            mediaCommitment: commitment,
            physicalEvidence: physicalFinding,
            deviceTrust: .historicalOnly,
            transparency: transparency,
            timestamp: timestamp,
            evidenceSource: .offlinePassport,
            networkUsed: false,
            warnings: warnings
        )
    }

    /// Verify a historical `CreatorBindingV1` against `registeredAt` and `PassportTrustPolicy`
    /// without needing the original signing device or an active enrollment.
    public static func verifyHistoricalCreatorBinding(
        bindingCOSE: Data,
        expectedBindingID: String,
        registeredAt: Date,
        policy: PassportTrustPolicy
    ) throws -> (creator: VerifiedPassportCreator, signingKeyID: Data, isDevelopmentRoot: Bool) {
        let kid: Data
        do {
            kid = try COSESign1Verifier.peekProtectedKeyID(bindingCOSE)
        } catch {
            throw PassportVerificationError.invalidCreatorBinding
        }
        let kidHex = kid.map { String(format: "%02x", $0) }.joined()
        guard let trustedRoot = policy.serviceRoots[kidHex] else {
            throw PassportVerificationError.untrustedServiceRoot
        }
        if policy.environment != .development && trustedRoot.isDevelopmentRoot {
            throw PassportVerificationError.untrustedServiceRoot
        }
        guard let rootPub = try? ProofCamAcceptanceVerifier.hexToData(trustedRoot.publicKeySEC1Hex),
              let verified = try? COSESign1Verifier.verifyES256(
                  bindingCOSE,
                  publicKeySEC1: rootPub,
                  expectedKeyID: kid
              ),
              let map = try? BoundedCBORDecoder.stringMap(verified.payload) else {
            throw PassportVerificationError.invalidCreatorBinding
        }

        guard case .uint(let bv) = map["v"] else {
            throw PassportVerificationError.invalidCreatorBinding
        }
        guard bv == 1 else {
            throw PassportVerificationError.unsupportedVersion
        }
        guard case .text(let bindingID) = map["binding_id"], !bindingID.isEmpty,
              bindingID == expectedBindingID,
              case .bytes(let creatorID) = map["creator_id"], creatorID.count == 16,
              case .bytes(let deviceKeyID) = map["device_key_id"], deviceKeyID.count == 16,
              case .bytes(let devicePub) = map["device_pubkey_sec1"], devicePub.count == 65, devicePub.first == 0x04,
              case .text(let verifiedHandle) = map["verified_handle"], !verifiedHandle.isEmpty,
              case .text(let issuedStr) = map["issued_at"],
              case .text(let validUntilStr) = map["valid_until"],
              case .bytes(let signedSvcKid) = map["service_signing_key_id"], signedSvcKid == kid else {
            throw PassportVerificationError.invalidCreatorBinding
        }

        if policy.requireDerivedDeviceKeyID {
            let derived = Data(SHA256.hash(data: devicePub).prefix(16))
            guard deviceKeyID == derived else {
                throw PassportVerificationError.deviceKeyMismatch
            }
        }

        let isTestFixture: Bool
        if let tf = map["is_test_fixture"] {
            guard case .bool(let b) = tf else { throw PassportVerificationError.invalidCreatorBinding }
            isTestFixture = b
        } else {
            isTestFixture = false
        }
        if policy.environment != .development && isTestFixture {
            throw PassportVerificationError.untrustedServiceRoot
        }

        guard let issuedAt = ProofCamAcceptanceVerifier.parseISO8601Date(issuedStr),
              let validUntil = ProofCamAcceptanceVerifier.parseISO8601Date(validUntilStr),
              issuedAt < validUntil,
              issuedAt <= registeredAt,
              registeredAt < validUntil else {
            throw PassportVerificationError.historicalBindingInvalid
        }

        let displayName: String
        if case .text(let dn) = map["display_name"], !dn.isEmpty { displayName = dn } else { displayName = verifiedHandle }
        let verificationMethod: String
        if case .text(let vm) = map["verification_method"] { verificationMethod = vm } else { verificationMethod = "" }

        var safeLinks: [String] = []
        if case .array(let rawLinks) = map["verified_official_links"] {
            for item in rawLinks {
                if case .text(let s) = item,
                   let url = URL(string: s),
                   url.scheme?.lowercased() == "https",
                   url.host != nil {
                    safeLinks.append(url.absoluteString)
                }
            }
        }

        let creator = VerifiedPassportCreator(
            creatorID: creatorID,
            verifiedHandle: verifiedHandle,
            displayName: displayName,
            officialLinks: safeLinks,
            verificationMethod: verificationMethod,
            bindingID: bindingID,
            bindingIssuedAt: issuedAt,
            bindingValidUntil: validUntil,
            deviceKeyID: deviceKeyID,
            devicePublicKeySEC1: devicePub,
            isTestFixture: isTestFixture,
            trustRootLabel: trustedRoot.label
        )
        return (creator, kid, trustedRoot.isDevelopmentRoot)
    }

    // MARK: - Internal Stage Helpers

    private static func validateTrustPolicy(_ policy: PassportTrustPolicy) throws {
        guard !policy.serviceRoots.isEmpty,
              !policy.allowedAttestationEnvironments.isEmpty,
              !policy.acceptedAttestationPolicyVersions.isEmpty,
              policy.minimumTrustedWitnesses >= 0 else {
            throw PassportVerificationError.trustPolicyUnavailable
        }
        if policy.environment != .development {
            if policy.serviceRoots.values.contains(where: { $0.isDevelopmentRoot }) {
                throw PassportVerificationError.trustPolicyUnavailable
            }
            if policy.allowedAttestationEnvironments.contains(where: { $0 != "production" }) {
                throw PassportVerificationError.trustPolicyUnavailable
            }
        }
    }

    private struct VerifiedAcceptanceInternal {
        let receiptSHA256: Data
        let registeredAt: Date
        let creatorBindingID: String
        let attestationVerified: Bool
        let attestationEnvironment: String
        let attestationPolicyVersion: Int
        let deviceEnrollmentID: String
    }

    private static func verifyAcceptance(
        acceptanceCOSE: Data,
        receiptCOSE: Data,
        policy: PassportTrustPolicy
    ) throws -> (info: VerifiedAcceptanceInternal, signingKeyID: Data, isDevelopmentRoot: Bool) {
        let kid: Data
        do {
            kid = try COSESign1Verifier.peekProtectedKeyID(acceptanceCOSE)
        } catch {
            throw PassportVerificationError.invalidAcceptance
        }
        let kidHex = kid.map { String(format: "%02x", $0) }.joined()
        guard let trustedRoot = policy.serviceRoots[kidHex] else {
            throw PassportVerificationError.untrustedServiceRoot
        }
        if policy.environment != .development && trustedRoot.isDevelopmentRoot {
            throw PassportVerificationError.untrustedServiceRoot
        }
        guard let rootPub = try? ProofCamAcceptanceVerifier.hexToData(trustedRoot.publicKeySEC1Hex),
              let verified = try? COSESign1Verifier.verifyES256(
                  acceptanceCOSE,
                  publicKeySEC1: rootPub,
                  expectedKeyID: kid
              ),
              let map = try? BoundedCBORDecoder.stringMap(verified.payload) else {
            throw PassportVerificationError.invalidAcceptance
        }

        guard case .uint(let av) = map["v"] else {
            throw PassportVerificationError.invalidAcceptance
        }
        guard av == 1 else {
            throw PassportVerificationError.unsupportedVersion
        }
        guard case .bytes(let recSha) = map["receipt_cose_sha256"], recSha.count == 32 else {
            throw PassportVerificationError.invalidAcceptance
        }
        let expectedRecSha = Data(SHA256.hash(data: receiptCOSE))
        guard recSha == expectedRecSha else {
            throw PassportVerificationError.receiptDigestMismatch
        }
        guard case .bytes(let svcKid) = map["service_signing_key_id"], svcKid == kid,
              case .text(let regStr) = map["registered_at"],
              let registeredAt = ProofCamAcceptanceVerifier.parseISO8601Date(regStr),
              case .text(let bindingID) = map["creator_binding_id"], !bindingID.isEmpty,
              case .text(let attEnv) = map["attestation_environment"],
              case .bool(let attVerified) = map["attestation_verified"] else {
            throw PassportVerificationError.invalidAcceptance
        }

        let policyVer: Int
        if let pvVal = map["attestation_policy_version"] {
            guard case .uint(let pvU) = pvVal, let exact = Int(exactly: pvU) else {
                throw PassportVerificationError.attestationPolicyRejected
            }
            policyVer = exact
        } else {
            policyVer = 1
        }

        guard attVerified,
              policy.allowedAttestationEnvironments.contains(attEnv),
              policy.acceptedAttestationPolicyVersions.contains(policyVer) else {
            throw PassportVerificationError.attestationPolicyRejected
        }

        let enrollID: String
        if case .text(let e) = map["device_enrollment_id"] { enrollID = e } else { enrollID = "" }

        let info = VerifiedAcceptanceInternal(
            receiptSHA256: recSha,
            registeredAt: registeredAt,
            creatorBindingID: bindingID,
            attestationVerified: attVerified,
            attestationEnvironment: attEnv,
            attestationPolicyVersion: policyVer,
            deviceEnrollmentID: enrollID
        )
        return (info, kid, trustedRoot.isDevelopmentRoot)
    }

    private static func parseVerifiedPhotoEvidence(
        evidenceMap: [String: CanonicalCBOR.Value],
        watermarkScheme: String,
        depthPolicyVersion: Int,
        signedHandle: String,
        warnings: inout [PassportWarning]
    ) throws -> VerifiedPhotoEvidence {
        guard case .bytes(let finalSha) = evidenceMap["final_sha256"], finalSha.count == 32,
              case .uint(let wU) = evidenceMap["width"], let width = Int(exactly: wU), width > 0, width <= 20_000,
              case .uint(let hU) = evidenceMap["height"], let height = Int(exactly: hU), height > 0, height <= 20_000,
              let vdVal = evidenceMap["visual_descriptor"],
              let vdMap = try? BoundedCBORDecoder.stringMap(vdVal),
              case .text(let vdAlg) = vdMap["alg"],
              supportedDescriptorAlgorithms.contains(vdAlg),
              case .bytes(let vdBytes) = vdMap["bytes"], vdBytes.count == 136 else {
            throw PassportVerificationError.invalidPrivateEvidence
        }

        var sourceSha: Data? = nil
        if let sVal = evidenceMap["source_capture_sha256"] {
            guard case .bytes(let s) = sVal, s.count == 32 else {
                throw PassportVerificationError.invalidPrivateEvidence
            }
            sourceSha = s
        }

        var localStmtSha: Data? = nil
        if let lsVal = evidenceMap["local_statement_cose_sha256"] {
            guard case .bytes(let s) = lsVal, s.count == 32 else {
                throw PassportVerificationError.invalidPrivateEvidence
            }
            localStmtSha = s
        }

        var cropRefs: [VerifiedCropReference] = []
        if let crVal = evidenceMap["crop_refs"] {
            guard let crMap = try? BoundedCBORDecoder.stringMap(crVal), crMap.count <= 16 else {
                throw PassportVerificationError.invalidPrivateEvidence
            }
            for presetName in crMap.keys.sorted() {
                guard let entryVal = crMap[presetName],
                      let entryMap = try? BoundedCBORDecoder.stringMap(entryVal),
                      case .text(let cAlg) = entryMap["alg"],
                      supportedDescriptorAlgorithms.contains(cAlg),
                      case .bytes(let cBytes) = entryMap["bytes"], cBytes.count == 136,
                      case .array(let aspect) = entryMap["aspect"], aspect.count == 2,
                      case .uint(let awU) = aspect[0], let aw = Int(exactly: awU), aw > 0, aw <= 1000,
                      case .uint(let ahU) = aspect[1], let ah = Int(exactly: ahU), ah > 0, ah <= 1000,
                      case .uint(let vpU) = entryMap["visible_permille"], let vp = Int(exactly: vpU), vp > 0, vp <= 1000 else {
                    throw PassportVerificationError.invalidPrivateEvidence
                }
                cropRefs.append(VerifiedCropReference(
                    presetName: presetName,
                    algorithm: cAlg,
                    descriptorBytes: cBytes,
                    aspectWidth: aw,
                    aspectHeight: ah,
                    visiblePermille: vp
                ))
            }
        }

        var visIdentity: VerifiedVisibleIdentity? = nil
        if let viVal = evidenceMap["visible_identity_v1"] {
            guard let viMap = try? BoundedCBORDecoder.stringMap(viVal),
                  case .bool(let inc) = viMap["included_handle"] else {
                throw PassportVerificationError.invalidPrivateEvidence
            }
            let claimed: String?
            if case .text(let h) = viMap["verified_handle"] { claimed = h } else { claimed = nil }
            let matches = !inc || (claimed == signedHandle)
            if !matches {
                warnings.append(.visibleHandleClaimMismatch)
            }
            visIdentity = VerifiedVisibleIdentity(
                includedHandle: inc,
                claimedHandle: claimed,
                matchesSignedBinding: matches
            )
        }

        return VerifiedPhotoEvidence(
            finalSHA256: finalSha,
            sourceCaptureSHA256: sourceSha,
            width: width,
            height: height,
            descriptorAlgorithm: vdAlg,
            descriptorBytes: vdBytes,
            cropReferences: cropRefs,
            watermarkScheme: watermarkScheme,
            depthPolicyVersion: depthPolicyVersion,
            localStatementCOSESha256: localStmtSha,
            visibleIdentity: visIdentity
        )
    }

    private static func parseVerifiedVideoEvidence(
        evidenceMap: [String: CanonicalCBOR.Value],
        watermarkScheme: String,
        depthPolicyVersion: Int
    ) throws -> VerifiedVideoEvidence {
        guard case .bytes(let finalSha) = evidenceMap["final_sha256"], finalSha.count == 32,
              case .uint(let wU) = evidenceMap["width"], let width = Int(exactly: wU), width > 0, width <= 7680,
              case .uint(let hU) = evidenceMap["height"], let height = Int(exactly: hU), height > 0, height <= 7680,
              case .uint(let durU) = evidenceMap["duration_ms"], let durationMs = Int(exactly: durU),
              durationMs >= 100, durationMs <= ProofCamVideoV1.maxDurationMs,
              case .uint(let fpsU) = evidenceMap["nominal_fps"], let nominalFPS = Int(exactly: fpsU), fpsU > 0, fpsU <= 240,
              case .text(let codec) = evidenceMap["codec"], !codec.isEmpty,
              case .bool(let audioPresent) = evidenceMap["audio_present"],
              case .uint(let tpU) = evidenceMap["timeline_policy_v"], tpU == UInt64(ProofCamVideoV1.videoPolicyVersion),
              case .uint(let segDurU) = evidenceMap["segment_duration_ms"], segDurU == 1000,
              case .uint(let segCntU) = evidenceMap["segment_count"], let segCnt = Int(exactly: segCntU),
              case .bytes(let signedMerkleRoot) = evidenceMap["timeline_merkle_root"], signedMerkleRoot.count == 32,
              case .array(let segVals) = evidenceMap["segments"] else {
            throw PassportVerificationError.invalidVideoTimeline
        }

        let fullSecs = durationMs / 1000
        let remMs = durationMs % 1000
        let expectedSegCount = min(ProofCamVideoV1.maxSegments, max(1, fullSecs + (remMs >= 100 ? 1 : 0)))
        guard segCnt == expectedSegCount, segVals.count == expectedSegCount else {
            throw PassportVerificationError.invalidVideoTimeline
        }

        var segments: [ProofCamVideoV1.Segment] = []
        segments.reserveCapacity(segVals.count)
        for (expectedIdx, sv) in segVals.enumerated() {
            guard let sm = try? BoundedCBORDecoder.stringMap(sv),
                  case .uint(let idxU) = sm["i"], Int(exactly: idxU) == expectedIdx,
                  case .uint(let sU) = sm["s"], let sMs = Int(exactly: sU),
                  case .uint(let eU) = sm["e"], let eMs = Int(exactly: eU),
                  case .uint(let aU) = sm["a"], let aMs = Int(exactly: aU),
                  case .bytes(let vd) = sm["vd"], vd.count == 136,
                  case .text(let deRaw) = sm["de"],
                  let de = DepthEvidence(rawValue: deRaw) else {
                throw PassportVerificationError.invalidVideoTimeline
            }
            let expStart = expectedIdx * 1000
            let expEnd = min(durationMs, (expectedIdx + 1) * 1000)
            guard sMs == expStart, eMs == expEnd, eMs > sMs, aMs >= sMs, aMs <= eMs else {
                throw PassportVerificationError.invalidVideoTimeline
            }
            segments.append(ProofCamVideoV1.Segment(
                idx: expectedIdx,
                startMs: sMs,
                endMs: eMs,
                anchorMs: aMs,
                visualDesc: vd,
                depthEvidence: de
            ))
        }

        let recomputedRoot = ProofCamVideoV1.computeTimelineMerkleRoot(segments: segments)
        guard recomputedRoot == signedMerkleRoot else {
            throw PassportVerificationError.invalidVideoTimeline
        }

        var localStmtSha: Data? = nil
        if let lsVal = evidenceMap["local_statement_cose_sha256"] {
            guard case .bytes(let s) = lsVal, s.count == 32 else {
                throw PassportVerificationError.invalidPrivateEvidence
            }
            localStmtSha = s
        }

        return VerifiedVideoEvidence(
            finalSHA256: finalSha,
            width: width,
            height: height,
            durationMs: durationMs,
            nominalFPS: nominalFPS,
            codec: codec,
            audioPresent: audioPresent,
            videoPolicyVersion: ProofCamVideoV1.videoPolicyVersion,
            segmentDurationMs: 1000,
            timelineMerkleRoot: recomputedRoot,
            segments: segments,
            watermarkScheme: watermarkScheme,
            depthPolicyVersion: depthPolicyVersion,
            localStatementCOSESha256: localStmtSha
        )
    }
}
