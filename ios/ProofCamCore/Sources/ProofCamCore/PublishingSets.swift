import Foundation
import CryptoKit

/// Dainty, photography-first optional visible brand watermark styles (Milestone H12.1).
/// NOTE: Visible branding is strictly for brand discovery — cryptographic authenticity ALWAYS
/// relies on TileWM v2.1, signed ReceiptV1 COSE chains, visual descriptors, and exact SHA-256!
public enum VisibleWatermarkStyle: String, Codable, CaseIterable, Identifiable, Sendable {
    case logoFrosted = "logo_frosted"
    case logoColor = "logo_color"
    case logoLight = "logo_light"
    case logoDark = "logo_dark"
    case frostedCheckmark = "frosted_checkmark"
    case signatureLight = "signature_light"
    case signatureDark = "signature_dark"
    case domainLight = "domain_light"
    case domainDark = "domain_dark"

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .logoFrosted: return "Logo · Frosted"
        case .logoColor: return "Logo · Color"
        case .logoLight: return "Logo · Light"
        case .logoDark: return "Logo · Dark"
        case .frostedCheckmark: return "Frosted"
        case .signatureLight: return "Light"
        case .signatureDark: return "Dark"
        case .domainLight: return "proofcam.me · Light"
        case .domainDark: return "proofcam.me · Dark"
        }
    }

    public var labelText: String {
        switch self {
        case .logoColor: return ""
        case .logoFrosted, .logoLight, .logoDark, .frostedCheckmark: return "proofcam"
        case .signatureLight, .signatureDark: return "proofcam verified"
        case .domainLight, .domainDark: return "proofcam.me"
        }
    }

    /// Returns the primary handle/brand text when an account-locked `@handle` is opted in (H17.1).
    public func resolvedPrimaryText(verifiedHandle: String?) -> String {
        guard let h = verifiedHandle?.trimmingCharacters(in: .whitespacesAndNewlines), !h.isEmpty else {
            return labelText
        }
        return h
    }

    /// Optional muted secondary suffix appended after `@handle` for brand/domain styles (H17.1).
    public func resolvedSecondarySuffix(verifiedHandle: String?) -> String? {
        guard let h = verifiedHandle?.trimmingCharacters(in: .whitespacesAndNewlines), !h.isEmpty else {
            return nil
        }
        switch self {
        case .frostedCheckmark:
            return " · proofcam"
        case .domainLight, .domainDark:
            return " · proofcam.me"
        case .logoFrosted, .logoColor, .logoLight, .logoDark, .signatureLight, .signatureDark:
            return nil
        }
    }

    public var isLogoStyle: Bool {
        switch self {
        case .logoFrosted, .logoColor, .logoLight, .logoDark: return true
        default: return false
        }
    }

    public var nextStyle: VisibleWatermarkStyle {
        let all = Self.allCases
        guard let idx = all.firstIndex(of: self) else { return .logoFrosted }
        return all[(idx + 1) % all.count]
    }
}

/// Per-format normalized placement anchor (center point in top-left UI coordinates `[0...1]`).
public struct VisibleWatermarkPlacement: Codable, Equatable, Sendable {
    public var normalizedX: Double
    public var normalizedY: Double
    public var scale: Double

    public init(normalizedX: Double = 0.84, normalizedY: Double = 0.93, scale: Double = 1.0) {
        self.normalizedX = normalizedX
        self.normalizedY = normalizedY
        self.scale = scale
    }
}

/// Validated, read-only creator identity bound to a capture's enrolled signing account (Sprint H17.1 + H17.4).
/// Prevents arbitrary free-text handle spoofing in visible watermarks by enforcing canonical backend handle
/// grammar (`^@[A-Za-z0-9._-]{2,32}$`) and supporting construction directly from a verified `CreatorBindingV1`!
public struct VerifiedWatermarkIdentity: Equatable, Sendable {
    public let creatorIDHex: String
    public let deviceKeyIDHex: String
    public let bindingID: String?
    public let verifiedHandle: String
    public let verifiedSocialAccounts: [ProofCamAcceptanceVerifier.VerifiedSocialAccount]

    private init(
        creatorIDHex: String,
        deviceKeyIDHex: String,
        bindingID: String?,
        verifiedHandle: String,
        verifiedSocialAccounts: [ProofCamAcceptanceVerifier.VerifiedSocialAccount] = []
    ) {
        self.creatorIDHex = creatorIDHex
        self.deviceKeyIDHex = deviceKeyIDHex
        self.bindingID = bindingID
        self.verifiedHandle = verifiedHandle
        self.verifiedSocialAccounts = verifiedSocialAccounts
    }

    /// Resolves an unexpired, cryptographically signed social account for the requested provider.
    public func activeSocialAccount(
        for provider: ProofCamAcceptanceVerifier.SocialProvider?,
        at now: Date = Date()
    ) -> ProofCamAcceptanceVerifier.VerifiedSocialAccount? {
        guard let provider else { return nil }
        return verifiedSocialAccounts.first { $0.provider == provider && $0.isUnexpired(at: now) }
    }

    public static func isCanonicalHandle(_ raw: String) -> Bool {
        guard raw.hasPrefix("@") else { return false }
        let body = raw.dropFirst()
        guard body.count >= 2, body.count <= 32 else { return false }
        return body.unicodeScalars.allSatisfy { s in
            (s.value >= 0x30 && s.value <= 0x39) || // 0-9
            (s.value >= 0x41 && s.value <= 0x5A) || // A-Z
            (s.value >= 0x61 && s.value <= 0x7A) || // a-z
            s == "." || s == "_" || s == "-"
        }
    }

    /// Preferred H17.4 constructor: derives the read-only watermark handle directly from a
    /// cryptographically verified `CreatorBindingV1` matching the capture's signing device key!
    public static func fromVerifiedBinding(
        _ binding: ProofCamAcceptanceVerifier.VerifiedCreatorBinding,
        expectedCreatorIDHex: String,
        expectedDeviceKeyIDHex: String,
        expectedHandle: String? = nil
    ) -> VerifiedWatermarkIdentity? {
        let cid = expectedCreatorIDHex.lowercased()
        let dkid = expectedDeviceKeyIDHex.lowercased()
        guard binding.creatorIDHex.lowercased() == cid,
              binding.deviceKeyIDHex.lowercased() == dkid,
              isCanonicalHandle(binding.verifiedHandle) else {
            return nil
        }
        if let expH = expectedHandle, expH != binding.verifiedHandle {
            return nil
        }
        return VerifiedWatermarkIdentity(
            creatorIDHex: cid,
            deviceKeyIDHex: dkid,
            bindingID: binding.bindingID,
            verifiedHandle: binding.verifiedHandle,
            verifiedSocialAccounts: binding.verifiedSocialAccounts
        )
    }

    /// Syntax-validated fallback ONLY for offline/test fixtures without a binding COSE payload.
    public static func validated(
        creatorIDHex: String,
        deviceKeyIDHex: String,
        verifiedHandle: String
    ) -> VerifiedWatermarkIdentity? {
        let cid = creatorIDHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let dkid = deviceKeyIDHex.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let handle = verifiedHandle.trimmingCharacters(in: .whitespacesAndNewlines)
        guard cid.count == 32, dkid.count == 32,
              cid.allSatisfy({ ("0"..."9").contains($0) || ("a"..."f").contains($0) }),
              dkid.allSatisfy({ ("0"..."9").contains($0) || ("a"..."f").contains($0) }),
              isCanonicalHandle(handle) else {
            return nil
        }
        return VerifiedWatermarkIdentity(creatorIDHex: cid, deviceKeyIDHex: dkid, bindingID: nil, verifiedHandle: handle)
    }
}

/// Optional dainty visible brand watermark configuration inside `AdjustmentRecipe`.
/// Security invariant (H17.1): stores INTENT ONLY (`includeVerifiedHandle: Bool`) — NEVER stores
/// an editable handle string! The rendered handle is always resolved from frozen capture ownership.
public struct VisibleWatermarkConfig: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var includeVerifiedHandle: Bool
    /// Intent-only social provider selection (`nil` = ProofCam handle only; NEVER stores editable social text!).
    public var preferredSocialProvider: ProofCamAcceptanceVerifier.SocialProvider?
    public var style: VisibleWatermarkStyle
    public var normalizedX: Double
    public var normalizedY: Double
    public var scale: Double
    public var opacity: Double

    public init(
        enabled: Bool = false,
        includeVerifiedHandle: Bool = false,
        preferredSocialProvider: ProofCamAcceptanceVerifier.SocialProvider? = nil,
        style: VisibleWatermarkStyle = .logoFrosted,
        normalizedX: Double = 0.84,
        normalizedY: Double = 0.93,
        scale: Double = 1.0,
        opacity: Double = 0.84
    ) {
        self.enabled = enabled
        self.includeVerifiedHandle = includeVerifiedHandle
        self.preferredSocialProvider = preferredSocialProvider
        self.style = style
        self.normalizedX = normalizedX
        self.normalizedY = normalizedY
        self.scale = scale
        self.opacity = opacity
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        self.includeVerifiedHandle = try c.decodeIfPresent(Bool.self, forKey: .includeVerifiedHandle) ?? false
        self.preferredSocialProvider = try c.decodeIfPresent(ProofCamAcceptanceVerifier.SocialProvider.self, forKey: .preferredSocialProvider)
        self.style = try c.decodeIfPresent(VisibleWatermarkStyle.self, forKey: .style) ?? .logoFrosted
        self.normalizedX = try c.decodeIfPresent(Double.self, forKey: .normalizedX) ?? 0.84
        self.normalizedY = try c.decodeIfPresent(Double.self, forKey: .normalizedY) ?? 0.93
        self.scale = try c.decodeIfPresent(Double.self, forKey: .scale) ?? 1.0
        self.opacity = try c.decodeIfPresent(Double.self, forKey: .opacity) ?? 0.84
    }

    public var defaultPlacement: VisibleWatermarkPlacement {
        VisibleWatermarkPlacement(normalizedX: normalizedX, normalizedY: normalizedY, scale: scale)
    }
}

/// ProofCam Sprint F1 — Signed Publishing Sets v1 Core Models (`PublishingSets.swift`).
/// Every export in a publishing set receives an independent capability, lookup ID, TileWM v2.1
/// watermark, and capability-encrypted `ReceiptV1` with ZERO cross-sibling correlation fields.
public struct AdjustmentRecipe: Codable, Equatable, Sendable {
    public var exposureEV: Double   // -0.4 ... +0.4 (0.0 neutral)
    public var contrast: Double     //  0.8 ...  1.2 (1.0 neutral)
    public var warmth: Double       // -0.25 ... +0.25 (0.0 neutral)
    public var vignette: Double     //  0.0 ...  1.0 (0.0 neutral)
    public var visibleWatermark: VisibleWatermarkConfig

    public init(
        exposureEV: Double = 0.0,
        contrast: Double = 1.0,
        warmth: Double = 0.0,
        vignette: Double = 0.0,
        visibleWatermark: VisibleWatermarkConfig = VisibleWatermarkConfig()
    ) {
        self.exposureEV = exposureEV
        self.contrast = contrast
        self.warmth = warmth
        self.vignette = vignette
        self.visibleWatermark = visibleWatermark
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.exposureEV = try c.decodeIfPresent(Double.self, forKey: .exposureEV) ?? 0.0
        self.contrast = try c.decodeIfPresent(Double.self, forKey: .contrast) ?? 1.0
        self.warmth = try c.decodeIfPresent(Double.self, forKey: .warmth) ?? 0.0
        self.vignette = try c.decodeIfPresent(Double.self, forKey: .vignette) ?? 0.0
        self.visibleWatermark = try c.decodeIfPresent(VisibleWatermarkConfig.self, forKey: .visibleWatermark) ?? VisibleWatermarkConfig()
    }

    public var isNeutral: Bool {
        activeOperations(cropped: false).isEmpty
    }

    public func activeOperations(cropped: Bool) -> [AllowedBasicAdjustment] {
        var ops: [AllowedBasicAdjustment] = []
        if cropped { ops.append(.crop) }
        if abs(exposureEV) > 0.005 { ops.append(.exposure) }
        if abs(contrast - 1.0) > 0.005 { ops.append(.contrast) }
        if abs(warmth) > 0.005 { ops.append(.warmth) }
        if vignette > 0.005 { ops.append(.vignette) }
        if visibleWatermark.enabled { ops.append(.visibleWatermark) }
        return ops
    }
}

public struct PublishingPreset: Identifiable, Codable, Equatable, Sendable {
    public let id: String
    public let label: String
    public let aspectWidth: Int?
    public let aspectHeight: Int?
    public var panX: Double // 0.0..1.0 (0.5 centered)
    public var panY: Double // 0.0..1.0 (0.5 centered)
    public var isPrivateArchive: Bool // Legacy schema compatibility flag — never serialized into receipts!
    public var enabled: Bool
    public var keepUnedited: Bool // Explicitly suppresses recipe adjustments for optional unedited copy
    public var watermarkPlacementOverride: VisibleWatermarkPlacement?

    public init(
        id: String,
        label: String,
        aspectWidth: Int? = nil,
        aspectHeight: Int? = nil,
        panX: Double = 0.5,
        panY: Double = 0.5,
        isPrivateArchive: Bool = false,
        enabled: Bool = true,
        keepUnedited: Bool = false,
        watermarkPlacementOverride: VisibleWatermarkPlacement? = nil
    ) {
        self.id = id
        self.label = label
        self.aspectWidth = aspectWidth
        self.aspectHeight = aspectHeight
        self.panX = panX
        self.panY = panY
        self.isPrivateArchive = isPrivateArchive
        self.enabled = enabled
        self.keepUnedited = keepUnedited
        self.watermarkPlacementOverride = watermarkPlacementOverride
    }

    public static let defaultCreatorSet: [PublishingPreset] = [
        PublishingPreset(id: "original", label: "Full Resolution", isPrivateArchive: false, enabled: true),
        PublishingPreset(id: "portrait_4x5", label: "Portrait · 4:5", aspectWidth: 4, aspectHeight: 5, panY: 0.4, isPrivateArchive: false, enabled: true),
        PublishingPreset(id: "square_1x1", label: "Square · 1:1", aspectWidth: 1, aspectHeight: 1, panY: 0.35, isPrivateArchive: false, enabled: false),
        PublishingPreset(id: "story_9x16", label: "Story · 9:16", aspectWidth: 9, aspectHeight: 16, panY: 0.45, isPrivateArchive: false, enabled: false),
    ]
}

/// Strictly local, backup-excluded creator manifest linking independent exports on-device.
public struct PublishingSetManifestV1: Codable, Identifiable, Sendable {
    public struct ExportEntry: Codable, Identifiable, Sendable {
        public let id: String
        public let presetID: String
        public let label: String
        public let isPrivateArchive: Bool
        public let lookupIDHex: String
        public let localStatementCOSESha256Hex: String
        public var receiptCOSESha256Hex: String?
        public let finalSha256Hex: String
        public let width: Int
        public let height: Int
        public let operations: [String]

        public init(
            id: String,
            presetID: String,
            label: String,
            isPrivateArchive: Bool,
            lookupIDHex: String,
            localStatementCOSESha256Hex: String,
            receiptCOSESha256Hex: String? = nil,
            finalSha256Hex: String,
            width: Int,
            height: Int,
            operations: [String]
        ) {
            self.id = id
            self.presetID = presetID
            self.label = label
            self.isPrivateArchive = isPrivateArchive
            self.lookupIDHex = lookupIDHex
            self.localStatementCOSESha256Hex = localStatementCOSESha256Hex
            self.receiptCOSESha256Hex = receiptCOSESha256Hex
            self.finalSha256Hex = finalSha256Hex
            self.width = width
            self.height = height
            self.operations = operations
        }
    }

    public let schema: String
    public let id: String
    public let createdAtISO: String
    public let exports: [ExportEntry]

    public init(id: String = "pset-\(UUID().uuidString.prefix(12).lowercased())", createdAtISO: String, exports: [ExportEntry]) {
        self.schema = "proofcam-publishing-set-manifest-v1"
        self.id = id
        self.createdAtISO = createdAtISO
        self.exports = exports
    }
}

/// Optional on-demand creator-signed COSE_Sign1 proving two independent exports share an origin.
public enum ProofCamDerivationDisclosure {
    public static func signV1(
        parentReceiptCOSE: Data,
        childReceiptCOSE: Data,
        operations: [AllowedBasicAdjustment],
        signer: ProofCamDeviceSigner,
        issuedAtISO: String = ISO8601DateFormatter().string(from: Date())
    ) throws -> Data {
        let parentSha = Data(SHA256.hash(data: parentReceiptCOSE))
        let childSha = Data(SHA256.hash(data: childReceiptCOSE))
        let policy = operations.isEmpty ? ProcessingPolicy.cameraPipelineOnly.rawValue : ProcessingPolicy.basicAdjustmentsV1.rawValue
        let payload = CanonicalCBOR.encode(.map([
            (.text("v"), .int(1)),
            (.text("type"), .text("authorized_derivative")),
            (.text("parent_receipt_cose_sha256"), .bytes(parentSha)),
            (.text("child_receipt_cose_sha256"), .bytes(childSha)),
            (.text("processing_policy"), .text(policy)),
            (.text("operations"), .array(operations.map { .text($0.rawValue) })),
            (.text("issued_at"), .text(issuedAtISO)),
        ]))
        return try CanonicalCBOR.signCOSE1(payload: payload, signer: signer)
    }
}
