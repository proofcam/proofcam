import Foundation
import CryptoKit

/// Minimal RFC 8949 CBOR Decoder + On-Device `AcceptanceV1` COSE_Sign1 Verifier.
/// Ensures the iPhone NEVER marks a capture `.registered` solely on HTTP 200: it cryptographically
/// validates the service's ES256 signature against a pinned trust root and binds `receipt_cose_sha256`.
public enum ProofCamAcceptanceVerifier {
    public struct PinnedServiceRoot: Sendable {
        public let keyIDHex: String
        public let label: String
        public let isDevelopmentRoot: Bool
        public let publicKeySEC1Hex: String

        public init(keyIDHex: String, label: String, isDevelopmentRoot: Bool, publicKeySEC1Hex: String) {
            self.keyIDHex = keyIDHex.lowercased()
            self.label = label
            self.isDevelopmentRoot = isDevelopmentRoot
            self.publicKeySEC1Hex = publicKeySEC1Hex
        }
    }

    public enum DeploymentEnvironment: String, Sendable {
        case development
        case staging
        case production
    }

    public static var compileTimeEnvironment: DeploymentEnvironment {
        #if PROOFCAM_STAGING
        return .staging
        #elseif DEBUG || PROOFCAM_DEV
        return .development
        #else
        return .production
        #endif
    }

    /// Default pinned development/fixture root (matches `verifier/trust.js` & `tools/verify_bundle.py`).
    public static let developmentRoots: [String: PinnedServiceRoot] = [
        "55555555666677778888999999999999": PinnedServiceRoot(
            keyIDHex: "55555555666677778888999999999999",
            label: "ProofCam Dev/Fixture Root Key #1",
            isDevelopmentRoot: true,
            publicKeySEC1Hex: "04e45054eb5b1abd976650f7f395bf51d0d8dd193e0174e7a14a1c8c127fbdf2dbaefe3293b0445f3f92bf8e108202e009415c899499620c71b7f6df9021132c9c"
        ),
    ]

    /// Dedicated TestFlight staging root registry (populate with staging root before TestFlight upload).
    public static let stagingRoots: [String: PinnedServiceRoot] = [:]

    /// Dedicated production root registry (fails closed until production root key is provisioned).
    public static let productionRoots: [String: PinnedServiceRoot] = [:]

    public static func defaultRoots(for env: DeploymentEnvironment = compileTimeEnvironment) -> [String: PinnedServiceRoot] {
        switch env {
        case .development: return developmentRoots
        case .staging: return stagingRoots
        case .production: return productionRoots
        }
    }

    public struct VerifiedAcceptance: Codable, Sendable {
        public let version: Int
        public let registeredAt: String
        public let creatorBindingID: String
        public let deviceEnrollmentID: String
        public let attestationEnvironment: String
        public let attestationPolicyVersion: Int
        public let attestationVerified: Bool
        public let serviceKeyIDHex: String
        public let trustRootLabel: String
        public let isDevelopmentRoot: Bool
    }

    public enum SocialProvider: String, Codable, Equatable, Sendable, CaseIterable {
        case x
        case bluesky

        public var displayName: String {
            switch self {
            case .x: return "X"
            case .bluesky: return "Bluesky"
            }
        }
    }

    public struct VerifiedSocialAccount: Codable, Equatable, Sendable {
        public let provider: SocialProvider
        public let username: String
        public let profileURL: URL
        public let verifiedAt: String
        public let assuranceExpiresAt: String

        internal init(
            provider: SocialProvider,
            username: String,
            profileURL: URL,
            verifiedAt: String,
            assuranceExpiresAt: String
        ) {
            self.provider = provider
            self.username = username
            self.profileURL = profileURL
            self.verifiedAt = verifiedAt
            self.assuranceExpiresAt = assuranceExpiresAt
        }

        /// Canonical watermark attribution line (`X confirmed · @handle` or `Bluesky confirmed · @handle`).
        public var watermarkLine: String {
            let clean = username.hasPrefix("@") ? username : "@\(username)"
            return "\(provider.displayName) confirmed · \(clean)"
        }

        public func isUnexpired(at now: Date = Date()) -> Bool {
            guard let ver = ProofCamAcceptanceVerifier.parseISO8601Date(verifiedAt),
                  let exp = ProofCamAcceptanceVerifier.parseISO8601Date(assuranceExpiresAt) else {
                return false
            }
            return ver < exp && now < exp
        }
    }

    public struct VerifiedCreatorBinding: Codable, Sendable {
        public let version: Int
        public let bindingID: String
        public let creatorIDHex: String
        public let deviceKeyIDHex: String
        public let verifiedHandle: String
        public let displayName: String
        public let issuedAt: String
        public let validUntil: String
        public let isTestFixture: Bool
        public let serviceKeyIDHex: String
        public let trustRootLabel: String
        public let verifiedSocialAccounts: [VerifiedSocialAccount]

        public init(
            version: Int,
            bindingID: String,
            creatorIDHex: String,
            deviceKeyIDHex: String,
            verifiedHandle: String,
            displayName: String,
            issuedAt: String,
            validUntil: String,
            isTestFixture: Bool,
            serviceKeyIDHex: String,
            trustRootLabel: String,
            verifiedSocialAccounts: [VerifiedSocialAccount] = []
        ) {
            self.version = version
            self.bindingID = bindingID
            self.creatorIDHex = creatorIDHex
            self.deviceKeyIDHex = deviceKeyIDHex
            self.verifiedHandle = verifiedHandle
            self.displayName = displayName
            self.issuedAt = issuedAt
            self.validUntil = validUntil
            self.isTestFixture = isTestFixture
            self.serviceKeyIDHex = serviceKeyIDHex
            self.trustRootLabel = trustRootLabel
            self.verifiedSocialAccounts = verifiedSocialAccounts
        }
    }

    public enum VerificationError: LocalizedError {
        case invalidCBOR(String)
        case invalidCOSEStructure(String)
        case untrustedServiceRoot(String)
        case invalidSignature
        case receiptDigestMismatch
        case unsupportedVersion(Int)
        case missingField(String)
        case attestationNotVerified(String)
        case bindingMismatch(String)
        case bindingExpired(String)

        public var errorDescription: String? {
            switch self {
            case .invalidCBOR(let m): return "Invalid CBOR: \(m)"
            case .invalidCOSEStructure(let m): return "Invalid COSE_Sign1: \(m)"
            case .untrustedServiceRoot(let kid): return "Untrusted service signing root: \(kid)"
            case .invalidSignature: return "COSE_Sign1 ES256 signature verification failed."
            case .receiptDigestMismatch: return "AcceptanceV1 receipt_cose_sha256 does not match signed receipt."
            case .unsupportedVersion(let v): return "Unsupported statement version: \(v)"
            case .missingField(let f): return "Signed statement missing required field: \(f)"
            case .attestationNotVerified(let env): return "AcceptanceV1 attestation was not verified (env=\(env))."
            case .bindingMismatch(let detail): return "CreatorBindingV1 mismatch: \(detail)"
            case .bindingExpired(let until): return "CreatorBindingV1 is expired or not yet valid (valid_until=\(until))."
            }
        }
    }

    /// Cryptographically verify `acceptanceCOSE` against `pinnedRoots` and bind it to `receiptCOSE`.
    public static func verify(
        acceptanceCOSE: Data,
        expectedReceiptCOSE: Data,
        pinnedRoots: [String: PinnedServiceRoot] = defaultRoots(),
        environment: DeploymentEnvironment = compileTimeEnvironment
    ) throws -> VerifiedAcceptance {
        let kidData: Data
        do {
            kidData = try COSESign1Verifier.peekProtectedKeyID(acceptanceCOSE)
        } catch {
            throw VerificationError.invalidCOSEStructure(error.localizedDescription)
        }
        let kidHex = kidData.map { String(format: "%02x", $0) }.joined()
        guard let trustedRoot = pinnedRoots[kidHex] else {
            throw VerificationError.untrustedServiceRoot(kidHex)
        }
        let pubBytes = try hexToData(trustedRoot.publicKeySEC1Hex)
        let verified: VerifiedCOSESign1
        do {
            verified = try COSESign1Verifier.verifyES256(
                acceptanceCOSE,
                publicKeySEC1: pubBytes,
                expectedKeyID: kidData
            )
        } catch COSESign1Error.invalidSignature {
            throw VerificationError.invalidSignature
        } catch {
            throw VerificationError.invalidCOSEStructure(error.localizedDescription)
        }

        let map: [String: CanonicalCBOR.Value]
        do {
            map = try BoundedCBORDecoder.stringMap(verified.payload)
        } catch {
            throw VerificationError.invalidCOSEStructure("Acceptance payload must be a string-keyed CBOR map")
        }

        guard let verVal = map["v"], case .uint(let v) = verVal else {
            throw VerificationError.missingField("v")
        }
        guard v == 1 else { throw VerificationError.unsupportedVersion(Int(clamping: v)) }

        guard let recShaVal = map["receipt_cose_sha256"], case .bytes(let recSha) = recShaVal else {
            throw VerificationError.missingField("receipt_cose_sha256")
        }
        let expectedSha = Data(SHA256.hash(data: expectedReceiptCOSE))
        guard recSha == expectedSha else {
            throw VerificationError.receiptDigestMismatch
        }

        guard let svcKidVal = map["service_signing_key_id"], case .bytes(let svcKid) = svcKidVal, svcKid == kidData else {
            throw VerificationError.invalidCOSEStructure("service_signing_key_id mismatch with protected kid")
        }
        guard let regVal = map["registered_at"], case .text(let registeredAt) = regVal, !registeredAt.isEmpty else {
            throw VerificationError.missingField("registered_at")
        }
        guard let bindVal = map["creator_binding_id"], case .text(let bindingID) = bindVal, !bindingID.isEmpty else {
            throw VerificationError.missingField("creator_binding_id")
        }
        guard let envVal = map["attestation_environment"], case .text(let attEnv) = envVal else {
            throw VerificationError.missingField("attestation_environment")
        }
        let enrollID: String
        if let e = map["device_enrollment_id"], case .text(let s) = e { enrollID = s } else { enrollID = "" }
        let policyVer: Int
        if let p = map["attestation_policy_version"] {
            guard case .uint(let n) = p, let exact = Int(exactly: n), exact >= 1, exact <= 100 else {
                throw VerificationError.invalidCOSEStructure("Invalid attestation_policy_version")
            }
            policyVer = exact
        } else {
            policyVer = 1
        }
        let attVerified: Bool
        if let a = map["attestation_verified"], case .bool(let b) = a { attVerified = b } else { attVerified = false }
        guard attVerified else {
            throw VerificationError.attestationNotVerified(attEnv)
        }
        switch environment {
        case .development:
            break
        case .staging, .production:
            guard !trustedRoot.isDevelopmentRoot && attEnv == "production" else {
                throw VerificationError.attestationNotVerified("\(environment.rawValue) requires non-dev root and production Apple App Attest (got \(attEnv))")
            }
        }

        return VerifiedAcceptance(
            version: 1,
            registeredAt: registeredAt,
            creatorBindingID: bindingID,
            deviceEnrollmentID: enrollID,
            attestationEnvironment: attEnv,
            attestationPolicyVersion: policyVer,
            attestationVerified: attVerified,
            serviceKeyIDHex: kidHex,
            trustRootLabel: trustedRoot.label,
            isDevelopmentRoot: trustedRoot.isDevelopmentRoot
        )
    }

    /// Cryptographically verify `CreatorBindingV1` against `pinnedRoots` and local device identity
    /// BEFORE marking an iPhone enrolled!
    public static func verifyCreatorBinding(
        bindingCOSE: Data,
        expectedDeviceKeyID: Data,
        expectedDevicePubkeySEC1: Data,
        expectedBindingID: String? = nil,
        pinnedRoots: [String: PinnedServiceRoot],
        environment: DeploymentEnvironment,
        now: Date = Date()
    ) throws -> VerifiedCreatorBinding {
        let kidData: Data
        do {
            kidData = try COSESign1Verifier.peekProtectedKeyID(bindingCOSE)
        } catch {
            throw VerificationError.invalidCOSEStructure(error.localizedDescription)
        }
        let kidHex = kidData.map { String(format: "%02x", $0) }.joined()
        guard let trustedRoot = pinnedRoots[kidHex] else {
            throw VerificationError.untrustedServiceRoot(kidHex)
        }
        let pubBytes = try hexToData(trustedRoot.publicKeySEC1Hex)
        let verified: VerifiedCOSESign1
        do {
            verified = try COSESign1Verifier.verifyES256(
                bindingCOSE,
                publicKeySEC1: pubBytes,
                expectedKeyID: kidData
            )
        } catch COSESign1Error.invalidSignature {
            throw VerificationError.invalidSignature
        } catch {
            throw VerificationError.invalidCOSEStructure(error.localizedDescription)
        }

        let map: [String: CanonicalCBOR.Value]
        do {
            map = try BoundedCBORDecoder.stringMap(verified.payload)
        } catch {
            throw VerificationError.invalidCOSEStructure("CreatorBindingV1 payload must be a string-keyed CBOR map")
        }
        guard let verVal = map["v"], case .uint(let v) = verVal else { throw VerificationError.missingField("v") }
        guard v == 1 else { throw VerificationError.unsupportedVersion(Int(clamping: v)) }

        guard let bIDVal = map["binding_id"], case .text(let bindingID) = bIDVal, !bindingID.isEmpty else {
            throw VerificationError.missingField("binding_id")
        }
        if let expectedBindingID, bindingID != expectedBindingID {
            throw VerificationError.bindingMismatch("binding_id \(bindingID) != \(expectedBindingID)")
        }
        guard let cidVal = map["creator_id"], case .bytes(let creatorID) = cidVal, creatorID.count == 16 else {
            throw VerificationError.missingField("creator_id")
        }
        guard let dkidVal = map["device_key_id"], case .bytes(let devKeyID) = dkidVal, devKeyID == expectedDeviceKeyID else {
            throw VerificationError.bindingMismatch("device_key_id does not match local Secure Enclave key")
        }
        guard let dpubVal = map["device_pubkey_sec1"], case .bytes(let devPub) = dpubVal, devPub == expectedDevicePubkeySEC1 else {
            throw VerificationError.bindingMismatch("device_pubkey_sec1 does not match local Secure Enclave public key")
        }
        guard let handleVal = map["verified_handle"], case .text(let handle) = handleVal, !handle.isEmpty else {
            throw VerificationError.missingField("verified_handle")
        }
        let displayName: String
        if let dn = map["display_name"], case .text(let s) = dn { displayName = s } else { displayName = handle }
        guard let issuedVal = map["issued_at"], case .text(let issuedAt) = issuedVal,
              let validVal = map["valid_until"], case .text(let validUntil) = validVal else {
            throw VerificationError.missingField("issued_at/valid_until")
        }
        guard let svcKidVal = map["service_signing_key_id"], case .bytes(let svcKid) = svcKidVal, svcKid == kidData else {
            throw VerificationError.bindingMismatch("service_signing_key_id mismatch with protected kid")
        }
        let isTestFixture: Bool
        if let tf = map["is_test_fixture"], case .bool(let b) = tf { isTestFixture = b } else { isTestFixture = false }

        if environment != .development && (trustedRoot.isDevelopmentRoot || isTestFixture) {
            throw VerificationError.bindingMismatch("\(environment.rawValue) rejects dev/test-fixture CreatorBindingV1")
        }

        guard let issuedDate = parseISO8601Date(issuedAt),
              let validDate = parseISO8601Date(validUntil) else {
            throw VerificationError.bindingExpired("Unparseable issued_at/valid_until (\(issuedAt) .. \(validUntil))")
        }
        let maxClockSkewSeconds: TimeInterval = 300
        guard issuedDate < validDate,
              issuedDate <= now.addingTimeInterval(maxClockSkewSeconds),
              validDate > now else {
            throw VerificationError.bindingExpired("\(issuedAt) .. \(validUntil)")
        }

        let verifiedSocials = parseVerifiedSocialAccounts(map["verified_social_accounts"])

        return VerifiedCreatorBinding(
            version: 1,
            bindingID: bindingID,
            creatorIDHex: creatorID.map { String(format: "%02x", $0) }.joined(),
            deviceKeyIDHex: devKeyID.map { String(format: "%02x", $0) }.joined(),
            verifiedHandle: handle,
            displayName: displayName,
            issuedAt: issuedAt,
            validUntil: validUntil,
            isTestFixture: isTestFixture,
            serviceKeyIDHex: kidHex,
            trustRootLabel: trustedRoot.label,
            verifiedSocialAccounts: verifiedSocials
        )
    }

    private static func parseVerifiedSocialAccounts(_ value: CanonicalCBOR.Value?) -> [VerifiedSocialAccount] {
        guard let value, case .array(let items) = value else { return [] }
        var seen = Set<SocialProvider>()
        var out: [VerifiedSocialAccount] = []
        for item in items.prefix(4) {
            guard case .map(let pairs) = item else { continue }
            var dict: [String: CanonicalCBOR.Value] = [:]
            for (k, v) in pairs {
                if case .text(let ks) = k { dict[ks] = v }
            }
            guard case .text(let rawProv) = dict["provider"],
                  let provider = SocialProvider(rawValue: rawProv.lowercased()),
                  !seen.contains(provider),
                  case .text(let rawUser) = dict["username"],
                  case .text(let rawURL) = dict["url"],
                  case .text(let verifiedAt) = dict["verified_at"],
                  case .text(let expiresAt) = dict["assurance_expires_at"] else {
                continue
            }
            let user = rawUser.trimmingCharacters(in: .whitespacesAndNewlines)
            let expectedURLString: String
            switch provider {
            case .x:
                guard (1...15).contains(user.count),
                      user.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "_") }) else { continue }
                expectedURLString = "https://x.com/\(user)"
            case .bluesky:
                let low = user.lowercased()
                guard (3...253).contains(low.count), low.contains("."),
                      low.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "-") }) else { continue }
                expectedURLString = "https://bsky.app/profile/\(low)"
            }
            guard rawURL.lowercased() == expectedURLString.lowercased(),
                  let url = URL(string: expectedURLString),
                  url.scheme == "https",
                  url.query == nil,
                  url.fragment == nil,
                  let verDate = parseISO8601Date(verifiedAt),
                  let expDate = parseISO8601Date(expiresAt),
                  verDate < expDate else {
                continue
            }
            seen.insert(provider)
            out.append(VerifiedSocialAccount(
                provider: provider,
                username: user,
                profileURL: url,
                verifiedAt: verifiedAt,
                assuranceExpiresAt: expiresAt
            ))
        }
        return out.sorted { $0.provider.rawValue < $1.provider.rawValue }
    }

    /// Parses strict RFC 3339 / ISO 8601 timestamps with or without fractional seconds.
    internal static func parseISO8601Date(_ raw: String) -> Date? {
        let withFrac = ISO8601DateFormatter()
        withFrac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = withFrac.date(from: raw) { return d }
        let basic = ISO8601DateFormatter()
        basic.formatOptions = [.withInternetDateTime]
        return basic.date(from: raw)
    }

    // MARK: - Hardened Bounded CBOR Decoder Entrypoint (Delegates to BoundedCBORDecoder)

    public static func decodeCBOR(_ data: Data) throws -> CanonicalCBOR.Value {
        do {
            return try BoundedCBORDecoder.decode(data, profile: .signedRecord)
        } catch {
            throw VerificationError.invalidCBOR(error.localizedDescription)
        }
    }

    internal static func hexToData(_ hex: String) throws -> Data {
        guard hex.count % 2 == 0 else { throw VerificationError.invalidCBOR("Odd hex length") }
        var out = Data(capacity: hex.count / 2)
        var i = hex.startIndex
        while i < hex.endIndex {
            let next = hex.index(i, offsetBy: 2)
            guard let b = UInt8(hex[i..<next], radix: 16) else {
                throw VerificationError.invalidCBOR("Invalid hex byte")
            }
            out.append(b)
            i = next
        }
        return out
    }
}
