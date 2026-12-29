import Foundation
import CryptoKit
import Security

/// Hardware-backed iOS Secure Enclave Signer (P-256 / ES256) with persistent Keychain storage.
/// Software fallback is strictly gated behind explicit development/simulator opt-in so production
/// device builds never silently downgrade from Secure Enclave hardware keys.
public final class SecureEnclaveDeviceSigner: ProofCamDeviceSigner, @unchecked Sendable {
    public enum SignerError: LocalizedError {
        case secureEnclaveUnavailable
        case keychainReadFailed(OSStatus)
        case keychainWriteFailed(OSStatus)
        case missingSigningKey

        public var errorDescription: String? {
            switch self {
            case .secureEnclaveUnavailable:
                return "Hardware Secure Enclave is unavailable on this device and software fallback is disabled."
            case .keychainReadFailed(let status):
                return "Failed to read ProofCam device key from Keychain (OSStatus \(status))."
            case .keychainWriteFailed(let status):
                return "Failed to persist ProofCam device key in Keychain (OSStatus \(status))."
            case .missingSigningKey:
                return "No signing key loaded."
            }
        }
    }

    public let deviceKeyID: Data
    public let publicKeySEC1Uncompressed: Data
    public let isHardwareBacked: Bool

    private let hardwareKey: SecureEnclave.P256.Signing.PrivateKey?
    private let softwareKey: P256.Signing.PrivateKey?

    public init(
        keyTag: String = "app.proofcam.device.signing.v1",
        allowSoftwareFallback: Bool = false
    ) throws {
        if SecureEnclave.isAvailable {
            let key = try Self.loadOrCreateHardwareKey(tag: keyTag)
            self.hardwareKey = key
            self.softwareKey = nil
            self.isHardwareBacked = true
            let sec1 = key.publicKey.x963Representation
            self.publicKeySEC1Uncompressed = sec1
            self.deviceKeyID = Data(SHA256.hash(data: sec1).prefix(16))
        } else {
            #if !targetEnvironment(simulator)
            guard allowSoftwareFallback else {
                throw SignerError.secureEnclaveUnavailable
            }
            #endif
            let key = try Self.loadOrCreateSoftwareKey(tag: keyTag + ".sim")
            self.hardwareKey = nil
            self.softwareKey = key
            self.isHardwareBacked = false
            let sec1 = key.publicKey.x963Representation
            self.publicKeySEC1Uncompressed = sec1
            self.deviceKeyID = Data(SHA256.hash(data: sec1).prefix(16))
        }
    }

    public func signES256Raw(signingInput: Data) throws -> Data {
        if let hw = hardwareKey {
            return try hw.signature(for: signingInput).rawRepresentation
        }
        guard let sw = softwareKey else { throw SignerError.missingSigningKey }
        return try sw.signature(for: signingInput).rawRepresentation
    }

    /// Removes ONLY the signing key stored under the given Keychain service tag (for explicit
    /// single-account removal without ever touching any other account slot's hardware key).
    /// Treats `errSecSuccess` and `errSecItemNotFound` as completed deletion; throws on any other OSStatus.
    public static func deleteKey(tag: String) throws {
        let hwQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: tag,
            kSecAttrAccount as String: "se_data_rep",
        ]
        let hwStatus = SecItemDelete(hwQuery as CFDictionary)
        guard hwStatus == errSecSuccess || hwStatus == errSecItemNotFound else {
            throw SignerError.keychainWriteFailed(hwStatus)
        }
        let swQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: tag + ".sim",
            kSecAttrAccount as String: "sw_raw_rep",
        ]
        let swStatus = SecItemDelete(swQuery as CFDictionary)
        guard swStatus == errSecSuccess || swStatus == errSecItemNotFound else {
            throw SignerError.keychainWriteFailed(swStatus)
        }
    }

    private static func readKeychainData(service: String, account: String) throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let data = item as? Data else {
            throw SignerError.keychainReadFailed(status)
        }
        return data
    }

    private static func storeKeychainData(_ data: Data, service: String, account: String) throws {
        let add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let status = SecItemAdd(add as CFDictionary, nil)
        if status == errSecDuplicateItem {
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
            ]
            let updateStatus = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
            guard updateStatus == errSecSuccess else {
                throw SignerError.keychainWriteFailed(updateStatus)
            }
            return
        }
        guard status == errSecSuccess else {
            throw SignerError.keychainWriteFailed(status)
        }
    }

    private static func loadOrCreateHardwareKey(tag: String) throws -> SecureEnclave.P256.Signing.PrivateKey {
        if let data = try readKeychainData(service: tag, account: "se_data_rep") {
            return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data)
        }
        let key = try SecureEnclave.P256.Signing.PrivateKey()
        try storeKeychainData(key.dataRepresentation, service: tag, account: "se_data_rep")
        return key
    }

    private static func loadOrCreateSoftwareKey(tag: String) throws -> P256.Signing.PrivateKey {
        if let data = try readKeychainData(service: tag, account: "sw_raw_rep") {
            return try P256.Signing.PrivateKey(rawRepresentation: data)
        }
        let key = P256.Signing.PrivateKey()
        try storeKeychainData(key.rawRepresentation, service: tag, account: "sw_raw_rep")
        return key
    }
}
