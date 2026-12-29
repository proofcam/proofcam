import Foundation
import CryptoKit
import Security

/// ProofCam Protocol v1.1 — Capability-Encrypted Private Evidence Primitives (CryptoKit).
/// Matches Python `protocol/crypto_ref.py` and Web Crypto `verifier/cbor_cose.js` byte-for-byte.
public enum ProofCamCapability {
    public static let capabilitySalt = Data("ProofCam-v1-Capability-Salt".utf8)
    public static let infoLookup = Data("proofcam-lookup-v1".utf8)
    public static let infoEnc = Data("proofcam-enc-v1".utf8)
    public static let aadDomain = "proofcam-private-evidence-v1"

    public struct DerivedKeys {
        public let lookupID: Data       // 16 bytes
        public let encryptionKey: SymmetricKey // 32 bytes (AES-256-GCM)
    }

    public enum CapabilityError: LocalizedError {
        case invalidSecretLength(Int)
        case invalidNonceLength(Int)
        case randomGenerationFailed(OSStatus)

        public var errorDescription: String? {
            switch self {
            case .invalidSecretLength(let n): return "Invalid capability secret length (\(n) bytes; expected 16)."
            case .invalidNonceLength(let n): return "Invalid AES-GCM nonce/ciphertext length (\(n))."
            case .randomGenerationFailed(let status): return "CSPRNG SecRandomCopyBytes failed (OSStatus \(status))."
            }
        }
    }

    /// Generate a fresh 128-bit CSPRNG private receipt capability `S` (throws if OS CSPRNG fails).
    public static func generateSecret() throws -> Data {
        var bytes = [UInt8](repeating: 0, count: 16)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard status == errSecSuccess else {
            throw CapabilityError.randomGenerationFailed(status)
        }
        return Data(bytes)
    }

    /// RFC 5869 HKDF-SHA256 split: 16-byte lookup_id + 32-byte AES-256-GCM key.
    public static func deriveKeys(from secret: Data) throws -> DerivedKeys {
        guard secret.count == 16 else {
            throw CapabilityError.invalidSecretLength(secret.count)
        }
        let ikm = SymmetricKey(data: secret)
        let lookupKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: capabilitySalt,
            info: infoLookup,
            outputByteCount: 16
        )
        let encKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: capabilitySalt,
            info: infoEnc,
            outputByteCount: 32
        )
        let lookupData = lookupKey.withUnsafeBytes { Data($0) }
        return DerivedKeys(lookupID: lookupData, encryptionKey: encKey)
    }

    /// AES-256-GCM encrypt canonical CBOR private evidence with bound AAD.
    public static func encryptPrivateEvidence(
        plaintextCBOR: Data,
        key: SymmetricKey,
        aadCBOR: Data,
        nonce: Data? = nil
    ) throws -> (nonce: Data, ciphertextWithTag: Data) {
        let gcmNonce: AES.GCM.Nonce
        if let n = nonce {
            guard n.count == 12 else { throw CapabilityError.invalidNonceLength(n.count) }
            gcmNonce = try AES.GCM.Nonce(data: n)
        } else {
            gcmNonce = AES.GCM.Nonce()
        }
        let sealed = try AES.GCM.seal(plaintextCBOR, using: key, nonce: gcmNonce, authenticating: aadCBOR)
        var combined = Data(sealed.ciphertext)
        combined.append(sealed.tag)
        return (Data(gcmNonce), combined)
    }

    /// AES-256-GCM decrypt canonical CBOR private evidence with bound AAD.
    public static func decryptPrivateEvidence(
        nonce: Data,
        ciphertextWithTag: Data,
        key: SymmetricKey,
        aadCBOR: Data
    ) throws -> Data {
        guard nonce.count == 12, ciphertextWithTag.count >= 16 else {
            throw CapabilityError.invalidNonceLength(nonce.count)
        }
        let ct = ciphertextWithTag.prefix(ciphertextWithTag.count - 16)
        let tag = ciphertextWithTag.suffix(16)
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: ct, tag: tag)
        return try AES.GCM.open(box, using: key, authenticating: aadCBOR)
    }
}
