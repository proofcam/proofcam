import Foundation
import CryptoKit

/// Shared strict ProofCam V1 COSE_Sign1 ES256 verifier (H29.2.1).
///
/// Enforces:
/// - Strict CBOR tag 18, 4-element COSE_Sign1 array, empty unprotected map, 64-byte raw ES256 signature.
/// - Protected header strictly `{1: -7 (ES256), 4: <16-byte kid>}` with NO duplicate or unknown headers.
/// - Exact original `protectedBytes` and `payloadBytes` passed into RFC 8152 `Signature1` (never re-encoded).
/// - Valid 65-byte uncompressed P-256 SEC1 public key verified via Apple CryptoKit.
public struct VerifiedCOSESign1: Sendable {
    public let protectedKeyID: Data
    public let payloadBytes: Data
    public let payload: CanonicalCBOR.Value

    internal init(protectedKeyID: Data, payloadBytes: Data, payload: CanonicalCBOR.Value) {
        self.protectedKeyID = protectedKeyID
        self.payloadBytes = payloadBytes
        self.payload = payload
    }
}

public enum COSESign1Error: LocalizedError, Equatable, Sendable {
    case invalidStructure(String)
    case invalidProtectedHeader(String)
    case invalidPublicKey
    case keyIDMismatch
    case invalidSignature

    public var errorDescription: String? {
        switch self {
        case .invalidStructure(let m): return "Invalid COSE_Sign1 structure: \(m)"
        case .invalidProtectedHeader(let m): return "Invalid COSE_Sign1 protected header: \(m)"
        case .invalidPublicKey: return "Invalid P-256 SEC1 public key."
        case .keyIDMismatch: return "COSE_Sign1 protected kid does not match expected key ID."
        case .invalidSignature: return "COSE_Sign1 ES256 signature verification failed."
        }
    }
}

public enum COSESign1Verifier {
    private struct ParsedEnvelope {
        let protectedBytes: Data
        let protectedKeyID: Data
        let payloadBytes: Data
        let rawSignature: Data
    }

    private static func parseEnvelope(_ cose: Data, maxBytes: Int) throws -> ParsedEnvelope {
        let root: CanonicalCBOR.Value
        do {
            root = try BoundedCBORDecoder.decode(cose, profile: .signedRecord, maxBytesOverride: maxBytes)
        } catch {
            throw COSESign1Error.invalidStructure(error.localizedDescription)
        }
        guard case .tag(18, .array(let items)) = root, items.count == 4,
              case .bytes(let protectedBytes) = items[0],
              case .map(let unprotectedPairs) = items[1],
              unprotectedPairs.isEmpty,
              case .bytes(let payloadBytes) = items[2],
              case .bytes(let rawSig) = items[3],
              rawSig.count == 64 else {
            throw COSESign1Error.invalidStructure("Expected COSE_Sign1 tag 18 with empty unprotected map and 64-byte ES256 signature")
        }

        let protectedVal: CanonicalCBOR.Value
        do {
            protectedVal = try BoundedCBORDecoder.decode(protectedBytes, profile: .protectedHeader)
        } catch {
            throw COSESign1Error.invalidProtectedHeader(error.localizedDescription)
        }
        guard case .map(let protPairs) = protectedVal, protPairs.count == 2 else {
            throw COSESign1Error.invalidProtectedHeader("Protected header must be a 2-entry map {1: -7, 4: kid}")
        }

        var hasES256 = false
        var kidData: Data?
        for (k, v) in protPairs {
            switch k {
            case .uint(1):
                // RFC 8949 negative integer: -7 is major 1 with argument 6 (.negInt(6))
                guard case .negInt(6) = v else {
                    throw COSESign1Error.invalidProtectedHeader("Protected alg must be ES256 (-7)")
                }
                hasES256 = true
            case .uint(4):
                guard case .bytes(let b) = v, b.count == 16 else {
                    throw COSESign1Error.invalidProtectedHeader("Protected kid must be exactly 16 bytes")
                }
                kidData = b
            default:
                throw COSESign1Error.invalidProtectedHeader("Unsupported protected header parameter")
            }
        }
        guard hasES256, let kid = kidData else {
            throw COSESign1Error.invalidProtectedHeader("Missing required ES256 alg or 16-byte kid")
        }
        return ParsedEnvelope(
            protectedBytes: protectedBytes,
            protectedKeyID: kid,
            payloadBytes: payloadBytes,
            rawSignature: rawSig
        )
    }

    /// Extract the 16-byte protected `kid` from a structurally validated COSE_Sign1 envelope.
    public static func peekProtectedKeyID(_ cose: Data, maxBytes: Int = CBORDecodingProfile.signedRecord.maxBytes) throws -> Data {
        try parseEnvelope(cose, maxBytes: maxBytes).protectedKeyID
    }

    /// Cryptographically verify a strict ProofCam COSE_Sign1 ES256 envelope using `publicKeySEC1`.
    public static func verifyES256(
        _ cose: Data,
        publicKeySEC1: Data,
        expectedKeyID: Data? = nil,
        maxBytes: Int = CBORDecodingProfile.signedRecord.maxBytes,
        payloadProfile: CBORDecodingProfile = .signedRecord
    ) throws -> VerifiedCOSESign1 {
        guard publicKeySEC1.count == 65, publicKeySEC1.first == 0x04 else {
            throw COSESign1Error.invalidPublicKey
        }
        let parsed = try parseEnvelope(cose, maxBytes: maxBytes)
        if let expectedKeyID, parsed.protectedKeyID != expectedKeyID {
            throw COSESign1Error.keyIDMismatch
        }
        let pubKey: P256.Signing.PublicKey
        do {
            pubKey = try P256.Signing.PublicKey(x963Representation: publicKeySEC1)
        } catch {
            throw COSESign1Error.invalidPublicKey
        }
        let sigStructure = CanonicalCBOR.encode(.array([
            .text("Signature1"),
            .bytes(parsed.protectedBytes),
            .bytes(Data()),
            .bytes(parsed.payloadBytes),
        ]))
        let sig: P256.Signing.ECDSASignature
        do {
            sig = try P256.Signing.ECDSASignature(rawRepresentation: parsed.rawSignature)
        } catch {
            throw COSESign1Error.invalidSignature
        }
        guard pubKey.isValidSignature(sig, for: sigStructure) else {
            throw COSESign1Error.invalidSignature
        }
        let payload: CanonicalCBOR.Value
        do {
            payload = try BoundedCBORDecoder.decode(parsed.payloadBytes, profile: payloadProfile)
        } catch {
            throw COSESign1Error.invalidStructure("Malformed signed payload CBOR: \(error.localizedDescription)")
        }
        return VerifiedCOSESign1(
            protectedKeyID: parsed.protectedKeyID,
            payloadBytes: parsed.payloadBytes,
            payload: payload
        )
    }
}
