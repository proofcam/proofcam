import Foundation
import CryptoKit
import Security

/// ProofCam Passport (`PortableBundleV1`) & Encrypted Mirror Envelope — Native Apple CryptoKit Engine (H29.1.1).
/// Byte-for-byte compatible with Python `protocol/portable_bundle_v1.py` and WebCrypto `verifier/portable_bundle.js`.
public enum ProofCamPassportV1 {
    public static let portableEnvelopeType = "proofcam.portable_bundle.v1"
    public static let mirrorEnvelopeType = "proofcam.encrypted_mirror_bundle.v1"
    public static let portablePayloadType = "proofcam.portable_payload.v1"
    public static let transparencyAttachmentType = "proofcam.transparency_attachment.v1"

    public static let infoPortableKey = Data("proofcam-portable-bundle-v1".utf8)
    public static let infoMirrorKey = Data("proofcam-mirror-bundle-v1".utf8)
    public static let infoMirrorLookup = Data("proofcam-mirror-lookup-v1".utf8)

    public static let maxOuterJSONBytes = 512 * 1024
    public static let maxDecodedPayloadBytes = 256 * 1024
    public static let maxReceiptCOSEBytes = 16 * 1024
    public static let maxAcceptanceCOSEBytes = 8 * 1024
    public static let maxBindingCOSEBytes = 16 * 1024
    public static let maxCheckpointCOSEBytes = 8 * 1024
    public static let maxTransparencyAttachments = 4
    public static let maxAuditPathSiblings = 64
    public static let maxWitnessCosigs = 16
    public static let maxWitnessCosigBytes = 4 * 1024
    public static let maxOTSProofBytes = 64 * 1024
    /// Cross-language portable V1 leaf index maximum (`2^53 - 1`, JS `Number.MAX_SAFE_INTEGER`).
    public static let maxPortableLeafIndex: UInt64 = 9_007_199_254_740_991

    private static let maxCiphertextBytes = maxDecodedPayloadBytes + 16
    private static let maxCiphertextB64URLLength = (maxCiphertextBytes * 4 + 2) / 3
    private static let minCiphertextB64URLLength = (17 * 4 + 2) / 3 // 23 chars for 17 bytes

    public static let paddingBuckets: [Int] = [
        8 * 1024,
        16 * 1024,
        32 * 1024,
        64 * 1024,
        128 * 1024,
        256 * 1024,
    ]

    public enum Purpose: String, Sendable {
        case portable
        case mirror

        public var envelopeType: String {
            switch self {
            case .portable: return ProofCamPassportV1.portableEnvelopeType
            case .mirror: return ProofCamPassportV1.mirrorEnvelopeType
            }
        }
    }

    public struct DerivedPassportKeys: Sendable {
        public let lookupID: Data           // 16 bytes
        public let evidenceKey: SymmetricKey // 32 bytes
        public let portableKey: SymmetricKey // 32 bytes
        public let mirrorKey: SymmetricKey   // 32 bytes
        public let mirrorLookupID: Data      // 32 bytes
    }

    public struct TransparencyAttachment: Equatable, Sendable {
        public let checkpointCOSE: Data
        public let leafIndex: UInt64
        public let auditPath: [Data]
        public let witnessCosignatures: [Data]
        public let otsProof: Data

        public init(
            checkpointCOSE: Data,
            leafIndex: UInt64,
            auditPath: [Data] = [],
            witnessCosignatures: [Data] = [],
            otsProof: Data = Data()
        ) {
            self.checkpointCOSE = checkpointCOSE
            self.leafIndex = leafIndex
            self.auditPath = auditPath
            self.witnessCosignatures = witnessCosignatures
            self.otsProof = otsProof
        }
    }

    public struct Envelope: Codable, Equatable, Sendable {
        public let type: String
        public let v: Int
        public let purpose: String
        public let alg: String
        public let kdf: String
        public let object_id_hex: String
        public let nonce_b64url: String
        public let ciphertext_b64url: String

        public init(
            type: String,
            v: Int,
            purpose: String,
            alg: String,
            kdf: String,
            object_id_hex: String,
            nonce_b64url: String,
            ciphertext_b64url: String
        ) {
            self.type = type
            self.v = v
            self.purpose = purpose
            self.alg = alg
            self.kdf = kdf
            self.object_id_hex = object_id_hex
            self.nonce_b64url = nonce_b64url
            self.ciphertext_b64url = ciphertext_b64url
        }
    }

    /// Decrypted & structurally validated Passport payload.
    ///
    /// **Authentication boundary:** Successful `decode()` / `decodeJSON()` proves AEAD decryption
    /// under capability secret `S` and structural schema validity ONLY. It does NOT independently
    /// verify COSE_Sign1 signatures, creator attribution, transparency checkpoint inclusion, or
    /// witness cosignatures. Callers MUST pass this payload through `ProofCamPassportVerifier.verify(...)`
    /// before displaying authenticated creator attribution or transparency status in UI.
    public struct DecodedPayload: Equatable, Sendable {
        public let purpose: Purpose
        public let lookupID: Data
        public let coreID: Data
        public let receiptCOSE: Data
        public let acceptanceCOSE: Data
        public let creatorBindingCOSE: Data
        public let transparencyAttachments: [TransparencyAttachment]
        public let paddedPayloadBytes: Int
    }

    public enum PassportError: LocalizedError, Equatable {
        case invalidSecretLength(Int)
        case invalidFieldSize(String)
        case invalidOuterJSON(String)
        case purposeMismatch(expected: String, actual: String)
        case objectIDMismatch
        case decryptionFailed
        case malformedCBOR(String)
        case randomGenerationFailed(OSStatus)

        public var errorDescription: String? {
            switch self {
            case .invalidSecretLength(let n): return "Capability secret S must be 16 bytes (got \(n))."
            case .invalidFieldSize(let m): return "Portable bundle size limit violated: \(m)"
            case .invalidOuterJSON(let m): return "Invalid portable bundle outer JSON: \(m)"
            case .purposeMismatch(let e, let a): return "Envelope purpose mismatch: expected \(e), got \(a)"
            case .objectIDMismatch: return "Portable bundle object_id_hex does not match capability secret S."
            case .decryptionFailed: return "Portable bundle AEAD decryption failed (wrong capability or tampered envelope)."
            case .malformedCBOR(let m): return "Malformed portable payload CBOR: \(m)"
            case .randomGenerationFailed(let s): return "SecRandomCopyBytes failed (OSStatus \(s))."
            }
        }
    }

    /// Derive domain-separated portable & mirror keys independently from 16-byte capability `S`.
    public static func deriveKeys(from secret: Data) throws -> DerivedPassportKeys {
        guard secret.count == 16 else { throw PassportError.invalidSecretLength(secret.count) }
        let base = try ProofCamCapability.deriveKeys(from: secret)
        let ikm = SymmetricKey(data: secret)
        let portableKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: ProofCamCapability.capabilitySalt,
            info: infoPortableKey,
            outputByteCount: 32
        )
        let mirrorKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: ProofCamCapability.capabilitySalt,
            info: infoMirrorKey,
            outputByteCount: 32
        )
        let mirrorLookupKey = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: ProofCamCapability.capabilitySalt,
            info: infoMirrorLookup,
            outputByteCount: 32
        )
        let mirrorLookupID = mirrorLookupKey.withUnsafeBytes { Data($0) }
        return DerivedPassportKeys(
            lookupID: base.lookupID,
            evidenceKey: base.encryptionKey,
            portableKey: portableKey,
            mirrorKey: mirrorKey,
            mirrorLookupID: mirrorLookupID
        )
    }

    public static func computeCoreID(receiptCOSE: Data, acceptanceCOSE: Data, creatorBindingCOSE: Data) -> Data {
        let cbor = CanonicalCBOR.encode(.array([
            .text("proofcam-portable-core-v1"),
            .bytes(receiptCOSE),
            .bytes(acceptanceCOSE),
            .bytes(creatorBindingCOSE),
        ]))
        return Data(SHA256.hash(data: cbor))
    }

    public static func buildEnvelopeAAD(purpose: Purpose, objectID: Data) throws -> Data {
        switch purpose {
        case .portable:
            guard objectID.count == 16 else { throw PassportError.invalidFieldSize("portable object_id must be 16 bytes") }
        case .mirror:
            guard objectID.count == 32 else { throw PassportError.invalidFieldSize("mirror object_id must be 32 bytes") }
        }
        return CanonicalCBOR.encode(.array([
            .text("proofcam-envelope-v1"),
            .uint(1),
            .text(purpose.rawValue),
            .bytes(objectID),
            .text("A256GCM"),
        ]))
    }

    /// Encrypt signed ProofCam evidence into a canonical ProofCam Passport (`.proofcam.json`) or Mirror envelope.
    /// Always generates fresh CSPRNG AES-256-GCM nonces and coarse random padding bytes.
    public static func encode(
        secret: Data,
        receiptCOSE: Data,
        acceptanceCOSE: Data,
        creatorBindingCOSE: Data,
        transparencyAttachments: [TransparencyAttachment] = [],
        purpose: Purpose = .portable
    ) throws -> Envelope {
        try encodeInternal(
            secret: secret,
            receiptCOSE: receiptCOSE,
            acceptanceCOSE: acceptanceCOSE,
            creatorBindingCOSE: creatorBindingCOSE,
            transparencyAttachments: transparencyAttachments,
            purpose: purpose,
            nonce: nil,
            deterministicPaddingByte: nil
        )
    }

    /// Internal fixture-only encoder exposed via `@testable import ProofCamCore` for deterministic golden-vector parity tests.
    internal static func encodeDeterministicForTesting(
        secret: Data,
        receiptCOSE: Data,
        acceptanceCOSE: Data,
        creatorBindingCOSE: Data,
        transparencyAttachments: [TransparencyAttachment] = [],
        purpose: Purpose = .portable,
        nonce: Data?,
        deterministicPaddingByte: UInt8?
    ) throws -> Envelope {
        try encodeInternal(
            secret: secret,
            receiptCOSE: receiptCOSE,
            acceptanceCOSE: acceptanceCOSE,
            creatorBindingCOSE: creatorBindingCOSE,
            transparencyAttachments: transparencyAttachments,
            purpose: purpose,
            nonce: nonce,
            deterministicPaddingByte: deterministicPaddingByte
        )
    }

    private static func encodeInternal(
        secret: Data,
        receiptCOSE: Data,
        acceptanceCOSE: Data,
        creatorBindingCOSE: Data,
        transparencyAttachments: [TransparencyAttachment],
        purpose: Purpose,
        nonce: Data?,
        deterministicPaddingByte: UInt8?
    ) throws -> Envelope {
        guard !receiptCOSE.isEmpty && receiptCOSE.count <= maxReceiptCOSEBytes else {
            throw PassportError.invalidFieldSize("receiptCOSE")
        }
        guard !acceptanceCOSE.isEmpty && acceptanceCOSE.count <= maxAcceptanceCOSEBytes else {
            throw PassportError.invalidFieldSize("acceptanceCOSE")
        }
        guard !creatorBindingCOSE.isEmpty && creatorBindingCOSE.count <= maxBindingCOSEBytes else {
            throw PassportError.invalidFieldSize("creatorBindingCOSE")
        }
        guard transparencyAttachments.count <= maxTransparencyAttachments else {
            throw PassportError.invalidFieldSize("transparencyAttachments")
        }

        var cborAtts: [CanonicalCBOR.Value] = []
        for att in transparencyAttachments {
            guard !att.checkpointCOSE.isEmpty && att.checkpointCOSE.count <= maxCheckpointCOSEBytes else {
                throw PassportError.invalidFieldSize("checkpointCOSE")
            }
            guard att.leafIndex <= maxPortableLeafIndex else {
                throw PassportError.invalidFieldSize("leafIndex")
            }
            guard att.auditPath.count <= maxAuditPathSiblings else {
                throw PassportError.invalidFieldSize("auditPath")
            }
            for s in att.auditPath {
                guard s.count == 32 else { throw PassportError.invalidFieldSize("auditPath sibling") }
            }
            guard att.witnessCosignatures.count <= maxWitnessCosigs else {
                throw PassportError.invalidFieldSize("witnessCosignatures")
            }
            for c in att.witnessCosignatures {
                guard !c.isEmpty && c.count <= maxWitnessCosigBytes else {
                    throw PassportError.invalidFieldSize("witnessCosignature")
                }
            }
            guard att.otsProof.count <= maxOTSProofBytes else {
                throw PassportError.invalidFieldSize("otsProof")
            }
            cborAtts.append(.array([
                .text(transparencyAttachmentType),
                .uint(1),
                .bytes(att.checkpointCOSE),
                .uint(att.leafIndex),
                .array(att.auditPath.map { .bytes($0) }),
                .array(att.witnessCosignatures.map { .bytes($0) }),
                .bytes(att.otsProof),
            ]))
        }

        let keys = try deriveKeys(from: secret)
        let objectID = (purpose == .portable) ? keys.lookupID : keys.mirrorLookupID
        let encKey = (purpose == .portable) ? keys.portableKey : keys.mirrorKey

        let innerCBOR = try buildPaddedInnerPayload(
            lookupID: keys.lookupID,
            receiptCOSE: receiptCOSE,
            acceptanceCOSE: acceptanceCOSE,
            creatorBindingCOSE: creatorBindingCOSE,
            cborAttachments: cborAtts,
            deterministicPaddingByte: deterministicPaddingByte
        )

        let aad = try buildEnvelopeAAD(purpose: purpose, objectID: objectID)
        let sealed = try ProofCamCapability.encryptPrivateEvidence(
            plaintextCBOR: innerCBOR,
            key: encKey,
            aadCBOR: aad,
            nonce: nonce
        )

        let env = Envelope(
            type: purpose.envelopeType,
            v: 1,
            purpose: purpose.rawValue,
            alg: "A256GCM",
            kdf: "HKDF-SHA256",
            object_id_hex: hexLower(objectID),
            nonce_b64url: base64URLEncode(sealed.nonce),
            ciphertext_b64url: base64URLEncode(sealed.ciphertextWithTag)
        )
        let encodedJSON = try JSONEncoder().encode(env)
        guard encodedJSON.count <= maxOuterJSONBytes else {
            throw PassportError.invalidFieldSize("outer JSON > 512 KiB")
        }
        return env
    }

    /// Strictly validate and decrypt a ProofCam Passport JSON blob using capability secret `S`.
    public static func decodeJSON(
        _ jsonData: Data,
        secret: Data,
        expectedPurpose: Purpose = .portable
    ) throws -> DecodedPayload {
        guard jsonData.count <= maxOuterJSONBytes else {
            throw PassportError.invalidFieldSize("outer JSON > 512 KiB")
        }
        guard let rawText = String(data: jsonData, encoding: .utf8) else {
            throw PassportError.invalidOuterJSON("invalid UTF-8")
        }
        if rawText.contains("\\") {
            throw PassportError.invalidOuterJSON("escaped characters are forbidden in outer JSON")
        }
        try validateNoDuplicateOuterKeys(rawText)

        guard let obj = try JSONSerialization.jsonObject(with: jsonData, options: []) as? [String: Any] else {
            throw PassportError.invalidOuterJSON("root must be JSON object")
        }
        let allowedKeys: Set<String> = [
            "type", "v", "purpose", "alg", "kdf", "object_id_hex", "nonce_b64url", "ciphertext_b64url"
        ]
        guard Set(obj.keys) == allowedKeys else {
            throw PassportError.invalidOuterJSON("missing or unexpected outer keys")
        }
        guard let env = try? JSONDecoder().decode(Envelope.self, from: jsonData) else {
            throw PassportError.invalidOuterJSON("invalid field types")
        }
        return try decode(envelope: env, secret: secret, expectedPurpose: expectedPurpose)
    }

    /// Strictly validate and decrypt a parsed `Envelope` using capability secret `S`.
    public static func decode(
        envelope: Envelope,
        secret: Data,
        expectedPurpose: Purpose = .portable
    ) throws -> DecodedPayload {
        // Early field-level size bounds BEFORE any decoding or allocation
        guard envelope.nonce_b64url.utf8.count == 16,
              envelope.ciphertext_b64url.utf8.count >= minCiphertextB64URLLength,
              envelope.ciphertext_b64url.utf8.count <= maxCiphertextB64URLLength else {
            throw PassportError.invalidOuterJSON("encoded field exceeds permitted bounds")
        }
        guard envelope.purpose == expectedPurpose.rawValue else {
            throw PassportError.purposeMismatch(expected: expectedPurpose.rawValue, actual: envelope.purpose)
        }
        guard envelope.type == expectedPurpose.envelopeType else {
            throw PassportError.invalidOuterJSON("invalid envelope type")
        }
        guard envelope.v == 1 else {
            throw PassportError.invalidOuterJSON("unsupported version \(envelope.v)")
        }
        guard envelope.alg == "A256GCM", envelope.kdf == "HKDF-SHA256" else {
            throw PassportError.invalidOuterJSON("unsupported cipher or KDF")
        }

        let expectedHexLen = (expectedPurpose == .portable) ? 32 : 64
        guard isLowercaseHex(envelope.object_id_hex, expectedLength: expectedHexLen) else {
            throw PassportError.invalidOuterJSON("invalid object_id_hex")
        }

        let keys = try deriveKeys(from: secret)
        let expectedObjID = (expectedPurpose == .portable) ? keys.lookupID : keys.mirrorLookupID
        let encKey = (expectedPurpose == .portable) ? keys.portableKey : keys.mirrorKey
        guard envelope.object_id_hex == hexLower(expectedObjID) else {
            throw PassportError.objectIDMismatch
        }

        guard let nonce = base64URLDecodeStrict(envelope.nonce_b64url), nonce.count == 12 else {
            throw PassportError.invalidOuterJSON("non-canonical or invalid nonce_b64url")
        }
        guard let ct = base64URLDecodeStrict(envelope.ciphertext_b64url),
              ct.count >= 17,
              ct.count - 16 <= maxDecodedPayloadBytes else {
            throw PassportError.invalidOuterJSON("non-canonical or invalid ciphertext_b64url")
        }

        let aad = try buildEnvelopeAAD(purpose: expectedPurpose, objectID: expectedObjID)
        let plaintext: Data
        do {
            plaintext = try ProofCamCapability.decryptPrivateEvidence(
                nonce: nonce,
                ciphertextWithTag: ct,
                key: encKey,
                aadCBOR: aad
            )
        } catch {
            throw PassportError.decryptionFailed
        }
        guard plaintext.count <= maxDecodedPayloadBytes else {
            throw PassportError.invalidFieldSize("decrypted payload > 256 KiB")
        }

        let root = try CBORPassportReader.decode(plaintext, maxBytes: maxDecodedPayloadBytes)
        guard case .array(let tuple) = root, tuple.count == 8 else {
            throw PassportError.malformedCBOR("expected 8-element payload array")
        }
        guard case .text(let hdr) = tuple[0], hdr == portablePayloadType,
              case .uint(let ver) = tuple[1], ver == 1,
              case .bytes(let innerLookupID) = tuple[2], innerLookupID == keys.lookupID,
              case .bytes(let receiptCOSE) = tuple[3], !receiptCOSE.isEmpty && receiptCOSE.count <= maxReceiptCOSEBytes,
              case .bytes(let acceptanceCOSE) = tuple[4], !acceptanceCOSE.isEmpty && acceptanceCOSE.count <= maxAcceptanceCOSEBytes,
              case .bytes(let bindingCOSE) = tuple[5], !bindingCOSE.isEmpty && bindingCOSE.count <= maxBindingCOSEBytes,
              case .array(let rawAtts) = tuple[6], rawAtts.count <= maxTransparencyAttachments,
              case .bytes(_) = tuple[7] else {
            throw PassportError.malformedCBOR("invalid inner payload fields")
        }

        var attachments: [TransparencyAttachment] = []
        for item in rawAtts {
            guard case .array(let a) = item, a.count == 7,
                  case .text(let aHdr) = a[0], aHdr == transparencyAttachmentType,
                  case .uint(let aVer) = a[1], aVer == 1,
                  case .bytes(let cpCOSE) = a[2], !cpCOSE.isEmpty && cpCOSE.count <= maxCheckpointCOSEBytes,
                  case .uint(let leafIdx) = a[3], leafIdx <= maxPortableLeafIndex,
                  case .array(let rawSibs) = a[4], rawSibs.count <= maxAuditPathSiblings,
                  case .array(let rawCosigs) = a[5], rawCosigs.count <= maxWitnessCosigs,
                  case .bytes(let otsProof) = a[6], otsProof.count <= maxOTSProofBytes else {
                throw PassportError.malformedCBOR("invalid transparency attachment")
            }
            var sibs: [Data] = []
            for s in rawSibs {
                guard case .bytes(let sb) = s, sb.count == 32 else {
                    throw PassportError.malformedCBOR("invalid audit path sibling")
                }
                sibs.append(sb)
            }
            var cosigs: [Data] = []
            for c in rawCosigs {
                guard case .bytes(let cb) = c, !cb.isEmpty && cb.count <= maxWitnessCosigBytes else {
                    throw PassportError.malformedCBOR("invalid witness cosignature")
                }
                cosigs.append(cb)
            }
            attachments.append(TransparencyAttachment(
                checkpointCOSE: cpCOSE,
                leafIndex: leafIdx,
                auditPath: sibs,
                witnessCosignatures: cosigs,
                otsProof: otsProof
            ))
        }

        return DecodedPayload(
            purpose: expectedPurpose,
            lookupID: innerLookupID,
            coreID: computeCoreID(receiptCOSE: receiptCOSE, acceptanceCOSE: acceptanceCOSE, creatorBindingCOSE: bindingCOSE),
            receiptCOSE: receiptCOSE,
            acceptanceCOSE: acceptanceCOSE,
            creatorBindingCOSE: bindingCOSE,
            transparencyAttachments: attachments,
            paddedPayloadBytes: plaintext.count
        )
    }

    // MARK: - Internal Helpers

    private static func solveCanonicalPaddingLength(neededTotal: Int) -> Int? {
        guard neededTotal >= 1 else { return nil }
        let ranges: [(Int, Int, Int)] = [
            (1, 0, 23),
            (2, 24, 255),
            (3, 256, 65_535),
            (5, 65_536, Int(UInt32.max)),
        ]
        for (hdrBytes, minLen, maxLen) in ranges {
            let candidate = neededTotal - hdrBytes
            if candidate >= minLen && candidate <= maxLen {
                return candidate
            }
        }
        return nil
    }

    private static func buildPaddedInnerPayload(
        lookupID: Data,
        receiptCOSE: Data,
        acceptanceCOSE: Data,
        creatorBindingCOSE: Data,
        cborAttachments: [CanonicalCBOR.Value],
        deterministicPaddingByte: UInt8?
    ) throws -> Data {
        let baseEncoded = CanonicalCBOR.encode(.array([
            .text(portablePayloadType),
            .uint(1),
            .bytes(lookupID),
            .bytes(receiptCOSE),
            .bytes(acceptanceCOSE),
            .bytes(creatorBindingCOSE),
            .array(cborAttachments),
            .bytes(Data()),
        ]))
        // Empty CBOR byte string occupies 1 byte (0x40).
        let prefixLen = baseEncoded.count - 1
        var solvedTarget: (bucket: Int, padLen: Int)? = nil
        for bucket in paddingBuckets {
            if let padLen = solveCanonicalPaddingLength(neededTotal: bucket - prefixLen) {
                solvedTarget = (bucket, padLen)
                break
            }
        }
        guard let (targetBucket, padLen) = solvedTarget else {
            throw PassportError.invalidFieldSize("inner payload > 256 KiB bucket limit")
        }

        let pad: Data
        if let b = deterministicPaddingByte {
            pad = Data(repeating: b, count: padLen)
        } else if padLen == 0 {
            pad = Data()
        } else {
            var buf = [UInt8](repeating: 0, count: padLen)
            let st = SecRandomCopyBytes(kSecRandomDefault, buf.count, &buf)
            guard st == errSecSuccess else { throw PassportError.randomGenerationFailed(st) }
            pad = Data(buf)
        }

        let encoded = CanonicalCBOR.encode(.array([
            .text(portablePayloadType),
            .uint(1),
            .bytes(lookupID),
            .bytes(receiptCOSE),
            .bytes(acceptanceCOSE),
            .bytes(creatorBindingCOSE),
            .array(cborAttachments),
            .bytes(pad),
        ]))
        guard encoded.count == targetBucket else {
            throw PassportError.invalidFieldSize("Unable to satisfy exact Passport padding bucket")
        }
        return encoded
    }

    private static func validateNoDuplicateOuterKeys(_ rawText: String) throws {
        let pattern = #""([^"]+)"\s*:"#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return }
        let ns = rawText as NSString
        let matches = regex.matches(in: rawText, range: NSRange(location: 0, length: ns.length))
        var seen = Set<String>()
        for m in matches {
            let key = ns.substring(with: m.range(at: 1))
            if seen.contains(key) {
                throw PassportError.invalidOuterJSON("duplicate key '\(key)'")
            }
            seen.insert(key)
        }
    }

    private static func isLowercaseHex(_ str: String, expectedLength: Int) -> Bool {
        let utf8 = Array(str.utf8)
        guard utf8.count == expectedLength else { return false }
        for b in utf8 {
            let isDigit = (b >= 0x30 && b <= 0x39)
            let isLowerAF = (b >= 0x61 && b <= 0x66)
            if !isDigit && !isLowerAF { return false }
        }
        return true
    }

    private static func hexLower(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    public static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Strict canonical unpadded ASCII Base64URL decoder (rejects `+`, `/`, `=`, whitespace, non-ASCII, and non-zero trailing pad bits).
    public static func base64URLDecodeStrict(_ str: String) -> Data? {
        let utf8 = Array(str.utf8)
        guard !utf8.isEmpty, utf8.count % 4 != 1 else { return nil }
        for b in utf8 {
            let ok = (b >= 0x41 && b <= 0x5A) // A-Z
                || (b >= 0x61 && b <= 0x7A)   // a-z
                || (b >= 0x30 && b <= 0x39)   // 0-9
                || b == 0x2D                  // -
                || b == 0x5F                  // _
            if !ok { return nil }
        }
        var s = str.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let rem = s.count % 4
        if rem > 0 { s += String(repeating: "=", count: 4 - rem) }
        guard let decoded = Data(base64Encoded: s) else { return nil }
        guard base64URLEncode(decoded) == str else { return nil }
        return decoded
    }

    /// Strict overflow-safe bounded canonical CBOR decoder wrapper for the 256 KiB Passport payload profile.
    /// Delegates to shared `BoundedCBORDecoder` (H29.2.0).
    internal enum CBORPassportReader {
        static func decode(_ data: Data, maxBytes: Int) throws -> CanonicalCBOR.Value {
            do {
                return try BoundedCBORDecoder.decode(data, profile: .passportPayload, maxBytesOverride: maxBytes)
            } catch {
                throw PassportError.malformedCBOR(error.localizedDescription)
            }
        }
    }
}
