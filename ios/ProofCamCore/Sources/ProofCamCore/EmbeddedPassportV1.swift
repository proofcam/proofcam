import Foundation
import CryptoKit

/// ProofCam Embedded Passport Engine (`EmbeddedPassportV1` — "ProofCam Inside", Milestone H39.3).
///
/// 100% byte-for-byte compatible with Python `protocol/embedded_passport_v1.py` and
/// WebCrypto `verifier/embedded_passport.js`:
/// - JPEG APP11 (`0xFF 0xEB`) contiguous chunk group immediately before first SOS (`0xFF 0xDA`)
/// - MP4 trailing top-level `uuid` box (UUIDv5 `833336d5-f6dc-5d2b-a2c8-85f41572f724`) at exact EOF
/// - Strict canonical `PortableBundleV1` JSON validation (duplicate-key rejection, 8-key allowlist)
/// - Explicit separate resource limits enforced BEFORE allocation and AFTER extraction
public enum EmbeddedPassportV1 {
    public static let magicBytes = Data("PROOFCAM_PASSPORT_V1".utf8) + Data([0x00]) // 21 bytes
    public static let framingVersionV1: UInt8 = 0x01
    public static let commonHeaderBytes = 65

    public static let jpegChunkDataBytes = 60 * 1024 // 61,440
    public static let maxEmbeddedPassportBytes = 384 * 1024 // 393,216
    public static let maxJpegChunks = 7
    public static let maxJpegFramingOverheadBytes = maxJpegChunks * (2 + 2 + commonHeaderBytes) // 483
    public static let mp4FramingOverheadBytes = 4 + 4 + 16 + commonHeaderBytes // 89

    public static let maxRegisteredPhotoBytes = 25 * 1024 * 1024 // 25 MiB
    public static let maxRegisteredVideoBytes = 128 * 1024 * 1024 // 128 MiB
    public static let maxEmbeddedPhotoFileBytes =
        maxRegisteredPhotoBytes + maxEmbeddedPassportBytes + maxJpegFramingOverheadBytes
    public static let maxEmbeddedVideoFileBytes =
        maxRegisteredVideoBytes + maxEmbeddedPassportBytes + mp4FramingOverheadBytes

    // Shared defensive parser complexity caps (Astra Round 84 P0)
    public static let maxMp4ContainerDepth = 12
    public static let maxMp4TotalBoxes = 16_384
    public static let maxMp4TopLevelBoxes = 4_096
    public static let maxJpegMarkers = 4_096
    private static let maxCiphertextB64URLLength = ((ProofCamPassportV1.maxDecodedPayloadBytes + 16) * 4 + 2) / 3

    /// UUIDv5(NAMESPACE_URL, "https://proofcam.me/spec/embedded-passport/v1")
    /// 833336d5-f6dc-5d2b-a2c8-85f41572f724
    public static let mp4UUIDBytes = Data([
        0x83, 0x33, 0x36, 0xD5, 0xF6, 0xDC, 0x5D, 0x2B,
        0xA2, 0xC8, 0x85, 0xF4, 0x15, 0x72, 0xF7, 0x24,
    ])

    private static let canonicalOuterKeys = [
        "alg",
        "ciphertext_b64url",
        "kdf",
        "nonce_b64url",
        "object_id_hex",
        "purpose",
        "type",
        "v",
    ]
    private static let allowedOuterKeySet = Set(canonicalOuterKeys)

    public enum MediaKind: String, Sendable, Equatable {
        case photo
        case video
    }

    public enum EmbeddedPassportError: Error, LocalizedError, Equatable, Sendable {
        case malformedEmbeddedPassport(String)
        case unsupportedProofVersion(String)
        case unsupportedContainerProfile(String)
        case resourceLimitExceeded(String)
        case truncatedEmbeddedProof(String)

        public var code: String {
            switch self {
            case .malformedEmbeddedPassport: return "malformed_embedded_passport"
            case .unsupportedProofVersion: return "unsupported_proof_version"
            case .unsupportedContainerProfile: return "unsupported_container_profile"
            case .resourceLimitExceeded: return "resource_limit_exceeded"
            case .truncatedEmbeddedProof: return "truncated_embedded_proof"
            }
        }

        public var errorDescription: String? {
            switch self {
            case .malformedEmbeddedPassport(let m),
                 .unsupportedProofVersion(let m),
                 .unsupportedContainerProfile(let m),
                 .resourceLimitExceeded(let m),
                 .truncatedEmbeddedProof(let m):
                return m
            }
        }
    }

    public struct ExtractionResult: Sendable, Equatable {
        public let mediaKind: MediaKind
        public let hasEmbeddedPassport: Bool
        public let registeredMediaBytes: Data
        public let passportJSONBytes: Data?
        public let passportSHA256Hex: String?
        public let chunkCount: Int
    }

    // MARK: - Helpers

    private static func readUInt16BE(_ data: Data, at off: Int) -> Int {
        (Int(data[data.startIndex + off]) << 8) | Int(data[data.startIndex + off + 1])
    }

    private static func readUInt32BE(_ data: Data, at off: Int) -> UInt32 {
        let base = data.startIndex + off
        return (UInt32(data[base]) << 24)
            | (UInt32(data[base + 1]) << 16)
            | (UInt32(data[base + 2]) << 8)
            | UInt32(data[base + 3])
    }

    private static func readUInt64BE(_ data: Data, at off: Int) -> UInt64 {
        let hi = UInt64(readUInt32BE(data, at: off))
        let lo = UInt64(readUInt32BE(data, at: off + 4))
        return (hi << 32) | lo
    }

    private static func appendUInt16BE(_ out: inout Data, _ val: UInt16) {
        out.append(UInt8((val >> 8) & 0xFF))
        out.append(UInt8(val & 0xFF))
    }

    private static func appendUInt32BE(_ out: inout Data, _ val: UInt32) {
        out.append(UInt8((val >> 24) & 0xFF))
        out.append(UInt8((val >> 16) & 0xFF))
        out.append(UInt8((val >> 8) & 0xFF))
        out.append(UInt8(val & 0xFF))
    }

    private static func hexLower(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    private static func isHex32(_ s: String) -> Bool {
        guard s.utf8.count == 32 else { return false }
        for b in s.utf8 {
            let isDigit = (b >= 0x30 && b <= 0x39)
            let isLowerHex = (b >= 0x61 && b <= 0x66)
            if !isDigit && !isLowerHex { return false }
        }
        return true
    }

    private static func isStrictB64URL(_ s: String) -> Bool {
        guard !s.isEmpty else { return false }
        for b in s.utf8 {
            let ok = (b >= 0x41 && b <= 0x5A)
                || (b >= 0x61 && b <= 0x7A)
                || (b >= 0x30 && b <= 0x39)
                || b == 0x2D || b == 0x5F
            if !ok { return false }
        }
        return true
    }

    private static func ascii4(_ data: Data, at off: Int) -> String {
        let b = data.startIndex + off
        return String(bytes: [data[b], data[b + 1], data[b + 2], data[b + 3]], encoding: .ascii) ?? ""
    }

    private static func startsWith(_ data: Data, offset: Int, prefix: Data) -> Bool {
        guard offset >= 0, offset + prefix.count <= data.count else { return false }
        let base = data.startIndex + offset
        for i in 0..<prefix.count {
            if data[base + i] != prefix[prefix.startIndex + i] { return false }
        }
        return true
    }

    // MARK: - Canonical Passport JSON

    private static func assertNoDuplicateTopLevelKeys(_ bytes: [UInt8]) throws {
        var i = 0
        let n = bytes.count
        func skipWs() {
            while i < n && (bytes[i] == 0x20 || bytes[i] == 0x09 || bytes[i] == 0x0A || bytes[i] == 0x0D) {
                i += 1
            }
        }
        func readString() throws -> String {
            guard i < n && bytes[i] == 0x22 else {
                throw EmbeddedPassportError.malformedEmbeddedPassport("Expected JSON string key")
            }
            i += 1
            var out: [UInt8] = []
            while i < n {
                let c = bytes[i]
                if c == 0x22 {
                    i += 1
                    guard let s = String(bytes: out, encoding: .utf8) else {
                        throw EmbeddedPassportError.malformedEmbeddedPassport("Invalid UTF-8 in JSON string")
                    }
                    return s
                }
                if c == 0x5C {
                    guard i + 1 < n else {
                        throw EmbeddedPassportError.malformedEmbeddedPassport("Unterminated escape")
                    }
                    let esc = bytes[i + 1]
                    if esc == 0x75 { // \uXXXX
                        guard i + 6 <= n,
                              let hexStr = String(bytes: Array(bytes[(i + 2)..<(i + 6)]), encoding: .ascii),
                              let codeUnit = UInt32(hexStr, radix: 16),
                              let scalar = UnicodeScalar(codeUnit) else {
                            throw EmbeddedPassportError.malformedEmbeddedPassport("Invalid unicode escape")
                        }
                        out.append(contentsOf: String(scalar).utf8)
                        i += 6
                    } else {
                        out.append(esc)
                        i += 2
                    }
                } else {
                    out.append(c)
                    i += 1
                }
            }
            throw EmbeddedPassportError.malformedEmbeddedPassport("Unterminated JSON string")
        }
        func skipValue() throws {
            skipWs()
            guard i < n else {
                throw EmbeddedPassportError.malformedEmbeddedPassport("Unexpected end of JSON")
            }
            let c = bytes[i]
            if c == 0x22 {
                _ = try readString()
                return
            }
            if c == 0x7B || c == 0x5B {
                let close: UInt8 = (c == 0x7B) ? 0x7D : 0x5D
                var depth = 1
                i += 1
                while i < n && depth > 0 {
                    if bytes[i] == 0x22 {
                        _ = try readString()
                    } else if bytes[i] == c {
                        depth += 1
                        i += 1
                    } else if bytes[i] == close {
                        depth -= 1
                        i += 1
                    } else {
                        i += 1
                    }
                }
                return
            }
            while i < n && bytes[i] != 0x2C && bytes[i] != 0x7D && bytes[i] != 0x20 && bytes[i] != 0x09 && bytes[i] != 0x0A && bytes[i] != 0x0D {
                i += 1
            }
        }

        skipWs()
        guard i < n && bytes[i] == 0x7B else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Passport envelope must be a JSON object")
        }
        i += 1
        var seen = Set<String>()
        skipWs()
        if i < n && bytes[i] == 0x7D { return }
        while i < n {
            skipWs()
            let key = try readString()
            if !seen.insert(key).inserted {
                throw EmbeddedPassportError.malformedEmbeddedPassport("Duplicate JSON key in Passport envelope: \(key)")
            }
            skipWs()
            guard i < n && bytes[i] == 0x3A else {
                throw EmbeddedPassportError.malformedEmbeddedPassport("Expected ':' after JSON key")
            }
            i += 1
            try skipValue()
            skipWs()
            if i < n && bytes[i] == 0x2C {
                i += 1
                continue
            }
            if i < n && bytes[i] == 0x7D { return }
            throw EmbeddedPassportError.malformedEmbeddedPassport("Malformed JSON object in Passport envelope")
        }
    }

    public static func canonicalizePassportJSON(
        _ passportJSON: Data,
        requireAlreadyCanonical: Bool = false
    ) throws -> Data {
        guard !passportJSON.isEmpty else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Passport payload is empty")
        }
        guard passportJSON.count <= maxEmbeddedPassportBytes else {
            throw EmbeddedPassportError.resourceLimitExceeded(
                "Passport payload (\(passportJSON.count) bytes) exceeds \(maxEmbeddedPassportBytes)-byte limit"
            )
        }
        if passportJSON.count >= 3,
           passportJSON[passportJSON.startIndex] == 0xEF,
           passportJSON[passportJSON.startIndex + 1] == 0xBB,
           passportJSON[passportJSON.startIndex + 2] == 0xBF {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Passport payload must not contain a UTF-8 BOM")
        }
        guard let text = String(data: passportJSON, encoding: .utf8) else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Passport payload is not valid UTF-8")
        }
        if requireAlreadyCanonical && (text.hasSuffix("\n") || text.hasSuffix("\r")) {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Embedded Passport JSON must not have trailing newline")
        }
        try assertNoDuplicateTopLevelKeys(Array(passportJSON))

        let rawObj: Any
        do {
            rawObj = try JSONSerialization.jsonObject(with: passportJSON, options: [])
        } catch {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Passport payload is not valid JSON")
        }
        guard let dict = rawObj as? [String: Any] else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Passport envelope must be a JSON object")
        }
        guard Set(dict.keys) == allowedOuterKeySet else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Passport envelope keys do not match PortableBundleV1 allowlist")
        }
        guard let envType = dict["type"] as? String, envType == ProofCamPassportV1.portableEnvelopeType else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Unsupported Passport type")
        }
        guard let vNum = dict["v"] as? NSNumber,
              CFGetTypeID(vNum) != CFBooleanGetTypeID(),
              vNum.doubleValue == 1.0,
              vNum.intValue == 1 else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Unsupported Passport version")
        }
        guard let purpose = dict["purpose"] as? String, purpose == "portable" else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Embedded Passport must have purpose='portable'")
        }
        guard let alg = dict["alg"] as? String, alg == "A256GCM" else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Unsupported Passport alg")
        }
        guard let kdf = dict["kdf"] as? String, kdf == "HKDF-SHA256" else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Unsupported Passport kdf")
        }
        guard let oid = dict["object_id_hex"] as? String, isHex32(oid) else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Invalid object_id_hex in Passport envelope")
        }
        guard let nonceS = dict["nonce_b64url"] as? String,
              nonceS.utf8.count == 16,
              let decodedNonce = ProofCamPassportV1.base64URLDecodeStrict(nonceS),
              decodedNonce.count == 12 else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Invalid nonce_b64url in Passport envelope")
        }
        guard let ctS = dict["ciphertext_b64url"] as? String,
              ctS.utf8.count >= 23,
              ctS.utf8.count <= maxCiphertextB64URLLength,
              let decodedCt = ProofCamPassportV1.base64URLDecodeStrict(ctS),
              decodedCt.count >= 17 else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Invalid ciphertext_b64url in Passport envelope")
        }

        // All 8 field values are strictly ASCII alphanumeric / - / _ / . / integer 1,
        // so direct canonical lexicographic serialization matches Python & JS byte-for-byte!
        let canonicalStr =
            "{\"alg\":\"\(alg)\",\"ciphertext_b64url\":\"\(ctS)\",\"kdf\":\"\(kdf)\",\"nonce_b64url\":\"\(nonceS)\",\"object_id_hex\":\"\(oid)\",\"purpose\":\"\(purpose)\",\"type\":\"\(envType)\",\"v\":1}"
        let canonical = Data(canonicalStr.utf8)
        guard canonical.count <= maxEmbeddedPassportBytes else {
            throw EmbeddedPassportError.resourceLimitExceeded("Canonical Passport exceeds 384 KiB limit")
        }
        if requireAlreadyCanonical && passportJSON != canonical {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Embedded Passport JSON is not in canonical V1 serialization form")
        }
        return canonical
    }

    // MARK: - Common 65-Byte Header

    private struct ParsedHeader {
        let chunkIndex: Int
        let chunkCount: Int
        let totalLength: Int
        let chunkOffset: Int
        let passportSHA256: Data
        let chunkData: Data
    }

    private static func packCommonHeader(
        chunkIndex: Int,
        chunkCount: Int,
        totalLength: Int,
        chunkOffset: Int,
        passportSHA256: Data
    ) -> Data {
        var out = Data(capacity: commonHeaderBytes)
        out.append(magicBytes)
        out.append(framingVersionV1)
        out.append(0x00)
        out.append(UInt8(chunkIndex & 0xFF))
        out.append(UInt8(chunkCount & 0xFF))
        appendUInt32BE(&out, UInt32(totalLength))
        appendUInt32BE(&out, UInt32(chunkOffset))
        out.append(passportSHA256)
        return out
    }

    private static func parseCommonHeader(_ payload: Data) throws -> ParsedHeader {
        guard payload.count >= commonHeaderBytes else {
            throw EmbeddedPassportError.truncatedEmbeddedProof("Embedded Passport header is truncated")
        }
        guard startsWith(payload, offset: 0, prefix: magicBytes) else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Missing PROOFCAM_PASSPORT_V1 magic header")
        }
        let base = payload.startIndex
        let version = payload[base + 21]
        let flags = payload[base + 22]
        let chunkIndex = Int(payload[base + 23])
        let chunkCount = Int(payload[base + 24])
        let totalLength = Int(readUInt32BE(payload, at: 25))
        let chunkOffset = Int(readUInt32BE(payload, at: 29))
        let sha = Data(payload[(base + 33)..<(base + 65)])
        let chunkData = Data(payload[(base + 65)..<payload.endIndex])

        if version != framingVersionV1 {
            throw EmbeddedPassportError.unsupportedProofVersion("Unsupported EmbeddedPassport framing version: \(version)")
        }
        if flags != 0 {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Non-zero EmbeddedPassport flags: \(flags)")
        }
        if totalLength <= 0 || totalLength > maxEmbeddedPassportBytes {
            throw EmbeddedPassportError.resourceLimitExceeded("Invalid total_passport_length: \(totalLength)")
        }
        if chunkCount <= 0 || chunkCount > maxJpegChunks {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Invalid chunk_count: \(chunkCount)")
        }
        if chunkIndex >= chunkCount {
            throw EmbeddedPassportError.malformedEmbeddedPassport("chunk_index >= chunk_count")
        }
        if chunkData.isEmpty {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Empty chunk_data in EmbeddedPassport segment")
        }
        return ParsedHeader(
            chunkIndex: chunkIndex,
            chunkCount: chunkCount,
            totalLength: totalLength,
            chunkOffset: chunkOffset,
            passportSHA256: sha,
            chunkData: chunkData
        )
    }

    // MARK: - JPEG APP11

    private struct JpegSegment {
        let start: Int
        let end: Int
        let isPreSos: Bool
        let payload: Data
    }

    private static func walkJpegStructure(_ data: Data, forEmbed: Bool) throws -> (firstSosOffset: Int, segments: [JpegSegment]) {
        let n = data.count
        let base = data.startIndex
        guard n >= 4, data[base] == 0xFF, data[base + 1] == 0xD8 else {
            throw EmbeddedPassportError.unsupportedContainerProfile("Not a valid JPEG file (missing SOI marker)")
        }

        var pos = 2
        var firstSosOffset = -1
        var segments: [JpegSegment] = []
        var sawEoi = false
        var markerCount = 0

        while pos < n {
            markerCount += 1
            guard markerCount <= maxJpegMarkers else {
                throw EmbeddedPassportError.resourceLimitExceeded("JPEG marker count exceeds limit (\(maxJpegMarkers))")
            }
            guard data[base + pos] == 0xFF else {
                throw EmbeddedPassportError.malformedEmbeddedPassport("Invalid JPEG marker alignment at byte \(pos)")
            }
            let segStart = pos
            while pos < n && data[base + pos] == 0xFF { pos += 1 }
            guard pos < n else {
                throw EmbeddedPassportError.truncatedEmbeddedProof("Truncated JPEG marker at EOF")
            }
            let marker = data[base + pos]
            pos += 1

            if marker == 0x00 {
                throw EmbeddedPassportError.malformedEmbeddedPassport("Unexpected stuffed byte 0xFF00 outside scan")
            }
            if marker == 0xD8 {
                throw EmbeddedPassportError.malformedEmbeddedPassport("Unexpected duplicate SOI marker")
            }
            if marker == 0xD9 {
                sawEoi = true
                if pos != n && (forEmbed || !segments.isEmpty) {
                    throw EmbeddedPassportError.malformedEmbeddedPassport("Trailing data after JPEG EOI marker")
                }
                break
            }
            if marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7) {
                continue
            }
            guard pos + 2 <= n else {
                throw EmbeddedPassportError.truncatedEmbeddedProof("Truncated JPEG marker length")
            }
            let segLen = readUInt16BE(data, at: pos)
            guard segLen >= 2 else {
                throw EmbeddedPassportError.malformedEmbeddedPassport("Invalid JPEG marker length \(segLen)")
            }
            let segEnd = pos + segLen
            guard segEnd <= n else {
                throw EmbeddedPassportError.truncatedEmbeddedProof("JPEG marker extends past EOF")
            }
            let payload = Data(data[(base + pos + 2)..<(base + segEnd)])
            pos = segEnd

            if marker == 0xEB && startsWith(payload, offset: 0, prefix: magicBytes) {
                segments.append(JpegSegment(start: segStart, end: segEnd, isPreSos: firstSosOffset == -1, payload: payload))
            }

            if marker == 0xDA {
                if firstSosOffset == -1 { firstSosOffset = segStart }
                while pos < n {
                    var ffIdx = -1
                    var scan = pos
                    while scan < n {
                        if data[base + scan] == 0xFF {
                            ffIdx = scan
                            break
                        }
                        scan += 1
                    }
                    guard ffIdx != -1 else {
                        throw EmbeddedPassportError.truncatedEmbeddedProof("JPEG entropy scan truncated before EOI")
                    }
                    var p = ffIdx + 1
                    while p < n && data[base + p] == 0xFF { p += 1 }
                    guard p < n else {
                        throw EmbeddedPassportError.truncatedEmbeddedProof("JPEG truncated inside marker after scan")
                    }
                    let nxt = data[base + p]
                    if nxt == 0x00 || (nxt >= 0xD0 && nxt <= 0xD7) {
                        pos = p + 1
                        continue
                    }
                    pos = ffIdx
                    break
                }
            }
        }

        guard sawEoi else {
            throw EmbeddedPassportError.truncatedEmbeddedProof("JPEG stream missing EOI marker")
        }
        guard firstSosOffset != -1 else {
            throw EmbeddedPassportError.unsupportedContainerProfile("JPEG stream missing SOS marker")
        }
        return (firstSosOffset, segments)
    }

    public static func embedInJPEG(jpegData: Data, passportJSON: Data) throws -> Data {
        guard jpegData.count <= maxRegisteredPhotoBytes else {
            throw EmbeddedPassportError.resourceLimitExceeded("Registered JPEG exceeds 25 MiB limit")
        }
        let canonical = try canonicalizePassportJSON(passportJSON, requireAlreadyCanonical: false)
        let (firstSosOffset, existing) = try walkJpegStructure(jpegData, forEmbed: true)
        guard existing.isEmpty else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("JPEG already contains an embedded ProofCam Passport")
        }

        let totalLen = canonical.count
        let passportSHA = Data(SHA256.hash(data: canonical))
        let chunkCount = (totalLen + jpegChunkDataBytes - 1) / jpegChunkDataBytes
        guard chunkCount >= 1 && chunkCount <= maxJpegChunks else {
            throw EmbeddedPassportError.resourceLimitExceeded("Unsupported JPEG chunk count: \(chunkCount)")
        }

        var inserted = Data()
        for idx in 0..<chunkCount {
            let offset = idx * jpegChunkDataBytes
            let end = min(totalLen, offset + jpegChunkDataBytes)
            let chunk = canonical[(canonical.startIndex + offset)..<(canonical.startIndex + end)]
            let header = packCommonHeader(
                chunkIndex: idx,
                chunkCount: chunkCount,
                totalLength: totalLen,
                chunkOffset: offset,
                passportSHA256: passportSHA
            )
            let segBodyLen = 2 + header.count + chunk.count
            inserted.append(0xFF)
            inserted.append(0xEB)
            appendUInt16BE(&inserted, UInt16(segBodyLen))
            inserted.append(header)
            inserted.append(chunk)
        }

        let totalOut = jpegData.count + inserted.count
        guard totalOut <= maxEmbeddedPhotoFileBytes else {
            throw EmbeddedPassportError.resourceLimitExceeded("Embedded JPEG exceeds maximum allowed file size")
        }
        var out = Data(capacity: totalOut)
        out.append(jpegData[jpegData.startIndex..<(jpegData.startIndex + firstSosOffset)])
        out.append(inserted)
        out.append(jpegData[(jpegData.startIndex + firstSosOffset)..<jpegData.endIndex])
        return out
    }

    public static func extractFromJPEG(_ jpegData: Data) throws -> ExtractionResult {
        guard jpegData.count <= maxEmbeddedPhotoFileBytes else {
            throw EmbeddedPassportError.resourceLimitExceeded("JPEG file exceeds maximum embedded photo size")
        }
        let (_, segments) = try walkJpegStructure(jpegData, forEmbed: false)
        if segments.isEmpty {
            guard jpegData.count <= maxRegisteredPhotoBytes else {
                throw EmbeddedPassportError.resourceLimitExceeded("JPEG file exceeds 25 MiB photo limit")
            }
            return ExtractionResult(
                mediaKind: .photo,
                hasEmbeddedPassport: false,
                registeredMediaBytes: jpegData,
                passportJSONBytes: nil,
                passportSHA256Hex: nil,
                chunkCount: 0
            )
        }

        for seg in segments where !seg.isPreSos {
            throw EmbeddedPassportError.malformedEmbeddedPassport("ProofCam APP11 segment found after SOS")
        }
        for i in 1..<segments.count {
            if segments[i].start != segments[i - 1].end {
                throw EmbeddedPassportError.malformedEmbeddedPassport("ProofCam APP11 segments are not contiguous")
            }
        }

        var expectedCount: Int?
        var expectedTotalLen: Int?
        var expectedSHA: Data?
        var assembled = Data()

        for (expectedIdx, seg) in segments.enumerated() {
            let parsed = try parseCommonHeader(seg.payload)
            if expectedCount == nil {
                expectedCount = parsed.chunkCount
                expectedTotalLen = parsed.totalLength
                expectedSHA = parsed.passportSHA256
                assembled.reserveCapacity(parsed.totalLength)
            } else if parsed.chunkCount != expectedCount
                || parsed.totalLength != expectedTotalLen
                || parsed.passportSHA256 != expectedSHA {
                throw EmbeddedPassportError.malformedEmbeddedPassport("Inconsistent header metadata across ProofCam APP11 chunks")
            }
            if parsed.chunkIndex != expectedIdx {
                throw EmbeddedPassportError.malformedEmbeddedPassport("Out-of-order or duplicate ProofCam APP11 chunk index")
            }
            let expectedOffset = expectedIdx * jpegChunkDataBytes
            if parsed.chunkOffset != expectedOffset {
                throw EmbeddedPassportError.malformedEmbeddedPassport("Invalid chunk_offset for JPEG APP11 chunk")
            }
            if expectedIdx < (expectedCount! - 1) && parsed.chunkData.count != jpegChunkDataBytes {
                throw EmbeddedPassportError.malformedEmbeddedPassport("Non-final JPEG chunk length != 60 KiB")
            }
            if expectedIdx == (expectedCount! - 1) && parsed.chunkData.count > jpegChunkDataBytes {
                throw EmbeddedPassportError.malformedEmbeddedPassport("Final JPEG chunk exceeds 60 KiB limit")
            }
            assembled.append(parsed.chunkData)
        }

        guard let expCount = expectedCount, let expLen = expectedTotalLen, let expSHA = expectedSHA else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Empty ProofCam APP11 group")
        }
        guard segments.count == expCount else {
            throw EmbeddedPassportError.truncatedEmbeddedProof("Incomplete ProofCam APP11 group")
        }
        guard assembled.count == expLen else {
            throw EmbeddedPassportError.truncatedEmbeddedProof("Assembled Passport length mismatch")
        }
        let actualSHA = Data(SHA256.hash(data: assembled))
        guard actualSHA == expSHA else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Embedded Passport SHA-256 digest mismatch")
        }
        let canonical = try canonicalizePassportJSON(assembled, requireAlreadyCanonical: true)

        let groupStart = segments[0].start
        let groupEnd = segments[segments.count - 1].end
        let recoveredLen = groupStart + (jpegData.count - groupEnd)
        guard recoveredLen <= maxRegisteredPhotoBytes else {
            throw EmbeddedPassportError.resourceLimitExceeded("Recovered registered JPEG exceeds 25 MiB limit")
        }
        var recovered = Data(capacity: recoveredLen)
        recovered.append(jpegData[jpegData.startIndex..<(jpegData.startIndex + groupStart)])
        recovered.append(jpegData[(jpegData.startIndex + groupEnd)..<jpegData.endIndex])

        return ExtractionResult(
            mediaKind: .photo,
            hasEmbeddedPassport: true,
            registeredMediaBytes: recovered,
            passportJSONBytes: canonical,
            passportSHA256Hex: hexLower(actualSHA),
            chunkCount: expCount
        )
    }

    // MARK: - MP4 Trailing UUID Box

    private struct Mp4Box {
        let start: Int
        let end: Int
        let hdrLen: Int
        let type: String
        let is64: Bool
        let isZero: Bool
    }

    private static func checkMoovUnsupportedProfiles(_ moovBody: Data, totalBoxes: inout Int, checkProfiles: Bool) throws {
        let containerTypes: Set<String> = ["trak", "mdia", "minf", "dinf"]
        func walk(start: Int, end: Int, depth: Int, totalBoxes: inout Int) throws {
            guard depth <= maxMp4ContainerDepth else {
                throw EmbeddedPassportError.resourceLimitExceeded("MP4 container nesting exceeds maximum depth (\(maxMp4ContainerDepth))")
            }
            var pos = start
            while pos < end {
                totalBoxes += 1
                guard totalBoxes <= maxMp4TotalBoxes else {
                    throw EmbeddedPassportError.resourceLimitExceeded("Total MP4 box count exceeds limit (\(maxMp4TotalBoxes))")
                }
                guard pos + 8 <= end else {
                    if checkProfiles {
                        throw EmbeddedPassportError.malformedEmbeddedPassport("Truncated child box inside moov")
                    }
                    return
                }
                let size32 = readUInt32BE(moovBody, at: pos)
                let btype = ascii4(moovBody, at: pos + 4)
                let bsize: Int
                let hdr: Int
                if size32 == 1 {
                    guard pos + 16 <= end else {
                        if checkProfiles {
                            throw EmbeddedPassportError.malformedEmbeddedPassport("Truncated 64-bit child box inside moov")
                        }
                        return
                    }
                    let s64 = readUInt64BE(moovBody, at: pos + 8)
                    guard s64 <= UInt64(end - pos), s64 >= 16 else {
                        if checkProfiles {
                            throw EmbeddedPassportError.malformedEmbeddedPassport("Invalid 64-bit child box size inside moov")
                        }
                        return
                    }
                    bsize = Int(s64)
                    hdr = 16
                } else if size32 == 0 {
                    bsize = end - pos
                    hdr = 8
                } else {
                    bsize = Int(size32)
                    hdr = 8
                }
                guard bsize >= hdr, pos + bsize <= end else {
                    if checkProfiles {
                        throw EmbeddedPassportError.malformedEmbeddedPassport("Invalid child box size inside moov")
                    }
                    return
                }
                if checkProfiles && btype == "mvex" {
                    throw EmbeddedPassportError.unsupportedContainerProfile("Fragmented MP4 (mvex) is not supported for V1 embedding")
                }
                if checkProfiles && btype == "dref" {
                    guard bsize >= hdr + 8 else {
                        throw EmbeddedPassportError.malformedEmbeddedPassport("Truncated dref box inside moov")
                    }
                    let entryCount = Int(readUInt32BE(moovBody, at: pos + hdr + 4))
                    guard entryCount <= maxMp4TotalBoxes else {
                        throw EmbeddedPassportError.resourceLimitExceeded("Excessive dref entry count inside moov")
                    }
                    var ep = pos + hdr + 8
                    let eEnd = pos + bsize
                    for _ in 0..<entryCount {
                        totalBoxes += 1
                        guard totalBoxes <= maxMp4TotalBoxes else {
                            throw EmbeddedPassportError.resourceLimitExceeded("Total MP4 box count exceeds limit (\(maxMp4TotalBoxes))")
                        }
                        guard ep + 12 <= eEnd else {
                            throw EmbeddedPassportError.malformedEmbeddedPassport("Truncated dref entry inside moov")
                        }
                        let esize = Int(readUInt32BE(moovBody, at: ep))
                        guard esize >= 12, ep + esize <= eEnd else {
                            throw EmbeddedPassportError.malformedEmbeddedPassport("Invalid dref entry size")
                        }
                        let eflags = readUInt32BE(moovBody, at: ep + 8) & 0x00FFFFFF
                        if (eflags & 0x000001) == 0 {
                            throw EmbeddedPassportError.unsupportedContainerProfile("External dref MP4 is unsupported")
                        }
                        ep += esize
                    }
                } else if containerTypes.contains(btype) {
                    try walk(start: pos + hdr, end: pos + bsize, depth: depth + 1, totalBoxes: &totalBoxes)
                }
                pos += bsize
            }
        }
        try walk(start: 0, end: moovBody.count, depth: 1, totalBoxes: &totalBoxes)
    }

    private static func walkMp4TopLevel(_ data: Data, forEmbed: Bool) throws -> [Mp4Box] {
        let n = data.count
        guard n >= 16 else {
            throw EmbeddedPassportError.unsupportedContainerProfile("File too small to be a valid MP4 container")
        }
        var boxes: [Mp4Box] = []
        var totalBoxes = 0
        var pos = 0
        while pos < n {
            guard boxes.count < maxMp4TopLevelBoxes else {
                throw EmbeddedPassportError.resourceLimitExceeded("MP4 top-level box count exceeds limit (\(maxMp4TopLevelBoxes))")
            }
            totalBoxes += 1
            guard totalBoxes <= maxMp4TotalBoxes else {
                throw EmbeddedPassportError.resourceLimitExceeded("Total MP4 box count exceeds limit (\(maxMp4TotalBoxes))")
            }
            guard pos + 8 <= n else {
                throw EmbeddedPassportError.truncatedEmbeddedProof("Truncated MP4 box header at offset \(pos)")
            }
            let size32 = readUInt32BE(data, at: pos)
            let btype = ascii4(data, at: pos + 4)
            let boxSize: Int
            let hdrLen: Int
            let is64: Bool
            var isZero = false
            if size32 == 1 {
                guard pos + 16 <= n else {
                    throw EmbeddedPassportError.truncatedEmbeddedProof("Truncated 64-bit MP4 box header")
                }
                let s64 = readUInt64BE(data, at: pos + 8)
                guard s64 >= 16 else {
                    throw EmbeddedPassportError.malformedEmbeddedPassport("Invalid 64-bit MP4 box size")
                }
                guard s64 <= UInt64(n - pos) else {
                    throw EmbeddedPassportError.truncatedEmbeddedProof("MP4 64-bit box extends past EOF")
                }
                boxSize = Int(s64)
                hdrLen = 16
                is64 = true
            } else if size32 == 0 {
                if forEmbed {
                    throw EmbeddedPassportError.unsupportedContainerProfile("Unbounded size=0 MP4 box cannot safely be embedded")
                }
                boxSize = n - pos
                hdrLen = 8
                is64 = false
                isZero = true
            } else {
                guard size32 >= 8 else {
                    throw EmbeddedPassportError.malformedEmbeddedPassport("Invalid MP4 box size \(size32)")
                }
                guard UInt64(size32) <= UInt64(n - pos) else {
                    throw EmbeddedPassportError.truncatedEmbeddedProof("MP4 box extends past EOF")
                }
                boxSize = Int(size32)
                hdrLen = 8
                is64 = false
            }
            if btype == "uuid" && boxSize < hdrLen + 16 {
                throw EmbeddedPassportError.malformedEmbeddedPassport("Truncated MP4 uuid box")
            }
            boxes.append(Mp4Box(start: pos, end: pos + boxSize, hdrLen: hdrLen, type: btype, is64: is64, isZero: isZero))
            pos += boxSize
        }

        guard let first = boxes.first, first.type == "ftyp" else {
            throw EmbeddedPassportError.unsupportedContainerProfile("Not a valid MP4 container (must begin with ftyp)")
        }
        let types = Set(boxes.map(\.type))
        guard types.contains("moov") && types.contains("mdat") else {
            throw EmbeddedPassportError.unsupportedContainerProfile("MP4 container missing required moov or mdat box")
        }
        if forEmbed && types.contains("moof") {
            throw EmbeddedPassportError.unsupportedContainerProfile("Fragmented MP4 (moof) is not supported for V1 embedding")
        }
        for b in boxes where b.type == "moov" {
            let body = Data(data[(data.startIndex + b.start + b.hdrLen)..<(data.startIndex + b.end)])
            try checkMoovUnsupportedProfiles(body, totalBoxes: &totalBoxes, checkProfiles: forEmbed)
        }
        return boxes
    }

    public static func embedInMP4(mp4Data: Data, passportJSON: Data) throws -> Data {
        guard mp4Data.count <= maxRegisteredVideoBytes else {
            throw EmbeddedPassportError.resourceLimitExceeded("Registered MP4 exceeds 128 MiB limit")
        }
        let canonical = try canonicalizePassportJSON(passportJSON, requireAlreadyCanonical: false)
        let boxes = try walkMp4TopLevel(mp4Data, forEmbed: true)
        for b in boxes {
            if b.type == "uuid" && startsWith(mp4Data, offset: b.start + b.hdrLen, prefix: mp4UUIDBytes) {
                throw EmbeddedPassportError.malformedEmbeddedPassport("MP4 already contains an embedded ProofCam Passport uuid box")
            }
        }

        let passportSHA = Data(SHA256.hash(data: canonical))
        let header = packCommonHeader(
            chunkIndex: 0,
            chunkCount: 1,
            totalLength: canonical.count,
            chunkOffset: 0,
            passportSHA256: passportSHA
        )
        let boxSize = mp4FramingOverheadBytes + canonical.count
        let totalOut = mp4Data.count + boxSize
        guard totalOut <= maxEmbeddedVideoFileBytes else {
            throw EmbeddedPassportError.resourceLimitExceeded("Embedded MP4 exceeds maximum allowed file size")
        }
        var out = Data(capacity: totalOut)
        out.append(mp4Data)
        appendUInt32BE(&out, UInt32(boxSize))
        out.append(contentsOf: [0x75, 0x75, 0x69, 0x64]) // "uuid"
        out.append(mp4UUIDBytes)
        out.append(header)
        out.append(canonical)
        return out
    }

    public static func extractFromMP4(_ mp4Data: Data) throws -> ExtractionResult {
        guard mp4Data.count <= maxEmbeddedVideoFileBytes else {
            throw EmbeddedPassportError.resourceLimitExceeded("MP4 file exceeds maximum embedded video size")
        }
        let boxes = try walkMp4TopLevel(mp4Data, forEmbed: false)
        var proofcamIndices: [Int] = []
        for (idx, b) in boxes.enumerated() {
            if b.type == "uuid" && startsWith(mp4Data, offset: b.start + b.hdrLen, prefix: mp4UUIDBytes) {
                proofcamIndices.append(idx)
            }
        }

        if proofcamIndices.isEmpty {
            guard mp4Data.count <= maxRegisteredVideoBytes else {
                throw EmbeddedPassportError.resourceLimitExceeded("MP4 file exceeds 128 MiB video limit")
            }
            return ExtractionResult(
                mediaKind: .video,
                hasEmbeddedPassport: false,
                registeredMediaBytes: mp4Data,
                passportJSONBytes: nil,
                passportSHA256Hex: nil,
                chunkCount: 0
            )
        }

        guard proofcamIndices.count == 1 else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("MP4 contains duplicate ProofCam Passport uuid boxes")
        }
        let pcIdx = proofcamIndices[0]
        guard pcIdx == boxes.count - 1 else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("ProofCam Passport uuid box MUST be the final top-level MP4 box at EOF")
        }
        let box = boxes[pcIdx]
        guard !box.is64 && !box.isZero else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("ProofCam Passport uuid box must use explicit canonical 32-bit box size")
        }
        guard box.end == mp4Data.count else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Trailing data after ProofCam Passport uuid box")
        }

        let payload = Data(mp4Data[(mp4Data.startIndex + box.start + box.hdrLen + 16)..<(mp4Data.startIndex + box.end)])
        let parsed = try parseCommonHeader(payload)
        guard parsed.chunkCount == 1 && parsed.chunkIndex == 0 && parsed.chunkOffset == 0 else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("MP4 ProofCam Passport uuid box must have chunk_index=0, chunk_count=1, offset=0")
        }
        guard parsed.chunkData.count == parsed.totalLength else {
            throw EmbeddedPassportError.truncatedEmbeddedProof("MP4 Passport payload length mismatch")
        }
        let actualSHA = Data(SHA256.hash(data: parsed.chunkData))
        guard actualSHA == parsed.passportSHA256 else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Embedded MP4 Passport SHA-256 digest mismatch")
        }
        let canonical = try canonicalizePassportJSON(parsed.chunkData, requireAlreadyCanonical: true)
        let recovered = Data(mp4Data[mp4Data.startIndex..<(mp4Data.startIndex + box.start)])
        guard recovered.count <= maxRegisteredVideoBytes else {
            throw EmbeddedPassportError.resourceLimitExceeded("Recovered registered MP4 exceeds 128 MiB limit")
        }
        return ExtractionResult(
            mediaKind: .video,
            hasEmbeddedPassport: true,
            registeredMediaBytes: recovered,
            passportJSONBytes: canonical,
            passportSHA256Hex: hexLower(actualSHA),
            chunkCount: 1
        )
    }

    // MARK: - Offset-Based Streaming MP4 File Helpers (H39.4.2 P1-2 Bounded Memory)

    public struct MP4FileMetadata: Sendable, Equatable {
        public let hasEmbeddedPassport: Bool
        public let registeredByteCount: Int
        public let passportJSONBytes: Data?
        public let passportSHA256Hex: String?
    }

    private static let maxMoovMetadataReadBytes = 16 * 1024 * 1024 // 16 MiB metadata cap

    private struct StreamedMP4Box {
        let start: UInt64
        let end: UInt64
        let hdrLen: UInt64
        let type: String
        let is64: Bool
        let isZero: Bool
        let isProofCamUUID: Bool
    }

    /// Walks top-level MP4 boxes via `FileHandle` offsets (NEVER reading `mdat` or full 128 MiB media into RAM!).
    private static func walkMP4TopLevelHandle(
        _ handle: FileHandle,
        fileSize: UInt64,
        forEmbed: Bool
    ) throws -> [StreamedMP4Box] {
        var boxes: [StreamedMP4Box] = []
        var pos: UInt64 = 0
        var totalBoxes = 0
        var sawFtyp = false
        var sawMoov = false
        var sawMdat = false

        while pos < fileSize {
            try Task.checkCancellation()
            guard boxes.count < maxMp4TopLevelBoxes else {
                throw EmbeddedPassportError.resourceLimitExceeded("MP4 exceeds maximum top-level box count")
            }
            guard fileSize - pos >= 8 else {
                throw EmbeddedPassportError.truncatedEmbeddedProof("Truncated top-level MP4 box header")
            }
            try handle.seek(toOffset: pos)
            guard let hdr8 = try handle.read(upToCount: 8), hdr8.count == 8 else {
                throw EmbeddedPassportError.truncatedEmbeddedProof("Truncated top-level MP4 box header")
            }
            let size32 = UInt64(readUInt32BE(hdr8, at: 0))
            let btype = ascii4(hdr8, at: 4)
            var hdrLen: UInt64 = 8
            let boxSize: UInt64
            let is64: Bool
            let isZero: Bool
            if size32 == 1 {
                guard fileSize - pos >= 16 else {
                    throw EmbeddedPassportError.truncatedEmbeddedProof("Truncated 64-bit MP4 box header")
                }
                guard let ext8 = try handle.read(upToCount: 8), ext8.count == 8 else {
                    throw EmbeddedPassportError.truncatedEmbeddedProof("Truncated 64-bit MP4 box header")
                }
                let s64 = readUInt64BE(ext8, at: 0)
                guard s64 >= 16 else {
                    throw EmbeddedPassportError.malformedEmbeddedPassport("Invalid 64-bit MP4 box size")
                }
                boxSize = s64
                hdrLen = 16
                is64 = true
                isZero = false
            } else if size32 == 0 {
                if forEmbed {
                    throw EmbeddedPassportError.unsupportedContainerProfile("MP4 with unbounded size=0 box extending to EOF cannot safely be embedded")
                }
                boxSize = fileSize - pos
                is64 = false
                isZero = true
            } else {
                guard size32 >= 8 else {
                    throw EmbeddedPassportError.malformedEmbeddedPassport("Invalid MP4 box size")
                }
                boxSize = size32
                is64 = false
                isZero = false
            }
            if btype == "uuid" && (boxSize - hdrLen) < 16 {
                throw EmbeddedPassportError.malformedEmbeddedPassport("Truncated MP4 uuid box")
            }
            guard boxSize <= fileSize - pos else {
                throw EmbeddedPassportError.truncatedEmbeddedProof("MP4 box extends past EOF")
            }
            let endPos = pos + boxSize
            var isPCUUID = false
            if btype == "uuid" && (boxSize - hdrLen) >= 16 {
                try handle.seek(toOffset: pos + hdrLen)
                if let u16 = try handle.read(upToCount: 16), u16 == mp4UUIDBytes {
                    isPCUUID = true
                }
            }
            if btype == "ftyp" { sawFtyp = true }
            if btype == "moov" { sawMoov = true }
            if btype == "mdat" { sawMdat = true }
            if forEmbed && btype == "moof" {
                throw EmbeddedPassportError.unsupportedContainerProfile("Fragmented MP4 (moof) is not supported for V1 embedding")
            }
            if btype == "moov" {
                let bodyLen = boxSize - hdrLen
                guard bodyLen <= UInt64(maxMoovMetadataReadBytes) else {
                    throw EmbeddedPassportError.resourceLimitExceeded("MP4 moov metadata exceeds bounded safety cap")
                }
                try handle.seek(toOffset: pos + hdrLen)
                let body = try handle.read(upToCount: Int(bodyLen)) ?? Data()
                guard UInt64(body.count) == bodyLen else {
                    throw EmbeddedPassportError.malformedEmbeddedPassport("Truncated moov box")
                }
                try checkMoovUnsupportedProfiles(body, totalBoxes: &totalBoxes, checkProfiles: forEmbed)
            }
            boxes.append(StreamedMP4Box(
                start: pos,
                end: endPos,
                hdrLen: hdrLen,
                type: btype,
                is64: is64,
                isZero: isZero,
                isProofCamUUID: isPCUUID
            ))
            totalBoxes += 1
            guard totalBoxes <= maxMp4TotalBoxes else {
                throw EmbeddedPassportError.resourceLimitExceeded("MP4 exceeds maximum total box count")
            }
            pos = endPos
        }

        guard sawFtyp, sawMoov, sawMdat, boxes.first?.type == "ftyp" else {
            throw EmbeddedPassportError.unsupportedContainerProfile("MP4 must begin with ftyp and contain moov and mdat")
        }
        return boxes
    }

    /// Validates an MP4 file on disk via offset seeks (NEVER reading `mdat` into RAM!) and builds ONLY
    /// the trailing canonical `uuid` box (`<= 384 KiB`).
    public static func buildMP4UUIDBox(
        forMP4FileURL mp4URL: URL,
        passportJSON: Data
    ) throws -> (canonicalPassport: Data, uuidBox: Data, registeredByteCount: Int) {
        let canonical = try canonicalizePassportJSON(passportJSON, requireAlreadyCanonical: false)
        let attrs = try FileManager.default.attributesOfItem(atPath: mp4URL.path)
        let fileSize = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        guard fileSize >= 12, fileSize <= UInt64(maxRegisteredVideoBytes) else {
            throw EmbeddedPassportError.resourceLimitExceeded("Registered MP4 size is outside allowed 128 MiB limit")
        }
        let handle = try FileHandle(forReadingFrom: mp4URL)
        defer { try? handle.close() }
        let boxes = try walkMP4TopLevelHandle(handle, fileSize: fileSize, forEmbed: true)
        for b in boxes where b.isProofCamUUID {
            throw EmbeddedPassportError.malformedEmbeddedPassport("MP4 already contains an embedded ProofCam Passport uuid box")
        }

        let passportSHA = Data(SHA256.hash(data: canonical))
        let header = packCommonHeader(
            chunkIndex: 0,
            chunkCount: 1,
            totalLength: canonical.count,
            chunkOffset: 0,
            passportSHA256: passportSHA
        )
        let boxSize = mp4FramingOverheadBytes + canonical.count
        let registeredLen = Int(fileSize)
        guard registeredLen + boxSize <= maxEmbeddedVideoFileBytes else {
            throw EmbeddedPassportError.resourceLimitExceeded("Embedded MP4 exceeds maximum allowed file size")
        }
        var uuidBox = Data(capacity: boxSize)
        appendUInt32BE(&uuidBox, UInt32(boxSize))
        uuidBox.append(contentsOf: [0x75, 0x75, 0x69, 0x64]) // "uuid"
        uuidBox.append(mp4UUIDBytes)
        uuidBox.append(header)
        uuidBox.append(canonical)
        return (canonical, uuidBox, registeredLen)
    }

    /// Extracts embedded Passport metadata and the exact registered prefix byte length (`box.start`)
    /// via offset-based `FileHandle` seeks WITHOUT ever loading `mdat` or copying 128 MiB into RAM!
    public static func extractMP4MetadataFromFile(_ fileURL: URL) throws -> MP4FileMetadata {
        let attrs = try FileManager.default.attributesOfItem(atPath: fileURL.path)
        let fileSize = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        guard fileSize <= UInt64(maxEmbeddedVideoFileBytes) else {
            throw EmbeddedPassportError.resourceLimitExceeded("MP4 file exceeds maximum embedded video size")
        }
        guard fileSize >= 12 else {
            throw EmbeddedPassportError.unsupportedContainerProfile("Unsupported media container (expected MP4)")
        }
        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }
        guard let head12 = try handle.read(upToCount: 12), head12.count == 12, ascii4(head12, at: 4) == "ftyp" else {
            throw EmbeddedPassportError.unsupportedContainerProfile("Unsupported media container (expected MP4)")
        }

        let boxes = try walkMP4TopLevelHandle(handle, fileSize: fileSize, forEmbed: false)
        let proofcamIndices = boxes.enumerated().compactMap { $0.element.isProofCamUUID ? $0.offset : nil }
        if proofcamIndices.isEmpty {
            guard fileSize <= UInt64(maxRegisteredVideoBytes) else {
                throw EmbeddedPassportError.resourceLimitExceeded("MP4 file exceeds 128 MiB video limit")
            }
            return MP4FileMetadata(
                hasEmbeddedPassport: false,
                registeredByteCount: Int(fileSize),
                passportJSONBytes: nil,
                passportSHA256Hex: nil
            )
        }
        guard proofcamIndices.count == 1 else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("MP4 contains duplicate ProofCam Passport uuid boxes")
        }
        let pcIdx = proofcamIndices[0]
        guard pcIdx == boxes.count - 1 else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("ProofCam Passport uuid box MUST be the final top-level MP4 box at EOF")
        }
        let box = boxes[pcIdx]
        guard !box.is64 && !box.isZero else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("ProofCam Passport uuid box must use explicit canonical 32-bit box size")
        }
        guard box.end == fileSize else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Trailing data after ProofCam Passport uuid box")
        }
        // Reject oversized ProofCam UUID payloads BEFORE reading into RAM!
        let payloadLen = box.end - (box.start + box.hdrLen + 16)
        guard payloadLen <= UInt64(commonHeaderBytes + maxEmbeddedPassportBytes) else {
            throw EmbeddedPassportError.resourceLimitExceeded("Embedded MP4 Passport payload exceeds 384 KiB limit")
        }
        try handle.seek(toOffset: box.start + box.hdrLen + 16)
        guard let payload = try handle.read(upToCount: Int(payloadLen)), UInt64(payload.count) == payloadLen else {
            throw EmbeddedPassportError.truncatedEmbeddedProof("Truncated MP4 Passport uuid payload")
        }

        let parsed = try parseCommonHeader(payload)
        guard parsed.chunkCount == 1 && parsed.chunkIndex == 0 && parsed.chunkOffset == 0 else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("MP4 ProofCam Passport uuid box must have chunk_index=0, chunk_count=1, offset=0")
        }
        guard parsed.chunkData.count == parsed.totalLength else {
            throw EmbeddedPassportError.truncatedEmbeddedProof("MP4 Passport payload length mismatch")
        }
        let actualSHA = Data(SHA256.hash(data: parsed.chunkData))
        guard actualSHA == parsed.passportSHA256 else {
            throw EmbeddedPassportError.malformedEmbeddedPassport("Embedded MP4 Passport SHA-256 digest mismatch")
        }
        let canonical = try canonicalizePassportJSON(parsed.chunkData, requireAlreadyCanonical: true)
        guard box.start <= UInt64(maxRegisteredVideoBytes) else {
            throw EmbeddedPassportError.resourceLimitExceeded("Recovered registered MP4 exceeds 128 MiB limit")
        }
        return MP4FileMetadata(
            hasEmbeddedPassport: true,
            registeredByteCount: Int(box.start),
            passportJSONBytes: canonical,
            passportSHA256Hex: hexLower(actualSHA)
        )
    }

    // MARK: - Auto-Detect Dispatcher

    public static func extract(_ mediaData: Data) throws -> ExtractionResult {
        if mediaData.count >= 2,
           mediaData[mediaData.startIndex] == 0xFF,
           mediaData[mediaData.startIndex + 1] == 0xD8 {
            return try extractFromJPEG(mediaData)
        }
        if mediaData.count >= 12, ascii4(mediaData, at: 4) == "ftyp" {
            return try extractFromMP4(mediaData)
        }
        throw EmbeddedPassportError.unsupportedContainerProfile("Unsupported media container (expected JPEG or MP4)")
    }
}
