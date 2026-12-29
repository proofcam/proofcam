import Foundation

/// Bounded, overflow-safe, RFC 8949 canonical CBOR decoder shared across `ProofCamCore` (H29.2.0).
///
/// Guarantees:
/// - Handles `Data` slices with non-zero `startIndex` safely (normalizes via `[UInt8]`).
/// - Overflow-safe `Int(exactly:)` length checks bounded against remaining bytes (`bytes.count - pos`).
/// - Rejects indefinite lengths, non-minimal uint widths, unsupported major types/simple values,
///   disallowed tags, duplicate map keys, excessive recursion depth, and trailing bytes.
public enum CBORDecodingProfile: Sendable {
    case protectedHeader
    case signedRecord
    case privateEvidence
    case passportPayload

    public enum AllowedMapKeys: Sendable {
        case none
        case uintOnly
        case textOnly
        case textOrUint
    }

    public var maxBytes: Int {
        switch self {
        case .protectedHeader: return 256
        case .signedRecord: return 16 * 1024
        case .privateEvidence: return 16 * 1024
        case .passportPayload: return 256 * 1024
        }
    }

    public var maxDepth: Int {
        switch self {
        case .protectedHeader: return 4
        case .signedRecord, .privateEvidence, .passportPayload: return 12
        }
    }

    public var maxContainerItems: Int {
        switch self {
        case .protectedHeader: return 16
        case .signedRecord, .privateEvidence: return 256
        case .passportPayload: return 1024
        }
    }

    public var allowedTags: Set<UInt64> {
        switch self {
        case .signedRecord: return [18]
        case .protectedHeader, .privateEvidence, .passportPayload: return []
        }
    }

    public var allowedMapKeys: AllowedMapKeys {
        switch self {
        case .protectedHeader: return .uintOnly
        case .signedRecord: return .textOrUint
        case .privateEvidence: return .textOnly
        case .passportPayload: return .none
        }
    }

    public var allowSimpleValues: Bool {
        switch self {
        case .signedRecord, .privateEvidence: return true
        case .protectedHeader, .passportPayload: return false
        }
    }
}

public enum BoundedCBORError: LocalizedError, Equatable, Sendable {
    case exceedsMaxBytes(actual: Int, max: Int)
    case unexpectedEOF
    case trailingBytes
    case nestingDepthExceeded
    case nonMinimalInteger
    case lengthOutOfBounds
    case unsupportedAdditionalInfo(UInt8)
    case unsupportedMajorType(UInt8)
    case unsupportedSimpleValue(UInt8)
    case disallowedTag(UInt64)
    case invalidUTF8
    case disallowedMapKeyType
    case duplicateMapKey
    case expectedStringMap

    public var errorDescription: String? {
        switch self {
        case .exceedsMaxBytes(let a, let m): return "CBOR payload (\(a) bytes) exceeds limit (\(m) bytes)."
        case .unexpectedEOF: return "Unexpected end of CBOR payload."
        case .trailingBytes: return "Trailing bytes after CBOR root object."
        case .nestingDepthExceeded: return "CBOR nesting depth limit exceeded."
        case .nonMinimalInteger: return "Non-minimal CBOR integer encoding rejected."
        case .lengthOutOfBounds: return "CBOR length out of bounds."
        case .unsupportedAdditionalInfo(let ai): return "Unsupported CBOR additional info \(ai)."
        case .unsupportedMajorType(let m): return "Unsupported CBOR major type \(m)."
        case .unsupportedSimpleValue(let s): return "Unsupported CBOR simple value \(s)."
        case .disallowedTag(let t): return "Disallowed CBOR tag \(t)."
        case .invalidUTF8: return "Invalid UTF-8 in CBOR text string."
        case .disallowedMapKeyType: return "Disallowed CBOR map key type."
        case .duplicateMapKey: return "Duplicate CBOR map key rejected."
        case .expectedStringMap: return "Expected CBOR map with text keys."
        }
    }
}

public enum BoundedCBORDecoder {
    private enum HashableMapKey: Hashable {
        case uint(UInt64)
        case text(String)
    }

    public static func decode(
        _ data: Data,
        profile: CBORDecodingProfile,
        maxBytesOverride: Int? = nil
    ) throws -> CanonicalCBOR.Value {
        let maxBytes = maxBytesOverride ?? profile.maxBytes
        guard data.count <= maxBytes else {
            throw BoundedCBORError.exceedsMaxBytes(actual: data.count, max: maxBytes)
        }
        // Normalize via [UInt8] so Data slices with non-zero startIndex are handled safely.
        let bytes = [UInt8](data)
        var pos = 0

        func readByte() throws -> UInt8 {
            guard pos < bytes.count else { throw BoundedCBORError.unexpectedEOF }
            let b = bytes[pos]
            pos += 1
            return b
        }

        func readUint(_ ai: UInt8) throws -> UInt64 {
            if ai < 24 { return UInt64(ai) }
            let count: Int
            let minAllowed: UInt64
            switch ai {
            case 24: count = 1; minAllowed = 24
            case 25: count = 2; minAllowed = 0x100
            case 26: count = 4; minAllowed = 0x1_0000
            case 27: count = 8; minAllowed = 0x1_0000_0000
            default: throw BoundedCBORError.unsupportedAdditionalInfo(ai)
            }
            guard count <= bytes.count - pos else { throw BoundedCBORError.unexpectedEOF }
            var val: UInt64 = 0
            for _ in 0..<count {
                val = (val << 8) | UInt64(bytes[pos])
                pos += 1
            }
            guard val >= minAllowed else {
                throw BoundedCBORError.nonMinimalInteger
            }
            return val
        }

        func readBoundedLength(_ ai: UInt8, maximum: Int) throws -> Int {
            let raw = try readUint(ai)
            guard let len = Int(exactly: raw), len >= 0, len <= maximum else {
                throw BoundedCBORError.lengthOutOfBounds
            }
            return len
        }

        func decodeItem(depth: Int) throws -> CanonicalCBOR.Value {
            guard depth <= profile.maxDepth else {
                throw BoundedCBORError.nestingDepthExceeded
            }
            let initial = try readByte()
            let major = initial >> 5
            let ai = initial & 0x1F

            switch major {
            case 0:
                return .uint(try readUint(ai))
            case 1:
                guard profile != .passportPayload else {
                    throw BoundedCBORError.unsupportedMajorType(major)
                }
                return .negInt(try readUint(ai))
            case 2:
                let len = try readBoundedLength(ai, maximum: bytes.count - pos)
                let slice = Data(bytes[pos..<(pos + len)])
                pos += len
                return .bytes(slice)
            case 3:
                let len = try readBoundedLength(ai, maximum: bytes.count - pos)
                let slice = Data(bytes[pos..<(pos + len)])
                pos += len
                guard let str = String(data: slice, encoding: .utf8) else {
                    throw BoundedCBORError.invalidUTF8
                }
                return .text(str)
            case 4:
                let count = try readBoundedLength(ai, maximum: min(profile.maxContainerItems, bytes.count - pos))
                var items: [CanonicalCBOR.Value] = []
                items.reserveCapacity(count)
                for _ in 0..<count {
                    items.append(try decodeItem(depth: depth + 1))
                }
                return .array(items)
            case 5:
                guard profile.allowedMapKeys != .none else {
                    throw BoundedCBORError.unsupportedMajorType(major)
                }
                let maxPairs = min(profile.maxContainerItems, (bytes.count - pos) / 2)
                let count = try readBoundedLength(ai, maximum: maxPairs)
                var pairs: [(CanonicalCBOR.Value, CanonicalCBOR.Value)] = []
                pairs.reserveCapacity(count)
                var seenKeys = Set<HashableMapKey>()
                seenKeys.reserveCapacity(count)
                for _ in 0..<count {
                    let key = try decodeItem(depth: depth + 1)
                    let hashKey: HashableMapKey
                    switch (profile.allowedMapKeys, key) {
                    case (.uintOnly, .uint(let u)):
                        hashKey = .uint(u)
                    case (.textOnly, .text(let s)):
                        hashKey = .text(s)
                    case (.textOrUint, .uint(let u)):
                        hashKey = .uint(u)
                    case (.textOrUint, .text(let s)):
                        hashKey = .text(s)
                    default:
                        throw BoundedCBORError.disallowedMapKeyType
                    }
                    guard seenKeys.insert(hashKey).inserted else {
                        throw BoundedCBORError.duplicateMapKey
                    }
                    let val = try decodeItem(depth: depth + 1)
                    pairs.append((key, val))
                }
                return .map(pairs)
            case 6:
                let tagNum = try readUint(ai)
                guard profile.allowedTags.contains(tagNum) else {
                    throw BoundedCBORError.disallowedTag(tagNum)
                }
                let inner = try decodeItem(depth: depth + 1)
                return .tag(tagNum, inner)
            case 7:
                guard profile.allowSimpleValues else {
                    throw BoundedCBORError.unsupportedSimpleValue(ai)
                }
                if ai == 20 { return .bool(false) }
                if ai == 21 { return .bool(true) }
                if ai == 22 { return .null }
                throw BoundedCBORError.unsupportedSimpleValue(ai)
            default:
                throw BoundedCBORError.unsupportedMajorType(major)
            }
        }

        let root = try decodeItem(depth: 0)
        guard pos == bytes.count else {
            throw BoundedCBORError.trailingBytes
        }
        return root
    }

    /// Extract a strictly text-keyed dictionary from a decoded CBOR map (rejects non-text keys and duplicates).
    public static func stringMap(_ value: CanonicalCBOR.Value) throws -> [String: CanonicalCBOR.Value] {
        guard case .map(let pairs) = value else {
            throw BoundedCBORError.expectedStringMap
        }
        var out: [String: CanonicalCBOR.Value] = [:]
        out.reserveCapacity(pairs.count)
        for (k, v) in pairs {
            guard case .text(let s) = k else {
                throw BoundedCBORError.disallowedMapKeyType
            }
            guard out[s] == nil else {
                throw BoundedCBORError.duplicateMapKey
            }
            out[s] = v
        }
        return out
    }
}
