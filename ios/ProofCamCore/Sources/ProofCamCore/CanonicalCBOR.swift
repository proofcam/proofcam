import Foundation

/// Minimal RFC 8949 Deterministic CBOR Encoder + Strict ProofCam COSE_Sign1 ES256 Wrapper.
/// Byte-for-byte compatible with Python `cbor2(..., canonical=True)` and JS `verifier/cbor_cose.js`.
public enum CanonicalCBOR {
    public indirect enum Value: Sendable {
        case uint(UInt64)
        case negInt(UInt64) // encodes -1 - n
        case bytes(Data)
        case text(String)
        case array([Value])
        case map([(Value, Value)])
        case tag(UInt64, Value)
        case bool(Bool)
        case null

        public static func int(_ v: Int) -> Value {
            if v >= 0 { return .uint(UInt64(v)) }
            return .negInt(UInt64(-1 - v))
        }
    }

    private static func appendHead(major: UInt8, value: UInt64, to out: inout Data) {
        let m = major << 5
        if value < 24 {
            out.append(m | UInt8(value))
        } else if value <= UInt8.max {
            out.append(m | 24)
            out.append(UInt8(value))
        } else if value <= UInt16.max {
            out.append(m | 25)
            out.append(UInt8((value >> 8) & 0xFF))
            out.append(UInt8(value & 0xFF))
        } else if value <= UInt32.max {
            out.append(m | 26)
            out.append(UInt8((value >> 24) & 0xFF))
            out.append(UInt8((value >> 16) & 0xFF))
            out.append(UInt8((value >> 8) & 0xFF))
            out.append(UInt8(value & 0xFF))
        } else {
            out.append(m | 27)
            for shift in stride(from: 56, through: 0, by: -8) {
                out.append(UInt8((value >> shift) & 0xFF))
            }
        }
    }

    public static func encode(_ value: Value) -> Data {
        var out = Data()
        encodeInto(value, &out)
        return out
    }

    private static func encodeInto(_ value: Value, _ out: inout Data) {
        switch value {
        case .uint(let n):
            appendHead(major: 0, value: n, to: &out)
        case .negInt(let n):
            appendHead(major: 1, value: n, to: &out)
        case .bytes(let b):
            appendHead(major: 2, value: UInt64(b.count), to: &out)
            out.append(b)
        case .text(let s):
            let utf8 = Data(s.utf8)
            appendHead(major: 3, value: UInt64(utf8.count), to: &out)
            out.append(utf8)
        case .array(let items):
            appendHead(major: 4, value: UInt64(items.count), to: &out)
            for item in items { encodeInto(item, &out) }
        case .map(let pairs):
            // RFC 8949 §4.2.1 canonical key ordering: shortest encoded key bytes first, then lexicographical
            let encodedPairs = pairs.map { (encode($0.0), encode($0.1)) }
                .sorted { lhs, rhs in
                    if lhs.0.count != rhs.0.count { return lhs.0.count < rhs.0.count }
                    return lhs.0.lexicographicallyPrecedes(rhs.0)
                }
            appendHead(major: 5, value: UInt64(encodedPairs.count), to: &out)
            for (k, v) in encodedPairs {
                out.append(k)
                out.append(v)
            }
        case .tag(let tagNum, let inner):
            appendHead(major: 6, value: tagNum, to: &out)
            encodeInto(inner, &out)
        case .bool(let b):
            out.append(b ? 0xF5 : 0xF4)
        case .null:
            out.append(0xF6)
        }
    }

    /// Strict ProofCam COSE_Sign1 ES256:
    /// Tag 18, protected = {1: -7, 4: kid}, unprotected = {}, raw 64-byte ES256 signature.
    public static func signCOSE1(payload: Data, signer: ProofCamDeviceSigner) throws -> Data {
        let protectedBytes = encode(.map([
            (.int(1), .int(-7)),
            (.int(4), .bytes(signer.deviceKeyID)),
        ]))
        let sigStructure = encode(.array([
            .text("Signature1"),
            .bytes(protectedBytes),
            .bytes(Data()),
            .bytes(payload),
        ]))
        let rawSig = try signer.signES256Raw(signingInput: sigStructure)
        return encode(.tag(18, .array([
            .bytes(protectedBytes),
            .map([]),
            .bytes(payload),
            .bytes(rawSig),
        ])))
    }
}
