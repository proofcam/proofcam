import XCTest
import CryptoKit
@testable import ProofCamCore

final class ProofCamPassportV1Tests: XCTestCase {
    private let validSecretHex = "0102030405060708090a0b0c0d0e0f10"
    private let fixedNonceHex = "a1a2a3a4a5a6a7a8a9aaabac"

    private func hexToData(_ hex: String) -> Data {
        var out = Data()
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let next = hex.index(idx, offsetBy: 2)
            out.append(UInt8(hex[idx..<next], radix: 16)!)
            idx = next
        }
        return out
    }

    private func sha256Hex(_ str: String) -> String {
        SHA256.hash(data: Data(str.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// 1. Proves THREE-WAY CIPHERTEXT PARITY: Swift (Apple CryptoKit) == Python == WebCrypto!
    func testThreeWayGoldenVectorByteForByteParity() throws {
        let secret = hexToData(validSecretHex)
        let nonce = hexToData(fixedNonceHex)

        let keys = try ProofCamPassportV1.deriveKeys(from: secret)
        XCTAssertEqual(keys.lookupID.map { String(format: "%02x", $0) }.joined(), "5090489be2ebfce6fca97c2fbdf358b5")
        XCTAssertEqual(keys.mirrorLookupID.map { String(format: "%02x", $0) }.joined(), "5e989192c809d6d63a167b6074328f11b139862d82f6ab6a8bcd6a1d6f0d9734")

        let att = ProofCamPassportV1.TransparencyAttachment(
            checkpointCOSE: Data("SYNTHETIC_CHECKPOINT_COSE_BYTES_V1".utf8),
            leafIndex: 7,
            auditPath: [Data(repeating: 0x5A, count: 32)],
            witnessCosignatures: [Data("SYNTHETIC_WITNESS_COSIG_BYTES".utf8)],
            otsProof: Data("SYNTHETIC_OTS_PROOF_BYTES".utf8)
        )

        let portable = try ProofCamPassportV1.encodeDeterministicForTesting(
            secret: secret,
            receiptCOSE: Data("SYNTHETIC_RECEIPT_COSE_BYTES_V1".utf8),
            acceptanceCOSE: Data("SYNTHETIC_ACCEPTANCE_COSE_BYTES_V1".utf8),
            creatorBindingCOSE: Data("SYNTHETIC_CREATOR_BINDING_COSE_BYTES_V1".utf8),
            transparencyAttachments: [att],
            purpose: .portable,
            nonce: nonce,
            deterministicPaddingByte: 0x42
        )
        XCTAssertEqual(portable.object_id_hex, "5090489be2ebfce6fca97c2fbdf358b5")
        XCTAssertEqual(portable.nonce_b64url, "oaKjpKWmp6ipqqus")
        XCTAssertEqual(sha256Hex(portable.ciphertext_b64url), "173e513ffcc50c9dc275e112798b6e1d287242a28f529dd301adb65831d8c5fd")

        let mirror = try ProofCamPassportV1.encodeDeterministicForTesting(
            secret: secret,
            receiptCOSE: Data("SYNTHETIC_RECEIPT_COSE_BYTES_V1".utf8),
            acceptanceCOSE: Data("SYNTHETIC_ACCEPTANCE_COSE_BYTES_V1".utf8),
            creatorBindingCOSE: Data("SYNTHETIC_CREATOR_BINDING_COSE_BYTES_V1".utf8),
            transparencyAttachments: [att],
            purpose: .mirror,
            nonce: nonce,
            deterministicPaddingByte: 0x42
        )
        XCTAssertEqual(mirror.object_id_hex, "5e989192c809d6d63a167b6074328f11b139862d82f6ab6a8bcd6a1d6f0d9734")
        XCTAssertEqual(sha256Hex(mirror.ciphertext_b64url), "204a5f9cdcd3697f7906313026e638e7b6af52c475b1cac8ac33bd51df96b95b")

        let jsonData = try JSONEncoder().encode(portable)
        let decoded = try ProofCamPassportV1.decodeJSON(jsonData, secret: secret, expectedPurpose: .portable)
        XCTAssertEqual(decoded.receiptCOSE, Data("SYNTHETIC_RECEIPT_COSE_BYTES_V1".utf8))
        XCTAssertEqual(decoded.acceptanceCOSE, Data("SYNTHETIC_ACCEPTANCE_COSE_BYTES_V1".utf8))
        XCTAssertEqual(decoded.creatorBindingCOSE, Data("SYNTHETIC_CREATOR_BINDING_COSE_BYTES_V1".utf8))
        XCTAssertEqual(decoded.paddedPayloadBytes, 8192)
        XCTAssertEqual(decoded.transparencyAttachments, [att])
    }

    /// 2. All six coarse padding buckets (8 KiB .. 256 KiB).
    func testAllSixCoarsePaddingBucketsRoundTrip() throws {
        let secret = hexToData(validSecretHex)
        let receipt = Data("SYNTHETIC_RECEIPT_COSE_BYTES_V1".utf8)
        let acceptance = Data("SYNTHETIC_ACCEPTANCE_COSE_BYTES_V1".utf8)
        let binding = Data("SYNTHETIC_CREATOR_BINDING_COSE_BYTES_V1".utf8)
        let cp = Data("SYNTHETIC_CHECKPOINT_COSE_BYTES_V1".utf8)

        let cases: [(otsSize: Int, attCount: Int, expect: Int)] = [
            (0, 1, 8192),
            (9000, 1, 16384),
            (20000, 1, 32768),
            (40000, 1, 65536),
            (50000, 2, 131072),
            (65536, 3, 262144),
        ]
        for c in cases {
            let atts = (0..<c.attCount).map { idx in
                ProofCamPassportV1.TransparencyAttachment(
                    checkpointCOSE: cp,
                    leafIndex: UInt64(idx),
                    auditPath: [Data(repeating: 0x11, count: 32)],
                    witnessCosignatures: [Data("W".utf8)],
                    otsProof: Data(repeating: 0x33, count: c.otsSize)
                )
            }
            let env = try ProofCamPassportV1.encode(
                secret: secret,
                receiptCOSE: receipt,
                acceptanceCOSE: acceptance,
                creatorBindingCOSE: binding,
                transparencyAttachments: atts,
                purpose: .portable
            )
            let dec = try ProofCamPassportV1.decode(envelope: env, secret: secret, expectedPurpose: .portable)
            XCTAssertEqual(dec.paddedPayloadBytes, c.expect)
            XCTAssertEqual(dec.transparencyAttachments.count, c.attCount)
        }
    }

    /// 3. Adversarial rejections & CSPRNG fresh nonces on production API.
    func testAdversarialRejectionsAndFreshNonces() throws {
        let secret = hexToData(validSecretHex)
        let wrongSecret = hexToData("ffeeddccbbaa99887766554433221100")
        let r = Data("R".utf8), a = Data("A".utf8), b = Data("B".utf8)

        let env1 = try ProofCamPassportV1.encode(secret: secret, receiptCOSE: r, acceptanceCOSE: a, creatorBindingCOSE: b)
        let env2 = try ProofCamPassportV1.encode(secret: secret, receiptCOSE: r, acceptanceCOSE: a, creatorBindingCOSE: b)
        XCTAssertNotEqual(env1.nonce_b64url, env2.nonce_b64url)
        XCTAssertNotEqual(env1.ciphertext_b64url, env2.ciphertext_b64url)

        XCTAssertThrowsError(try ProofCamPassportV1.decode(envelope: env1, secret: wrongSecret, expectedPurpose: .portable))
        XCTAssertThrowsError(try ProofCamPassportV1.decode(envelope: env1, secret: secret, expectedPurpose: .mirror))

        let firstChar = env1.ciphertext_b64url.first == "A" ? "B" : "A"
        let tampered = ProofCamPassportV1.Envelope(
            type: env1.type, v: env1.v, purpose: env1.purpose, alg: env1.alg, kdf: env1.kdf,
            object_id_hex: env1.object_id_hex, nonce_b64url: env1.nonce_b64url,
            ciphertext_b64url: firstChar + String(env1.ciphertext_b64url.dropFirst())
        )
        XCTAssertThrowsError(try ProofCamPassportV1.decode(envelope: tampered, secret: secret, expectedPurpose: .portable))

        let rawStr = String(data: try JSONEncoder().encode(env1), encoding: .utf8)!
        let dupStr = rawStr.replacingOccurrences(of: "\"v\":1", with: "\"v\":1,\"v\":2")
        XCTAssertThrowsError(try ProofCamPassportV1.decodeJSON(Data(dupStr.utf8), secret: secret))
        let escStr = rawStr.replacingOccurrences(of: "\"v\":1", with: "\"v\":1,\"\\u0076\":2")
        XCTAssertThrowsError(try ProofCamPassportV1.decodeJSON(Data(escStr.utf8), secret: secret))
    }

    /// 4. P0 regression: CBOR 64-bit length overflow (UInt64.max / Int.max) MUST throw safely, NEVER trap!
    func testCBORLengthOverflowRejected() throws {
        // Major 2 (bstr), ai=27 (uint64), value = UInt64.max
        let bstrMax = Data([0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        XCTAssertThrowsError(try ProofCamPassportV1.CBORPassportReader.decode(bstrMax, maxBytes: 1024))

        // Major 2 (bstr), ai=27, value = Int64.max (would overflow pos + len if unchecked!)
        let bstrIntMax = Data([0x5B, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        XCTAssertThrowsError(try ProofCamPassportV1.CBORPassportReader.decode(bstrIntMax, maxBytes: 1024))

        // Major 3 (tstr), ai=27, value = UInt64.max
        let tstrMax = Data([0x7B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        XCTAssertThrowsError(try ProofCamPassportV1.CBORPassportReader.decode(tstrMax, maxBytes: 1024))

        // Major 4 (array), ai=27, value = UInt64.max
        let arrMax = Data([0x9B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
        XCTAssertThrowsError(try ProofCamPassportV1.CBORPassportReader.decode(arrMax, maxBytes: 1024))

        // End-to-end authenticated Passport containing crafted UInt64.max CBOR length inside AEAD ciphertext
        let secret = hexToData(validSecretHex)
        let keys = try ProofCamPassportV1.deriveKeys(from: secret)
        let aad = try ProofCamPassportV1.buildEnvelopeAAD(purpose: .portable, objectID: keys.lookupID)
        let sealed = try ProofCamCapability.encryptPrivateEvidence(plaintextCBOR: bstrMax, key: keys.portableKey, aadCBOR: aad)
        let env = ProofCamPassportV1.Envelope(
            type: ProofCamPassportV1.portableEnvelopeType,
            v: 1,
            purpose: "portable",
            alg: "A256GCM",
            kdf: "HKDF-SHA256",
            object_id_hex: keys.lookupID.map { String(format: "%02x", $0) }.joined(),
            nonce_b64url: ProofCamPassportV1.base64URLEncode(sealed.nonce),
            ciphertext_b64url: ProofCamPassportV1.base64URLEncode(sealed.ciphertextWithTag)
        )
        XCTAssertThrowsError(try ProofCamPassportV1.decode(envelope: env, secret: secret, expectedPurpose: .portable))
    }

    /// 5. Declared CBOR lengths exceeding remaining bytes + non-minimal CBOR uint widths rejected.
    func testCBORDeclaredLengthExceedsRemainingBytes() throws {
        // bstr declaring 100 bytes with only 3 present
        let shortBstr = Data([0x58, 0x64, 0x01, 0x02, 0x03])
        XCTAssertThrowsError(try ProofCamPassportV1.CBORPassportReader.decode(shortBstr, maxBytes: 1024))

        // array declaring 500 elements with 0 remaining bytes
        let emptyArr = Data([0x99, 0x01, 0xF4])
        XCTAssertThrowsError(try ProofCamPassportV1.CBORPassportReader.decode(emptyArr, maxBytes: 1024))

        // Non-minimal CBOR uint widths (RFC 8949 violation)
        XCTAssertThrowsError(try ProofCamPassportV1.CBORPassportReader.decode(Data([0x18, 0x05]), maxBytes: 1024))
        XCTAssertThrowsError(try ProofCamPassportV1.CBORPassportReader.decode(Data([0x19, 0x00, 0x20]), maxBytes: 1024))
        XCTAssertThrowsError(try ProofCamPassportV1.CBORPassportReader.decode(Data([0x1A, 0x00, 0x00, 0x01, 0x00]), maxBytes: 1024))
        XCTAssertThrowsError(try ProofCamPassportV1.CBORPassportReader.decode(Data([0x1B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00]), maxBytes: 1024))
    }

    /// 6. JSON boolean/string/null version substitutions rejected cleanly.
    func testJSONBooleanVersionRejected() throws {
        let secret = hexToData(validSecretHex)
        let env = try ProofCamPassportV1.encode(secret: secret, receiptCOSE: Data("R".utf8), acceptanceCOSE: Data("A".utf8), creatorBindingCOSE: Data("B".utf8))
        let validJSON = String(data: try JSONEncoder().encode(env), encoding: .utf8)!
        for bad in ["\"v\":true", "\"v\":false", "\"v\":\"1\"", "\"v\":null", "\"v\":2"] {
            let mutated = validJSON.replacingOccurrences(of: "\"v\":1", with: bad)
            XCTAssertNotEqual(mutated, validJSON)
            XCTAssertThrowsError(try ProofCamPassportV1.decodeJSON(Data(mutated.utf8), secret: secret), "Should reject \(bad)")
        }
    }

    /// 7. Unknown and missing outer JSON keys rejected.
    func testUnknownAndMissingOuterFieldsRejected() throws {
        let secret = hexToData(validSecretHex)
        let env = try ProofCamPassportV1.encode(secret: secret, receiptCOSE: Data("R".utf8), acceptanceCOSE: Data("A".utf8), creatorBindingCOSE: Data("B".utf8))
        let validJSON = String(data: try JSONEncoder().encode(env), encoding: .utf8)!

        let withExtra = validJSON.replacingOccurrences(of: "\"v\":1", with: "\"v\":1,\"creator\":\"@leak\"")
        XCTAssertThrowsError(try ProofCamPassportV1.decodeJSON(Data(withExtra.utf8), secret: secret))

        // Missing 'kdf'
        var dict = try JSONSerialization.jsonObject(with: Data(validJSON.utf8)) as! [String: Any]
        dict.removeValue(forKey: "kdf")
        let missingData = try JSONSerialization.data(withJSONObject: dict)
        XCTAssertThrowsError(try ProofCamPassportV1.decodeJSON(missingData, secret: secret))
    }

    /// 8. Oversized parsed Envelope rejected BEFORE Base64 conversion.
    func testOversizedParsedEnvelopeRejected() throws {
        let secret = hexToData(validSecretHex)
        let env = try ProofCamPassportV1.encode(secret: secret, receiptCOSE: Data("R".utf8), acceptanceCOSE: Data("A".utf8), creatorBindingCOSE: Data("B".utf8))
        let oversized = ProofCamPassportV1.Envelope(
            type: env.type, v: env.v, purpose: env.purpose, alg: env.alg, kdf: env.kdf,
            object_id_hex: env.object_id_hex,
            nonce_b64url: env.nonce_b64url,
            ciphertext_b64url: String(repeating: "A", count: 400_000)
        )
        XCTAssertThrowsError(try ProofCamPassportV1.decode(envelope: oversized, secret: secret, expectedPurpose: .portable))

        let badNonceLen = ProofCamPassportV1.Envelope(
            type: env.type, v: env.v, purpose: env.purpose, alg: env.alg, kdf: env.kdf,
            object_id_hex: env.object_id_hex,
            nonce_b64url: env.nonce_b64url + "AA",
            ciphertext_b64url: env.ciphertext_b64url
        )
        XCTAssertThrowsError(try ProofCamPassportV1.decode(envelope: badNonceLen, secret: secret, expectedPurpose: .portable))
    }

    /// 9. Strict canonical Base64URL and lowercase hex enforcement.
    func testCanonicalBase64URLRequired() throws {
        // Reject '=', '+', '/', whitespace, and non-zero trailing pad bits
        XCTAssertNil(ProofCamPassportV1.base64URLDecodeStrict("AQ=="))
        XCTAssertNil(ProofCamPassportV1.base64URLDecodeStrict("ab+c"))
        XCTAssertNil(ProofCamPassportV1.base64URLDecodeStrict("ab/c"))
        XCTAssertNil(ProofCamPassportV1.base64URLDecodeStrict("ab c"))
        XCTAssertNil(ProofCamPassportV1.base64URLDecodeStrict(""))
        // Non-canonical trailing bits: 0x01 encodes to "AQ"; "AR" decodes to [0x01] with non-zero low bits!
        XCTAssertEqual(ProofCamPassportV1.base64URLDecodeStrict("AQ"), Data([0x01]))
        XCTAssertNil(ProofCamPassportV1.base64URLDecodeStrict("AR"))

        // Uppercase object_id_hex rejected
        let secret = hexToData(validSecretHex)
        let env = try ProofCamPassportV1.encode(secret: secret, receiptCOSE: Data("R".utf8), acceptanceCOSE: Data("A".utf8), creatorBindingCOSE: Data("B".utf8))
        let upperHex = ProofCamPassportV1.Envelope(
            type: env.type, v: env.v, purpose: env.purpose, alg: env.alg, kdf: env.kdf,
            object_id_hex: env.object_id_hex.uppercased(),
            nonce_b64url: env.nonce_b64url,
            ciphertext_b64url: env.ciphertext_b64url
        )
        XCTAssertThrowsError(try ProofCamPassportV1.decode(envelope: upperHex, secret: secret, expectedPurpose: .portable))
    }

    /// 10. Exact padding-length solver boundary regressions (Astra Round 62: 7877 B & 8110 B + surrounding sweep).
    func testPaddingHeaderBoundaryCases() throws {
        let secret = hexToData(validSecretHex)
        let validBuckets = Set(ProofCamPassportV1.paddingBuckets)
        for rSize in [7876, 7877, 7878, 8109, 8110, 8111, 8112] {
            let env = try ProofCamPassportV1.encode(
                secret: secret,
                receiptCOSE: Data(repeating: 0x41, count: rSize),
                acceptanceCOSE: Data([0x42]),
                creatorBindingCOSE: Data([0x43])
            )
            let dec = try ProofCamPassportV1.decode(envelope: env, secret: secret, expectedPurpose: .portable)
            XCTAssertTrue(validBuckets.contains(dec.paddedPayloadBytes), "Receipt \(rSize)B landed off-bucket: \(dec.paddedPayloadBytes)")
        }
    }

    /// 11. Cross-language leafIndex boundary vectors (0..2^53-1) + rejection of 2^53 and UInt64.max!
    func testLeafIndexCrossLanguageBoundaries() throws {
        let secret = hexToData(validSecretHex)
        let nonce = hexToData(fixedNonceHex)
        let receipt = Data("SYNTHETIC_RECEIPT_COSE_BYTES_V1".utf8)
        let acceptance = Data("SYNTHETIC_ACCEPTANCE_COSE_BYTES_V1".utf8)
        let binding = Data("SYNTHETIC_CREATOR_BINDING_COSE_BYTES_V1".utf8)
        let cp = Data("SYNTHETIC_CHECKPOINT_COSE_BYTES_V1".utf8)
        let sib = Data(repeating: 0x5A, count: 32)
        let cosig = Data("SYNTHETIC_WITNESS_COSIG_BYTES".utf8)
        let ots = Data("SYNTHETIC_OTS_PROOF_BYTES".utf8)

        let boundaries: [UInt64] = [
            0, 23, 24, 255, 256, 65_535, 65_536,
            UInt64(UInt32.max),
            UInt64(UInt32.max) + 1,
            ProofCamPassportV1.maxPortableLeafIndex,
        ]
        for li in boundaries {
            let att = ProofCamPassportV1.TransparencyAttachment(
                checkpointCOSE: cp,
                leafIndex: li,
                auditPath: [sib],
                witnessCosignatures: [cosig],
                otsProof: ots
            )
            let env = try ProofCamPassportV1.encodeDeterministicForTesting(
                secret: secret,
                receiptCOSE: receipt,
                acceptanceCOSE: acceptance,
                creatorBindingCOSE: binding,
                transparencyAttachments: [att],
                purpose: .portable,
                nonce: nonce,
                deterministicPaddingByte: 0x42
            )
            let dec = try ProofCamPassportV1.decode(envelope: env, secret: secret, expectedPurpose: .portable)
            XCTAssertEqual(dec.transparencyAttachments.first?.leafIndex, li)
            if li == UInt64(UInt32.max) + 1 {
                XCTAssertEqual(sha256Hex(env.ciphertext_b64url), "1ec23cbc5bc3bb6a4a93290a2706dd3fbc2e88f5d480ba7ff976a5277a788904")
            } else if li == ProofCamPassportV1.maxPortableLeafIndex {
                XCTAssertEqual(sha256Hex(env.ciphertext_b64url), "739248ce7c37b1d003d5d69267355d488bded82141473955620e93ba19a9358f")
            }
        }

        // Reject > 2^53 - 1 on encode
        for badLeaf in [ProofCamPassportV1.maxPortableLeafIndex + 1, UInt64.max] {
            let badAtt = ProofCamPassportV1.TransparencyAttachment(checkpointCOSE: cp, leafIndex: badLeaf)
            XCTAssertThrowsError(try ProofCamPassportV1.encode(
                secret: secret, receiptCOSE: receipt, acceptanceCOSE: acceptance, creatorBindingCOSE: binding,
                transparencyAttachments: [badAtt]
            ))
        }
    }

    /// 12. Mirror JSON encode -> decodeJSON round-trip preserving mirror purpose and coreID.
    func testMirrorJSONDecodeRoundTrip() throws {
        let secret = hexToData(validSecretHex)
        let r = Data("R_MIRROR".utf8), a = Data("A_MIRROR".utf8), b = Data("B_MIRROR".utf8)
        let env = try ProofCamPassportV1.encode(secret: secret, receiptCOSE: r, acceptanceCOSE: a, creatorBindingCOSE: b, purpose: .mirror)
        let jsonData = try JSONEncoder().encode(env)
        let dec = try ProofCamPassportV1.decodeJSON(jsonData, secret: secret, expectedPurpose: .mirror)
        XCTAssertEqual(dec.purpose, .mirror)
        XCTAssertEqual(dec.receiptCOSE, r)
        XCTAssertEqual(dec.coreID, ProofCamPassportV1.computeCoreID(receiptCOSE: r, acceptanceCOSE: a, creatorBindingCOSE: b))
    }

    /// 13. Portable and Mirror envelopes over identical evidence produce identical immutable coreID.
    func testPortableAndMirrorCoreIDParity() throws {
        let secret = hexToData(validSecretHex)
        let r = Data("R_CORE".utf8), a = Data("A_CORE".utf8), b = Data("B_CORE".utf8)
        let pEnv = try ProofCamPassportV1.encode(secret: secret, receiptCOSE: r, acceptanceCOSE: a, creatorBindingCOSE: b, purpose: .portable)
        let mEnv = try ProofCamPassportV1.encode(secret: secret, receiptCOSE: r, acceptanceCOSE: a, creatorBindingCOSE: b, purpose: .mirror)
        let pDec = try ProofCamPassportV1.decode(envelope: pEnv, secret: secret, expectedPurpose: .portable)
        let mDec = try ProofCamPassportV1.decode(envelope: mEnv, secret: secret, expectedPurpose: .mirror)
        XCTAssertEqual(pDec.coreID, mDec.coreID)
        XCTAssertNotEqual(pEnv.object_id_hex, mEnv.object_id_hex)
    }

    /// 14. Truncated and trailing CBOR rejected cleanly.
    func testTruncatedAndTrailingCBORRejected() throws {
        let valid = CanonicalCBOR.encode(.array([.text("ok"), .uint(1)]))
        XCTAssertThrowsError(try ProofCamPassportV1.CBORPassportReader.decode(valid.dropLast(), maxBytes: 1024))
        XCTAssertThrowsError(try ProofCamPassportV1.CBORPassportReader.decode(valid + Data([0x00]), maxBytes: 1024))
    }

    /// 15. Concurrent independent Passport encode/decode round trips (Swift 6 strict-concurrency TaskGroup).
    func testConcurrentPassportRoundTrips() async throws {
        try await withThrowingTaskGroup(of: Bool.self) { group in
            for idx in 0..<12 {
                group.addTask {
                    let secret = Data((0..<16).map { UInt8(($0 + idx * 7) & 0xFF) })
                    let r = Data("RECEIPT_\(idx)".utf8)
                    let a = Data("ACCEPT_\(idx)".utf8)
                    let b = Data("BIND_\(idx)".utf8)
                    let env = try ProofCamPassportV1.encode(secret: secret, receiptCOSE: r, acceptanceCOSE: a, creatorBindingCOSE: b)
                    let data = try JSONEncoder().encode(env)
                    let dec = try ProofCamPassportV1.decodeJSON(data, secret: secret, expectedPurpose: .portable)
                    return dec.receiptCOSE == r && dec.acceptanceCOSE == a && dec.creatorBindingCOSE == b
                }
            }
            var completed = 0
            for try await ok in group {
                XCTAssertTrue(ok)
                completed += 1
            }
            XCTAssertEqual(completed, 12)
        }
    }
}
