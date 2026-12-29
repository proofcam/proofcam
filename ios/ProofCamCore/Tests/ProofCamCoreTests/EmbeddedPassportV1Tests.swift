import XCTest
import CryptoKit
@testable import ProofCamCore

final class EmbeddedPassportV1Tests: XCTestCase {
    private func repoRootURL() -> URL {
        // Tests file: ios/ProofCamCore/Tests/ProofCamCoreTests/EmbeddedPassportV1Tests.swift
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }

    private func sha256Hex(_ data: Data) -> String {
        Data(SHA256.hash(data: data)).map { String(format: "%02x", $0) }.joined()
    }

    private func hexToData(_ hex: String) -> Data {
        var out = Data()
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let nxt = hex.index(idx, offsetBy: 2)
            out.append(UInt8(hex[idx..<nxt], radix: 16)!)
            idx = nxt
        }
        return out
    }

    func testFrozenCrossLanguageCorpusByteExactParity() throws {
        let root = repoRootURL()
        let vecDir = root.appendingPathComponent("protocol/test-vectors/embedded-passport-v1")
        let manifestData = try Data(contentsOf: vecDir.appendingPathComponent("manifest.json"))
        let manifest = try JSONSerialization.jsonObject(with: manifestData) as! [String: Any]
        let positives = manifest["positive"] as! [[String: Any]]
        let authenticated = manifest["authenticated"] as! [[String: Any]]
        let negatives = manifest["negative"] as! [[String: Any]]

        XCTAssertGreaterThanOrEqual(positives.count, 12)
        XCTAssertGreaterThanOrEqual(authenticated.count, 4)
        XCTAssertGreaterThanOrEqual(negatives.count, 18)

        // 1. ALL positive vectors: byte-exact extraction + byte-exact re-embed parity with Python & JS!
        for entry in positives {
            let id = entry["id"] as! String
            let file = entry["file"] as! String
            let raw = try Data(contentsOf: vecDir.appendingPathComponent(file))
            XCTAssertEqual(sha256Hex(raw), entry["embedded_file_sha256"] as? String, "\(id): outer sha mismatch")

            let res = try EmbeddedPassportV1.extract(raw)
            XCTAssertEqual(res.mediaKind.rawValue, entry["media_kind"] as? String, "\(id): media_kind mismatch")
            XCTAssertEqual(res.hasEmbeddedPassport, entry["has_embedded_passport"] as? Bool, "\(id): has_embedded mismatch")
            XCTAssertEqual(sha256Hex(res.registeredMediaBytes), entry["registered_media_sha256"] as? String, "\(id): registered sha mismatch")
            XCTAssertEqual(res.chunkCount, entry["chunk_count"] as? Int, "\(id): chunk_count mismatch")

            if entry["has_embedded_passport"] as? Bool == true {
                let passportBytes = try XCTUnwrap(res.passportJSONBytes, "\(id): missing passport bytes")
                XCTAssertEqual(passportBytes.count, entry["passport_length"] as? Int, "\(id): passport_length mismatch")
                XCTAssertEqual(res.passportSHA256Hex, entry["passport_sha256"] as? String, "\(id): passport_sha256 mismatch")

                let reEmbedded: Data
                if res.mediaKind == .photo {
                    reEmbedded = try EmbeddedPassportV1.embedInJPEG(jpegData: res.registeredMediaBytes, passportJSON: passportBytes)
                } else {
                    reEmbedded = try EmbeddedPassportV1.embedInMP4(mp4Data: res.registeredMediaBytes, passportJSON: passportBytes)
                }
                XCTAssertEqual(reEmbedded, raw, "\(id): Swift re-embed is NOT byte-identical to Python/JS vector!")
            } else {
                XCTAssertNil(res.passportJSONBytes, "\(id): unexpected passport bytes")
            }
        }

        // 2. ALL negative vectors: MUST fail with exact expected structured error code!
        for entry in negatives {
            let id = entry["id"] as! String
            let file = entry["file"] as! String
            let expectedCode = entry["expected_error_code"] as! String
            let raw = try Data(contentsOf: vecDir.appendingPathComponent(file))
            do {
                _ = try EmbeddedPassportV1.extract(raw)
                XCTFail("\(id): expected EmbeddedPassportError(\(expectedCode)), but extraction succeeded!")
            } catch let err as EmbeddedPassportV1.EmbeddedPassportError {
                XCTAssertEqual(err.code, expectedCode, "\(id): unexpected error code \(err.code) (\(err.localizedDescription))")
            }
        }
    }

    func testRealCryptoKitDecryptOfEmbeddedPassports() throws {
        let root = repoRootURL()
        let vecDir = root.appendingPathComponent("protocol/test-vectors/embedded-passport-v1")
        let p1Dir = root.appendingPathComponent("protocol/test-vectors/passport-v1")

        let expPhoto = try JSONSerialization.jsonObject(with: Data(contentsOf: p1Dir.appendingPathComponent("photo/expected-findings.json"))) as! [String: Any]
        let pRes = try EmbeddedPassportV1.extract(Data(contentsOf: vecDir.appendingPathComponent("jpeg/single_chunk.jpg")))
        let pDecoded = try ProofCamPassportV1.decodeJSON(
            try XCTUnwrap(pRes.passportJSONBytes),
            secret: hexToData(expPhoto["capability_secret_hex"] as! String)
        )
        XCTAssertEqual(pDecoded.lookupID.map { String(format: "%02x", $0) }.joined(), expPhoto["lookup_id_hex"] as? String)

        let expVideo = try JSONSerialization.jsonObject(with: Data(contentsOf: p1Dir.appendingPathComponent("video/expected-findings.json"))) as! [String: Any]
        let vRes = try EmbeddedPassportV1.extract(Data(contentsOf: vecDir.appendingPathComponent("mp4/with_aac.mp4")))
        let vDecoded = try ProofCamPassportV1.decodeJSON(
            try XCTUnwrap(vRes.passportJSONBytes),
            secret: hexToData(expVideo["capability_secret_hex"] as! String)
        )
        XCTAssertEqual(vDecoded.lookupID.map { String(format: "%02x", $0) }.joined(), expVideo["lookup_id_hex"] as? String)
    }

    func testAuthenticatedVectorsAndNonZeroStartIndexSlices() throws {
        let root = repoRootURL()
        let vecDir = root.appendingPathComponent("protocol/test-vectors/embedded-passport-v1")
        let manifest = try JSONSerialization.jsonObject(with: Data(contentsOf: vecDir.appendingPathComponent("manifest.json"))) as! [String: Any]
        let rootInfo = manifest["fixture_service_root"] as! [String: Any]
        let kidHex = rootInfo["kid_hex"] as! String
        let pubHex = rootInfo["pubkey_sec1_hex"] as! String
        let policy = PassportTrustPolicy(
            environment: .development,
            serviceRoots: [
                kidHex: ProofCamAcceptanceVerifier.PinnedServiceRoot(
                    keyIDHex: kidHex,
                    label: "Fixture Dev Root",
                    isDevelopmentRoot: true,
                    publicKeySEC1Hex: pubHex
                ),
            ],
            allowedLogIDs: ["proofcam-log-dev-v1"],
            trustedWitnesses: [:],
            minimumTrustedWitnesses: 0,
            requireDerivedDeviceKeyID: true
        )

        let authenticated = manifest["authenticated"] as! [[String: Any]]
        for entry in authenticated {
            let id = entry["id"] as! String
            let raw = try Data(contentsOf: vecDir.appendingPathComponent(entry["file"] as! String))
            // Wrap in non-zero startIndex Data slice to verify slice-index safety (Astra Round 84 Apple gate!)
            var padded = Data([0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE])
            padded.append(raw)
            let sliced = padded[6..<(6 + raw.count)]
            XCTAssertEqual(sliced.startIndex, 6)

            let res = try EmbeddedPassportV1.extract(sliced)
            XCTAssertTrue(res.hasEmbeddedPassport, "\(id): expected embedded passport")
            let regSHA = Data(SHA256.hash(data: res.registeredMediaBytes))
            XCTAssertEqual(sha256Hex(res.registeredMediaBytes), entry["registered_media_sha256"] as? String, "\(id): M sha mismatch")

            let secret = hexToData(entry["capability_secret_hex"] as! String)
            let verified = try ProofCamPassportVerifier.verify(
                passportJSON: try XCTUnwrap(res.passportJSONBytes),
                capabilitySecret: secret,
                trustPolicy: policy
            )
            XCTAssertEqual(verified.creator.verifiedHandle, entry["expected_handle"] as? String, "\(id): handle mismatch")
            switch verified.mediaCommitment {
            case .photo(let p):
                XCTAssertEqual(p.finalSHA256, regSHA, "\(id): photo finalSHA256 != SHA-256(M)")
            case .video(let v):
                XCTAssertEqual(v.finalSHA256, regSHA, "\(id): video finalSHA256 != SHA-256(M)")
            }
        }
    }
}
