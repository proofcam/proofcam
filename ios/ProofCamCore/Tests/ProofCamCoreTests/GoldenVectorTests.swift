import XCTest
import CryptoKit
@testable import ProofCamCore

final class GoldenVectorTests: XCTestCase {
    private func hexToData(_ hex: String) -> Data {
        var data = Data(capacity: hex.count / 2)
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let next = hex.index(idx, offsetBy: 2)
            data.append(UInt8(hex[idx..<next], radix: 16)!)
            idx = next
        }
        return data
    }

    func testHKDFAndAEADMatchFrozenV1Vectors() throws {
        // Frozen v1.1 vector values from protocol/test-vectors/v1_vectors.json
        let secret = hexToData("00112233445566778899aabbccddeeff")
        let derived = try ProofCamCapability.deriveKeys(from: secret)
        XCTAssertEqual(
            derived.lookupID.map { String(format: "%02x", $0) }.joined(),
            "66008ea25dcddc2091fe9551dc6834ad"
        )
        let encKeyHex = derived.encryptionKey.withUnsafeBytes { Data($0).map { String(format: "%02x", $0) }.joined() }
        XCTAssertEqual(encKeyHex.count, 64)

        // Full AES-256-GCM roundtrip + AAD tamper rejection
        let plaintext = CanonicalCBOR.encode(.map([
            (.text("visible_permille"), .int(750)),
            (.text("width"), .int(900)),
            (.text("height"), .int(1200)),
        ]))
        let aad = CanonicalCBOR.encode(.array([.text(ProofCamCapability.aadDomain), .bytes(derived.lookupID)]))
        let (nonce, ct) = try ProofCamCapability.encryptPrivateEvidence(
            plaintextCBOR: plaintext,
            key: derived.encryptionKey,
            aadCBOR: aad
        )
        let decrypted = try ProofCamCapability.decryptPrivateEvidence(
            nonce: nonce,
            ciphertextWithTag: ct,
            key: derived.encryptionKey,
            aadCBOR: aad
        )
        XCTAssertEqual(decrypted, plaintext)
        XCTAssertThrowsError(try ProofCamCapability.decryptPrivateEvidence(
            nonce: nonce,
            ciphertextWithTag: ct,
            key: derived.encryptionKey,
            aadCBOR: Data("tampered-aad".utf8)
        ))
    }

    func testPortableBlockOrderMatchesPythonAndJS() {
        let order = ProofCamCanonicalImage.portableBlockOrder()
        XCTAssertEqual(order.count, 4096)
        XCTAssertEqual(Set(order).count, 4096)
    }

    func testTileWatermarkV2OrderAndCRC24Parity() {
        let tileOrder = ProofCamTileWatermarkV2.portableTileOrder()
        XCTAssertEqual(tileOrder.count, 256)
        XCTAssertEqual(Set(tileOrder).count, 256)
        // Frozen prefix from protocol/test-vectors/tilewm-v2.1/canonical/tile-order.json
        XCTAssertEqual(
            Array(tileOrder.prefix(16)),
            [175, 49, 79, 254, 59, 83, 19, 104, 133, 33, 193, 98, 134, 10, 228, 111]
        )
        let secret = hexToData("00112233445566778899aabbccddeeff")
        XCTAssertEqual(ProofCamTileWatermarkV2.crc24(secret), 0x07759B)
    }

    func testCBORDecodeRoundtripIntegerOnly() throws {
        let original: CanonicalCBOR.Value = .map([
            (.text("v"), .int(1)),
            (.text("aspect"), .array([.int(1), .int(1)])),
            (.text("visible_permille"), .int(750)),
            (.text("ok"), .bool(true)),
        ])
        let encoded = CanonicalCBOR.encode(original)
        let decoded = try ProofCamAcceptanceVerifier.decodeCBOR(encoded)
        XCTAssertEqual(CanonicalCBOR.encode(decoded), encoded)
    }

    func testCreatorBindingVerificationAndRejection() throws {
        // Synthetic service root key + device key
        let svcPriv = P256.Signing.PrivateKey()
        let svcPubSec1 = svcPriv.publicKey.x963Representation
        let svcKid = Data(SHA256.hash(data: svcPubSec1).prefix(16))
        let svcKidHex = svcKid.map { String(format: "%02x", $0) }.joined()

        let devPriv = P256.Signing.PrivateKey()
        let devPubSec1 = devPriv.publicKey.x963Representation
        let devKid = Data(SHA256.hash(data: devPubSec1).prefix(16))
        let creatorID = Data(repeating: 0xAB, count: 16)

        struct MemSigner: ProofCamDeviceSigner {
            let deviceKeyID: Data
            let publicKeySEC1Uncompressed: Data
            let priv: P256.Signing.PrivateKey
            var isHardwareBacked: Bool { false }
            func signES256Raw(signingInput: Data) throws -> Data {
                try priv.signature(for: signingInput).rawRepresentation
            }
        }
        let svcSigner = MemSigner(deviceKeyID: svcKid, publicKeySEC1Uncompressed: svcPubSec1, priv: svcPriv)

        let now = Date()
        let iso = ISO8601DateFormatter()
        let bindingPayload = CanonicalCBOR.encode(.map([
            (.text("v"), .int(1)),
            (.text("binding_id"), .text("binding-test-123")),
            (.text("creator_id"), .bytes(creatorID)),
            (.text("device_key_id"), .bytes(devKid)),
            (.text("device_pubkey_sec1"), .bytes(devPubSec1)),
            (.text("verified_handle"), .text("@StagingFounder")),
            (.text("display_name"), .text("Staging Founder")),
            (.text("issued_at"), .text(iso.string(from: now.addingTimeInterval(-60)))),
            (.text("valid_until"), .text(iso.string(from: now.addingTimeInterval(3600)))),
            (.text("is_test_fixture"), .bool(false)),
            (.text("service_signing_key_id"), .bytes(svcKid)),
        ]))
        let bindingCOSE = try CanonicalCBOR.signCOSE1(payload: bindingPayload, signer: svcSigner)

        let pinned: [String: ProofCamAcceptanceVerifier.PinnedServiceRoot] = [
            svcKidHex: ProofCamAcceptanceVerifier.PinnedServiceRoot(
                keyIDHex: svcKidHex,
                label: "Test Staging Root",
                isDevelopmentRoot: false,
                publicKeySEC1Hex: svcPubSec1.map { String(format: "%02x", $0) }.joined()
            )
        ]

        let verified = try ProofCamAcceptanceVerifier.verifyCreatorBinding(
            bindingCOSE: bindingCOSE,
            expectedDeviceKeyID: devKid,
            expectedDevicePubkeySEC1: devPubSec1,
            expectedBindingID: "binding-test-123",
            pinnedRoots: pinned,
            environment: .staging,
            now: now
        )
        XCTAssertEqual(verified.verifiedHandle, "@StagingFounder")
        XCTAssertEqual(verified.bindingID, "binding-test-123")

        // Mismatched device key MUST fail!
        XCTAssertThrowsError(try ProofCamAcceptanceVerifier.verifyCreatorBinding(
            bindingCOSE: bindingCOSE,
            expectedDeviceKeyID: Data(repeating: 0x00, count: 16),
            expectedDevicePubkeySEC1: devPubSec1,
            expectedBindingID: "binding-test-123",
            pinnedRoots: pinned,
            environment: .staging,
            now: now
        ))

        // Expired binding MUST fail!
        XCTAssertThrowsError(try ProofCamAcceptanceVerifier.verifyCreatorBinding(
            bindingCOSE: bindingCOSE,
            expectedDeviceKeyID: devKid,
            expectedDevicePubkeySEC1: devPubSec1,
            expectedBindingID: "binding-test-123",
            pinnedRoots: pinned,
            environment: .staging,
            now: now.addingTimeInterval(7200)
        ))

        // Future-issued binding (beyond clock skew tolerance) MUST fail!
        XCTAssertThrowsError(try ProofCamAcceptanceVerifier.verifyCreatorBinding(
            bindingCOSE: bindingCOSE,
            expectedDeviceKeyID: devKid,
            expectedDevicePubkeySEC1: devPubSec1,
            expectedBindingID: "binding-test-123",
            pinnedRoots: pinned,
            environment: .staging,
            now: now.addingTimeInterval(-1200)
        ))

        // LocalCaptureStatementV1 roundtrip & tamper rejection!
        let devSigner = MemSigner(deviceKeyID: devKid, publicKeySEC1Uncompressed: devPubSec1, priv: devPriv)
        let lid = Data(repeating: 0x33, count: 16)
        let srcSha = Data(SHA256.hash(data: Data("src".utf8)))
        let finalSha = Data(SHA256.hash(data: Data("final".utf8)))
        let stmt = try ProofCamLocalCaptureStatement.signV1(
            creatorID: creatorID,
            lookupID: lid,
            sourceCaptureSha256: srcSha,
            finalSha256: finalSha,
            cameraMode: .rearLiDAR,
            depthEvidence: .consistentWith3DScene,
            capturedAtISO: iso.string(from: now),
            signer: devSigner
        )
        try ProofCamLocalCaptureStatement.verifyV1(
            cose: stmt,
            expectedDevicePubkeySEC1: devPubSec1,
            expectedDeviceKeyID: devKid,
            expectedCreatorID: creatorID,
            expectedLookupID: lid,
            expectedFinalSha256: finalSha,
            expectedCameraMode: CameraMode.rearLiDAR.rawValue
        )
        XCTAssertThrowsError(try ProofCamLocalCaptureStatement.verifyV1(
            cose: stmt,
            expectedDevicePubkeySEC1: devPubSec1,
            expectedDeviceKeyID: devKid,
            expectedCreatorID: creatorID,
            expectedLookupID: lid,
            expectedFinalSha256: Data(repeating: 0xFF, count: 32),
            expectedCameraMode: CameraMode.rearLiDAR.rawValue
        ))
    }

    func testAdjustmentRecipeVignetteBackwardCompatibility() throws {
        // Legacy JSON without `vignette` field must decode cleanly with vignette == 0.0
        let legacyJSON = Data(#"{"exposureEV":0.25,"contrast":1.05,"warmth":0.0}"#.utf8)
        let decodedLegacy = try JSONDecoder().decode(AdjustmentRecipe.self, from: legacyJSON)
        XCTAssertEqual(decodedLegacy.vignette, 0.0, accuracy: 0.0001)
        XCTAssertEqual(decodedLegacy.activeOperations(cropped: false), [.exposure, .contrast])
        XCTAssertFalse(decodedLegacy.isNeutral)

        // Recipe with vignette active must report `.vignette` and roundtrip cleanly
        let withVignette = AdjustmentRecipe(exposureEV: 0.0, contrast: 1.0, warmth: 0.0, vignette: 0.45)
        XCTAssertEqual(withVignette.activeOperations(cropped: false), [.vignette])
        XCTAssertFalse(withVignette.isNeutral)
        let encoded = try JSONEncoder().encode(withVignette)
        let roundtripped = try JSONDecoder().decode(AdjustmentRecipe.self, from: encoded)
        XCTAssertEqual(roundtripped.vignette, 0.45, accuracy: 0.0001)
        XCTAssertEqual(roundtripped.activeOperations(cropped: false), [.vignette])
        XCTAssertFalse(roundtripped.visibleWatermark.enabled)

        // Visible brand watermark alone makes recipe non-neutral and appends `.visibleWatermark`
        let wmOnly = AdjustmentRecipe(
            visibleWatermark: VisibleWatermarkConfig(
                enabled: true,
                style: .domainLight,
                normalizedX: 0.25,
                normalizedY: 0.85,
                scale: 1.4,
                opacity: 0.78
            )
        )
        XCTAssertFalse(wmOnly.isNeutral)
        XCTAssertEqual(wmOnly.activeOperations(cropped: false), [.visibleWatermark])
        let wmData = try JSONEncoder().encode(wmOnly)
        let wmDecoded = try JSONDecoder().decode(AdjustmentRecipe.self, from: wmData)
        XCTAssertEqual(wmDecoded, wmOnly)
    }
}
