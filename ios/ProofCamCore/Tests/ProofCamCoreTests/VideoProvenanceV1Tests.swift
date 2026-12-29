import XCTest
import CryptoKit
@testable import ProofCamCore

private final class TestP256Signer: ProofCamDeviceSigner, @unchecked Sendable {
    private let key = P256.Signing.PrivateKey()
    let isHardwareBacked = false
    var publicKeySEC1Uncompressed: Data { key.publicKey.x963Representation }
    var deviceKeyID: Data { Data(SHA256.hash(data: publicKeySEC1Uncompressed).prefix(16)) }
    func signES256Raw(signingInput: Data) throws -> Data {
        try key.signature(for: signingInput).rawRepresentation
    }
}

final class VideoProvenanceV1Tests: XCTestCase {
    private func hexToData(_ hex: String) -> Data {
        var data = Data()
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let next = hex.index(idx, offsetBy: 2)
            if let byte = UInt8(hex[idx..<next], radix: 16) {
                data.append(byte)
            }
            idx = next
        }
        return data
    }

    private func loadGoldenVectors() throws -> [String: Any] {
        // Walk up from this test file to repo root -> protocol/test-vectors/video-v1/video_v1_vectors.json
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let candidate = dir.appendingPathComponent("protocol/test-vectors/video-v1/video_v1_vectors.json")
            if FileManager.default.fileExists(atPath: candidate.path) {
                let raw = try Data(contentsOf: candidate)
                return try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any])
            }
            dir = dir.deletingLastPathComponent()
        }
        throw NSError(domain: "VideoProvenanceV1Tests", code: 1, userInfo: [NSLocalizedDescriptionKey: "video_v1_vectors.json not found"])
    }

    func testTimelineMerkleRootAndLumaDeltaMatchPythonGoldenVector() throws {
        let vec = try loadGoldenVectors()
        let segArr = try XCTUnwrap(vec["segments"] as? [[String: Any]])
        let segments: [ProofCamVideoV1.Segment] = try segArr.map { d in
            let idx = try XCTUnwrap(d["idx"] as? Int)
            let startMs = try XCTUnwrap(d["start_ms"] as? Int)
            let endMs = try XCTUnwrap(d["end_ms"] as? Int)
            let anchorMs = try XCTUnwrap(d["anchor_ms"] as? Int)
            let descHex = try XCTUnwrap(d["visual_desc_hex"] as? String)
            let depthRaw = try XCTUnwrap(d["depth_evidence"] as? String)
            return ProofCamVideoV1.Segment(
                idx: idx,
                startMs: startMs,
                endMs: endMs,
                anchorMs: anchorMs,
                visualDesc: hexToData(descHex),
                depthEvidence: DepthEvidence(rawValue: depthRaw) ?? .unavailable
            )
        }

        let expectedRoot = hexToData(try XCTUnwrap(vec["timeline_merkle_root_hex"] as? String))
        let computedRoot = ProofCamVideoV1.computeTimelineMerkleRoot(segments: segments)
        XCTAssertEqual(computedRoot, expectedRoot, "Swift VideoTimelineV1 Merkle root must match Python byte-for-byte")

        // Verify NV12 video-range luma delta field spot-checks at real 1080p match Python within ±1 rounding
        let secret = hexToData(try XCTUnwrap(vec["secret_hex"] as? String))
        let delta = try ProofCamVideoV1.precomputeLumaDeltaField(
            width: 1080,
            height: 1920,
            secret: secret,
            alpha: ProofCamVideoV1.defaultVideoWatermarkAlpha,
            videoRange: true
        )
        XCTAssertEqual(delta.count, 1080 * 1920)
        let samples = try XCTUnwrap(vec["delta_1080x1920_video_range_samples"] as? [String: Any])
        let coords = try XCTUnwrap(samples["coords"] as? [[Int]])
        let expectedVals = try XCTUnwrap(samples["values_i8"] as? [Int])
        for (pair, exp) in zip(coords, expectedVals) {
            let y = pair[0], x = pair[1]
            let got = Int(delta[y * 1080 + x])
            XCTAssertLessThanOrEqual(abs(got - exp), 1, "Delta mismatch at (\(y),\(x)): got \(got) vs Python \(exp)")
        }
    }

    func testWorstCase30SecondVideoReceiptFitsUnder14KiBAndVerifies() throws {
        let signer = TestP256Signer()
        let creatorID = hexToData("11223344556677889900aabbccddeeff")
        let challengeID = hexToData("aabbccddeeff00112233445566778899")
        let mp4Sha = Data(repeating: 0x33, count: 32)
        let segments = (0..<30).map { i in
            ProofCamVideoV1.Segment(
                idx: i,
                startMs: i * 1000,
                endMs: (i + 1) * 1000,
                anchorMs: i * 1000 + 500,
                visualDesc: Data((0..<136).map { UInt8((i * 17 + $0) & 0xFF) }),
                depthEvidence: .consistentWith3DScene
            )
        }

        let built = try ProofCamVideoV1.buildSignedVideoReceiptV1(
            creatorID: creatorID,
            signer: signer,
            challengeID: challengeID,
            capturedAtISO: "2026-12-27T18:00:00Z",
            cameraMode: .frontTrueDepth,
            overallDepthEvidence: .consistentWith3DScene,
            finalMP4Sha256: mp4Sha,
            width: 1080,
            height: 1920,
            durationMs: 30_000,
            nominalFPS: 30,
            audioPresent: true,
            segments: segments
        )
        XCTAssertLessThanOrEqual(built.receiptCOSE.count, ProofCamVideoV1.maxReceiptBytes)
        XCTAssertEqual(built.timelineMerkleRoot.count, 32)

        // Verify local video statement COSE_Sign1 continuity
        try ProofCamVideoV1.verifyLocalVideoStatementV1(
            cose: built.localStatementCOSE,
            expectedDevicePubkeySEC1: signer.publicKeySEC1Uncompressed,
            expectedDeviceKeyID: signer.deviceKeyID,
            expectedCreatorID: creatorID,
            expectedLookupID: built.lookupID,
            expectedFinalSha256: mp4Sha,
            expectedMerkleRoot: built.timelineMerkleRoot
        )

        // Verify tampering with expected Merkle root fails closed!
        var badRoot = built.timelineMerkleRoot
        badRoot[0] ^= 0xFF
        XCTAssertThrowsError(try ProofCamVideoV1.verifyLocalVideoStatementV1(
            cose: built.localStatementCOSE,
            expectedDevicePubkeySEC1: signer.publicKeySEC1Uncompressed,
            expectedDeviceKeyID: signer.deviceKeyID,
            expectedCreatorID: creatorID,
            expectedLookupID: built.lookupID,
            expectedFinalSha256: mp4Sha,
            expectedMerkleRoot: badRoot
        ))
    }

    func testNV12PlaneApplyRespectsStrideAndVideoRangeBounds() throws {
        let width = 16, height = 8
        let srcStride = 24, dstStride = 32
        var src = [UInt8](repeating: 16, count: srcStride * height)
        var dst = [UInt8](repeating: 0, count: dstStride * height)
        // Put high-luma pixels at row 3 so clamping at 235 is tested
        for x in 0..<width { src[3 * srcStride + x] = 234 }
        let delta = [Int8](repeating: 5, count: width * height)

        src.withUnsafeBufferPointer { sPtr in
            dst.withUnsafeMutableBufferPointer { dPtr in
                ProofCamVideoV1.applyLumaDeltaPlane(
                    srcY: sPtr.baseAddress!,
                    srcBytesPerRow: srcStride,
                    dstY: dPtr.baseAddress!,
                    dstBytesPerRow: dstStride,
                    width: width,
                    height: height,
                    deltaField: delta,
                    videoRange: true
                )
            }
        }
        XCTAssertEqual(dst[0], 21)
        XCTAssertEqual(dst[3 * dstStride + 5], 235, "Video-range Y must clamp to 235")
        XCTAssertEqual(dst[width], 0, "Padding bytes past width must remain untouched")
    }
}
