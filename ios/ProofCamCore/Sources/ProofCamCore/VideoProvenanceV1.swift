import Foundation
import CryptoKit

/// ProofCam Verified Video V1 Protocol Core (`VideoProvenanceV1.swift`, Milestone H18.2).
///
/// Byte-for-byte cross-language parity with Python `protocol/video_v1.py` and Browser JS
/// `verifier/video_verify.js`:
/// - Single `ReceiptV1` (`v: 1`, `visibility: "private"`, `evidence.mode: "encrypted_v1"`),
///   adding explicit `capture.media_kind = "video"` and `capture.video_policy_v = 1`.
/// - Single Secure Enclave ES256 signature and single Apple App Attest assertion per video clip.
/// - Per-second `VideoSegmentV1` Merkle root (`proofcam-video-seg-v1` / `proofcam-video-node-v1`).
/// - Precomputed native-resolution temporal-coherent TileWM v2.1 luma delta field (`[Int8]`)
///   preserving canonical `CANON_SHORT_EDGE = 1024` spatial-frequency period with `219/255`
///   video-range scaling for NV12 `kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange` Y-plane embedding.
public enum ProofCamVideoV1 {
    public static let videoPolicyVersion: Int = 1
    public static let watermarkSchemeId: String = "proofcam-tilewm-v2.1-video"
    public static let maxDurationMs: Int = 30_000
    public static let maxSegments: Int = 30
    public static let maxReceiptBytes: Int = 14_336 // Hard 14 KiB budget (< 16 KiB protocol cap)
    public static let defaultVideoWatermarkAlpha: Double = 1.65

    private static let leafDomain = Data("proofcam-video-seg-v1".utf8)
    private static let nodeDomain = Data("proofcam-video-node-v1".utf8)
    private static let tileSize = 128
    private static let canonShortEdge = 1024

    public enum VideoError: LocalizedError {
        case tooManySegments(Int)
        case emptySegments
        case invalidDescriptorLength(Int)
        case receiptExceedsBudget(Int, Int)
        case invalidDimensions(Int, Int)

        public var errorDescription: String? {
            switch self {
            case .tooManySegments(let n):
                return "Video exceeds max \(maxSegments) segments (got \(n))."
            case .emptySegments:
                return "Video must contain at least 1 segment."
            case .invalidDescriptorLength(let n):
                return "Expected 136-byte proofcam-msgrid-v2.2 visual descriptor (got \(n))."
            case .receiptExceedsBudget(let actual, let limit):
                return "VideoReceiptV1 (\(actual)B) exceeds \(limit)B protocol budget."
            case .invalidDimensions(let w, let h):
                return "Invalid video dimensions \(w)x\(h)."
            }
        }
    }

    public struct Segment: Codable, Sendable, Equatable {
        public let idx: Int
        public let startMs: Int
        public let endMs: Int
        public let anchorMs: Int
        public let visualDesc: Data // 136 bytes proofcam-msgrid-v2.2
        public let depthEvidence: DepthEvidence

        public init(
            idx: Int,
            startMs: Int,
            endMs: Int,
            anchorMs: Int,
            visualDesc: Data,
            depthEvidence: DepthEvidence = .unavailable
        ) {
            self.idx = idx
            self.startMs = startMs
            self.endMs = endMs
            self.anchorMs = anchorMs
            self.visualDesc = visualDesc
            self.depthEvidence = depthEvidence
        }

        public func toCBORValue() -> CanonicalCBOR.Value {
            .map([
                (.text("i"), .int(idx)),
                (.text("s"), .int(startMs)),
                (.text("e"), .int(endMs)),
                (.text("a"), .int(anchorMs)),
                (.text("vd"), .bytes(visualDesc)),
                (.text("de"), .text(depthEvidence.rawValue)),
            ])
        }
    }

    public struct SignedVideoArtifacts: Sendable {
        public let receiptCOSE: Data
        public let localStatementCOSE: Data
        public let secret: Data
        public let lookupID: Data
        public let timelineMerkleRoot: Data
    }

    /// Deterministic SHA-256 Merkle root over canonical CBOR `VideoSegmentV1` records.
    /// Byte-for-byte identical to Python `compute_timeline_merkle_root` and JS `computeVideoTimelineMerkleRoot`.
    public static func computeTimelineMerkleRoot(segments: [Segment]) -> Data {
        if segments.isEmpty {
            var emptyIn = Data(leafDomain)
            emptyIn.append(0x00)
            return Data(SHA256.hash(data: emptyIn))
        }
        var level: [Data] = segments.map { seg in
            var input = Data(leafDomain)
            input.append(CanonicalCBOR.encode(seg.toCBORValue()))
            return Data(SHA256.hash(data: input))
        }
        while level.count > 1 {
            var next: [Data] = []
            next.reserveCapacity((level.count + 1) / 2)
            var i = 0
            while i < level.count {
                let left = level[i]
                let right = (i + 1 < level.count) ? level[i + 1] : left
                var input = Data(nodeDomain)
                input.append(left)
                input.append(right)
                next.append(Data(SHA256.hash(data: input)))
                i += 2
            }
            level = next
        }
        return level[0]
    }

    /// Precomputes ONE native-resolution temporal-coherent TileWM v2.1 luma delta field (`[Int8]`, `width * height`).
    ///
    /// Preserves canonical spatial-frequency period (`CANON_SHORT_EDGE = 1024`, i.e. 135px on 1080p,
    /// 90px on 720p) so existing photo & browser `decodeTileWatermarkV2` decodes video frames directly.
    /// Set `videoRange: true` for iOS NV12 `kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange` (`219/255` scaling).
    public static func precomputeLumaDeltaField(
        width: Int,
        height: Int,
        secret: Data,
        alpha: Double = defaultVideoWatermarkAlpha,
        videoRange: Bool = true
    ) throws -> [Int8] {
        guard width > 0, height > 0 else {
            throw VideoError.invalidDimensions(width, height)
        }
        let tile = ProofCamTileWatermarkV2.buildPayloadTile(secret: secret)
        let shortEdge = Double(min(width, height))
        let scaleToCanon = Double(canonShortEdge) / max(1.0, shortEdge)
        let cw = max(tileSize, Int((Double(width) * scaleToCanon).rounded()))
        let ch = max(tileSize, Int((Double(height) * scaleToCanon).rounded()))

        var tiledCanon = [Double](repeating: 0.0, count: cw * ch)
        for y in 0..<ch {
            let tyOff = (y % tileSize) * tileSize
            let rowOff = y * cw
            for x in 0..<cw {
                tiledCanon[rowOff + x] = tile[tyOff + (x % tileSize)]
            }
        }

        let native: [Double]
        if cw == width && ch == height {
            native = tiledCanon
        } else {
            native = ProofCamTileWatermarkV2.bilinearResize(tiledCanon, sw: cw, sh: ch, dw: width, dh: height)
        }

        let gain = alpha * (videoRange ? (219.0 / 255.0) : 1.0)
        var out = [Int8](repeating: 0, count: width * height)
        for i in 0..<(width * height) {
            let scaled = max(-7.0, min(7.0, native[i] * gain))
            out[i] = Int8(scaled.rounded())
        }
        return out
    }

    /// Applies a precomputed `[Int8]` luma delta field onto a single-plane NV12 Y-channel buffer,
    /// respecting arbitrary `srcBytesPerRow` / `dstBytesPerRow` stride padding.
    public static func applyLumaDeltaPlane(
        srcY: UnsafePointer<UInt8>,
        srcBytesPerRow: Int,
        dstY: UnsafeMutablePointer<UInt8>,
        dstBytesPerRow: Int,
        width: Int,
        height: Int,
        deltaField: [Int8],
        videoRange: Bool = true
    ) {
        precondition(deltaField.count == width * height, "Delta field dimensions mismatch")
        let minY = videoRange ? 16 : 0
        let maxY = videoRange ? 235 : 255
        deltaField.withUnsafeBufferPointer { deltaBuf in
            guard let dBase = deltaBuf.baseAddress else { return }
            for y in 0..<height {
                let sRow = srcY.advanced(by: y * srcBytesPerRow)
                let dRow = dstY.advanced(by: y * dstBytesPerRow)
                let fRow = dBase.advanced(by: y * width)
                for x in 0..<width {
                    let val = Int(sRow[x]) + Int(fRow[x])
                    dRow[x] = UInt8(val < minY ? minY : (val > maxY ? maxY : val))
                }
            }
        }
    }

    /// Signs `LocalVideoStatementV1` + encrypts `PrivateVideoEvidenceV1` + signs `VideoReceiptV1` (`COSE_Sign1`).
    public static func buildSignedVideoReceiptV1(
        creatorID: Data,
        signer: ProofCamDeviceSigner,
        challengeID: Data,
        capturedAtISO: String,
        cameraMode: CameraMode,
        overallDepthEvidence: DepthEvidence,
        depthPolicyVersion: Int = 2,
        finalMP4Sha256: Data,
        width: Int,
        height: Int,
        durationMs: Int,
        nominalFPS: Int,
        codec: String = "h264",
        audioPresent: Bool,
        segments: [Segment],
        secret: Data? = nil,
        nonce: Data? = nil
    ) throws -> SignedVideoArtifacts {
        guard !segments.isEmpty else { throw VideoError.emptySegments }
        guard segments.count <= maxSegments else { throw VideoError.tooManySegments(segments.count) }
        for seg in segments {
            guard seg.visualDesc.count == 136 else {
                throw VideoError.invalidDescriptorLength(seg.visualDesc.count)
            }
        }

        let capSecret = try secret ?? ProofCamCapability.generateSecret()
        let keys = try ProofCamCapability.deriveKeys(from: capSecret)
        let merkleRoot = computeTimelineMerkleRoot(segments: segments)

        let localStmtPayload = CanonicalCBOR.encode(.map([
            (.text("v"), .int(1)),
            (.text("type"), .text("local_video_capture_statement_v1")),
            (.text("creator_id"), .bytes(creatorID)),
            (.text("device_key_id"), .bytes(signer.deviceKeyID)),
            (.text("lookup_id"), .bytes(keys.lookupID)),
            (.text("final_sha256"), .bytes(finalMP4Sha256)),
            (.text("timeline_merkle_root"), .bytes(merkleRoot)),
            (.text("duration_ms"), .int(durationMs)),
            (.text("camera_mode"), .text(cameraMode.rawValue)),
            (.text("depth_evidence"), .text(overallDepthEvidence.rawValue)),
            (.text("captured_at_claimed"), .text(capturedAtISO)),
        ]))
        let localStmtCOSE = try CanonicalCBOR.signCOSE1(payload: localStmtPayload, signer: signer)
        let localStmtSha = Data(SHA256.hash(data: localStmtCOSE))

        let evCBOR = CanonicalCBOR.encode(.map([
            (.text("media_type"), .text("video/mp4")),
            (.text("final_sha256"), .bytes(finalMP4Sha256)),
            (.text("local_statement_cose_sha256"), .bytes(localStmtSha)),
            (.text("width"), .int(width)),
            (.text("height"), .int(height)),
            (.text("duration_ms"), .int(durationMs)),
            (.text("nominal_fps"), .int(nominalFPS)),
            (.text("codec"), .text(codec)),
            (.text("audio_present"), .bool(audioPresent)),
            (.text("timeline_policy_v"), .int(videoPolicyVersion)),
            (.text("segment_duration_ms"), .int(1000)),
            (.text("segment_count"), .int(segments.count)),
            (.text("timeline_merkle_root"), .bytes(merkleRoot)),
            (.text("depth_summary"), .map([
                (.text("policy_v"), .int(depthPolicyVersion)),
                (.text("overall_depth_evidence"), .text(overallDepthEvidence.rawValue)),
            ])),
            (.text("segments"), .array(segments.map { $0.toCBORValue() })),
        ]))

        let aad = CanonicalCBOR.encode(.array([
            .text(ProofCamCapability.aadDomain),
            .bytes(keys.lookupID),
            .bytes(creatorID),
            .bytes(signer.deviceKeyID),
        ]))
        let (encNonce, ciphertext) = try ProofCamCapability.encryptPrivateEvidence(
            plaintextCBOR: evCBOR,
            key: keys.encryptionKey,
            aadCBOR: aad,
            nonce: nonce
        )

        let receiptPayload = CanonicalCBOR.encode(.map([
            (.text("v"), .int(1)),
            (.text("lookup_id"), .bytes(keys.lookupID)),
            (.text("creator_id"), .bytes(creatorID)),
            (.text("device_key_id"), .bytes(signer.deviceKeyID)),
            (.text("visibility"), .text(ReceiptVisibility.private.rawValue)),
            (.text("capture"), .map([
                (.text("source"), .text("in_app_camera")),
                (.text("media_kind"), .text("video")),
                (.text("video_policy_v"), .int(videoPolicyVersion)),
                (.text("camera_mode"), .text(cameraMode.rawValue)),
                (.text("depth_evidence"), .text(overallDepthEvidence.rawValue)),
                (.text("depth_policy_v"), .int(depthPolicyVersion)),
                (.text("processing"), .map([
                    (.text("policy"), .text(ProcessingPolicy.cameraPipelineOnly.rawValue)),
                    (.text("operations"), .array([])),
                    (.text("generative_processing"), .bool(false)),
                    (.text("external_import"), .bool(false)),
                ])),
            ])),
            (.text("watermark"), .map([
                (.text("scheme"), .text(watermarkSchemeId)),
                (.text("payload_bits"), .int(128)),
            ])),
            (.text("freshness"), .map([
                (.text("challenge_id"), .bytes(challengeID)),
                (.text("captured_at_claimed"), .text(capturedAtISO)),
            ])),
            (.text("evidence"), .map([
                (.text("mode"), .text("encrypted_v1")),
                (.text("nonce"), .bytes(encNonce)),
                (.text("ciphertext"), .bytes(ciphertext)),
            ])),
        ]))
        let receiptCOSE = try CanonicalCBOR.signCOSE1(payload: receiptPayload, signer: signer)
        guard receiptCOSE.count <= maxReceiptBytes else {
            throw VideoError.receiptExceedsBudget(receiptCOSE.count, maxReceiptBytes)
        }
        return SignedVideoArtifacts(
            receiptCOSE: receiptCOSE,
            localStatementCOSE: localStmtCOSE,
            secret: capSecret,
            lookupID: keys.lookupID,
            timelineMerkleRoot: merkleRoot
        )
    }

    /// Cryptographically verifies a `LocalVideoStatementV1` COSE_Sign1 before promoting an
    /// offline archived video clip to online registration.
    public static func verifyLocalVideoStatementV1(
        cose: Data,
        expectedDevicePubkeySEC1: Data,
        expectedDeviceKeyID: Data,
        expectedCreatorID: Data,
        expectedLookupID: Data,
        expectedFinalSha256: Data,
        expectedMerkleRoot: Data
    ) throws {
        let verified: VerifiedCOSESign1
        do {
            verified = try COSESign1Verifier.verifyES256(
                cose,
                publicKeySEC1: expectedDevicePubkeySEC1,
                expectedKeyID: expectedDeviceKeyID
            )
        } catch COSESign1Error.invalidSignature {
            throw ProofCamLocalCaptureStatement.StatementError.invalidSignature
        } catch COSESign1Error.keyIDMismatch {
            throw ProofCamLocalCaptureStatement.StatementError.fieldMismatch("Protected alg/kid mismatch")
        } catch {
            throw ProofCamLocalCaptureStatement.StatementError.invalidStructure(error.localizedDescription)
        }
        let map: [String: CanonicalCBOR.Value]
        do {
            map = try BoundedCBORDecoder.stringMap(verified.payload)
        } catch {
            throw ProofCamLocalCaptureStatement.StatementError.invalidStructure("Payload must be a string-keyed CBOR map")
        }
        guard case .uint(1) = map["v"],
              case .text("local_video_capture_statement_v1") = map["type"],
              case .bytes(let cid) = map["creator_id"], cid == expectedCreatorID,
              case .bytes(let dkid) = map["device_key_id"], dkid == expectedDeviceKeyID,
              case .bytes(let lid) = map["lookup_id"], lid == expectedLookupID,
              case .bytes(let fsha) = map["final_sha256"], fsha == expectedFinalSha256,
              case .bytes(let mroot) = map["timeline_merkle_root"], mroot == expectedMerkleRoot else {
            throw ProofCamLocalCaptureStatement.StatementError.fieldMismatch("Local video statement fields do not match archived clip")
        }
    }
}
