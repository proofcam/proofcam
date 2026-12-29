import XCTest
import CryptoKit
@testable import ProofCamCore

/// Milestone H29.5.1 Pure Swift Video Timeline Alignment & Temporal Accumulator Unit Tests.
/// Covers:
/// 1. Exact segment planning parity (1s, 4.05s, 4.15s, 30s)
/// 2. Full strong video match (all sampled anchors matching)
/// 3. Trimmed clip with +170 ms fractional edit-list drift resolved cleanly via H18.7 global fractional refinement
/// 4. Mid-recording splice stays `.visualDifferences` even after global fractional refinement (no per-frame cherry-picking!)
/// 5. Static/repetitive ambiguous trim omits source timestamps (`sourceStartMs == nil`, `.ambiguousVideoMatch`)
/// 6. One-second derivative clip returns `.inconclusive` (`limitedEvidence == true`)
/// 7. `VideoTemporalAccumulator` recovers TileWM v2.1 across noisy frames
final class VideoTimelineMatcherTests: XCTestCase {
    private func makeSceneRGBA(seed: Int, width: Int = 256, height: Int = 256) -> [UInt8] {
        var rgba = [UInt8](repeating: 255, count: width * height * 4)
        for r in 0..<height {
            for c in 0..<width {
                let p = (r * width + c) * 4
                let cx = Double(c) / Double(width)
                let cy = Double(r) / Double(height)
                let phase = Double(seed) * 1.17
                // Rich distinct low/mid spatial structure per second so each second has a unique 136B descriptor!
                let box = ((r / 32 + seed) % 3 == 0 && (c / 32 + seed * 2) % 3 == 0) ? 75.0 : 0.0
                let wave = 110.0
                    + 55.0 * sin(cx * Double(3 + (seed % 5)) * .pi + phase)
                    + 45.0 * cos(cy * Double(2 + ((seed * 3) % 4)) * .pi - phase * 0.7)
                    + box
                let y = UInt8(max(0, min(255, Int(wave.rounded()))))
                rgba[p] = y
                rgba[p + 1] = y
                rgba[p + 2] = y
                rgba[p + 3] = 255
            }
        }
        return rgba
    }

    private func descriptorForScene(seed: Int, noise: Int = 0) -> Data {
        var rgba = makeSceneRGBA(seed: seed)
        if noise != 0 {
            for i in stride(from: 0, to: rgba.count, by: 4) {
                let v = max(0, min(255, Int(rgba[i]) + noise))
                rgba[i] = UInt8(v)
                rgba[i + 1] = UInt8(v)
                rgba[i + 2] = UInt8(v)
            }
        }
        let luma = ProofCamCanonicalImage.rgbaToLuma(rgba, width: 256, height: 256)
        return ProofCamVisualDescriptor.computeFromLuma(luma, width: 256, height: 256)
    }

    private func makeReferenceSegments(seeds: [Int]) -> [ProofCamVideoV1.Segment] {
        seeds.enumerated().map { idx, s in
            ProofCamVideoV1.Segment(
                idx: idx,
                startMs: idx * 1000,
                endMs: (idx + 1) * 1000,
                anchorMs: idx * 1000 + 500,
                visualDesc: descriptorForScene(seed: s),
                depthEvidence: .consistentWith3DScene
            )
        }
    }

    func testSegmentPlanExactParityWithBrowserRules() {
        XCTAssertEqual(VideoAnchorPlan.planSegments(durationMs: 1000).count, 1)
        XCTAssertEqual(VideoAnchorPlan.planSegments(durationMs: 4050).count, 4) // rem < 100ms omitted
        XCTAssertEqual(VideoAnchorPlan.planSegments(durationMs: 4150).count, 5) // rem >= 100ms included
        XCTAssertEqual(VideoAnchorPlan.planSegments(durationMs: 30_000).count, 30)
        XCTAssertEqual(VideoAnchorPlan.planSegments(durationMs: 35_000).count, 30)
    }

    func testFullStrongMatchTrimmedDriftRefinementSpliceAmbiguousAndShortDerivative() async throws {
        let refSeeds = [10, 20, 30, 40, 50, 60] // 6 distinct seconds
        let refSegments = makeReferenceSegments(seeds: refSeeds)

        // 1. Full 6s recompressed derivative -> 🔵 .strongVisualMatch!
        let fullCand = refSeeds.map { descriptorForScene(seed: $0, noise: 2) }
        let fullEval = VideoTimelineMatcher.alignAndEvaluate(
            candidateDescriptors: fullCand,
            referenceSegments: refSegments,
            sourceDurationMs: 6000,
            candidateDurationMs: 6000,
            originalAudioPresent: true
        )
        XCTAssertEqual(fullEval.verdict, .strongVisualMatch)
        XCTAssertEqual(fullEval.matchedCount, 6)
        XCTAssertEqual(fullEval.sourceStartMs, 0)
        XCTAssertEqual(fullEval.sourceEndMs, 6000)
        XCTAssertEqual(fullEval.audioIntegrity, .unverifiedDerivative(originalAudioPresent: true))

        // 2. Trimmed clip (seconds 2..5 = seeds [30, 40, 50]) WITH +170 ms edit-list fractional drift!
        // Coarse pass hits transitional mismatch at second 1 (simulated by wrong descriptor at coarse time),
        // while Stage 2 coherent global fractional shift (deltaMs = +167) matches ALL 3 segments cleanly!
        let coarseDrifted = [
            descriptorForScene(seed: 30, noise: 2),
            descriptorForScene(seed: 999), // simulates wrong frame due to +170ms boundary drift
            descriptorForScene(seed: 50, noise: 2),
        ]
        let coarseTrim = VideoTimelineMatcher.alignAndEvaluate(
            candidateDescriptors: coarseDrifted,
            referenceSegments: refSegments,
            sourceDurationMs: 6000,
            candidateDurationMs: 3000,
            originalAudioPresent: true
        )
        XCTAssertEqual(coarseTrim.verdict, .visualDifferences)
        XCTAssertEqual(coarseTrim.rawBestOffset, 2)

        // Synthetic timeline sampler: true candidate time `t` corresponds to source time `t + 2000 + 170`!
        let refinedTrim = try await VideoTimelineMatcher.refineWithSignedAnchors(
            coarse: coarseTrim,
            referenceSegments: refSegments,
            candidateDurationMs: 3000,
            originalAudioPresent: true,
            sampleDescriptorAtMs: { targetMs in
                let sourceMs = targetMs + 2170
                let segIdx = sourceMs / 1000
                guard segIdx >= 0 && segIdx < refSeeds.count else { return nil }
                // Exact anchor hits when within 80ms of seg center `segIdx * 1000 + 500`
                let distFromCenter = abs(sourceMs - (segIdx * 1000 + 500))
                if distFromCenter <= 80 {
                    return (self.descriptorForScene(seed: refSeeds[segIdx], noise: 1), targetMs)
                }
                return (self.descriptorForScene(seed: 999), targetMs)
            }
        )
        XCTAssertEqual(refinedTrim.verdict, .partialVideoMatch)
        XCTAssertEqual(refinedTrim.matchedCount, 3)
        XCTAssertEqual(refinedTrim.fractionalShiftMs, 167)
        XCTAssertEqual(refinedTrim.sourceStartMs, 2167)
        XCTAssertEqual(refinedTrim.sourceEndMs, 5167)
        XCTAssertTrue(refinedTrim.detail.contains("00:02.1–00:05.1"))
        XCTAssertTrue(refinedTrim.detail.contains("Audio has not been independently verified"))

        // 3. Mid-recording splice (second 3 replaced with foreign scene 888 at ALL fractional shifts!)
        // Stage 2 global refinement MUST NOT cherry-pick away the splice -> stays 🟠 .visualDifferences!
        let splicedCand = [
            descriptorForScene(seed: 10),
            descriptorForScene(seed: 20),
            descriptorForScene(seed: 30),
            descriptorForScene(seed: 888), // spliced!
            descriptorForScene(seed: 50),
            descriptorForScene(seed: 60),
        ]
        let coarseSplice = VideoTimelineMatcher.alignAndEvaluate(
            candidateDescriptors: splicedCand,
            referenceSegments: refSegments,
            sourceDurationMs: 6000,
            candidateDurationMs: 6000
        )
        let refinedSplice = try await VideoTimelineMatcher.refineWithSignedAnchors(
            coarse: coarseSplice,
            referenceSegments: refSegments,
            candidateDurationMs: 6000,
            sampleDescriptorAtMs: { targetMs in
                let idx = max(0, min(5, targetMs / 1000))
                return (splicedCand[idx], targetMs)
            }
        )
        XCTAssertEqual(refinedSplice.verdict, .visualDifferences)
        XCTAssertEqual(refinedSplice.differingSegments, [3])
        XCTAssertTrue(refinedSplice.detail.contains("00:03–00:04"))

        // 4. Static / repetitive ambiguous trim (identical scene across all 6 seconds, 3s trim!)
        let staticRefs = makeReferenceSegments(seeds: [42, 42, 42, 42, 42, 42])
        let staticTrim = VideoTimelineMatcher.alignAndEvaluate(
            candidateDescriptors: [descriptorForScene(seed: 42), descriptorForScene(seed: 42), descriptorForScene(seed: 42)],
            referenceSegments: staticRefs,
            sourceDurationMs: 6000,
            candidateDurationMs: 3000
        )
        XCTAssertEqual(staticTrim.verdict, .ambiguousVideoMatch)
        XCTAssertTrue(staticTrim.alignmentAmbiguous)
        XCTAssertNil(staticTrim.sourceStartMs, "Ambiguous alignment MUST omit precise source start timestamp")
        XCTAssertNil(staticTrim.sourceEndMs, "Ambiguous alignment MUST omit precise source end timestamp")

        // 5. 1-second derivative clip -> ⚪ .inconclusive (`limitedEvidence == true`)
        let oneSec = VideoTimelineMatcher.alignAndEvaluate(
            candidateDescriptors: [descriptorForScene(seed: 30)],
            referenceSegments: refSegments,
            sourceDurationMs: 6000,
            candidateDurationMs: 1000
        )
        XCTAssertEqual(oneSec.verdict, .inconclusive)
        XCTAssertTrue(oneSec.limitedEvidence)
    }

    func testVideoTemporalAccumulatorRecoversTileWatermarkAcrossNoisyFrames() throws {
        let w = 512, h = 512
        let secret = Data((0..<16).map { UInt8(0xA0 + $0) })
        let delta = try ProofCamVideoV1.precomputeLumaDeltaField(width: w, height: h, secret: secret, alpha: 2.2, videoRange: false)

        var acc = VideoTemporalAccumulator(width: w, height: h, totalExpectedFrames: 4)!
        for f in 0..<4 {
            var rgba = [UInt8](repeating: 255, count: w * h * 4)
            var rng: UInt64 = UInt64(0x12345678 + f * 7919)
            for i in 0..<(w * h) {
                rng = rng &* 6364136223846793005 &+ 1442695040888963407
                let noise = Double(Int((rng >> 33) % 9) - 4)
                let base = 128.0 + Double(delta[i]) + noise
                let y = UInt8(max(0, min(255, Int(base.rounded()))))
                let p = i * 4
                rgba[p] = y
                rgba[p + 1] = y
                rgba[p + 2] = y
                rgba[p + 3] = 255
            }
            acc.addFrame(rgba: rgba, frameIndex: f)
        }
        let recovered = acc.decodeCoherentWatermark()
        XCTAssertNotNil(recovered)
        XCTAssertEqual(recovered?.result.payload, secret)
    }

    /// H29.5.1 P0 & P1-3 regression suite: incomplete timelines, malformed descriptors, duplicate/non-monotonic timestamps,
    /// partial-second 6.2s duration formatting, refinement cancellation, and exact-file zero-descriptor fast path!
    func testDerivativeEvidenceCompletenessTimestampIntegrityPartialFormattingAndCancellation() async throws {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        var foundURL: URL? = nil
        for _ in 0..<8 {
            let cand = dir.appendingPathComponent("protocol/test-vectors/passport-v1")
            if FileManager.default.fileExists(atPath: cand.path) { foundURL = cand; break }
            dir.deleteLastPathComponent()
        }
        let pDir = try XCTUnwrap(foundURL)
        let rootsObj = try JSONSerialization.jsonObject(with: Data(contentsOf: pDir.appendingPathComponent("trust/fixture-public-roots.json"))) as! [String: Any]
        var serviceRoots: [String: ProofCamAcceptanceVerifier.PinnedServiceRoot] = [:]
        for (kid, raw) in (rootsObj["service_roots"] as! [String: [String: Any]]) {
            serviceRoots[kid] = .init(keyIDHex: kid, label: raw["label"] as! String, isDevelopmentRoot: raw["is_development_root"] as! Bool, publicKeySEC1Hex: raw["pubkey_sec1_hex"] as! String)
        }
        let policy = PassportTrustPolicy(
            environment: .development,
            serviceRoots: serviceRoots,
            allowedLogIDs: Set(rootsObj["allowed_log_ids"] as! [String])
        )
        let videoJSON = try Data(contentsOf: pDir.appendingPathComponent("video/passport.proofcam.json"))
        let videoExp = try JSONSerialization.jsonObject(with: Data(contentsOf: pDir.appendingPathComponent("video/expected-findings.json"))) as! [String: Any]
        func hex(_ s: String) -> Data {
            var out = Data(); var idx = s.startIndex
            while idx < s.endIndex {
                let n = s.index(idx, offsetBy: 2)
                out.append(UInt8(s[idx..<n], radix: 16)!)
                idx = n
            }
            return out
        }
        let secret = hex(videoExp["capability_secret_hex"] as! String)
        let exactSha = hex(videoExp["final_sha256_hex"] as! String)
        let diffSha = Data(repeating: 0xCC, count: 32)
        let validDesc = descriptorForScene(seed: 10)

        // 1. Exact-file fast path STILL works with ZERO descriptors!
        let exactZero = try await OfflineMediaVerifier.verifyVideo(
            fileSHA256: exactSha,
            durationMs: 3000,
            passportJSON: videoJSON,
            capability: .suppliedSecret(secret),
            trustPolicy: policy,
            candidateDescriptors: []
        )
        XCTAssertEqual(exactZero.verdict, .exactFile)
        XCTAssertTrue(exactZero.attribution.showCreatorAttribution)

        // 2. 30-second declared duration with only 2 descriptors -> FAILS CLOSED (.inconclusive, no attribution)!
        let incomplete30s = try await OfflineMediaVerifier.verifyVideo(
            fileSHA256: diffSha,
            durationMs: 30_000,
            passportJSON: videoJSON,
            capability: .suppliedSecret(secret),
            trustPolicy: policy,
            candidateDescriptors: [validDesc, validDesc]
        )
        XCTAssertEqual(incomplete30s.verdict, .inconclusive)
        XCTAssertFalse(incomplete30s.attribution.showCreatorAttribution)

        // 3. Invalid descriptor lengths (135 and 137) -> FAILS CLOSED!
        for badLen in [135, 137] {
            let res = try await OfflineMediaVerifier.verifyVideo(
                fileSHA256: diffSha,
                durationMs: 2000,
                passportJSON: videoJSON,
                capability: .suppliedSecret(secret),
                trustPolicy: policy,
                candidateDescriptors: [Data(repeating: 1, count: badLen), validDesc]
            )
            XCTAssertEqual(res.verdict, .inconclusive)
            XCTAssertFalse(res.attribution.showCreatorAttribution)
        }

        // 4. More than 30 descriptors -> FAILS CLOSED!
        let tooMany = try await OfflineMediaVerifier.verifyVideo(
            fileSHA256: diffSha,
            durationMs: 30_000,
            passportJSON: videoJSON,
            capability: .suppliedSecret(secret),
            trustPolicy: policy,
            candidateDescriptors: Array(repeating: validDesc, count: 31)
        )
        XCTAssertEqual(tooMany.verdict, .inconclusive)
        XCTAssertFalse(tooMany.attribution.showCreatorAttribution)

        // 5. Missing final partial segment (6200ms expects 7 segments, supplied 6) -> FAILS CLOSED!
        let missingPartial = try await OfflineMediaVerifier.verifyVideo(
            fileSHA256: diffSha,
            durationMs: 6200,
            passportJSON: videoJSON,
            capability: .suppliedSecret(secret),
            trustPolicy: policy,
            candidateDescriptors: Array(repeating: validDesc, count: 6)
        )
        XCTAssertEqual(missingPartial.verdict, .inconclusive)
        XCTAssertFalse(missingPartial.attribution.showCreatorAttribution)

        // 6. Duplicate observed timestamps (e.g. [500, 500]) & non-monotonic ([1500, 500]) -> FAILS CLOSED!
        let dupObs = try await OfflineMediaVerifier.verifyVideo(
            fileSHA256: diffSha,
            durationMs: 2000,
            passportJSON: videoJSON,
            capability: .suppliedSecret(secret),
            trustPolicy: policy,
            candidateDescriptors: [validDesc, validDesc],
            observedAnchorsMs: [500, 500]
        )
        XCTAssertEqual(dupObs.verdict, .inconclusive)
        XCTAssertFalse(dupObs.attribution.showCreatorAttribution)

        let nonMono = try await OfflineMediaVerifier.verifyVideo(
            fileSHA256: diffSha,
            durationMs: 2000,
            passportJSON: videoJSON,
            capability: .suppliedSecret(secret),
            trustPolicy: policy,
            candidateDescriptors: [validDesc, validDesc],
            observedAnchorsMs: [1500, 500]
        )
        XCTAssertEqual(nonMono.verdict, .inconclusive)
        XCTAssertFalse(nonMono.attribution.showCreatorAttribution)

        // 7. 6.2-second duration formats accurately as 00:06.2 (NOT 00:07!)
        XCTAssertEqual(VideoTimelineMatcher.formatTimecode(milliseconds: 6200), "00:06.2")
        XCTAssertEqual(VideoTimelineMatcher.formatTimecode(milliseconds: 6000), "00:06")

        // 8. Cancellation inside Stage 2 refinement throws CancellationError!
        let refSegs = makeReferenceSegments(seeds: [10, 20, 30])
        let coarse = VideoTimelineMatcher.alignAndEvaluate(
            candidateDescriptors: [descriptorForScene(seed: 10), descriptorForScene(seed: 999), descriptorForScene(seed: 30)],
            referenceSegments: refSegs,
            sourceDurationMs: 3000,
            candidateDurationMs: 3000
        )
        do {
            _ = try await VideoTimelineMatcher.refineWithSignedAnchors(
                coarse: coarse,
                referenceSegments: refSegs,
                candidateDurationMs: 3000,
                sampleDescriptorAtMs: { _ in (validDesc, 500) },
                shouldCancel: { true }
            )
            XCTFail("Expected CancellationError")
        } catch is CancellationError {
            // Expected!
        }
    }
}
