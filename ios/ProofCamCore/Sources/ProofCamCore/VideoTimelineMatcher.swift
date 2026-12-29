import Foundation

/// Pure Swift Video V1 Anchor Planning, Streaming Luminance Accumulation & Two-Stage Global Timeline Alignment
/// (Milestone H29.5.1 — exact parity with `verifier/video_verify.js` H18.7).
///
/// Architectural guarantees:
/// - Zero AVFoundation dependency inside `ProofCamCore` (100% deterministic & testable on Apple Silicon + Linux).
/// - Single-channel Float32 temporal luminance accumulators (~5.9 MiB combined at <= 960px long edge).
/// - Strict two-stage global alignment: coarse integer-second alignment + coherent global fractional-offset
///   refinement (`sourceTime ≈ candidateTime + baseOffsetMs + deltaMs`) evaluated across ALL segments
///   simultaneously — NEVER per-frame cherry-picking!
/// - Preserves exact 3.5 uniqueness margin, 1-anchor limited evidence gate, and honest audio/sampling copy.
public enum AudioIntegrity: Equatable, Sendable {
    case exactVerified(audioPresent: Bool)
    case unverifiedDerivative(originalAudioPresent: Bool)

    public var disclosureText: String {
        switch self {
        case .exactVerified(let present):
            return present
                ? "Original video and audio bytes verified."
                : "Original video bytes verified (recording contains no audio)."
        case .unverifiedDerivative:
            return "Audio has not been independently verified."
        }
    }
}

public struct VideoAnchorSpec: Equatable, Sendable {
    public let index: Int
    public let startMs: Int
    public let endMs: Int
    public let anchorMs: Int

    public var anchorSeconds: Double { Double(anchorMs) / 1000.0 }
}

public enum VideoAnchorPlan {
    public static let maxVideoDurationMs: Int = 30_000
    public static let fractionalOffsetsMs: [Int] = [0, -83, 83, -167, 167, -250, 250]

    /// Exact port of `planVideoSegmentsMs(durationMs)` from `verifier/video_verify.js`.
    public static func planSegments(durationMs: Int) -> [VideoAnchorSpec] {
        let clamped = max(100, min(maxVideoDurationMs, durationMs))
        let fullSecs = clamped / 1000
        let remMs = clamped % 1000
        let segCount = max(1, min(30, fullSecs + (remMs >= 100 ? 1 : 0)))
        var plan: [VideoAnchorSpec] = []
        plan.reserveCapacity(segCount)
        for i in 0..<segCount {
            let startMs = i * 1000
            let endMs = min(clamped, (i + 1) * 1000)
            if endMs <= startMs { break }
            let anchorMs = (startMs + endMs) / 2
            plan.append(VideoAnchorSpec(index: i, startMs: startMs, endMs: endMs, anchorMs: anchorMs))
        }
        return plan
    }
}

/// Bounded-memory single-channel Float32 temporal luminance accumulator for coherent multi-frame
/// TileWM v2.1 watermark recovery on re-encoded videos (~5.9 MiB combined at <= 960px long edge).
public struct VideoTemporalAccumulator: Sendable {
    public let width: Int
    public let height: Int
    public let totalExpectedFrames: Int
    private var sumAll: [Float]
    private var sumFirstHalf: [Float]
    private var sumSecondHalf: [Float]
    public private(set) var countAll: Int = 0
    public private(set) var countFirstHalf: Int = 0
    public private(set) var countSecondHalf: Int = 0

    public init?(width: Int, height: Int, totalExpectedFrames: Int) {
        guard width >= 32, height >= 32, width <= 1080, height <= 1080,
              let pixels = ProofCamDSPBounds.checkedPixelCount(width: width, height: height) else {
            return nil
        }
        self.width = width
        self.height = height
        self.totalExpectedFrames = max(1, totalExpectedFrames)
        self.sumAll = [Float](repeating: 0, count: pixels)
        let enableHalves = totalExpectedFrames >= 4
        self.sumFirstHalf = enableHalves ? [Float](repeating: 0, count: pixels) : []
        self.sumSecondHalf = enableHalves ? [Float](repeating: 0, count: pixels) : []
    }

    public mutating func addFrame(rgba: [UInt8], frameIndex: Int) {
        guard ProofCamDSPBounds.validateRGBA(count: rgba.count, width: width, height: height) else { return }
        let n = width * height
        let enableHalves = !sumFirstHalf.isEmpty
        let halfSplit = totalExpectedFrames / 2
        let isFirst = frameIndex < halfSplit
        countAll += 1
        if enableHalves {
            if isFirst { countFirstHalf += 1 } else { countSecondHalf += 1 }
        }

        for i in 0..<n {
            let p = i * 4
            let y = Float(0.299 * Double(rgba[p]) + 0.587 * Double(rgba[p + 1]) + 0.114 * Double(rgba[p + 2]))
            sumAll[i] += y
            if enableHalves {
                if isFirst {
                    sumFirstHalf[i] += y
                } else {
                    sumSecondHalf[i] += y
                }
            }
        }
    }

    private func finalizedLuma(from acc: [Float], count: Int) -> [Double] {
        let inv = 1.0 / Double(max(1, count))
        var out = [Double](repeating: 0.0, count: acc.count)
        for i in 0..<acc.count {
            let v = (Double(acc[i]) * inv).rounded()
            out[i] = max(0.0, min(255.0, v))
        }
        return out
    }

    /// Attempts coherent temporal-mean TileWM v2.1 watermark recovery across full clip, first half,
    /// and second half (exact parity with `verifier/video_verify.js`!).
    public func decodeCoherentWatermark(
        minPilotZ: Double = 5.5,
        shouldCancel: (() -> Bool)? = nil
    ) -> (result: ProofCamTileWatermarkDecoderV2.DecodeResult, recoveryMode: String, frameCount: Int)? {
        var candidates: [(String, [Float], Int)] = [
            ("temporal_mean_all", sumAll, countAll),
        ]
        if !sumFirstHalf.isEmpty && countFirstHalf >= 2 {
            candidates.append(("temporal_mean_first_half", sumFirstHalf, countFirstHalf))
        }
        if !sumSecondHalf.isEmpty && countSecondHalf >= 2 {
            candidates.append(("temporal_mean_second_half", sumSecondHalf, countSecondHalf))
        }
        for (mode, acc, cnt) in candidates {
            if shouldCancel?() == true { return nil }
            guard cnt >= 2 else { continue }
            let luma = finalizedLuma(from: acc, count: cnt)
            let decoded = ProofCamTileWatermarkDecoderV2.decodeTileWatermarkV2FromLuma(
                luma,
                width: width,
                height: height,
                minPilotZ: minPilotZ,
                shouldCancel: shouldCancel
            )
            if decoded.found && decoded.payload.count == 16 {
                return (decoded, mode, cnt)
            }
        }
        return nil
    }
}

public enum VideoSegmentMatchStatus: String, Equatable, Sendable {
    case matched
    case altered
    case outsideSource = "outside_source"
}

public struct VideoSegmentMatchFinding: Equatable, Sendable, Identifiable {
    public var id: Int { candidateIndex }
    public let candidateIndex: Int
    public let anchorMs: Int
    public let observedMs: Int?
    public let sourceIndex: Int?
    public let status: VideoSegmentMatchStatus
    public let tileMean: Double
    public let top2TileMean: Double
    public let divergentTiles: Int
}

public struct VideoTimelineFinding: Equatable, Sendable {
    public let verdict: OfflineMediaVerdict
    public let sourceStartMs: Int?
    public let sourceEndMs: Int?
    public let sourceDurationMs: Int
    public let candidateDurationMs: Int
    public let matchedCount: Int
    public let sampledCount: Int
    public let differingSegments: [Int]
    public let alignmentAmbiguous: Bool
    public let limitedEvidence: Bool
    public let uniquenessMargin: Double
    public let rawBestOffset: Int
    public let fractionalShiftMs: Int
    public let audioIntegrity: AudioIntegrity
    public let segments: [VideoSegmentMatchFinding]
    public let title: String
    public let detail: String
}

public enum VideoTimelineMatcher {
    private static func isStrongAnchorMatch(_ ev: ProofCamVisualMatcher.MatchResult) -> Bool {
        ev.verdict == .blueStrongMatch || (ev.tileMean <= 18.0 && ev.divergentTiles <= 2 && ev.top2TileMean <= 25.0)
    }

    public static func formatTimecode(seconds: Int) -> String {
        let s = max(0, seconds)
        return String(format: "%02d:%02d", s / 60, s % 60)
    }

    /// Millisecond-aware timecode formatter (H29.5.1 P2): renders exact whole seconds as `00:06`
    /// and partial-second durations (e.g. `6200ms`) accurately as `00:06.2` instead of rounding up to `00:07`!
    public static func formatTimecode(milliseconds ms: Int) -> String {
        let clamped = max(0, ms)
        let wholeSec = clamped / 1000
        let tenths = (clamped % 1000) / 100
        if tenths == 0 {
            return formatTimecode(seconds: wholeSec)
        }
        return String(format: "%02d:%02d.%d", wholeSec / 60, wholeSec % 60, tenths)
    }

    public static func formatAlteredRanges(_ seconds: [Int]) -> String {
        guard !seconds.isEmpty else { return "" }
        let sorted = seconds.sorted()
        var ranges: [String] = []
        var start = sorted[0]
        var end = sorted[0]
        for idx in 1..<sorted.count {
            if sorted[idx] == end + 1 {
                end = sorted[idx]
            } else {
                ranges.append("\(formatTimecode(seconds: start))–\(formatTimecode(seconds: end + 1))")
                start = sorted[idx]
                end = sorted[idx]
            }
        }
        ranges.append("\(formatTimecode(seconds: start))–\(formatTimecode(seconds: end + 1))")
        return ranges.joined(separator: ", ")
    }

    /// Stage 1: Coarse global integer-offset alignment + 3.5 uniqueness margin gate + 1-anchor limited evidence gate.
    public static func alignAndEvaluate(
        candidateDescriptors: [Data],
        referenceSegments: [ProofCamVideoV1.Segment],
        candidateAnchorsMs: [Int]? = nil,
        observedAnchorsMs: [Int]? = nil,
        sourceDurationMs: Int? = nil,
        candidateDurationMs: Int? = nil,
        originalAudioPresent: Bool = true,
        fractionalShiftMs: Int = 0
    ) -> VideoTimelineFinding {
        let m = candidateDescriptors.count
        let n = referenceSegments.count
        let resolvedSourceDurationMs = sourceDurationMs ?? (n * 1000)
        let resolvedCandidateDurationMs = candidateDurationMs ?? (m * 1000)
        let audio = AudioIntegrity.unverifiedDerivative(originalAudioPresent: originalAudioPresent)

        func incompleteFinding(_ detail: String) -> VideoTimelineFinding {
            VideoTimelineFinding(
                verdict: .inconclusive,
                sourceStartMs: nil,
                sourceEndMs: nil,
                sourceDurationMs: resolvedSourceDurationMs,
                candidateDurationMs: resolvedCandidateDurationMs,
                matchedCount: 0,
                sampledCount: m,
                differingSegments: [],
                alignmentAmbiguous: true,
                limitedEvidence: true,
                uniquenessMargin: 0,
                rawBestOffset: 0,
                fractionalShiftMs: 0,
                audioIntegrity: audio,
                segments: [],
                title: "Incomplete video evidence",
                detail: detail
            )
        }

        // H29.5.1 P0 / P1-3: Bound public matcher inputs before allocating matrices & reject duplicate/non-monotonic timestamps!
        guard (1...30).contains(m), (1...30).contains(n),
              candidateDescriptors.allSatisfy({ $0.count == 136 }),
              referenceSegments.allSatisfy({ $0.visualDesc.count == 136 }) else {
            return incompleteFinding("The full recording could not be sampled reliably.")
        }
        if let candAnchors = candidateAnchorsMs {
            guard candAnchors.count == m else {
                return incompleteFinding("Candidate anchor count did not match sampled frames.")
            }
            for idx in 0..<m {
                if candAnchors[idx] < 0 || candAnchors[idx] > resolvedCandidateDurationMs + 250 {
                    return incompleteFinding("Candidate anchor timestamps fell outside clip duration.")
                }
                if idx > 0 && candAnchors[idx] <= candAnchors[idx - 1] {
                    return incompleteFinding("Candidate anchor timestamps were not strictly increasing.")
                }
            }
        }
        if let obsAnchors = observedAnchorsMs {
            guard obsAnchors.count == m else {
                return incompleteFinding("Observed frame timestamps did not match sampled frames.")
            }
            for idx in 0..<m {
                if obsAnchors[idx] < 0 || obsAnchors[idx] > resolvedCandidateDurationMs + 500 {
                    return incompleteFinding("Observed frame timestamps fell outside valid video bounds.")
                }
                if idx > 0 && obsAnchors[idx] <= obsAnchors[idx - 1] {
                    return incompleteFinding("Duplicate or non-progressing video frames were returned during sampling; independent evidence is insufficient.")
                }
            }
        }

        var dists = Array(repeating: Array(repeating: 100.0, count: n), count: m)
        var divs = Array(repeating: Array(repeating: 16, count: n), count: m)
        var top2s = Array(repeating: Array(repeating: 100.0, count: n), count: m)
        var verdicts = Array(repeating: Array(repeating: ProofCamVisualMatcher.VisualVerdict.amberMismatch, count: n), count: m)

        for ci in 0..<m {
            for ri in 0..<n {
                let ev = ProofCamVisualMatcher.evaluateMultiscaleV2(
                    refBytes: referenceSegments[ri].visualDesc,
                    candBytes: candidateDescriptors[ci]
                )
                dists[ci][ri] = ev.tileMean
                divs[ci][ri] = ev.divergentTiles
                top2s[ci][ri] = ev.top2TileMean
                verdicts[ci][ri] = ev.verdict
            }
        }

        struct RankedOffset {
            let strong: Int
            let meanDist: Double
            let offset: Int
        }
        var ranked: [RankedOffset] = []
        for b in -(m - 1)..<n {
            var overlap = 0
            var strong = 0
            var totalDist = 0.0
            for ci in 0..<m {
                let ri = ci + b
                if ri >= 0 && ri < n {
                    overlap += 1
                    let d = dists[ci][ri]
                    totalDist += d
                    if verdicts[ci][ri] == .blueStrongMatch || (d <= 18.0 && divs[ci][ri] <= 2 && top2s[ci][ri] <= 25.0) {
                        strong += 1
                    }
                }
            }
            if overlap == 0 { continue }
            ranked.append(RankedOffset(strong: strong, meanDist: totalDist / Double(overlap), offset: b))
        }

        ranked.sort { lhs, rhs in
            if lhs.strong != rhs.strong { return lhs.strong > rhs.strong }
            if lhs.meanDist != rhs.meanDist { return lhs.meanDist < rhs.meanDist }
            return lhs.offset < rhs.offset
        }

        let best = ranked[0]
        let second = ranked.count > 1 ? ranked[1] : RankedOffset(strong: 0, meanDist: 100.0, offset: 0)
        let bestOffset = best.offset
        let uniquenessMargin = ((second.meanDist - best.meanDist) * 100.0).rounded() / 100.0
        let isPartial = (m < n) || (bestOffset != 0)

        var alignmentAmbiguous = false
        if isPartial && best.strong > 0 {
            if best.strong < 2 {
                alignmentAmbiguous = true
            } else if second.strong >= best.strong && (second.meanDist - best.meanDist) < 3.5 {
                alignmentAmbiguous = true
            }
        }

        var segFindings: [VideoSegmentMatchFinding] = []
        segFindings.reserveCapacity(m)
        var matchedCount = 0
        var alteredSeconds: [Int] = []
        var outOfRange = 0

        for ci in 0..<m {
            let ri = ci + bestOffset
            let anchorMs = (candidateAnchorsMs != nil && ci < candidateAnchorsMs!.count)
                ? candidateAnchorsMs![ci]
                : (ci * 1000 + 500)
            let observedMs = (observedAnchorsMs != nil && ci < observedAnchorsMs!.count)
                ? observedAnchorsMs![ci]
                : nil

            if ri < 0 || ri >= n {
                outOfRange += 1
                segFindings.append(VideoSegmentMatchFinding(
                    candidateIndex: ci,
                    anchorMs: anchorMs,
                    observedMs: observedMs,
                    sourceIndex: nil,
                    status: .outsideSource,
                    tileMean: 100.0,
                    top2TileMean: 100.0,
                    divergentTiles: 16
                ))
                continue
            }

            let d = dists[ci][ri]
            let dv = divs[ci][ri]
            let t2 = top2s[ci][ri]
            let v = verdicts[ci][ri]
            if v == .blueStrongMatch || (d <= 18.0 && dv <= 2 && t2 <= 25.0) {
                matchedCount += 1
                segFindings.append(VideoSegmentMatchFinding(
                    candidateIndex: ci,
                    anchorMs: anchorMs,
                    observedMs: observedMs,
                    sourceIndex: alignmentAmbiguous ? nil : ri,
                    status: .matched,
                    tileMean: (d * 100.0).rounded() / 100.0,
                    top2TileMean: (t2 * 100.0).rounded() / 100.0,
                    divergentTiles: dv
                ))
            } else {
                alteredSeconds.append(ci)
                segFindings.append(VideoSegmentMatchFinding(
                    candidateIndex: ci,
                    anchorMs: anchorMs,
                    observedMs: observedMs,
                    sourceIndex: alignmentAmbiguous ? nil : ri,
                    status: .altered,
                    tileMean: (d * 100.0).rounded() / 100.0,
                    top2TileMean: (t2 * 100.0).rounded() / 100.0,
                    divergentTiles: dv
                ))
            }
        }

        let verdict: OfflineMediaVerdict
        var limitedEvidence = false
        let title: String
        let detail: String

        if matchedCount == 0 {
            verdict = .visualDifferences
            title = "Visual differences detected"
            detail = "Sampled frames in this video do not match the signed recording in this Passport."
        } else if !alteredSeconds.isEmpty || outOfRange > 0 {
            verdict = .visualDifferences
            title = "Visual differences detected"
            if !alteredSeconds.isEmpty {
                let ranges = formatAlteredRanges(alteredSeconds)
                detail = "Visual differences were detected in sampled frames around \(ranges). Other frames between samples may also differ."
            } else {
                detail = "This clip extends outside the original signed recording. Other frames between samples may also differ."
            }
        } else if matchedCount < 2 {
            verdict = .inconclusive
            limitedEvidence = true
            alignmentAmbiguous = true
            title = "Limited video evidence"
            detail = "This short re-encoded clip has fewer than two sampled anchors. Use the original signed MP4 for exact verification."
        } else if isPartial {
            if alignmentAmbiguous {
                verdict = .ambiguousVideoMatch
                title = "Visual similarity detected"
                detail = "Sampled video frames resemble the signed recording, but repetitive motion prevented pinning an exact timestamp range. Audio has not been independently verified."
            } else {
                verdict = .partialVideoMatch
                let startMsClamped = max(0, bestOffset * 1000 + fractionalShiftMs)
                let endMsClamped = min(resolvedSourceDurationMs, max(startMsClamped, startMsClamped + resolvedCandidateDurationMs))
                title = "Partial video match"
                detail = "This clip matches approximately \(formatTimecode(milliseconds: startMsClamped))–\(formatTimecode(milliseconds: endMsClamped)) of the original recording. Earlier or later context may be missing. Audio has not been independently verified."
            }
        } else {
            verdict = .strongVisualMatch
            title = "Strong video match"
            detail = "Sampled video frames match the signed recording. Audio has not been independently verified."
        }

        let srcStartMs: Int? = alignmentAmbiguous ? nil : max(0, bestOffset * 1000 + fractionalShiftMs)
        let srcEndMs: Int? = alignmentAmbiguous ? nil : min(resolvedSourceDurationMs, max(0, bestOffset * 1000 + fractionalShiftMs) + resolvedCandidateDurationMs)

        return VideoTimelineFinding(
            verdict: verdict,
            sourceStartMs: srcStartMs,
            sourceEndMs: srcEndMs,
            sourceDurationMs: resolvedSourceDurationMs,
            candidateDurationMs: resolvedCandidateDurationMs,
            matchedCount: matchedCount,
            sampledCount: m,
            differingSegments: alteredSeconds,
            alignmentAmbiguous: alignmentAmbiguous,
            limitedEvidence: limitedEvidence,
            uniquenessMargin: uniquenessMargin,
            rawBestOffset: bestOffset,
            fractionalShiftMs: fractionalShiftMs,
            audioIntegrity: audio,
            segments: segFindings,
            title: title,
            detail: detail
        )
    }

    /// Stage 2 (H18.7 P0): Signed-Anchor + Coherent Global Fractional Alignment Refinement.
    /// Evaluates ONE single coherent global fractional shift (`sourceTime ≈ candidateTime + baseOffsetMs + deltaMs`)
    /// across ALL overlapping segments simultaneously so iOS Photos Trim edit-list shifts never cause false amber flags,
    /// while genuine mid-clip splices remain 100% detected!
    public static func refineWithSignedAnchors(
        coarse: VideoTimelineFinding,
        referenceSegments: [ProofCamVideoV1.Segment],
        candidateDurationMs: Int,
        originalAudioPresent: Bool = true,
        sampleDescriptorAtMs: (Int) async throws -> (descriptor: Data, observedMs: Int)?,
        shouldCancel: (() -> Bool)? = nil
    ) async throws -> VideoTimelineFinding {
        guard coarse.matchedCount > 0 else { return coarse }
        if coarse.verdict == .strongVisualMatch { return coarse }
        if coarse.verdict == .partialVideoMatch && coarse.differingSegments.isEmpty { return coarse }

        let baseOffsetSec = coarse.rawBestOffset
        let n = referenceSegments.count
        let m = coarse.sampledCount
        guard m >= 2, n >= 2 else { return coarse }

        var probeIndices: [Int] = []
        func addProbe(_ ci: Int) {
            let ri = ci + baseOffsetSec
            if ci >= 0, ci < m, ri >= 0, ri < n, !probeIndices.contains(ci) {
                probeIndices.append(ci)
            }
        }
        addProbe(0)
        if let firstAltered = coarse.differingSegments.first { addProbe(firstAltered) }
        addProbe(m / 2)
        addProbe(m - 1)
        guard probeIndices.count >= 2 else { return coarse }

        var bestDeltaMs = 0
        var bestProbeStrong = -1
        var bestProbeMean = Double.infinity

        for deltaMs in VideoAnchorPlan.fractionalOffsetsMs {
            if shouldCancel?() == true { throw CancellationError() }
            let globalOffsetMs = baseOffsetSec * 1000 + deltaMs
            var strong = 0
            var sumDist = 0.0
            var validProbes = 0

            for ci in probeIndices {
                if shouldCancel?() == true { throw CancellationError() }
                let ri = ci + baseOffsetSec
                let refAnchorMs = referenceSegments[ri].anchorMs
                let targetMs = refAnchorMs - globalOffsetMs
                if targetMs < 20 || targetMs > candidateDurationMs - 20 { continue }
                guard let sampled = try await sampleDescriptorAtMs(targetMs) else { continue }
                let ev = ProofCamVisualMatcher.evaluateMultiscaleV2(
                    refBytes: referenceSegments[ri].visualDesc,
                    candBytes: sampled.descriptor
                )
                validProbes += 1
                sumDist += ev.tileMean
                if isStrongAnchorMatch(ev) { strong += 1 }
            }
            if validProbes == 0 { continue }
            let meanDist = sumDist / Double(validProbes)
            let penalty = (bestDeltaMs == 0 && deltaMs != 0) ? 1.8 : 0.01
            let better = (strong > bestProbeStrong) ||
                (strong == bestProbeStrong && (bestProbeStrong == -1 || meanDist < bestProbeMean - penalty))
            if better {
                bestProbeStrong = strong
                bestProbeMean = meanDist
                bestDeltaMs = deltaMs
            }
        }

        // Validate the single winning coherent global offset across EVERY overlapping segment!
        let winningOffsetMs = baseOffsetSec * 1000 + bestDeltaMs
        var refinedDescs: [Data] = []
        var refinedAnchorsMs: [Int] = []
        var refinedObservedMs: [Int] = []
        refinedDescs.reserveCapacity(m)
        refinedAnchorsMs.reserveCapacity(m)
        refinedObservedMs.reserveCapacity(m)

        for ci in 0..<m {
            if shouldCancel?() == true { throw CancellationError() }
            let ri = ci + baseOffsetSec
            var targetMs = ci * 1000 + 500
            if ri >= 0 && ri < n {
                targetMs = max(25, min(candidateDurationMs - 25, referenceSegments[ri].anchorMs - winningOffsetMs))
            } else {
                targetMs = max(25, min(candidateDurationMs - 25, targetMs))
            }
            guard let sampled = try await sampleDescriptorAtMs(targetMs) else {
                return coarse
            }
            refinedDescs.append(sampled.descriptor)
            refinedAnchorsMs.append(targetMs)
            refinedObservedMs.append(sampled.observedMs)
        }

        let refined = alignAndEvaluate(
            candidateDescriptors: refinedDescs,
            referenceSegments: referenceSegments,
            candidateAnchorsMs: refinedAnchorsMs,
            observedAnchorsMs: refinedObservedMs,
            sourceDurationMs: coarse.sourceDurationMs,
            candidateDurationMs: candidateDurationMs,
            originalAudioPresent: originalAudioPresent,
            fractionalShiftMs: bestDeltaMs
        )

        let coarseMean = coarse.segments.reduce(0.0) { $0 + $1.tileMean } / Double(max(1, m))
        let refinedMean = refined.segments.reduce(0.0) { $0 + $1.tileMean } / Double(max(1, m))
        if refined.matchedCount > coarse.matchedCount ||
            (refined.matchedCount == coarse.matchedCount && refinedMean < coarseMean - 1.5) {
            return refined
        }
        return coarse
    }
}
