import Foundation

/// Native Swift Calibrated Visual Candidate Matcher (`proofcam-msgrid-v2.2` + Letterbox & Crop-Ref Registration) — H29.4.3.
///
/// Exact mathematical & threshold parity with `verifier/dsp.js` (`evaluateMultiscaleV2`,
/// `detectLetterboxContentRect`, and `evaluateCandidateImageV2`).
public enum ProofCamVisualMatcher {
    public enum VisualVerdict: String, Equatable, Sendable {
        case blueStrongMatch = "blue_strong_match"
        case amberVisualDifferences = "amber_visual_differences"
        case amberMismatch = "amber_mismatch"
        case grayInconclusive = "gray_inconclusive"
    }

    public struct MatchResult: Equatable, Sendable {
        public let verdict: VisualVerdict
        public let globalDist: Int
        public let quadMean: Double
        public let tileMean: Double
        public let top2TileMean: Double
        public let reliableTiles: Int
        public let divergentTiles: Int
        public let framingMode: String
        public let contentFractionOfCandidate: Double
        public let estimatedSourceCoverage: Double
        public let registrationConfidence: Double
    }

    public struct LetterboxRect: Equatable, Sendable {
        public let x0: Int
        public let y0: Int
        public let x1: Int
        public let y1: Int
        public let visibleFraction: Double
        public let framingMode: String
        public let confidence: Double
    }

    private static func dequantByte(_ q: UInt8, lo: Double, hi: Double) -> Double {
        lo + (Double(q) / 255.0) * (hi - lo)
    }

    private static func hammingSlice(_ a: [UInt8], _ aOff: Int, _ b: [UInt8], _ bOff: Int, _ len: Int) -> Int {
        var d = 0
        for i in 0..<len {
            d += (a[aOff + i] ^ b[bOff + i]).nonzeroBitCount
        }
        return d
    }

    /// Exact port of `evaluateMultiscaleV2(refBytes, candBytes)` from `verifier/dsp.js`.
    public static func evaluateMultiscaleV2(refBytes: Data, candBytes: Data) -> MatchResult {
        guard refBytes.count == 136, candBytes.count == 136 else {
            return MatchResult(
                verdict: .grayInconclusive,
                globalDist: 64,
                quadMean: 64,
                tileMean: 100,
                top2TileMean: 100,
                reliableTiles: 0,
                divergentTiles: 16,
                framingMode: "invalid_descriptor",
                contentFractionOfCandidate: 0,
                estimatedSourceCoverage: 0,
                registrationConfidence: 0
            )
        }
        let ref = [UInt8](refBytes)
        let cand = [UInt8](candBytes)

        let gDist64 = hammingSlice(ref, 0, cand, 0, 8)
        var qSum = 0
        for i in 0..<4 { qSum += hammingSlice(ref, 8 + i * 8, cand, 8 + i * 8, 8) }
        let quadMean = Double(qSum) / 4.0

        var scores = [Double]()
        scores.reserveCapacity(16)
        var reliableTiles = 0
        for i in 0..<16 {
            let off = 40 + i * 6
            let rzm = dequantByte(ref[off + 2], lo: -3.0, hi: 3.0)
            let czm = dequantByte(cand[off + 2], lo: -3.0, hi: 3.0)
            let rzs = dequantByte(ref[off + 3], lo: 0.0, hi: 3.0)
            let czs = dequantByte(cand[off + 3], lo: 0.0, hi: 3.0)
            let rgr = dequantByte(ref[off + 4], lo: 0.0, hi: 4.0)
            let cgr = dequantByte(cand[off + 4], lo: 0.0, hi: 4.0)
            let minQ = min(ref[off + 5], cand[off + 5])

            let momentErr = abs(rzm - czm) * 38.0 + abs(rzs - czs) * 34.0 + abs(rgr - cgr) * 10.0
            var dct16Err = 0.0
            if minQ >= 14 {
                reliableTiles += 1
                dct16Err = (Double(hammingSlice(ref, off, cand, off, 2)) / 16.0) * 28.0
            }
            scores.append(momentErr + dct16Err)
        }

        let tileMean = scores.reduce(0.0, +) / 16.0
        let sorted = scores.sorted(by: >)
        let top2Mean = (sorted[0] + sorted[1]) / 2.0
        let divergentTiles = scores.filter { $0 >= 22.0 }.count

        let verdict: VisualVerdict
        if tileMean >= 26.0 || (gDist64 >= 24 && quadMean >= 22.0) {
            verdict = .amberMismatch
        } else if divergentTiles >= 2 && top2Mean >= 24.0 {
            verdict = .amberVisualDifferences
        } else if tileMean <= 14.0 && top2Mean <= 23.0 && (gDist64 <= 14 || quadMean <= 14.0) {
            verdict = .blueStrongMatch
        } else {
            verdict = .grayInconclusive
        }

        return MatchResult(
            verdict: verdict,
            globalDist: gDist64,
            quadMean: quadMean,
            tileMean: tileMean,
            top2TileMean: top2Mean,
            reliableTiles: reliableTiles,
            divergentTiles: divergentTiles,
            framingMode: "full_frame",
            contentFractionOfCandidate: 1.0,
            estimatedSourceCoverage: 1.0,
            registrationConfidence: 1.0
        )
    }

    /// Exact port of `detectLetterboxContentRect` from `verifier/dsp.js`.
    public static func detectLetterboxContentRect(
        luma: [Double],
        width w: Int,
        height h: Int,
        origWidth: Int? = nil,
        origHeight: Int? = nil
    ) -> LetterboxRect {
        let full = LetterboxRect(x0: 0, y0: 0, x1: max(0, w), y1: max(0, h), visibleFraction: 1.0, framingMode: "full_frame", confidence: 1.0)
        guard ProofCamDSPBounds.validateLuma(count: luma.count, width: w, height: h), w >= 64, h >= 64 else { return full }

        let origAr: Double? = (origWidth != nil && origHeight != nil && origHeight! > 0)
            ? (Double(origWidth!) / Double(origHeight!))
            : nil
        let candAr = Double(w) / Double(h)
        if let origAr, abs(candAr - origAr) / origAr <= 0.03 { return full }

        func rowMedian(_ r: Int) -> Double {
            let off = r * w
            var arr = Array(luma[off..<(off + w)])
            arr.sort()
            return arr[w >> 1]
        }
        func colMedian(_ c: Int, _ y0: Int, _ y1: Int) -> Double {
            let len = y1 - y0
            var arr = [Double](repeating: 0.0, count: len)
            for r in 0..<len { arr[r] = luma[(y0 + r) * w + c] }
            arr.sort()
            return arr[len >> 1]
        }
        func isBarRow(_ r: Int, _ refM: Double) -> Bool {
            guard refM < 24.0 || refM > 235.0 else { return false }
            let off = r * w
            var cnt = 0
            for c in 0..<w { if abs(luma[off + c] - refM) <= 10.0 { cnt += 1 } }
            return (Double(cnt) / Double(w)) >= 0.62
        }
        func isBarCol(_ c: Int, _ y0: Int, _ y1: Int, _ refM: Double) -> Bool {
            guard refM < 24.0 || refM > 235.0 else { return false }
            let len = y1 - y0
            var cnt = 0
            for r in y0..<y1 { if abs(luma[r * w + c] - refM) <= 10.0 { cnt += 1 } }
            return (Double(cnt) / Double(len)) >= 0.62
        }

        var top = 0
        let topRef = rowMedian(0)
        while top < (2 * h) / 5 && isBarRow(top, topRef) { top += 1 }

        var bottom = h
        let botRef = rowMedian(h - 1)
        while bottom > (3 * h) / 5 && isBarRow(bottom - 1, botRef) { bottom -= 1 }

        var left = 0
        let leftRef = colMedian(0, top, bottom)
        while left < (2 * w) / 5 && isBarCol(left, top, bottom, leftRef) { left += 1 }

        var right = w
        let rightRef = colMedian(w - 1, top, bottom)
        while right > (3 * w) / 5 && isBarCol(right - 1, top, bottom, rightRef) { right -= 1 }

        let trimmedV = top + (h - bottom)
        let trimmedH = left + (w - right)
        if trimmedV < Int(0.03 * Double(h)) && trimmedH < Int(0.03 * Double(w)) { return full }

        let innerW = right - left, innerH = bottom - top
        if innerW < 64 || innerH < 64 { return full }
        let areaFrac = Double(innerW * innerH) / Double(w * h)
        if areaFrac < 0.30 { return full }

        let innerAr = Double(innerW) / Double(innerH)
        var conf = 0.75
        if let origAr {
            let innerErr = abs(innerAr - origAr) / origAr
            let origErr = abs(candAr - origAr) / origAr
            if innerErr > 0.045 || innerErr >= origErr * 0.5 { return full }
            conf = max(0.5, min(1.0, 1.0 - innerErr * 10.0))
        }
        return LetterboxRect(
            x0: left, y0: top, x1: right, y1: bottom,
            visibleFraction: areaFrac,
            framingMode: "letterbox_trimmed",
            confidence: conf
        )
    }

    private static func cropLuma(_ luma: [Double], w: Int, x0: Int, y0: Int, x1: Int, y1: Int) -> [Double] {
        let cw = x1 - x0, ch = y1 - y0
        var out = [Double](repeating: 0.0, count: cw * ch)
        for r in 0..<ch {
            let srcStart = (y0 + r) * w + x0
            let dstStart = r * cw
            for c in 0..<cw { out[dstStart + c] = luma[srcStart + c] }
        }
        return out
    }

    /// Downsample bounded RGBA directly into a <= 1024px long-edge luma plane so 24 MP photos
    /// never allocate a 183 MiB Float64 intermediate buffer (H29.4.1 P0-2).
    private static func boundedLumaFromRGBA(_ rgba: [UInt8], width: Int, height: Int, maxEdge: Int = 1024) -> (luma: [Double], w: Int, h: Int) {
        let longEdge = max(width, height)
        if longEdge <= maxEdge {
            return (ProofCamCanonicalImage.rgbaToLuma(rgba, width: width, height: height), width, height)
        }
        let scale = Double(maxEdge) / Double(longEdge)
        let dw = max(64, Int((Double(width) * scale).rounded()))
        let dh = max(64, Int((Double(height) * scale).rounded()))
        var out = [Double](repeating: 0.0, count: dw * dh)
        let xRatio = Double(width) / Double(dw)
        let yRatio = Double(height) / Double(dh)
        for r in 0..<dh {
            let sy = (Double(r) + 0.5) * yRatio - 0.5
            let y0 = max(0, min(height - 1, Int(floor(sy))))
            let y1 = min(height - 1, y0 + 1)
            let fy = sy - Double(y0)
            let dstRow = r * dw
            for c in 0..<dw {
                let sx = (Double(c) + 0.5) * xRatio - 0.5
                let x0 = max(0, min(width - 1, Int(floor(sx))))
                let x1 = min(width - 1, x0 + 1)
                let fx = sx - Double(x0)
                let p00 = (y0 * width + x0) * 4
                let p01 = (y0 * width + x1) * 4
                let p10 = (y1 * width + x0) * 4
                let p11 = (y1 * width + x1) * 4
                let v00 = 0.299 * Double(rgba[p00]) + 0.587 * Double(rgba[p00 + 1]) + 0.114 * Double(rgba[p00 + 2])
                let v01 = 0.299 * Double(rgba[p01]) + 0.587 * Double(rgba[p01 + 1]) + 0.114 * Double(rgba[p01 + 2])
                let v10 = 0.299 * Double(rgba[p10]) + 0.587 * Double(rgba[p10 + 1]) + 0.114 * Double(rgba[p10 + 2])
                let v11 = 0.299 * Double(rgba[p11]) + 0.587 * Double(rgba[p11 + 1]) + 0.114 * Double(rgba[p11 + 2])
                out[dstRow + c] = (v00 * (1.0 - fx) + v01 * fx) * (1.0 - fy) + (v10 * (1.0 - fx) + v11 * fx) * fy
            }
        }
        return (out, dw, dh)
    }

    /// Exact port of `evaluateCandidateImageV2` from `verifier/dsp.js` (with checked bounds & bounded memory).
    public static func evaluateCandidateImageV2(
        rgba: [UInt8],
        width: Int,
        height: Int,
        refBytes: Data,
        origWidth: Int? = nil,
        origHeight: Int? = nil,
        cropRefs: [VerifiedCropReference] = [],
        wmPeriodPx: Double? = nil
    ) -> MatchResult {
        guard ProofCamDSPBounds.validateRGBA(count: rgba.count, width: width, height: height) else {
            return MatchResult(
                verdict: .grayInconclusive,
                globalDist: 64,
                quadMean: 64,
                tileMean: 100,
                top2TileMean: 100,
                reliableTiles: 0,
                divergentTiles: 16,
                framingMode: "invalid_dimensions",
                contentFractionOfCandidate: 0,
                estimatedSourceCoverage: 0,
                registrationConfidence: 0
            )
        }
        let (luma, lw, lh) = boundedLumaFromRGBA(rgba, width: width, height: height, maxEdge: 1024)
        let scaledWmPeriodPx: Double? = wmPeriodPx.map { $0 * (Double(lw) / Double(width)) }
        let reg = detectLetterboxContentRect(luma: luma, width: lw, height: lh, origWidth: origWidth, origHeight: origHeight)
        let workLuma: [Double]
        let ww: Int
        let wh: Int
        if reg.framingMode == "letterbox_trimmed" {
            workLuma = cropLuma(luma, w: lw, x0: reg.x0, y0: reg.y0, x1: reg.x1, y1: reg.y1)
            ww = reg.x1 - reg.x0
            wh = reg.y1 - reg.y0
        } else {
            workLuma = luma
            ww = lw
            wh = lh
        }

        let candDesc = ProofCamVisualDescriptor.computeFromLuma(workLuma, width: ww, height: wh)
        let rawPrimary = evaluateMultiscaleV2(refBytes: refBytes, candBytes: candDesc)
        let primary = MatchResult(
            verdict: rawPrimary.verdict,
            globalDist: rawPrimary.globalDist,
            quadMean: rawPrimary.quadMean,
            tileMean: rawPrimary.tileMean,
            top2TileMean: rawPrimary.top2TileMean,
            reliableTiles: rawPrimary.reliableTiles,
            divergentTiles: rawPrimary.divergentTiles,
            framingMode: reg.framingMode,
            contentFractionOfCandidate: reg.visibleFraction,
            estimatedSourceCoverage: 1.0,
            registrationConfidence: reg.confidence
        )
        if primary.verdict == .blueStrongMatch { return primary }

        let candAr = Double(ww) / Double(wh)
        let origAr: Double? = (origWidth != nil && origHeight != nil && origHeight! > 0)
            ? (Double(origWidth!) / Double(origHeight!))
            : nil
        let arMismatch = origAr.map { abs(candAr - $0) / $0 } ?? 0.0

        if !cropRefs.isEmpty && (origAr == nil || arMismatch > 0.04) {
            var bestPreset: MatchResult? = nil
            for entry in cropRefs {
                if entry.algorithm != "proofcam-msgrid-v2.2" { continue }
                let presetAr = Double(entry.aspectWidth) / Double(entry.aspectHeight)
                if abs(candAr - presetAr) / presetAr > 0.05 { continue }
                let evRaw = evaluateMultiscaleV2(refBytes: entry.descriptorBytes, candBytes: candDesc)
                let srcCov = Double(entry.visiblePermille) / 1000.0
                let evP = MatchResult(
                    verdict: evRaw.verdict,
                    globalDist: evRaw.globalDist,
                    quadMean: evRaw.quadMean,
                    tileMean: evRaw.tileMean,
                    top2TileMean: evRaw.top2TileMean,
                    reliableTiles: evRaw.reliableTiles,
                    divergentTiles: evRaw.divergentTiles,
                    framingMode: "crop_preset:\(entry.presetName)",
                    contentFractionOfCandidate: reg.visibleFraction,
                    estimatedSourceCoverage: srcCov,
                    registrationConfidence: 0.9
                )
                if evP.verdict == .blueStrongMatch, (bestPreset == nil || evP.tileMean < bestPreset!.tileMean) {
                    bestPreset = evP
                }
            }
            if let bestPreset { return bestPreset }
        }

        var cropZoomDetected = false
        if let scaledWmPeriodPx, scaledWmPeriodPx > 0 {
            let expectedUncropped = Double(min(ww, wh)) / 8.0
            if expectedUncropped > 0 && (scaledWmPeriodPx / expectedUncropped) >= 1.12 {
                cropZoomDetected = true
            }
        }

        let severeUnrelated = primary.tileMean >= 60.0 && primary.divergentTiles >= 14
        if (arMismatch > 0.06 || cropZoomDetected) && !severeUnrelated &&
            (primary.verdict == .amberMismatch || primary.verdict == .amberVisualDifferences) {
            let srcCov: Double
            if cropZoomDetected, let scaledWmPeriodPx {
                srcCov = min(1.0, pow(Double(min(ww, wh)) / (8.0 * scaledWmPeriodPx), 2.0))
            } else if let origAr {
                srcCov = min(candAr / origAr, origAr / candAr)
            } else {
                srcCov = 0.5
            }
            return MatchResult(
                verdict: .grayInconclusive,
                globalDist: primary.globalDist,
                quadMean: primary.quadMean,
                tileMean: primary.tileMean,
                top2TileMean: primary.top2TileMean,
                reliableTiles: primary.reliableTiles,
                divergentTiles: primary.divergentTiles,
                framingMode: "framing_unresolved",
                contentFractionOfCandidate: reg.visibleFraction,
                estimatedSourceCoverage: srcCov,
                registrationConfidence: 0.3
            )
        }
        return primary
    }
}
