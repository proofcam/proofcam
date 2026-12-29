import Foundation

/// Shared checked-arithmetic bounds for all public ProofCamCore DSP entry points (H29.4.1 P0-2 / P1-3).
public enum ProofCamDSPBounds {
    public static let maxDimension: Int = 6000
    public static let maxPixels: Int = 24_000_000
    public static let maxTileFoldEdge: Int = 2048

    @inline(__always)
    public static func checkedPixelCount(width: Int, height: Int) -> Int? {
        guard width > 0, height > 0, width <= maxDimension, height <= maxDimension else { return nil }
        let (pixels, overflow) = width.multipliedReportingOverflow(by: height)
        guard !overflow, pixels > 0, pixels <= maxPixels else { return nil }
        return pixels
    }

    public static func validateRGBA(count: Int, width: Int, height: Int) -> Bool {
        guard let pixels = checkedPixelCount(width: width, height: height) else { return false }
        let (expected, overflow) = pixels.multipliedReportingOverflow(by: 4)
        return !overflow && count == expected
    }

    public static func validateLuma(count: Int, width: Int, height: Int) -> Bool {
        guard let pixels = checkedPixelCount(width: width, height: height) else { return false }
        return count == pixels
    }
}

/// Native Swift ProofCam Self-Sync Tile Watermark Decoder v2.1 (`proofcam-tilewm-v2.1`) — Milestone H29.4.1.
///
/// Exact mathematical parity with `verifier/dsp.js` (`decodeTileWatermarkV2`) and
/// Python `benchmarks/watermark/tile_sync_wm.py` (`decode_tile_watermark`), engineered with
/// bounded streaming strip memory (~20 MiB peak even on 6000x4000 / 24 MP unmarked photos!)
/// and cooperative cancellation between FFT and candidate periods.
public enum ProofCamTileWatermarkDecoderV2 {
    public struct DecodeResult: Equatable, Sendable {
        public let found: Bool
        public let scheme: String
        public let payload: Data // 16 bytes (capability secret S when found == true)
        public let pilotZ: Double
        public let matchedPeriodPx: Double
        public let phaseDx: Int
        public let phaseDy: Int
        public let estimatedScale: Double
        public let validTileFraction: Double
        public let confidence: Double
    }

    private enum LumaSource {
        case rgba([UInt8], Int, Int)
        case luma([Double], Int, Int)

        var width: Int {
            switch self {
            case .rgba(_, let w, _): return w
            case .luma(_, let w, _): return w
            }
        }

        var height: Int {
            switch self {
            case .rgba(_, _, let h): return h
            case .luma(_, _, let h): return h
            }
        }

        @inline(__always)
        func pixel(_ r: Int, _ c: Int) -> Double {
            switch self {
            case .rgba(let buf, let w, _):
                let p = (r * w + c) * 4
                return 0.299 * Double(buf[p]) + 0.587 * Double(buf[p + 1]) + 0.114 * Double(buf[p + 2])
            case .luma(let buf, let w, _):
                return buf[r * w + c]
            }
        }

        /// Bilinear sample at source coordinate `(sy, sx)` matching `ProofCamTileWatermarkV2.bilinearResize`.
        @inline(__always)
        func sampleBilinear(sy: Double, sx: Double) -> Double {
            let h = height
            let w = width
            let y0 = max(0, min(h - 1, Int(floor(sy))))
            let x0 = max(0, min(w - 1, Int(floor(sx))))
            let y1 = min(h - 1, y0 + 1)
            let x1 = min(w - 1, x0 + 1)
            let fy = sy - Double(y0)
            let fx = sx - Double(x0)
            let v00 = pixel(y0, x0)
            let v01 = pixel(y0, x1)
            let v10 = pixel(y1, x0)
            let v11 = pixel(y1, x1)
            return (v00 * (1.0 - fx) + v01 * fx) * (1.0 - fy) + (v10 * (1.0 - fx) + v11 * fx) * fy
        }
    }

    private static let tileSize = 128
    private static let tileBlocksSide = 16
    private static let pilotBlockCount = 56
    private static let dataBlockCount = 200
    private static let tileSeed: UInt32 = 0x54494C45

    private static let dct8: [Double] = {
        var tbl = [Double](repeating: 0.0, count: 64)
        let s0 = sqrt(1.0 / 8.0)
        let sk = sqrt(2.0 / 8.0)
        for k in 0..<8 {
            let s = (k == 0) ? s0 : sk
            for n in 0..<8 {
                tbl[k * 8 + n] = s * cos(Double.pi * Double(2 * n + 1) * Double(k) / 16.0)
            }
        }
        return tbl
    }()

    private static let tileOrder: [Int] = ProofCamTileWatermarkV2.portableTileOrder()

    private static let pilotBits: [Double] = {
        var bits = [Double](repeating: 0.0, count: pilotBlockCount)
        var x: UInt32 = tileSeed ^ 0xA5A55A5A
        for i in 0..<pilotBlockCount {
            x = x &* 1664525 &+ 1013904223
            bits[i] = ((x >> 16) & 1) != 0 ? 1.0 : -1.0
        }
        return bits
    }()

    private static func emptyResult() -> DecodeResult {
        DecodeResult(
            found: false,
            scheme: "proofcam-tilewm-v2.1",
            payload: Data(repeating: 0, count: 16),
            pilotZ: 0,
            matchedPeriodPx: 0,
            phaseDx: 0,
            phaseDy: 0,
            estimatedScale: 1,
            validTileFraction: 0,
            confidence: 0
        )
    }

    private static func idct8Block(_ coeff: [Double]) -> [Double] {
        var tmp = [Double](repeating: 0.0, count: 64)
        var out = [Double](repeating: 0.0, count: 64)
        for r in 0..<8 {
            let rOff = r * 8
            for n in 0..<8 {
                var s = 0.0
                for k in 0..<8 { s += coeff[rOff + k] * dct8[k * 8 + n] }
                tmp[rOff + n] = s
            }
        }
        for c in 0..<8 {
            for n in 0..<8 {
                var s = 0.0
                for k in 0..<8 { s += tmp[k * 8 + c] * dct8[k * 8 + n] }
                out[n * 8 + c] = s
            }
        }
        return out
    }

    private static func fft1d(_ re: inout [Double], _ im: inout [Double], inverse: Bool) {
        let n = re.count
        var j = 0
        for i in 1..<n {
            var bit = n >> 1
            while (j & bit) != 0 {
                j ^= bit
                bit >>= 1
            }
            j ^= bit
            if i < j {
                re.swapAt(i, j)
                im.swapAt(i, j)
            }
        }
        let sign: Double = inverse ? 1.0 : -1.0
        var len = 2
        while len <= n {
            let ang = (sign * 2.0 * Double.pi) / Double(len)
            let wlenRe = cos(ang)
            let wlenIm = sin(ang)
            let half = len >> 1
            var i = 0
            while i < n {
                var wRe = 1.0
                var wIm = 0.0
                for k in 0..<half {
                    let idx1 = i + k
                    let idx2 = idx1 + half
                    let uRe = re[idx1], uIm = im[idx1]
                    let vRe = re[idx2] * wRe - im[idx2] * wIm
                    let vIm = re[idx2] * wIm + im[idx2] * wRe
                    re[idx1] = uRe + vRe
                    im[idx1] = uIm + vIm
                    re[idx2] = uRe - vRe
                    im[idx2] = uIm - vIm
                    let nwRe = wRe * wlenRe - wIm * wlenIm
                    wIm = wRe * wlenIm + wIm * wlenRe
                    wRe = nwRe
                }
                i += len
            }
            len <<= 1
        }
        if inverse {
            let inv = 1.0 / Double(n)
            for i in 0..<n {
                re[i] *= inv
                im[i] *= inv
            }
        }
    }

    private static func fft2d(_ re: inout [Double], _ im: inout [Double], n: Int, inverse: Bool) {
        var rowRe = [Double](repeating: 0.0, count: n)
        var rowIm = [Double](repeating: 0.0, count: n)
        for r in 0..<n {
            let off = r * n
            for c in 0..<n {
                rowRe[c] = re[off + c]
                rowIm[c] = im[off + c]
            }
            fft1d(&rowRe, &rowIm, inverse: inverse)
            for c in 0..<n {
                re[off + c] = rowRe[c]
                im[off + c] = rowIm[c]
            }
        }
        for c in 0..<n {
            for r in 0..<n {
                rowRe[r] = re[r * n + c]
                rowIm[r] = im[r * n + c]
            }
            fft1d(&rowRe, &rowIm, inverse: inverse)
            for r in 0..<n {
                re[r * n + c] = rowRe[r]
                im[r * n + c] = rowIm[r]
            }
        }
    }

    private static let pilotFFTConj: (re: [Double], im: [Double]) = {
        var tmpl = [Double](repeating: 0.0, count: tileSize * tileSize)
        let pairs: [(Int, Int)] = [(1 * 8 + 2, 2 * 8 + 1), (1 * 8 + 3, 3 * 8 + 1), (2 * 8 + 3, 3 * 8 + 2)]
        for i in 0..<pilotBlockCount {
            let bId = tileOrder[i]
            let sgn = pilotBits[i]
            var coeff = [Double](repeating: 0.0, count: 64)
            for (i1, i2) in pairs {
                coeff[i1] = sgn
                coeff[i2] = -sgn
            }
            let sp = idct8Block(coeff)
            let by = bId / tileBlocksSide
            let bx = bId % tileBlocksSide
            for r in 0..<8 {
                let rowOff = (by * 8 + r) * tileSize + bx * 8
                for c in 0..<8 { tmpl[rowOff + c] = sp[r * 8 + c] }
            }
        }
        let mean = tmpl.reduce(0.0, +) / Double(tmpl.count)
        var normSq = 0.0
        for i in 0..<tmpl.count {
            tmpl[i] -= mean
            normSq += tmpl[i] * tmpl[i]
        }
        let invNorm = normSq > 0 ? (1.0 / sqrt(normSq)) : 1.0
        var re = tmpl.map { $0 * invNorm }
        var im = [Double](repeating: 0.0, count: tileSize * tileSize)
        fft2d(&re, &im, n: tileSize, inverse: false)
        for i in 0..<im.count { im[i] = -im[i] }
        return (re, im)
    }()

    /// Bounded center-crop FFT period discovery: computes 3x3 highpass ONLY on the <= 1024x1024
    /// center window directly from `LumaSource` (peak memory <= 16 MiB even on 6000x4000 photos!).
    private static func estimateTilePeriodsFromFFT(_ src: LumaSource) -> [Double] {
        let w = src.width
        let h = src.height
        let n = (max(w, h) > 512) ? 1024 : 512
        let fh = min(h, n)
        let fw = min(w, n)
        let y0 = (h - fh) / 2
        let x0 = (w - fw) / 2

        var re = [Double](repeating: 0.0, count: n * n)
        var im = [Double](repeating: 0.0, count: n * n)
        for r in 0..<fh {
            let sr = y0 + r
            let rPrev = (sr > 0) ? (sr - 1) : 0
            let rNext = (sr + 1 < h) ? (sr + 1) : (h - 1)
            let dstOff = r * n
            for c in 0..<fw {
                let sc = x0 + c
                let cPrev = (sc > 0) ? (sc - 1) : 0
                let cNext = (sc + 1 < w) ? (sc + 1) : (w - 1)
                let center = src.pixel(sr, sc)
                let m = (
                    src.pixel(rPrev, cPrev) + src.pixel(rPrev, sc) + src.pixel(rPrev, cNext) +
                    src.pixel(sr, cPrev) + center + src.pixel(sr, cNext) +
                    src.pixel(rNext, cPrev) + src.pixel(rNext, sc) + src.pixel(rNext, cNext)
                ) / 9.0
                var v = center - m
                if v > 18.0 { v = 18.0 }
                else if v < -18.0 { v = -18.0 }
                re[dstOff + c] = v
            }
        }
        fft2d(&re, &im, n: n, inverse: false)
        for i in 0..<re.count {
            let p = re[i] * re[i] + im[i] * im[i]
            let mag = sqrt(p)
            re[i] = p / (pow(mag, 1.4) + 1e-6)
            im[i] = 0.0
        }
        fft2d(&re, &im, n: n, inverse: true)

        let minLag = 56
        let maxLag = min(320, (fh >> 1) - 4, (fw >> 1) - 4)
        if maxLag <= minLag { return [] }

        let len = maxLag - minLag
        var combined = [Double](repeating: 0.0, count: len)
        for i in 0..<len {
            let lag = minLag + i
            let hPeak = max(re[lag], max(re[n + lag], re[(n - 1) * n + lag]))
            let vPeak = max(re[lag * n], max(re[lag * n + 1], re[lag * n + (n - 1)]))
            combined[i] = hPeak + vPeak
        }
        let sortedIndices = (0..<len).sorted { combined[$0] > combined[$1] }
        var used: [Int] = []
        var periods: [Double] = []
        for idx in sortedIndices {
            if used.count >= 6 { break }
            if used.contains(where: { abs($0 - idx) < 4 }) { continue }
            used.append(idx)
            var lag = Double(minLag + idx)
            if idx > 0 && idx < len - 1 {
                let yl = combined[idx - 1], yc = combined[idx], yr = combined[idx + 1]
                let denom = yl - 2.0 * yc + yr
                if abs(denom) > 1e-9 {
                    lag += max(-0.5, min(0.5, 0.5 * (yl - yr) / denom))
                }
            }
            periods.append(lag)
        }
        return periods
    }

    private static func dct8CoeffTile(_ tile128: [Double], bx: Int, by: Int, u: Int, v: Int) -> Double {
        let rBase = by * 8, cBase = bx * 8, tu = u * 8, tv = v * 8
        var sum = 0.0
        for r in 0..<8 {
            let cu = dct8[tu + r]
            let rowOff = (rBase + r) * tileSize + cBase
            var rsum = 0.0
            for c in 0..<8 { rsum += tile128[rowOff + c] * dct8[tv + c] }
            sum += cu * rsum
        }
        return sum
    }

    /// Bounded + 128-row band-streaming tile fold & decode (H29.4.1 P0-2 fix).
    ///
    /// For images whose resampled dimensions fit within `2048x2048`, folds 100% of the virtual
    /// resampled grid with bit-for-bit parity against `verifier/dsp.js`. For ultra-high-resolution
    /// photos (up to 6000x4000 / 24 MP) or aggressive small-period hypotheses (`tObs = 56`),
    /// caps the active window to a centered `<= 2048x2048` region (up to 256 complete 128x128 tiles!)
    /// and processes ONE 128-row band at a time (~4 MiB peak working memory instead of ~2 GiB!).
    private static func foldAndDecodeTileForPeriod(
        _ src: LumaSource,
        tObs: Double,
        shouldCancel: (() -> Bool)? = nil
    ) -> DecodeResult {
        guard tObs.isFinite, tObs >= 44.0 else { return emptyResult() }
        let w = src.width
        let h = src.height
        let scale = Double(tileSize) / tObs
        let fullNWDouble = (Double(w) * scale).rounded()
        let fullNHDouble = (Double(h) * scale).rounded()
        guard fullNWDouble.isFinite, fullNHDouble.isFinite,
              fullNWDouble <= Double(Int.max / 4), fullNHDouble <= Double(Int.max / 4) else {
            return emptyResult()
        }
        let fullNW = max(tileSize, Int(fullNWDouble))
        let fullNH = max(tileSize, Int(fullNHDouble))

        let maxEdge = ProofCamDSPBounds.maxTileFoldEdge
        let winW = min(fullNW, maxEdge)
        let winH = min(fullNH, maxEdge)
        let winX0 = (fullNW > winW) ? (((fullNW - winW) / 2) & ~(tileSize - 1)) : 0
        let winY0 = (fullNH > winH) ? (((fullNH - winH) / 2) & ~(tileSize - 1)) : 0
        let xRatio = Double(w) / Double(fullNW)
        let yRatio = Double(h) / Double(fullNH)

        var accum = [Double](repeating: 0.0, count: tileSize * tileSize)
        var counts = [Double](repeating: 0.0, count: tileSize * tileSize)

        let tilesY = winH / tileSize
        let tilesX = winW / tileSize
        let fullX = tilesX * tileSize
        let totalFullTiles = tilesY * tilesX
        var validTiles = 0

        // Reusable 128-row streaming band buffers (~4 MiB max when winW == 2048!)
        let maxBandH = tileSize
        var yResBand = [Double](repeating: 0.0, count: (maxBandH + 2) * winW)
        var yHpBand = [Double](repeating: 0.0, count: maxBandH * winW)

        func fillHighpassBand(bandYStart: Int, bandH: Int) {
            let rowCount = bandH + 2
            for br in 0..<rowCount {
                let vr = max(0, min(fullNH - 1, bandYStart + br - 1))
                let sy = (Double(vr) + 0.5) * yRatio - 0.5
                let dstRow = br * winW
                for bc in 0..<winW {
                    let vc = winX0 + bc
                    let sx = (Double(vc) + 0.5) * xRatio - 0.5
                    yResBand[dstRow + bc] = src.sampleBilinear(sy: sy, sx: sx)
                }
            }
            for br in 0..<bandH {
                let oP = br * winW
                let oC = (br + 1) * winW
                let oN = (br + 2) * winW
                let outOff = br * winW
                for bc in 0..<winW {
                    let cPrev = (bc > 0) ? (bc - 1) : 0
                    let cNext = (bc + 1 < winW) ? (bc + 1) : (winW - 1)
                    let m = (
                        yResBand[oP + cPrev] + yResBand[oP + bc] + yResBand[oP + cNext] +
                        yResBand[oC + cPrev] + yResBand[oC + bc] + yResBand[oC + cNext] +
                        yResBand[oN + cPrev] + yResBand[oN + bc] + yResBand[oN + cNext]
                    ) / 9.0
                    var v = yResBand[oC + bc] - m
                    if v > 18.0 { v = 18.0 }
                    else if v < -18.0 { v = -18.0 }
                    yHpBand[outOff + bc] = v
                }
            }
        }

        // Stream full 128-row bands
        for ty in 0..<tilesY {
            if shouldCancel?() == true { return emptyResult() }
            fillHighpassBand(bandYStart: winY0 + ty * tileSize, bandH: tileSize)

            for tx in 0..<tilesX {
                let xBase = tx * tileSize
                var sum = 0.0, sumSq = 0.0
                for r in 0..<tileSize {
                    let off = r * winW + xBase
                    for c in 0..<tileSize {
                        let v = yHpBand[off + c]
                        sum += v
                        sumSq += v * v
                    }
                }
                let mean = sum / Double(tileSize * tileSize)
                let variance = (sumSq / Double(tileSize * tileSize)) - mean * mean
                if variance > 0.02 {
                    validTiles += 1
                    for r in 0..<tileSize {
                        let srcOff = r * winW + xBase
                        let dstOff = r * tileSize
                        for c in 0..<tileSize {
                            accum[dstOff + c] += yHpBand[srcOff + c]
                            counts[dstOff + c] += 1.0
                        }
                    }
                }
            }

            // Right remainder strip for this tile band
            if fullX < winW {
                let remW = winW - fullX
                for r in 0..<tileSize {
                    let srcOff = r * winW + fullX
                    let dstOff = r * tileSize
                    for c in 0..<remW {
                        accum[dstOff + c] += yHpBand[srcOff + c]
                        counts[dstOff + c] += 1.0
                    }
                }
            }
        }

        // Bottom remainder band (only when winH is not a multiple of 128)
        let fullY = tilesY * tileSize
        if fullY < winH && tilesX > 0 {
            let remH = winH - fullY
            fillHighpassBand(bandYStart: winY0 + fullY, bandH: remH)
            for r in 0..<remH {
                let srcRow = r * winW
                let dstRow = r * tileSize
                for tx in 0..<tilesX {
                    let xBase = tx * tileSize
                    for c in 0..<tileSize {
                        accum[dstRow + c] += yHpBand[srcRow + xBase + c]
                        counts[dstRow + c] += 1.0
                    }
                }
            }
        }

        var folded = [Double](repeating: 0.0, count: tileSize * tileSize)
        var fMean = 0.0
        for i in 0..<folded.count {
            folded[i] = accum[i] / max(1.0, counts[i])
            fMean += folded[i]
        }
        fMean /= Double(folded.count)
        for i in 0..<folded.count { folded[i] -= fMean }

        var re = folded
        var im = [Double](repeating: 0.0, count: tileSize * tileSize)
        fft2d(&re, &im, n: tileSize, inverse: false)
        let conjRe = pilotFFTConj.re
        let conjIm = pilotFFTConj.im
        for i in 0..<re.count {
            let ar = re[i], ai = im[i], br = conjRe[i], bi = conjIm[i]
            re[i] = ar * br - ai * bi
            im[i] = ar * bi + ai * br
        }
        fft2d(&re, &im, n: tileSize, inverse: true)

        var peakIdx = 0
        var peakVal = -Double.infinity
        var sumX = 0.0
        var sumXSq = 0.0
        for i in 0..<re.count {
            let v = re[i]
            if v > peakVal { peakVal = v; peakIdx = i }
            sumX += v
            sumXSq += v * v
        }
        let dy = peakIdx / tileSize
        let dx = peakIdx % tileSize
        let meanXc = sumX / Double(re.count)
        let stdXc = max(1e-9, sqrt(max(0.0, sumXSq / Double(re.count) - meanXc * meanXc)))
        let pilotZ = (peakVal - meanXc) / stdXc

        var aligned = [Double](repeating: 0.0, count: tileSize * tileSize)
        for r in 0..<tileSize {
            let sr = (r + dy) & (tileSize - 1)
            let dstOff = r * tileSize, srcOff = sr * tileSize
            for c in 0..<tileSize {
                aligned[dstOff + c] = folded[srcOff + ((c + dx) & (tileSize - 1))]
            }
        }

        let totalBits = 152 // 128 payload + 24 CRC
        var bitAcc = [Double](repeating: 0.0, count: totalBits)
        var bitCnt = [Double](repeating: 0.0, count: totalBits)
        for i in 0..<dataBlockCount {
            let bId = tileOrder[pilotBlockCount + i]
            let by = bId / tileBlocksSide
            let bx = bId % tileBlocksSide
            let s = (
                (dct8CoeffTile(aligned, bx: bx, by: by, u: 1, v: 2) - dct8CoeffTile(aligned, bx: bx, by: by, u: 2, v: 1)) +
                (dct8CoeffTile(aligned, bx: bx, by: by, u: 1, v: 3) - dct8CoeffTile(aligned, bx: bx, by: by, u: 3, v: 1)) +
                (dct8CoeffTile(aligned, bx: bx, by: by, u: 2, v: 3) - dct8CoeffTile(aligned, bx: bx, by: by, u: 3, v: 2))
            ) / 3.0
            let bIdx = i % totalBits
            bitAcc[bIdx] += s
            bitCnt[bIdx] += 1.0
        }

        var means = [Double](repeating: 0.0, count: totalBits)
        var bits = [UInt8](repeating: 0, count: totalBits)
        var confSum = 0.0
        for i in 0..<totalBits {
            means[i] = bitAcc[i] / max(1.0, bitCnt[i])
            bits[i] = means[i] > 0.0 ? 1 : 0
            confSum += abs(means[i])
        }

        func checkBits(_ bArr: [UInt8]) -> (payload: Data, crcOk: Bool) {
            var raw = [UInt8](repeating: 0, count: 19)
            for i in 0..<totalBits {
                if bArr[i] != 0 { raw[i >> 3] |= UInt8(1 << (7 - (i & 7))) }
            }
            let payload = Data(raw[0..<16])
            let gotCrc = (UInt32(raw[16]) << 16) | (UInt32(raw[17]) << 8) | UInt32(raw[18])
            return (payload, ProofCamTileWatermarkV2.crc24(payload) == gotCrc)
        }

        var res = checkBits(bits)
        if !res.crcOk && pilotZ >= 7.5 {
            let weakest = Array((0..<totalBits).sorted { abs(means[$0]) < abs(means[$1]) }.prefix(10))
            for i1 in weakest {
                bits[i1] ^= 1
                let tr = checkBits(bits)
                if tr.crcOk { res = tr; break }
                bits[i1] ^= 1
            }
            if !res.crcOk {
                let w8 = Array(weakest.prefix(8))
                outer: for a in 0..<w8.count {
                    for b in (a + 1)..<w8.count {
                        bits[w8[a]] ^= 1
                        bits[w8[b]] ^= 1
                        let tr = checkBits(bits)
                        if tr.crcOk { res = tr; break outer }
                        bits[w8[a]] ^= 1
                        bits[w8[b]] ^= 1
                    }
                }
            }
        }

        return DecodeResult(
            found: res.crcOk,
            scheme: "proofcam-tilewm-v2.1",
            payload: res.payload,
            pilotZ: pilotZ,
            matchedPeriodPx: tObs,
            phaseDx: dx,
            phaseDy: dy,
            estimatedScale: Double(tileSize) / tObs,
            validTileFraction: totalFullTiles > 0 ? (Double(validTiles) / Double(totalFullTiles)) : 1.0,
            confidence: confSum / Double(totalBits)
        )
    }

    private static func decodeSource(
        _ src: LumaSource,
        minPilotZ: Double,
        shouldCancel: (() -> Bool)?
    ) -> DecodeResult {
        var best = emptyResult()
        let width = src.width
        let height = src.height

        func tryPeriod(_ tObs: Double) -> DecodeResult? {
            for mult in [1.0, 0.996, 1.004] {
                if shouldCancel?() == true { return nil }
                let tTry = tObs * mult
                if tTry < 44.0 { continue }
                let r = foldAndDecodeTileForPeriod(src, tObs: tTry, shouldCancel: shouldCancel)
                if shouldCancel?() == true { return nil }
                let ok = r.found && r.pilotZ >= minPilotZ
                let cand = DecodeResult(
                    found: ok,
                    scheme: r.scheme,
                    payload: r.payload,
                    pilotZ: r.pilotZ,
                    matchedPeriodPx: r.matchedPeriodPx,
                    phaseDx: r.phaseDx,
                    phaseDy: r.phaseDy,
                    estimatedScale: r.estimatedScale,
                    validTileFraction: r.validTileFraction,
                    confidence: r.confidence
                )
                if ok { return cand }
                if cand.pilotZ > best.pilotZ { best = cand }
            }
            return nil
        }

        // Fast path: uncropped canonical short_edge / 8 hypothesis (0 extra full-image allocations!)
        let canonicalT = Double(min(width, height)) / 8.0
        if canonicalT >= 48.0 && canonicalT <= 420.0 {
            if let hit = tryPeriod(canonicalT) { return hit }
        }
        if shouldCancel?() == true { return emptyResult() }

        // Slow path: bounded center-crop 2D FFT PHAT autocorrelation search for cropped/letterboxed photos
        let periods = estimateTilePeriodsFromFFT(src)
        for tObs in periods {
            if shouldCancel?() == true { return emptyResult() }
            if abs(tObs - canonicalT) < 0.8 { continue }
            if let hit = tryPeriod(tObs) { return hit }
        }
        return best
    }

    /// Decode a 128-bit TileWM v2.1 capability secret from bounded RGBA pixel bytes (zero full-image Float64 copy!).
    public static func decodeTileWatermarkV2(
        rgba: [UInt8],
        width: Int,
        height: Int,
        minPilotZ: Double = 5.5,
        shouldCancel: (() -> Bool)? = nil
    ) -> DecodeResult {
        guard ProofCamDSPBounds.validateRGBA(count: rgba.count, width: width, height: height) else {
            return emptyResult()
        }
        return decodeSource(.rgba(rgba, width, height), minPilotZ: minPilotZ, shouldCancel: shouldCancel)
    }

    /// Decode a 128-bit TileWM v2.1 capability secret directly from a checked Float64 luma plane.
    public static func decodeTileWatermarkV2FromLuma(
        _ yNat: [Double],
        width: Int,
        height: Int,
        minPilotZ: Double = 5.5,
        shouldCancel: (() -> Bool)? = nil
    ) -> DecodeResult {
        guard ProofCamDSPBounds.validateLuma(count: yNat.count, width: width, height: height) else {
            return emptyResult()
        }
        return decodeSource(.luma(yNat, width, height), minPilotZ: minPilotZ, shouldCancel: shouldCancel)
    }
}
