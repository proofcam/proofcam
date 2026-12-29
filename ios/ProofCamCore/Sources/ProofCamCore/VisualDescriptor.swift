import Foundation

/// ProofCam Visual Descriptor `proofcam-msgrid-v2.2` (136 bytes) — Byte-for-Byte Parity with Python & JS!
public enum ProofCamVisualDescriptor {
    public static let byteLength = 136

    private static func buildDCTTable(_ n: Int) -> [Double] {
        var tbl = [Double](repeating: 0.0, count: n * n)
        let s0 = sqrt(1.0 / Double(n))
        let sk = sqrt(2.0 / Double(n))
        for k in 0..<n {
            let s = (k == 0) ? s0 : sk
            for i in 0..<n {
                tbl[k * n + i] = s * cos(Double.pi * Double(2 * i + 1) * Double(k) / Double(2 * n))
            }
        }
        return tbl
    }

    private static let dct16 = buildDCTTable(16)
    private static let dct32 = buildDCTTable(32)

    private static func dct2D(_ src: [Double], n: Int, tbl: [Double]) -> [Double] {
        var tmp = [Double](repeating: 0.0, count: n * n)
        var out = [Double](repeating: 0.0, count: n * n)
        for r in 0..<n {
            let rowOff = r * n
            for k in 0..<n {
                var sum = 0.0
                let tOff = k * n
                for i in 0..<n { sum += src[rowOff + i] * tbl[tOff + i] }
                tmp[rowOff + k] = sum
            }
        }
        for c in 0..<n {
            for k in 0..<n {
                var sum = 0.0
                let tOff = k * n
                for i in 0..<n { sum += tmp[i * n + c] * tbl[tOff + i] }
                out[k * n + c] = sum
            }
        }
        return out
    }

    private static func gradEnergy(_ buf: [Double], w: Int, h: Int) -> Double {
        var gx = 0.0
        for r in 0..<h {
            for c in 0..<(w - 1) { gx += abs(buf[r * w + c + 1] - buf[r * w + c]) }
        }
        var gy = 0.0
        for r in 0..<(h - 1) {
            for c in 0..<w { gy += abs(buf[(r + 1) * w + c] - buf[r * w + c]) }
        }
        return gx / Double(h * (w - 1)) + gy / Double((h - 1) * w)
    }

    private static func dctHash(_ luma: [Double], w: Int, h: Int, size: Int, k: Int) -> ([UInt8], UInt8) {
        let arr = ProofCamCanonicalImage.canonicalBoxResize(luma, sw: w, sh: h, dw: size, dh: size)
        let quality = UInt8(min(100, Int((gradEnergy(arr, w: size, h: size) * 4.0).rounded())))
        let tbl = (size == 32) ? dct32 : dct16
        let coeff = dct2D(arr, n: size, tbl: tbl)
        var vals = [Double]()
        vals.reserveCapacity(k * k)
        for r in 1...k {
            for c in 1...k { vals.append(coeff[r * size + c]) }
        }
        let sorted = vals.sorted()
        let mid = sorted.count / 2
        let med = (sorted[mid - 1] + sorted[mid]) * 0.5
        var bytes = [UInt8](repeating: 0, count: (k * k) / 8)
        for i in 0..<vals.count {
            if vals[i] > med + 1e-9 {
                bytes[i >> 3] |= UInt8(1 << (7 - (i & 7)))
            }
        }
        return (bytes, quality)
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

    private static func quantByte(_ val: Double, lo: Double, hi: Double) -> UInt8 {
        let t = (val - lo) / (hi - lo)
        let q = Int(floor(t * 255.0 + 0.5))
        return UInt8(max(0, min(255, q)))
    }

    public struct CropRefEntry: Sendable {
        public let name: String
        public let aspectWidth: Int
        public let aspectHeight: Int
        public let visiblePermille: Int
        public let descriptorBytes: Data
    }

    public static func computeFromLuma(_ luma: [Double], width: Int, height: Int) -> Data {
        let g256 = ProofCamCanonicalImage.canonicalBoxResize(luma, sw: width, sh: height, dw: 256, dh: 256)

        let gMean = g256.reduce(0.0, +) / Double(g256.count)
        let gVar = g256.reduce(0.0) { $0 + ($1 - gMean) * ($1 - gMean) } / Double(g256.count)
        let gStd = max(4.0, sqrt(gVar))
        let gGrad = max(1.0, gradEnergy(g256, w: 256, h: 256))

        var out = Data()
        out.reserveCapacity(byteLength)

        // Global 64-bit DCT (8 B)
        out.append(contentsOf: dctHash(g256, w: 256, h: 256, size: 32, k: 8).0)

        // 4 Quadrant 64-bit DCTs (32 B)
        for r in 0..<2 {
            for c in 0..<2 {
                let p = cropLuma(g256, w: 256, x0: c * 128, y0: r * 128, x1: (c + 1) * 128, y1: (r + 1) * 128)
                out.append(contentsOf: dctHash(p, w: 128, h: 128, size: 32, k: 8).0)
            }
        }

        // 16 Local 4x4 Tiles x 6 bytes (96 B)
        for r in 0..<4 {
            for c in 0..<4 {
                let p = cropLuma(g256, w: 256, x0: c * 64, y0: r * 64, x1: (c + 1) * 64, y1: (r + 1) * 64)
                let (h16, qual) = dctHash(p, w: 64, h: 64, size: 16, k: 4)
                let m = p.reduce(0.0, +) / Double(p.count)
                let v = p.reduce(0.0) { $0 + ($1 - m) * ($1 - m) } / Double(p.count)
                let s = sqrt(v)
                let gr = gradEnergy(p, w: 64, h: 64)

                out.append(contentsOf: h16)
                out.append(quantByte((m - gMean) / gStd, lo: -3.0, hi: 3.0))
                out.append(quantByte(s / gStd, lo: 0.0, hi: 3.0))
                out.append(quantByte(gr / gGrad, lo: 0.0, hi: 4.0))
                out.append(min(100, qual))
            }
        }
        return out
    }

    public static func compute(rgba: [UInt8], width: Int, height: Int) -> Data {
        let luma = ProofCamCanonicalImage.rgbaToLuma(rgba, width: width, height: height)
        return computeFromLuma(luma, width: width, height: height)
    }

    /// Compute `proofcam-croprefs-v1` centered publishing-format descriptors with integer-only `visible_permille`.
    public static func computeCropRefsV1(rgba: [UInt8], width: Int, height: Int) -> [CropRefEntry] {
        let luma = ProofCamCanonicalImage.rgbaToLuma(rgba, width: width, height: height)
        let presets: [(String, Int, Int)] = [
            ("square_1x1", 1, 1),
            ("portrait_4x5", 4, 5),
            ("vertical_9x16", 9, 16),
        ]
        let curAr = Double(width) / Double(height)
        var results: [CropRefEntry] = []
        for (name, aw, ah) in presets {
            let targetAr = Double(aw) / Double(ah)
            let cw: Int
            let ch: Int
            if curAr > targetAr {
                cw = max(1, Int((Double(height) * targetAr).rounded()))
                ch = height
            } else {
                cw = width
                ch = max(1, Int((Double(width) / targetAr).rounded()))
            }
            let frac = Double(cw * ch) / Double(max(1, width * height))
            if frac >= 0.97 { continue }
            let x0 = (width - cw) / 2
            let y0 = (height - ch) / 2
            let sub = cropLuma(luma, w: width, x0: x0, y0: y0, x1: x0 + cw, y1: y0 + ch)
            let desc = computeFromLuma(sub, width: cw, height: ch)
            results.append(CropRefEntry(
                name: name,
                aspectWidth: aw,
                aspectHeight: ah,
                visiblePermille: Int((frac * 1000.0).rounded()),
                descriptorBytes: desc
            ))
        }
        return results
    }
}
