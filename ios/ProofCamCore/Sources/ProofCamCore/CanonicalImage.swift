import Foundation

/// ProofCam Image Canonicalization v1 + `proofcam-msgrid-v2.2` (136 bytes) + Portable DCT Block Order.
/// Pure Swift Float64 reference matching Python `multiscale_v2.py` and JS `verifier/dsp.js` byte-for-byte.
public enum ProofCamCanonicalImage {
    public static let watermarkSeed: UInt32 = 0x50524F4F
    public static let canonWatermarkSize = 512
    public static let totalWatermarkBlocks = 4096

    /// Exact BT.601 luminance in Double from tightly packed RGBA8888 bytes.
    public static func rgbaToLuma(_ rgba: [UInt8], width: Int, height: Int) -> [Double] {
        var out = [Double](repeating: 0.0, count: width * height)
        for i in 0..<(width * height) {
            let p = i * 4
            out[i] = 0.299 * Double(rgba[p]) + 0.587 * Double(rgba[p + 1]) + 0.114 * Double(rgba[p + 2])
        }
        return out
    }

    /// Exact separable box-area downsampler in Float64 (100% parity with Python & JS).
    public static func canonicalBoxResize(
        _ src: [Double],
        sw: Int, sh: Int,
        dw: Int, dh: Int
    ) -> [Double] {
        if sw == dw && sh == dh { return src }

        // Horizontal pass: (sh, sw) -> (sh, dw)
        var tmp = [Double](repeating: 0.0, count: sh * dw)
        let scaleX = Double(sw) / Double(dw)
        for dx in 0..<dw {
            let s0 = Double(dx) * scaleX
            let s1 = Double(dx + 1) * scaleX
            let i0 = max(0, Int(floor(s0)))
            let i1 = min(sw, Int(ceil(s1)))
            var weights = [Double](repeating: 0.0, count: max(0, i1 - i0))
            var total = 0.0
            for s in i0..<i1 {
                let ov = min(s1, Double(s + 1)) - max(s0, Double(s))
                if ov > 0.0 {
                    weights[s - i0] = ov
                    total += ov
                }
            }
            let inv = total > 0.0 ? (1.0 / total) : 0.0
            for y in 0..<sh {
                let rowOff = y * sw
                var acc = 0.0
                for k in 0..<weights.count {
                    acc += src[rowOff + i0 + k] * weights[k]
                }
                tmp[y * dw + dx] = acc * inv
            }
        }

        // Vertical pass: (sh, dw) -> (dh, dw)
        var dst = [Double](repeating: 0.0, count: dh * dw)
        let scaleY = Double(sh) / Double(dh)
        for dy in 0..<dh {
            let s0 = Double(dy) * scaleY
            let s1 = Double(dy + 1) * scaleY
            let i0 = max(0, Int(floor(s0)))
            let i1 = min(sh, Int(ceil(s1)))
            var weights = [Double](repeating: 0.0, count: max(0, i1 - i0))
            var total = 0.0
            for s in i0..<i1 {
                let ov = min(s1, Double(s + 1)) - max(s0, Double(s))
                if ov > 0.0 {
                    weights[s - i0] = ov
                    total += ov
                }
            }
            let inv = total > 0.0 ? (1.0 / total) : 0.0
            let dstOff = dy * dw
            for x in 0..<dw {
                var acc = 0.0
                for k in 0..<weights.count {
                    acc += tmp[(i0 + k) * dw + x] * weights[k]
                }
                dst[dstOff + x] = acc * inv
            }
        }
        return dst
    }

    /// Deterministic LCG Fisher-Yates permutation over 0..<4096 (matches Python & JS exactly!).
    public static func portableBlockOrder(seed: UInt32 = watermarkSeed) -> [Int] {
        var arr = Array(0..<totalWatermarkBlocks)
        var x = seed
        for i in stride(from: totalWatermarkBlocks - 1, through: 1, by: -1) {
            x = x &* 1664525 &+ 1013904223
            let j = Int(x % UInt32(i + 1))
            arr.swapAt(i, j)
        }
        return arr
    }
}
