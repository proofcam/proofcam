import Foundation

/// ProofCam Watermark Embedder (`proofcam-dct-norm512-v1`).
/// Embeds a 128-bit capability secret `S` + IEEE CRC-32 low-16 checksum across 4096 shuffled
/// 8x8 DCT blocks on a canonical 512x512 luminance grid, upsampling ONLY `delta_Y` back to native pixels.
public enum ProofCamWatermark {
    private static let canonSize = 512
    private static let blocksPerSide = 64
    private static let totalBlocks = 4096
    private static let baseStrength = 16.0
    private static let maxStrength = 28.0

    private static let dct8: [Double] = {
        var tbl = [Double](repeating: 0.0, count: 64)
        let s0 = sqrt(1.0 / 8.0), sk = sqrt(2.0 / 8.0)
        for k in 0..<8 {
            let s = (k == 0) ? s0 : sk
            for n in 0..<8 { tbl[k * 8 + n] = s * cos(Double.pi * Double(2 * n + 1) * Double(k) / 16.0) }
        }
        return tbl
    }()

    private static let crc32Table: [UInt32] = {
        (0..<256).map { i -> UInt32 in
            var c = UInt32(i)
            for _ in 0..<8 { c = (c & 1) != 0 ? (0xEDB88320 ^ (c >> 1)) : (c >> 1) }
            return c
        }
    }()

    public static func crc32Low16(_ data: Data) -> UInt16 {
        var c: UInt32 = 0xFFFFFFFF
        for b in data { c = crc32Table[Int((c ^ UInt32(b)) & 0xFF)] ^ (c >> 8) }
        return UInt16((c ^ 0xFFFFFFFF) & 0xFFFF)
    }

    private static func dct8Forward(_ blk: [Double]) -> [Double] {
        var tmp = [Double](repeating: 0.0, count: 64)
        var out = [Double](repeating: 0.0, count: 64)
        for r in 0..<8 {
            for k in 0..<8 {
                var s = 0.0
                for n in 0..<8 { s += blk[r * 8 + n] * dct8[k * 8 + n] }
                tmp[r * 8 + k] = s
            }
        }
        for c in 0..<8 {
            for k in 0..<8 {
                var s = 0.0
                for n in 0..<8 { s += tmp[n * 8 + c] * dct8[k * 8 + n] }
                out[k * 8 + c] = s
            }
        }
        return out
    }

    private static func dct8Inverse(_ coeff: [Double]) -> [Double] {
        var tmp = [Double](repeating: 0.0, count: 64)
        var out = [Double](repeating: 0.0, count: 64)
        for r in 0..<8 {
            for n in 0..<8 {
                var s = 0.0
                for k in 0..<8 { s += coeff[r * 8 + k] * dct8[k * 8 + n] }
                tmp[r * 8 + n] = s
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

    /// Embed 16-byte capability secret `S` into RGBA8888 pixel buffer, returning watermarked RGBA8888.
    public static func embed(rgba: [UInt8], width: Int, height: Int, secret: Data) -> [UInt8] {
        precondition(secret.count == 16, "Secret must be 16 bytes (128 bits)")
        let crc = crc32Low16(secret)
        var frameBytes = [UInt8](secret)
        frameBytes.append(UInt8((crc >> 8) & 0xFF))
        frameBytes.append(UInt8(crc & 0xFF))

        var frameBits = [Double](repeating: -1.0, count: 144)
        for i in 0..<144 {
            let bit = (frameBytes[i >> 3] >> (7 - (i & 7))) & 1
            frameBits[i] = (bit == 1) ? 1.0 : -1.0
        }

        let yNat = ProofCamCanonicalImage.rgbaToLuma(rgba, width: width, height: height)
        let yCanon = ProofCamCanonicalImage.canonicalBoxResize(yNat, sw: width, sh: height, dw: canonSize, dh: canonSize)
        var yMarked = yCanon
        let order = ProofCamCanonicalImage.portableBlockOrder()

        for (idx, blkId) in order.enumerated() {
            let bitVal = frameBits[idx % 144]
            let by = blkId / blocksPerSide
            let bx = blkId % blocksPerSide
            var blk = [Double](repeating: 0.0, count: 64)
            for r in 0..<8 {
                let rowOff = (by * 8 + r) * canonSize + (bx * 8)
                for c in 0..<8 { blk[r * 8 + c] = yCanon[rowOff + c] }
            }
            var coeff = dct8Forward(blk)
            var acSum = 0.0
            for r in 1..<5 { for c in 1..<5 { acSum += abs(coeff[r * 8 + c]) } }
            let strength = min(maxStrength, baseStrength + (acSum / 16.0) * 0.45)

            for (i1, i2) in [(2 * 8 + 3, 3 * 8 + 2), (1 * 8 + 4, 4 * 8 + 1)] {
                let diff = coeff[i1] - coeff[i2]
                if bitVal > 0 && diff < strength {
                    let adj = (strength - diff) * 0.5
                    coeff[i1] += adj; coeff[i2] -= adj
                } else if bitVal < 0 && diff > -strength {
                    let adj = (strength + diff) * 0.5
                    coeff[i1] -= adj; coeff[i2] += adj
                }
            }
            let spatial = dct8Inverse(coeff)
            for r in 0..<8 {
                let rowOff = (by * 8 + r) * canonSize + (bx * 8)
                for c in 0..<8 { yMarked[rowOff + c] = spatial[r * 8 + c] }
            }
        }

        var deltaCanon = [Double](repeating: 0.0, count: canonSize * canonSize)
        for i in 0..<deltaCanon.count { deltaCanon[i] = yMarked[i] - yCanon[i] }

        // Bilinearly upsample delta_Y to native resolution and apply uniformly to R, G, B (exact luma shift!)
        var out = rgba
        let scaleX = Double(canonSize) / Double(width)
        let scaleY = Double(canonSize) / Double(height)
        for y in 0..<height {
            let sy = (Double(y) + 0.5) * scaleY - 0.5
            let y0 = max(0, min(canonSize - 1, Int(floor(sy))))
            let y1 = min(canonSize - 1, y0 + 1)
            let wy = max(0.0, min(1.0, sy - Double(y0)))
            for x in 0..<width {
                let sx = (Double(x) + 0.5) * scaleX - 0.5
                let x0 = max(0, min(canonSize - 1, Int(floor(sx))))
                let x1 = min(canonSize - 1, x0 + 1)
                let wx = max(0.0, min(1.0, sx - Double(x0)))
                let v0 = deltaCanon[y0 * canonSize + x0] * (1 - wx) + deltaCanon[y0 * canonSize + x1] * wx
                let v1 = deltaCanon[y1 * canonSize + x0] * (1 - wx) + deltaCanon[y1 * canonSize + x1] * wx
                let dy = v0 * (1 - wy) + v1 * wy
                let p = (y * width + x) * 4
                out[p]     = UInt8(max(0, min(255, Int((Double(rgba[p])     + dy).rounded()))))
                out[p + 1] = UInt8(max(0, min(255, Int((Double(rgba[p + 1]) + dy).rounded()))))
                out[p + 2] = UInt8(max(0, min(255, Int((Double(rgba[p + 2]) + dy).rounded()))))
            }
        }
        return out
    }
}

/// ProofCam Tile Watermark Embedder v2.1 (`proofcam-tilewm-v2.1`).
/// Exact cross-platform parity with Python `benchmarks/watermark/tile_sync_wm.py` and JS `verifier/dsp.js`:
/// - Aspect-preserving canonical short-edge = 1024px (`TILE_SIZE = 128`, 8 tiles across short edge).
/// - 128-bit payload + IEEE CRC-32 low-24 checksum (152 bits) across 200 data blocks + 56 sync pilot blocks.
/// - Lower mid-frequency symmetric DCT pairs: ((1,2),(2,1)), ((1,3),(3,1)), ((2,3),(3,2)).
/// - Local gradient texture masking + bilinear upsampling of ONLY `delta_Y` back to native resolution.
public enum ProofCamTileWatermarkV2 {
    public static let schemeId = "proofcam-tilewm-v2.1"
    private static let tileSize = 128
    private static let blockSize = 8
    private static let tileBlocksSide = 16
    private static let tileTotalBlocks = 256
    private static let canonShortEdge = 1024
    private static let pilotBlockCount = 56
    private static let dataBlockCount = 200
    public static let tileSeed: UInt32 = 0x54494C45 // "TILE"
    private static let pilotStrength = 16.0
    private static let dataStrength = 18.0

    private static let dct8: [Double] = {
        var tbl = [Double](repeating: 0.0, count: 64)
        let s0 = sqrt(1.0 / 8.0), sk = sqrt(2.0 / 8.0)
        for k in 0..<8 {
            let s = (k == 0) ? s0 : sk
            for n in 0..<8 { tbl[k * 8 + n] = s * cos(Double.pi * Double(2 * n + 1) * Double(k) / 16.0) }
        }
        return tbl
    }()

    private static let crc32Table: [UInt32] = {
        (0..<256).map { i -> UInt32 in
            var c = UInt32(i)
            for _ in 0..<8 { c = (c & 1) != 0 ? (0xEDB88320 ^ (c >> 1)) : (c >> 1) }
            return c
        }
    }()

    public static func crc24(_ data: Data) -> UInt32 {
        var c: UInt32 = 0xFFFFFFFF
        for b in data { c = crc32Table[Int((c ^ UInt32(b)) & 0xFF)] ^ (c >> 8) }
        return (c ^ 0xFFFFFFFF) & 0xFFFFFF
    }

    public static func portableTileOrder(seed: UInt32 = tileSeed) -> [Int] {
        var arr = Array(0..<tileTotalBlocks)
        var x = seed
        for i in stride(from: tileTotalBlocks - 1, through: 1, by: -1) {
            x = 1664525 &* x &+ 1013904223
            let j = Int(x % UInt32(i + 1))
            arr.swapAt(i, j)
        }
        return arr
    }

    private static func pilotBits(seed: UInt32 = tileSeed) -> [Double] {
        var x = seed ^ 0xA5A55A5A
        var bits = [Double](repeating: 0.0, count: pilotBlockCount)
        for i in 0..<pilotBlockCount {
            x = 1664525 &* x &+ 1013904223
            bits[i] = ((x >> 16) & 1) != 0 ? 1.0 : -1.0
        }
        return bits
    }

    private static func dct8Inverse(_ coeff: [Double]) -> [Double] {
        var tmp = [Double](repeating: 0.0, count: 64)
        var out = [Double](repeating: 0.0, count: 64)
        for r in 0..<8 {
            for n in 0..<8 {
                var s = 0.0
                for k in 0..<8 { s += coeff[r * 8 + k] * dct8[k * 8 + n] }
                tmp[r * 8 + n] = s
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

    internal static func buildPayloadTile(secret: Data) -> [Double] {
        precondition(secret.count == 16, "Secret must be 16 bytes (128 bits)")
        let crc = crc24(secret)
        var frameBytes = [UInt8](secret)
        frameBytes.append(UInt8((crc >> 16) & 0xFF))
        frameBytes.append(UInt8((crc >> 8) & 0xFF))
        frameBytes.append(UInt8(crc & 0xFF))

        var frameBits = [Double](repeating: -1.0, count: 152)
        for i in 0..<152 {
            let bit = (frameBytes[i >> 3] >> (7 - (i & 7))) & 1
            frameBits[i] = (bit == 1) ? 1.0 : -1.0
        }

        let order = portableTileOrder()
        let pbits = pilotBits()
        let pairs: [(Int, Int)] = [
            (1 * 8 + 2, 2 * 8 + 1),
            (1 * 8 + 3, 3 * 8 + 1),
            (2 * 8 + 3, 3 * 8 + 2),
        ]

        var tile = [Double](repeating: 0.0, count: tileSize * tileSize)

        for i in 0..<pilotBlockCount {
            let bId = order[i]
            let sgn = pbits[i]
            var coeff = [Double](repeating: 0.0, count: 64)
            for (i1, i2) in pairs {
                coeff[i1] = sgn * pilotStrength * 0.5
                coeff[i2] = -sgn * pilotStrength * 0.5
            }
            let sp = dct8Inverse(coeff)
            let by = bId / tileBlocksSide
            let bx = bId % tileBlocksSide
            for r in 0..<8 {
                let rowOff = (by * 8 + r) * tileSize + (bx * 8)
                for c in 0..<8 { tile[rowOff + c] = sp[r * 8 + c] }
            }
        }

        for i in 0..<dataBlockCount {
            let bId = order[pilotBlockCount + i]
            let sgn = frameBits[i % 152]
            var coeff = [Double](repeating: 0.0, count: 64)
            for (i1, i2) in pairs {
                coeff[i1] = sgn * dataStrength * 0.5
                coeff[i2] = -sgn * dataStrength * 0.5
            }
            let sp = dct8Inverse(coeff)
            let by = bId / tileBlocksSide
            let bx = bId % tileBlocksSide
            for r in 0..<8 {
                let rowOff = (by * 8 + r) * tileSize + (bx * 8)
                for c in 0..<8 { tile[rowOff + c] = sp[r * 8 + c] }
            }
        }

        let mean = tile.reduce(0.0, +) / Double(tile.count)
        for i in 0..<tile.count { tile[i] -= mean }
        return tile
    }

    internal static func bilinearResize(_ src: [Double], sw: Int, sh: Int, dw: Int, dh: Int) -> [Double] {
        var dst = [Double](repeating: 0.0, count: dw * dh)
        let scaleX = Double(sw) / Double(dw)
        let scaleY = Double(sh) / Double(dh)
        for y in 0..<dh {
            let sy = (Double(y) + 0.5) * scaleY - 0.5
            let y0 = max(0, min(sh - 1, Int(floor(sy))))
            let y1 = min(sh - 1, y0 + 1)
            let wy = max(0.0, min(1.0, sy - Double(y0)))
            for x in 0..<dw {
                let sx = (Double(x) + 0.5) * scaleX - 0.5
                let x0 = max(0, min(sw - 1, Int(floor(sx))))
                let x1 = min(sw - 1, x0 + 1)
                let wx = max(0.0, min(1.0, sx - Double(x0)))
                let v0 = src[y0 * sw + x0] * (1.0 - wx) + src[y0 * sw + x1] * wx
                let v1 = src[y1 * sw + x0] * (1.0 - wx) + src[y1 * sw + x1] * wx
                dst[y * dw + x] = v0 * (1.0 - wy) + v1 * wy
            }
        }
        return dst
    }

    /// Embed 16-byte capability secret `S` into RGBA8888 pixel buffer using self-sync `proofcam-tilewm-v2.1`.
    public static func embed(rgba: [UInt8], width: Int, height: Int, secret: Data) -> [UInt8] {
        let shortEdge = Double(min(width, height))
        let scale = Double(canonShortEdge) / shortEdge
        let cw = max(tileSize, Int((Double(width) * scale).rounded()))
        let ch = max(tileSize, Int((Double(height) * scale).rounded()))

        let tile = buildPayloadTile(secret: secret)
        let yNat = ProofCamCanonicalImage.rgbaToLuma(rgba, width: width, height: height)
        let yCanon = bilinearResize(yNat, sw: width, sh: height, dw: cw, dh: ch)

        var deltaCanon = [Double](repeating: 0.0, count: cw * ch)
        for y in 0..<ch {
            let ty = y % tileSize
            let yPrev = max(0, y - 1)
            for x in 0..<cw {
                let tx = x % tileSize
                let xPrev = max(0, x - 1)
                let gx = abs(yCanon[y * cw + x] - yCanon[y * cw + xPrev])
                let gy = abs(yCanon[y * cw + x] - yCanon[yPrev * cw + x])
                let activity = max(0.65, min(1.35, 0.65 + (gx + gy) / 40.0))
                deltaCanon[y * cw + x] = tile[ty * tileSize + tx] * activity
            }
        }

        let deltaNat = bilinearResize(deltaCanon, sw: cw, sh: ch, dw: width, dh: height)
        var out = rgba
        for i in 0..<(width * height) {
            let dy = deltaNat[i]
            let p = i * 4
            out[p]     = UInt8(max(0, min(255, Int((Double(rgba[p])     + dy).rounded()))))
            out[p + 1] = UInt8(max(0, min(255, Int((Double(rgba[p + 1]) + dy).rounded()))))
            out[p + 2] = UInt8(max(0, min(255, Int((Double(rgba[p + 2]) + dy).rounded()))))
        }
        return out
    }
}
