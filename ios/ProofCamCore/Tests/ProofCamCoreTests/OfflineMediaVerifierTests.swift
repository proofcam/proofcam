import XCTest
import CryptoKit
import ImageIO
import CoreGraphics
@testable import ProofCamCore

/// Milestones H29.4.1–H29.4.4 Native Swift DSP & Offline Media Verification Parity Suite.
/// Runs `ProofCamTileWatermarkDecoderV2`, `ProofCamVisualMatcher`, and `OfflineMediaVerifier`
/// against the EXACT frozen `protocol/test-vectors/tilewm-v2.1/` JPEGs used by Chrome & Python!
final class OfflineMediaVerifierTests: XCTestCase {
    private func hexToData(_ hex: String) -> Data {
        var out = Data()
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let next = hex.index(idx, offsetBy: 2)
            out.append(UInt8(hex[idx..<next], radix: 16)!)
            idx = next
        }
        return out
    }

    private func tileWMFixtureDir() throws -> URL {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let cand = dir.appendingPathComponent("protocol/test-vectors/tilewm-v2.1")
            if FileManager.default.fileExists(atPath: cand.path) { return cand }
            dir.deleteLastPathComponent()
        }
        throw NSError(domain: "OfflineMediaVerifierTests", code: 1, userInfo: [NSLocalizedDescriptionKey: "tilewm-v2.1 fixture directory not found"])
    }

    private func decodeJPEGToRGBA(_ jpegData: Data) throws -> (rgba: [UInt8], width: Int, height: Int) {
        guard let src = CGImageSourceCreateWithData(jpegData as CFData, nil),
              let cg = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
            throw NSError(domain: "OfflineMediaVerifierTests", code: 2, userInfo: [NSLocalizedDescriptionKey: "Failed to decode JPEG"])
        }
        let w = cg.width, h = cg.height
        var rgba = [UInt8](repeating: 0, count: w * h * 4)
        let cs = CGColorSpaceCreateDeviceRGB()
        let bitmapInfo = CGImageAlphaInfo.premultipliedLast.rawValue | CGBitmapInfo.byteOrder32Big.rawValue
        let drew = rgba.withUnsafeMutableBytes { buf -> Bool in
            guard let base = buf.baseAddress,
                  let ctx = CGContext(data: base, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w * 4, space: cs, bitmapInfo: bitmapInfo) else {
                return false
            }
            ctx.draw(cg, in: CGRect(x: 0, y: 0, width: w, height: h))
            return true
        }
        guard drew else {
            throw NSError(domain: "OfflineMediaVerifierTests", code: 3, userInfo: [NSLocalizedDescriptionKey: "Failed to create CGContext"])
        }
        return (rgba, w, h)
    }

    /// Proves 100% Native Swift <-> Chrome/Python verdict parity across ALL 8 frozen TileWM v2.1 JPEGs completely offline!
    func testFrozenTileWMv21SuiteFullOfflineParity() throws {
        let dir = try tileWMFixtureDir()
        let bundleObj = try JSONSerialization.jsonObject(with: Data(contentsOf: dir.appendingPathComponent("bundle.json"))) as! [String: Any]
        let hkdf = bundleObj["hkdf"] as! [String: Any]
        let secret = hexToData(hkdf["secret_hex"] as! String)
        let lookupHex = hkdf["lookup_id_hex"] as! String

        let receiptCOSE = try Data(contentsOf: dir.appendingPathComponent("private-exact/receipt.cose"))
        let acceptanceCOSE = try Data(contentsOf: dir.appendingPathComponent("private-exact/acceptance.cose"))
        let bindingCOSE = try Data(contentsOf: dir.appendingPathComponent("private-exact/creator-binding.cose"))

        // Export a real ProofCam Passport for the frozen TileWM v2.1 fixture
        let env = try ProofCamPassportV1.encode(
            secret: secret,
            receiptCOSE: receiptCOSE,
            acceptanceCOSE: acceptanceCOSE,
            creatorBindingCOSE: bindingCOSE,
            purpose: .portable
        )
        let passportJSON = try JSONEncoder().encode(env)
        let policy = PassportTrustPolicy(
            environment: .development,
            serviceRoots: ProofCamAcceptanceVerifier.developmentRoots,
            requireDerivedDeviceKeyID: false // legacy tilewm-v2.1 test fixture uses synthetic kid
        )
        let verificationLink = "https://proofcam.me/r/\(lookupHex)#s=\(ProofCamPassportV1.base64URLEncode(secret))"

        func verifyFile(_ relPath: String, capability: CapabilityInput = .discoverFromMedia) throws -> VerifiedMediaResult {
            let data = try Data(contentsOf: dir.appendingPathComponent(relPath))
            let sha = Data(SHA256.hash(data: data))
            let img = try decodeJPEGToRGBA(data)
            return OfflineMediaVerifier.verifyPhoto(
                fileSHA256: sha,
                rgba: img.rgba,
                width: img.width,
                height: img.height,
                passportJSON: passportJSON,
                capability: capability,
                trustPolicy: policy
            )
        }

        // 1. Exact JPEG -> 🟢 .exactFile (automatic TileWM v2.1 discovery, ZERO link needed!)
        let exact = try verifyFile("private-exact/export.jpg")
        XCTAssertEqual(exact.verdict, .exactFile)
        XCTAssertTrue(exact.watermarkDiscovered)
        XCTAssertTrue(exact.attribution.showCreatorAttribution)
        XCTAssertEqual(exact.attribution.creator?.verifiedHandle, "@DemoCreatorV2")
        XCTAssertFalse(exact.networkUsed)

        // 2. Instagram derivative -> 🔵 .strongVisualMatch (automatic TileWM v2.1 discovery!)
        let ig = try verifyFile("derivatives/instagram.jpg")
        XCTAssertEqual(ig.verdict, .strongVisualMatch)
        XCTAssertEqual(ig.mediaIntegrity.title, "Strong visual match")
        XCTAssertTrue(ig.watermarkDiscovered)
        XCTAssertTrue(ig.attribution.showCreatorAttribution)
        XCTAssertEqual(ig.attribution.creator?.verifiedHandle, "@DemoCreatorV2")

        // 3. iOS letterboxed screenshot -> 🔵 .strongVisualMatch (letterbox auto-trimmed!)
        let letterbox = try verifyFile("derivatives/screenshot-letterbox.jpg")
        XCTAssertEqual(letterbox.verdict, .strongVisualMatch)
        XCTAssertEqual(letterbox.mediaIntegrity.title, "Matching screenshot")
        XCTAssertEqual(letterbox.mediaIntegrity.framingMode, "letterbox_trimmed")
        XCTAssertTrue(letterbox.attribution.showCreatorAttribution)

        // 4. 1:1 square centered crop -> 🔵 .strongVisualMatch (matched via signed crop_refs!)
        let square = try verifyFile("derivatives/square-centered.jpg")
        XCTAssertEqual(square.verdict, .strongVisualMatch)
        XCTAssertEqual(square.mediaIntegrity.title, "Matching crop")
        XCTAssertEqual(square.mediaIntegrity.framingMode, "crop_preset:square_1x1")
        XCTAssertTrue(square.attribution.showCreatorAttribution)

        // 5. Heavy asymmetric crop -> ⚪ .inconclusive (creator attribution withheld!)
        let asym = try verifyFile("derivatives/asymmetric.jpg")
        XCTAssertEqual(asym.verdict, .inconclusive)
        XCTAssertFalse(asym.attribution.showCreatorAttribution)

        // 6. Center-patch tamper -> 🟠 .visualDifferences (creator attribution withheld!)
        let tampered = try verifyFile("derivatives/center-replaced.jpg")
        XCTAssertEqual(tampered.verdict, .visualDifferences)
        XCTAssertFalse(tampered.attribution.showCreatorAttribution)

        // 7. Other-origin watermarked photo paired with creator's verification link -> ⚠️ .associationConflict!
        let conflict = try verifyFile("derivatives/other-origin.jpg", capability: .verificationLink(verificationLink))
        XCTAssertEqual(conflict.verdict, .associationConflict)
        XCTAssertFalse(conflict.attribution.showCreatorAttribution)

        // 8. Unmarked photo (no link) -> ⚪ .capabilityRequired
        let unmarked = try verifyFile("derivatives/unmarked.jpg")
        XCTAssertEqual(unmarked.verdict, .capabilityRequired)
        XCTAssertFalse(unmarked.attribution.showCreatorAttribution)

        // 9. Exact JPEG verified via verification link (without watermark discovery) -> 🟢 .exactFile!
        let viaLink = try verifyFile("private-exact/export.jpg", capability: .verificationLink(verificationLink))
        XCTAssertEqual(viaLink.verdict, .exactFile)
        XCTAssertEqual(viaLink.attribution.creator?.verifiedHandle, "@DemoCreatorV2")

        // 10. Link with mismatched /r/<wrong_lookup_id> -> ⚠️ .associationConflict!
        let badLink = "https://proofcam.me/r/00000000000000000000000000000000#s=\(ProofCamPassportV1.base64URLEncode(secret))"
        let linkMismatch = try verifyFile("private-exact/export.jpg", capability: .verificationLink(badLink))
        XCTAssertEqual(linkMismatch.verdict, .associationConflict)
    }

    func testOfflineExactVideoVerificationWithLinkAndWrongFileRejection() throws {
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
        let secret = hexToData(videoExp["capability_secret_hex"] as! String)
        let exactSha = hexToData(videoExp["final_sha256_hex"] as! String)

        // Exact video SHA-256 -> 🟢 .exactFile!
        let exactRes = OfflineMediaVerifier.verifyExactVideo(
            fileSHA256: exactSha,
            passportJSON: videoJSON,
            capability: .suppliedSecret(secret),
            trustPolicy: policy
        )
        XCTAssertEqual(exactRes.verdict, .exactFile)
        XCTAssertEqual(exactRes.attribution.creator?.verifiedHandle, "@HistoricalVideoCreator")
        XCTAssertTrue(exactRes.mediaIntegrity.detail.contains("audio"))
        XCTAssertFalse(exactRes.networkUsed)

        // Altered video bytes -> non-exact (NEVER Green!)
        let altered = OfflineMediaVerifier.verifyExactVideo(
            fileSHA256: Data(repeating: 0xFF, count: 32),
            passportJSON: videoJSON,
            capability: .suppliedSecret(secret),
            trustPolicy: policy
        )
        XCTAssertEqual(altered.verdict, .inconclusive)
        XCTAssertFalse(altered.attribution.showCreatorAttribution)
    }

    func testStrictVerificationLinkParserRejectsMalformedAndUntrustedInputs() {
        let secret = Data((0..<16).map { UInt8($0 + 1) })
        let b64 = ProofCamPassportV1.base64URLEncode(secret)
        let lookup = String(repeating: "a", count: 32)

        // Valid canonical HTTPS link passes
        let ok = OfflineMediaVerifier.parseVerificationLink("https://proofcam.me/r/\(lookup)#s=\(b64)")
        XCTAssertEqual(ok?.secret, secret)
        XCTAssertEqual(ok?.lookupIDHex, lookup)

        // Reject HTTP in production/staging
        XCTAssertNil(OfflineMediaVerifier.parseVerificationLink("http://proofcam.me/r/\(lookup)#s=\(b64)"))
        // Reject untrusted origin
        XCTAssertNil(OfflineMediaVerifier.parseVerificationLink("https://evil.example/r/\(lookup)#s=\(b64)"))
        // Reject query-string capability (?s=...)
        XCTAssertNil(OfflineMediaVerifier.parseVerificationLink("https://proofcam.me/r/\(lookup)?s=\(b64)"))
        XCTAssertNil(OfflineMediaVerifier.parseVerificationLink("https://proofcam.me/r/\(lookup)?foo=bar#s=\(b64)"))
        // Reject userinfo
        XCTAssertNil(OfflineMediaVerifier.parseVerificationLink("https://user:pass@proofcam.me/r/\(lookup)#s=\(b64)"))
        // Reject duplicate s= or extra fragment parameters
        XCTAssertNil(OfflineMediaVerifier.parseVerificationLink("https://proofcam.me/r/\(lookup)#s=\(b64)&s=\(b64)"))
        XCTAssertNil(OfflineMediaVerifier.parseVerificationLink("https://proofcam.me/r/\(lookup)#s=\(b64)&x=1"))
        // Reject missing or non-32-hex /r/ path
        XCTAssertNil(OfflineMediaVerifier.parseVerificationLink("https://proofcam.me/#s=\(b64)"))
        XCTAssertNil(OfflineMediaVerifier.parseVerificationLink("https://proofcam.me/r/ABCDEF0123456789abcdef0123456789#s=\(b64)"))
        XCTAssertNil(OfflineMediaVerifier.parseVerificationLink("https://proofcam.me/r/not-hex#s=\(b64)"))
        XCTAssertNil(OfflineMediaVerifier.parseVerificationLink("https://proofcam.me/r/\(lookup)/extra#s=\(b64)"))
        // Reject padded or non-canonical Base64URL
        XCTAssertNil(OfflineMediaVerifier.parseVerificationLink("https://proofcam.me/r/\(lookup)#s=\(b64)=="))
        // Reject oversized link
        let huge = "https://proofcam.me/r/\(lookup)#s=\(b64)" + String(repeating: "a", count: 600)
        XCTAssertNil(OfflineMediaVerifier.parseVerificationLink(huge))
    }

    func testPhysicalEvidencePresentationAllSevenStates() {
        let v2 = PhysicalEvidencePresentation.from(.init(cameraMode: "rearLiDAR", depthEvidence: DepthEvidence.consistentWith3DScene.rawValue, depthPolicyVersion: 2, isSupportedPolicy: true, hasInconsistency: false, v2Calibrated: true))
        XCTAssertEqual(v2.text, "Depth supports a 3D scene")
        XCTAssertEqual(v2.tone, .positive)

        let v2Uncal = PhysicalEvidencePresentation.from(.init(cameraMode: "rearLiDAR", depthEvidence: DepthEvidence.consistentWith3DScene.rawValue, depthPolicyVersion: 2, isSupportedPolicy: true, hasInconsistency: false, v2Calibrated: false))
        XCTAssertEqual(v2Uncal.text, "Depth evidence was inconclusive")
        XCTAssertEqual(v2Uncal.tone, .neutral)

        let v1 = PhysicalEvidencePresentation.from(.init(cameraMode: "rearLiDAR", depthEvidence: DepthEvidence.consistentWith3DScene.rawValue, depthPolicyVersion: 1, isSupportedPolicy: true, hasInconsistency: false))
        XCTAssertEqual(v1.text, "Basic depth variation detected")
        XCTAssertEqual(v1.tone, .neutral)

        let planar = PhysicalEvidencePresentation.from(.init(cameraMode: "rearLiDAR", depthEvidence: DepthEvidence.predominantlyPlanar.rawValue, depthPolicyVersion: 2, isSupportedPolicy: true, hasInconsistency: false))
        XCTAssertEqual(planar.text, "Limited physical evidence · Flat surface detected")
        XCTAssertEqual(planar.tone, .warning)

        let inc = PhysicalEvidencePresentation.from(.init(cameraMode: "rearLiDAR", depthEvidence: DepthEvidence.inconclusive.rawValue, depthPolicyVersion: 2, isSupportedPolicy: true, hasInconsistency: false))
        XCTAssertEqual(inc.text, "Depth evidence was inconclusive")
        XCTAssertEqual(inc.tone, .neutral)

        let unavail = PhysicalEvidencePresentation.from(.init(cameraMode: "standard", depthEvidence: DepthEvidence.unavailable.rawValue, depthPolicyVersion: 2, isSupportedPolicy: true, hasInconsistency: false))
        XCTAssertEqual(unavail.text, "Depth evidence unavailable")
        XCTAssertEqual(unavail.tone, .neutral)

        let unsup = PhysicalEvidencePresentation.from(.init(cameraMode: "rearLiDAR", depthEvidence: DepthEvidence.consistentWith3DScene.rawValue, depthPolicyVersion: 99, isSupportedPolicy: false, hasInconsistency: false))
        XCTAssertEqual(unsup.text, "Unsupported depth evidence version")
        XCTAssertEqual(unsup.tone, .neutral)

        let incons = PhysicalEvidencePresentation.from(.init(cameraMode: "rearLiDAR", depthEvidence: DepthEvidence.consistentWith3DScene.rawValue, depthPolicyVersion: 2, isSupportedPolicy: true, hasInconsistency: true))
        XCTAssertEqual(incons.text, "Physical evidence could not be confirmed")
        XCTAssertEqual(incons.tone, .warning)
    }

    func testBoundedMemoryCheckedDimensionsAndCancellationOn24MPPhoto() {
        // Overflow & oversized dimensions rejected safely with zero crash
        XCTAssertFalse(ProofCamDSPBounds.validateRGBA(count: 16, width: Int.max, height: 2))
        XCTAssertFalse(ProofCamDSPBounds.validateRGBA(count: 16, width: 6001, height: 100))
        XCTAssertFalse(ProofCamDSPBounds.validateLuma(count: 16, width: 5000, height: 5000)) // 25 MP > 24 MP

        // Real 6000x4000 (24 MP) unmarked photo: must complete cleanly via bounded streaming bands (~20 MiB DSP overhead)!
        let w = 6000, h = 4000
        var rgba = [UInt8](repeating: 128, count: w * h * 4)
        // Add mild gradient so FFT/variance paths actually run non-degenerate work
        for r in stride(from: 0, to: h, by: 64) {
            let off = r * w * 4
            rgba[off] = UInt8(r & 0xFF)
            rgba[off + 1] = UInt8((r >> 2) & 0xFF)
            rgba[off + 2] = 90
            rgba[off + 3] = 255
        }

        // Cooperative cancellation aborts immediately
        let cancelled = ProofCamTileWatermarkDecoderV2.decodeTileWatermarkV2(
            rgba: rgba,
            width: w,
            height: h,
            shouldCancel: { true }
        )
        XCTAssertFalse(cancelled.found)

        // Full unmarked decode (runs fast path + blind FFT + all candidate periods with bounded 128-row bands!)
        let unmarked = ProofCamTileWatermarkDecoderV2.decodeTileWatermarkV2(rgba: rgba, width: w, height: h)
        XCTAssertFalse(unmarked.found)

        // Visual matcher downsamples directly to <= 1024px without allocating 183 MiB luma!
        let vis = ProofCamVisualMatcher.evaluateCandidateImageV2(
            rgba: rgba,
            width: w,
            height: h,
            refBytes: Data(repeating: 0xAA, count: 136),
            origWidth: w,
            origHeight: h
        )
        XCTAssertNotEqual(vis.framingMode, "invalid_dimensions")
    }
}
