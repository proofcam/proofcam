import XCTest
@testable import ProofCamCore

final class DepthGeometryV2Tests: XCTestCase {
    private let calib = DepthCameraIntrinsicsV2(
        fx: 82.0,
        fy: 82.0,
        cx: 48.0,
        cy: 36.0,
        hasCalibratedIntrinsics: true
    )

    /// Synthesizes a 3D plane `n · P + d = 0` projected onto camera rays `(u, v)`.
    private func makeTiltedPlaneGrid(
        width: Int = 96,
        height: Int = 72,
        tiltRadians: Double = 0.62, // ~35 degrees tilt (huge raw Z stdDev!)
        centerDepthM: Double = 0.95,
        mode: CameraMode = .frontTrueDepth,
        intrinsics: DepthCameraIntrinsicsV2? = nil
    ) -> DepthSampleGridV2 {
        let intr = intrinsics ?? calib
        let nx = sin(tiltRadians)
        let nz = cos(tiltRadians)
        let d = -nz * centerDepthM
        var depths = [Float](repeating: Float.nan, count: width * height)
        for y in 0..<height {
            for x in 0..<width {
                let rx = (Double(x) - intr.cx) / intr.fx
                let denom = nx * rx + nz
                if abs(denom) > 1e-4 {
                    let z = -d / denom
                    depths[y * width + x] = Float(z)
                }
            }
        }
        return DepthSampleGridV2(width: width, height: height, depthsMeters: depths, intrinsics: intr, sensorMode: mode)
    }

    func testTiltedFlatMonitorIsFlaggedPredominantlyPlanar() {
        let grid = makeTiltedPlaneGrid(tiltRadians: 0.65, centerDepthM: 0.90, mode: .frontTrueDepth)
        let assessment = DepthPlaneEstimatorV2.evaluate(grid: grid, region: .fullFrame)

        XCTAssertEqual(assessment.policyVersion, 2)
        XCTAssertEqual(assessment.evidence, .predominantlyPlanar, "Tilted flat monitor MUST be flagged predominantlyPlanar despite large raw Z span!")
        XCTAssertGreaterThan(assessment.fullRegion.depthSpanMeters, 0.25, "Confirms raw Z variance would have fooled v1 stdDev")
        XCTAssertLessThan(assessment.fullRegion.p90ResidualMeters, 0.005)
        XCTAssertGreaterThan(assessment.fullRegion.planeInlierFraction, 0.98)
    }

    func testFlatMonitorOnCluttered3DDeskIsFlaggedPredominantlyPlanar() {
        // Outer 18% border has deep 3D background (2.1m), while inner 64% is a tilted flat computer screen at ~0.80m!
        let w = 96, h = 72
        var grid = makeTiltedPlaneGrid(width: w, height: h, tiltRadians: 0.45, centerDepthM: 0.80, mode: .rearLiDAR)
        var depths = grid.depthsMeters
        for y in 0..<h {
            for x in 0..<w {
                let isOuter = (x < 14 || x >= w - 14 || y < 10 || y >= h - 10)
                if isOuter {
                    depths[y * w + x] = Float(2.1 + 0.35 * sin(Double(x) * 0.2))
                }
            }
        }
        grid = DepthSampleGridV2(width: w, height: h, depthsMeters: depths, intrinsics: calib, sensorMode: .rearLiDAR)
        let assessment = DepthPlaneEstimatorV2.evaluate(grid: grid, region: .fullFrame)
        XCTAssertEqual(assessment.evidence, .predominantlyPlanar, "Center-ROI plane fit MUST catch flat screen sitting on a 3D desk!")
    }

    func testReal3DSubjectAndRoomSupports3DScene() {
        let w = 96, h = 72
        var depths = [Float](repeating: Float.nan, count: w * h)
        for y in 0..<h {
            for x in 0..<w {
                let dx = Double(x - w / 2) / 18.0
                let dy = Double(y - h / 2) / 18.0
                let r2 = dx * dx + dy * dy
                if r2 < 1.0 {
                    // 3D curved head/torso protruding forward from 0.85m to 0.55m
                    let protrusion = 0.28 * sqrt(1.0 - r2)
                    depths[y * w + x] = Float(0.85 - protrusion)
                } else {
                    // Room wall & furniture behind subject at 1.45m - 1.90m
                    depths[y * w + x] = Float(1.55 + 0.20 * cos(Double(x) * 0.08) + 0.12 * sin(Double(y) * 0.1))
                }
            }
        }
        let grid = DepthSampleGridV2(width: w, height: h, depthsMeters: depths, intrinsics: calib, sensorMode: .frontTrueDepth)
        let assessment = DepthPlaneEstimatorV2.evaluate(grid: grid, region: .fullFrame)

        XCTAssertEqual(assessment.evidence, .consistentWith3DScene)
        XCTAssertTrue(assessment.hasCalibratedIntrinsics)
        XCTAssertGreaterThan(assessment.fullRegion.p90ResidualMeters, 0.05)
        XCTAssertLessThan(assessment.fullRegion.planeInlierFraction, 0.75)
    }

    func testCropProjectedDepthDifferentiatesFlatCropFrom3DSceneAndSmallObjectInconclusive() {
        let w = 96, h = 72
        var depths = [Float](repeating: Float.nan, count: w * h)
        for y in 0..<h {
            for x in 0..<w {
                if x < w / 2 {
                    // Left half: substantial 3D curved subject + contoured 3D foreground/background
                    let dx = Double(x - w / 4) / 20.0
                    let dy = Double(y - h / 2) / 26.0
                    let r2 = dx * dx + dy * dy
                    if r2 < 1.0 {
                        depths[y * w + x] = Float(0.78 - 0.28 * sqrt(1.0 - r2))
                    } else {
                        depths[y * w + x] = Float(1.38 + 0.16 * sin(Double(x) * 0.15) + 0.12 * cos(Double(y) * 0.12))
                    }
                } else {
                    // Right half: flat tilted poster/screen
                    let rx = (Double(x) - calib.cx) / calib.fx
                    let z = 0.90 / (0.35 * rx + 0.936)
                    depths[y * w + x] = Float(z)
                }
            }
        }
        let grid = DepthSampleGridV2(width: w, height: h, depthsMeters: depths, intrinsics: calib, sensorMode: .frontTrueDepth)
        let leftAssessment = DepthPlaneEstimatorV2.evaluate(grid: grid, region: NormalizedDepthRect(minX: 0.0, minY: 0.0, width: 0.5, height: 1.0))
        let rightAssessment = DepthPlaneEstimatorV2.evaluate(grid: grid, region: NormalizedDepthRect(minX: 0.5, minY: 0.0, width: 0.5, height: 1.0))

        XCTAssertEqual(leftAssessment.evidence, .consistentWith3DScene)
        XCTAssertEqual(rightAssessment.evidence, .predominantlyPlanar, "Cropping to the flat half MUST evaluate as predominantlyPlanar")

        // Modest 3D subject (~20% of frame) in front of a plain flat studio wall (~80% flat):
        // neither predominantly planar (<86% flat, center is 3D) nor full-frame 3D -> conservatively `.inconclusive`!
        var wallDepths = [Float](repeating: 1.50, count: w * h)
        for y in 0..<h {
            for x in 0..<w {
                let dx = Double(x - 48) / 22.0
                let dy = Double(y - 36) / 20.0
                let r2 = dx * dx + dy * dy
                if r2 < 1.0 { wallDepths[y * w + x] = Float(0.85 - 0.18 * sqrt(1.0 - r2)) }
            }
        }
        let smallObjGrid = DepthSampleGridV2(width: w, height: h, depthsMeters: wallDepths, intrinsics: calib, sensorMode: .frontTrueDepth)
        let smallObjVerdict = DepthPlaneEstimatorV2.evaluate(grid: smallObjGrid, region: .fullFrame)
        XCTAssertEqual(smallObjVerdict.evidence, .inconclusive)
    }

    func testMissingCenterDepthAndUncalibratedPlanarReturnInconclusive() {
        let w = 96, h = 72
        // 1. Non-planar 3D background with MISSING central subject depth (NaN in center 60%) -> MUST be `.inconclusive`!
        var hollowDepths = [Float](repeating: Float.nan, count: w * h)
        for y in 0..<h {
            for x in 0..<w {
                let inCenter = (x >= 18 && x < w - 18 && y >= 14 && y < h - 14)
                if !inCenter {
                    hollowDepths[y * w + x] = Float(1.10 + 0.35 * sin(Double(x) * 0.12) + 0.25 * cos(Double(y) * 0.14))
                }
            }
        }
        let hollowGrid = DepthSampleGridV2(width: w, height: h, depthsMeters: hollowDepths, intrinsics: calib, sensorMode: .frontTrueDepth)
        XCTAssertEqual(
            DepthPlaneEstimatorV2.evaluate(grid: hollowGrid, region: .fullFrame).evidence,
            .inconclusive,
            "Missing center subject depth MUST NEVER pass as consistentWith3DScene!"
        )

        // 2. Uncalibrated tilted flat screen -> MUST be `.inconclusive` (calibration gate precedes both affirmative verdicts!)
        let uncal = DepthCameraIntrinsicsV2.approximateFallback(width: w, height: h)
        let uncalPlanar = makeTiltedPlaneGrid(width: w, height: h, intrinsics: uncal)
        XCTAssertEqual(
            DepthPlaneEstimatorV2.evaluate(grid: uncalPlanar, region: .fullFrame).evidence,
            .inconclusive,
            "Uncalibrated planar grid MUST conservatively return .inconclusive"
        )
    }

    func testUncalibratedIntrinsicsDowngrade3DToInconclusive() {
        let w = 96, h = 72
        var depths = [Float](repeating: Float.nan, count: w * h)
        for y in 0..<h {
            for x in 0..<w {
                let dx = Double(x - w / 2) / 18.0
                let dy = Double(y - h / 2) / 18.0
                let r2 = dx * dx + dy * dy
                depths[y * w + x] = r2 < 1.0 ? Float(0.85 - 0.25 * sqrt(1.0 - r2)) : Float(1.60)
            }
        }
        let uncal = DepthCameraIntrinsicsV2.approximateFallback(width: w, height: h)
        let grid = DepthSampleGridV2(width: w, height: h, depthsMeters: depths, intrinsics: uncal, sensorMode: .frontTrueDepth)
        let assessment = DepthPlaneEstimatorV2.evaluate(grid: grid, region: .fullFrame)
        XCTAssertEqual(assessment.evidence, .inconclusive, "Uncalibrated depth data must not claim calibrated 3D scene support")
    }

    func testVerifiedWatermarkIdentityValidationAndIntentOnlyConfig() throws {
        let cid = String(repeating: "a", count: 32)
        let kid = String(repeating: "b", count: 32)
        XCTAssertNotNil(VerifiedWatermarkIdentity.validated(creatorIDHex: cid, deviceKeyIDHex: kid, verifiedHandle: "@devzaneai"))
        XCTAssertNil(VerifiedWatermarkIdentity.validated(creatorIDHex: cid, deviceKeyIDHex: kid, verifiedHandle: "devzaneai"))
        XCTAssertNil(VerifiedWatermarkIdentity.validated(creatorIDHex: cid, deviceKeyIDHex: kid, verifiedHandle: "@bad handle"))
        XCTAssertNil(VerifiedWatermarkIdentity.validated(creatorIDHex: cid, deviceKeyIDHex: kid, verifiedHandle: "@line1\n@line2"))
        XCTAssertNil(VerifiedWatermarkIdentity.validated(creatorIDHex: "short", deviceKeyIDHex: kid, verifiedHandle: "@devzaneai"))

        // Backward-compatible legacy JSON without `includeVerifiedHandle` defaults cleanly to `false`
        let legacyJSON = #"{"enabled":true,"style":"frosted_checkmark","normalizedX":0.84,"normalizedY":0.93,"scale":1.0,"opacity":0.82}"#
        let decoded = try JSONDecoder().decode(VisibleWatermarkConfig.self, from: Data(legacyJSON.utf8))
        XCTAssertTrue(decoded.enabled)
        XCTAssertFalse(decoded.includeVerifiedHandle)
    }

    /// H47 Regression: Portrait 3:4 photo of a landscape 16:9 computer monitor where desk (0.55m)
    /// and back wall (1.80m) bleed into ~30% of the outer 60% centerSubjectROI.
    /// Inner 35% core & horizontal display band MUST catch the flat screen as `.predominantlyPlanar`!
    func testPortraitPhotoOfLandscapeMonitorWithWallAndDeskBleedIsCaughtAsPlanar() {
        let w = 48
        let h = 64 // 3:4 portrait aspect
        var depths = [Float](repeating: 0, count: w * h)
        for y in 0..<h {
            let ny = Double(y) / Double(h)
            for x in 0..<w {
                let nx = Double(x) / Double(w)
                if ny >= 0.29 && ny <= 0.71 && nx >= 0.08 && nx <= 0.92 {
                    // Flat 16:9 computer monitor slightly tilted at ~0.78m with tiny 3mm LiDAR noise
                    let tilt = 0.03 * (nx - 0.5)
                    let noise = ((x + y) % 2 == 0) ? 0.002 : -0.002
                    depths[y * w + x] = Float(0.78 + tilt + noise)
                } else if ny < 0.29 {
                    // Distant back wall behind the monitor (1.85m)
                    depths[y * w + x] = 1.85
                } else {
                    // Foreground desk & keyboard below the monitor (0.52m)
                    depths[y * w + x] = 0.52
                }
            }
        }
        let intr = DepthCameraIntrinsicsV2(
            fx: Double(w) * 0.95,
            fy: Double(w) * 0.95,
            cx: Double(w) * 0.5,
            cy: Double(h) * 0.5,
            hasCalibratedIntrinsics: true
        )
        let grid = DepthSampleGridV2(width: w, height: h, depthsMeters: depths, intrinsics: intr, sensorMode: .rearLiDAR)
        let assessment = DepthPlaneEstimatorV2.evaluate(grid: grid, region: .fullFrame)
        XCTAssertEqual(assessment.evidence, .predominantlyPlanar, "Landscape 16:9 monitor inside portrait 3:4 frame must be detected as predominantlyPlanar, never 3D!")
    }

    /// H51.0 + Round 93 P1-4 Regression: Dead-perpendicular computer screen at ~8 inches (~0.195m) on Rear LiDAR
    /// with a central glossy IR specular dropout hole covering the center 60% ROI (`centerROI.coverageFraction < 0.25`)
    /// surrounded by a close-range flat screen ring! Explicitly asserts execution of `close_range_surrounding_ring`!
    func testCloseRange8InchPerpendicularMonitorWithSpecularCenterHoleExercisesRingBranch() {
        let w = 48
        let h = 64
        var depths = [Float](repeating: Float.nan, count: w * h)
        for y in 0..<h {
            let ny = Double(y) / Double(h)
            for x in 0..<w {
                let nx = Double(x) / Double(w)
                // Central specular IR dropout hole spanning the inner 60% x 60% centerSubjectROI -> 0% center coverage!
                let inSpecularHole = (nx >= 0.20 && nx <= 0.80 && ny >= 0.20 && ny <= 0.80)
                if !inSpecularHole {
                    // Dead-perpendicular flat glass at ~7.7" (0.195m + 1.5mm LiDAR jitter)
                    let noise = ((x + y) % 2 == 0) ? 0.0015 : -0.0015
                    depths[y * w + x] = Float(0.195 + noise)
                }
            }
        }
        let intr = DepthCameraIntrinsicsV2(
            fx: Double(w) * 0.95,
            fy: Double(w) * 0.95,
            cx: Double(w) * 0.5,
            cy: Double(h) * 0.5,
            hasCalibratedIntrinsics: true
        )
        let grid = DepthSampleGridV2(width: w, height: h, depthsMeters: depths, intrinsics: intr, sensorMode: .rearLiDAR)
        let assessment = DepthPlaneEstimatorV2.evaluate(grid: grid, region: .fullFrame)
        XCTAssertLessThan(assessment.centerROI.coverageFraction, 0.25, "Test MUST genuinely exercise the <25% center coverage ring branch!")
        XCTAssertEqual(assessment.assessmentPath, "close_range_surrounding_ring")
        XCTAssertEqual(
            assessment.evidence,
            .predominantlyPlanar,
            "8-inch dead-perpendicular glossy screen with central specular hole MUST be caught via close_range_surrounding_ring!"
        )
    }

    /// Round 93 P1-4 Negative Control: A distant flat room wall (1.50m) with a missing central subject
    /// (`centerROI.coverageFraction == 0.0`) MUST stay `.inconclusive` and NEVER misclassify as a flat screen!
    func testDistantFlatWallWithMissingCenterSubjectRemainsInconclusive() {
        let w = 48
        let h = 64
        var depths = [Float](repeating: Float.nan, count: w * h)
        for y in 0..<h {
            let ny = Double(y) / Double(h)
            for x in 0..<w {
                let nx = Double(x) / Double(w)
                let inCenter = (nx >= 0.20 && nx <= 0.80 && ny >= 0.20 && ny <= 0.80)
                if !inCenter {
                    depths[y * w + x] = 1.50
                }
            }
        }
        let intr = DepthCameraIntrinsicsV2(
            fx: Double(w) * 0.95,
            fy: Double(w) * 0.95,
            cx: Double(w) * 0.5,
            cy: Double(h) * 0.5,
            hasCalibratedIntrinsics: true
        )
        let grid = DepthSampleGridV2(width: w, height: h, depthsMeters: depths, intrinsics: intr, sensorMode: .rearLiDAR)
        let assessment = DepthPlaneEstimatorV2.evaluate(grid: grid, region: .fullFrame)
        XCTAssertLessThan(assessment.centerROI.coverageFraction, 0.25)
        XCTAssertEqual(
            assessment.evidence,
            .inconclusive,
            "Distant flat wall surrounding missing center subject MUST remain inconclusive!"
        )
    }

    /// H51.0 Regression: Dead-perpendicular computer screen at ~7.5" (0.19m) with full coverage (no hole)
    /// must NOT clip at the old 0.20m Rear LiDAR floor!
    func testCloseRange7Point5InchPerpendicularMonitorNoLongerClipsAt20cmFloor() {
        let grid = makeTiltedPlaneGrid(width: 48, height: 64, tiltRadians: 0.0, centerDepthM: 0.19, mode: .rearLiDAR)
        let assessment = DepthPlaneEstimatorV2.evaluate(grid: grid, region: .fullFrame)
        XCTAssertEqual(assessment.evidence, .predominantlyPlanar)
        XCTAssertGreaterThan(assessment.fullRegion.coverageFraction, 0.95)
    }
}
