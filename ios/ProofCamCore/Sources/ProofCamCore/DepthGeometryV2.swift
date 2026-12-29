import Foundation

/// Calibrated camera intrinsics scaled to the downsampled `DepthSampleGridV2` pixel grid.
public struct DepthCameraIntrinsicsV2: Codable, Equatable, Sendable {
    public let fx: Double
    public let fy: Double
    public let cx: Double
    public let cy: Double
    public let hasCalibratedIntrinsics: Bool

    public init(fx: Double, fy: Double, cx: Double, cy: Double, hasCalibratedIntrinsics: Bool) {
        self.fx = fx
        self.fy = fy
        self.cx = cx
        self.cy = cy
        self.hasCalibratedIntrinsics = hasCalibratedIntrinsics
    }

    public static func approximateFallback(width: Int, height: Int) -> DepthCameraIntrinsicsV2 {
        let w = Double(max(1, width))
        let h = Double(max(1, height))
        let f = max(w, h) * 0.85
        return DepthCameraIntrinsicsV2(
            fx: f,
            fy: f,
            cx: w * 0.5,
            cy: h * 0.5,
            hasCalibratedIntrinsics: false
        )
    }
}

/// Normalized top-left region rectangle `[0...1] x [0...1]` for crop-projected depth analysis.
public struct NormalizedDepthRect: Codable, Equatable, Sendable {
    public let minX: Double
    public let minY: Double
    public let width: Double
    public let height: Double

    public static let fullFrame = NormalizedDepthRect(minX: 0.0, minY: 0.0, width: 1.0, height: 1.0)

    public init(minX: Double, minY: Double, width: Double, height: Double) {
        let x0 = min(max(minX, 0.0), 1.0)
        let y0 = min(max(minY, 0.0), 1.0)
        let w = min(max(width, 0.0), 1.0 - x0)
        let h = min(max(height, 0.0), 1.0 - y0)
        self.minX = x0
        self.minY = y0
        self.width = w
        self.height = h
    }

    /// Inner central subject ROI (60% x 60%) to detect flat screens/prints framed inside a cluttered room.
    public var centerSubjectROI: NormalizedDepthRect {
        NormalizedDepthRect(
            minX: minX + width * 0.20,
            minY: minY + height * 0.20,
            width: width * 0.60,
            height: height * 0.60
        )
    }

    /// H47 Tight inner core ROI (35% x 35%) — stays completely inside a landscape 16:9 monitor framed in
    /// portrait 3:4 even when desk/wall background leaks into the outer 60% ROI, and defeats edge props!
    public var innerCoreROI: NormalizedDepthRect {
        NormalizedDepthRect(
            minX: minX + width * 0.325,
            minY: minY + height * 0.325,
            width: width * 0.35,
            height: height * 0.35
        )
    }

    /// H47 Horizontal display band ROI (64% x 32%) aligned with landscape 16:9 screens in portrait framing.
    public var horizontalDisplayBandROI: NormalizedDepthRect {
        NormalizedDepthRect(
            minX: minX + width * 0.18,
            minY: minY + height * 0.34,
            width: width * 0.64,
            height: height * 0.32
        )
    }
}

/// Oriented, downsampled metric depth grid (in meters) aligned to the captured RGB orientation.
public struct DepthSampleGridV2: Equatable, Sendable {
    public let width: Int
    public let height: Int
    public let depthsMeters: [Float]
    public let intrinsics: DepthCameraIntrinsicsV2
    public let sensorMode: CameraMode

    public init(
        width: Int,
        height: Int,
        depthsMeters: [Float],
        intrinsics: DepthCameraIntrinsicsV2,
        sensorMode: CameraMode
    ) {
        self.width = width
        self.height = height
        self.depthsMeters = depthsMeters
        self.intrinsics = intrinsics
        self.sensorMode = sensorMode
    }
}

/// Fitted 3D plane-residual metrics over a depth region (camera-space meters).
public struct DepthRegionMetricsV2: Codable, Equatable, Sendable {
    public let sampleCount: Int
    public let totalGridPoints: Int
    public let coverageFraction: Double
    public let populatedQuadrants: Int
    public let medianResidualMeters: Double
    public let p90ResidualMeters: Double
    public let planeInlierFraction: Double
    public let depthSpanMeters: Double

    public static let empty = DepthRegionMetricsV2(
        sampleCount: 0,
        totalGridPoints: 0,
        coverageFraction: 0.0,
        populatedQuadrants: 0,
        medianResidualMeters: 0.0,
        p90ResidualMeters: 0.0,
        planeInlierFraction: 0.0,
        depthSpanMeters: 0.0
    )
}

/// Authoritative H17.2 calibrated 3D plane-fit depth assessment (`depth_policy_v == 2`).
public struct DepthAssessmentV2: Codable, Equatable, Sendable {
    public static let policyVersion = 2

    public let policyVersion: Int
    public let evidence: DepthEvidence
    public let sensorMode: CameraMode
    public let hasCalibratedIntrinsics: Bool
    public let fullRegion: DepthRegionMetricsV2
    public let centerROI: DepthRegionMetricsV2
    /// Local diagnostic tag explaining which estimator branch produced `evidence` (never breaks wire format).
    public let assessmentPath: String

    public init(
        policyVersion: Int = DepthAssessmentV2.policyVersion,
        evidence: DepthEvidence,
        sensorMode: CameraMode,
        hasCalibratedIntrinsics: Bool,
        fullRegion: DepthRegionMetricsV2,
        centerROI: DepthRegionMetricsV2,
        assessmentPath: String = "standard"
    ) {
        self.policyVersion = policyVersion
        self.evidence = evidence
        self.sensorMode = sensorMode
        self.hasCalibratedIntrinsics = hasCalibratedIntrinsics
        self.fullRegion = fullRegion
        self.centerROI = centerROI
        self.assessmentPath = assessmentPath
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.policyVersion = try c.decode(Int.self, forKey: .policyVersion)
        self.evidence = try c.decode(DepthEvidence.self, forKey: .evidence)
        self.sensorMode = try c.decode(CameraMode.self, forKey: .sensorMode)
        self.hasCalibratedIntrinsics = try c.decode(Bool.self, forKey: .hasCalibratedIntrinsics)
        self.fullRegion = try c.decode(DepthRegionMetricsV2.self, forKey: .fullRegion)
        self.centerROI = try c.decode(DepthRegionMetricsV2.self, forKey: .centerROI)
        self.assessmentPath = try c.decodeIfPresent(String.self, forKey: .assessmentPath) ?? "standard"
    }

    public static func unavailable(sensorMode: CameraMode = .standard) -> DepthAssessmentV2 {
        DepthAssessmentV2(
            evidence: .unavailable,
            sensorMode: sensorMode,
            hasCalibratedIntrinsics: false,
            fullRegion: .empty,
            centerROI: .empty,
            assessmentPath: "unavailable"
        )
    }
}

/// Pure-Swift calibrated 3D camera-space plane-fit depth analyzer (Milestone H17.2).
///
/// Why this replaces raw depth `stdDev` (v1):
/// - A tilted flat computer monitor or printed photo has large raw Z variance (`stdDev > 0.14m`)
///   even though every point lies on a single 2D plane in 3D camera space!
/// - Unprojecting `(u, v, Z)` with camera intrinsics `(fx, fy, cx, cy)` and fitting a robust
///   3D plane (`n · P + d = 0`) yields near-zero perpendicular residuals (`< 2 mm`) for any
///   flat or tilted screen/print, while real 3D people and scenes produce structured multi-cm residuals!
/// - Evaluating BOTH the full region and the inner 60% center subject ROI prevents a flat screen
///   sitting on a 3D desk from inheriting the desk's background depth!
public enum DepthPlaneEstimatorV2 {
    private struct Vec3 {
        let x: Double
        let y: Double
        let z: Double

        static func - (lhs: Vec3, rhs: Vec3) -> Vec3 {
            Vec3(x: lhs.x - rhs.x, y: lhs.y - rhs.y, z: lhs.z - rhs.z)
        }

        func dot(_ other: Vec3) -> Double {
            x * other.x + y * other.y + z * other.z
        }

        func cross(_ other: Vec3) -> Vec3 {
            Vec3(
                x: y * other.z - z * other.y,
                y: z * other.x - x * other.z,
                z: x * other.y - y * other.x
            )
        }

        var norm: Double {
            (x * x + y * y + z * z).squareRoot()
        }

        var normalized: Vec3? {
            let n = norm
            guard n > 1e-9 else { return nil }
            return Vec3(x: x / n, y: y / n, z: z / n)
        }
    }

    private struct SensorThresholds {
        let minDepthM: Float
        let maxDepthM: Float
        let inlierToleranceM: Double
        let planarP90MaxM: Double
        let min3DFullP90M: Double
        let min3DFullMedianM: Double
        let min3DCenterP90M: Double
    }

    private static func thresholds(for mode: CameraMode) -> SensorThresholds {
        switch mode {
        case .frontTrueDepth:
            return SensorThresholds(
                minDepthM: 0.15,
                maxDepthM: 2.50,
                inlierToleranceM: 0.015,
                planarP90MaxM: 0.018,
                min3DFullP90M: 0.032,
                min3DFullMedianM: 0.009,
                min3DCenterP90M: 0.022
            )
        case .rearLiDAR:
            return SensorThresholds(
                // H51.0: Lowered from 0.20m (7.87") to 0.15m (5.9") so ~8" (20.3cm) close-range
                // perpendicular monitor captures don't drop pixels at the 20cm cliff!
                minDepthM: 0.15,
                maxDepthM: 5.00,
                inlierToleranceM: 0.024,
                planarP90MaxM: 0.028,
                min3DFullP90M: 0.050,
                min3DFullMedianM: 0.014,
                min3DCenterP90M: 0.034
            )
        case .standard:
            return SensorThresholds(
                minDepthM: 0.15,
                maxDepthM: 5.00,
                inlierToleranceM: 0.024,
                planarP90MaxM: 0.028,
                min3DFullP90M: 0.050,
                min3DFullMedianM: 0.014,
                min3DCenterP90M: 0.034
            )
        }
    }

    /// Evaluates physical depth evidence for the given normalized crop region `[0...1] x [0...1]`.
    public static func evaluate(
        grid: DepthSampleGridV2,
        region: NormalizedDepthRect = .fullFrame
    ) -> DepthAssessmentV2 {
        guard grid.sensorMode != .standard,
              grid.width >= 4,
              grid.height >= 4,
              grid.depthsMeters.count == grid.width * grid.height else {
            return .unavailable(sensorMode: grid.sensorMode)
        }

        // H17.4 / P0-2: Validate calibrated finite intrinsics BEFORE either affirmative verdict!
        // Missing or invalid calibration conservatively returns `.inconclusive` (never planar or 3D).
        guard grid.intrinsics.hasCalibratedIntrinsics,
              grid.intrinsics.fx.isFinite, grid.intrinsics.fy.isFinite,
              grid.intrinsics.cx.isFinite, grid.intrinsics.cy.isFinite,
              grid.intrinsics.fx > 1.0, grid.intrinsics.fy > 1.0 else {
            return DepthAssessmentV2(
                evidence: .inconclusive,
                sensorMode: grid.sensorMode,
                hasCalibratedIntrinsics: false,
                fullRegion: .empty,
                centerROI: .empty
            )
        }

        let cfg = thresholds(for: grid.sensorMode)
        let fullMetrics = analyzeRegion(grid: grid, rect: region, cfg: cfg)
        let centerMetrics = analyzeRegion(grid: grid, rect: region.centerSubjectROI, cfg: cfg)

        // H51.0 + Round 93 P1-4 Close-Range Rear LiDAR Surrounding-Ring Planar Assessment:
        // Strictly scoped to close-range Rear LiDAR (median Z <= 0.45m) with central specular dropout
        // (`centerMetrics.coverageFraction < 0.25`) so a distant 3D person in front of a flat wall
        // (e.g. 1.5m) with missing center depth ALWAYS stays `.inconclusive`!
        if grid.sensorMode == .rearLiDAR && centerMetrics.coverageFraction < 0.25 {
            let (ringMetrics, ringMedianZ) = analyzeSurroundingRingWithMedianZ(grid: grid, rect: region, cfg: cfg)
            let strictRingP90Max = min(0.020, cfg.planarP90MaxM * 0.80)
            let ringIsCloseRangePlanar =
                ringMedianZ > 0.0 &&
                ringMedianZ <= 0.45 &&
                ringMetrics.sampleCount >= 24 &&
                ringMetrics.coverageFraction >= 0.35 &&
                ringMetrics.populatedQuadrants >= 3 &&
                ringMetrics.p90ResidualMeters <= strictRingP90Max &&
                ringMetrics.planeInlierFraction >= 0.88
            if ringIsCloseRangePlanar {
                return DepthAssessmentV2(
                    evidence: .predominantlyPlanar,
                    sensorMode: grid.sensorMode,
                    hasCalibratedIntrinsics: true,
                    fullRegion: fullMetrics,
                    centerROI: centerMetrics,
                    assessmentPath: "close_range_surrounding_ring"
                )
            }
        }

        // Insufficient full-region coverage -> inconclusive (never invent 3D or planar evidence!)
        guard fullMetrics.coverageFraction >= 0.25,
              fullMetrics.sampleCount >= 40,
              fullMetrics.populatedQuadrants >= 3 else {
            return DepthAssessmentV2(
                evidence: .inconclusive,
                sensorMode: grid.sensorMode,
                hasCalibratedIntrinsics: true,
                fullRegion: fullMetrics,
                centerROI: centerMetrics,
                assessmentPath: "insufficient_coverage"
            )
        }

        // 1. Planar / screen-like detection takes priority:
        //    - Full frame planar OR 60% center ROI planar
        //    - H47: ALSO check tight 35% inner core ROI & 64%x32% horizontal display band so a landscape 16:9
        //      computer monitor inside a portrait 3:4 photo (with desk/wall above & below) NEVER misclassifies as 3D!
        let centerHasAdequateEvidence =
            centerMetrics.coverageFraction >= 0.30 &&
            centerMetrics.sampleCount >= 24 &&
            centerMetrics.populatedQuadrants >= 3

        let centerIsPlanar =
            centerHasAdequateEvidence &&
            centerMetrics.p90ResidualMeters <= cfg.planarP90MaxM &&
            centerMetrics.planeInlierFraction >= 0.84
        let fullIsPlanar =
            centerHasAdequateEvidence &&
            fullMetrics.p90ResidualMeters <= cfg.planarP90MaxM &&
            fullMetrics.planeInlierFraction >= 0.86

        let coreMetrics = analyzeRegion(grid: grid, rect: region.innerCoreROI, cfg: cfg)
        let bandMetrics = analyzeRegion(grid: grid, rect: region.horizontalDisplayBandROI, cfg: cfg)
        let strictCoreP90Max = cfg.planarP90MaxM * 0.82
        let coreIsPlanar =
            coreMetrics.coverageFraction >= 0.45 &&
            coreMetrics.sampleCount >= 16 &&
            coreMetrics.populatedQuadrants >= 3 &&
            coreMetrics.p90ResidualMeters <= strictCoreP90Max &&
            coreMetrics.planeInlierFraction >= 0.90
        let bandIsPlanar =
            bandMetrics.coverageFraction >= 0.45 &&
            bandMetrics.sampleCount >= 20 &&
            bandMetrics.populatedQuadrants >= 3 &&
            bandMetrics.p90ResidualMeters <= strictCoreP90Max &&
            bandMetrics.planeInlierFraction >= 0.88

        if centerIsPlanar || fullIsPlanar || coreIsPlanar || bandIsPlanar {
            let pathTag: String
            if fullIsPlanar { pathTag = "full_plane" }
            else if centerIsPlanar { pathTag = "center_roi_plane" }
            else if coreIsPlanar { pathTag = "inner_core_plane" }
            else { pathTag = "display_band_plane" }
            return DepthAssessmentV2(
                evidence: .predominantlyPlanar,
                sensorMode: grid.sensorMode,
                hasCalibratedIntrinsics: true,
                fullRegion: fullMetrics,
                centerROI: centerMetrics,
                assessmentPath: pathTag
            )
        }

        // 2. Calibrated 3D scene support STRICTLY requires adequate spatially distributed evidence
        //    in BOTH the full crop and the center subject ROI (missing center depth -> `.inconclusive`!)
        let centerSupports3D =
            centerHasAdequateEvidence &&
            centerMetrics.p90ResidualMeters >= cfg.min3DCenterP90M
        let fullSupports3D =
            fullMetrics.p90ResidualMeters >= cfg.min3DFullP90M &&
            fullMetrics.medianResidualMeters >= cfg.min3DFullMedianM &&
            fullMetrics.planeInlierFraction <= 0.78

        let verdict: DepthEvidence = (fullSupports3D && centerSupports3D) ? .consistentWith3DScene : .inconclusive
        return DepthAssessmentV2(
            evidence: verdict,
            sensorMode: grid.sensorMode,
            hasCalibratedIntrinsics: true,
            fullRegion: fullMetrics,
            centerROI: centerMetrics,
            assessmentPath: verdict == .consistentWith3DScene ? "calibrated_3d_scene" : "ambiguous_depth"
        )
    }

    /// Evaluates the annular ring surrounding the inner 40% x 40% specular zone and returns its median Z
    /// to catch close-range dead-perpendicular glossy monitors whose center drops out due to IR reflection (H51.0).
    private static func analyzeSurroundingRingWithMedianZ(
        grid: DepthSampleGridV2,
        rect: NormalizedDepthRect,
        cfg: SensorThresholds
    ) -> (metrics: DepthRegionMetricsV2, medianZ: Double) {
        let hole = NormalizedDepthRect(
            minX: rect.minX + rect.width * 0.30,
            minY: rect.minY + rect.height * 0.30,
            width: rect.width * 0.40,
            height: rect.height * 0.40
        )
        var medianZ = 0.0
        let metrics = analyzeRegion(grid: grid, rect: rect, cfg: cfg, excludingRect: hole, outMedianZ: &medianZ)
        return (metrics, medianZ)
    }

    private static func analyzeRegion(
        grid: DepthSampleGridV2,
        rect: NormalizedDepthRect,
        cfg: SensorThresholds,
        excludingRect: NormalizedDepthRect? = nil,
        outMedianZ: UnsafeMutablePointer<Double>? = nil
    ) -> DepthRegionMetricsV2 {
        let x0 = max(0, min(grid.width - 1, Int((rect.minX * Double(grid.width)).rounded(.down))))
        let x1 = max(x0 + 1, min(grid.width, Int(((rect.minX + rect.width) * Double(grid.width)).rounded(.up))))
        let y0 = max(0, min(grid.height - 1, Int((rect.minY * Double(grid.height)).rounded(.down))))
        let y1 = max(y0 + 1, min(grid.height, Int(((rect.minY + rect.height) * Double(grid.height)).rounded(.up))))

        let ex0 = excludingRect.map { max(0, min(grid.width, Int(($0.minX * Double(grid.width)).rounded(.down)))) }
        let ex1 = excludingRect.map { max(0, min(grid.width, Int((($0.minX + $0.width) * Double(grid.width)).rounded(.up)))) }
        let ey0 = excludingRect.map { max(0, min(grid.height, Int(($0.minY * Double(grid.height)).rounded(.down)))) }
        let ey1 = excludingRect.map { max(0, min(grid.height, Int((($0.minY + $0.height) * Double(grid.height)).rounded(.up)))) }

        let fx = max(1e-6, grid.intrinsics.fx)
        let fy = max(1e-6, grid.intrinsics.fy)
        let cx = grid.intrinsics.cx
        let cy = grid.intrinsics.cy

        var points: [Vec3] = []
        var zValues: [Double] = []
        var totalGrid = 0
        var quadCounts = [0, 0, 0, 0]
        let midX = (x0 + x1) / 2
        let midY = (y0 + y1) / 2

        for y in y0..<y1 {
            let rowOff = y * grid.width
            let v = Double(y)
            let qy = (y < midY) ? 0 : 2
            let inExY = (ey0 != nil && ey1 != nil && y >= ey0! && y < ey1!)
            for x in x0..<x1 {
                if inExY, let lx0 = ex0, let lx1 = ex1, x >= lx0 && x < lx1 {
                    continue
                }
                totalGrid += 1
                let d = grid.depthsMeters[rowOff + x]
                if d.isFinite && d >= cfg.minDepthM && d <= cfg.maxDepthM {
                    let z = Double(d)
                    let px = (Double(x) - cx) * z / fx
                    let py = (v - cy) * z / fy
                    points.append(Vec3(x: px, y: py, z: z))
                    zValues.append(z)
                    quadCounts[qy + ((x < midX) ? 0 : 1)] += 1
                }
            }
        }

        guard totalGrid > 0 else { return .empty }

        let populatedQuads = quadCounts.filter { $0 >= 3 }.count
        let coverage = Double(points.count) / Double(totalGrid)
        guard points.count >= 12 else {
            return DepthRegionMetricsV2(
                sampleCount: points.count,
                totalGridPoints: totalGrid,
                coverageFraction: coverage,
                populatedQuadrants: populatedQuads,
                medianResidualMeters: 0,
                p90ResidualMeters: 0,
                planeInlierFraction: 0,
                depthSpanMeters: 0
            )
        }

        // H17.4 / P1-2: Deterministic spatially stratified RANSAC spanning the ENTIRE sample index range
        // (using co-prime golden-ratio stride across all rows & rejecting degenerate collinear triplets!)
        let n = points.count
        var bestNormal = Vec3(x: 0, y: 0, z: 1)
        var bestD = -points[n / 2].z
        var bestInliers = -1

        let trials = min(64, max(16, n / 4))
        let stride0 = max(1, (n * 618) / 1000)
        for t in 0..<trials {
            let i0 = (t * stride0 + t) % n
            let i1 = (i0 + max(1, n / 3) + (t * 17)) % n
            let i2 = (i0 + max(2, (2 * n) / 3) + (t * 31)) % n
            if i0 == i1 || i1 == i2 || i0 == i2 { continue }
            let p0 = points[i0]
            let p1 = points[i1]
            let p2 = points[i2]
            let e1 = p1 - p0
            let e2 = p2 - p0
            let cross = e1.cross(e2)
            let areaNorm = cross.norm
            let edgeProduct = e1.norm * e2.norm
            // Reject near-collinear triplets (sin(theta) < 0.08)
            guard edgeProduct > 1e-6, (areaNorm / edgeProduct) >= 0.08,
                  let normal = cross.normalized else { continue }
            let d = -normal.dot(p0)
            var count = 0
            for p in points {
                if abs(normal.dot(p) + d) <= cfg.inlierToleranceM {
                    count += 1
                }
            }
            if count > bestInliers {
                bestInliers = count
                bestNormal = normal
                bestD = d
            }
        }

        // If no non-degenerate plane hypothesis was found, return empty/inconclusive
        guard bestInliers > 0 else {
            return DepthRegionMetricsV2(
                sampleCount: n,
                totalGridPoints: totalGrid,
                coverageFraction: coverage,
                populatedQuadrants: populatedQuads,
                medianResidualMeters: 0,
                p90ResidualMeters: 0,
                planeInlierFraction: 0,
                depthSpanMeters: 0
            )
        }

        // Refine dominant plane via exact orthogonal least squares (smallest covariance eigenvector)
        var inlierPoints: [Vec3] = []
        inlierPoints.reserveCapacity(max(bestInliers, 12))
        for p in points where abs(bestNormal.dot(p) + bestD) <= cfg.inlierToleranceM * 1.25 {
            inlierPoints.append(p)
        }
        if inlierPoints.count >= 6, let refined = fitOrthogonalPlane(points: inlierPoints) {
            bestNormal = refined.normal
            bestD = refined.d
        }

        // Evaluate perpendicular residuals across ALL valid points in the region
        var residuals: [Double] = []
        residuals.reserveCapacity(n)
        var finalInliers = 0
        for p in points {
            let r = abs(bestNormal.dot(p) + bestD)
            residuals.append(r)
            if r <= cfg.inlierToleranceM {
                finalInliers += 1
            }
        }
        residuals.sort()
        zValues.sort()
        if let outMedianZ {
            outMedianZ.pointee = percentile(sorted: zValues, q: 0.50)
        }

        let medianRes = percentile(sorted: residuals, q: 0.50)
        let p90Res = percentile(sorted: residuals, q: 0.90)
        let zSpan = percentile(sorted: zValues, q: 0.95) - percentile(sorted: zValues, q: 0.05)

        return DepthRegionMetricsV2(
            sampleCount: n,
            totalGridPoints: totalGrid,
            coverageFraction: coverage,
            populatedQuadrants: populatedQuads,
            medianResidualMeters: medianRes,
            p90ResidualMeters: p90Res,
            planeInlierFraction: Double(finalInliers) / Double(n),
            depthSpanMeters: max(0.0, zSpan)
        )
    }

    private static func percentile(sorted: [Double], q: Double) -> Double {
        guard !sorted.isEmpty else { return 0.0 }
        let idx = min(sorted.count - 1, max(0, Int((Double(sorted.count - 1) * q).rounded())))
        return sorted[idx]
    }

    /// Fits an orthogonal least-squares 3D plane (`n · P + d = 0`) using a deterministic 3x3 Jacobi eigensolver.
    private static func fitOrthogonalPlane(points: [Vec3]) -> (normal: Vec3, d: Double)? {
        guard points.count >= 3 else { return nil }
        var mx = 0.0, my = 0.0, mz = 0.0
        for p in points { mx += p.x; my += p.y; mz += p.z }
        let invN = 1.0 / Double(points.count)
        mx *= invN; my *= invN; mz *= invN

        var cxx = 0.0, cxy = 0.0, cxz = 0.0
        var cyy = 0.0, cyz = 0.0, czz = 0.0
        for p in points {
            let dx = p.x - mx
            let dy = p.y - my
            let dz = p.z - mz
            cxx += dx * dx; cxy += dx * dy; cxz += dx * dz
            cyy += dy * dy; cyz += dy * dz; czz += dz * dz
        }

        // Symmetric 3x3 matrix A and eigenvector matrix V = I
        var a = [
            [cxx, cxy, cxz],
            [cxy, cyy, cyz],
            [cxz, cyz, czz],
        ]
        var v = [
            [1.0, 0.0, 0.0],
            [0.0, 1.0, 0.0],
            [0.0, 0.0, 1.0],
        ]

        // 18 Jacobi sweeps converge 3x3 symmetric covariance to machine precision
        let pairs = [(0, 1), (0, 2), (1, 2)]
        for _ in 0..<18 {
            for (p, q) in pairs {
                let apq = a[p][q]
                if abs(apq) < 1e-15 { continue }
                let tau = (a[q][q] - a[p][p]) / (2.0 * apq)
                let t = (tau >= 0.0)
                    ? (1.0 / (tau + (1.0 + tau * tau).squareRoot()))
                    : (-1.0 / (-tau + (1.0 + tau * tau).squareRoot()))
                let c = 1.0 / (1.0 + t * t).squareRoot()
                let s = t * c

                let app = a[p][p]
                let aqq = a[q][q]
                a[p][p] = c * c * app - 2.0 * s * c * apq + s * s * aqq
                a[q][q] = s * s * app + 2.0 * s * c * apq + c * c * aqq
                a[p][q] = 0.0
                a[q][p] = 0.0

                for r in 0..<3 where r != p && r != q {
                    let arp = a[r][p]
                    let arq = a[r][q]
                    a[r][p] = c * arp - s * arq
                    a[p][r] = a[r][p]
                    a[r][q] = s * arp + c * arq
                    a[q][r] = a[r][q]
                }
                for r in 0..<3 {
                    let vrp = v[r][p]
                    let vrq = v[r][q]
                    v[r][p] = c * vrp - s * vrq
                    v[r][q] = s * vrp + c * vrq
                }
            }
        }

        // Pick column with smallest eigenvalue
        var minCol = 0
        if a[1][1] < a[minCol][minCol] { minCol = 1 }
        if a[2][2] < a[minCol][minCol] { minCol = 2 }
        guard let normal = Vec3(x: v[0][minCol], y: v[1][minCol], z: v[2][minCol]).normalized else {
            return nil
        }
        let centroid = Vec3(x: mx, y: my, z: mz)
        return (normal, -normal.dot(centroid))
    }
}
