import Foundation

/// ProofCam Capture & Receipt Protocol Models (v1.1).
/// Designed so Secure Enclave & Apple App Attest plug in behind `ProofCamDeviceSigner`
/// while core signing, CBOR, and verification tests remain runnable anywhere.
public enum CameraMode: String, Codable, Sendable {
    case rearLiDAR = "rear_lidar"
    case frontTrueDepth = "front_truedepth"
    case standard = "standard"
}

public enum DepthEvidence: String, Codable, Sendable {
    case consistentWith3DScene = "consistentWith3DScene"
    case predominantlyPlanar = "predominantlyPlanar"
    case inconclusive = "inconclusive"
    case unavailable = "unavailable"
}

public enum ReceiptVisibility: String, Codable, Sendable {
    case `private` = "private"
    case publicPromo = "public_promo"
}

public enum ProcessingPolicy: String, Codable, Sendable {
    case cameraPipelineOnly = "camera_pipeline_only"
    case basicAdjustmentsV1 = "basic_adjustments_v1"
}

public enum AllowedBasicAdjustment: String, Codable, Sendable {
    case crop
    case straighten
    case rotate
    case exposure
    case contrast
    case warmth
    case vignette
    case visibleWatermark = "visible_watermark"
}

public struct ProcessingClaim: Codable, Sendable {
    public let policy: ProcessingPolicy
    public let operations: [AllowedBasicAdjustment]
    public let generativeProcessing: Bool
    public let externalImport: Bool

    public init(policy: ProcessingPolicy, operations: [AllowedBasicAdjustment] = []) {
        self.policy = policy
        self.operations = operations
        self.generativeProcessing = false
        self.externalImport = false
    }
}

/// Platform-isolated signer abstraction:
/// On physical iOS hardware, implement with `SecureEnclave.P256.Signing.PrivateKey` + `DCAppAttestService`.
public protocol ProofCamDeviceSigner: Sendable {
    var deviceKeyID: Data { get }
    var publicKeySEC1Uncompressed: Data { get }
    var isHardwareBacked: Bool { get }
    func signES256Raw(signingInput: Data) throws -> Data // 64-byte raw (r || s)
}
