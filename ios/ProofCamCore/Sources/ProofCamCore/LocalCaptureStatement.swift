import Foundation
import CryptoKit

/// Immutable on-device signed `LocalCaptureStatementV1` COSE_Sign1.
/// Created immediately upon capture finalization BEFORE any network request so offline
/// captures always carry a real hardware-backed Secure Enclave signature from moment zero,
/// and cryptographically verified BEFORE promoting an archived export to online registration.
public enum ProofCamLocalCaptureStatement {
    public enum StatementError: LocalizedError {
        case invalidStructure(String)
        case invalidSignature
        case fieldMismatch(String)

        public var errorDescription: String? {
            switch self {
            case .invalidStructure(let m): return "Invalid LocalCaptureStatementV1: \(m)"
            case .invalidSignature: return "LocalCaptureStatementV1 ES256 signature verification failed."
            case .fieldMismatch(let m): return "LocalCaptureStatementV1 continuity mismatch: \(m)"
            }
        }
    }

    public static func signV1(
        creatorID: Data,
        lookupID: Data,
        sourceCaptureSha256: Data,
        finalSha256: Data,
        cameraMode: CameraMode,
        depthEvidence: DepthEvidence,
        capturedAtISO: String,
        signer: ProofCamDeviceSigner
    ) throws -> Data {
        let payload = CanonicalCBOR.encode(.map([
            (.text("v"), .int(1)),
            (.text("type"), .text("local_capture_statement")),
            (.text("creator_id"), .bytes(creatorID)),
            (.text("device_key_id"), .bytes(signer.deviceKeyID)),
            (.text("lookup_id"), .bytes(lookupID)),
            (.text("source_capture_sha256"), .bytes(sourceCaptureSha256)),
            (.text("final_sha256"), .bytes(finalSha256)),
            (.text("camera_mode"), .text(cameraMode.rawValue)),
            (.text("depth_evidence"), .text(depthEvidence.rawValue)),
            (.text("captured_at_claimed"), .text(capturedAtISO)),
        ]))
        return try CanonicalCBOR.signCOSE1(payload: payload, signer: signer)
    }

    /// Cryptographically verifies an archived `LocalCaptureStatementV1` COSE_Sign1 against the
    /// local device public key, archived JPEG SHA-256, creator/lookup IDs, and camera metadata.
    public static func verifyV1(
        cose: Data,
        expectedDevicePubkeySEC1: Data,
        expectedDeviceKeyID: Data,
        expectedCreatorID: Data,
        expectedLookupID: Data,
        expectedFinalSha256: Data,
        expectedCameraMode: String
    ) throws {
        let verified: VerifiedCOSESign1
        do {
            verified = try COSESign1Verifier.verifyES256(
                cose,
                publicKeySEC1: expectedDevicePubkeySEC1,
                expectedKeyID: expectedDeviceKeyID
            )
        } catch COSESign1Error.invalidSignature {
            throw StatementError.invalidSignature
        } catch COSESign1Error.keyIDMismatch {
            throw StatementError.fieldMismatch("Protected alg/kid mismatch")
        } catch {
            throw StatementError.invalidStructure(error.localizedDescription)
        }

        let map: [String: CanonicalCBOR.Value]
        do {
            map = try BoundedCBORDecoder.stringMap(verified.payload)
        } catch {
            throw StatementError.invalidStructure("Payload must be a string-keyed CBOR map")
        }
        guard case .uint(1) = map["v"],
              case .text("local_capture_statement") = map["type"],
              case .bytes(let cid) = map["creator_id"], cid == expectedCreatorID,
              case .bytes(let dkid) = map["device_key_id"], dkid == expectedDeviceKeyID,
              case .bytes(let lid) = map["lookup_id"], lid == expectedLookupID,
              case .bytes(let fsha) = map["final_sha256"], fsha == expectedFinalSha256,
              case .text(let cmode) = map["camera_mode"], cmode == expectedCameraMode else {
            throw StatementError.fieldMismatch("Local statement fields do not match archived export")
        }
    }
}
