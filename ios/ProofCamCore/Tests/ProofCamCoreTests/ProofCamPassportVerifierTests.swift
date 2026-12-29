import XCTest
import CryptoKit
@testable import ProofCamCore

/// Comprehensive H29.2 Native Swift Offline Passport Verification & Hardened CBOR/COSE Test Suite.
/// Covers all 12 mandatory release-gate groups (Astra Round 63) + real three-way signed Photo & Video Passport fixtures!
final class ProofCamPassportVerifierTests: XCTestCase {
    private struct EphemeralSigner: ProofCamDeviceSigner {
        let priv: P256.Signing.PrivateKey
        let publicKeySEC1Uncompressed: Data
        let deviceKeyID: Data
        var isHardwareBacked: Bool { false }

        init(priv: P256.Signing.PrivateKey = P256.Signing.PrivateKey(), customKeyID: Data? = nil) {
            self.priv = priv
            let sec1 = priv.publicKey.x963Representation
            self.publicKeySEC1Uncompressed = sec1
            self.deviceKeyID = customKeyID ?? Data(SHA256.hash(data: sec1).prefix(16))
        }

        func signES256Raw(signingInput: Data) throws -> Data {
            try priv.signature(for: signingInput).rawRepresentation
        }

        var keyIDHex: String { deviceKeyID.map { String(format: "%02x", $0) }.joined() }
        var pubHex: String { publicKeySEC1Uncompressed.map { String(format: "%02x", $0) }.joined() }
    }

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

    private func hexLower(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    private func fixtureRootDirectory() throws -> URL {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let candidate = dir.appendingPathComponent("protocol/test-vectors/passport-v1")
            if FileManager.default.fileExists(atPath: candidate.path) {
                return candidate
            }
            dir.deleteLastPathComponent()
        }
        throw NSError(domain: "ProofCamPassportVerifierTests", code: 1, userInfo: [NSLocalizedDescriptionKey: "protocol/test-vectors/passport-v1 not found"])
    }

    private struct BuiltBundle {
        let secret: Data
        let passportJSON: Data
        let receiptCOSE: Data
        let acceptanceCOSE: Data
        let bindingCOSE: Data
        let policy: PassportTrustPolicy
        let serviceSigner: EphemeralSigner
        let rotatedServiceSigner: EphemeralSigner
        let deviceSigner: EphemeralSigner
        let witness1: EphemeralSigner
        let witness2: EphemeralSigner
        let creatorID: Data
    }

    private func signWitnessCosig(
        witness: EphemeralSigner,
        checkpointCOSE: Data,
        logID: String,
        seq: UInt64,
        treeSize: UInt64,
        rootHash: Data,
        logKeyID: Data,
        cosignedAt: String = "2026-07-01T10:01:00Z"
    ) throws -> Data {
        let payload = CanonicalCBOR.encode(.map([
            (.text("v"), .uint(1)),
            (.text("type"), .text("proofcam.witness_cosignature.v1")),
            (.text("witness_key_id"), .bytes(witness.deviceKeyID)),
            (.text("witness_pubkey_sec1"), .bytes(witness.publicKeySEC1Uncompressed)),
            (.text("log_id"), .text(logID)),
            (.text("checkpoint_seq"), .uint(seq)),
            (.text("tree_size"), .uint(treeSize)),
            (.text("root_hash"), .bytes(rootHash)),
            (.text("log_key_id"), .bytes(logKeyID)),
            (.text("checkpoint_cose_sha256"), .bytes(Data(SHA256.hash(data: checkpointCOSE)))),
            (.text("cosigned_at"), .text(cosignedAt)),
        ]))
        return try CanonicalCBOR.signCOSE1(payload: payload, signer: witness)
    }

    private func buildSignedPhotoBundle(
        environment: ProofCamAcceptanceVerifier.DeploymentEnvironment = .production,
        isDevRoot: Bool = false,
        isTestFixture: Bool = false,
        attEnv: String = "production",
        bindingIssuedAt: String = "2025-01-01T00:00:00Z",
        bindingValidUntil: String = "2025-12-31T00:00:00Z",
        registeredAt: String = "2025-06-15T12:00:00Z",
        useRotatedRootForAcceptance: Bool = true,
        includeTransparency: Bool = true,
        otsProof: Data = Data(),
        witnessCosigsOverride: (([Data], Data, Data, String, UInt64, UInt64, Data) throws -> [Data])? = nil,
        visibleHandleClaim: String? = "@VerifiedCreator"
    ) throws -> BuiltBundle {
        let svc1 = EphemeralSigner()
        let svc2 = EphemeralSigner()
        let dev = EphemeralSigner()
        let w1 = EphemeralSigner()
        let w2 = EphemeralSigner()
        let secret = try ProofCamCapability.generateSecret()
        let keys = try ProofCamCapability.deriveKeys(from: secret)
        let creatorID = Data(repeating: 0x42, count: 16)
        let logID = "proofcam-native-test-log-v1"

        var evPairs: [(CanonicalCBOR.Value, CanonicalCBOR.Value)] = [
            (.text("media_type"), .text("image/jpeg")),
            (.text("final_sha256"), .bytes(Data(SHA256.hash(data: Data("PHOTO_JPEG".utf8))))),
            (.text("width"), .int(1200)),
            (.text("height"), .int(1600)),
            (.text("visual_descriptor"), .map([
                (.text("alg"), .text("proofcam-msgrid-v2.2")),
                (.text("bytes"), .bytes(Data(repeating: 0x33, count: 136))),
            ])),
            (.text("crop_refs"), .map([
                (.text("square_1x1"), .map([
                    (.text("alg"), .text("proofcam-msgrid-v2.2")),
                    (.text("bytes"), .bytes(Data(repeating: 0x44, count: 136))),
                    (.text("aspect"), .array([.int(1), .int(1)])),
                    (.text("visible_permille"), .int(750)),
                ])),
            ])),
        ]
        if let vh = visibleHandleClaim {
            evPairs.append((.text("visible_identity_v1"), .map([
                (.text("included_handle"), .bool(true)),
                (.text("verified_handle"), .text(vh)),
            ])))
        }
        let evCBOR = CanonicalCBOR.encode(.map(evPairs))
        let aad = CanonicalCBOR.encode(.array([
            .text(ProofCamCapability.aadDomain),
            .bytes(keys.lookupID),
            .bytes(creatorID),
            .bytes(dev.deviceKeyID),
        ]))
        let (nonce, ct) = try ProofCamCapability.encryptPrivateEvidence(plaintextCBOR: evCBOR, key: keys.encryptionKey, aadCBOR: aad)

        let receiptPayload = CanonicalCBOR.encode(.map([
            (.text("v"), .uint(1)),
            (.text("lookup_id"), .bytes(keys.lookupID)),
            (.text("creator_id"), .bytes(creatorID)),
            (.text("device_key_id"), .bytes(dev.deviceKeyID)),
            (.text("visibility"), .text("private")),
            (.text("capture"), .map([
                (.text("source"), .text("in_app_camera")),
                (.text("media_kind"), .text("photo")),
                (.text("camera_mode"), .text("rear_lidar")),
                (.text("depth_evidence"), .text("consistentWith3DScene")),
                (.text("depth_policy_v"), .uint(2)),
            ])),
            (.text("watermark"), .map([
                (.text("scheme"), .text("proofcam-tilewm-v2.1")),
                (.text("payload_bits"), .uint(128)),
            ])),
            (.text("evidence"), .map([
                (.text("mode"), .text("encrypted_v1")),
                (.text("nonce"), .bytes(nonce)),
                (.text("ciphertext"), .bytes(ct)),
            ])),
        ]))
        let receiptCOSE = try CanonicalCBOR.signCOSE1(payload: receiptPayload, signer: dev)
        let receiptSha = Data(SHA256.hash(data: receiptCOSE))

        let bindingID = "bind-native-001"
        let bindingPayload = CanonicalCBOR.encode(.map([
            (.text("v"), .uint(1)),
            (.text("binding_id"), .text(bindingID)),
            (.text("creator_id"), .bytes(creatorID)),
            (.text("device_key_id"), .bytes(dev.deviceKeyID)),
            (.text("device_pubkey_sec1"), .bytes(dev.publicKeySEC1Uncompressed)),
            (.text("verified_handle"), .text("@VerifiedCreator")),
            (.text("display_name"), .text("Verified Creator")),
            (.text("verified_official_links"), .array([.text("https://proofcam.me/@verifiedcreator"), .text("javascript:alert(1)")])),
            (.text("verification_method"), .text("x_post_challenge")),
            (.text("issued_at"), .text(bindingIssuedAt)),
            (.text("valid_until"), .text(bindingValidUntil)),
            (.text("is_test_fixture"), .bool(isTestFixture)),
            (.text("service_signing_key_id"), .bytes(svc1.deviceKeyID)),
        ]))
        let bindingCOSE = try CanonicalCBOR.signCOSE1(payload: bindingPayload, signer: svc1)

        let accSigner = useRotatedRootForAcceptance ? svc2 : svc1
        let accPayload = CanonicalCBOR.encode(.map([
            (.text("v"), .uint(1)),
            (.text("receipt_cose_sha256"), .bytes(receiptSha)),
            (.text("registered_at"), .text(registeredAt)),
            (.text("creator_binding_id"), .text(bindingID)),
            (.text("device_enrollment_id"), .text("enroll-001")),
            (.text("attestation_environment"), .text(attEnv)),
            (.text("attestation_policy_version"), .uint(1)),
            (.text("attestation_verified"), .bool(true)),
            (.text("service_signing_key_id"), .bytes(accSigner.deviceKeyID)),
        ]))
        let acceptanceCOSE = try CanonicalCBOR.signCOSE1(payload: accPayload, signer: accSigner)

        var attachments: [ProofCamPassportV1.TransparencyAttachment] = []
        if includeTransparency {
            // Single-leaf RFC 6962 tree: root = SHA256(0x00 || receiptSha)
            var leafIn = Data([0x00])
            leafIn.append(receiptSha)
            let root = Data(SHA256.hash(data: leafIn))
            let cpPayload = CanonicalCBOR.encode(.map([
                (.text("v"), .uint(1)),
                (.text("log_id"), .text(logID)),
                (.text("checkpoint_seq"), .uint(10)),
                (.text("tree_size"), .uint(1)),
                (.text("merkle_root_sha256"), .bytes(root)),
                (.text("issued_at"), .text("2025-06-15T12:00:10Z")),
                (.text("service_signing_key_id"), .bytes(accSigner.deviceKeyID)),
            ]))
            let cpCOSE = try CanonicalCBOR.signCOSE1(payload: cpPayload, signer: accSigner)
            let c1 = try signWitnessCosig(witness: w1, checkpointCOSE: cpCOSE, logID: logID, seq: 10, treeSize: 1, rootHash: root, logKeyID: accSigner.deviceKeyID)
            let c2 = try signWitnessCosig(witness: w2, checkpointCOSE: cpCOSE, logID: logID, seq: 10, treeSize: 1, rootHash: root, logKeyID: accSigner.deviceKeyID)
            let cosigs = try witnessCosigsOverride?([c1, c2], cpCOSE, root, logID, 10, 1, accSigner.deviceKeyID) ?? [c1, c2]
            attachments.append(ProofCamPassportV1.TransparencyAttachment(
                checkpointCOSE: cpCOSE,
                leafIndex: 0,
                auditPath: [],
                witnessCosignatures: cosigs,
                otsProof: otsProof
            ))
        }

        let env = try ProofCamPassportV1.encode(
            secret: secret,
            receiptCOSE: receiptCOSE,
            acceptanceCOSE: acceptanceCOSE,
            creatorBindingCOSE: bindingCOSE,
            transparencyAttachments: attachments,
            purpose: .portable
        )
        let jsonData = try JSONEncoder().encode(env)

        let policy = PassportTrustPolicy(
            environment: environment,
            serviceRoots: [
                svc1.keyIDHex: .init(keyIDHex: svc1.keyIDHex, label: "Root 1", isDevelopmentRoot: isDevRoot, publicKeySEC1Hex: svc1.pubHex),
                svc2.keyIDHex: .init(keyIDHex: svc2.keyIDHex, label: "Root 2 (Rotated)", isDevelopmentRoot: isDevRoot, publicKeySEC1Hex: svc2.pubHex),
            ],
            allowedLogIDs: [logID],
            trustedWitnesses: [
                w1.keyIDHex: .init(witnessKeyIDHex: w1.keyIDHex, label: "W1", publicKeySEC1Hex: w1.pubHex),
                w2.keyIDHex: .init(witnessKeyIDHex: w2.keyIDHex, label: "W2", publicKeySEC1Hex: w2.pubHex),
            ],
            minimumTrustedWitnesses: 0
        )

        return BuiltBundle(
            secret: secret,
            passportJSON: jsonData,
            receiptCOSE: receiptCOSE,
            acceptanceCOSE: acceptanceCOSE,
            bindingCOSE: bindingCOSE,
            policy: policy,
            serviceSigner: svc1,
            rotatedServiceSigner: svc2,
            deviceSigner: dev,
            witness1: w1,
            witness2: w2,
            creatorID: creatorID
        )
    }

    // MARK: - Group 1: Shared Bounded CBOR Hardening

    func testSharedBoundedCBORHardeningAndSliceSafety() throws {
        // Non-zero startIndex Data slice safety!
        let validCBOR = CanonicalCBOR.encode(.map([(.text("v"), .uint(1))]))
        let prefixed = Data([0xAA, 0xBB, 0xCC]) + validCBOR
        let slice = prefixed[3...]
        XCTAssertEqual(slice.startIndex, 3)
        let decodedSlice = try BoundedCBORDecoder.decode(slice, profile: .signedRecord)
        XCTAssertEqual(CanonicalCBOR.encode(decodedSlice), validCBOR)

        // Duplicate map key rejection!
        // Manual CBOR map(2): {"a": 1, "a": 2} = 0xA2 0x61 0x61 0x01 0x61 0x61 0x02
        let dupMap = Data([0xA2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02])
        XCTAssertThrowsError(try BoundedCBORDecoder.decode(dupMap, profile: .signedRecord)) { err in
            XCTAssertEqual(err as? BoundedCBORError, .duplicateMapKey)
        }

        // Excessive nesting depth rejection (15 nested arrays > maxDepth 12)
        let deep = Data(repeating: 0x81, count: 15) + Data([0x01])
        XCTAssertThrowsError(try BoundedCBORDecoder.decode(deep, profile: .signedRecord)) { err in
            XCTAssertEqual(err as? BoundedCBORError, .nestingDepthExceeded)
        }

        // Disallowed CBOR tag rejection (tag 99 not permitted; tag 18 rejected in privateEvidence)
        let tag99 = CanonicalCBOR.encode(.tag(99, .uint(1)))
        XCTAssertThrowsError(try BoundedCBORDecoder.decode(tag99, profile: .signedRecord))
        let tag18 = CanonicalCBOR.encode(.tag(18, .uint(1)))
        XCTAssertThrowsError(try BoundedCBORDecoder.decode(tag18, profile: .privateEvidence))

        // Overflow, truncation, non-minimal integers
        XCTAssertThrowsError(try BoundedCBORDecoder.decode(Data([0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]), profile: .signedRecord))
        XCTAssertThrowsError(try BoundedCBORDecoder.decode(Data([0x18, 0x05]), profile: .signedRecord))
        XCTAssertThrowsError(try BoundedCBORDecoder.decode(validCBOR + Data([0x00]), profile: .signedRecord))
    }

    // MARK: - Group 2: Shared COSE_Sign1 Verification

    func testSharedCOSESign1PolicyRejectsBadAlgCriticalHeadersAndUnprotected() throws {
        let signer = EphemeralSigner()
        let payload = CanonicalCBOR.encode(.map([(.text("v"), .uint(1))]))
        let good = try CanonicalCBOR.signCOSE1(payload: payload, signer: signer)
        let verified = try COSESign1Verifier.verifyES256(good, publicKeySEC1: signer.publicKeySEC1Uncompressed, expectedKeyID: signer.deviceKeyID)
        XCTAssertEqual(verified.payloadBytes, payload)

        // Wrong algorithm (ES384 = -35 -> negInt(34)) rejected
        let badProt = CanonicalCBOR.encode(.map([(.uint(1), .negInt(34)), (.uint(4), .bytes(signer.deviceKeyID))]))
        let sigIn = CanonicalCBOR.encode(.array([.text("Signature1"), .bytes(badProt), .bytes(Data()), .bytes(payload)]))
        let sig = try signer.signES256Raw(signingInput: sigIn)
        let badAlgCOSE = CanonicalCBOR.encode(.tag(18, .array([.bytes(badProt), .map([]), .bytes(payload), .bytes(sig)])))
        XCTAssertThrowsError(try COSESign1Verifier.verifyES256(badAlgCOSE, publicKeySEC1: signer.publicKeySEC1Uncompressed))

        // Extra critical header in protected map rejected
        let extraProt = CanonicalCBOR.encode(.map([(.uint(1), .negInt(6)), (.uint(2), .array([.uint(99)])), (.uint(4), .bytes(signer.deviceKeyID))]))
        let extraSigIn = CanonicalCBOR.encode(.array([.text("Signature1"), .bytes(extraProt), .bytes(Data()), .bytes(payload)]))
        let extraSig = try signer.signES256Raw(signingInput: extraSigIn)
        let extraCOSE = CanonicalCBOR.encode(.tag(18, .array([.bytes(extraProt), .map([]), .bytes(payload), .bytes(extraSig)])))
        XCTAssertThrowsError(try COSESign1Verifier.verifyES256(extraCOSE, publicKeySEC1: signer.publicKeySEC1Uncompressed))

        // Non-empty unprotected header rejected
        let prot = CanonicalCBOR.encode(.map([(.uint(1), .negInt(6)), (.uint(4), .bytes(signer.deviceKeyID))]))
        let okSigIn = CanonicalCBOR.encode(.array([.text("Signature1"), .bytes(prot), .bytes(Data()), .bytes(payload)]))
        let okSig = try signer.signES256Raw(signingInput: okSigIn)
        let unprotCOSE = CanonicalCBOR.encode(.tag(18, .array([.bytes(prot), .map([(.uint(4), .bytes(signer.deviceKeyID))]), .bytes(payload), .bytes(okSig)])))
        XCTAssertThrowsError(try COSESign1Verifier.verifyES256(unprotCOSE, publicKeySEC1: signer.publicKeySEC1Uncompressed))
    }

    // MARK: - Group 3 & 4: Historical Binding (Expired Today OK, Outside Interval Rejected) + Trust Roots & Rotation

    func testHistoricalBindingValidityAndRootRotation() throws {
        // Binding expired in 2025, registered in June 2025, root rotated between binding & acceptance -> VALID!
        let b = try buildSignedPhotoBundle(
            environment: .production,
            bindingIssuedAt: "2025-01-01T00:00:00Z",
            bindingValidUntil: "2025-12-31T00:00:00Z",
            registeredAt: "2025-06-15T12:00:00Z",
            useRotatedRootForAcceptance: true
        )
        let verified = try ProofCamPassportVerifier.verify(passportJSON: b.passportJSON, capabilitySecret: b.secret, trustPolicy: b.policy)
        XCTAssertEqual(verified.creator.verifiedHandle, "@VerifiedCreator")
        XCTAssertEqual(verified.creator.officialLinks, ["https://proofcam.me/@verifiedcreator"]) // javascript: link stripped!
        XCTAssertEqual(verified.registration.bindingSigningKeyID, b.serviceSigner.deviceKeyID)
        XCTAssertEqual(verified.registration.acceptanceSigningKeyID, b.rotatedServiceSigner.deviceKeyID)
        XCTAssertEqual(verified.deviceTrust, .historicalOnly)
        XCTAssertFalse(verified.networkUsed)
        XCTAssertEqual(verified.evidenceSource, .offlinePassport)

        // Registered AFTER valid_until -> historicalBindingInvalid!
        let badRegAfter = try buildSignedPhotoBundle(
            bindingIssuedAt: "2025-01-01T00:00:00Z",
            bindingValidUntil: "2025-06-01T00:00:00Z",
            registeredAt: "2025-06-15T12:00:00Z"
        )
        XCTAssertThrowsError(try ProofCamPassportVerifier.verify(passportJSON: badRegAfter.passportJSON, capabilitySecret: badRegAfter.secret, trustPolicy: badRegAfter.policy)) { err in
            XCTAssertEqual(err as? PassportVerificationError, .historicalBindingInvalid)
        }

        // Registered BEFORE issued_at -> historicalBindingInvalid!
        let badRegBefore = try buildSignedPhotoBundle(
            bindingIssuedAt: "2025-07-01T00:00:00Z",
            bindingValidUntil: "2025-12-31T00:00:00Z",
            registeredAt: "2025-06-15T12:00:00Z"
        )
        XCTAssertThrowsError(try ProofCamPassportVerifier.verify(passportJSON: badRegBefore.passportJSON, capabilitySecret: badRegBefore.secret, trustPolicy: badRegBefore.policy)) { err in
            XCTAssertEqual(err as? PassportVerificationError, .historicalBindingInvalid)
        }

        // Unprovisioned production policy (empty roots) -> trustPolicyUnavailable!
        let emptyProd = PassportTrustPolicy(environment: .production, serviceRoots: [:])
        XCTAssertThrowsError(try ProofCamPassportVerifier.verify(passportJSON: b.passportJSON, capabilitySecret: b.secret, trustPolicy: emptyProd)) { err in
            XCTAssertEqual(err as? PassportVerificationError, .trustPolicyUnavailable)
        }

        // Test fixture rejected in production!
        let fixtureInProd = try buildSignedPhotoBundle(environment: .production, isDevRoot: false, isTestFixture: true)
        XCTAssertThrowsError(try ProofCamPassportVerifier.verify(passportJSON: fixtureInProd.passportJSON, capabilitySecret: fixtureInProd.secret, trustPolicy: fixtureInProd.policy)) { err in
            XCTAssertEqual(err as? PassportVerificationError, .untrustedServiceRoot)
        }
    }

    // MARK: - Group 5, 6, 7, 8: Cross-Record Binding, Visible Identity Warning, & Video Timeline Verification

    func testVisibleHandleMismatchWarningAndCrossRecordTamperRejection() throws {
        let b = try buildSignedPhotoBundle(visibleHandleClaim: "@ImpostorHandle")
        let res = try ProofCamPassportVerifier.verify(passportJSON: b.passportJSON, capabilitySecret: b.secret, trustPolicy: b.policy)
        XCTAssertTrue(res.warnings.contains(.visibleHandleClaimMismatch))
        if case .photo(let p) = res.mediaCommitment {
            XCTAssertEqual(p.visibleIdentity?.matchesSignedBinding, false)
        } else {
            XCTFail("Expected photo commitment")
        }

        // Wrong capability secret -> capabilityMismatch
        let wrongSecret = Data(repeating: 0xEE, count: 16)
        XCTAssertThrowsError(try ProofCamPassportVerifier.verify(passportJSON: b.passportJSON, capabilitySecret: wrongSecret, trustPolicy: b.policy)) { err in
            XCTAssertEqual(err as? PassportVerificationError, .capabilityMismatch)
        }
    }

    func testVideoTimelineTamperingRejectedOffline() throws {
        let svc = EphemeralSigner()
        let dev = EphemeralSigner()
        let secret = try ProofCamCapability.generateSecret()
        let keys = try ProofCamCapability.deriveKeys(from: secret)
        let creatorID = Data(repeating: 0x77, count: 16)

        var segs: [ProofCamVideoV1.Segment] = []
        for idx in 0..<3 {
            let sMs = idx * 1000
            let eMs = (idx + 1) * 1000
            let aMs = sMs + 500
            segs.append(ProofCamVideoV1.Segment(
                idx: idx,
                startMs: sMs,
                endMs: eMs,
                anchorMs: aMs,
                visualDesc: Data(repeating: UInt8(idx + 1), count: 136),
                depthEvidence: .consistentWith3DScene
            ))
        }
        // Deliberately tamper timeline_merkle_root inside private video evidence!
        let tamperedRoot = Data(repeating: 0xDE, count: 32)
        let segCBORs: [CanonicalCBOR.Value] = segs.map { $0.toCBORValue() }
        let evPairs: [(CanonicalCBOR.Value, CanonicalCBOR.Value)] = [
            (.text("media_type"), .text("video/mp4")),
            (.text("final_sha256"), .bytes(Data(repeating: 0x12, count: 32))),
            (.text("width"), .int(1080)),
            (.text("height"), .int(1920)),
            (.text("duration_ms"), .int(3000)),
            (.text("nominal_fps"), .int(30)),
            (.text("codec"), .text("h264")),
            (.text("audio_present"), .bool(true)),
            (.text("timeline_policy_v"), .int(1)),
            (.text("segment_duration_ms"), .int(1000)),
            (.text("segment_count"), .int(3)),
            (.text("timeline_merkle_root"), .bytes(tamperedRoot)),
            (.text("segments"), .array(segCBORs)),
        ]
        let evCBOR = CanonicalCBOR.encode(.map(evPairs))
        let aad = CanonicalCBOR.encode(.array([.text(ProofCamCapability.aadDomain), .bytes(keys.lookupID), .bytes(creatorID), .bytes(dev.deviceKeyID)]))
        let (nonce, ct) = try ProofCamCapability.encryptPrivateEvidence(plaintextCBOR: evCBOR, key: keys.encryptionKey, aadCBOR: aad)
        let captureMap: CanonicalCBOR.Value = .map([
            (.text("media_kind"), .text("video")),
            (.text("video_policy_v"), .uint(1)),
            (.text("camera_mode"), .text("rear_lidar")),
            (.text("depth_evidence"), .text("consistentWith3DScene")),
        ])
        let recPayload = CanonicalCBOR.encode(.map([
            (.text("v"), .uint(1)),
            (.text("lookup_id"), .bytes(keys.lookupID)),
            (.text("creator_id"), .bytes(creatorID)),
            (.text("device_key_id"), .bytes(dev.deviceKeyID)),
            (.text("visibility"), .text("private")),
            (.text("capture"), captureMap),
            (.text("watermark"), .map([(.text("scheme"), .text(ProofCamVideoV1.watermarkSchemeId))])),
            (.text("evidence"), .map([(.text("mode"), .text("encrypted_v1")), (.text("nonce"), .bytes(nonce)), (.text("ciphertext"), .bytes(ct))])),
        ]))
        let recCOSE = try CanonicalCBOR.signCOSE1(payload: recPayload, signer: dev)
        let bindPayload = CanonicalCBOR.encode(.map([
            (.text("v"), .uint(1)),
            (.text("binding_id"), .text("b-vid")),
            (.text("creator_id"), .bytes(creatorID)),
            (.text("device_key_id"), .bytes(dev.deviceKeyID)),
            (.text("device_pubkey_sec1"), .bytes(dev.publicKeySEC1Uncompressed)),
            (.text("verified_handle"), .text("@VidTest")),
            (.text("issued_at"), .text("2025-01-01T00:00:00Z")),
            (.text("valid_until"), .text("2026-01-01T00:00:00Z")),
            (.text("service_signing_key_id"), .bytes(svc.deviceKeyID)),
        ]))
        let bindCOSE = try CanonicalCBOR.signCOSE1(payload: bindPayload, signer: svc)
        let accPayload = CanonicalCBOR.encode(.map([
            (.text("v"), .uint(1)),
            (.text("receipt_cose_sha256"), .bytes(Data(SHA256.hash(data: recCOSE)))),
            (.text("registered_at"), .text("2025-06-01T00:00:00Z")),
            (.text("creator_binding_id"), .text("b-vid")),
            (.text("attestation_environment"), .text("production")),
            (.text("attestation_verified"), .bool(true)),
            (.text("service_signing_key_id"), .bytes(svc.deviceKeyID)),
        ]))
        let accCOSE = try CanonicalCBOR.signCOSE1(payload: accPayload, signer: svc)
        let env = try ProofCamPassportV1.encode(secret: secret, receiptCOSE: recCOSE, acceptanceCOSE: accCOSE, creatorBindingCOSE: bindCOSE)
        let policy = PassportTrustPolicy(environment: .production, serviceRoots: [
            svc.keyIDHex: .init(keyIDHex: svc.keyIDHex, label: "Prod Root", isDevelopmentRoot: false, publicKeySEC1Hex: svc.pubHex)
        ])
        XCTAssertThrowsError(try ProofCamPassportVerifier.verify(passportJSON: try JSONEncoder().encode(env), capabilitySecret: secret, trustPolicy: policy)) { err in
            XCTAssertEqual(err as? PassportVerificationError, .invalidVideoTimeline)
        }
    }

    // MARK: - Group 9, 10, 11: Transparency Conflicts, Witness Quorum, & Honest OTS Timestamping

    func testTransparencyConflictsWitnessQuorumAndHonestOTS() throws {
        // Unverified OTS bytes -> timestamp == .unverifiedAttachment (NEVER positive Bitcoin confirmation!)
        let withOTS = try buildSignedPhotoBundle(otsProof: Data("RAW_OTS".utf8))
        let resOTS = try ProofCamPassportVerifier.verify(passportJSON: withOTS.passportJSON, capabilitySecret: withOTS.secret, trustPolicy: withOTS.policy)
        XCTAssertEqual(resOTS.timestamp, .unverifiedAttachment)

        // Missing transparency attachment -> .notIncluded, valid historical receipt
        let noTP = try buildSignedPhotoBundle(includeTransparency: false)
        let resNoTP = try ProofCamPassportVerifier.verify(passportJSON: noTP.passportJSON, capabilitySecret: noTP.secret, trustPolicy: noTP.policy)
        XCTAssertEqual(resNoTP.transparency, .notIncluded)
        XCTAssertEqual(resNoTP.timestamp, .notIncluded)

        // Policy requiring witness quorum >= 2 rejects missing transparency!
        let strictQuorumPolicy = PassportTrustPolicy(
            environment: .production,
            serviceRoots: noTP.policy.serviceRoots,
            allowedLogIDs: noTP.policy.allowedLogIDs,
            trustedWitnesses: noTP.policy.trustedWitnesses,
            minimumTrustedWitnesses: 2
        )
        XCTAssertThrowsError(try ProofCamPassportVerifier.verify(passportJSON: noTP.passportJSON, capabilitySecret: noTP.secret, trustPolicy: strictQuorumPolicy)) { err in
            XCTAssertEqual(err as? PassportVerificationError, .witnessQuorumRequired)
        }

        // Unauthorized log ID rejected!
        let wrongLogPolicy = PassportTrustPolicy(
            environment: .production,
            serviceRoots: withOTS.policy.serviceRoots,
            allowedLogIDs: ["some-other-log-v1"],
            trustedWitnesses: withOTS.policy.trustedWitnesses
        )
        XCTAssertThrowsError(try ProofCamPassportVerifier.verify(passportJSON: withOTS.passportJSON, capabilitySecret: withOTS.secret, trustPolicy: wrongLogPolicy)) { err in
            XCTAssertEqual(err as? PassportVerificationError, .unauthorizedLog)
        }

        // Duplicate witness cosignatures deduplicated cleanly (2 copies of w1 + 0 of w2 => recognized=1, quorum=false!)
        let dupWitness = try buildSignedPhotoBundle(witnessCosigsOverride: { cosigs, _, _, _, _, _, _ in
            [cosigs[0], cosigs[0]]
        })
        let resDup = try ProofCamPassportVerifier.verify(passportJSON: dupWitness.passportJSON, capabilitySecret: dupWitness.secret, trustPolicy: dupWitness.policy)
        if case .included(let cps) = resDup.transparency, let cp = cps.first {
            XCTAssertEqual(cp.witnesses.validSignatureCount, 2)
            XCTAssertEqual(cp.witnesses.distinctSigningKeyCount, 1)
            XCTAssertEqual(cp.witnesses.recognizedWitnessCount, 1)
            XCTAssertFalse(cp.witnesses.trustedQuorumSatisfied)
        } else {
            XCTFail("Expected included transparency checkpoint")
        }

        // Conflicting checkpoints (same log + same tree_size=1 with different merkle root? Or same seq=10 with different issued_at!)
        let b = try buildSignedPhotoBundle(includeTransparency: false)
        let recSha = Data(SHA256.hash(data: b.receiptCOSE))
        var leafIn = Data([0x00]); leafIn.append(recSha)
        let root = Data(SHA256.hash(data: leafIn))
        let logID = "proofcam-native-test-log-v1"
        let cp1 = try CanonicalCBOR.signCOSE1(payload: CanonicalCBOR.encode(.map([
            (.text("v"), .uint(1)), (.text("log_id"), .text(logID)), (.text("checkpoint_seq"), .uint(10)),
            (.text("tree_size"), .uint(1)), (.text("merkle_root_sha256"), .bytes(root)),
            (.text("issued_at"), .text("2025-06-15T12:00:10Z")), (.text("service_signing_key_id"), .bytes(b.rotatedServiceSigner.deviceKeyID)),
        ])), signer: b.rotatedServiceSigner)
        let cp2 = try CanonicalCBOR.signCOSE1(payload: CanonicalCBOR.encode(.map([
            (.text("v"), .uint(1)), (.text("log_id"), .text(logID)), (.text("checkpoint_seq"), .uint(10)),
            (.text("tree_size"), .uint(1)), (.text("merkle_root_sha256"), .bytes(root)),
            (.text("issued_at"), .text("2025-06-15T12:00:99Z".replacingOccurrences(of: "99", with: "59"))),
            (.text("service_signing_key_id"), .bytes(b.rotatedServiceSigner.deviceKeyID)),
        ])), signer: b.rotatedServiceSigner)
        let conflictEnv = try ProofCamPassportV1.encode(
            secret: b.secret, receiptCOSE: b.receiptCOSE, acceptanceCOSE: b.acceptanceCOSE, creatorBindingCOSE: b.bindingCOSE,
            transparencyAttachments: [
                .init(checkpointCOSE: cp1, leafIndex: 0),
                .init(checkpointCOSE: cp2, leafIndex: 0),
            ]
        )
        XCTAssertThrowsError(try ProofCamPassportVerifier.verify(
            passportJSON: try JSONEncoder().encode(conflictEnv),
            capabilitySecret: b.secret,
            trustPolicy: b.policy
        )) { err in
            XCTAssertEqual(err as? PassportVerificationError, .conflictingCheckpoints)
        }
    }

    // MARK: - Group 12: REAL THREE-WAY SIGNED PHOTO & VIDEO PASSPORT INTEROP (Python -> Swift Apple CryptoKit!)

    func testThreeWaySignedPhotoAndVideoPassportFixturesOffline() throws {
        let dir = try fixtureRootDirectory()
        let rootsData = try Data(contentsOf: dir.appendingPathComponent("trust/fixture-public-roots.json"))
        let rootsObj = try JSONSerialization.jsonObject(with: rootsData) as! [String: Any]
        let allowedLogs = Set(rootsObj["allowed_log_ids"] as! [String])
        var serviceRoots: [String: ProofCamAcceptanceVerifier.PinnedServiceRoot] = [:]
        for (kid, raw) in (rootsObj["service_roots"] as! [String: [String: Any]]) {
            serviceRoots[kid] = ProofCamAcceptanceVerifier.PinnedServiceRoot(
                keyIDHex: kid,
                label: raw["label"] as! String,
                isDevelopmentRoot: raw["is_development_root"] as! Bool,
                publicKeySEC1Hex: raw["pubkey_sec1_hex"] as! String
            )
        }
        var trustedWitnesses: [String: TrustedWitness] = [:]
        for (wkid, raw) in (rootsObj["trusted_witnesses"] as! [String: [String: Any]]) {
            trustedWitnesses[wkid] = TrustedWitness(
                witnessKeyIDHex: wkid,
                label: raw["label"] as! String,
                publicKeySEC1Hex: raw["pubkey_sec1_hex"] as! String
            )
        }
        let policy = PassportTrustPolicy(
            environment: .development,
            serviceRoots: serviceRoots,
            allowedLogIDs: allowedLogs,
            trustedWitnesses: trustedWitnesses,
            minimumTrustedWitnesses: 0,
            requireDerivedDeviceKeyID: true
        )

        // 1. Photo fixture (rotated service root + 5-leaf RFC 6962 + 4->3->2 witness dedup/quorum + unverified OTS!)
        let photoJSON = try Data(contentsOf: dir.appendingPathComponent("photo/passport.proofcam.json"))
        let photoExp = try JSONSerialization.jsonObject(with: Data(contentsOf: dir.appendingPathComponent("photo/expected-findings.json"))) as! [String: Any]
        let photoSecret = hexToData(photoExp["capability_secret_hex"] as! String)
        let photoRes = try ProofCamPassportVerifier.verify(passportJSON: photoJSON, capabilitySecret: photoSecret, trustPolicy: policy)

        XCTAssertEqual(hexLower(photoRes.lookupID), photoExp["lookup_id_hex"] as? String)
        XCTAssertEqual(hexLower(photoRes.coreID), photoExp["core_id_hex"] as? String)
        XCTAssertEqual(photoRes.mediaKind, .photo)
        XCTAssertEqual(photoRes.creator.verifiedHandle, photoExp["verified_handle"] as? String)
        XCTAssertEqual(photoRes.creator.displayName, photoExp["display_name"] as? String)
        XCTAssertEqual(photoRes.deviceTrust, .historicalOnly)
        XCTAssertEqual(photoRes.timestamp, .unverifiedAttachment)
        XCTAssertFalse(photoRes.networkUsed)
        if case .photo(let p) = photoRes.mediaCommitment {
            XCTAssertEqual(hexLower(p.finalSHA256), photoExp["final_sha256_hex"] as? String)
            XCTAssertEqual(p.width, photoExp["width"] as? Int)
            XCTAssertEqual(p.height, photoExp["height"] as? Int)
            XCTAssertEqual(p.cropReferences.count, photoExp["crop_ref_count"] as? Int)
            XCTAssertEqual(p.visibleIdentity?.matchesSignedBinding, true)
        } else {
            XCTFail("Expected verified photo commitment")
        }
        if case .included(let cps) = photoRes.transparency, let cp = cps.first {
            XCTAssertEqual(cp.checkpointSequence, UInt64(photoExp["checkpoint_seq"] as! Int))
            XCTAssertEqual(cp.treeSize, UInt64(photoExp["tree_size"] as! Int))
            XCTAssertEqual(cp.leafIndex, UInt64(photoExp["leaf_index"] as! Int))
            XCTAssertEqual(hexLower(cp.merkleRoot), photoExp["merkle_root_hex"] as? String)
            XCTAssertEqual(cp.witnesses.validSignatureCount, photoExp["valid_witness_signatures"] as? Int)
            XCTAssertEqual(cp.witnesses.distinctSigningKeyCount, photoExp["distinct_witness_keys"] as? Int)
            XCTAssertEqual(cp.witnesses.recognizedWitnessCount, photoExp["recognized_witness_count"] as? Int)
            XCTAssertEqual(cp.witnesses.trustedQuorumSatisfied, photoExp["trusted_quorum_satisfied"] as? Bool)
        } else {
            XCTFail("Expected verified transparency checkpoint")
        }

        // 2. Video fixture (4s timeline Merkle recomputation + expired-today historical binding + 1 witness + no OTS!)
        let videoJSON = try Data(contentsOf: dir.appendingPathComponent("video/passport.proofcam.json"))
        let videoExp = try JSONSerialization.jsonObject(with: Data(contentsOf: dir.appendingPathComponent("video/expected-findings.json"))) as! [String: Any]
        let videoSecret = hexToData(videoExp["capability_secret_hex"] as! String)
        let videoRes = try ProofCamPassportVerifier.verify(passportJSON: videoJSON, capabilitySecret: videoSecret, trustPolicy: policy)

        XCTAssertEqual(hexLower(videoRes.lookupID), videoExp["lookup_id_hex"] as? String)
        XCTAssertEqual(hexLower(videoRes.coreID), videoExp["core_id_hex"] as? String)
        XCTAssertEqual(videoRes.mediaKind, .video)
        XCTAssertEqual(videoRes.creator.verifiedHandle, videoExp["verified_handle"] as? String)
        XCTAssertEqual(videoRes.deviceTrust, .historicalOnly)
        XCTAssertEqual(videoRes.timestamp, .notIncluded)
        if case .video(let v) = videoRes.mediaCommitment {
            XCTAssertEqual(hexLower(v.finalSHA256), videoExp["final_sha256_hex"] as? String)
            XCTAssertEqual(v.width, videoExp["width"] as? Int)
            XCTAssertEqual(v.height, videoExp["height"] as? Int)
            XCTAssertEqual(v.durationMs, videoExp["duration_ms"] as? Int)
            XCTAssertEqual(v.segments.count, videoExp["segment_count"] as? Int)
            XCTAssertEqual(v.audioPresent, videoExp["audio_present"] as? Bool)
            XCTAssertEqual(hexLower(v.timelineMerkleRoot), videoExp["timeline_merkle_root_hex"] as? String)
        } else {
            XCTFail("Expected verified video commitment")
        }
        if case .included(let cps) = videoRes.transparency, let cp = cps.first {
            XCTAssertEqual(cp.checkpointSequence, UInt64(videoExp["checkpoint_seq"] as! Int))
            XCTAssertEqual(cp.treeSize, UInt64(videoExp["tree_size"] as! Int))
            XCTAssertEqual(cp.leafIndex, UInt64(videoExp["leaf_index"] as! Int))
            XCTAssertEqual(hexLower(cp.merkleRoot), videoExp["merkle_root_hex"] as? String)
            XCTAssertEqual(cp.witnesses.recognizedWitnessCount, videoExp["recognized_witness_count"] as? Int)
            XCTAssertEqual(cp.witnesses.trustedQuorumSatisfied, videoExp["trusted_quorum_satisfied"] as? Bool)
        } else {
            XCTFail("Expected verified video transparency checkpoint")
        }

        // 3. Legacy photo fixture (`proofcam-dct-norm512-v1` + `proofcam-msgrid-v2` + omitted media_kind)
        let legacyJSON = try Data(contentsOf: dir.appendingPathComponent("legacy-photo/passport.proofcam.json"))
        let legacyExp = try JSONSerialization.jsonObject(with: Data(contentsOf: dir.appendingPathComponent("legacy-photo/expected-findings.json"))) as! [String: Any]
        let legacySecret = hexToData(legacyExp["capability_secret_hex"] as! String)
        let legacyRes = try ProofCamPassportVerifier.verify(passportJSON: legacyJSON, capabilitySecret: legacySecret, trustPolicy: policy)
        XCTAssertEqual(legacyRes.mediaKind, .photo)
        XCTAssertEqual(legacyRes.creator.verifiedHandle, "@LegacyPhotoCreator")
        if case .photo(let lp) = legacyRes.mediaCommitment {
            XCTAssertEqual(lp.watermarkScheme, "proofcam-dct-norm512-v1")
            XCTAssertEqual(lp.descriptorAlgorithm, "proofcam-msgrid-v2")
        } else {
            XCTFail("Expected verified legacy photo commitment")
        }

        // 4. Exact-expiration negative fixture (`registered_at == valid_until`) MUST be rejected!
        let exactExpJSON = try Data(contentsOf: dir.appendingPathComponent("legacy-photo/exact-expiration-rejected.proofcam.json"))
        XCTAssertThrowsError(try ProofCamPassportVerifier.verify(passportJSON: exactExpJSON, capabilitySecret: legacySecret, trustPolicy: policy)) { err in
            XCTAssertEqual(err as? PassportVerificationError, .historicalBindingInvalid)
        }

        // 5. Cross-platform verification-profiles-v1.json registry parity check!
        let profilesURL = dir.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("verification-profiles-v1.json")
        let profilesObj = try JSONSerialization.jsonObject(with: Data(contentsOf: profilesURL)) as! [String: Any]
        XCTAssertEqual(ProofCamPassportVerifier.supportedPhotoWatermarkSchemes, Set(profilesObj["photo_watermark_schemes"] as! [String]))
        XCTAssertEqual(ProofCamPassportVerifier.supportedDescriptorAlgorithms, Set(profilesObj["photo_descriptor_algorithms"] as! [String]))
    }

    // MARK: - Group 13: H29.2.7 Mixed-Log Rejection Under Multi-Log Policy & Witness Thresholds 0/1/2/3

    func testMixedLogRejectedUnderMultiLogPolicyAndWitnessThresholds() throws {
        let b = try buildSignedPhotoBundle(includeTransparency: false)
        let recSha = Data(SHA256.hash(data: b.receiptCOSE))
        var leafIn = Data([0x00]); leafIn.append(recSha)
        let root = Data(SHA256.hash(data: leafIn))
        let cpLogA = try CanonicalCBOR.signCOSE1(payload: CanonicalCBOR.encode(.map([
            (.text("v"), .uint(1)), (.text("log_id"), .text("log-a-v1")), (.text("checkpoint_seq"), .uint(1)),
            (.text("tree_size"), .uint(1)), (.text("merkle_root_sha256"), .bytes(root)),
            (.text("issued_at"), .text("2025-06-15T12:00:10Z")), (.text("service_signing_key_id"), .bytes(b.rotatedServiceSigner.deviceKeyID)),
        ])), signer: b.rotatedServiceSigner)
        let cpLogB = try CanonicalCBOR.signCOSE1(payload: CanonicalCBOR.encode(.map([
            (.text("v"), .uint(1)), (.text("log_id"), .text("log-b-v1")), (.text("checkpoint_seq"), .uint(2)),
            (.text("tree_size"), .uint(1)), (.text("merkle_root_sha256"), .bytes(root)),
            (.text("issued_at"), .text("2025-06-15T12:00:11Z")), (.text("service_signing_key_id"), .bytes(b.rotatedServiceSigner.deviceKeyID)),
        ])), signer: b.rotatedServiceSigner)
        let mixedEnv = try ProofCamPassportV1.encode(
            secret: b.secret, receiptCOSE: b.receiptCOSE, acceptanceCOSE: b.acceptanceCOSE, creatorBindingCOSE: b.bindingCOSE,
            transparencyAttachments: [
                .init(checkpointCOSE: cpLogA, leafIndex: 0),
                .init(checkpointCOSE: cpLogB, leafIndex: 0),
            ]
        )
        let multiLogPolicy = PassportTrustPolicy(
            environment: .production,
            serviceRoots: b.policy.serviceRoots,
            allowedLogIDs: ["log-a-v1", "log-b-v1"],
            trustedWitnesses: b.policy.trustedWitnesses
        )
        XCTAssertThrowsError(try ProofCamPassportVerifier.verify(
            passportJSON: try JSONEncoder().encode(mixedEnv),
            capabilitySecret: b.secret,
            trustPolicy: multiLogPolicy
        )) { err in
            XCTAssertEqual(err as? PassportVerificationError, .conflictingCheckpoints)
        }

        // Witness minimum threshold tests: 0, 1, 2, 3 against a 2-recognized-witness Passport!
        let twoW = try buildSignedPhotoBundle(includeTransparency: true)
        for (minReq, shouldPass, expectQuorum) in [(0, true, true), (1, true, true), (2, true, true), (3, false, false)] {
            let p = PassportTrustPolicy(
                environment: .production,
                serviceRoots: twoW.policy.serviceRoots,
                allowedLogIDs: twoW.policy.allowedLogIDs,
                trustedWitnesses: twoW.policy.trustedWitnesses,
                minimumTrustedWitnesses: minReq
            )
            if shouldPass {
                let res = try ProofCamPassportVerifier.verify(passportJSON: twoW.passportJSON, capabilitySecret: twoW.secret, trustPolicy: p)
                if case .included(let cps) = res.transparency, let cp = cps.first {
                    XCTAssertEqual(cp.witnesses.trustedQuorumSatisfied, expectQuorum)
                } else {
                    XCTFail("Expected included checkpoint")
                }
            } else {
                XCTAssertThrowsError(try ProofCamPassportVerifier.verify(passportJSON: twoW.passportJSON, capabilitySecret: twoW.secret, trustPolicy: p)) { err in
                    XCTAssertEqual(err as? PassportVerificationError, .witnessQuorumRequired)
                }
            }
        }
    }
}
