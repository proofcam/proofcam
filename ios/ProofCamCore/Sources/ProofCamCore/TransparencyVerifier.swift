import Foundation
import CryptoKit

/// Native Swift RFC 6962 Transparency Inclusion, `CheckpointV1`, and `WitnessCosignatureV1` Verifier (H29.2.4 + H29.2.5).
///
/// Byte-for-byte compatible with Python `backend/merkle_ots.py` and WebCrypto `verifier/cbor_cose.js` + `verifier/portable_bundle.js`.
public struct TrustedWitness: Equatable, Sendable {
    public let witnessKeyIDHex: String
    public let label: String
    public let publicKeySEC1Hex: String

    public init(witnessKeyIDHex: String, label: String, publicKeySEC1Hex: String) {
        self.witnessKeyIDHex = witnessKeyIDHex.lowercased()
        self.label = label
        self.publicKeySEC1Hex = publicKeySEC1Hex
    }
}

public enum TimestampEvidence: String, Equatable, Sendable {
    case notIncluded = "not_included"
    case unverifiedAttachment = "unverified_attachment"
}

public struct WitnessEvidence: Equatable, Sendable {
    public let validSignatureCount: Int
    public let distinctSigningKeyCount: Int
    public let recognizedWitnessCount: Int
    public let recognizedWitnessIDs: [Data]
    public let trustedQuorumSatisfied: Bool

    internal init(
        validSignatureCount: Int,
        distinctSigningKeyCount: Int,
        recognizedWitnessCount: Int,
        recognizedWitnessIDs: [Data],
        trustedQuorumSatisfied: Bool
    ) {
        self.validSignatureCount = validSignatureCount
        self.distinctSigningKeyCount = distinctSigningKeyCount
        self.recognizedWitnessCount = recognizedWitnessCount
        self.recognizedWitnessIDs = recognizedWitnessIDs
        self.trustedQuorumSatisfied = trustedQuorumSatisfied
    }
}

public struct VerifiedCheckpointEvidence: Equatable, Sendable {
    public let logID: String
    public let checkpointSequence: UInt64
    public let treeSize: UInt64
    public let leafIndex: UInt64
    public let merkleRoot: Data
    public let checkpointDigest: Data
    public let issuedAt: Date
    public let logSigningKeyID: Data
    public let witnesses: WitnessEvidence
    public let timestamp: TimestampEvidence

    internal init(
        logID: String,
        checkpointSequence: UInt64,
        treeSize: UInt64,
        leafIndex: UInt64,
        merkleRoot: Data,
        checkpointDigest: Data,
        issuedAt: Date,
        logSigningKeyID: Data,
        witnesses: WitnessEvidence,
        timestamp: TimestampEvidence
    ) {
        self.logID = logID
        self.checkpointSequence = checkpointSequence
        self.treeSize = treeSize
        self.leafIndex = leafIndex
        self.merkleRoot = merkleRoot
        self.checkpointDigest = checkpointDigest
        self.issuedAt = issuedAt
        self.logSigningKeyID = logSigningKeyID
        self.witnesses = witnesses
        self.timestamp = timestamp
    }
}

public enum TransparencyEvidence: Equatable, Sendable {
    case notIncluded
    case included([VerifiedCheckpointEvidence])
}

public enum ProofCamTransparencyVerifier {
    /// Independently compute RFC 6962 inclusion root for `receiptCOSESha256` at `(leafIndex, treeSize)`
    /// using ProofCam's exact leaf convention `SHA-256(0x00 || receipt_cose_sha256)`.
    public static func computeRFC6962InclusionRoot(
        receiptCOSESha256: Data,
        leafIndex: UInt64,
        treeSize: UInt64,
        auditPath: [Data]
    ) throws -> Data {
        guard receiptCOSESha256.count == 32,
              treeSize > 0,
              leafIndex < treeSize,
              leafIndex <= ProofCamPassportV1.maxPortableLeafIndex,
              treeSize <= ProofCamPassportV1.maxPortableLeafIndex,
              auditPath.count <= ProofCamPassportV1.maxAuditPathSiblings else {
            throw PassportVerificationError.invalidInclusionProof
        }

        var leafInput = Data(capacity: 33)
        leafInput.append(0x00)
        leafInput.append(receiptCOSESha256)
        var curHash = Data(SHA256.hash(data: leafInput))

        var fn = leafIndex
        var sn = treeSize - 1
        for sib in auditPath {
            guard sn != 0, sib.count == 32 else {
                throw PassportVerificationError.invalidInclusionProof
            }
            var nodeInput = Data(capacity: 65)
            nodeInput.append(0x01)
            if (fn & 1) == 1 || fn == sn {
                nodeInput.append(sib)
                nodeInput.append(curHash)
                while (fn & 1) == 0 && fn != 0 {
                    fn >>= 1
                    sn >>= 1
                }
            } else {
                nodeInput.append(curHash)
                nodeInput.append(sib)
            }
            curHash = Data(SHA256.hash(data: nodeInput))
            fn >>= 1
            sn >>= 1
        }
        guard sn == 0 else {
            throw PassportVerificationError.invalidInclusionProof
        }
        return curHash
    }

    /// Verify all transparency attachments inside a Passport against `trustPolicy`, consolidating
    /// duplicate checkpoints, deduplicating witness keys, and rejecting conflicting checkpoints or unauthorized logs.
    public static func verifyAttachments(
        _ attachments: [ProofCamPassportV1.TransparencyAttachment],
        receiptCOSE: Data,
        trustPolicy: PassportTrustPolicy
    ) throws -> (transparency: TransparencyEvidence, timestamp: TimestampEvidence) {
        if attachments.isEmpty {
            if trustPolicy.minimumTrustedWitnesses > 0 {
                throw PassportVerificationError.witnessQuorumRequired
            }
            return (.notIncluded, .notIncluded)
        }

        let receiptSha = Data(SHA256.hash(data: receiptCOSE))

        struct MutableCheckpoint {
            let logID: String
            let checkpointSeq: UInt64
            let treeSize: UInt64
            let leafIndex: UInt64
            let merkleRoot: Data
            let checkpointDigest: Data
            let issuedAt: Date
            let logSigningKeyID: Data
            var validSigCount: Int
            var distinctKeyIDs: Set<Data>
            var recognizedKeyIDs: Set<Data>
            var hasOTSBytes: Bool
        }

        var passportLogID: String? = nil
        var rootsBySize: [UInt64: Data] = [:]
        var digestBySeq: [UInt64: Data] = [:]
        var byDigest: [Data: MutableCheckpoint] = [:]

        for att in attachments {
            // 1. Verify CheckpointV1 COSE_Sign1 under independently pinned serviceRoots
            let cpKid: Data
            do {
                cpKid = try COSESign1Verifier.peekProtectedKeyID(
                    att.checkpointCOSE,
                    maxBytes: ProofCamPassportV1.maxCheckpointCOSEBytes
                )
            } catch {
                throw PassportVerificationError.invalidCheckpoint
            }
            let cpKidHex = cpKid.map { String(format: "%02x", $0) }.joined()
            guard let trustedRoot = trustPolicy.serviceRoots[cpKidHex] else {
                throw PassportVerificationError.untrustedServiceRoot
            }
            if trustPolicy.environment != .development && trustedRoot.isDevelopmentRoot {
                throw PassportVerificationError.untrustedServiceRoot
            }
            guard let rootPub = try? ProofCamAcceptanceVerifier.hexToData(trustedRoot.publicKeySEC1Hex),
                  let verifiedCP = try? COSESign1Verifier.verifyES256(
                      att.checkpointCOSE,
                      publicKeySEC1: rootPub,
                      expectedKeyID: cpKid,
                      maxBytes: ProofCamPassportV1.maxCheckpointCOSEBytes
                  ),
                  let cpMap = try? BoundedCBORDecoder.stringMap(verifiedCP.payload) else {
                throw PassportVerificationError.invalidCheckpoint
            }

            guard case .uint(1) = cpMap["v"],
                  case .text(let logID) = cpMap["log_id"], !logID.isEmpty,
                  case .uint(let cpSeq) = cpMap["checkpoint_seq"],
                  case .uint(let treeSize) = cpMap["tree_size"], treeSize > 0,
                  treeSize <= ProofCamPassportV1.maxPortableLeafIndex,
                  case .bytes(let merkleRoot) = cpMap["merkle_root_sha256"], merkleRoot.count == 32,
                  case .bytes(let signedKeyID) = cpMap["service_signing_key_id"], signedKeyID == cpKid,
                  case .text(let issuedAtStr) = cpMap["issued_at"],
                  let issuedAt = ProofCamAcceptanceVerifier.parseISO8601Date(issuedAtStr) else {
                throw PassportVerificationError.invalidCheckpoint
            }

            // 2. Enforce independently provisioned allowedLogIDs AND single consistent log across V1 Passport
            guard trustPolicy.allowedLogIDs.contains(logID) else {
                throw PassportVerificationError.unauthorizedLog
            }
            if let expectedLogID = passportLogID {
                guard expectedLogID == logID else {
                    throw PassportVerificationError.conflictingCheckpoints
                }
            } else {
                passportLogID = logID
            }

            // 3. Recompute RFC 6962 inclusion root & verify match with signed CheckpointV1 root
            let computedRoot = try computeRFC6962InclusionRoot(
                receiptCOSESha256: receiptSha,
                leafIndex: att.leafIndex,
                treeSize: treeSize,
                auditPath: att.auditPath
            )
            guard computedRoot == merkleRoot else {
                throw PassportVerificationError.invalidInclusionProof
            }

            let cpDigest = Data(SHA256.hash(data: att.checkpointCOSE))

            // 4. Cross-checkpoint equivocation & conflict checks within the Passport's single log
            if let prevRoot = rootsBySize[treeSize], prevRoot != merkleRoot {
                throw PassportVerificationError.conflictingCheckpoints
            }
            rootsBySize[treeSize] = merkleRoot

            if let prevDigest = digestBySeq[cpSeq], prevDigest != cpDigest {
                throw PassportVerificationError.conflictingCheckpoints
            }
            digestBySeq[cpSeq] = cpDigest

            // 5. Verify attached WitnessCosignatureV1s
            var validSigs = 0
            var distinctKeys = Set<Data>()
            var recognizedKeys = Set<Data>()

            for cosigBytes in att.witnessCosignatures {
                guard let outer = try? BoundedCBORDecoder.decode(
                    cosigBytes,
                    profile: .signedRecord,
                    maxBytesOverride: ProofCamPassportV1.maxWitnessCosigBytes
                ),
                case .tag(18, .array(let items)) = outer,
                items.count == 4,
                case .bytes(let rawPayloadBytes) = items[2],
                let rawPayloadVal = try? BoundedCBORDecoder.decode(rawPayloadBytes, profile: .signedRecord),
                let rawPayloadMap = try? BoundedCBORDecoder.stringMap(rawPayloadVal),
                case .bytes(let witnessPub) = rawPayloadMap["witness_pubkey_sec1"],
                witnessPub.count == 65, witnessPub.first == 0x04 else {
                    throw PassportVerificationError.invalidWitnessSignature
                }

                let derivedWkid = Data(SHA256.hash(data: witnessPub).prefix(16))
                guard let verifiedCosig = try? COSESign1Verifier.verifyES256(
                    cosigBytes,
                    publicKeySEC1: witnessPub,
                    expectedKeyID: derivedWkid,
                    maxBytes: ProofCamPassportV1.maxWitnessCosigBytes
                ),
                let cosigMap = try? BoundedCBORDecoder.stringMap(verifiedCosig.payload) else {
                    throw PassportVerificationError.invalidWitnessSignature
                }

                guard case .uint(1) = cosigMap["v"],
                      case .text("proofcam.witness_cosignature.v1") = cosigMap["type"],
                      case .bytes(let wkidField) = cosigMap["witness_key_id"], wkidField == derivedWkid,
                      case .text(let cosignedAtStr) = cosigMap["cosigned_at"],
                      ProofCamAcceptanceVerifier.parseISO8601Date(cosignedAtStr) != nil,
                      case .text(let cLogID) = cosigMap["log_id"], cLogID == logID,
                      case .uint(let cSeq) = cosigMap["checkpoint_seq"], cSeq == cpSeq,
                      case .uint(let cTree) = cosigMap["tree_size"], cTree == treeSize,
                      case .bytes(let cRoot) = cosigMap["root_hash"], cRoot == merkleRoot,
                      case .bytes(let cLogKid) = cosigMap["log_key_id"], cLogKid == cpKid,
                      case .bytes(let cCpSha) = cosigMap["checkpoint_cose_sha256"], cCpSha == cpDigest else {
                    throw PassportVerificationError.invalidWitnessSignature
                }

                validSigs += 1
                distinctKeys.insert(derivedWkid)
                let wkidHex = derivedWkid.map { String(format: "%02x", $0) }.joined()
                if let trustedWitness = trustPolicy.trustedWitnesses[wkidHex],
                   let regPub = try? ProofCamAcceptanceVerifier.hexToData(trustedWitness.publicKeySEC1Hex),
                   regPub == witnessPub {
                    recognizedKeys.insert(derivedWkid)
                }
            }

            let hasOTS = !att.otsProof.isEmpty
            if var existing = byDigest[cpDigest] {
                guard existing.leafIndex == att.leafIndex else {
                    throw PassportVerificationError.conflictingCheckpoints
                }
                existing.validSigCount += validSigs
                existing.distinctKeyIDs.formUnion(distinctKeys)
                existing.recognizedKeyIDs.formUnion(recognizedKeys)
                existing.hasOTSBytes = existing.hasOTSBytes || hasOTS
                byDigest[cpDigest] = existing
            } else {
                byDigest[cpDigest] = MutableCheckpoint(
                    logID: logID,
                    checkpointSeq: cpSeq,
                    treeSize: treeSize,
                    leafIndex: att.leafIndex,
                    merkleRoot: merkleRoot,
                    checkpointDigest: cpDigest,
                    issuedAt: issuedAt,
                    logSigningKeyID: cpKid,
                    validSigCount: validSigs,
                    distinctKeyIDs: distinctKeys,
                    recognizedKeyIDs: recognizedKeys,
                    hasOTSBytes: hasOTS
                )
            }
        }

        // Independent witness corroboration quorum ALWAYS means >= 2 recognized witnesses
        // (or higher if trustPolicy.minimumTrustedWitnesses > 2); trustPolicy.minimumTrustedWitnesses
        // separately enforces the minimum recognized witness count required for verification to succeed.
        let quorumThreshold = max(2, trustPolicy.minimumTrustedWitnesses)
        let consolidated: [VerifiedCheckpointEvidence] = byDigest.values.map { entry in
            let sortedRecognized = entry.recognizedKeyIDs.sorted { $0.lexicographicallyPrecedes($1) }
            let quorumMet = sortedRecognized.count >= quorumThreshold
            let ts: TimestampEvidence = entry.hasOTSBytes ? .unverifiedAttachment : .notIncluded
            return VerifiedCheckpointEvidence(
                logID: entry.logID,
                checkpointSequence: entry.checkpointSeq,
                treeSize: entry.treeSize,
                leafIndex: entry.leafIndex,
                merkleRoot: entry.merkleRoot,
                checkpointDigest: entry.checkpointDigest,
                issuedAt: entry.issuedAt,
                logSigningKeyID: entry.logSigningKeyID,
                witnesses: WitnessEvidence(
                    validSignatureCount: entry.validSigCount,
                    distinctSigningKeyCount: entry.distinctKeyIDs.count,
                    recognizedWitnessCount: sortedRecognized.count,
                    recognizedWitnessIDs: sortedRecognized,
                    trustedQuorumSatisfied: quorumMet
                ),
                timestamp: ts
            )
        }.sorted { lhs, rhs in
            if lhs.checkpointSequence != rhs.checkpointSequence { return lhs.checkpointSequence > rhs.checkpointSequence }
            if lhs.treeSize != rhs.treeSize { return lhs.treeSize > rhs.treeSize }
            // Strict weak ordering for descending root comparison
            return rhs.merkleRoot.lexicographicallyPrecedes(lhs.merkleRoot)
        }

        if trustPolicy.minimumTrustedWitnesses > 0 {
            let anySatisfies = consolidated.contains { $0.witnesses.recognizedWitnessCount >= trustPolicy.minimumTrustedWitnesses }
            guard anySatisfies else {
                throw PassportVerificationError.witnessQuorumRequired
            }
        }

        let overallTS: TimestampEvidence = consolidated.contains(where: { $0.timestamp == .unverifiedAttachment })
            ? .unverifiedAttachment
            : .notIncluded
        return (.included(consolidated), overallTS)
    }
}
