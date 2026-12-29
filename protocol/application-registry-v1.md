# ProofCam L2 Application Registry & Extension Spec v1

ProofCam L1 is designed so third-party developers can build specialized **Layer 2 (L2) applications** — journalism cameras, creator studios, marketplace verification tools, legal/insurance capture apps, or custom social verifiers — while sharing a single cryptographic verification core and decentralized witness network.

---

## 1. How an L2 Application Integrates with ProofCam L1

An L2 app has two integration surfaces:

1. **Capture / Producer Side (Mobile or Hardware Client):**
   - Uses `ProofCamCore` (Swift) or any compliant implementation of `protocol/receipt-v1.md`.
   - Generates a hardware-backed receipt signing key (e.g., iOS Secure Enclave P-256 or Android StrongBox) + platform attestation key (e.g., Apple App Attest / Android Key Attestation).
   - Produces standard `ReceiptV1` COSE_Sign1 objects using the canonical CBOR field schema and embeds TileWM v2.1 (or distributes `#s=` capability links).
   - Submits receipts to an L1 registration log (either a community/official ProofCam log or a self-hosted L1 log that publishes to the Witness Network).

2. **Verification / Consumer Side (Web, Mobile, or CLI):**
   - Embeds the open-source verifier (`verifier/cbor_cose.js` + `verifier/dsp.js` or `ProofCamCore`).
   - Pins the trusted L1 log root key(s) and optional Witness Node keys.
   - Displays verdicts strictly conforming to `protocol/verification-policy-v1.md`.

---

## 2. L2 Application Identity (`app_id` & `bundle_id`)

Every L1 registration server maintains an explicit allowlist of attested L2 client identities (rather than blindly trusting arbitrary binaries):

```json
{
  "app_id": "app.proofcam.camera",
  "display_name": "ProofCam Camera (Reference L2)",
  "platform": "ios",
  "attestation_profile": "apple_app_attest_production_v1",
  "app_id_prefix": "2TQV3R596J.app.proofcam.camera",
  "allowed_adjustments": ["exposure", "contrast", "warmth", "vignette", "visible_watermark", "crop"],
  "receipt_schema_version": 1,
  "status": "active"
}
```

### Security Invariants for Multi-App L1 Logs
- **No Silent Trust Escalation:** Each `CreatorBindingV1` and `ReceiptV1` is bound to an attested device key enrolled under a specific `app_id` and `attestation_profile`. A low-assurance L2 app (e.g., a desktop CLI without hardware camera attestation) MUST NOT be able to impersonate a hardware-attested mobile camera capture.
- **Independent Verification Display:** Verifiers MUST show the provenance class (e.g., `iOS Hardware Camera · App Attest` vs `Third-Party L2 App · Self-Signed`) so consumers always know what hardware guarantees backed a receipt.
- **Namespaced L2 Extensions:** L2 apps that need custom metadata (such as newsroom desk IDs, marketplace listing IDs, or workflow tags) SHOULD place them inside an encrypted `l2_ext` map inside `private_evidence_aead` keyed by reverse-DNS namespace (e.g., `"com.example.newsroom": { ... }`). Because `private_evidence_aead` is AES-256-GCM encrypted under `K_enc`, L1 servers and Witness Nodes remain completely blind to L2 extension payloads!

---

## 3. Running an Independent L1 Log (Federated Ecosystem)

Third parties do not need permission from ProofCam to run their own L1 registration server:
1. Deploy `backend/server.py` with your own ES256 service signing key pair.
2. Expose the standard `/v1/log/*` transparency endpoints (`protocol/witness-v1.md`).
3. Have community Witness Nodes (`node/proofcam_node.py`) monitor and co-sign your log's checkpoints alongside the primary ProofCam log.
4. Pin your log root key (and witness quorum policy) in your L2 verifier.
