# ProofCam Signed Publishing Sets Specification (v1)

> **Status:** Sprint F1 Implementation (`protocol/publishing_set.py`, `ios/ProofCamCore/Sources/ProofCamCore/PublishingSets.swift`).

## 1. Purpose
Creators routinely take **one** photograph and publish multiple tailored versions (e.g., private full-resolution original, 4:5 Instagram portrait, 1:1 square teaser, 9:16 vertical story). **Signed Publishing Sets** lets the creator generate all selected exports from a single capture with independent cryptographic provenance and **zero correlation leakage** between public teasers and private originals.

## 2. Privacy Guarantees (Accurate Scope)
Each publishing export has its own independent verification capability (`S_i`, `lookup_id_i`, `receipt_enc_key_i`), its own `proofcam-tilewm-v2.1` watermark, and its own capability-encrypted `ReceiptV1`. Its receipt does **not** enumerate other exports or disclose their access capabilities. ProofCam keeps the publishing-set relationship private on the creator's device unless the creator explicitly chooses to disclose it.

*Honest limitation:* Exports derived from the same shoot intentionally share creator identity, device signing key, and claimed capture timing; visually related crops may also be recognized as similar if obtained together.

**Strictly forbidden in ordinary export receipts:**
- `publishing_set_id` / `set_id`
- Shared raw capture digest across siblings (kept strictly in the private local capture statement; exports carry only an independent `rendered_asset_commitment`)
- `parent_receipt_id` or `sibling_count`
- Any indicator that a private or premium version exists

*Result:* A viewer who verifies a public 1:1 teaser learns only that `@Creator` signed that teaser — they cannot enumerate sibling exports, discover whether a full-resolution private original exists, or correlate two exports in the database.

## 3. Private On-Device Manifest & Optional Derivation Disclosure
The creator's device retains a private, backup-excluded `PublishingSetManifestV1` JSON mapping their local `set_id` to each export's `lookup_id`, label, crop framing, and basic adjustment recipe.

If the creator **explicitly chooses** to prove that a teaser and a private full-resolution export share an origin (e.g., for a licensing or takedown dispute), the device signs an on-demand `DerivationDisclosureV1` COSE_Sign1:

```json
{
  "v": 1,
  "type": "authorized_derivative",
  "parent_receipt_cose_sha256": "<32-byte digest>",
  "child_receipt_cose_sha256": "<32-byte digest>",
  "processing_policy": "basic_adjustments_v1",
  "operations": ["crop", "exposure"],
  "issued_at": "2026-12-27T04:10:00Z"
}
```
