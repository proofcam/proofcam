# ProofCam Privacy-Preserving Availability Mirror Spec v1 (`mirror-privacy-v1`)

> **Status:** Experimental prototype (opt-in only; disabled by default on public staging).

## 1. Purpose: Surviving Primary-Server Outages Without Breaking Privacy

Witness Nodes (`protocol/witness-v1.md`) independently verify ProofCam's append-only transparency log and detect split-view attacks, while storing **zero creator metadata**. However, if a primary registration server goes offline permanently, fans still need a way to retrieve the signed receipt bundle (`ReceiptV1`, `AcceptanceV1`, `CreatorBindingV1`) for a photo's `lookup_id`.

A **ProofCam Availability Mirror** (`node/proofcam_mirror.py`) provides decentralized failover availability for `GET /v1/receipts/<lookup_id>` while remaining **cryptographically blind** to the photograph itself.

---

## 2. Explicit Epistemic Boundary: What a Mirror Can and Cannot Verify

| Property | Blind Availability Mirror | Authorized Fan Verifier (holds secret `S`) |
| :--- | :--- | :--- |
| **Photographs / Pixels** | **NEVER sees or stores** | Local on user's device only (0 bytes uploaded) |
| **Plaintext `final_sha256` & Visual Descriptor** | **Blind** (AES-256-GCM encrypted inside `ReceiptV1.evidence`) | Decrypts using `K_enc = HKDF(S, "proofcam-enc-v1")` |
| **Pinned-Root COSE Signatures (`AcceptanceV1`, `CreatorBindingV1`)** | **Verified before caching** (rejects forged spam!) | Independently re-verified locally |
| **Device Signature on `ReceiptV1` + Cross-Object IDs** | **Verified before caching** | Independently re-verified locally |
| **RFC 6962 Inclusion Proof into Signed `CheckpointV1`** | **Verified when present** | Independently re-verified locally |
| **Live Device Key Revocation Freshness** | Cannot guarantee real-time revocation if primary is down | MUST distinguish unavailable live key status from historical validity |

**Honesty invariant:** This prototype is an **evidence-encrypted availability mirror**: visual evidence (`final_sha256`, perceptual descriptors, crop refs) remains AES-256-GCM encrypted under secret `S`, while outer signed provenance metadata (`CreatorBindingV1`, `AcceptanceV1`, `ReceiptV1` headers) is observable to the mirror operator. Keep replication opt-in and explicitly authorized; never forward fan IP headers (`CF-Connecting-IP`) to an independent mirror; and always emit `"device_key_status": "unknown"` so verifiers disclose that live revocation status could not be confirmed during a primary-server outage.

---

## 3. Strict Privacy & Non-Enumeration Rules

1. **No Public Bulk Enumeration:** ProofCam L1 servers MUST NOT expose a public `GET /v1/receipts` listing endpoint for mirrors to scrape all creators. Mirrors receive bundles ONLY via explicit opt-in ingest (e.g., creator self-pinning, L2 partner mirroring, or authorized read-through caching when explicitly enabled).
2. **Primary-First, Single-Fallback Verifier Policy:** Verifiers (`verifier/server.py --mirror-url ...`) MUST NOT broadcast every fan lookup to multiple mirrors in parallel (which would unnecessarily spread lookup metadata). They MUST query the configured primary origin first, and fall back to ONE authorized mirror ONLY on genuine network unavailability (`502` / connection failure / timeout) — never on a valid `404`.
3. **Never Downgrade Revocation State:** A mirror returning an older cached record MUST NEVER erase a previously observed device compromise/revocation status.
4. **Independent Verifier Availability:** Because a downed primary server also takes down its own hosted HTML/JS, fans and community operators can run `verifier/server.py --mirror-url <mirror>` locally (or on an independent static host) to achieve true end-to-end offline/failover verification.
