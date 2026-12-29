# ProofCam Decentralized Witness Protocol v1 (`witness-v1`)

This specification defines how anyone can run a lightweight, zero-config **ProofCam Witness Node** (`node/proofcam_node.py`) to independently audit a ProofCam L1 transparency log, co-sign its checkpoints, and detect split-view / equivocation attacks — **without storing any photographs or exposing creator metadata**.

---

## 1. Core Privacy Principle: Zero-Media AND Zero-Metadata

A Witness Node MUST NEVER require or receive:
- Photographs, thumbnails, or visual descriptors
- Creator handles, display names, official URLs, or `CreatorBindingV1` records
- Full `ReceiptV1` or `AcceptanceV1` payloads (which would leak creator activity cadence or device rosters)

Instead, public transparency log endpoints expose ONLY:
1. Signed `CheckpointV1` records (tree size, RFC 6962 root hash, timestamp, sequence number, optional OpenTimestamps proof status/bytes).
2. RFC 6962 Merkle consistency proofs between any two historical tree sizes `m <= n`.
3. Receipt commitments without directly identifying metadata (32-byte `receipt_cose_sha256` hex digests), optionally fetched by nodes that choose to recompute full Merkle roots locally. (Note: someone already possessing a receipt can correlate its digest against the public log, and aggregate tree growth is publicly observable.)

**Storage cost:** ~32 bytes per witnessed photo (~32 MB per 1,000,000 photos), plus ~500 bytes per checkpoint.

---

## 2. Public L1 Transparency Log Endpoints

All endpoints are read-only `GET`, require no authentication, and return JSON:

### `GET /v1/log/checkpoint`
Returns the latest signed checkpoint and current OpenTimestamps anchoring metadata:
```json
{
  "log_id": "proofcam-staging-log-v1",
  "service_key_id_hex": "<32-hex>",
  "service_pubkey_sec1_hex": "<130-hex-uncompressed-p256>",
  "checkpoint_seq": 12,
  "tree_size": 48,
  "root_hash_hex": "<64-hex>",
  "issued_at": "2026-12-27T15:00:00Z",
  "checkpoint_cose_hex": "<cose-sign1-hex>",
  "ots_status": "calendar_pending",
  "ots_bytes_hex": "<optional-ots-hex>"
}
```
If the log has 0 checkpoints yet (empty log), returns `tree_size: 0`, `checkpoint_seq: 0`, `checkpoint_cose_hex: null`.

### `GET /v1/log/checkpoints/<seq>`
Returns a specific historical signed checkpoint by `checkpoint_seq` (HTTP `404` if not found).

### `GET /v1/log/consistency?first=<m>&second=<n>`
Returns the RFC 6962 Merkle consistency proof proving that the tree of size `m` is an exact append-only prefix of the tree of size `n` (`0 <= m <= n <= latest_tree_size`):
```json
{
  "first": 8,
  "second": 12,
  "first_root_hash_hex": "<64-hex>",
  "second_root_hash_hex": "<64-hex>",
  "proof_hashes_hex": ["<64-hex>", "..."]
}
```
Note: `first_root_hash_hex` and `second_root_hash_hex` are advisory convenience fields; a Witness Node MUST verify consistency against its own locally stored historical root hash for `first` and the cryptographically verified `CheckpointV1.root_hash` for `second`!

### `GET /v1/log/leaves?start=<idx>&limit=<N>&tree_size=<S>`
Returns a bounded page (max `limit <= 1000`) of **receipt commitments without directly identifying metadata** (`receipt_cose_sha256` hex only) in strict append order `[start, min(start + limit, tree_size))`:
```json
{
  "start": 0,
  "tree_size": 12,
  "count": 12,
  "leaves_hex": ["<64-hex>", "..."]
}
```

---

## 3. `WitnessCosignatureV1` Schema (COSE_Sign1, ES256)

When a Witness Node verifies a new `CheckpointV1` (valid pinned log root signature + valid RFC 6962 consistency proof from its previously verified checkpoint, or valid full leaf-hash root recomputation when enabled), it signs a `WitnessCosignatureV1` statement using its own locally generated P-256 witness key:

Canonical CBOR payload map:
```text
{
  "v": 1,
  "type": "proofcam.witness_cosignature.v1",
  "log_id": tstr,
  "log_key_id": bstr(16),
  "checkpoint_seq": uint,
  "tree_size": uint,
  "root_hash": bstr(32),
  "checkpoint_cose_sha256": bstr(32),
  "witness_key_id": bstr(16),
  "witness_pubkey_sec1": bstr(65),
  "cosigned_at": tstr (RFC 3339 UTC)
}
```
Signed with COSE_Sign1 (`alg = -7 / ES256`, protected header `{1: -7, 4: witness_key_id}`).

---

## 4. Peer Checkpoint Exchange & Split-View (Equivocation) Detection

RFC 6962 consistency proofs alone only prove that a log extended *its own* history — they cannot detect a malicious log showing Tree A to Alice and Tree B to Bob.

To detect split views, Witness Nodes optionally expose a lightweight read-only peer endpoint (or poll configured peer URLs):

### `GET /v1/witness/latest`
Returns the witness's latest verified `CheckpointV1` + its signed `WitnessCosignatureV1`:
```json
{
  "witness_key_id_hex": "<32-hex>",
  "witness_pubkey_sec1_hex": "<130-hex>",
  "log_id": "proofcam-staging-log-v1",
  "checkpoint_seq": 12,
  "tree_size": 48,
  "root_hash_hex": "<64-hex>",
  "checkpoint_cose_hex": "<hex>",
  "cosignature_cose_hex": "<hex>",
  "cosigned_at": "2026-12-27T15:01:00Z"
}
```

### Formal Epistemic States

Every Witness Node MUST distinguish **"I cannot currently obtain enough evidence"** from **"I possess independently verifiable contradictory signed evidence"**:

| State | Meaning |
| :--- | :--- |
| `verified` | Required cryptographic signatures and RFC 6962 proofs successfully validated. |
| `stale` | A valid signed checkpoint is older than the node's already-verified head (preserve the newer trusted head; do NOT classify a stale upstream cache as a confirmed fork). |
| `unavailable` | Required network evidence (peer or `/v1/log/consistency` endpoint) could not be reached or timed out. Retry with backoff; NEVER record permanent equivocation on a network failure! |
| `inconsistent` | A supplied consistency proof was malformed or failed RFC 6962 validation. Reject the unverified update and flag for investigation. |
| `equivocation_confirmed` | Independently verifiable contradictory signed statements exist (e.g., two validly signed `CheckpointV1` records under the same log key with identical `tree_size` and different `merkle_root_sha256`, or locally verified leaf history proving a signed smaller checkpoint is NOT a prefix of a signed larger checkpoint). Permanently preserve both signed checkpoints and halt automatic co-signing. |

### Normative Peer Comparison Rules
When Witness A polls Peer B:
1. If Peer B is unreachable or returns a network error, Witness A records status **`peer_offline`** (`unavailable`) — NEVER falsely accuses the log of a fork!
2. Witness A verifies Peer B's `checkpoint_cose_hex` under the **same pinned log root key** and verifies `cosignature_cose_hex` under `witness_pubkey_sec1_hex`, tracking persistent peer witness identities (`unrecognized_new`, `previously_observed`, `identity_changed`) and counting distinct verified witness keys.
3. Compare `(local_tree_size, local_root)` vs `(peer_tree_size, peer_root)`:
   - **Equal size & equal root:** `consistent` (`verified`).
   - **Equal size & DIFFERENT root:** **`confirmed_equivocation`** (`equivocation_confirmed`)! Preserve BOTH signed `CheckpointV1` blobs permanently in `equivocation_evidence` and halt auto-cosigning.
   - **Different sizes (`m < n`):**
     - If the witness locally holds verified leaves `0..n-1` matching the larger signed root `R_n`, compute `MTH(leaves[0..m-1])` directly: if it equals `R_m`, `consistent` (`verified`); if it differs from `R_m`, **`confirmed_equivocation`** (independently proven without trusting any external consistency endpoint!).
     - Otherwise, fetch `GET /v1/log/consistency?first=m&second=n`:
       - Network error / timeout / HTTP 5xx -> **`consistency_unavailable`** (`unavailable`, retry later — NEVER record equivocation!).
       - Valid RFC 6962 proof -> `consistent` (`verified`).
       - Returned proof fails RFC 6962 validation -> **`consistency_failed`** (`inconsistent`, surface warning and investigate).
4. **Never Discard Prior History:** A Witness Node MUST NEVER overwrite or delete a previously verified checkpoint or confirmed equivocation proof.
