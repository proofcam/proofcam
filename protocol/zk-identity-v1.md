# ProofCam Zero-Knowledge Pseudonymous Adult-Creator Identity (Draft v1)

> Solving the NSFW creator paradox: **prove you are a real, verified 18+ human consistently behind your pseudonymous creator persona — without ever handing your legal name, passport scan, or home address to ProofCam or the public.**

---

## 1. Threat Model & Goals
- **Goal 1 (Anti-AI-Persona / Anti-Catfish):** Give fans and platforms cryptographic evidence that `@CreatorHandle` is backed by a unique, verified adult human rather than an AI persona farm.
- **Goal 2 (Anti-Doxxing):** ProofCam's database, public `CreatorBindingV1` records, and any future transparency log contain **zero PII** (no legal name, no DOB, no passport number, no face photo).
- **Goal 3 (Unlinkability Across Personas):** A creator operating a mainstream photography account and a separate NSFW stage persona can verify both as `18+ Verified Human` without leaking that the two handles belong to the same legal person (domain-scoped nullifiers!).

---

## 2. Two Concrete Cryptographic Realizations

### Path A (Near-Term, Practical): On-Device NFC Passport ZK Proof (e.g., OpenPassport / ZK-Passport / Noir)
1. Modern ePassports contain an NFC chip signed by the issuing country's **CSCA (Country Signing Certificate Authority)** public key (RSA/ECDSA).
2. Locally **on the creator's iPhone** (zero passport bytes leave the device!):
   - Creator taps their passport via CoreNFC.
   - An on-device ZK prover (Noir / Halo2 / Groth16) generates a succinct proof `π` attesting:
     - `VerifyCSCA(passport_SOD_signature) == true` (genuine government-issued passport)
     - `current_date - passport.DOB >= 18 years` (adult!)
     - `passport.expiry > current_date` (unexpired)
     - `nullifier = Poseidon(passport_secret_id, domain = "proofcam:" || creator_id)` (prevents replay while staying unlinkable across different `creator_id`s!)
     - Proof binds `creator_id` and `device_pubkey_sec1` as public inputs.
3. ProofCam backend verifies the ZK proof `π` in `< 20 ms`, stores ONLY `{ verified_adult_human: true, zk_method: "epassport_zk_v1", domain_nullifier }`, and attaches `human_attestation: "verified_adult_zk_v1"` into the signed `CreatorBindingV1`!

### Path B (Fallback for Creators Without ePassports): Blind / Selective-Disclosure Attestation (BBS+ Signatures)
1. Creator completes a one-time age + biometric liveness check with an accredited third-party age-verification issuer (who never sees the creator's ProofCam handle or NSFW brand!).
2. Issuer signs a **BBS+ multi-message credential** over `[is_over_18=true, liveness_passed=true, issued_month, blinding_secret]`.
3. Creator generates a **zero-knowledge selective-disclosure presentation** revealing ONLY `is_over_18=true` and `liveness_passed=true` bound to `creator_id` — unlinkable even if the age-verification issuer and ProofCam later collude!

---

## 3. Honest Security Boundaries (No Overclaiming)
- **What this proves:** A real, verified adult human completed an age/identity attestation and authorized `CreatorBindingV1` for this pseudonymous creator ID.
- **What this does NOT prove:** It does not prove the verified adult is the specific person depicted in every subsequent photograph (combining with ProofCam's camera capture provenance + established creator brand trust addresses that separately).
- **Sybil Trade-Off:** Domain-scoped nullifiers preserve multi-persona privacy (`persona A` cannot be linked to `persona B`), while global single-nullifier mode (opt-in) proves "1 unique human per account." We recommend **domain-scoped nullifiers by default** to protect creator safety.
