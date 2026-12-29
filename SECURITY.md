# Security Policy

## Scope & Threat Model

This repository contains the open-source ProofCam Layer 1 media provenance protocol and reference stack (`protocol/`, `ios/ProofCamCore/`, `backend/`, `verifier/`, `sdk/`, `node/`).

Our primary security invariants are:
1. **Zero-Upload Fan Privacy:** The verifier (`verifier/`) and SDK (`sdk/`) MUST NEVER upload candidate photographs, videos, or raw capability secrets (`S`) over the network.
2. **Strict Cryptographic Binding:** `Exact file verified` MUST NEVER be granted without an exact SHA-256 match and a fully verified COSE_Sign1 chain anchored to a pinned service root key.
3. **Append-Only Tamper Evidence:** The transparency log (`backend/merkle_ots.py`) and Witness Nodes (`node/proofcam_node.py`) MUST detect checkpoint rollback, leaf mutation, and split-view equivocation.
4. **Zero-Metadata Public Auditing:** Public `/v1/log/*` endpoints MUST NEVER expose creator handles, bindings, or full receipt records.
5. **Hardware Key Isolation:** On iOS, receipt signing keys stay in the Secure Enclave (`Key #1`) and platform attestation uses Apple App Attest (`Key #2`), never sharing key material.

---

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for unpatched security vulnerabilities.

Instead, report security issues privately via **GitHub Security Advisories** on `https://github.com/proofcam/proofcam` with:
- Affected component(s) and commit hash
- Clear reproduction steps or proof-of-concept test vector
- Impact assessment (e.g., forged verdict, secret leakage, split-view bypass, CSP bypass)

We review private security reports promptly and publish coordinated fixes with regression test vectors in `protocol/test-vectors/`.

---

## What ProofCam Proves (and Does Not Prove)

- **Proves:** Whether a photograph or video matches a specific hardware-signed ProofCam capture record (byte-for-byte or via multi-scale visual/timeline evidence), whether calibrated depth evidence was recorded at capture, whether an account has confirmed linked social handles, and whether the record was included in an append-only transparency log.
- **Does NOT prove:** Real-world legal or biometric identity, whether an account posts only authentic media, or universal "AI detection" on unsigned images (an unsigned photo returns `No record found`, never "fake").
