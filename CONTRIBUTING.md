# Contributing to ProofCam

Thank you for helping build open, privacy-preserving media provenance!

All code contributions to this repository are submitted under the [Apache License 2.0](LICENSE), and protocol specification contributions under `protocol/*.md` are submitted under [CC BY 4.0](LICENSES/CC-BY-4.0.txt). Please read [protocol/ARCHITECTURE.md](protocol/ARCHITECTURE.md) and [GOVERNANCE.md](GOVERNANCE.md) before proposing architectural changes.

---

## Core Contribution Rules

1. **Preserve L1 / L2 Separation:** Protocol changes belong in `protocol/` with deterministic cross-language test vectors before modifying clients, SDKs, or servers.
2. **Never Weaken Verification Honesty:** `Exact file verified` requires an exact SHA-256 match and valid pinned-root COSE signatures. Never weaken cryptographic or visual thresholds to pass a test.
3. **Zero-Upload & Strict CSP:** Any change to `verifier/` or `node/` web UIs MUST preserve zero inline scripts/styles (`script-src 'self'; style-src 'self'`), zero `innerHTML`, and zero media uploads.
4. **Cross-Language Parity:** Cryptographic and DSP primitives MUST remain byte-identical across Python (`protocol/`), JavaScript (`verifier/`, `sdk/`), and Swift (`ios/ProofCamCore/`).

---

## Running Local Tests

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt

# Node.js 20+
node sdk/test_policy_parity.mjs
node sdk/test_sdk.mjs
node protocol/test_portable_bundle.mjs
node protocol/test_passport_v1_interop.mjs
node protocol/test_embedded_passport_v1.mjs
node verifier/test_h80_open_source_treasury.mjs

# Python 3.11+
.venv/bin/python protocol/test_publishing_set.py
.venv/bin/python protocol/test_embedded_passport_v1.py
.venv/bin/python backend/test_merkle_ots.py
.venv/bin/python backend/test_app_attest.py
.venv/bin/python backend/test_ots_worker.py
.venv/bin/python backend/test_backend_e2e.py
.venv/bin/python backend/test_creator_lifecycle.py
.venv/bin/python backend/test_social_onboarding.py
.venv/bin/python backend/test_h59_account_deletion_and_security.py
.venv/bin/python node/test_witness_node.py
.venv/bin/python node/test_mirror_node.py

# Swift (macOS / Apple Silicon)
cd ios/ProofCamCore && swift test
```

## Pull Request Checklist

- [ ] Schema or policy changes include deterministic test vectors and pass `sdk/test_policy_parity.mjs`.
- [ ] All Python and Node test suites pass locally.
- [ ] No private keys, tokens, test photos, or local scratch artifacts are included.
- [ ] Zero media uploads and zero unencrypted capability secret leakage preserved.
