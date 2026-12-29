# ProofCam Privacy & Zero-Media Threat Specification (v1)

## 1. Zero-Media Guarantee
ProofCam backend infrastructure **never** receives, inspects, proxies, or stores:
- Creator photographs or video frames
- Fan-selected verification images
- Thumbnails or downscaled previews
- Raw depth maps, LiDAR point clouds, TrueDepth face meshes, or raw IMU motion traces
- Creator private signing keys or raw private capability secrets (`S`)

## 2. Capability-Encrypted Private Receipts — Honest Boundaries
For `visibility: "private"` captures:
- **Protected against:** Passive database compromise, backend operator snooping, server-side similarity clustering, and cross-creator correlation of private images.
- **Not protected against (Bearer Capability Property):** Anyone who lawfully or unlawfully possesses the distributed watermarked image (or a receipt URL containing `#s=...`) can extract `S`, derive `receipt_enc_key`, and view the verification record. This is by design so fans can verify without accounts.
- **Residual Operational Metadata Observed by Backend:** `creator_id` (pseudonymous), `device_key_id`, `lookup_id`, registration timestamp, and receipt lookup timing/IP (mitigated via short-TTL/zero-IP access logs).

## 3. Web Verifier Hardening Checklist
The fan-facing web verifier MUST enforce:
- `Content-Security-Policy`: `default-src 'self'; connect-src 'self'; img-src 'self' blob: data:; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; frame-ancestors 'none'`
- Zero third-party scripts, analytics, ad pixels, CDNs, or session replay.
- Automated Playwright/network-intercept test proving **0 image bytes** leave the browser during full verification.
- Open-source, reproducibly buildable bundle so independent auditors can verify the browser code matches the published source.
