# ProofCam Week 1 Benchmark Report v2 (Head-to-Head Simulated)

> Seed: `proofcam-bench-v2-20261227` | Corpus: `9` images (includes native `3024×4032` 12MP iPhone fixture) | Watermark: `128-bit + CRC32-low16`
> **Disclosure:** Simulated transforms only. Real X / Reddit / Instagram / Telegram uploads and physical iPhone/Android measurements are tracked separately.

## 1. Latency & Visual Fidelity (Python/SciPy Reference)
- **Encode (128-bit):** `27.9 ms` p50 / `103.7 ms` p95 | **PSNR:** `41.24 dB` mean (`39.16 dB` min)
- **Decode Base:** `12.7 ms` p50 | **Decode Sync-Aware:** `12.8 ms` p50 / `110.2 ms` p95
- **Matcher `proofcam-msgrid-v2` (212B):** `3.1 ms` p50

## 2. Head-to-Head Matrix: Base DCT vs Sync-Aware DCT & `v1` vs `msgrid-v2`

| Transform | Base WM | Sync WM | v1 Blue | **v2 Blue** | v2 Amber (Diff/Mis) | v2 Inconc | **E2E (Sync+v2)** |
|---|---:|---:|---:|---:|---:|---:|---:|
| `exact_export_q95` | 100% | **100%** | 100% | **100%** | 0% | 0% | **100%** |
| `jpeg_q85` | 100% | **100%** | 67% | **89%** | 0% | 11% | **89%** |
| `jpeg_q75` | 100% | **100%** | 67% | **89%** | 0% | 11% | **89%** |
| `jpeg_q60` | 100% | **100%** | 56% | **78%** | 11% | 11% | **78%** |
| `jpeg_q45` | 100% | **100%** | 44% | **89%** | 11% | 0% | **89%** |
| `double_jpeg_80_70` | 100% | **100%** | 67% | **89%** | 0% | 11% | **89%** |
| `sim_x_twitter` | 100% | **100%** | 56% | **89%** | 0% | 11% | **89%** |
| `sim_instagram` | 100% | **100%** | 44% | **100%** | 0% | 0% | **100%** |
| `sim_telegram` | 100% | **100%** | 44% | **89%** | 0% | 11% | **89%** |
| `sim_reddit_mobile` | 100% | **100%** | 44% | **78%** | 11% | 11% | **78%** |
| `sim_screenshot` | 0% | **100%** | 44% | **78%** | 11% | 11% | **78%** |
| `crop_5pct` | 0% | **100%** | 0% | **78%** | 11% | 11% | **78%** |
| `crop_15pct` | 0% | **0%** | 0% | **0%** | 78% | 22% | **0%** |
| `exposure_plus12pct` | 100% | **100%** | 33% | **78%** | 11% | 11% | **78%** |
| `slight_blur_r1` | 100% | **100%** | 56% | **89%** | 0% | 11% | **89%** |
| `adversarial_center_tamper` | 100% | **100%** | 22% | **0%** | 100% | 0% | **0%** |

## 3. Safety & Negative Controls
- **Unmarked Photographs (`n=9`):** Base WM false candidates = `0` | Sync WM false candidates = `0`
- **Unrelated Image Pairs (`n=35`):** `msgrid-v2` false Blue = `0` (95% Wilson CI: `[0.0, 0.0989]`)
- **Visually Similar Negative Pairs (`n=3`):** `msgrid-v2` false Blue = `0`
- **Adversarial Center-Patch Tamper (`32%×32%` = 10.24% pixel area replaced):** `v1` false Blue = `22%` → **`msgrid-v2` false Blue = `0%`**, flagged Amber (`Visual differences detected` / `Mismatch`) = `100%`!
