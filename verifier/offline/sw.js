/**
 * ProofCam Scoped Offline Verifier Service Worker (`/offline/sw.js` — Milestone H30.1.1).
 *
 * Security & Transactional Installation Contract (Astra Rounds 68–69):
 * - Scoped STRICTLY to `/offline/` (NEVER controls `/creator`, `/r/*`, `/network`, `/api/*`, or `/v1/*`).
 * - Exact server-rendered static asset inventory with SHA-256 + byte-length + MIME + security-header verification.
 * - **Preserves validated security headers** (`Content-Security-Policy`, `X-Content-Type-Options`,
 *   `X-Frame-Options`, `Referrer-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`,
 *   `Permissions-Policy`, `Cache-Control`) inside cached responses; REJECTS install if HTML lacks strict CSP!
 * - **Non-circular deployment trust guard:** validates against the server's independently configured
 *   `deploymentEnvironment` (staging/production reject dev fixture key material & dev roots unconditionally!).
 * - **Isolated release identity:** includes `sw.js` template digest + CSP digest + deployment environment
 *   + asset inventory digest so even worker-only failed updates NEVER overwrite or delete the active cache!
 * - **Content-verified readiness:** `CHECK_READINESS` re-hashes security-sensitive cached modules against the
 *   pinned inventory, catching cache corruption or tampering (not just missing entries!).
 * - **Safe repair (`REPAIR_CACHE`):** validates every fresh asset BEFORE swapping into the cache; if repair
 *   fails offline or mid-download, the existing cache is preserved untouched!
 */

const CACHE_PREFIX = "proofcam-offline-v1-";
const META_PATH = "/offline/__proofcam_meta__.json";

const PRESERVED_SECURITY_HEADERS = [
  "content-type",
  "content-security-policy",
  "x-content-type-options",
  "x-frame-options",
  "referrer-policy",
  "cross-origin-opener-policy",
  "cross-origin-resource-policy",
  "permissions-policy",
  "cache-control",
];

const SECURITY_CRITICAL_PATHS = new Set([
  "/offline/",
  "/offline/index.html",
  "/offline/bootstrap.js",
  "/offline/offline-app.js",
  "/trust.js",
  "/cbor_cose.js",
  "/dsp.js",
  "/video_verify.js",
  "/video_evidence_view.js",
  "/verification_policy.js",
  "/portable_bundle.js",
  "/embedded_passport.js",
]);

const DEV_FIXTURE_KID = "55555555666677778888999999999999";
const DEV_FIXTURE_PUBKEY_PREFIX = "04e45054eb5b1abd976650f7f395bf51";

/*__PROOFCAM_OFFLINE_MANIFEST__*/

const RELEASE_META = (typeof PROOFCAM_OFFLINE_MANIFEST === "object" && PROOFCAM_OFFLINE_MANIFEST)
  ? PROOFCAM_OFFLINE_MANIFEST
  : null;

const CACHE_NAME = RELEASE_META ? `${CACHE_PREFIX}${RELEASE_META.releaseId}` : null;
const ASSET_LIST = RELEASE_META && Array.isArray(RELEASE_META.assets) ? RELEASE_META.assets : [];
const STATIC_PATHS = new Set(ASSET_LIST.map((a) => a.path));

function bytesToHex(buf) {
  const u8 = new Uint8Array(buf);
  let out = "";
  for (let i = 0; i < u8.length; i++) {
    out += u8[i].toString(16).padStart(2, "0");
  }
  return out;
}

function isStaticRequest(request) {
  if (!request || request.method !== "GET") return false;
  let url;
  try {
    url = new URL(request.url);
  } catch {
    return false;
  }
  if (url.origin !== self.location.origin || request.headers.has("Range")) {
    return false;
  }
  // Red-Team C P1-8: Allow offline navigation to `/offline/?utm=...` while keeping subresources strictly query-free!
  if (request.mode === "navigate" && (url.pathname === "/offline/" || url.pathname === "/offline/index.html")) {
    return true;
  }
  return !url.search && STATIC_PATHS.has(url.pathname);
}

function validateAndCopySecurityHeaders(resp, asset, byteLength) {
  const headers = new Headers();
  for (const name of PRESERVED_SECURITY_HEADERS) {
    const val = resp.headers.get(name);
    if (val !== null) headers.set(name, val);
  }
  if (!headers.has("content-type")) {
    headers.set("content-type", asset.mimePrefix);
  }
  headers.set("content-length", String(byteLength));

  const nosniff = String(headers.get("x-content-type-options") || "").toLowerCase();
  if (nosniff !== "nosniff") {
    throw new Error(`Missing required X-Content-Type-Options: nosniff on ${asset.path}`);
  }

  if (asset.mimePrefix === "text/html") {
    const csp = String(headers.get("content-security-policy") || "");
    if (!csp.includes("default-src 'none'") || !csp.includes("script-src 'self'")) {
      throw new Error(`Missing required strict Content-Security-Policy on ${asset.path}`);
    }
    if (/unsafe-inline|unsafe-eval/i.test(csp)) {
      throw new Error(`Unsafe CSP directive detected on ${asset.path}`);
    }
  }
  return headers;
}

function validateTrustModuleBytes(trustText, envName) {
  if (envName === "production" || envName === "staging") {
    if (
      /allowDevelopmentRoots\s*:\s*true/.test(trustText) ||
      /isTestRoot\s*:\s*true/.test(trustText) ||
      trustText.toLowerCase().includes(DEV_FIXTURE_KID) ||
      trustText.toLowerCase().includes(DEV_FIXTURE_PUBKEY_PREFIX)
    ) {
      throw new Error(`Refused to install ${envName} offline verifier containing development/fixture trust keys`);
    }
    const envMatch = /environment\s*:\s*["']([a-zA-Z0-9_-]+)["']/.exec(trustText);
    if (!envMatch || envMatch[1].toLowerCase() !== envName) {
      throw new Error(`Trust registry environment mismatch (expected ${envName}, got ${envMatch?.[1] || "missing"})`);
    }
    if (!/status\s*:\s*["']active["']/.test(trustText)) {
      throw new Error(`Trust registry has no active service roots for ${envName}`);
    }
  }
}

async function fetchAndValidateAllAssets() {
  if (!RELEASE_META || !CACHE_NAME || ASSET_LIST.length === 0) {
    throw new Error("Missing rendered ProofCam offline asset inventory");
  }
  const validated = [];
  for (const asset of ASSET_LIST) {
    if (!asset || typeof asset.path !== "string" || !asset.path.startsWith("/")) {
      throw new Error("Malformed offline asset entry");
    }
    const resp = await fetch(asset.path, {
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
    });
    if (!resp || resp.type !== "basic" || resp.status !== 200 || resp.redirected) {
      throw new Error(`Invalid response for ${asset.path} (status=${resp?.status}, type=${resp?.type})`);
    }
    const finalUrl = new URL(resp.url);
    if (finalUrl.origin !== self.location.origin || finalUrl.pathname !== asset.path || finalUrl.search) {
      throw new Error(`Unexpected response URL for ${asset.path}: ${resp.url}`);
    }
    const contentType = String(resp.headers.get("Content-Type") || "").toLowerCase();
    if (!contentType.startsWith(String(asset.mimePrefix || "").toLowerCase())) {
      throw new Error(`Unexpected MIME type for ${asset.path}: ${contentType}`);
    }
    const buf = await resp.arrayBuffer();
    if (buf.byteLength !== asset.bytes) {
      throw new Error(`Size mismatch for ${asset.path}: got ${buf.byteLength}, expected ${asset.bytes}`);
    }
    const digestHex = bytesToHex(await crypto.subtle.digest("SHA-256", buf));
    if (digestHex !== asset.sha256) {
      throw new Error(`SHA-256 integrity mismatch for ${asset.path}`);
    }
    if (asset.path === "/trust.js") {
      validateTrustModuleBytes(new TextDecoder().decode(buf), RELEASE_META.environment);
    }
    const headers = validateAndCopySecurityHeaders(resp, asset, buf.byteLength);
    validated.push({ path: asset.path, buf, headers });
  }
  return validated;
}

async function installTransactionally() {
  if (!RELEASE_META || !CACHE_NAME || ASSET_LIST.length === 0) {
    throw new Error("Missing rendered ProofCam offline asset inventory");
  }
  // Never clobber an already-populated cache of the same name if fetch fails mid-way!
  const validated = await fetchAndValidateAllAssets();
  const existedBefore = await caches.has(CACHE_NAME);
  const cache = await caches.open(CACHE_NAME);
  try {
    for (const item of validated) {
      await cache.put(item.path, new Response(item.buf, { status: 200, headers: item.headers }));
    }
    const metaBody = JSON.stringify({
      releaseId: RELEASE_META.releaseId,
      environment: RELEASE_META.environment,
      verifierVersion: RELEASE_META.verifierVersion,
      installedAtISO: new Date().toISOString(),
      assetCount: ASSET_LIST.length,
    });
    await cache.put(
      META_PATH,
      new Response(metaBody, {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "X-Content-Type-Options": "nosniff",
        },
      })
    );
  } catch (err) {
    if (!existedBefore) {
      await caches.delete(CACHE_NAME);
    }
    throw err;
  }
}

async function checkCacheReadiness() {
  if (!RELEASE_META || !CACHE_NAME || ASSET_LIST.length === 0) {
    return {
      ready: false,
      releaseId: null,
      environment: null,
      verifierVersion: null,
      installedAtISO: null,
      assetCount: 0,
      missingPaths: ["manifest"],
      corruptedPaths: [],
    };
  }
  const hasCache = await caches.has(CACHE_NAME);
  if (!hasCache) {
    return {
      ready: false,
      releaseId: RELEASE_META.releaseId,
      environment: RELEASE_META.environment,
      verifierVersion: RELEASE_META.verifierVersion,
      installedAtISO: null,
      assetCount: ASSET_LIST.length,
      missingPaths: ASSET_LIST.map((a) => a.path),
      corruptedPaths: [],
    };
  }
  const cache = await caches.open(CACHE_NAME);
  const missingPaths = [];
  const corruptedPaths = [];
  for (const asset of ASSET_LIST) {
    const match = await cache.match(asset.path, { ignoreSearch: false });
    if (!match) {
      missingPaths.push(asset.path);
      continue;
    }
    // Re-hash security-critical cached assets to detect corruption/tampering!
    if (SECURITY_CRITICAL_PATHS.has(asset.path)) {
      try {
        const buf = await match.clone().arrayBuffer();
        const digestHex = bytesToHex(await crypto.subtle.digest("SHA-256", buf));
        if (buf.byteLength !== asset.bytes || digestHex !== asset.sha256) {
          corruptedPaths.push(asset.path);
          continue;
        }
        if (asset.mimePrefix === "text/html") {
          const csp = String(match.headers.get("content-security-policy") || "");
          if (!csp.includes("default-src 'none'") || !csp.includes("script-src 'self'")) {
            corruptedPaths.push(asset.path);
          }
        }
      } catch {
        corruptedPaths.push(asset.path);
      }
    }
  }
  let installedAtISO = null;
  try {
    const metaResp = await cache.match(META_PATH);
    if (metaResp) {
      const meta = await metaResp.json();
      installedAtISO = meta?.installedAtISO || null;
    }
  } catch {}
  return {
    ready: missingPaths.length === 0 && corruptedPaths.length === 0,
    releaseId: RELEASE_META.releaseId,
    environment: RELEASE_META.environment,
    verifierVersion: RELEASE_META.verifierVersion,
    installedAtISO,
    assetCount: ASSET_LIST.length,
    missingPaths,
    corruptedPaths,
  };
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    (async () => {
      await installTransactionally();
      if (!self.registration.active) {
        await self.skipWaiting();
      }
    })()
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      await self.clients.claim();
      const keys = await caches.keys();
      await Promise.all(
        keys
          .filter((k) => k.startsWith(CACHE_PREFIX) && k !== CACHE_NAME)
          .map((k) => caches.delete(k))
      );
    })()
  );
});

self.addEventListener("message", (event) => {
  const data = event.data || {};
  if (data.type === "SKIP_WAITING") {
    const p = self.skipWaiting();
    if (typeof event.waitUntil === "function") event.waitUntil(p);
    return;
  }
  if (data.type === "REPAIR_CACHE") {
    event.waitUntil(
      (async () => {
        try {
          await installTransactionally();
          if (event.ports && event.ports[0]) event.ports[0].postMessage({ ok: true });
        } catch (err) {
          if (event.ports && event.ports[0]) {
            event.ports[0].postMessage({ ok: false, error: err?.message || "repair_failed" });
          }
        }
      })()
    );
    return;
  }
  if (data.type === "CHECK_READINESS") {
    event.waitUntil(
      (async () => {
        const status = await checkCacheReadiness();
        if (event.ports && event.ports[0]) {
          event.ports[0].postMessage(status);
        } else if (event.source && typeof event.source.postMessage === "function") {
          event.source.postMessage({ type: "READINESS_STATUS", ...status });
        }
      })()
    );
  }
});

self.addEventListener("fetch", (event) => {
  if (!isStaticRequest(event.request)) {
    return;
  }
  const url = new URL(event.request.url);
  event.respondWith(
    (async () => {
      if (!CACHE_NAME) {
        return new Response("Offline verifier unavailable", {
          status: 503,
          headers: { "Content-Type": "text/plain; charset=utf-8", "X-Content-Type-Options": "nosniff" },
        });
      }
      const cache = await caches.open(CACHE_NAME);
      const cached = await cache.match(url.pathname, { ignoreSearch: false });
      if (cached) return cached;
      return new Response("Offline verifier asset missing from local cache. Reconnect to repair.", {
        status: 503,
        headers: { "Content-Type": "text/plain; charset=utf-8", "X-Content-Type-Options": "nosniff" },
      });
    })()
  );
});
