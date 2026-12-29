/**
 * ProofCam Browser Extension — Hardened Safe Media Acquisition & Bomb Guard (`acquisition.js` — H90.2).
 *
 * Security Invariants (Red-Team Hardened):
 * - Zero image bytes or page/image URLs are EVER sent to ProofCam servers.
 * - Remote fetches strictly require public `https:` FQDNs (default port 443, no userinfo, no IP literals,
 *   no trailing/leading/empty dots, no localhost/private/overlay/loopback-wildcard domains,
 *   and no credential-bearing query parameters).
 * - Remote fetches use `credentials: "omit"`, `redirect: "error"`, `referrerPolicy: "no-referrer"`,
 *   `cache: "no-store"`, early 256-byte magic-byte sniffing during streaming (aborts immediately on non-photos),
 *   12s total timeout (headers + body), and stream-bounded byte caps with `ctrl.abort()` before cancel.
 * - Inline `data:image/*;base64,...` URIs enforce length caps BEFORE full-string lowercasing/slicing and decode
 *   in 64 KiB chunks to prevent heap spikes; SVG and markup are strictly rejected.
 * - Pre-decode full-buffer dimension inspection is strictly enforced for JPEG, PNG, and WebP; AVIF/HEIF fail
 *   closed until an ISO-BMFF `ispe` bounds parser is added.
 */

export const MAX_REMOTE_IMAGE_BYTES = 25 * 1024 * 1024;
export const MAX_EMBEDDED_IMAGE_BYTES = 29 * 1024 * 1024; // 25 MiB photo + up to 4 MiB embedded Passport framing
export const MAX_DATA_URI_CHARS = 40 * 1024 * 1024; // ~29 MiB decoded base64 + header margin
export const MAX_PREDECODE_DIM = 12_000;
export const MAX_PREDECODE_PIXELS = 48_000_000;
export const REMOTE_FETCH_TIMEOUT_MS = 12_000;

// Exact apex AND `.suffix` private/overlay/wildcard-loopback domains
const FORBIDDEN_DOMAIN_BASES = [
  "localhost",
  "local",
  "internal",
  "lan",
  "home",
  "home.arpa",
  "corp",
  "intranet",
  "localdomain",
  "nip.io",
  "sslip.io",
  "xip.io",
  "localtest.me",
  "lvh.me",
  "vcap.me",
  "traefik.me",
  "ts.net",
  "fritz.box",
  "box",
  "onion",
  "invalid",
  "test",
  "alt",
];

const FORBIDDEN_EXACT_HOSTS = new Set([
  "ip6-localhost",
  "ip6-loopback",
  "metadata.google.internal",
  "metadata",
  "instance-data",
]);

const SENSITIVE_QUERY_KEYS = new Set([
  "access_token",
  "auth",
  "auth_token",
  "authorization",
  "api_key",
  "apikey",
  "bearer",
  "client_secret",
  "id_token",
  "jwt",
  "oauth_token",
  "password",
  "passwd",
  "private_key",
  "pwd",
  "refresh_token",
  "secret",
  "session",
  "session_id",
  "sessionid",
  "x-amz-credential",
  "x-amz-security-token",
  "x-amz-signature",
  "x-goog-credential",
  "x-goog-signature",
]);

// Strictly formats with full pre-decode dimension bounds verification
const ALLOWED_DATA_IMAGE_MIMES = new Set([
  "image/jpeg",
  "image/jpg",
  "image/png",
  "image/webp",
]);

const FORBIDDEN_RESPONSE_MIME_PREFIXES = [
  "text/",
  "application/xml",
  "application/xhtml",
  "application/javascript",
  "application/json",
  "application/pdf",
  "image/svg",
];

/**
 * Detect IPv4 dotted/octal/hex/integer literals and IPv6 bracketed/hex literals.
 */
export function isIpLiteralHost(hostname) {
  const h = String(hostname || "").trim().toLowerCase().replace(/\.+$/, "");
  if (!h) return true;
  if (h.startsWith("[") || h.includes(":")) return true;
  if (/^[0-9a-fx.]+$/i.test(h)) {
    const labels = h.split(".");
    if (labels.every((p) => /^(?:0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*)$/i.test(p))) {
      return true;
    }
  }
  return false;
}

function isStrictPublicFqdn(rawHost) {
  const host = String(rawHost || "").toLowerCase();
  if (!host || host.length < 3 || host.length > 253) return false;
  // Reject leading/trailing dots (including single/multi trailing dots) and empty labels (`..`)
  if (host.startsWith(".") || host.endsWith(".") || host.includes("..")) return false;
  if (isIpLiteralHost(host)) return false;
  if (FORBIDDEN_EXACT_HOSTS.has(host)) return false;

  const labels = host.split(".");
  if (labels.length < 2) return false;
  // Final TLD label must not be all-numeric (prevents IPv4 variants)
  if (/^[0-9]+$/.test(labels[labels.length - 1])) return false;

  for (const label of labels) {
    if (!label || label.length > 63) return false;
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return false;
  }

  for (const base of FORBIDDEN_DOMAIN_BASES) {
    if (host === base || host.endsWith(`.${base}`)) return false;
  }
  return true;
}

/**
 * Validate a user-selected source URL before any permission prompt or network request.
 */
export function validateImageSourceUrl(rawUrl) {
  const str = String(rawUrl || "");
  if (!str.trim()) {
    return { ok: false, code: "empty", message: "No image source was provided.", fallbackToFile: true };
  }

  // Check `data:` prefix on ONLY the first 16 chars BEFORE allocating any trimmed/lowercased copy!
  const lead = str.slice(0, 16).trimStart();
  if (lead.slice(0, 5).toLowerCase() === "data:") {
    if (str.length > MAX_DATA_URI_CHARS) {
      return {
        ok: false,
        code: "too_large",
        message: "This inline image exceeds ProofCam's safety size limit.",
        fallbackToFile: true,
      };
    }
    const trimmed = str.trim();
    const commaIdx = trimmed.indexOf(",", 5);
    if (commaIdx < 0 || commaIdx > 128) {
      return { ok: false, code: "invalid_data_uri", message: "Malformed inline image data.", fallbackToFile: true };
    }
    const meta = trimmed.slice(5, commaIdx).toLowerCase();
    const parts = meta.split(";").map((s) => s.trim()).filter(Boolean);
    const mime = parts[0] || "";
    const isBase64 = parts.includes("base64");
    if (!ALLOWED_DATA_IMAGE_MIMES.has(mime) || !isBase64) {
      return {
        ok: false,
        code: "unsupported_format",
        message: "Only JPEG, PNG, and WebP inline images can be checked directly.",
        fallbackToFile: true,
      };
    }
    const b64Len = trimmed.length - (commaIdx + 1);
    const approxBytes = Math.floor((b64Len * 3) / 4);
    if (approxBytes > MAX_EMBEDDED_IMAGE_BYTES) {
      return {
        ok: false,
        code: "too_large",
        message: "This inline image exceeds ProofCam's safety size limit.",
        fallbackToFile: true,
      };
    }
    return {
      ok: true,
      kind: "data",
      mime: mime === "image/jpg" ? "image/jpeg" : mime,
      base64: trimmed.slice(commaIdx + 1),
    };
  }

  const trimmed = str.trim();
  if (trimmed.length > 4096) {
    return {
      ok: false,
      code: "url_too_long",
      message: "This image URL is too long to inspect automatically. Save the file and check it locally.",
      fallbackToFile: true,
    };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, code: "invalid_url", message: "Invalid image URL.", fallbackToFile: true };
  }

  if (parsed.protocol === "blob:") {
    return {
      ok: false,
      code: "blob_url",
      message: "This site uses a page-owned temporary image URL. Save the image to your device and choose it below.",
      fallbackToFile: true,
    };
  }

  if (parsed.protocol !== "https:") {
    return {
      ok: false,
      code: "insecure_scheme",
      message: "ProofCam only retrieves public HTTPS images automatically. Save the image and check it locally instead.",
      fallbackToFile: true,
    };
  }

  if (parsed.username || parsed.password) {
    return {
      ok: false,
      code: "credentials_in_url",
      message: "Image URLs containing embedded credentials are never fetched automatically. Save the file locally instead.",
      fallbackToFile: true,
    };
  }

  if (parsed.port && parsed.port !== "443") {
    return {
      ok: false,
      code: "non_default_port",
      message: "Only standard HTTPS (port 443) image hosts are fetched automatically. Save the file locally instead.",
      fallbackToFile: true,
    };
  }

  const host = parsed.hostname.toLowerCase();
  if (!isStrictPublicFqdn(host)) {
    return {
      ok: false,
      code: "private_host",
      message: "ProofCam does not fetch images from local networks, private overlays, or raw IP addresses. Save the file and check it locally.",
      fallbackToFile: true,
    };
  }

  for (const [k] of parsed.searchParams.entries()) {
    if (SENSITIVE_QUERY_KEYS.has(k.toLowerCase())) {
      return {
        ok: false,
        code: "sensitive_query",
        message: "This image link appears to include an access credential. Save the file to your device and check it locally.",
        fallbackToFile: true,
      };
    }
  }

  parsed.hash = "";
  return {
    ok: true,
    kind: "https",
    url: parsed.toString(),
    hostname: host,
    originPattern: `https://${host}/*`,
  };
}

/**
 * Chunked bounded base64 decoder (avoids multi-copy heap spikes on large inline data: URIs).
 */
export function decodeInlineImageBytes(base64, maxBytes = MAX_EMBEDDED_IMAGE_BYTES) {
  const clean = String(base64 || "").replace(/\s+/g, "");
  if (!clean || clean.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) {
    throw new Error("Inline image data is malformed.");
  }
  const pad = clean.endsWith("==") ? 2 : clean.endsWith("=") ? 1 : 0;
  const exactBytes = (clean.length / 4) * 3 - pad;
  if (exactBytes <= 0 || exactBytes > maxBytes) {
    throw new Error("Inline image exceeds safety size limit.");
  }
  const out = new Uint8Array(exactBytes);
  const CHUNK_CHARS = 65536; // Multiple of 4
  let writeOff = 0;
  for (let i = 0; i < clean.length; i += CHUNK_CHARS) {
    const bin = atob(clean.slice(i, i + CHUNK_CHARS));
    for (let j = 0; j < bin.length; j++) {
      out[writeOff++] = bin.charCodeAt(j);
    }
  }
  return out;
}

/**
 * Fetch a validated public HTTPS image with strict privacy, early magic-byte sniffing, and resource limits.
 */
export async function fetchRemoteImageBounded(
  validatedUrl,
  {
    signal = null,
    fetchImpl = globalThis.fetch,
    maxBytes = MAX_EMBEDDED_IMAGE_BYTES,
    timeoutMs = REMOTE_FETCH_TIMEOUT_MS,
  } = {}
) {
  const check = validateImageSourceUrl(validatedUrl);
  if (!check.ok || check.kind !== "https") {
    const err = new Error(check.message || "Unsupported image URL.");
    err.code = check.code || "invalid_url";
    throw err;
  }

  const ctrl = new AbortController();
  const onAbort = () => ctrl.abort(signal?.reason || new DOMException("Aborted", "AbortError"));
  if (signal) {
    if (signal.aborted) onAbort();
    else signal.addEventListener("abort", onAbort, { once: true });
  }
  const timer = setTimeout(() => ctrl.abort(new DOMException("Timed out", "TimeoutError")), timeoutMs);

  const mapTimeoutOrThrow = (err) => {
    if (signal?.aborted) throw err;
    if (err?.name === "TimeoutError" || ctrl.signal.reason?.name === "TimeoutError") {
      const te = new Error("Retrieving the image timed out. Save the file and check it locally instead.");
      te.code = "timeout";
      throw te;
    }
    throw err;
  };

  try {
    let res;
    try {
      res = await fetchImpl(check.url, {
        method: "GET",
        mode: "cors",
        credentials: "omit",
        redirect: "error",
        referrerPolicy: "no-referrer",
        cache: "no-store",
        signal: ctrl.signal,
      });
    } catch (fetchErr) {
      if (signal?.aborted) throw fetchErr;
      if (fetchErr?.name === "TimeoutError" || ctrl.signal.reason?.name === "TimeoutError") {
        const te = new Error("Retrieving the image timed out. Save the file and check it locally instead.");
        te.code = "timeout";
        throw te;
      }
      const e = new Error("Your browser couldn't read this image directly.");
      e.code = "permission_or_cors";
      e.hostname = check.hostname;
      e.originPattern = check.originPattern;
      throw e;
    }

    if (res.type === "opaque" || res.type === "opaqueredirect") {
      const e = new Error("This image host redirected or hid the response. Save the file locally to check it.");
      e.code = "redirect_blocked";
      throw e;
    }

    if (!res.ok) {
      const e = new Error(`Image host returned HTTP ${res.status}. Save the file and check it locally instead.`);
      e.code = res.status === 401 || res.status === 403 ? "auth_required" : "http_error";
      e.status = res.status;
      throw e;
    }

    const ct = String(res.headers?.get?.("content-type") || "").toLowerCase().split(";")[0].trim();
    if (ct && FORBIDDEN_RESPONSE_MIME_PREFIXES.some((p) => ct.startsWith(p))) {
      const e = new Error("The selected address returned a web page or unsupported format instead of a photo.");
      e.code = "unsupported_format";
      throw e;
    }

    const cl = Number(res.headers?.get?.("content-length") || 0);
    if (Number.isFinite(cl) && cl > maxBytes) {
      const e = new Error("This image exceeds ProofCam's remote check size limit.");
      e.code = "too_large";
      throw e;
    }

    let bytes;
    try {
      if (res.body && typeof res.body.getReader === "function") {
        const reader = res.body.getReader();
        const chunks = [];
        let total = 0;
        let headSniffed = false;
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (value && value.byteLength > 0) {
              total += value.byteLength;
              if (total > maxBytes) {
                ctrl.abort();
                await reader.cancel().catch(() => {});
                const e = new Error("This image exceeds ProofCam's remote check size limit.");
                e.code = "too_large";
                throw e;
              }
              chunks.push(value);
              // Early magic-byte sniff on first >=32 bytes so non-photo streams abort BEFORE downloading 29 MiB!
              if (!headSniffed && total >= 32) {
                headSniffed = true;
                const probeLen = Math.min(total, 256);
                const probe = new Uint8Array(probeLen);
                let pOff = 0;
                for (const c of chunks) {
                  const take = Math.min(c.byteLength, probeLen - pOff);
                  probe.set(c.subarray(0, take), pOff);
                  pOff += take;
                  if (pOff >= probeLen) break;
                }
                const sniff = sniffMediaHeader(probe);
                if (sniff.kind !== "photo" || (sniff.format !== "jpeg" && sniff.format !== "png" && sniff.format !== "webp")) {
                  ctrl.abort();
                  await reader.cancel().catch(() => {});
                  const e = new Error("The selected address did not return a supported JPEG, PNG, or WebP photo.");
                  e.code = "unsupported_format";
                  throw e;
                }
              }
            }
          }
        } finally {
          reader.releaseLock();
        }
        bytes = new Uint8Array(total);
        let off = 0;
        for (const c of chunks) {
          bytes.set(c, off);
          off += c.byteLength;
        }
      } else {
        const ab = await res.arrayBuffer();
        if (ab.byteLength > maxBytes) {
          const e = new Error("This image exceeds ProofCam's remote check size limit.");
          e.code = "too_large";
          throw e;
        }
        bytes = new Uint8Array(ab);
      }
    } catch (bodyErr) {
      mapTimeoutOrThrow(bodyErr);
    }

    return { bytes, contentType: ct || "application/octet-stream", hostname: check.hostname };
  } finally {
    clearTimeout(timer);
    if (signal) {
      try { signal.removeEventListener("abort", onAbort); } catch {}
    }
  }
}

/**
 * Sniff container magic bytes BEFORE decoding. Rejects SVG/XML/HTML/unknown containers cleanly.
 */
export function sniffMediaHeader(headerBytes) {
  if (!(headerBytes instanceof Uint8Array) || headerBytes.length < 12) {
    return { kind: "unknown", format: "unknown" };
  }
  const b = headerBytes;
  const asciiHead = new TextDecoder("ascii", { fatal: false })
    .decode(b.subarray(0, Math.min(b.length, 256)))
    .replace(/^\uFEFF/, "")
    .trimStart()
    .toLowerCase();
  if (
    asciiHead.startsWith("<svg") ||
    asciiHead.startsWith("<?xml") ||
    asciiHead.startsWith("<!doctype") ||
    asciiHead.startsWith("<html") ||
    asciiHead.startsWith("<!--")
  ) {
    return { kind: "forbidden", format: "svg_or_markup" };
  }
  // JPEG
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) {
    return { kind: "photo", format: "jpeg", width: 0, height: 0, mime: "image/jpeg" };
  }
  // PNG
  if (
    b.length >= 24 &&
    b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47 &&
    b[4] === 0x0d && b[5] === 0x0a && b[6] === 0x1a && b[7] === 0x0a
  ) {
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    return { kind: "photo", format: "png", width: dv.getUint32(16, false), height: dv.getUint32(20, false), mime: "image/png" };
  }
  // WebP
  if (
    b.length >= 30 &&
    b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 &&
    b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50
  ) {
    return { kind: "photo", format: "webp", width: 0, height: 0, mime: "image/webp" };
  }
  // ISO-BMFF (AVIF/HEIF vs MP4/MOV)
  if (b[4] === 0x66 && b[5] === 0x74 && b[6] === 0x79 && b[7] === 0x70) {
    const brand = String.fromCharCode(b[8], b[9], b[10], b[11]).toLowerCase();
    if (brand === "avif" || brand === "avis") {
      return { kind: "photo", format: "avif", width: 0, height: 0, mime: "image/avif" };
    }
    if (["heic", "heix", "hevc", "hevx", "heis", "heim", "hevm", "mif1", "msf1", "miaf"].includes(brand)) {
      return { kind: "photo", format: "heif", width: 0, height: 0, mime: "image/heic" };
    }
    return { kind: "video", format: "mp4", mime: "video/mp4" };
  }
  // WebM
  if (b[0] === 0x1a && b[1] === 0x45 && b[2] === 0xdf && b[3] === 0xa3) {
    return { kind: "video", format: "webm", mime: "video/webm" };
  }
  return { kind: "unknown", format: "unknown" };
}

/**
 * Full-buffer JPEG SOF, PNG IHDR & WebP chunk dimension parser (defeats >64 KiB EXIF & standalone-marker bombs).
 */
export function inspectFullImageDimensions(rawBytes, format) {
  if (format === "png" && rawBytes.length >= 24) {
    const dv = new DataView(rawBytes.buffer, rawBytes.byteOffset, rawBytes.byteLength);
    const w = dv.getUint32(16, false);
    const h = dv.getUint32(20, false);
    return { found: w > 0 && h > 0, width: w, height: h };
  }
  if (format === "jpeg") {
    let off = 2;
    let markers = 0;
    while (off + 2 <= rawBytes.length && markers < 4096) {
      if (rawBytes[off] !== 0xff) return { found: false, width: 0, height: 0 };
      while (off < rawBytes.length && rawBytes[off] === 0xff) off++;
      if (off >= rawBytes.length) break;
      const marker = rawBytes[off++];
      markers++;
      if (marker === 0xd9 || marker === 0xda) break;
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) continue;
      if (off + 2 > rawBytes.length) return { found: false, width: 0, height: 0 };
      const segLen = (rawBytes[off] << 8) | rawBytes[off + 1];
      if (segLen < 2 || off + segLen > rawBytes.length) return { found: false, width: 0, height: 0 };
      if (
        (marker >= 0xc0 && marker <= 0xc3) ||
        (marker >= 0xc5 && marker <= 0xc7) ||
        (marker >= 0xc9 && marker <= 0xcb) ||
        (marker >= 0xcd && marker <= 0xcf)
      ) {
        if (segLen >= 7) {
          const h = (rawBytes[off + 3] << 8) | rawBytes[off + 4];
          const w = (rawBytes[off + 5] << 8) | rawBytes[off + 6];
          return { found: w > 0 && h > 0, width: w, height: h };
        }
        return { found: false, width: 0, height: 0 };
      }
      off += segLen;
    }
    return { found: false, width: 0, height: 0 };
  }
  if (format === "webp" && rawBytes.length >= 20) {
    let off = 12;
    let chunks = 0;
    while (off + 8 <= rawBytes.length && chunks < 256) {
      const fourcc = String.fromCharCode(rawBytes[off], rawBytes[off + 1], rawBytes[off + 2], rawBytes[off + 3]);
      const sz = (rawBytes[off + 4] | (rawBytes[off + 5] << 8) | (rawBytes[off + 6] << 16) | (rawBytes[off + 7] << 24)) >>> 0;
      const dataOff = off + 8;
      if (dataOff + sz > rawBytes.length) break;
      if (fourcc === "VP8X" && sz >= 10) {
        const w = 1 + (rawBytes[dataOff + 4] | (rawBytes[dataOff + 5] << 8) | (rawBytes[dataOff + 6] << 16));
        const h = 1 + (rawBytes[dataOff + 7] | (rawBytes[dataOff + 8] << 8) | (rawBytes[dataOff + 9] << 16));
        return { found: true, width: w, height: h };
      }
      if (fourcc === "VP8 " && sz >= 10 && rawBytes[dataOff + 3] === 0x9d && rawBytes[dataOff + 4] === 0x01 && rawBytes[dataOff + 5] === 0x2a) {
        const w = (rawBytes[dataOff + 6] | (rawBytes[dataOff + 7] << 8)) & 0x3fff;
        const h = (rawBytes[dataOff + 8] | (rawBytes[dataOff + 9] << 8)) & 0x3fff;
        return { found: w > 0 && h > 0, width: w, height: h };
      }
      if (fourcc === "VP8L" && sz >= 5 && rawBytes[dataOff] === 0x2f) {
        const bits = rawBytes[dataOff + 1] | (rawBytes[dataOff + 2] << 8) | (rawBytes[dataOff + 3] << 16) | (rawBytes[dataOff + 4] << 24);
        const w = (bits & 0x3fff) + 1;
        const h = ((bits >> 14) & 0x3fff) + 1;
        return { found: true, width: w, height: h };
      }
      off = dataOff + sz + (sz & 1);
      chunks++;
    }
    return { found: false, width: 0, height: 0 };
  }
  return { found: false, width: 0, height: 0 };
}

/**
 * Enforce strict pre-decode format and pixel-bomb bounds on raw photo bytes.
 * Fails closed on AVIF/HEIF (which lack an ISO-BMFF `ispe` pre-decode dimension parser).
 */
export function assertSafePhotoBytes(rawBytes) {
  if (!(rawBytes instanceof Uint8Array) || rawBytes.length < 12) {
    throw new Error("File is too small to be a valid photo.");
  }
  if (rawBytes.length > MAX_EMBEDDED_IMAGE_BYTES) {
    throw new Error("Photo exceeds ProofCam's safe size limit.");
  }
  const sniff = sniffMediaHeader(rawBytes.subarray(0, Math.min(rawBytes.length, 65536)));
  if (sniff.kind !== "photo") {
    throw new Error(
      sniff.kind === "forbidden"
        ? "SVG and HTML documents cannot be verified as photos."
        : "Unsupported image format. Choose a JPEG, PNG, or WebP photo."
    );
  }
  if (sniff.format !== "jpeg" && sniff.format !== "png" && sniff.format !== "webp") {
    throw new Error("Only JPEG, PNG, and WebP photos are supported for safe local verification.");
  }
  const dims = inspectFullImageDimensions(rawBytes, sniff.format);
  if (!dims.found) {
    throw new Error("Could not read valid image dimensions from this file.");
  }
  if (dims.width < 32 || dims.height < 32) {
    throw new Error("Image is too small to contain ProofCam provenance evidence.");
  }
  if (
    dims.width > MAX_PREDECODE_DIM ||
    dims.height > MAX_PREDECODE_DIM ||
    dims.width * dims.height > MAX_PREDECODE_PIXELS
  ) {
    throw new Error(`Image dimensions (${dims.width}×${dims.height}) exceed ProofCam's safe decoding limit.`);
  }
  return { ...sniff, width: dims.width, height: dims.height };
}
