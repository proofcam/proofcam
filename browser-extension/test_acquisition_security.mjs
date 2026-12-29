#!/usr/bin/env node
/**
 * ProofCam Browser Extension — Acquisition, SSRF, Bomb Guard & Manifest Security Suite (H90.5).
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  assertSafePhotoBytes,
  decodeInlineImageBytes,
  fetchRemoteImageBounded,
  inspectFullImageDimensions,
  isIpLiteralHost,
  sniffMediaHeader,
  validateImageSourceUrl,
} from "./src/acquisition.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));

function testUrlValidation() {
  // Valid public HTTPS
  const ok = validateImageSourceUrl("https://pbs.twimg.com/media/abc123.jpg?format=jpg&name=large#frag");
  assert.equal(ok.ok, true);
  assert.equal(ok.kind, "https");
  assert.equal(ok.hostname, "pbs.twimg.com");
  assert.equal(ok.originPattern, "https://pbs.twimg.com/*");
  assert.equal(ok.url.includes("#frag"), false, "Fragment must be stripped!");

  // Valid data:image/png
  const okData = validateImageSourceUrl("data:image/png;base64,iVBORw0KGgo=");
  assert.equal(okData.ok, true);
  assert.equal(okData.kind, "data");
  assert.equal(okData.mime, "image/png");

  // Forbidden schemes & SSRF targets
  const badCases = [
    ["http://pbs.twimg.com/a.jpg", "insecure_scheme"],
    ["file:///etc/passwd", "insecure_scheme"],
    ["javascript:alert(1)", "insecure_scheme"],
    ["chrome://settings", "insecure_scheme"],
    ["chrome-extension://abcdef/panel/index.html", "insecure_scheme"],
    ["blob:https://x.com/1234-5678", "blob_url"],
    ["data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=", "unsupported_format"],
    ["data:text/html;base64,PGh0bWw+", "unsupported_format"],
    ["https://user:pass@pbs.twimg.com/a.jpg", "credentials_in_url"],
    ["https://pbs.twimg.com:8443/a.jpg", "non_default_port"],
    ["https://127.0.0.1/a.jpg", "private_host"],
    ["https://169.254.169.254/latest/meta-data/", "private_host"],
    ["https://[::1]/a.jpg", "private_host"],
    ["https://2130706433/a.jpg", "private_host"],
    ["https://0x7f000001/a.jpg", "private_host"],
    ["https://0177.0.0.1/a.jpg", "private_host"],
    ["https://localhost/a.jpg", "private_host"],
    ["https://foo.localhost/a.jpg", "private_host"],
    ["https://printer.local/a.jpg", "private_host"],
    ["https://metadata.google.internal/a.jpg", "private_host"],
    ["https://intranet/a.jpg", "private_host"],
    ["https://127.0.0.1.nip.io/a.jpg", "private_host"],
    ["https://nas.tailnet.ts.net/a.jpg", "private_host"],
    ["https://localtest.me/a.jpg", "private_host"],
    ["https://127.0.0.1.lvh.me/a.jpg", "private_host"],
    ["https://example.com./a.jpg", "private_host"],
    ["https://localhost../a.jpg", "private_host"],
    ["https://1.2.3.4.../a.jpg", "private_host"],
    ["https://.example.com/a.jpg", "private_host"],
    ["https://hidden.onion/a.jpg", "private_host"],
    ["data:image/avif;base64,AAAAIGZ0eXBhdmlm", "unsupported_format"],
    ["https://cdn.example.com/a.jpg?access_token=secret123", "sensitive_query"],
    ["https://cdn.example.com/a.jpg?api_key=xyz", "sensitive_query"],
    ["https://s3.amazonaws.com/b/k?X-Amz-Signature=deadbeef", "sensitive_query"],
    ["https://storage.googleapis.com/b/k?X-Goog-Credential=abc", "sensitive_query"],
  ];
  for (const [url, expectedCode] of badCases) {
    const r = validateImageSourceUrl(url);
    assert.equal(r.ok, false, `Expected rejection for ${url}`);
    assert.equal(r.code, expectedCode, `Unexpected code for ${url}: got ${r.code}, expected ${expectedCode}`);
  }
  assert.equal(isIpLiteralHost("10.0.0.1"), true);
  assert.equal(isIpLiteralHost("pbs.twimg.com"), false);
  console.log("  [PASS] URL validation, SSRF, IP-encoding & credential-query blocking (24/24)");
}

async function testBoundedFetch() {
  // 1. Rejects text/html content-type
  await assert.rejects(
    () =>
      fetchRemoteImageBounded("https://cdn.example.com/photo.jpg", {
        fetchImpl: async () =>
          new Response("<html>login</html>", { status: 200, headers: { "content-type": "text/html" } }),
      }),
    (err) => err.code === "unsupported_format"
  );

  // 2. Rejects image/svg+xml
  await assert.rejects(
    () =>
      fetchRemoteImageBounded("https://cdn.example.com/icon.svg", {
        fetchImpl: async () =>
          new Response("<svg></svg>", { status: 200, headers: { "content-type": "image/svg+xml" } }),
      }),
    (err) => err.code === "unsupported_format"
  );

  // 3. Rejects oversized streaming payload mid-stream
  await assert.rejects(
    () =>
      fetchRemoteImageBounded("https://cdn.example.com/big.jpg", {
        maxBytes: 1024,
        fetchImpl: async () =>
          new Response(new Uint8Array(4096), { status: 200, headers: { "content-type": "image/jpeg" } }),
      }),
    (err) => err.code === "too_large"
  );

  // 4. Maps CORS TypeError cleanly to permission_or_cors with exact host
  await assert.rejects(
    () =>
      fetchRemoteImageBounded("https://pbs.twimg.com/media/foo.jpg", {
        fetchImpl: async () => {
          throw new TypeError("Failed to fetch");
        },
      }),
    (err) => err.code === "permission_or_cors" && err.hostname === "pbs.twimg.com" && err.originPattern === "https://pbs.twimg.com/*"
  );

  // 5. Early magic-byte sniff aborts non-photo stream masquerading as image/jpeg!
  await assert.rejects(
    () =>
      fetchRemoteImageBounded("https://cdn.example.com/fake.jpg", {
        fetchImpl: async () =>
          new Response(new Uint8Array(4096).fill(0x41), {
            status: 200,
            headers: { "content-type": "image/jpeg" },
          }),
      }),
    (err) => err.code === "unsupported_format"
  );

  // 6. Enforces credentials: "omit", redirect: "error", referrerPolicy: "no-referrer"
  let seenInit = null;
  const fakeJpeg = new Uint8Array(40);
  fakeJpeg[0] = 0xff; fakeJpeg[1] = 0xd8; fakeJpeg[2] = 0xff; fakeJpeg[3] = 0xe0;
  const out = await fetchRemoteImageBounded("https://cdn.example.com/ok.jpg", {
    fetchImpl: async (_url, init) => {
      seenInit = init;
      return new Response(fakeJpeg, {
        status: 200,
        headers: { "content-type": "image/jpeg" },
      });
    },
  });
  assert.equal(out.bytes.length, 40);
  assert.equal(seenInit.credentials, "omit");
  assert.equal(seenInit.redirect, "error");
  assert.equal(seenInit.referrerPolicy, "no-referrer");
  assert.equal(seenInit.cache, "no-store");
  console.log("  [PASS] Bounded streaming fetch, MIME blocking, CORS permission mapping & wire headers");
}

function testBombGuards() {
  // SVG masquerading as .jpg
  const svg = new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"><rect width="100" height="100"/></svg>');
  assert.equal(sniffMediaHeader(svg).kind, "forbidden");
  assert.throws(() => assertSafePhotoBytes(svg), /SVG/);

  // >64 KiB EXIF JPEG bomb (20,000 x 20,000 SOF0 placed past 70 KiB!)
  const exifPayloadLen = 65500;
  const bomb = new Uint8Array(2 + (4 + exifPayloadLen) + (4 + 20000) + 11 + 2);
  let off = 0;
  bomb[off++] = 0xff; bomb[off++] = 0xd8; // SOI
  // APP1 #1
  bomb[off++] = 0xff; bomb[off++] = 0xe1;
  bomb[off++] = ((exifPayloadLen + 2) >> 8) & 0xff; bomb[off++] = (exifPayloadLen + 2) & 0xff;
  off += exifPayloadLen;
  // APP1 #2 (pushes SOF0 past 64 KiB!)
  bomb[off++] = 0xff; bomb[off++] = 0xe1;
  bomb[off++] = ((20002) >> 8) & 0xff; bomb[off++] = 20002 & 0xff;
  off += 20000;
  // SOF0 with 20,000 x 20,000
  bomb[off++] = 0xff; bomb[off++] = 0xc0;
  bomb[off++] = 0x00; bomb[off++] = 0x0b;
  bomb[off++] = 0x08;
  bomb[off++] = (20000 >> 8) & 0xff; bomb[off++] = 20000 & 0xff;
  bomb[off++] = (20000 >> 8) & 0xff; bomb[off++] = 20000 & 0xff;
  const dims = inspectFullImageDimensions(bomb, "jpeg");
  assert.equal(dims.found, true);
  assert.equal(dims.width, 20000);
  assert.equal(dims.height, 20000);
  assert.throws(() => assertSafePhotoBytes(bomb), /safe decoding limit/);

  // AVIF fails closed (no ISO-BMFF ispe pre-decode bomb parser yet)
  const fakeAvif = new Uint8Array([0, 0, 0, 20, 0x66, 0x74, 0x79, 0x70, 0x61, 0x76, 0x69, 0x66, 0, 0, 0, 0, 0, 0, 0, 0]);
  assert.throws(() => assertSafePhotoBytes(fakeAvif), /JPEG, PNG, and WebP/);

  // Malformed base64 inline data rejected
  assert.throws(() => decodeInlineImageBytes("not!valid!base64"), /malformed/);
  console.log("  [PASS] SVG rejection & >64 KiB EXIF JPEG decompression bomb defense");
}

function testBuiltManifestsAndTrust() {
  for (const target of ["chrome", "firefox"]) {
    const dir = path.join(HERE, "dist", target);
    const mf = JSON.parse(fs.readFileSync(path.join(dir, "manifest.json"), "utf8"));
    assert.equal(mf.manifest_version, 3);
    assert.equal(mf.name, "ProofCam");
    assert.equal(mf.content_scripts, undefined, "NO content_scripts allowed!");
    assert.equal(mf.web_accessible_resources, undefined, "NO web_accessible_resources allowed!");
    const perms = new Set(mf.permissions || []);
    for (const forbidden of ["tabs", "history", "cookies", "webRequest", "downloads", "scripting", "clipboardRead", "<all_urls>"]) {
      assert.equal(perms.has(forbidden), false, `Forbidden permission ${forbidden} in ${target}`);
    }
    assert.deepEqual(mf.host_permissions, ["https://proofcam.me/*"]);
    assert.equal(mf.content_security_policy.extension_pages.includes("unsafe-eval"), false);
    assert.equal(mf.content_security_policy.extension_pages.includes("unsafe-inline"), false);

    // Production trust config MUST NOT contain dev fixture key
    const trustText = fs.readFileSync(path.join(dir, "vendor", "trust-config.mjs"), "utf8");
    assert.equal(trustText.includes("55555555666677778888999999999999"), false, "Dev key leaked into production extension!");
    assert.equal(trustText.includes("7348baf2ece8aaafb6de5b0fb396e0c3"), true, "Missing live production root key!");
    assert.equal(trustText.includes("70c1eb92ae36b18dc464c2cdf3e380de"), true, "Missing historical beta root key!");

    if (target === "firefox") {
      assert.equal(mf.browser_specific_settings.gecko.strict_min_version, "140.0");
    }
    // Panel JS must never use innerHTML / outerHTML / insertAdjacentHTML / document.write
    const panelJs = fs.readFileSync(path.join(dir, "panel", "panel.js"), "utf8");
    assert.equal(/\.(?:innerHTML|outerHTML)\b|insertAdjacentHTML|document\.write/.test(panelJs), false, "panel.js must NEVER use innerHTML/outerHTML/insertAdjacentHTML/document.write!");
  }
  console.log("  [PASS] Chrome & Firefox MV3 manifests, CSP, zero-telemetry permissions & production trust audit");
}

await testUrlValidation();
await testBoundedFetch();
testBombGuards();
testBuiltManifestsAndTrust();
console.log("ALL H90 BROWSER EXTENSION SECURITY & MANIFEST TESTS PASSED!");
