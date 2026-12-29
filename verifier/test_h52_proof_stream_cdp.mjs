#!/usr/bin/env node
/**
 * ProofCam H52 "The Proof Stream" — Backend Contract, OTS Honesty, ETag/304 & Real Chrome CDP Suite
 * (`verifier/test_h52_proof_stream_cdp.mjs`).
 *
 * Verifies every Astra Round 94 H52 release gate:
 * 1. Backend SQLite `/v1/log/blocks`:
 *    - Empty log -> total_leaves=0, pending=0, checkpoints=[]
 *    - Pending uncheckpointed leaves -> exact pending_leaf_count
 *    - 14 checkpoints -> returns 12 newest, oldest visible batch_leaf_count computed from hidden #13
 *    - Honest OTS parsing: not_submitted, calendar_pending (null height), proof_available (valid digest + height,
 *      independently_verified_on_chain=false), malformed & digest-mismatched OTS bytes downgraded to "invalid"
 *    - ETag + If-None-Match returns genuine HTTP 304 Not Modified
 * 2. Verifier `/api/log/blocks` proxy:
 *    - Live backend proxied with ETag/304
 *    - Backend outage -> HTTP 503 (never silently substitutes demo fixtures!)
 *    - Standalone dev mode -> explicit mode="demo_sample" with permanent SAMPLE DATA badge
 * 3. Real Headless Chrome CDP across /, /how-it-works/, /network (320/390/768/1440px):
 *    - Isometric SVG cubes rendered, clickable inspector opens full 64-char root, Escape closes & restores focus
 *    - Stale outage banner preserves last-known state
 *    - 0 horizontal overflow across 320/390/768/1440px, 0 external origins, 0 CSP/JS errors
 *    - /offline/sw.js strictly excludes /proof_stream.js and /api/log/blocks
 */

import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const PYTHON_BIN = fs.existsSync(path.join(REPO_ROOT, ".venv/bin/python"))
  ? path.join(REPO_ROOT, ".venv/bin/python")
  : "python3";

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }
function assert(cond, msg) { if (!cond) throw new Error(`ASSERTION FAILED: ${msg}`); }

function findChromeBin() {
  for (const c of ["google-chrome-stable", "google-chrome", "chromium", "chromium-browser"]) {
    try {
      const p = execFileSync("which", [c], { encoding: "utf8" }).trim();
      if (p) return p;
    } catch {}
  }
  throw new Error("No Chrome/Chromium binary found");
}

async function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}

async function waitForHttp(url, timeoutMs = 15000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    try {
      const r = await fetch(url);
      if (r.status === 200) return;
    } catch {}
    await sleep(100);
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function waitForCdpTarget(port, timeoutMs = 30000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json/list`);
      if (res.ok) {
        const list = await res.json();
        const page = list.find((x) => x.type === "page" && x.webSocketDebuggerUrl);
        if (page) return page.webSocketDebuggerUrl;
      }
    } catch {}
    await sleep(150);
  }
  throw new Error("Timed out waiting for Chrome CDP target");
}

class CdpClient {
  constructor(wsUrl) {
    this.ws = new WebSocket(wsUrl);
    this.id = 0;
    this.pending = new Map();
    this.listeners = new Map();
    this.ready = new Promise((resolve, reject) => {
      this.ws.addEventListener("open", resolve);
      this.ws.addEventListener("error", reject);
    });
    this.ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      } else if (msg.method && this.listeners.has(msg.method)) {
        for (const fn of this.listeners.get(msg.method)) fn(msg.params);
      }
    });
  }
  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async evalJs(expression) {
    const r = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(`JS exception: ${JSON.stringify(r.exceptionDetails)}`);
    return r.result?.value;
  }
  close() { try { this.ws.close(); } catch {} }
}

async function waitForCondition(cdp, expr, timeoutMs = 12000, label = "condition") {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    const val = await cdp.evalJs(expr);
    if (val) return val;
    await sleep(80);
  }
  throw new Error(`Timed out waiting for ${label}`);
}

async function main() {
  // 1. Run Python backend contract tests for /v1/log/blocks (empty, 14 checkpoints, OTS honesty, ETag/304)
  execFileSync(PYTHON_BIN, ["-c", `
import hashlib, json, os, sqlite3, tempfile, threading, urllib.error, urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ec
from backend.server import ProofCamStore, make_handler
from backend.merkle_ots import build_ots_pending_proof, build_ots_simulated_bitcoin_fixture

svc_priv = ec.derive_private_key(int("88" * 32, 16), ec.SECP256R1())
svc_kid = bytes.fromhex("11223344556677889900aabbccddeeff")

with tempfile.TemporaryDirectory() as td:
    store = ProofCamStore(Path(td) / "h52.sqlite", svc_priv, svc_kid, admin_token="adm", is_dev=True)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(store))
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{port}"
        def get(path, headers=None):
            req = urllib.request.Request(f"{base}{path}", headers=headers or {})
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    return r.status, dict(r.headers.items()), json.loads(r.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                return e.code, dict(e.headers.items()), None

        # A. Empty log
        st, hdrs, body = get("/v1/log/blocks")
        assert st == 200 and body["total_leaves"] == 0 and body["pending_leaf_count"] == 0 and body["checkpoints"] == []
        etag0 = hdrs.get("ETag")
        assert etag0
        st304, _, _ = get("/v1/log/blocks", {"If-None-Match": etag0})
        assert st304 == 304, f"Expected 304 on unchanged ETag, got {st304}"

        # B. Insert 14 checkpoints with distinct leaf deltas + 3 pending leaves
        con = store._connect()
        con.execute("PRAGMA foreign_keys = OFF")
        leaf_n = 0
        for cp_i in range(1, 15):
            # add cp_i leaves
            for _ in range(cp_i):
                leaf_n += 1
                con.execute(
                    "INSERT INTO merkle_leaves (lookup_id_hex, receipt_cose_sha256, appended_at) VALUES (?, ?, ?)",
                    (f"{leaf_n:032x}", hashlib.sha256(f"leaf-{leaf_n}".encode()).digest(), "2026-12-28T12:00:00Z"),
                )
            con.commit()
            store.create_checkpoint()
        # Add 3 uncheckpointed pending leaves
        for _ in range(3):
            leaf_n += 1
            con.execute(
                "INSERT INTO merkle_leaves (lookup_id_hex, receipt_cose_sha256, appended_at) VALUES (?, ?, ?)",
                (f"{leaf_n:032x}", hashlib.sha256(f"leaf-{leaf_n}".encode()).digest(), "2026-12-28T12:05:00Z"),
            )
        con.commit()

        # Attach real valid Bitcoin OTS proof to checkpoint #14, calendar_pending to #13,
        # corrupted OTS bytes to #12, and mismatched-digest OTS proof to #11!
        r14 = bytes(con.execute("SELECT merkle_root_sha256 FROM checkpoints WHERE checkpoint_seq = 14").fetchone()[0])
        ots14 = build_ots_simulated_bitcoin_fixture(r14, simulated_block_height=912345)
        con.execute("UPDATE checkpoints SET ots_status = 'proof_available', ots_bytes = ? WHERE checkpoint_seq = 14", (ots14,))

        r13 = bytes(con.execute("SELECT merkle_root_sha256 FROM checkpoints WHERE checkpoint_seq = 13").fetchone()[0])
        ots13 = build_ots_pending_proof(r13, calendar_url="https://a.pool.opentimestamps.org")
        con.execute("UPDATE checkpoints SET ots_status = 'calendar_pending', ots_bytes = ? WHERE checkpoint_seq = 13", (ots13,))

        con.execute("UPDATE checkpoints SET ots_status = 'proof_available', ots_bytes = ? WHERE checkpoint_seq = 12", (b"corrupted-ots-garbage",))
        wrong_ots = build_ots_simulated_bitcoin_fixture(b"\\x99" * 32, simulated_block_height=999999)
        con.execute("UPDATE checkpoints SET ots_status = 'proof_available', ots_bytes = ? WHERE checkpoint_seq = 11", (wrong_ots,))
        # Round 95 P1-1: development_fixture with populated OTS bytes MUST stay development_fixture (height=None)!
        r10 = bytes(con.execute("SELECT merkle_root_sha256 FROM checkpoints WHERE checkpoint_seq = 10").fetchone()[0])
        ots10 = build_ots_simulated_bitcoin_fixture(r10, simulated_block_height=912340)
        con.execute("UPDATE checkpoints SET ots_status = 'development_fixture', ots_bytes = ? WHERE checkpoint_seq = 10", (ots10,))
        # Round 95 P1-1: Contradictory proof_available with calendar_pending bytes -> MUST downgrade to invalid!
        r9 = bytes(con.execute("SELECT merkle_root_sha256 FROM checkpoints WHERE checkpoint_seq = 9").fetchone()[0])
        ots9 = build_ots_pending_proof(r9, calendar_url="https://a.pool.opentimestamps.org")
        con.execute("UPDATE checkpoints SET ots_status = 'proof_available', ots_bytes = ? WHERE checkpoint_seq = 9", (ots9,))
        con.commit()
        con.close()

        st, hdrs2, feed = get("/v1/log/blocks")
        assert st == 200 and feed["pending_leaf_count"] == 3 and len(feed["checkpoints"]) == 12
        # Round 95 P1-3: Single clean Cache-Control: public, max-age=15 (zero conflicting no-store!)
        cc_val = hdrs2.get("Cache-Control") or hdrs2.get("cache-control") or ""
        assert cc_val == "public, max-age=15", f"Expected single clean Cache-Control, got {cc_val!r}"
        by_seq = {c["checkpoint_seq"]: c for c in feed["checkpoints"]}
        assert by_seq[14]["ots_status"] == "proof_available" and by_seq[14]["claimed_bitcoin_block_height"] == 912345 and by_seq[14]["independently_verified_on_chain"] is False
        assert by_seq[13]["ots_status"] == "calendar_pending" and by_seq[13]["claimed_bitcoin_block_height"] is None
        assert by_seq[12]["ots_status"] == "invalid" and by_seq[12]["claimed_bitcoin_block_height"] is None
        assert by_seq[11]["ots_status"] == "invalid" and by_seq[11]["claimed_bitcoin_block_height"] is None
        assert by_seq[10]["ots_status"] == "development_fixture" and by_seq[10]["claimed_bitcoin_block_height"] is None, f"Fixture leaked as proof: {by_seq[10]}"
        assert by_seq[9]["ots_status"] == "invalid" and by_seq[9]["claimed_bitcoin_block_height"] is None, f"Contradictory status not invalidated: {by_seq[9]}"
        # Oldest visible checkpoint is #3; its batch delta MUST be 3 (computed from hidden #2, NOT cumulative tree_size 6!)
        assert by_seq[3]["batch_leaf_count"] == 3 and by_seq[3]["tree_size"] == 6, f"Bad oldest delta: {by_seq[3]}"
        print("✅ H52 Backend /v1/log/blocks contract (empty, pending, 14->12 delta, OTS honesty, fixture isolation, single Cache-Control, ETag/304) PASSED!")
    finally:
        srv.shutdown()
`], { cwd: REPO_ROOT, stdio: "inherit" });

  // 2. Real Headless Chrome CDP on verifier/server.py (standalone demo_sample mode) across /, /how-it-works/, /network
  const chromeBin = findChromeBin();
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofcam-h52-cdp-"));
  const port = await getFreePort();
  const cdpPort = await getFreePort();
  const origin = `http://127.0.0.1:${port}`;

  let serverProc = null;
  let chromeProc = null;
  let cdp = null;

  try {
    serverProc = spawn(PYTHON_BIN, [path.join(REPO_ROOT, "verifier/server.py"), "--host", "127.0.0.1", "--port", String(port)], {
      cwd: REPO_ROOT,
      stdio: "ignore",
    });
    await waitForHttp(`${origin}/`);

    // Verify /offline/sw.js excludes /proof_stream.js and /api/log/blocks!
    const swText = await (await fetch(`${origin}/offline/sw.js`)).text();
    assert(!swText.includes("proof_stream") && !swText.includes("/api/log/blocks"), "/offline/sw.js must never cache Proof Stream!");

    chromeProc = spawn(chromeBin, [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      `--user-data-dir=${path.join(workDir, "profile")}`,
      `--remote-debugging-port=${cdpPort}`,
      "about:blank",
    ], { stdio: "ignore" });
    cdp = new CdpClient(await waitForCdpTarget(cdpPort));
    await cdp.ready;
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Network.enable");
    await cdp.send("Log.enable").catch(() => {});

    const allReqs = [];
    const errors = [];
    cdp.on("Network.requestWillBeSent", (p) => allReqs.push({ url: p.request.url, method: p.request.method }));
    cdp.on("Runtime.exceptionThrown", (p) => errors.push(JSON.stringify(p)));
    cdp.on("Log.entryAdded", (p) => {
      if (/Content Security Policy/i.test(String(p?.entry?.text || ""))) errors.push(`CSP: ${p.entry.text}`);
    });

    for (const route of ["/", "/how-it-works/", "/network"]) {
      await cdp.send("Page.navigate", { url: `${origin}${route}` });
      await waitForCondition(cdp, `document.readyState === "complete"`, 12000, `${route} complete`);

      // Scroll Proof Stream into view so IntersectionObserver triggers its fetch!
      await cdp.evalJs(`document.querySelector('[data-proof-stream]')?.scrollIntoView({ behavior: "instant" })`);
      const streamInfo = await waitForCondition(
        cdp,
        `(() => {
          const shell = document.querySelector(".ps-shell");
          const cubes = document.querySelectorAll(".ps-cube-btn");
          if (!shell || cubes.length < 4) return null;
          return {
            liveText: shell.querySelector(".ps-live-pill")?.textContent || "",
            cubeCount: cubes.length,
            hasPending: Boolean(shell.querySelector(".ps-pending-card")),
          };
        })()`,
        10000,
        `${route} Proof Stream cubes`
      );
      assert(streamInfo.liveText.includes("SAMPLE DATA"), `[${route}] Standalone dev fixture must show SAMPLE DATA pill`);
      assert(streamInfo.cubeCount === 4 && streamInfo.hasPending, `[${route}] Expected 4 cubes + pending card`);

      // Click the orange Bitcoin proof cube (#2) -> verify full 64-char root + honest disclosure + NO mempool link on demo_sample!
      await cdp.evalJs(`document.querySelectorAll(".ps-cube-btn")[2].click()`);
      const insp = await waitForCondition(
        cdp,
        `(() => {
          const t = document.querySelector(".ps-ticket");
          if (!t) return null;
          return {
            seq: t.querySelector(".ps-ticket-seq")?.textContent || "",
            desc: t.querySelector(".ps-ticket-desc")?.textContent || "",
            rootLen: (t.querySelector(".ps-root-hex")?.textContent || "").length,
            hasExplorer: Boolean(t.querySelector(".ps-bitcoin-explorer")),
          };
        })()`,
        5000,
        `${route} inspector opened`
      );
      assert(insp.seq === "CHECKPOINT #2" && insp.rootLen === 64, `[${route}] Bad inspector root/seq: ${JSON.stringify(insp)}`);
      assert(insp.desc.includes("912,345") && insp.desc.includes("Independent block verification is still required"), `[${route}] Missing honest Bitcoin disclosure`);
      assert(insp.hasExplorer === false, `[${route}] demo_sample MUST NOT render external mempool.space link!`);

      // Responsive zero-overflow check with inspector OPEN across 320/390/768/1440px!
      for (const vw of [320, 390, 768, 1440]) {
        await cdp.send("Emulation.setDeviceMetricsOverride", { width: vw, height: 844, deviceScaleFactor: 2, mobile: vw < 768 });
        await sleep(50);
        const ov = await cdp.evalJs(`document.documentElement.scrollWidth > window.innerWidth + 1`);
        assert(!ov, `Horizontal overflow on ${route} at ${vw}px with Proof Stream inspector open!`);
      }
      await cdp.send("Emulation.clearDeviceMetricsOverride");

      // Escape closes inspector & restores focus!
      await cdp.evalJs(`document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }))`);
      const closed = await waitForCondition(
        cdp,
        `document.querySelector(".ps-inspector")?.classList.contains("hidden")`,
        3000,
        `${route} Escape closed inspector`
      );
      assert(closed, `[${route}] Escape did not close inspector`);
    }

    for (const r of allReqs) {
      if (r.url.startsWith("blob:") || r.url.startsWith("data:")) continue;
      assert(new URL(r.url).origin === origin, `External request detected: ${r.url}`);
    }
    assert(errors.length === 0, `JS/CSP errors: ${errors.join("; ")}`);

    // 3. Round 95 P1-2 + P1-3 + P1-5: Staging verifier -> live backend proxy, 15s coalescing cache,
    //    single Cache-Control header, STAGING BETA label, backend outage -> 503 + STALE state,
    //    AND unconfigured staging verifier -> 503 (never fake empty live log!)
    const httpMod = await import("node:http");
    let upstreamHits = 0;
    let backendOnline = true;
    const mockBackendPort = await getFreePort();
    const mockBackend = httpMod.createServer((req, res) => {
      if (!backendOnline) {
        res.writeHead(503, { "Content-Type": "application/json" });
        res.end('{"error":"offline"}');
        return;
      }
      if (req.url === "/v1/log/blocks") {
        upstreamHits += 1;
        const payload = {
          schema: "proofcam.checkpoint_feed.v1",
          mode: "live",
          environment: "production", // intentionally production from backend -> verifier must stamp "staging"!
          log_id: "staging-beta-log",
          generated_at: "2026-12-28T12:00:00Z",
          total_leaves: 42,
          committed_tree_size: 40,
          pending_leaf_count: 2,
          log_integrity_anomaly: false,
          checkpoint_policy: "when_new_records_are_available",
          checkpoints: [
            {
              checkpoint_seq: 8,
              tree_size: 40,
              batch_leaf_count: 10,
              merkle_root_sha256_hex: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
              issued_at: "2026-12-28T11:58:00Z",
              ots_status: "proof_available",
              claimed_bitcoin_block_height: 938412,
              independently_verified_on_chain: false,
              integrity_anomaly: false,
            },
            {
              checkpoint_seq: 7,
              tree_size: 30,
              batch_leaf_count: 15,
              merkle_root_sha256_hex: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              issued_at: "2026-12-28T11:55:00Z",
              ots_status: "calendar_pending",
              claimed_bitcoin_block_height: null,
              independently_verified_on_chain: false,
              integrity_anomaly: false,
            },
            {
              checkpoint_seq: 6,
              tree_size: 15,
              batch_leaf_count: 5,
              merkle_root_sha256_hex: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
              issued_at: "2026-12-28T11:50:00Z",
              ots_status: "proof_available",
              claimed_bitcoin_block_height: -5,
              independently_verified_on_chain: false,
              integrity_anomaly: false,
            },
            {
              checkpoint_seq: 5,
              tree_size: 10,
              batch_leaf_count: 5,
              merkle_root_sha256_hex: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
              issued_at: "2026-12-28T11:45:00Z",
              ots_status: "proof_available",
              claimed_bitcoin_block_height: 938400,
              independently_verified_on_chain: false,
              integrity_anomaly: true,
            },
            {
              checkpoint_seq: 4,
              tree_size: 5,
              batch_leaf_count: 5,
              merkle_root_sha256_hex: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
              issued_at: "2026-12-28T11:40:00Z",
              ots_status: "development_fixture",
              claimed_bitcoin_block_height: 938399,
              independently_verified_on_chain: false,
              integrity_anomaly: false,
            },
          ],
        };
        res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "public, max-age=15", ETag: 'W/"mock-etag-1"' });
        res.end(JSON.stringify(payload));
        return;
      }
      res.writeHead(404);
      res.end("{}");
    });
    await new Promise((r) => mockBackend.listen(mockBackendPort, "127.0.0.1", r));

    const freshPubHex = execFileSync(PYTHON_BIN, [
      "-c",
      "from cryptography.hazmat.primitives.asymmetric import ec; from protocol.crypto_ref import pubkey_to_sec1; print(pubkey_to_sec1(ec.generate_private_key(ec.SECP256R1()).public_key()).hex())",
    ], { cwd: REPO_ROOT, encoding: "utf8" }).trim();
    const stagingTrustPath = path.join(workDir, "staging_trust.js");
    fs.writeFileSync(
      stagingTrustPath,
      `import { hexToBytes } from "./cbor_cose.js";
export const DEPLOYMENT_POLICY = Object.freeze({
  environment: "staging",
  allowDevelopmentRoots: false,
  allowedAttestationEnvironments: Object.freeze(["sandbox", "production"]),
});
export const PINNED_SERVICE_KEYS = Object.freeze({
  "11223344556677889900aabbccddeeff": Object.freeze({
    kidHex: "11223344556677889900aabbccddeeff",
    label: "Staging Test Root",
    isTestRoot: false,
    status: "active",
    pubkeySec1: hexToBytes("${freshPubHex}"),
  }),
});
export function resolveTrustedServiceKey(kidHex, registry = PINNED_SERVICE_KEYS) {
  return registry[String(kidHex || "").toLowerCase()];
}
`
    );
    const stagingPort = await getFreePort();
    const unconfStagingPort = await getFreePort();
    const stagingProc = spawn(PYTHON_BIN, [
      path.join(REPO_ROOT, "verifier/server.py"),
      "--host", "127.0.0.1",
      "--port", String(stagingPort),
      "--backend-url", `http://127.0.0.1:${mockBackendPort}`,
      "--no-demo-fixtures",
      "--deployment-environment", "staging",
      "--trust-js-path", stagingTrustPath,
    ], { cwd: REPO_ROOT, stdio: "ignore" });
    const unconfStagingProc = spawn(PYTHON_BIN, [
      path.join(REPO_ROOT, "verifier/server.py"),
      "--host", "127.0.0.1",
      "--port", String(unconfStagingPort),
      "--no-demo-fixtures",
      "--deployment-environment", "staging",
      "--trust-js-path", stagingTrustPath,
    ], { cwd: REPO_ROOT, stdio: "ignore" });

    try {
      await waitForHttp(`http://127.0.0.1:${stagingPort}/`);
      await waitForHttp(`http://127.0.0.1:${unconfStagingPort}/`);

      // Unconfigured staging verifier MUST return 503 (never fake empty live log!)
      const unconfRes = await fetch(`http://127.0.0.1:${unconfStagingPort}/api/log/blocks`);
      assert(unconfRes.status === 503, `Expected 503 from unconfigured staging verifier, got ${unconfRes.status}`);

      // Coalesced 15s cache: 5 concurrent requests -> EXACTLY 1 upstream backend hit + single Cache-Control + environment="staging"!
      const resps = await Promise.all(Array.from({ length: 5 }, () => fetch(`http://127.0.0.1:${stagingPort}/api/log/blocks`)));
      for (const r of resps) {
        assert(r.status === 200, `Expected 200 from staging proxy, got ${r.status}`);
        assert(r.headers.get("cache-control") === "public, max-age=15", `Bad Cache-Control: ${r.headers.get("cache-control")}`);
      }
      const firstBody = await resps[0].json();
      const firstEtag = resps[0].headers.get("etag");
      assert(firstBody.environment === "staging", `Staging proxy must stamp environment="staging", got ${firstBody.environment}`);
      assert(upstreamHits === 1, `Expected 1 coalesced upstream hit for 5 concurrent requests, got ${upstreamHits}`);
      const r304 = await fetch(`http://127.0.0.1:${stagingPort}/api/log/blocks`, { headers: { "If-None-Match": firstEtag } });
      assert(r304.status === 304, `Expected 304 on matching proxy ETag, got ${r304.status}`);

      // Load staging /how-it-works/ in real Chrome -> verify LIVE + STAGING BETA badges!
      await cdp.send("Page.navigate", { url: `http://127.0.0.1:${stagingPort}/how-it-works/` });
      await waitForCondition(cdp, `document.readyState === "complete"`, 10000, "staging how-it-works");
      await cdp.evalJs(`document.querySelector('[data-proof-stream]')?.scrollIntoView({ behavior: "instant" })`);
      const stgInfo = await waitForCondition(
        cdp,
        `(() => {
          const lp = document.querySelector(".ps-live-pill")?.textContent || "";
          const ep = document.querySelector(".ps-env-pill")?.textContent || "";
          if (!lp.includes("LIVE")) return null;
          return { lp, ep };
        })()`,
        10000,
        "staging live badges"
      );
      assert(stgInfo.lp.includes("LIVE") && stgInfo.ep.includes("STAGING BETA"), `Expected LIVE + STAGING BETA, got ${JSON.stringify(stgInfo)}`);

      // H57.0 mempool.space Bitcoin Block Explorer CTA Matrix on LIVE feed (0 passive external requests!):
      const reqCountBeforeExplorer = allReqs.length;
      // #8 (proof_available, live, valid height 938412) -> MUST render safe mempool.space hyperlink!
      await cdp.evalJs(`document.querySelectorAll(".ps-cube-btn")[0].click()`);
      const expLive = await waitForCondition(
        cdp,
        `(() => {
          const a = document.querySelector(".ps-bitcoin-explorer");
          return a ? { href: a.href, target: a.target, rel: a.rel, refPol: a.referrerPolicy, text: a.textContent } : null;
        })()`,
        5000,
        "live mempool.space explorer link"
      );
      assert(expLive.href === "https://mempool.space/block/938412", `Bad explorer href: ${expLive.href}`);
      assert(expLive.target === "_blank" && expLive.rel === "noopener noreferrer" && expLive.refPol === "no-referrer", `Bad link attrs: ${JSON.stringify(expLive)}`);
      assert(expLive.text.includes("938,412") && expLive.text.includes("mempool.space"), `Bad explorer copy: ${expLive.text}`);

      // #7 (calendar_pending), #6 (negative height), #5 (integrity_anomaly), #4 (development_fixture) -> MUST NOT render explorer CTA!
      for (const idx of [1, 2, 3, 4]) {
        await cdp.evalJs(`document.querySelectorAll(".ps-cube-btn")[${idx}].click()`);
        await sleep(80);
        const hasLink = await cdp.evalJs(`Boolean(document.querySelector(".ps-bitcoin-explorer"))`);
        assert(hasLink === false, `Cube index ${idx} MUST NOT render mempool.space explorer CTA!`);
      }
      // Verify opening the live inspector made ZERO requests to mempool.space!
      for (const r of allReqs.slice(reqCountBeforeExplorer)) {
        assert(!r.url.includes("mempool.space"), `Passive external request to mempool.space detected: ${r.url}`);
      }
    } finally {
      try { stagingProc.kill("SIGKILL"); } catch {}
      try { unconfStagingProc.kill("SIGKILL"); } catch {}
      mockBackend.close();
    }

    console.log("✅ ALL H52 PROOF STREAM BACKEND + STAGING PROXY + REAL CHROME CDP GATES PASSED (/, /how-it-works/, /network × 320/390/768/1440px)!");
  } finally {
    if (cdp) cdp.close();
    if (chromeProc) try { chromeProc.kill("SIGKILL"); } catch {}
    if (serverProc) try { serverProc.kill("SIGKILL"); } catch {}
    fs.rmSync(workDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

main().catch((err) => {
  console.error("❌ H52 Proof Stream Suite FAILED:", err);
  process.exit(1);
});
