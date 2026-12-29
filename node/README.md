# ProofCam Node — Help Keep ProofCam Independent

Run a lightweight local **ProofCam Node** in under 60 seconds — no blockchain sync, no cryptocurrency, no port forwarding, and **zero photographs or videos ever stored**.

## Choose Your Role

| Role | What it does | Privacy characteristics |
|---|---|---|
| **Witness** *(Recommended default)* | Independently audits signed checkpoints and RFC 6962 append-only history, co-signs verified heads, and detects split-view attacks with peer witnesses. | Stores **zero photos**, **zero videos**, and **zero creator handles** — only signed checkpoints and anonymous 32-byte receipt commitments (~32 MB per 1M records). |
| **Blind Availability Mirror** *(Opt-in)* | Preserves explicitly authorized signed verification bundles so local verifiers can still check historical records even if the primary server goes offline. | Stores **zero photos or videos** and stays cryptographically blind to encrypted evidence payloads (requires secret `S`), but caches signed creator attribution metadata for mirrored records. |

> **Availability boundary:** ProofCam mirrors preserve access to previously cached verification records. Live device revocation information and uncached records may be unavailable during an operator outage, and new capture registrations still depend on an authorized operator.

---

## 60-Second Quickstart

```bash
# Interactive setup (defaults to Witness, loopback-only http://127.0.0.1:7440)
./node/quickstart.sh

# Non-interactive Witness + Mirror with unified Observatory dashboard
./node/quickstart.sh --mode both --env staging --yes
```

Open **`http://127.0.0.1:7440`** in your browser to view the **ProofCam Observatory** dashboard.

---

## Isolated Docker Deployment

The Docker setup runs as a non-root user with a read-only root filesystem, all Linux capabilities dropped, zero public listening ports, and separate persistent data volumes:

```bash
# Witness only (recommended default, loopback 127.0.0.1:7440)
docker compose -f node/docker-compose.yml up -d --build

# Opt-in Witness + Blind Mirror (loopback 127.0.0.1:7440 + 127.0.0.1:7445)
PROOFCAM_INTERNAL_MIRROR_URL=http://mirror:7445 \
PROOFCAM_DISPLAY_MIRROR_URL=http://127.0.0.1:7445 \
  docker compose -f node/docker-compose.yml --profile mirror up -d --build
```

## Versioned Trust Manifests (`node/trust/`)

- `node/trust/staging.json` pins ProofCam Staging's public transparency log root key.
- `node/trust/production.json` intentionally fails **closed** until ProofCam Production Root Key #1 is formally provisioned.
- Existing witness signing keys (`witness_key.pem`) and verified SQLite history are preserved across restarts and upgrades.

## Run Node Acceptance Tests

```bash
.venv/bin/python node/test_witness_node.py
.venv/bin/python node/test_mirror_node.py
.venv/bin/python node/test_node_e2e.py
```
