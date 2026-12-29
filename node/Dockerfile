# ProofCam Lightweight Node (Witness & Blind Availability Mirror)
# Security defaults: non-root user, explicit minimal runtime allowlist, read-only rootfs compatible,
# zero media stored, zero test fixtures, zero telemetry.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp

RUN groupadd --gid 10001 proofcam \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin proofcam \
    && pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir "cryptography>=43.0.0,<47.0.0" "cbor2>=5.6.0,<6.0.0" \
    && mkdir -p /app/protocol /app/backend /app/node/trust /data \
    && chown -R 10001:10001 /data

WORKDIR /app

# Explicit minimal runtime allowlist (no test fixtures, no backend secrets, no media)
COPY protocol/crypto_ref.py /app/protocol/
COPY backend/merkle_ots.py /app/backend/
COPY node/proofcam_node.py \
     node/proofcam_mirror.py \
     node/trust_manifest.py \
     node/dashboard.html \
     node/dashboard.css \
     node/dashboard.js /app/node/
COPY node/trust/staging.json node/trust/production.json /app/node/trust/

RUN chown -R root:root /app && chmod -R a-w /app

USER 10001:10001
VOLUME ["/data"]

EXPOSE 7440 7445

ENTRYPOINT ["python", "-m", "node.proofcam_node"]
CMD ["--env", "staging", "--host", "0.0.0.0", "--port", "7440", "--data-dir", "/data"]
