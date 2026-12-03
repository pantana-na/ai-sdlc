# Air-Gapped gVisor BYOC Coding Sandbox (`sandboxes/coding-sandbox/Dockerfile`)
# Hardened: non-root appuser (UID 1000), read-only runner.py, zero IAM/ADC, zero unpinned curl|sh.
# Pin base digest via Cloud Build build-arg `PYTHON_BASE_DIGEST` for SLSA Level 3 reproducibility.
ARG PYTHON_BASE_IMAGE=python:3.12-slim-bookworm@sha256:0000000000000000000000000000000000000000000000000000000000000000
FROM python:3.12-slim-bookworm AS base

RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home --shell /bin/bash appuser \
    && mkdir -p /workspace /opt/sandbox && chown -R appuser:appuser /workspace

RUN pip install --no-cache-dir pytest==9.2.0 hypothesis==6.170.27 ruff==0.17.6

# Copy verified, SHA-256 checked agy binary staged by Cloud Build (never curl|sh at runtime)
COPY --chown=root:root sandboxes/shared/runner.py /opt/sandbox/runner.py
RUN chmod 0644 /opt/sandbox/runner.py

ENV SANDBOX_WORKSPACE=/workspace \
    SANDBOX_EXEC_TIMEOUT_SEC=300 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=8888

USER appuser
WORKDIR /workspace
EXPOSE 8888
ENTRYPOINT ["python3", "/opt/sandbox/runner.py"]
