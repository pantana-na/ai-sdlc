# Air-Gapped gVisor BYOC Security Sandbox (`sandboxes/security-sandbox/Dockerfile`)
# Dedicated isolated execution environment for CodeMender CLI (`cm find / verify / fix`).
# Hardened: non-root appuser (UID 1000), read-only runner.py, zero ambient cloud credentials.
FROM python:3.12-slim-bookworm AS base

RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates unzip \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 1000 --create-home --shell /bin/bash appuser \
    && mkdir -p /workspace /opt/sandbox && chown -R appuser:appuser /workspace

# CodeMender CLI (`cm`) binary must be staged and SHA-256 verified by Cloud Build before COPY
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
