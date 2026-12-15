# Hardened Non-Root Cloud Run Container (`services/hitl_policy_gate/Dockerfile`)
FROM python:3.12-slim-bookworm AS base

RUN useradd --uid 10001 --create-home --shell /sbin/nologin appuser
WORKDIR /app

COPY services/ ./services/

RUN pip install --no-cache-dir \
    fastapi==0.165.0 \
    uvicorn==0.55.0 \
    pydantic==2.14.4 \
    cryptography==51.0.0 \
    "PyJWT>=2.10.0" \
    google-cloud-spanner \
    google-auth \
    requests \
    && chown -R appuser:appuser /app

USER appuser
ENV PORT=8080 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8080
CMD ["uvicorn", "services.hitl_policy_gate.app:app", "--host", "0.0.0.0", "--port", "8080"]
