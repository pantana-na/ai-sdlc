# Hardened Non-Root ADK 2.0 Agent Runtime Container (`ai-sdlc/Dockerfile`)
# Compatible with `agents-cli deploy --deployment-target agent_runtime` & Cloud Run BYOC
FROM python:3.12-slim-bookworm AS base

RUN useradd --uid 10001 --create-home --shell /sbin/nologin appuser
WORKDIR /app

COPY pyproject.toml ./
COPY agents/ ./agents/
COPY services/ ./services/

RUN pip install --no-cache-dir \
    fastapi==0.165.0 \
    uvicorn==0.55.0 \
    pydantic==2.14.4 \
    pyyaml==6.0.4 \
    httpx==0.29.0 \
    google-adk \
    google-genai \
    google-cloud-spanner \
    google-auth \
    requests \
    && chown -R appuser:appuser /app

USER appuser
ENV PORT=8080 PYTHONDONTWRITEBYTECODE=1 GOOGLE_GENAI_USE_VERTEXAI=TRUE
EXPOSE 8080
CMD ["sh", "-c", "uvicorn agents.main:app --host 0.0.0.0 --port ${PORT:-8080}"]
