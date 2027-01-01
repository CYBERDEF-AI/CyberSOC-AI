FROM node:22.22.2-bookworm-slim@sha256:9f6d5975c7dca860947d3915877f85607946403fc55349f39b4bc3688448bb6e AS dashboard
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1 AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app

ARG APP_UID=10001
ARG APP_GID=10001
RUN groupadd --gid "${APP_GID}" cybersoc \
    && useradd --uid "${APP_UID}" --gid "${APP_GID}" --create-home cybersoc
COPY pyproject.toml README.md ./
COPY requirements/ requirements/
COPY src/ src/

FROM base AS data
RUN python -m pip install --no-cache-dir --constraint requirements/runtime.txt .
COPY configs/ configs/
USER cybersoc:cybersoc

CMD ["python", "-c", "from cybersoc.data.schemas import DatasetManifest, EvaluationRecord, KnowledgeRecord"]

FROM base AS portal
RUN python -m pip install --no-cache-dir --constraint requirements/dev.txt '.[api]' \
    && install -d -o cybersoc -g cybersoc artifacts/controls
USER cybersoc:cybersoc

CMD ["python", "-m", "cybersoc.portal"]

FROM base AS app
RUN python -m pip install --no-cache-dir --constraint requirements/dev.txt '.[api,agents,graph,embedding]' \
    && python -m pip check \
    && install -d -m 0700 -o cybersoc -g cybersoc artifacts/agents artifacts/graph \
    && install -d -o cybersoc -g cybersoc artifacts/controls
COPY configs/ configs/
COPY scripts/agents/cases/brute-force.json scripts/agents/cases/hidden-order.json \
    scripts/agents/cases/infected-computer.json scripts/agents/cases/stolen-account.json \
    scripts/agents/cases/
COPY --from=dashboard /build/dist/ frontend/dist/
USER cybersoc:cybersoc

CMD ["python", "-m", "cybersoc.api.deployment"]
