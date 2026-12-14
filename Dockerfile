FROM python:3.11-slim-bookworm@sha256:ef56ae98435cc40d8a27020b0b32a9941515acd5840f0fba34858bb34dd362d1

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /app

COPY pyproject.toml README.md ./
COPY requirements/runtime.txt requirements/runtime.txt
COPY src/ src/
RUN python -m pip install --no-cache-dir --constraint requirements/runtime.txt . \
    && groupadd --gid 10001 cybersoc \
    && useradd --uid 10001 --gid 10001 --create-home cybersoc

COPY configs/ configs/
USER cybersoc:cybersoc

CMD ["python", "-c", "from cybersoc.data.schemas import DatasetManifest, EvaluationRecord, KnowledgeRecord"]
