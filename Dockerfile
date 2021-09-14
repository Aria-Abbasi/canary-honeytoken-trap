FROM python:3.12.4-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv/canary

RUN groupadd --system canary && useradd --system --gid canary --home /srv/canary canary

COPY pyproject.toml README.md LICENSE ./
COPY canary ./canary
COPY server ./server

RUN pip install ".[postgres]"

RUN mkdir -p /srv/canary/data && chown -R canary:canary /srv/canary

USER canary

ENV CANARY_DATABASE_URL=sqlite:////srv/canary/data/canary.db \
    CANARY_BIND_HOST=0.0.0.0 \
    CANARY_BIND_PORT=8080

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import json,urllib.request; body=json.load(urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)); raise SystemExit(0 if body['status']=='ok' else 1)"

CMD ["uvicorn", "server.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080"]
