# syntax=docker/dockerfile:1

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

COPY pyproject.toml README.md ./
COPY src/ ./src/

RUN pip install --no-cache-dir . \
    && find /opt/venv -type d -name "__pycache__" -exec rm -rf {} + \
    && find /opt/venv -type f -name "*.pyc" -delete

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}" \
    HOME="/tmp" \
    DB_PATH="/app/data/vendor_ledger.db" \
    AUDIT_LOG_DIR="/app/audit_logs" \
    DECISION_LEDGER_RETENTION_DAYS="2555" \
    PORT="8080"

RUN groupadd --gid 10001 sentinel \
    && useradd --uid 10001 --gid 10001 --shell /usr/sbin/nologin --no-create-home sentinel

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY config/ ./config/
COPY prompts/ ./prompts/
COPY skills/ ./skills/

RUN mkdir -p /app/data /app/audit_logs \
    && chown -R 10001:10001 /app

USER 10001:10001

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request, sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/v1/health', timeout=3).status == 200 else 1)"]

CMD ["sh", "-c", "vendor-risk-auditor check-env && exec uvicorn vendor_risk_auditor.mcp.server_sse:create_app --factory --host 0.0.0.0 --port ${PORT:-8080}"]
