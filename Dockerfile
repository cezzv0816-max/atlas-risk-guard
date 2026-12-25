FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ATLAS_HOST=127.0.0.1 \
    ATLAS_PORT=8899 \
    ATLAS_GATE_MODE=enforce \
    ATLAS_DATA_DIR=/app/data

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY atlas_risk_guard/ ./atlas_risk_guard/

# Install package & CLI entrypoints (atlas-gate-server, atlas-entry-pause, atlas-account-reset, etc.) with zero external deps
RUN pip install --no-cache-dir --no-deps . \
    && mkdir -p /app/data \
    && useradd --create-home --uid 10001 atlas \
    && chown -R atlas:atlas /app

USER atlas

EXPOSE 8899

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8899/health', timeout=2)" || exit 1

CMD ["atlas-gate-server"]
