FROM python:3.12-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TZ=Asia/Shanghai
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg curl jq \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --only-binary=:all: -r requirements.txt \
    && python -c "from zoneinfo import ZoneInfo; import cryptography, pypdf, pysilk; ZoneInfo('Asia/Shanghai')"

COPY server/ ./server/
COPY bridge/ ./bridge/
COPY connectors/ ./connectors/
COPY web/ ./web/
COPY ops/__init__.py ops/cloud_entry.py ops/qr_render.py ops/cloud_backup.py ops/moa_runner.py ops/agy_cli_adapter.py ops/runner_credentials.py ops/feature_diag.py ops/feature_github.py ops/feature_guard.py ops/pa_diag_wrapper.py ops/billing_health.sh ./ops/
RUN chmod +x /app/ops/billing_health.sh && chmod -R a=rX /app
# Docker copies this mode to the receipt volume on first use. The connector
# creates its private journal directory inside it using its runtime UID.
RUN install -d -m 1777 /data/receipts

USER 10001:10001
CMD ["python", "-m", "ops.cloud_entry", "serve"]
