FROM python:3.12-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TZ=Asia/Shanghai
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --only-binary=:all: -r requirements.txt \
    && python -c "from zoneinfo import ZoneInfo; import cryptography, pypdf, pysilk; ZoneInfo('Asia/Shanghai')"

COPY server/ ./server/
COPY bridge/ ./bridge/
COPY connectors/ ./connectors/
COPY web/ ./web/
COPY ops/cloud_entry.py ./ops/cloud_entry.py
RUN chmod -R a=rX /app

USER 10001:10001
CMD ["python", "-m", "ops.cloud_entry", "serve"]
