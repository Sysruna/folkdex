FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml LICENSE NOTICE README.md llms.txt /app/
COPY folkdex /app/folkdex
COPY manifest /app/manifest
COPY schemas /app/schemas

RUN useradd -m -u 10001 folkdex && mkdir -p /data && chown -R folkdex:folkdex /data /app
USER folkdex

ENV FOLKDEX_HOST=0.0.0.0 \
    FOLKDEX_PORT=8807 \
    FOLKDEX_DB_PATH=/data/folkdex.sqlite3 \
    PYTHONUNBUFFERED=1

EXPOSE 8807
CMD ["python3", "-m", "folkdex.cli", "serve", "--host", "0.0.0.0", "--port", "8807", "--db", "/data/folkdex.sqlite3"]
