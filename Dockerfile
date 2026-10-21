# ===========================================================================
# MalSight :: Agentic Malware Analysis Architecture
#
# Build:  docker build -t malsight:1.0 .
# Run:    docker compose up
#
# Security notes for this image
# -----------------------------
# * Runs as a non-root user. Nothing in the analysis path needs root, and a
#   parser processing hostile input is exactly where you want least privilege.
# * The quarantine volume is mounted outside the application directory, so it
#   can never be reached through the web static mount.
# * No native analysis tools are installed. They are optional; MalSight's
#   internal parsers cover the same ground and the image stays small and
#   auditable. Mount them in and set MALSIGHT_*_PATH if you want them.
# ===========================================================================
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    MALSIGHT_DATA_DIR=/data \
    MALSIGHT_HOST=0.0.0.0 \
    MALSIGHT_PORT=8000

# libmagic1 is the only system package worth having: it improves file-type
# identification when python-magic is installed. Everything else is wheels.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libmagic1 curl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY malsight/ ./malsight/
COPY tests/ ./tests/
COPY rules/ ./rules/
COPY main.py .

# Non-root. /data is a volume, so it is chowned at runtime by the entrypoint
# rather than baked into a layer.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin malsight \
 && mkdir -p /data \
 && chown -R malsight:malsight /app /data

USER malsight

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
  CMD curl -fsS http://localhost:8000/api/health || exit 1

CMD ["python", "main.py", "serve"]
