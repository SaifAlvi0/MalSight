# ===========================================================================
# MalSight :: Agentic Malware Analysis Architecture
#
# Build:  python tools_fetch.py        (downloads + verifies the native tools)
#         docker compose build
# Run:    docker compose up
#
# Security notes for this image
# -----------------------------
# * Runs as a non-root user. Nothing in the analysis path needs root, and a
#   parser processing hostile input is exactly where you want least privilege.
# * The quarantine volume is mounted outside the application directory, so it
#   can never be reached through the web static mount.
# * Native analysis tools are official release builds pinned by version and
#   SHA-256. The archives are fetched on the host by tools_fetch.py (resumable,
#   so a slow link does not restart a 500 MB download) and re-verified here.
# * Real samples should be analysed in this container rather than on a
#   Windows host: inside the Linux VM a PE file cannot be launched by a stray
#   double-click, and host antivirus cannot quarantine it mid-analysis.
# ===========================================================================

ARG PY_IMAGE=python:3.12-slim-trixie

# ---------------------------------------------------------------------------
# Stage 1: wheels that need a compiler. Kept out of the runtime image.
# ---------------------------------------------------------------------------
FROM ${PY_IMAGE} AS wheels
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential cmake \
 && rm -rf /var/lib/apt/lists/*
RUN pip wheel --no-cache-dir --wheel-dir /wheels py-tlsh==5.0.0

# ---------------------------------------------------------------------------
# Stage 2: verify and unpack the native tools.
# ---------------------------------------------------------------------------
FROM ${PY_IMAGE} AS tools
RUN apt-get update \
 && apt-get install -y --no-install-recommends unzip xz-utils \
 && rm -rf /var/lib/apt/lists/*
COPY .toolcache/ /toolcache/
COPY tools.sha256 /toolcache/tools.sha256
# capa, FLOSS and DIE are required. Ghidra is optional: without its archive the
# image still builds and the Ghidra stage uses MalSight's opcode-scan fallback.
RUN cd /toolcache && sha256sum -c --ignore-missing tools.sha256 \
 && mkdir -p /opt/tools/bin /opt/ghidra \
 && unzip -q capa-v9.4.0-linux.zip -d /opt/tools/bin \
 && unzip -q floss-v3.1.1-linux.zip -d /opt/tools/bin \
 && chmod 0755 /opt/tools/bin/capa /opt/tools/bin/floss \
 && tar -xJf upx-5.0.2-amd64_linux.tar.xz -C /tmp \
 && install -m 0755 /tmp/upx-5.0.2-amd64_linux/upx /opt/tools/bin/upx \
 && if [ -f ghidra_12.1.4_PUBLIC_20260921.zip ]; then \
      unzip -q ghidra_12.1.4_PUBLIC_20260921.zip -d /opt/ghidra-unpack \
      && rm -rf /opt/ghidra && mv /opt/ghidra-unpack/ghidra_12.1.4_PUBLIC /opt/ghidra \
      && rm -rf /opt/ghidra/docs /opt/ghidra/Extensions/Eclipse; \
    else echo "Ghidra archive absent - building without Ghidra"; fi

# ---------------------------------------------------------------------------
# Stage 3: runtime.
# ---------------------------------------------------------------------------
FROM ${PY_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    MALSIGHT_DATA_DIR=/data \
    MALSIGHT_HOST=0.0.0.0 \
    MALSIGHT_PORT=8000 \
    JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 \
    GHIDRA_INSTALL_DIR=/opt/ghidra \
    MALSIGHT_GHIDRA_HEADLESS=/opt/ghidra/support/analyzeHeadless \
    PATH=/opt/tools/bin:$PATH

# libmagic1  - file-type identification
# openjdk-21 - Ghidra 12 requires a full JDK 21 (it compiles its scripts)
# die .deb   - Detect It Easy console engine (diec) and its signature database
COPY .toolcache/die_3.21_Debian_13_amd64.deb /tmp/die.deb
COPY tools.sha256 /tmp/tools.sha256
RUN cd /tmp && grep die_3.21_Debian_13_amd64.deb tools.sha256 \
      | sed 's/die_3.21_Debian_13_amd64.deb/die.deb/' | sha256sum -c - \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      libmagic1 curl openjdk-21-jdk-headless /tmp/die.deb \
 && rm -rf /var/lib/apt/lists/* /tmp/die.deb /tmp/tools.sha256

COPY --from=tools /opt/tools /opt/tools
COPY --from=tools /opt/ghidra /opt/ghidra
COPY --from=wheels /wheels /wheels

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt \
 && pip install --no-index --find-links=/wheels py-tlsh \
 && rm -rf /wheels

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

# Smoke-test every native tool at build time, so a broken install fails the
# build instead of silently degrading analyses to the fallback parsers.
RUN capa --version && floss --version && diec --version && upx --version | head -1 \
 && python -c "import tlsh, ppdeep; print('tlsh', tlsh.hash(bytes(range(256))*4)[:12], 'ppdeep ok')" \
 && java -version \
 && if [ -x /opt/ghidra/support/analyzeHeadless ]; then echo "ghidra present"; \
    else echo "ghidra absent (fallback in use)"; fi

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
  CMD curl -fsS http://localhost:8000/api/health || exit 1

CMD ["python", "main.py", "serve"]
