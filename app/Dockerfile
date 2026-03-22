# =============================================================================
# Multi-stage hardened Dockerfile
# Trivy scan target: produces zero CRITICAL CVEs in the runtime image
#
# Security practices demonstrated:
#   - Multi-stage build: build deps are not in the final image
#   - Pinned base image digest (use sha256 in production)
#   - Non-root user (UID 1001)
#   - Read-only filesystem compatible (no writes to / at runtime)
#   - No secrets or credentials in image layers
#   - Minimal attack surface: only production dependencies copied
# =============================================================================

# Stage 1: Builder — install dependencies into a virtual environment
FROM python:3.12-slim AS builder

WORKDIR /build

# Install only what is needed to build Python packages
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip --no-cache-dir \
    && /opt/venv/bin/pip install -r requirements.txt --no-cache-dir

# Stage 2: Runtime — minimal image, no build tools
FROM python:3.12-slim AS runtime

# Create a non-root user and group
RUN groupadd --gid 1001 appgroup \
    && useradd --uid 1001 --gid appgroup --shell /bin/sh --no-create-home appuser

WORKDIR /app

# Copy only the virtual environment and application code
COPY --from=builder /opt/venv /opt/venv
COPY main.py .

# Ensure the venv is on PATH
ENV PATH="/opt/venv/bin:$PATH"
ENV APP_VERSION="1.0.0"
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Drop all privileges
USER appuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8080/health')"

# Use gunicorn for production-grade serving
CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", "--timeout", "30", "main:app"]
