# ============================================================
# Sentinel-Recon — Dockerfile
# Stage 1 : Build Katana from source (Go)
# Stage 2 : Python slim runtime + all dependencies
# ============================================================

# ── Stage 1: Build Katana ────────────────────────────────────
FROM golang:1.21-alpine AS katana-builder

RUN apk add --no-cache git gcc musl-dev

# Pin Katana to v1.1.0 — compiles cleanly on Go 1.21
RUN go install github.com/projectdiscovery/katana/cmd/katana@v1.1.0


# ── Stage 2: Python Runtime ──────────────────────────────────
# Python 3.11 — required for dnspython 2.8.0+
FROM python:3.11-slim

# System dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    whois \
    git \
    openssl \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy Katana binary from build stage
COPY --from=katana-builder /go/bin/katana /usr/local/bin/katana
RUN chmod +x /usr/local/bin/katana

# Working directory
WORKDIR /app

# Install Python deps first — cached layer
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Create output directories
RUN mkdir -p Results reports

ENTRYPOINT ["python", "main.py"]
CMD ["--help"]
