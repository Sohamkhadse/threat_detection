# AI Agent Hunter — Production Backend Image
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
      curl ca-certificates git tar unzip nodejs npm \
    && rm -rf /var/lib/apt/lists/*

ARG GITLEAKS_VERSION=8.30.1
RUN curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks && chmod +x /usr/local/bin/gitleaks || true

ARG OSV_VERSION=2.8.0
RUN curl -sSL -o /usr/local/bin/osv-scanner \
      "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_linux_amd64" \
    && chmod +x /usr/local/bin/osv-scanner || true

ARG TRIVY_VERSION=0.77.0
RUN curl -sSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
    | tar -xz -C /usr/local/bin trivy && chmod +x /usr/local/bin/trivy || true

WORKDIR /app

COPY requirements.txt .
RUN pip install --upgrade pip \
    && pip install -r requirements.txt \
    && pip install semgrep

COPY app ./app

RUN useradd -m -u 10001 hunter \
    && mkdir -p /app/uploads /app/reports_cache \
    && chown -R hunter:hunter /app
USER hunter

EXPOSE 8000

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]

