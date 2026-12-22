# Evaluation-only Amazon Linux 2023 runtime candidate.
# This file is intentionally separate from the production Dockerfile.
# BASE_IMAGE must be an immutable, reviewed multi-architecture digest.
ARG BASE_IMAGE
FROM ${BASE_IMAGE} AS dependency-builder

WORKDIR /build
RUN dnf -y upgrade \
    && dnf -y install python3.11 python3.11-pip \
    && dnf clean all \
    && rm -rf /var/cache/dnf
COPY requirements.lock .
RUN python3.11 -m pip install --no-cache-dir --require-hashes --prefix=/install -r requirements.lock

FROM ${BASE_IMAGE} AS runtime
ARG SCOPEFORGE_VERSION=0.9.0
ARG SCOPEFORGE_REVISION=unknown
LABEL org.opencontainers.image.title="ScopeForge" \
      org.opencontainers.image.version="${SCOPEFORGE_VERSION}" \
      org.opencontainers.image.revision="${SCOPEFORGE_REVISION}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/SurajKrChauhan/scopeforge"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN dnf -y upgrade \
    && dnf -y install python3.11 shadow-utils \
    && dnf clean all \
    && rm -rf /var/cache/dnf \
    && groupadd --system scopeforge \
    && useradd --system --gid scopeforge --home-dir /app --no-create-home scopeforge \
    && mkdir -p /app/data \
    && chown scopeforge:scopeforge /app/data
COPY --from=dependency-builder /install/ /usr/local/
COPY app ./app
USER scopeforge
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD python3.11 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"
CMD ["python3.11","-m","uvicorn","app.main:app","--host","0.0.0.0","--port","8000"]
