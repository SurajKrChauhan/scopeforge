FROM python:3.11-slim-trixie@sha256:07d4824036af339fa1b6ef769cc99d9c10a141769538b52b3b597c84f7a7b535
ARG SCOPEFORGE_VERSION=0.9.0
ARG SCOPEFORGE_REVISION=unknown
LABEL org.opencontainers.image.title="ScopeForge" \
      org.opencontainers.image.version="${SCOPEFORGE_VERSION}" \
      org.opencontainers.image.revision="${SCOPEFORGE_REVISION}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/SurajKrChauhan/scopeforge"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN apt-get update && apt-get upgrade -y && apt-get clean && rm -rf /var/lib/apt/lists/*
RUN groupadd --system scopeforge && useradd --system --gid scopeforge --home-dir /app scopeforge && mkdir -p /app/data && chown scopeforge:scopeforge /app/data
COPY requirements.lock .
RUN python -m pip install --no-cache-dir --require-hashes -r requirements.lock \
    && python -m pip uninstall -y pip
COPY app ./app
USER scopeforge
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","8000"]
