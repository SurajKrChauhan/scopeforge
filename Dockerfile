FROM python:3.11-alpine3.25@sha256:da73c58e91dea2af2e5c9a8f0273ccfe8d707aa69efc76b3329e4e0c29f322c7
ARG SCOPEFORGE_VERSION=0.9.0
ARG SCOPEFORGE_REVISION=unknown
LABEL org.opencontainers.image.title="ScopeForge" \
      org.opencontainers.image.version="${SCOPEFORGE_VERSION}" \
      org.opencontainers.image.revision="${SCOPEFORGE_REVISION}" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/SurajKrChauhan/scopeforge"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN apk update && apk upgrade --no-cache \
    && apk add --no-cache 'busybox>=1.38.0-r12' 'sqlite-libs>=3.54.1-r1'
RUN addgroup -S scopeforge && adduser -S -G scopeforge -h /app scopeforge && mkdir -p /app/data && chown scopeforge:scopeforge /app/data
COPY requirements.lock .
RUN python -m pip install --no-cache-dir --require-hashes -r requirements.lock \
    && python -m pip uninstall -y pip
COPY app ./app
USER scopeforge
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"
CMD ["uvicorn","app.main:app","--host","0.0.0.0","--port","8000"]
