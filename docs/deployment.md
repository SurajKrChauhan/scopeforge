# ScopeForge deployment guide

This guide runs ScopeForge with Docker Compose on a single Linux host. It is a deployment starting point, not a claim that the application is production-certified. Review [deployment security](deployment-security.md) before exposing any instance to users.

## Requirements

- A maintained Linux host with Docker Engine and the Docker Compose v2 plugin.
- A domain name and a maintained HTTPS reverse proxy for remote access.
- Persistent disk space for the SQLite database and its backups.
- SMTP credentials if account verification and password recovery emails must be delivered.

## 1. Get the source

```bash
git clone https://github.com/SurajKrChauhan/scopeforge.git
cd scopeforge
```

For a stable deployment, check out a reviewed release tag or commit instead of tracking a moving branch.

## 2. Configure the environment

```bash
cp .env.example .env
```

Generate an optional operator token:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```

Put the generated value in `SCOPEFORGE_API_TOKEN` in `.env`. Keep the file private and never commit it. Account sessions remain the normal dashboard authentication method; the operator token is a separate single-operator API gate.

For a remote HTTPS deployment, set `SCOPEFORGE_PUBLIC_URL=https://your-domain.example`, set `FORWARDED_ALLOW_IPS` to the exact reverse-proxy address or narrow trusted CIDR, and configure SMTP variables when verification and recovery email delivery are required. Keep `SCOPEFORGE_CORS_ORIGINS` empty for a same-origin dashboard. Only add exact trusted origins when a separate browser frontend requires CORS.

For a multi-worker or multi-replica deployment, configure a managed Redis-compatible service using `SCOPEFORGE_RATE_LIMIT_REDIS_URL=rediss://...` and a unique `SCOPEFORGE_RATE_LIMIT_HASH_SECRET` generated with `python3 -c "import secrets; print(secrets.token_urlsafe(48))"`. Keep both values in deployment secrets, not Git. Leave both empty for the default single-process in-memory limiter. Redis must be reachable from every application worker and should be private to the application network. If configured Redis becomes unavailable, API requests fail closed with HTTP 503; the service will not silently fall back to independent per-worker counters.

Use the real public HTTPS URL in `SCOPEFORGE_PUBLIC_URL`; email links must not point to localhost. Never put secrets in Git, image layers, screenshots or support logs.

For centralized Prometheus monitoring, set `SCOPEFORGE_METRICS_TOKEN` to a unique random secret of at least 32 characters in the deployment secret store. ScopeForge keeps `/metrics` disabled (404) when this value is empty and requires the matching Bearer token when enabled. Keep the scrape endpoint on a private monitoring network and configure Prometheus with a read-only bearer-token file; see [Prometheus operations](operations.md#prometheus-metrics-and-alerting).

## 3. Validate and start

```bash
docker compose config
docker compose up --build -d
docker compose ps
curl --fail http://127.0.0.1:8000/health
docker compose logs --tail=100 scopeforge
```

The service is bound to host loopback at `127.0.0.1:8000`. This is intentional. Place a reverse proxy on the host or connect it through a private container network; do not change the binding to `0.0.0.0` as a shortcut to public access.

## 4. Reverse proxy and HTTPS

Use a maintained reverse proxy to terminate TLS and redirect HTTP to HTTPS. The proxy must overwrite untrusted forwarded headers, forward the original scheme securely, and enforce request-body, header, connection and timeout limits. Configure `FORWARDED_ALLOW_IPS` to trust only the proxy. Enable HSTS at the TLS proxy after confirming HTTPS works.

Verify that the browser session cookie is Secure, HttpOnly and SameSite=Strict. See [deployment security checklist](deployment-security.md) for the full proxy and cookie checks.

## 5. Persistent data and verified backups

SQLite is stored at `/app/data/scopeforge.db` in the named Docker volume `scopeforge_data`. The volume survives container recreation and ordinary image updates. Removing the volume deletes account and activity data.

ScopeForge includes a backup utility that uses SQLite's online backup API, checks database integrity and required account tables, writes backup files with owner-only permissions, and atomically publishes a completed backup. Create backups while the service is stopped so the one-off container has exclusive access to the database:

```bash
mkdir -p backups
docker compose stop scopeforge
docker compose run --rm --no-deps \
  -v "$PWD/backups:/backups" \
  --entrypoint python scopeforge \
  -m app.backup backup --destination "/backups/scopeforge-$(date +%Y%m%d-%H%M%S).sqlite3"
docker compose start scopeforge
```

Verify a backup at any time:

```bash
docker compose run --rm --no-deps \
  -v "$PWD/backups:/backups:ro" \
  --entrypoint python scopeforge \
  -m app.backup verify --source "/backups/REPLACE_WITH_BACKUP_FILE.sqlite3"
```

To restore, first stop ScopeForge and preserve a fresh backup of the current database. Then restore the chosen verified backup and restart the service:

```bash
docker compose stop scopeforge
docker compose run --rm --no-deps \
  -v "$PWD/backups:/backups:ro" \
  --entrypoint python scopeforge \
  -m app.backup restore --source "/backups/REPLACE_WITH_BACKUP_FILE.sqlite3"
docker compose start scopeforge
curl --fail http://127.0.0.1:8000/health/ready
```

The restore command validates the source before replacing the destination and uses an atomic file replacement. Never run restore while the application is active. Keep backups encrypted, access-controlled and outside the application host; they contain account records and password hashes. Periodically test restoration on a separate instance. Do not delete the named volume during routine updates.

## 6. Update the application

Back up the database, review changes, then update from a reviewed release or commit:

```bash
git fetch --tags
git pull --ff-only
docker compose up --build -d
docker compose ps
curl --fail http://127.0.0.1:8000/health
```

Read release notes and run smoke checks after every update. Keep a known-good image and database backup for recovery.

## 7. Stop and remove

```bash
docker compose down
```

Do not use `docker compose down --volumes` unless you intentionally want to permanently remove the SQLite volume and account data.

## Troubleshooting

- **Container keeps restarting:** inspect `docker compose logs --tail=200 scopeforge`; verify environment syntax and writable named-volume mount.
- **Health check fails:** inspect `docker inspect scopeforge` and application logs.
- **Backup verification fails:** do not restore that file; retain the live database and create a new backup after checking disk space and application logs.
- **Verification/reset email is not received:** verify SMTP settings, sender authorization, outbound SMTP connectivity and `SCOPEFORGE_PUBLIC_URL`.
- **Secure cookies are missing behind proxy:** confirm TLS termination, trusted forwarded headers and exact `FORWARDED_ALLOW_IPS`.
- **Database disappears after recreation:** confirm the `scopeforge_data` named volume is mounted and avoid `down --volumes`.

## Deployment status

GitHub Actions validates Compose configuration, builds the image and starts it with a read-only root filesystem, temporary writable mounts, dropped Linux capabilities and no-new-privileges. The automated smoke test checks the health endpoint; it does not replace testing the actual host, reverse proxy, SMTP delivery, backup/restore process or deployment security controls.
