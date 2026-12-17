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

Use the real public HTTPS URL in `SCOPEFORGE_PUBLIC_URL`; email links must not point to localhost. Never put secrets in Git, image layers, screenshots or support logs.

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

## 5. Persistent data and backups

SQLite is stored at `/app/data/scopeforge.db` in the named Docker volume `scopeforge_data`. The volume survives container recreation and ordinary image updates. Removing the volume deletes account and activity data.

For a consistent backup, stop the service briefly and archive the volume:

```bash
docker compose stop scopeforge
docker run --rm -v scopeforge_data:/source:ro -v "$PWD/backups:/backup" alpine:3.20 sh -c 'tar -czf /backup/scopeforge-data-$(date +%Y%m%d-%H%M%S).tar.gz -C /source .'
docker compose start scopeforge
```

Keep backups encrypted, access-controlled and outside the application host. Test restoration periodically. To restore, stop the service, preserve a copy of the current volume, then extract the chosen archive:

```bash
docker compose stop scopeforge
docker run --rm -v scopeforge_data:/target -v "$PWD/backups:/backup:ro" alpine:3.20 sh -c 'tar -xzf /backup/REPLACE_WITH_BACKUP_FILE.tar.gz -C /target'
docker compose start scopeforge
```

Replace the archive filename with the backup you intend to restore. Do not delete the volume during routine updates.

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
- **Verification/reset email is not received:** verify SMTP settings, sender authorization, outbound SMTP connectivity and `SCOPEFORGE_PUBLIC_URL`.
- **Secure cookies are missing behind proxy:** confirm TLS termination, trusted forwarded headers and exact `FORWARDED_ALLOW_IPS`.
- **Database disappears after recreation:** confirm the `scopeforge_data` named volume is mounted and avoid `down --volumes`.

## Deployment status

GitHub Actions validates Compose configuration, builds the image and starts it with a read-only root filesystem, temporary writable mounts, dropped Linux capabilities and no-new-privileges. The automated smoke test checks the health endpoint; it does not replace testing the actual host, reverse proxy, SMTP delivery, backup/restore process or deployment security controls.
