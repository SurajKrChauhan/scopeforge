# ScopeForge operations guide

## Health probes

Use the probes for different purposes:

- `GET /health` is a **liveness** endpoint. A successful response means the application process is responding. It includes the configured provider health snapshot; it does not prove every upstream provider is reachable.
- `GET /health/ready` is a **readiness** endpoint. It verifies that the persistent SQLite storage can be initialized and accessed. It returns HTTP 200 with `{"status":"ready","checks":{"database":"ok"}}` when ready, or HTTP 503 with a generic storage-unavailable message when the database check fails.

A load balancer or container orchestrator should use readiness to decide whether to send traffic to an instance, and liveness to decide whether the process itself needs restarting. Do not use upstream-provider availability as a liveness condition: external provider outages should not cause healthy application processes to restart.

Both health endpoints are intentionally unauthenticated and return no database path, credentials, tokens or exception details. Restrict access at the reverse proxy if your deployment policy requires private health endpoints.

## Request correlation and audit logs

Every `/api/` response receives a server-generated `X-Request-ID`. The ID is also included in privacy-safe audit events emitted by the `scopeforge.audit` logger. Rate-limited responses (HTTP 429) include both `X-Request-ID` and `Retry-After`.

When investigating a failed API request:

1. Ask the caller for the HTTP status and `X-Request-ID`.
2. Search application logs for that request ID.
3. Review the event name, method, status code and duration.
4. Check the relevant provider status page or deployment health separately if the issue is upstream-related.

Do not ask users to send bearer tokens, session cookies, CSRF tokens, passwords, full request bodies or confidential lookup data.

## Audit-log privacy

The request audit middleware intentionally records only request ID, HTTP method, response status and elapsed milliseconds. It does not log client IP addresses, URL paths, query strings, request bodies, authorization headers, cookies, lookup targets or provider credentials. Keep this boundary intact when adding diagnostics.

The request audit correlation remains process-local. The API rate limiter is process-local by default; set both `SCOPEFORGE_RATE_LIMIT_REDIS_URL` and `SCOPEFORGE_RATE_LIMIT_HASH_SECRET` to use one atomic sliding-window limit across workers and replicas. Production configuration requires a TLS-protected `rediss://` endpoint and a unique random hash secret of at least 32 characters. Redis keys contain an HMAC of the client address rather than the address itself and expire automatically. Do not expose Redis publicly.

When shared Redis is configured but cannot be reached, API requests receive HTTP 503 with a short Retry-After value. ScopeForge deliberately does not fall back to separate in-memory counters, because doing so would silently weaken a distributed limit. Health and readiness endpoints remain available for diagnostics. Monitor Redis availability and API 503/429 rates, and configure log retention and access controls in the deployment platform; logs may still contain operational metadata and should not be made public.

Without Redis configuration, the existing bounded process-local limiter remains active for single-process deployments.

## Operational checklist

- Terminate public traffic at a maintained HTTPS reverse proxy.
- Configure trusted forwarded headers only for known proxy addresses.
- Monitor liveness and readiness independently.
- Alert on sustained HTTP 5xx and 429 rates without recording request payloads.
- Keep SQLite backups encrypted and test restoration periodically.
- Rotate and restrict access to application logs.


## Authentication abuse protection

Login, password-reset request and email-verification request throttles use process-local sliding windows keyed only by the direct socket peer address. Their in-memory client map is capped at 10,000 entries and expired buckets are periodically pruned; when the cap is reached, the least-recently-failed bucket is evicted. This bounds memory use but means the limiter is defense in depth, not a distributed control. In multi-worker or multi-replica deployments, enforce shared authentication throttling at a trusted edge or use a shared rate-limit service. Do not trust arbitrary forwarded client-IP headers.


## Session lifecycle controls

A newly issued account session transactionally prunes expired sessions and revoked sessions older than 30 days. It also enforces a maximum of 20 active sessions per account by revoking the oldest active sessions before inserting the new one. Session tokens are stored only as SHA-256 hashes. Users can inspect active-session metadata and revoke individual sessions or all other sessions from the account controls. A new login may therefore sign out the oldest device when the account already has the active-session limit.


## Recovery-token retention

Password-reset and email-verification tokens are stored only as SHA-256 hashes. On each token issuance, the application prunes expired tokens and consumed tokens whose expiry/consumption timestamp is older than 30 days. Recently expired or consumed records are retained for a short operational window; raw token values are never persisted. Cleanup runs transactionally with issuance and is safe to repeat.


## HTTPS session-cookie configuration

Session and CSRF cookies use the `Secure` attribute when the incoming request is HTTPS or `SCOPEFORGE_PUBLIC_URL` has an HTTPS scheme. For TLS-terminating reverse proxies where the application receives internal HTTP and the public URL is not configured, set `SCOPEFORGE_COOKIE_SECURE=1` to force the attribute. The same decision is used when clearing cookies so logout removes the matching cookie scope. Do not disable HTTPS at the public edge; configure trusted proxy handling rather than trusting arbitrary forwarded headers.


## Prometheus metrics and alerting

ScopeForge exposes a low-cardinality Prometheus endpoint at \`/metrics\` only when \`SCOPEFORGE_METRICS_TOKEN\` is configured. Generate a unique random token (at least 32 characters) and store it in the application deployment secret and in a Prometheus \`bearer_token_file\`. Do not put the token in a scrape URL, labels, dashboard, Git, or command history. The endpoint returns 404 when disabled or when the bearer token is incorrect. Also restrict access to \`/metrics\` to the private monitoring network at the reverse proxy/firewall.

The repository includes example files:

- \`deploy/prometheus/prometheus.yml\` — scrape configuration for one or more private ScopeForge targets.
- \`deploy/prometheus/alerts.yml\` — starter alerts for scrape failures, sustained API 5xx rate, shared rate-limit backend failures, provider circuit-open state, elevated 429 rejections and API latency.

Mount the alert file at the path configured by \`rule_files\`, mount the scrape token as a read-only secret at \`/etc/prometheus/secrets/scopeforge_metrics_token\`, and replace the example target with each instance's private address. Configure Alertmanager separately with your chosen notification receiver (email, pager, or chat); notification credentials belong in the monitoring platform's secret store, not this repository. Validate the Prometheus configuration and rules with \`promtool check config\` and \`promtool check rules\` before enabling alerts.

The metrics include request counts by bounded HTTP method/status class, request-duration histograms, rate-limit rejections/backend errors, and provider/cache counters and health states. Provider metrics are per application process and reflect that instance's existing provider dashboard snapshot; Prometheus aggregates across scraped instances. No request paths, client IPs, lookup targets, request bodies, credentials, or raw provider errors are exported. Metrics are operational signals, not a replacement for access-controlled application logs or incident-response procedures.

If metrics are not configured, the endpoint stays disabled and the application continues to work normally. Keep scrape traffic private and use a separate token from the operator API token.
