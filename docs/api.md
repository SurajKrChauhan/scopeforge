# ScopeForge API quickstart

The interactive API explorer is available at `/docs`. The machine-readable OpenAPI document is `/openapi.json`. The dashboard is served at `/`.

## Authentication

Tool endpoints under `/api/` require an authenticated account session by default.

- **Dashboard:** register and sign in through the browser. The server sets an HttpOnly session cookie and a separate CSRF cookie.
- **Cookie-authenticated writes:** send the CSRF cookie value in the `X-CSRF-Token` header and include the same-origin `Origin` header. The dashboard does this automatically.
- **API clients:** use the account bearer token returned by a successful login: `Authorization: Bearer YOUR_ACCOUNT_SESSION_TOKEN`.
- **Operator automation:** an administrator may configure `SCOPEFORGE_API_TOKEN` (at least 32 characters) and use it as a bearer token. This is a shared operator credential, not a user account, and should be kept server-side.

Registration requires email verification before login. Verification and password-reset email delivery require the SMTP environment settings described in the [deployment guide](deployment.md).

## Example: public IP lookup

After signing in and obtaining an account bearer token:

```bash
curl --fail-with-body \
  -H "Authorization: Bearer YOUR_ACCOUNT_SESSION_TOKEN" \
  "http://127.0.0.1:8000/api/v1/ip/8.8.8.8"
```

Only globally routable public IP addresses are accepted. Provider failures may return HTTP 502; invalid or non-global addresses return HTTP 400.

## Example: combined domain report

```bash
curl --fail-with-body \
  -H "Authorization: Bearer YOUR_ACCOUNT_SESSION_TOKEN" \
  "http://127.0.0.1:8000/api/v1/report/domain/example.com"
```

The report is read-only and may return partial results when an upstream public-data provider is unavailable.

## API response headers and limits

- Every API response includes an `X-Request-ID` header. Include this identifier when reporting a problem; it helps correlate the request with privacy-safe server audit events.
- The default API rate limit is 60 requests per client address per minute. HTTP 429 responses include `Retry-After` and `X-Request-ID`.
- JSON API request bodies are limited to 1 MiB. File-metadata uploads have a 5 MiB file limit plus bounded multipart framing; oversized requests return HTTP 413.
- The limiter is process-local and resets on restart. Multi-worker or public deployments need a trusted shared edge rate limiter.
- Audit logs deliberately omit client addresses, request paths, query strings, request bodies, submitted lookup targets and credentials.

## Endpoint groups

Use `/docs` for the current operation-level schemas and interactive requests. The API is grouped by these OpenAPI tags:

| Group | Purpose |
|---|---|
| System | Public health status |
| Account | Registration, login, profile, password and sessions |
| Account Verification / Recovery | Email verification and password reset |
| Account Privacy | Account export and permanent deletion |
| Provider Operations | Read-only provider health and cache metrics |
| IP Intelligence | Public IP lookup |
| Domain Intelligence | DNS and RDAP registration |
| Network Intelligence | Reverse DNS, DNS comparison and passive subdomain observations |
| TLS Security | Certificate inspection and expiry |
| Web Inspection | Security headers, robots.txt and public-page metadata |
| Local Analysis / Email Analysis | Password heuristic, file metadata and offline email-header parsing |
| Email Domain Security | SPF, DMARC, MX, CAA and optional DKIM DNS checks |
| Security Reports | Combined domain posture report |

## Safe-use boundaries

Use the service only for public, consent-based research and systems you own or are authorized to assess. Web inspection is restricted to validated public HTTPS destinations and does not follow redirects. Passive certificate-transparency results are observations, not proof that a host is live or under your control. Do not submit passwords you actively use, confidential files or sensitive email contents to an instance you do not control.
