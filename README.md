# ScopeForge

**Ethical OSINT & Reconnaissance Toolkit**

ScopeForge is an open-source, modular toolkit for ethical research, network intelligence, domain analysis, and authorized security investigations.

> **Current version:** `0.9.0` (development). The API health endpoint and Docker image labels carry the same development version. The `1.0.0` release is not published yet; see the [release process](docs/release-process.md). Automated tests and Docker image builds run in GitHub Actions.

## Current modules

| Module | What it does |
|---|---|
| Public IP intelligence | Looks up a globally routable IP using ipwho.is; rejects non-global addresses. |
| DNS records | Queries A, AAAA, MX, NS, TXT and CAA records. |
| Reverse DNS | Retrieves the PTR hostname for a public IP. |
| TLS certificate | Inspects a domain's verified HTTPS certificate on port 443. |
| Password strength | Local heuristic; password text is not sent to a third-party provider. |
| Email header parser | Offline parsing of common headers, Received hops and Authentication-Results. |
| HTTP security headers | Reviews common browser security headers on public HTTPS websites. |
| Robots.txt inspector | Reads a public site's robots.txt and extracts declared sitemap URLs without crawling them. |
| Domain registration (RDAP) | Retrieves public registration events, status and nameservers via rdap.org. |
| Email domain security | Reviews public SPF, DMARC, MX and CAA DNS records; optionally checks one supplied DKIM selector. |
| Website metadata | Extracts title, description, author, canonical and Open Graph metadata from public HTTPS pages. |
| File metadata | Inspects uploaded file name, size, basic signature and SHA-256 in memory; individual files are capped at 5 MiB; does not extract embedded EXIF. |
| DNS propagation comparison | Compares A, AAAA and MX answers from Cloudflare and Google public DNS-over-HTTPS endpoints. |
| Passive subdomain discovery | Lists names observed in public certificate-transparency logs via crt.sh; no target scanning. |
| TLS certificate expiry | Reports remaining validity for a verified certificate served on public TCP port 443; point-in-time only. |
| Combined domain security report | Aggregates email DNS posture, TLS certificate expiry and public DNS resolver comparisons, preserving partial results when a provider is unavailable. |
| Account activity history | Stores tool name, status and timestamp in SQLite per signed-in account; no query or result content is saved. |
| JSON/CSV reports | Downloads the latest module result as JSON or a spreadsheet-friendly CSV from the dashboard. |
| API rate limiting | Limits API requests to 60 per client address per minute using an in-memory sliding window. |
| Request body limits | Rejects API JSON bodies above 1 MiB and upload requests above the multipart allowance before parsing. |

| Optional API bearer token | Provides a separate single-operator access gate configured through the environment. |
| Request audit events | Logs request ID, method, status and duration without logging client IP, URL, query or request body. |

The responsive dashboard is served at `/`; interactive API documentation is at `/docs`, the OpenAPI schema is at `/openapi.json`, `/health` is the liveness probe, and `/health/ready` checks persistent-storage readiness. See the [API quickstart and endpoint guide](docs/api.md) for authentication examples, request limits and response headers, and the [operations guide](docs/operations.md) for health probes and privacy-safe diagnostics. Tool API routes require a signed-in account session (or the optional operator token when configured).

## Run locally

Python 3.11 or newer is recommended.

```bash
python -m venv .venv
```

Activate the environment:

- Windows PowerShell: `.venv\\Scripts\\Activate.ps1`
- macOS/Linux: `source .venv/bin/activate`

Install and run:

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) for the dashboard or [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs) for API docs.

## Run with Docker Compose

Docker is optional for local development. If Docker is installed, start the app with:

```bash
docker compose up --build
```

Open `http://127.0.0.1:8000`. Stop it with `docker compose down`.

The supplied Compose service uses a read-only root filesystem, drops Linux capabilities, enables `no-new-privileges`, provides a temporary `/tmp`, rotates container logs, and persists SQLite data in a named volume. The `python -m app.backup` utility creates consistent SQLite online backups, verifies integrity and required account tables, and safely restores a validated backup while the app is stopped. CI validates the Compose configuration, builds the image, and runs a container health smoke test. Follow [the deployment guide](docs/deployment.md) for configuration, updates, backup/restore and reverse-proxy setup, the [outbound egress policy](docs/egress-policy.md) for host/container/cloud firewall controls, and the [threat model](docs/threat-model.md) for trust boundaries, abuse cases and residual risks. The optional API bearer token is a single-operator access gate, separate from user accounts. Tool APIs require account sessions by default; the operator token can be used for administration and automation. Do not expose the application directly to the public internet; use a trusted HTTPS reverse proxy and complete the [deployment security checklist](docs/deployment-security.md).

## Browser and API security headers

The application adds `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, a restrictive Content Security Policy, `Referrer-Policy`, `Permissions-Policy` and `Cross-Origin-Opener-Policy`. Authentication API responses use `Cache-Control: no-store` and `Pragma: no-cache`. HSTS is added only when the ASGI request is recognized as HTTPS; when TLS terminates at a reverse proxy, configure the proxy and trusted forwarded-protocol handling correctly, or set HSTS at the proxy. The CSP permits the Google Fonts stylesheet and font host used by the dashboard; inline scripts are not permitted. The stylesheet allows inline style attributes for current UI compatibility.

These headers reduce browser attack surface but do not eliminate XSS or deployment risks. The dashboard now uses a seven-day `HttpOnly`, `SameSite=Strict` account-session cookie plus a separate session-bound CSRF token cookie. Unsafe cookie-authenticated requests must include the CSRF header and a same-origin `Origin`. The dashboard no longer stores account bearer tokens in browser storage. Legacy bearer authentication remains available for API clients; the optional operator token remains in tab-scoped `sessionStorage`. HttpOnly cookies prevent JavaScript from reading the session cookie, but an XSS payload could still issue authenticated same-origin requests. Do not treat this as production-grade identity security until a full threat model, dependency review, proxy configuration and deployment test are complete.

## Optional API access token

For a single-operator deployment, set a random `SCOPEFORGE_API_TOKEN` value of at least 32 characters in the server environment. Generate one with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

The dashboard has an API token field. Paste the token supplied by the server administrator; it is held in the current browser tab's `sessionStorage` and sent in the `Authorization: Bearer` header. The server compares tokens in constant time and does not log them. The token is not stored in the repository. Configurations shorter than 32 characters are rejected.

For Docker Compose, export `SCOPEFORGE_API_TOKEN` in the shell before running `docker compose up --build`. If the variable is unset, the API remains in open local-development mode. Do not mistake this single shared token for per-user authentication: it does not provide accounts, roles, or user-specific data isolation.

## SQLite accounts (foundation)

ScopeForge now includes a SQLite account foundation with:
- Username/email registration and basic input validation.
- Password hashing with Python's scrypt; plaintext passwords are never stored.
- Random seven-day account sessions stored only as SHA-256 token hashes; the browser dashboard receives an `HttpOnly`, `SameSite=Strict` session cookie.
- Session-bound synchronizer CSRF tokens are stored as SHA-256 hashes and exposed only in a separate `SameSite=Strict` cookie; unsafe cookie-authenticated requests require both a matching `X-CSRF-Token` header and a same-origin `Origin` header.
- Dashboard account tokens are no longer stored in `sessionStorage`; legacy bearer tokens remain supported for API clients.
- Session profile lookup and logout/revocation.
- Separate user IDs and foreign-key ownership columns prepared for user-scoped activity history.
- Docker Compose named-volume persistence at `/app/data/scopeforge.db`.

Account API:
- `POST /api/v1/auth/register` with `username`, `email`, `password`.
- `POST /api/v1/auth/login` with `identity` (username or email) and `password`.
- `GET /api/v1/auth/me` using the dashboard's HttpOnly session cookie, or `Authorization: Bearer <account-session-token>` for legacy API clients.
- `POST /api/v1/auth/logout` using the dashboard cookie and CSRF header, or the legacy bearer header.
- `POST /api/v1/auth/change-password` with `current_password` and `new_password`; successful changes revoke every existing session and rotate the current browser cookie session.

This is an early account foundation, not yet a complete production identity system: role-based access control and a full deployment security audit are not implemented. New registrations require email verification before login; existing accounts created before this migration are grandfathered as verified. Password recovery is available when SMTP delivery is configured. Signed-in users can change their password after confirming the current password; all existing sessions are revoked and a fresh session token is returned to the current device. Login currently limits each connecting IP to five failed attempts per 15-minute window. The limiter is process-local, resets on restart and is not shared across workers or instances; use a trusted edge rate limiter before public deployment. Signed-in account sessions authorize tool APIs and private activity-history endpoints. Public self-registration is enabled; do not expose an unaudited instance to the public internet.

## Account recovery

- Password reset requests always return a generic response so the API does not disclose whether an email address is registered.
- Reset links use cryptographically random tokens; only SHA-256 token hashes are stored in SQLite.
- Tokens expire after 30 minutes, are single-use, and issuing a new link invalidates earlier outstanding links for that account.
- A successful reset changes the password and revokes every active account session. The user must sign in again.
- Reset tokens are placed in the URL fragment rather than the query string so browsers do not send them as ordinary request URLs or Referer values.
- Configure `SCOPEFORGE_PUBLIC_URL` with the public HTTPS base URL and set `SCOPEFORGE_SMTP_HOST`, `SCOPEFORGE_SMTP_PORT`, `SCOPEFORGE_SMTP_USERNAME`, `SCOPEFORGE_SMTP_PASSWORD`, `SCOPEFORGE_EMAIL_FROM`, `SCOPEFORGE_SMTP_SSL` and `SCOPEFORGE_SMTP_STARTTLS` in the server environment. Never commit credentials.
- SMTP is optional for local development. Without valid SMTP settings, recovery emails are not delivered; the generic request response does not mean an email was sent.
- API endpoints: `POST /api/v1/auth/password-reset/request` with `email`, and `POST /api/v1/auth/password-reset/confirm` with `token` and `new_password`.
- Recovery requests are limited to three per client address per 15-minute process-local window. This is not a substitute for shared edge rate limiting in a multi-worker/public deployment.

Password recovery and registration email verification are separate flows. A password-reset link does not itself change the email-verification state.

## Registration email verification

- New registrations create an unverified account and do not create a login session.
- A verification email is sent through the same configurable SMTP settings described above. The one-time token is random; only its SHA-256 hash is stored.
- Verification links expire after 24 hours. Resending creates a new token and invalidates previous outstanding links.
- Login is blocked until the registered email address is verified. The API returns a generic response for verification resend requests to avoid account enumeration.
- Endpoints: `POST /api/v1/auth/email-verification/request` with `email`, and `POST /api/v1/auth/email-verification/confirm` with `token`.
- Configure `SCOPEFORGE_PUBLIC_URL` as the public HTTPS base URL and SMTP credentials on the server. Without SMTP configuration, accounts remain unverified; configure delivery and use the resend control to complete verification.
- Existing accounts in databases migrated by this release are marked verified to avoid locking out existing users.
- Verification tokens are placed in the URL fragment, not ordinary query parameters.

## Account session management

- Signed-in users can list their own active sessions, with the current session clearly identified.
- Users can revoke one other active session or sign out all other sessions while keeping the current session alive.
- Session listings expose only numeric session ID and creation/expiry timestamps; bearer tokens and token hashes are never returned.
- Session revocation is scoped to the authenticated account in the database query; cross-account session IDs return not found.
- No IP address, user-agent string or device fingerprint is stored for session identification.

These controls improve account visibility but do not replace email verification, password recovery, role-based access control or a production security audit.

## API request and upload limits

- API request bodies are bounded before FastAPI parses them: JSON and other API requests are limited to 1 MiB.
- The file-metadata endpoint allows a bounded multipart envelope and enforces a separate 5 MiB maximum on the uploaded file bytes.
- Oversized requests return HTTP 413. Upload contents are read in memory only and are not persisted.
- The multipart filename and declared MIME type are untrusted client metadata; the signature label is a basic header check, not malware scanning or proof that a file is safe.
- The application buffers bounded API request bodies to enforce the limit. A reverse proxy should also enforce request-body limits and connection/time limits before requests reach the app.

## CORS and reverse-proxy deployment

CORS is disabled by default for the same-origin dashboard. If a separate browser frontend is required, set `SCOPEFORGE_CORS_ORIGINS` to a comma-separated list of exact origins (for example, `https://app.example.com`). Wildcards are rejected and credentialed CORS is enabled only for those explicit origins. CORS does not replace authentication or CSRF protection.

The Docker Compose example binds the application to host loopback only. Put a maintained TLS reverse proxy in front of it, configure `FORWARDED_ALLOW_IPS` to the exact trusted proxy address/CIDR, and ensure the proxy overwrites incoming forwarded headers. Enable HTTPS redirects and HSTS at the proxy. See [the deployment security checklist](docs/deployment-security.md); do not expose the application directly to the public internet.

## Run tests

```bash
pytest -q
```

GitHub Actions runs the test suite on pushes and pull requests to `main`.

## Web inspection safety note

Web inspection accepts HTTPS URLs on standard port 443, rejects credentials and any hostname with a non-global DNS answer, and does not follow redirects. The outbound HTTPS transport resolves the hostname, validates every returned address, and connects directly to one of those exact IPs while retaining TLS hostname verification; it does not perform a second DNS lookup for the connection. RDAP uses the same pinned transport. Keep outbound network restrictions and deployment isolation in place as defense-in-depth; this does not replace a full security audit. Sitemap URLs are extracted but not fetched.

## RDAP provider protection

The RDAP module uses a bounded in-memory cache for successful registration responses (one-hour TTL, up to 512 domains) and spaces outbound requests by at least one second per application process. Cache hits do not contact the provider. Error responses are not cached. This reduces repeat traffic but is not a global quota: each worker or replica has independent cache and throttle state. Use a shared edge rate limiter for multi-worker or public deployments.

## Email domain security

The passive email-domain security endpoint checks SPF and DMARC TXT records, MX availability and CAA records. You may optionally supply a DKIM selector to check its public DNS TXT record. It does not send email, test mailboxes, or prove that a policy is correctly deployed. DNS results may be cached or incomplete.

Endpoint: `GET /api/v1/domain/email-security/{domain}?dkim_selector=selector` (the DKIM selector is optional).

## Account activity history

- Activity history is saved to SQLite automatically for signed-in users.
- Only the tool name, success/failure status and timestamp are stored; search inputs, uploaded file contents and analysis results are never saved.
- Each account can view its own latest 100 entries in the dashboard, delete entries individually, or clear its history.
- The server retains at most the latest 1,000 entries per account. History is scoped by account ID and is not visible to other users.

## API limits and audit privacy

- API routes are limited to 60 requests per client address per minute. The limiter is in-memory, resets on restart, and is per process; it is not a shared production rate limiter for multi-worker deployments.
- The client address is used transiently as the limiter key and is not written to logs. Do not rely on forwarded headers unless a trusted-proxy design is explicitly configured.
- Structured audit events include request ID, method, response status and duration only. Request paths, query strings, request bodies and client addresses are deliberately excluded.
- JSON and CSV reports are generated in the user's browser from the latest result. CSV cells are quoted and formula-like values are neutralized.

## Privacy and data sources

- RDAP lookups send the requested domain to the public rdap.org service through the DNS-pinned HTTPS transport. Redirects are deliberately not followed; a registry redirect must be handled through a separately validated provider flow. Returned registration data can be redacted or incomplete.
- Successful RDAP responses are cached in process memory for up to one hour (maximum 512 domains); cache entries expire automatically and are not persisted. The application spaces outbound RDAP request starts by at least one second per process. Cache and throttle state are process-local, so multiple workers/replicas need a shared edge rate limiter and may make separate cache-miss requests.
- Website metadata inspection fetches the submitted public HTTPS page using the same restrictions as web inspection. Metadata is publisher-controlled and is not verified fact.
- File metadata inspection accepts uploads up to 5 MB, calculates a SHA-256 hash in memory, and does not save uploaded contents or extract embedded EXIF/document metadata. Do not upload confidential files to a remotely hosted instance.

- Public IP lookup sends the submitted public IP to [ipwho.is](https://ipwho.is/).
- DNS lookup uses the machine's configured DNS resolver.
- Reverse DNS uses the system resolver.
- TLS inspection connects to the supplied hostname on standard HTTPS port 443 and verifies the certificate.
- Password analysis and email-header parsing run locally in the API process. Do not submit passwords you actively use or sensitive email contents to a server you do not control.

## Responsible use

Use ScopeForge only for lawful research and systems you own or are explicitly authorized to assess. Do not use it to stalk, dox, harass, bypass access controls, or collect personal data without a legitimate lawful basis. Users are responsible for applicable laws and third-party service terms.

## License

Apache License 2.0. See [LICENSE](LICENSE).


## Network intelligence (v0.8.0)

- DNS propagation comparison: queries Cloudflare and Google DNS-over-HTTPS for A, AAAA and MX records. It compares two recursive resolvers only and is not proof of global propagation.
- Passive subdomain discovery: queries public certificate-transparency records through crt.sh. It does not scan discovered hosts, and results may be stale or incomplete.
- TLS certificate expiry: inspects the currently served, verified certificate on port 443 and reports remaining validity. It is a one-time check, not a scheduled monitor.
- These modules send the submitted domain or hostname to the named public providers. Do not submit private/internal domain names.


## Combined domain security report (v0.9.0)

Endpoint: `GET /api/v1/report/domain/{domain}`.

The report combines SPF/DMARC/MX/CAA checks, a point-in-time verified TLS certificate expiry check, and A/AAAA/MX answer comparisons from two public DNS-over-HTTPS resolvers. Each section is independent: if one provider or check fails, available results are still returned and the summary marks the report as partial. The report is read-only and is not a penetration test or continuous monitor. Submitted domain names are sent to public DNS providers.


### Account-protected tools and personal activity history

Tool API routes now require a valid account bearer session. Register and sign in
through the dashboard or the `/api/v1/auth/register` and `/api/v1/auth/login`
endpoints. The optional `SCOPEFORGE_API_TOKEN` remains available for a server
operator and does not represent a user account. Account activity history is
stored in SQLite per user and can be read with `GET /api/v1/history`, deleted
one item at a time with `DELETE /api/v1/history/{activity_id}`, or cleared with
`DELETE /api/v1/history`. History stores only tool labels, outcome and
timestamps; it never stores submitted IPs, domains, email content, uploaded
files or analysis results. Each account is limited to the latest 1,000 entries.


## Login abuse protection

The login endpoint allows up to five failed attempts from the same connecting IP address in a rolling 15-minute window. Further attempts receive HTTP 429 with a `Retry-After` header. A successful login clears that address's failure bucket. The control does not trust forwarded IP headers and does not persist client addresses or passwords. It is process-local and resets on restart; multiple workers or instances need a shared trusted rate limiter before public exposure.


## Password changes and session revocation

A signed-in user can call `POST /api/v1/auth/change-password` with the current and new password. New passwords must be 12–256 characters. On success, every active session for that account is revoked and a new cookie session is issued for the current browser. Legacy API clients can continue using bearer sessions. A wrong current password does not change the account or revoke sessions. This endpoint does not provide password recovery; users who have lost access still need a separately designed recovery process.


## Modular public-data providers

External public-data integrations use explicit adapters with bounded HTTPS requests, response validation, optional environment-based configuration and normalized output. The existing ipwho.is public IP lookup remains enabled by default for compatibility; set `SCOPEFORGE_PROVIDER_IPWHOIS_ENABLED=false` to disable it. New providers should be opt-in and disabled by default. See [provider integration documentation](docs/provider-integrations.md) for the adapter contract, safe implementation checklist and configuration rules.


### Provider resilience

IP lookups support ordered provider fallback, a 60-second circuit breaker after repeated failures, safe provider-health metadata and a bounded five-minute in-memory cache. The optional ipapi.co fallback is disabled by default; enable it with `SCOPEFORGE_PROVIDER_IPAPI_ENABLED=true`. See [provider integration documentation](docs/provider-integrations.md).


## Account data export and deletion

Signed-in users can download a JSON export from the dashboard or call `GET /api/v1/auth/export`. The export includes the account username, email, creation/verification state and up to 1,000 privacy-safe activity entries (tool label, outcome and timestamp). It never includes password hashes, session/token hashes, active session credentials or submitted lookup targets.

To permanently delete an account, use `DELETE /api/v1/auth/account` with `current_password`. The operation requires a valid signed-in account session, verifies the current password, and deletes the account plus dependent sessions, verification/reset tokens and activity history through SQLite foreign-key cascades. Cookie-authenticated requests must include the normal CSRF token and same-origin protection. Deletion cannot be undone; database backups held by the operator are governed by the deployment's backup-retention policy.


## Automated security checks

GitHub Actions runs a separate security workflow on pushes and pull requests to `main`, with a weekly scheduled audit and a manual trigger. It checks the resolved Python dependency set in `requirements.txt` with `pip-audit` and runs GitHub CodeQL analysis for Python and JavaScript/TypeScript. A dependency advisory or code-scanning finding should be reviewed and remediated before release; scan results complement, but do not replace, the test suite and deployment security review. See [the security workflow](.github/workflows/security.yml).

## Automated dependency updates

Dependabot checks Python dependencies weekly and GitHub Actions references weekly. Minor and patch updates are grouped; major updates remain separate for careful review. Dependency pull requests are proposals and should be merged only after reviewing the changes and confirming the normal test and security workflows pass. See [the dependency update guide](docs/dependency-updates.md) and [Dependabot configuration](.github/dependabot.yml).
