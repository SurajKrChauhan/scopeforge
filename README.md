# ScopeForge

**Ethical OSINT & Reconnaissance Toolkit**

ScopeForge is an open-source, modular toolkit for ethical research, network intelligence, domain analysis, and authorized security investigations.

> **Status:** v1.0.0 hardening in progress. The dashboard and API are being built incrementally. Automated tests and Docker image builds run in GitHub Actions.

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
| File metadata | Inspects uploaded file name, size, basic signature and SHA-256 in memory; does not extract embedded EXIF. |
| DNS propagation comparison | Compares A, AAAA and MX answers from Cloudflare and Google public DNS-over-HTTPS endpoints. |
| Passive subdomain discovery | Lists names observed in public certificate-transparency logs via crt.sh; no target scanning. |
| TLS certificate expiry | Reports remaining validity for a verified certificate served on public TCP port 443; point-in-time only. |
| Combined domain security report | Aggregates email DNS posture, TLS certificate expiry and public DNS resolver comparisons, preserving partial results when a provider is unavailable. |
| Local activity history | Stores tool name, status and timestamp in browser storage only when explicitly enabled; no query or result content is saved. |
| JSON/CSV reports | Downloads the latest module result as JSON or a spreadsheet-friendly CSV from the dashboard. |
| API rate limiting | Limits API requests to 60 per client address per minute using an in-memory sliding window. |
| Optional API bearer token | Protects API routes with a single-operator token configured through the environment; no account system or multi-user isolation is provided. |
| Request audit events | Logs request ID, method, status and duration without logging client IP, URL, query or request body. |

The responsive dashboard is served at `/`; interactive API documentation is at `/docs`, and the health endpoint is `/health`.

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

The supplied Compose service uses a read-only root filesystem, drops Linux capabilities, enables `no-new-privileges`, and provides a temporary `/tmp`. GitHub Actions checks that the Docker image builds; the Compose service has not yet been runtime-tested on every host. The optional API bearer token is a single-operator access gate, not a user account system. Without `SCOPEFORGE_API_TOKEN`, API routes remain open for local development. Even with a token, keep the service on a trusted network until multi-user isolation and outbound network controls are implemented.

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
- Random bearer sessions stored only as SHA-256 token hashes, expiring after seven days.
- Session profile lookup and logout/revocation.
- Separate user IDs and foreign-key ownership columns prepared for user-scoped activity history.
- Docker Compose named-volume persistence at `/app/data/scopeforge.db`.

Account API:
- `POST /api/v1/auth/register` with `username`, `email`, `password`.
- `POST /api/v1/auth/login` with `identity` (username or email) and `password`.
- `GET /api/v1/auth/me` with `Authorization: Bearer <account-session-token>`.
- `POST /api/v1/auth/logout` with the same bearer header.

This is an early account foundation, not yet a complete production identity system: email verification, password reset, CSRF/browser-cookie sessions, account recovery, roles, and login-abuse controls beyond the general API rate limit are not implemented. Account session tokens currently authenticate the account endpoints; integration with every tool endpoint and user-owned history is the next phase. The existing optional server-wide `SCOPEFORGE_API_TOKEN` remains a separate gate for non-auth API routes when configured. Public self-registration is enabled; do not expose an unaudited instance to the public internet.

## Run tests

```bash
pytest -q
```

GitHub Actions runs the test suite on pushes and pull requests to `main`.

## Web inspection safety note

Web inspection accepts HTTPS URLs on standard port 443, rejects credentials and non-global IP destinations during DNS preflight, and does not follow redirects. DNS can change between preflight and connection (DNS rebinding); this is defense-in-depth, not a complete SSRF boundary. Run the service with outbound network restrictions or in an isolated environment if exposing it to untrusted users. Sitemap URLs are extracted but not fetched.

## Email domain security

The passive email-domain security endpoint checks SPF and DMARC TXT records, MX availability and CAA records. You may optionally supply a DKIM selector to check its public DNS TXT record. It does not send email, test mailboxes, or prove that a policy is correctly deployed. DNS results may be cached or incomplete.

Endpoint: `GET /api/v1/domain/email-security/{domain}?dkim_selector=selector` (the DKIM selector is optional).

## Local activity history

- Activity history is disabled by default and must be enabled by the user.
- When enabled, only the tool name, success/failure status and timestamp are stored in that browser's local storage.
- Search inputs, uploaded file contents and analysis results are never written to activity history.
- Entries can be deleted individually or cleared together. Browser storage can be cleared through browser settings too.
- History is device/browser-local; it is not synchronized across devices or users.

## API limits and audit privacy

- API routes are limited to 60 requests per client address per minute. The limiter is in-memory, resets on restart, and is per process; it is not a shared production rate limiter for multi-worker deployments.
- The client address is used transiently as the limiter key and is not written to logs. Do not rely on forwarded headers unless a trusted-proxy design is explicitly configured.
- Structured audit events include request ID, method, response status and duration only. Request paths, query strings, request bodies and client addresses are deliberately excluded.
- JSON and CSV reports are generated in the user's browser from the latest result. CSV cells are quoted and formula-like values are neutralized.

## Privacy and data sources

- RDAP lookups send the requested domain to the public rdap.org service and may be redirected to an authoritative registry. Returned registration data can be redacted or incomplete.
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
