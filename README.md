# ScopeForge

**Ethical OSINT & Reconnaissance Toolkit**

ScopeForge is an open-source, modular toolkit for ethical research, network intelligence, domain analysis, and authorized security investigations.

> **Status:** Early development (v0.4.0). The dashboard and API are being built incrementally. Automated CI is configured; check the Actions tab for the latest test result.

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
| Robots.txt inspector | Reads a public site's robots.txt and extracts declared sitemap URLs without crawling them. |\n| Domain registration (RDAP) | Retrieves public registration events, status and nameservers via rdap.org. |\n| Website metadata | Extracts title, description, author, canonical and Open Graph metadata from public HTTPS pages. |\n| File metadata | Inspects uploaded file name, size, basic signature and SHA-256 in memory; does not extract embedded EXIF. |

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

## Run tests

```bash
pytest -q
```

GitHub Actions runs the test suite on pushes and pull requests to `main`.

## Web inspection safety note

Web inspection accepts HTTPS URLs on standard port 443, rejects credentials and non-global IP destinations during DNS preflight, and does not follow redirects. DNS can change between preflight and connection (DNS rebinding); this is defense-in-depth, not a complete SSRF boundary. Run the service with outbound network restrictions or in an isolated environment if exposing it to untrusted users. Sitemap URLs are extracted but not fetched.

## Privacy and data sources\n\n- RDAP lookups send the requested domain to the public rdap.org service and may be redirected to an authoritative registry. Returned registration data can be redacted or incomplete.\n- Website metadata inspection fetches the submitted public HTTPS page using the same restrictions as web inspection. Metadata is publisher-controlled and is not verified fact.\n- File metadata inspection accepts uploads up to 5 MB, calculates a SHA-256 hash in memory, and does not save uploaded contents or extract embedded EXIF/document metadata. Do not upload confidential files to a remotely hosted instance.

- Public IP lookup sends the submitted public IP to [ipwho.is](https://ipwho.is/).
- DNS lookup uses the machine's configured DNS resolver.
- Reverse DNS uses the system resolver.
- TLS inspection connects to the supplied hostname on standard HTTPS port 443 and verifies the certificate.
- Password analysis and email-header parsing run locally in the API process. Do not submit passwords you actively use or sensitive email contents to a server you do not control.

## Responsible use

Use ScopeForge only for lawful research and systems you own or are explicitly authorized to assess. Do not use it to stalk, dox, harass, bypass access controls, or collect personal data without a legitimate lawful basis. Users are responsible for applicable laws and third-party service terms.

## License

Apache License 2.0. See [LICENSE](LICENSE).
