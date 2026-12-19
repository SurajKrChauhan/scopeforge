# ScopeForge deployment security checklist

ScopeForge is still a security-hardened development project, not a production-certified identity or OSINT service. Complete this checklist and run a deployment-specific review before exposing an instance to the public internet.

## Network boundary

- Keep the application private behind a maintained reverse proxy or trusted ingress.
- The supplied Compose example binds port 8000 to host loopback (127.0.0.1), so it is not directly exposed on every host interface. If the proxy runs in another container, use a private Docker network and do not publish the application port publicly.
- Expose only HTTPS on the proxy. Redirect HTTP to HTTPS and enable HSTS at the TLS-terminating proxy after confirming the domain is HTTPS-only.
- Configure the proxy's request-body limit (at least as strict as the application's 5 MiB upload cap plus multipart framing), header limits, connection limits, and request/read timeouts.
- The proxy must remove client-supplied Forwarded and X-Forwarded-* headers and write its own trusted values. Never trust forwarded headers from arbitrary internet clients.

## Uvicorn forwarded-header trust

- Uvicorn proxy-header handling is enabled by default in the supplied launch command; its trust boundary is controlled by FORWARDED_ALLOW_IPS.
- Set FORWARDED_ALLOW_IPS to the exact proxy IP or tightly scoped proxy CIDR. The example defaults to 127.0.0.1 for a host-local reverse proxy. Do not use * on a publicly reachable service.
- If the proxy is a container, determine its stable private address/network and configure the narrowest possible trusted range. Do not copy the host-loopback example blindly into a different network topology.
- Correct trusted HTTPS forwarding allows the application to recognize the original request scheme and issue Secure session cookies. Verify the browser receives Secure, HttpOnly, and SameSite=Strict on the session cookie in the deployed environment.

## CORS

- Same-origin dashboard deployments need no CORS configuration; leave SCOPEFORGE_CORS_ORIGINS empty.
- For a separately hosted browser frontend, configure a comma-separated allowlist of exact origins, including scheme and optional port, e.g. https://app.example.com.
- Wildcard origins, paths, credentials in origin URLs, and malformed values are rejected at startup. Credentials are enabled only with the explicit origin allowlist.
- CORS is a browser policy, not authentication or authorization. Keep account sessions, CSRF validation, and API authentication enabled.

## Secrets and account protection

- Store API tokens, SMTP credentials and database credentials in deployment secrets/environment settings, never in Git.
- Use a long random SCOPEFORGE_API_TOKEN if the optional operator token is enabled.
- Use a public HTTPS SCOPEFORGE_PUBLIC_URL and test password-reset and email-verification delivery end-to-end.
- Restrict database volume access and establish encrypted backups plus a tested restore process.
- Disable public self-registration or place it behind an access policy before operating a public multi-user instance; role-based access control is not implemented.

## Operational controls still required

- For multiple workers or replicas, configure shared API rate limiting with SCOPEFORGE_RATE_LIMIT_REDIS_URL and a unique SCOPEFORGE_RATE_LIMIT_HASH_SECRET (at least 32 random characters). Production requires a TLS-protected rediss:// endpoint. The Redis-backed API limiter is atomic across workers; login/recovery throttles remain process-local and still require trusted-edge shared throttling. If Redis is unavailable, API requests fail closed with HTTP 503 rather than silently reverting to per-process limits.
- Restrict outbound network access and continue SSRF/DNS-rebinding hardening before allowing untrusted users to submit URLs.
- Pin and audit dependencies, scan container images, monitor security advisories, and rotate secrets on a documented schedule.
- Configure the optional token-protected Prometheus endpoint only on a private monitoring network; store its separate scrape token as a deployment secret and configure Alertmanager notification credentials outside Git. Review the starter rules in deploy/prometheus/alerts.yml.
- Establish deployment log retention/access controls, incident response, privacy disclosures, and data-retention policies. Metrics do not replace protected operational logs.
- Run a threat model, penetration test, TLS configuration test, backup/restore test, and deployment-specific security review.

## Container runtime resource and privilege limits

The supplied Compose service runs as the non-root scopeforge user from the image, uses a read-only root filesystem, drops all Linux capabilities, enables no-new-privileges, and mounts only the persistent data volume writable. The Compose profile also caps the process count at 128, memory at 512 MiB, CPU at 1.0 core, and open files at 1,024 soft / 2,048 hard. The temporary filesystem is capped at 64 MiB and mounted with noexec, nosuid, and nodev.

Treat these resource values as conservative starting limits, not universal sizing guarantees. Measure the authorized workload and adjust deliberately if legitimate provider concurrency or report generation requires more capacity. Keep a finite process, memory, CPU and file-descriptor ceiling; validate the final rendered configuration with docker compose config before deployment. These Compose settings apply to deployments using the supplied file and do not automatically harden separately orchestrated deployments.

## Smoke tests after deployment

1. HTTP requests redirect to HTTPS; direct access to the application port from the public internet fails.
2. The browser session cookie includes Secure, HttpOnly, and SameSite=Strict.
3. A browser request from an unlisted origin receives no permissive CORS headers; a listed origin receives the exact Access-Control-Allow-Origin.
4. Requests without a valid account session are rejected for protected tools.
5. Cookie-authenticated unsafe requests without a valid CSRF token and same-origin Origin are rejected.
6. Oversized API bodies and file uploads return HTTP 413.
7. Confirm proxy and application logs contain no passwords, tokens, request bodies, submitted targets, or client IP addresses unless a documented lawful operational need requires them.

## Log handling and incident response
- Apply the retention and access policy in the operations guide (Deployment log retention and access policy); the supplied Compose rotation is size-based (10 MiB per file, three files), not a time-based retention guarantee.
- Restrict centralized logs and dashboards to named operators on private networks, protect collector credentials as secrets, and test rotation/deletion of local and exported copies.
- Use the incident-response runbook for provider, Redis, abuse, secret-exposure, availability and database-integrity incidents. Keep the shared API limiter fail-closed during Redis outages.
- Do not collect or retain request bodies, submitted targets, credentials, cookies, authorization headers or raw provider errors in operational logs.

## Outbound target validation
- Public HTTPS fetches resolve hostnames once per connection attempt, reject the entire DNS answer set if any address is unsafe, and connect to the validated IP while preserving the original hostname for TLS SNI and certificate verification.
- Redirects are not followed by the shared HTTPS transport. RDAP and web-inspection callers reject 3xx responses rather than making a second request to an unvalidated destination.
- The outbound address policy rejects non-global, reserved, multicast and IPv4-mapped destinations, plus IPv6 NAT64, 6to4 and Teredo transition ranges. This prevents transition-address encodings from bypassing ordinary private-address checks.
- Keep deployment-level egress filtering enabled as defense in depth. Application validation is not a substitute for host/firewall/cloud-network controls; allow only required public provider traffic and block loopback, private, link-local, metadata-service and control-plane ranges.

## Outbound egress enforcement

Use the [outbound egress policy guide](egress-policy.md) to configure host/container/cloud firewall controls, an FQDN-aware egress gateway, and a deployment verification checklist. Compose does not enforce outbound destination policy by itself. Validate the policy from the container network namespace before exposing the service; preserve application-level destination validation as defense in depth.

## Threat model

Review the [ScopeForge threat model](threat-model.md) before public deployment and whenever authentication, data flows, providers, outbound networking or deployment topology changes. It documents current controls and known gaps; it is not an independent penetration test or production certification.

## Security regression tests and staging assessment

Use the [security regression testing plan](security-regression-testing.md) to run local automated checks and prepare a separately authorized staging assessment. Passing CI is not an external penetration test or deployment certification.

## Reference TLS reverse proxy

A hardened Nginx example is provided at [deploy/nginx/scopeforge.conf](../deploy/nginx/scopeforge.conf). It redirects HTTP to HTTPS, permits TLS 1.2/1.3 only, disables TLS session tickets, sets baseline browser security headers, bounds request size/timeouts, and forwards the HTTPS scheme to the loopback-bound application.

Before use:

- Replace the example hostname and install valid certificate/key files; never commit private keys.
- Use a maintained Nginx release that supports the included HTTP/2 syntax.
- Keep the application port private and reachable only from the trusted proxy.
- Set FORWARDED_ALLOW_IPS to the actual proxy peer address seen by Uvicorn (the example assumes a host-local proxy).
- Verify certificate chain, hostname, validity, renewal, and external TLS protocol/cipher posture with an authorized deployment check.
- HSTS is enabled in the example. Use it only after HTTPS is fully operational for the hostname; do not add includeSubDomains or preload until every affected subdomain is HTTPS-ready.

The automated test checks that the reference file retains its baseline directives. It does not parse Nginx syntax, inspect a live certificate, prove the deployed proxy uses this file, or perform an external TLS scan. Run nginx -t after adapting the file and verify the actual staging deployment.

## Container image vulnerability scanning

The Container Image Vulnerability Scan workflow builds the application image locally for pushes, pull requests, a weekly schedule, and manual runs. Trivy checks operating-system packages and installed application libraries, creates a SARIF report for GitHub code scanning, and fails the job when fixable HIGH or CRITICAL findings are present. Unfixed findings are reported according to scanner output but do not block this initial gate; review them and track remediation rather than treating them as safe.

The scan uses a pinned GitHub Action and a pinned Trivy version. It does not publish the image, deploy it, or replace the Python dependency audit and release SBOM. Review findings in the repository's Security / code scanning area and rebuild after updating affected base images or dependencies.

## Container scan evidence and retention

Each container scan attempts to retain the Trivy SARIF and JSON vulnerability reports, a CycloneDX SBOM generated from the exact locally built image, and metadata identifying the repository, commit and workflow run. The workflow uploads these as a uniquely named GitHub Actions artifact with a 30-day retention request, including when the later vulnerability gate fails, provided report files were produced. SARIF is also submitted to GitHub code scanning. Artifact retention is controlled by repository/org GitHub Actions retention policy and is not an immutable archive or a substitute for an approved long-term evidence store. Review and download artifacts from the exact workflow run when investigating a finding.

## Container vulnerability triage

See [container vulnerability triage](container-vulnerability-triage.md) for the Debian baseline, the separate Alpine runtime evaluation in draft PR #10, exact workflow evidence, and the compatibility/staging acceptance gates. The recorded counts are tied to specific scanned revisions and must be refreshed after each rebuild.
