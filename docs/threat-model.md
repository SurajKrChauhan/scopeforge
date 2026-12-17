# ScopeForge threat model

**Status:** design-level threat model for the current 0.9.0 development release. This document describes intended controls and known gaps; it is not evidence of an independent security assessment, penetration test, or production certification.

## 1. Purpose and security objectives

ScopeForge provides account-backed access to public-data intelligence and authorized, read-only security checks. The security objectives are:

- Keep account credentials, session material, reset/verification tokens, configuration secrets and persistent account data confidential.
- Prevent one account from reading or modifying another account's history or sessions.
- Restrict outbound connections to validated public destinations and reduce SSRF, DNS-rebinding and redirect abuse.
- Bound request, upload, provider and operational resource use.
- Avoid retaining submitted lookup targets, uploaded file contents, passwords, email headers or provider response bodies in account history and routine operational telemetry.
- Preserve service integrity and recoverability through hardened container defaults, backups, monitoring and incident procedures.
- Make the authorized-use boundary explicit: active checks are only for systems the operator owns or is authorized to assess.

## 2. System scope and important data assets

| Asset | Examples | Security concern |
|---|---|---|
| Account identity data | Username, email, user ID, password hash, email-verification state | Account takeover, enumeration, unauthorized disclosure |
| Authentication material | Session tokens, CSRF tokens, reset and verification tokens, optional operator/API and metrics tokens | Theft, replay, privilege escalation |
| Persistent state | SQLite users, sessions, token hashes and activity metadata | Unauthorized read/write, corruption, backup exposure |
| Submitted analysis data | Hostnames, IPs, URLs, email headers, passwords entered into local strength analysis, uploaded files | Sensitive input disclosure, SSRF, resource exhaustion |
| External-provider traffic | DNS resolver queries, RDAP, IP intelligence, DoH, CT and authorized HTTPS inspection | Third-party disclosure, provider abuse, supply-chain/service dependency |
| Runtime configuration | SMTP credentials, Redis URL/hash secret, public URL, trusted proxy settings, CORS origins | Secret leakage, trust-boundary misconfiguration |
| Operational telemetry | Request IDs, method/status/duration, bounded provider and rate-limit metrics | Metadata leakage, high-cardinality or sensitive labels |
| Build and deployment artifacts | Source, dependencies, container image, GitHub Actions logs and backups | Supply-chain compromise, accidental secret exposure |

Routine activity history is designed to store only tool name, status and timestamp per account. It does not store submitted query values or result contents. Uploaded-file analysis is bounded and in-memory; it is not an antivirus scan and does not establish that a file is safe.

## 3. Actors and trust assumptions

- **Unauthenticated internet user:** can reach only the endpoints exposed by the operator; may submit malformed, excessive or adversarial requests.
- **Registered account holder:** can use account-scoped tools and personal history; is not assumed to be trustworthy or authorized to assess every public target.
- **Deployment operator:** controls secrets, public exposure, account policy, backups, firewall rules, proxy trust and monitoring access.
- **Reverse proxy / ingress:** trusted only when its exact address range is configured; it must strip untrusted forwarded headers and set its own.
- **External providers and DNS resolvers:** third parties outside ScopeForge's control. Their availability, correctness, retention and privacy practices may change.
- **Build/dependency ecosystem:** GitHub Actions, package indexes, base images and third-party dependencies are external supply-chain trust dependencies.

Assume the host kernel, deployment platform, TLS termination layer, secret manager and operator-controlled network policy are not compromised. A host/root compromise defeats most application-level controls and is outside the protection boundary of this application.

## 4. Trust boundaries and data flows

1. **Browser to ingress:** browser traffic should use HTTPS. The proxy terminates TLS, applies request/header/time limits, removes client-supplied forwarded headers and forwards requests only from a trusted network.
2. **Ingress to application:** the FastAPI service trusts forwarded protocol/client metadata only from configured proxy addresses. The supplied Compose configuration binds port 8000 to host loopback, but deployment topology can differ.
3. **Browser/API client to account APIs:** public registration, login and recovery flows are distinct from protected tool APIs. Tool APIs require an account session unless the optional operator bearer token is configured. Cookie-authenticated unsafe requests require CSRF validation and a same-origin Origin check.
4. **Application to SQLite volume:** account, session, token-hash and minimal activity metadata are persisted locally. Filesystem/volume and backup access are operator responsibilities.
5. **Application to external network:** provider calls and authorized public-target checks cross an untrusted network boundary. DNS answers are validated; outbound HTTPS uses a pinned resolved address, preserves TLS hostname verification and does not follow redirects in the shared transport. Deployment egress filtering remains a separate required control.
6. **Application to SMTP/Redis/metrics:** optional SMTP and Redis connections use operator-supplied endpoints. Metrics are disabled unless a separate scrape token is configured and should remain on a private monitoring network.
7. **Source to build/deployment:** CI installs declared dependencies, runs tests and static analysis, builds a container image and runs a health smoke test. CI success is not a substitute for image provenance review, runtime configuration review or deployment testing.

## 5. Existing security controls

- Passwords are stored as salted scrypt hashes, not plaintext. Session and one-time recovery/verification tokens are stored as hashes; sessions and one-time tokens expire and are revocable/consumable.
- Session cookies are HttpOnly, SameSite=Strict and Secure when HTTPS is recognized or explicitly configured. Unsafe cookie-authenticated requests require a session-bound CSRF token and same-origin Origin.
- Account history queries and destructive actions are scoped by authenticated account ID. Account deletion cascades dependent records.
- Tool APIs require an account session by default. The optional operator bearer token is a shared single-operator access gate, not role-based authorization.
- Login, recovery and verification flows have process-local throttling. API throttling can use optional Redis-backed shared limits; configured Redis failure is fail-closed.
- API request bodies and uploaded files are bounded. Uploaded-file analysis is performed in memory and only basic metadata/signature/hash is returned; this is not malware scanning.
- Outbound hostname resolution rejects the whole answer set if any address is non-public. HTTPS inspection pins the connection to a validated IP while retaining hostname SNI/certificate verification. Redirects are not followed by the shared transport.
- CORS is disabled by default; explicit exact origins are required for a separate browser frontend. Security headers, request IDs and privacy-limited metrics are implemented.
- Docker Compose uses a read-only root filesystem, drops Linux capabilities, enables no-new-privileges, uses a non-root container user, and persists SQLite in a named volume. The published port is bound to host loopback by default.
- Backup/restore, log-retention, incident-response and outbound-egress policy guidance are documented. Dependency audit and CodeQL run in GitHub Actions.

## 6. Threats, abuse cases and mitigations

| Threat / abuse case | Potential impact | Existing mitigation | Residual risk / operator action |
|---|---|---|---|
| Credential stuffing, brute-force login or account enumeration | Account takeover or user discovery | Password hashing, login throttling, generic recovery/verification responses, email verification | Login/recovery throttles are process-local; enforce shared edge limits, MFA/access policy where available, and monitor abuse |
| Session theft, replay or CSRF | Unauthorized account actions | Hashed random sessions, expiry/revocation, HttpOnly/SameSite cookies, CSRF token and Origin validation | XSS, compromised devices, browser extensions and TLS/proxy mistakes can still expose or misuse sessions; deploy HTTPS and maintain CSP/dependencies |
| Cross-account history/session access | Private account metadata disclosure or destructive actions | Account-scoped database queries and ownership tests | No independent authorization audit yet; maintain regression tests for every new account-owned resource |
| Public self-registration or missing role separation | Unauthorized users gain ordinary account access; users may misuse public lookup tools | Account sessions required for tools; documented warning to disable/restrict public registration before public multi-user deployment | RBAC, organization/tenant roles, approval workflows and per-feature authorization are not implemented |
| SSRF to loopback, private networks, cloud metadata or internal services | Access to internal endpoints or credentials | Global-unicast validation, DNS answer-set rejection, pinned HTTPS, redirect rejection | Network-layer egress deny rules are deployment-specific and not automatically installed; apply and verify firewall/gateway policy from the container network |
| DNS rebinding, mixed DNS answers or IPv6 transition encodings | Bypass of destination checks | Resolve-once pinned transport, reject mixed unsafe answers, reject NAT64/6to4/Teredo and mapped addresses | DNS resolver behavior, unusual network translation and deployment routing still require testing; maintain egress filtering and regression tests |
| Malicious redirect or provider-controlled URL | Follow-on request to an unvalidated host | Shared transport does not follow redirects; callers reject redirects | Every new HTTP integration must use the shared safe transport or implement equivalent validation and bounded responses |
| Abusive scans or unauthorized target checks | Harm to third-party systems, legal/contractual exposure, provider blocks | Public HTTPS-only constrained checks, rate limits, safety policy and operator authorization requirement | Public targets are not proof of consent; operator must restrict access, obtain authorization and monitor usage |
| Oversized bodies, files, slow requests or expensive DNS/provider work | Memory, CPU, thread or availability exhaustion | Request/upload caps, bounded response sizes/timeouts, rate limiting, provider cache/circuit breaker | Reverse-proxy limits, connection/time limits, capacity planning and shared throttling are required; process-local controls do not coordinate all replicas |
| Malicious uploaded file or crafted email/header input | Parser abuse, resource exhaustion or sensitive data exposure | Bounded in-memory metadata analysis and offline parsing; no file persistence | Not malware scanning or sandboxing; do not execute uploads, and do not submit sensitive content to an untrusted instance |
| SMTP/Redis endpoint compromise or misconfiguration | Credential exposure, mail abuse, limiter bypass or service outage | Optional configuration validation, production Redis TLS requirement, fail-closed shared API limiter | Restrict exact endpoints/ports, protect credentials, use private networking and rotate secrets |
| Database/backup theft or corruption | Account-data disclosure or service loss | SQLite foreign keys, owner-only backup permissions, integrity/schema validation, atomic restore procedure | Encrypt storage/backups, restrict volume access, test restore, and define retention/deletion policy |
| Metrics/log disclosure or cardinality abuse | Operational metadata leakage or monitoring exhaustion | Metrics disabled by default, token-protected, bounded labels, privacy-safe audit events | Keep metrics/logging private, rotate credentials, restrict operator access and validate collector retention |
| Reverse-proxy trust misconfiguration | Spoofed client/protocol headers, insecure cookies, incorrect rate-limit identity | Exact trusted-forwarded-header configuration documented; loopback Compose binding | Validate actual proxy IP/CIDR, header rewriting, TLS and client identity behavior after every topology change |
| Dependency, CI action, base image or maintainer compromise | Malicious code or compromised release artifact | Dependency audit, CodeQL, tests, Docker build and Dependabot | Pin/review actions and base images, inspect updates, use provenance/signing and least-privilege release permissions |
| Host, container runtime, cloud control plane or operator account compromise | Full service/data/secret compromise | Non-root container, dropped capabilities, read-only root, no-new-privileges, network guidance | Outside application trust boundary; patch host/runtime, restrict admin access, MFA, backups and incident response |

## 7. Explicitly unsupported security claims

ScopeForge does **not** currently provide or guarantee:

- Production certification, a completed independent penetration test, or a formal compliance attestation.
- Multi-factor authentication, role-based access control, organization/tenant administration or approval-based target authorization.
- Automatic host/cloud firewall installation or a portable Compose-enforced outbound FQDN allowlist.
- Malware detection, safe execution or content sanitization for uploaded files.
- Guaranteed privacy or non-retention by third-party providers and DNS resolvers.
- Global rate limiting for every authentication/recovery flow across all workers and replicas.
- Protection against a compromised host, container runtime, browser, reverse proxy, operator account or external provider.

## 8. Residual-risk priorities and release gates

Before any public or multi-user production deployment:

1. Restrict registration and ingress to the intended audience; add an explicit account/role/target-authorization model before offering multi-user access to sensitive capabilities.
2. Apply and verify default-deny IPv4/IPv6 egress rules and FQDN-aware provider/target policy at the host, CNI, cloud firewall or egress gateway.
3. Complete deployment TLS validation, reverse-proxy trust review, security-header/cookie verification and external TLS configuration testing.
4. Run an authorized penetration test against a staging deployment with written scope; remediate findings and retest.
5. Verify shared edge rate limits, Redis/SMTP restrictions, backup encryption/access, restore drills, monitoring privacy and incident-response ownership.
6. Review dependency/action/image provenance, pin or otherwise govern build inputs, and maintain a vulnerability response process.

## 9. Authorized testing boundaries

Testing must use a deployment and targets owned by the tester or explicitly covered by written authorization. Use synthetic private/metadata test destinations and firewall counters to verify denial; do not retrieve cloud credentials or probe third-party internal networks. Record scope, dates, tools, source addresses, findings and remediation evidence without retaining secrets or unnecessary personal data.

## 10. Review cadence

Review this model whenever authentication, account data, outbound networking, providers, uploads, deployment topology, telemetry or build/release processes materially change, and at least before each production release. The document should be updated alongside code and tests so stated mitigations remain accurate.
