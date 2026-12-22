# ScopeForge Roadmap

A feature is complete only after implementation, automated tests, and documentation. This roadmap distinguishes the current foundation from future work.

## Foundation
- [x] FastAPI application and health endpoint
- [x] Public IP lookup using ipwho.is
- [x] Reject non-global IP addresses in public IP lookup
- [x] Initial IP validation tests
- [x] Dark responsive web dashboard
- [x] DNS record lookup (A, AAAA, MX, NS, TXT, CAA)
- [x] Reverse DNS lookup for public IPs
- [x] TLS certificate inspection on HTTPS port 443
- [x] Offline password-strength heuristic
- [x] Offline email-header parser
- [x] GitHub Actions test workflow
- [x] Confirm CI run is green for foundation and expand integration tests
- [x] HTTP security-header inspection for public HTTPS websites
- [x] Robots.txt inspection and sitemap URL extraction

## Next modules
- [x] Passive email-domain posture review (SPF, DMARC, MX, CAA and optional DKIM selector)
- [x] Reject mixed public/private DNS answers and non-global IPv4/IPv6 destinations in outbound target preflight
- [x] Normalize IDN hostnames before outbound hostname validation
- [x] Pin TLS inspection to an already-validated resolved IP while retaining hostname SNI/certificate verification
- [x] Disable RDAP redirects and cap RDAP response size
- [x] Pin web-inspection and RDAP HTTPS connections to validated DNS answers while preserving TLS hostname verification
- [x] Add process-local RDAP provider request spacing, bounded TTL caching and automated tests
- [x] Domain registration lookup using RDAP with public-data caveats
- [x] Basic uploaded-file metadata and SHA-256 analysis (5 MB cap; in-memory only)
- [x] Browser-based JSON and CSV report downloads
- [x] Website metadata extraction for public HTTPS pages
- [x] In-memory API rate limiting (60 requests per client per minute)
- [x] Bounded API request bodies (1 MiB default; bounded multipart envelope) and explicit 5 MiB file upload limit with 413 responses
- [x] Privacy-safe structured request audit events
- [x] Compare DNS answers across Cloudflare and Google DoH
- [x] Passive certificate-transparency subdomain discovery (no active scanning)
- [x] Point-in-time TLS certificate expiry summary
- [x] Combined domain security posture report with partial-result handling

## Later
- [x] Legacy opt-in browser-local history (metadata only; superseded by account history)
- [x] SQLite account/session foundation with scrypt password hashing and hashed, expiring bearer sessions
- [x] Require account sessions for tool APIs; retain optional operator token
- [x] Add SQLite-backed per-user activity history with individual delete, clear-all and 1,000-entry cap
- [x] Add dashboard controls to view, refresh, delete and clear account history
- [x] Process-local login throttling (five failed attempts per IP per 15 minutes) with automated tests
- [x] Authenticated password change with revocation of all previous sessions
- [x] Account session listing with current-session indicator and account-scoped single/other-session revocation
- [x] One-time password reset links with hashed tokens, 30-minute expiry, single-use enforcement, session revocation and configurable SMTP delivery
- [x] Registration email verification with hashed one-time tokens, 24-hour expiry, resend invalidation and login gating
- [x] Modular provider adapter contract, registry, opt-in configuration and ipwho.is adapter tests
- [x] Ordered public IP provider fallback with optional ipapi.co adapter
- [x] Provider health counters and process-local circuit breaker
- [x] Bounded five-minute in-memory public IP result cache with copy-safe reads
- [x] Authenticated read-only provider operations dashboard with health, request, failover and cache metrics
- [x] Explicit CORS origin allowlist (disabled by default; wildcard rejected)
- [x] Localhost-only Compose port binding and trusted forwarded-header configuration example
- [x] Reverse-proxy/HTTPS deployment security checklist
- [x] Container deployment guide, Compose validation and runtime health smoke test in CI
- [x] Accessibility and mobile UI improvements: skip navigation, labelled controls, live status announcements, Escape-to-close and focus restoration, visible keyboard focus, reduced-motion support, and compact mobile layouts

## Production security hardening
- [x] Bound process-local login, password-reset and email-verification limiter state; periodically prune expired client buckets and test capacity eviction

## Safety requirements
- Only public, consent-based data sources.
- Active checks only for assets the operator owns or is authorized to assess.
- Never expose API keys in the browser or commit secrets.
- Avoid doxxing, stalking, private-account enumeration, and unauthorized personal-data collection.
- Every external integration must document its data flow, terms, limits, and privacy implications.

## Account privacy controls
- [x] Download a privacy-safe JSON export of account profile and activity metadata
- [x] Permanently delete an account after current-password confirmation, cascading dependent sessions and activity
- [x] Dashboard controls, CSRF protection, automated ownership/deletion tests and documentation

## API developer experience
- [x] Add descriptive OpenAPI tag groups, project contact and Apache-2.0 license metadata
- [x] Document account/operator authentication, cookie CSRF requirements, rate limits and request IDs
- [x] Add copy-ready API quickstart examples and an endpoint-group reference
- [x] Add automated OpenAPI metadata and request-ID response tests

## Observability and operations
- [x] Separate process liveness from persistent-storage readiness probes
- [x] Return generic readiness failures without leaking internal database details
- [x] Add automated readiness success/failure tests
- [x] Document health-probe behavior and privacy-safe request-ID troubleshooting

## Automated security testing
- [x] Add a dedicated GitHub Actions dependency vulnerability audit for the Python requirements
- [x] Add scheduled and manually triggerable security scans
- [x] Add CodeQL static analysis for Python and JavaScript/TypeScript
- [x] Document security workflow behavior and remediation expectations

## Automated dependency updates
- [x] Configure weekly Dependabot updates for Python dependencies
- [x] Configure weekly Dependabot updates for GitHub Actions
- [x] Group minor and patch updates to reduce pull-request noise
- [x] Label dependency pull requests for easier review

## Release readiness
- [x] Centralize the application version and verify it through the health endpoint
- [x] Add OCI version, license and source metadata to Docker images
- [x] Document the release checklist and security vulnerability reporting process
- [x] Add a contributor pull-request checklist

## Session lifecycle hardening
- [x] Cap active sessions per account and prune long-expired/revoked session records on issuance
- [x] Add regression tests for session limits and retention cleanup

## Recovery-token lifecycle hardening
- [x] Prune expired and long-consumed password-reset/email-verification token records during token issuance
- [x] Keep a 30-day operational retention window and preserve recent records
- [x] Add automated regression coverage for both token tables

## Production cookie configuration hardening
- [x] Set Secure on session and CSRF cookies when the public deployment URL uses HTTPS, including TLS-terminating proxy deployments
- [x] Provide an explicit secure-cookie override for deployments without a public URL setting
- [x] Apply matching Secure attributes when clearing cookies and add regression coverage

## Production configuration and secret hardening
- [x] Add startup validation for deployment mode, weak operator secrets, public HTTPS origin, Secure-cookie posture and trusted proxy configuration
- [x] Reject partial or conflicting SMTP settings without exposing credential values
- [x] Add automated configuration regression tests and document production environment settings

## Database backup and restore hardening
- [x] Add a consistent SQLite online-backup utility with owner-only backup file permissions
- [x] Verify SQLite integrity and required account tables before accepting a backup
- [x] Restore only validated backups using atomic replacement while the application is stopped
- [x] Add automated backup, restore, corruption-rejection and schema-validation tests
- [x] Document safe Docker Compose backup, verification and restore procedures

## Distributed operations and monitoring
- [x] Add optional Redis-backed atomic API rate limiting shared across workers and replicas
- [x] Hash client identifiers before storing shared rate-limit keys and fail closed when the configured backend is unavailable
- [x] Validate shared-rate-limit configuration and document deployment, privacy and outage behavior
- [x] Add token-protected Prometheus metrics for API errors, latency, throttling, provider health and backend availability; provide starter alert rules
- [x] Define deployment log retention, access controls and operational incident-response procedures

## Advanced security hardening
- [x] Harden outbound destination classification against reserved and IPv6 transition ranges; share the policy across DNS resolution, reverse DNS and pinned HTTPS requests
- [x] Document a deployment-level outbound egress policy, required traffic inventory, deny boundary, enforcement architecture and host/container/cloud firewall verification checklist (deployment-specific rules must still be applied by the operator)
- [x] Document trust boundaries, data assets, abuse cases, current mitigations and residual risks; link the threat model from deployment guidance
- [ ] Complete an authorized penetration test and remediate findings (requires a separately authorized staging assessment)
- [x] Add a hardened Nginx TLS reverse-proxy reference configuration and automated baseline-directive regression test (live certificate/proxy validation remains a deployment-stage task)
- [x] Add security regression tests for account isolation, CSRF, outbound URL/redirect controls, response bounds and request limits; document the authorized staging assessment plan

## Production readiness and release validation
- [x] Add automated regression checks that application version, Dockerfile default and changelog stay aligned
- [x] Derive the CI Docker image version from the application's single source of truth and verify the OCI version label
- [ ] Perform a real staging deployment smoke test for HTTPS proxy, readiness, authentication, SMTP and backup/restore (requires operator-provided staging environment)
- [ ] Complete the separately authorized staging penetration test

## Tagged release validation
- [x] Validate semantic version tags against the single application version and a matching changelog release section
- [x] Run tests, JavaScript syntax checks, dependency audit, Compose validation and Docker image metadata checks on tagged releases
- [x] Smoke-test container liveness and persistent-storage readiness before considering a tag validated
- [ ] Publish a GitHub Release and deploy a validated tag only after operator approval and staging sign-off

## Release packaging and artifact integrity
- [x] Package tagged source and Docker image archives as CI artifacts without publishing them to a registry
- [x] Generate a CycloneDX SBOM for Python requirements and verify SHA-256 checksums for all release candidate files
- [x] Reject secret/local-state path patterns in the packaged source archive and retain candidate artifacts for 30 days
- [ ] Publish artifacts with an approved GitHub Release after staging sign-off

## Release provenance and verification
- [x] Generate Sigstore-backed SLSA build provenance for tagged release candidate artifacts
- [x] Verify each source, image archive, SBOM and checksum artifact against the expected repository workflow identity
- [x] Provide a consumer-side helper to verify SHA-256 manifests and expected GitHub workflow attestations
- [ ] Exercise independent verification against a downloaded artifact from a completed tagged release

## Release consumer verification hardening
- [x] Reject artifact paths outside the checksum-manifest directory before provenance verification
- [x] Verify GitHub CLI attestation failures propagate as non-zero helper failures without a success message
- [x] Add integration tests for both failure paths using temporary files and a stub CLI

## Release artifact retention and consumer download hardening
- [x] Give each release candidate artifact a tag, workflow run ID and run-attempt-qualified name.
- [x] Keep an explicit 30-day retention request, fail on missing files and exclude hidden files from the upload.
- [x] Document exact-run download commands and verify the checksum manifest separately from its payload files.
- [ ] Independently download and verify artifacts from an operator-approved successful tagged release.

## Release candidate reproducibility and build consistency
- [x] Package source archives with commit-derived Git metadata and timestamp-free gzip compression.
- [x] Add a byte-for-byte integration test proving repeated source packaging from the same commit is identical.
- [x] Embed and verify the exact Git revision in the Docker image OCI metadata.
- [x] Pin the official multi-platform Python 3.11 slim base image to its verified manifest-list SHA-256 digest.
- [x] Lock direct and transitive Python application/test dependencies with SHA-256 hashes; enforce the lock in Docker, Tests, Security and tagged Release workflows (container image byte-for-byte reproducibility remains unclaimed).

## Dependency lock freshness monitoring
- [x] Add a weekly and change-triggered dependency lock freshness check using pinned pip and pip-tools versions
- [x] Fail closed when requirements.lock is stale or cannot be installed with SHA-256 hash enforcement
- [x] Document the review-and-regenerate process; do not silently rewrite or auto-merge dependency changes

## Python dependency hash-lock preparation
- [x] Add a Python 3.11 lock-generation workflow using a pinned pip-tools resolver and SHA-256 package hashes.
- [x] Verify the generated candidate installs with pip hash enforcement and upload it for review.
- [x] Retrieve, review and commit requirements.lock; adopt hash-enforced installation and locked dependency auditing/SBOM generation across Docker and CI.

## Container runtime hardening
- [x] Run the image as a dedicated non-root user with a read-only root filesystem and all Linux capabilities dropped
- [x] Enforce no-new-privileges and bound process count, memory, CPU, open files and temporary storage in the supplied Compose deployment
- [x] Add regression coverage and deployment guidance for the runtime security boundary

## Container image security
- [x] Build the container image in CI and scan OS/application-library vulnerabilities on pull requests, main-branch pushes, weekly schedule and manual dispatch
- [x] Upload Trivy SARIF findings to GitHub code scanning and fail CI for fixable HIGH/CRITICAL findings
- [x] Retain per-run Trivy SARIF/JSON reports and a CycloneDX SBOM for the exact built image as uniquely named 30-day CI artifacts; validate report structure and record commit/run metadata
- [x] Review the Debian scan evidence and remove the fixed-vulnerable build-only pip installer from the runtime image.
- [x] Rebuild and rescan the Debian image; verify pip is absent and container smoke checks pass.
- [x] Evaluate a pinned official Python 3.11 Alpine 3.25 runtime in draft PR #10; its recorded Trivy scan reports zero OS and Python package findings.
- [ ] Complete Alpine musl/wheel compatibility, runtime security and authorized staging validation before deciding whether to replace the Debian base image.
- [ ] Reassess Debian HIGH findings if the Debian base image remains in use.

- [x] Resolve the historical ARM64 Alpine scan gate recorded in run `50343252039`: a later exact-image dual-architecture scan (run `50651888900`) reports zero OS/Python vulnerability records on both architectures; keep the blocking gate enabled for future scans.


### Multi-architecture base-image evaluation update
- [x] Evaluate an isolated Amazon Linux 2023 + Python 3.11 candidate on AMD64 and ARM64.
- [x] Verify non-root, read-only-root, tmpfs write access, dropped capabilities, no-new-privileges and health checks on both architectures.
- [x] Scan both exact candidate images with Trivy v0.69.3: zero OS and Python package vulnerability records on AMD64 and ARM64 in the recorded run 50360386855.
- [x] Retain per-architecture Trivy reports and CycloneDX SBOMs (artifacts 17254933897 and 17254209683).
- [x] Document the operator-run Amazon Linux staging acceptance gates in [amazon-linux-staging-acceptance.md](amazon-linux-staging-acceptance.md).
- [ ] Complete authorized staging deployment, compatibility, persistence, backup/restore and operational acceptance for the Amazon Linux candidate.
- [ ] Obtain explicit operator approval before changing the production Dockerfile, merging PR #10 or promoting the image.

Latest production-image scan run 50364307320 still fails its Alpine ARM64 HIGH/CRITICAL gate (BusyBox CVE-2026-124747 and SQLite CVE-2026-119586); AMD64 passes. This is separate from the successful Amazon Linux evaluation. Keep the gate enabled and retain the Alpine findings as unresolved until a fresh exact-image scan passes. See [container vulnerability triage](container-vulnerability-triage.md) for exact evidence.


## Latest container candidate verification (2026-12-18)
- [x] Recheck all workflows on PR #10 head `ba45a1af9d91429dbd0df777618ae71cc2f25a58`; Tests, Security, multi-architecture compatibility, Alpine package diagnostic, Debian evaluation and Amazon Linux evaluation completed successfully.
- [x] Confirm the exact production-image scan still fails only on Alpine ARM64 fixable HIGH findings; AMD64 passes.
- [x] Confirm both tested pinned Alpine ARM64 candidates still expose BusyBox `1.38.0-r9` and SQLite `3.54.1-r0` with no newer APK repository candidate.
- [x] Record the latest exact-run evidence in [container vulnerability triage](container-vulnerability-triage.md).
- [ ] Run the documented Amazon Linux 2023 staging acceptance checklist in an operator-authorized staging environment; CI evaluation is not a staging deployment.
- [ ] Repeat vulnerability scanning against the exact image digest selected for staging and retain the reports/SBOM.
- [ ] Obtain explicit operator sign-off before changing the production Dockerfile, merging PR #10, or promoting/releasing an image.


## Staging preflight automation
- [x] Add a manually triggered, HTTPS-only, non-invasive staging smoke workflow for health, persistent-storage readiness, security headers/HSTS and unauthenticated protected-API rejection.
- [x] Document the workflow's exact scope and limitations in the Amazon Linux staging acceptance checklist.
- [ ] Run the preflight against an operator-authorized staging origin and complete the remaining manual acceptance checklist.


## Latest container verification follow-up (2026-12-18)
- [x] Recheck PR #10 head `b43c5e10f2082c7e86d5eb1bd2f9f4e1564fe8ea`: Tests, Security and multi-architecture runtime compatibility passed.
- [x] Confirm the Amazon Linux 2023 evaluation passed on AMD64 and ARM64, including hardened runtime checks and the blocking fixable HIGH/CRITICAL scan gate (run 50370456489; evidence artifacts 17259836744 and 17260622546).
- [x] Confirm the production-image scan remains blocked on Alpine ARM64 (run 50370456632); the same BusyBox CVE-2026-124747 and SQLite CVE-2026-119586 findings remain. AMD64 passed.
- [x] Record exact run IDs, candidate digest, artifacts and remaining blockers in [container vulnerability triage](container-vulnerability-triage.md).
- [ ] Obtain an operator-authorized staging origin and perform the documented HTTPS preflight.
- [ ] Complete the full Amazon Linux staging acceptance checklist, including image digest verification, authentication/CSRF, SMTP, persistence, backup/restore, compatibility, monitoring and rollback.
- [ ] Repeat the vulnerability scan against the exact staging image digest and obtain written operator sign-off before proposing any production Dockerfile change or merging PR #10.

The Amazon Linux result is an evaluation-only point-in-time result; it does not mean staging or production deployment has occurred. Keep PR #10 draft and do not weaken the Alpine vulnerability gate.


### Repeat ARM64 scan blocker — 2026-12-18
- [x] Investigate the single failed workflow on PR head `b6b9ce7`: Container Image Vulnerability Scan run `50373287892`.
- [x] Confirm AMD64 scan passed and ARM64 failed only at the fixable HIGH/CRITICAL gate; record the repeat BusyBox and SQLite CVEs in [container vulnerability triage](container-vulnerability-triage.md).
- [ ] Resolve the ARM64 base/package availability issue with a verifiably patched image, then rerun the unchanged blocking scan on both architectures.
- [ ] Keep Amazon Linux as evaluation-only until operator-authorized staging acceptance and exact-digest verification are complete.

### Latest Alpine ARM64 package-availability decision — 2026-12-18
- [x] Recheck PR #10 head `cbbfafefa6f07c3773696bf176fbb6c3e9e94075`: Tests, Security, multi-architecture compatibility, Debian Trixie evaluation and Amazon Linux evaluation passed; production-image scan did not.
- [x] Confirm Container Image Vulnerability Scan #50375005411: AMD64 passed; ARM64 failed only at the unchanged fixable HIGH/CRITICAL gate.
- [x] Confirm diagnostic #50375005489: both pinned ARM64 Alpine Python manifests expose only BusyBox-family `1.38.0-r9` and SQLite `3.54.1-r0` in configured v3.25 repositories; `apk policy` has no newer candidate and `apk upgrade` changes nothing.
- [x] Record the exact CVEs, run/job IDs and evidence-based decision in [container vulnerability triage](container-vulnerability-triage.md).
- [ ] Do not repeat the same Alpine v3.25 upgrade experiment. Reconsider Alpine only when patched ARM64 packages are available from a reviewed, trusted source and the exact final image passes the unchanged scan gate.
- [ ] Continue with operator-authorized Amazon Linux staging acceptance; obtain the staging origin before running the HTTPS preflight, then verify persistence, backup/restore, compatibility and operational controls.
- [ ] Obtain explicit operator sign-off and exact-digest scan evidence before any production Dockerfile change, merge of PR #10, or image promotion.


### Latest container verification — 2026-12-20
- [x] Verify PR #10 head `41f2b215cac46d837d5ab375e8d50d3e46c83f07`: Tests, Security, multi-architecture compatibility, Alpine diagnostic, Debian Trixie evaluation and Amazon Linux evaluation passed.
- [x] Confirm Container Image Vulnerability Scan #50477906976: AMD64 passed; ARM64 failed only at the unchanged fixable HIGH/CRITICAL gate with the same BusyBox CVE-2026-124747 and SQLite CVE-2026-119586 package versions.
- [x] Record exact run/job IDs and findings in [container vulnerability triage](container-vulnerability-triage.md).
- [ ] Obtain an operator-authorized staging origin; run the HTTPS-only staging preflight and complete the Amazon Linux staging acceptance checklist.
- [ ] Scan the exact staging image digest and obtain explicit operator sign-off before any production Dockerfile change, PR merge or image promotion.

PR #10 remains draft/unmerged. No staging deployment has occurred. Do not weaken the vulnerability gate or promote the evaluation candidate based solely on CI results.


### Amazon Linux persistence regression automation
- [x] Add a per-architecture CI check that mounts a named data volume, writes a non-sensitive marker as the unprivileged application user, removes the container, recreates it with the same volume, and verifies the marker remains readable.
- [x] Link the CI persistence evidence to the operator staging checklist; the automated marker check supplements but does not replace SQLite backup/restore acceptance.
- [x] Verify both architecture jobs pass this new persistence step on the exact PR head (Amazon Linux evaluation run `50642409641`; AMD64 and ARM64 persistence steps passed).
- [ ] Complete the real staging checklist and exact-image-digest scan before any production promotion.


### Latest persistence and multi-architecture verification — 2026-12-20
- [x] Confirm PR #10 head `d135466990bb941924d807639b6832ccce44eb67`: Tests, Security, Alpine diagnostic, container vulnerability scan, multi-architecture compatibility, Debian Trixie evaluation and Amazon Linux evaluation all completed successfully.
- [x] Confirm Amazon Linux named-volume persistence regression passed on both AMD64 and ARM64 in run `50642409641`.
- [x] Confirm production-image scan run `50642409616` passed on both architectures; this is a fresh scan result for the current image and does not promote the isolated Amazon Linux candidate.
- [ ] Obtain operator-authorized staging origin; run the HTTPS-only preflight and complete the Amazon Linux staging acceptance checklist.
- [ ] Scan the exact staging image digest and obtain explicit operator sign-off before production Dockerfile changes, merging PR #10 or promotion.

PR #10 remains draft/unmerged. CI candidate evaluation is not a staging deployment or production approval.


### Container scan metadata integrity and dual-architecture rescan — 2026-12-20
- [x] Correct scan metadata serialization to write five separate ordered lines and validate repository, commit, run ID, architecture and scanner fields.
- [x] Verify PR #10 head `0e31f681addc0922673555594b4f714aabe2818b`: Tests #50645456596, Security #50645456593, multi-architecture compatibility #50645456572, Alpine ARM64 diagnostic #50645456642, Debian Trixie evaluation #50645456648, Amazon Linux evaluation #50645456614 and Container Image Vulnerability Scan #50645456573 all completed successfully.
- [x] Inspect both exact-run scan artifacts: AMD64 artifact `17374101818`, ARM64 artifact `17373014907`; metadata contains five distinct lines and identifies Trivy v0.69.3, run `50645456573`, and the correct architecture.
- [x] Validate both Trivy JSON reports and CycloneDX 1.7 SBOMs. Each architecture reports zero vulnerability records across OS and Python package results; SBOM component counts are AMD64 1,096 and ARM64 1,095.
- [ ] Complete operator-authorized staging acceptance, exact staging-image digest scan and explicit sign-off before any production promotion or merge.

The successful scan is point-in-time evidence for this PR workflow's built images. It is not a staging deployment or production approval. PR #10 remains draft/unmerged.


### Post-documentation CI verification — 2026-12-20
- [x] Recheck PR #10 head `cb873af9d32cd8d4390f5c57bb23366f8e5e2c04`: Tests #50648601581, Security #50648601579, multi-architecture compatibility #50648601621, Alpine ARM64 diagnostic #50648601577, Debian Trixie evaluation #50648601592, Amazon Linux evaluation #50648601626 and Container Image Vulnerability Scan #50648601611 all passed.
- [x] Inspect the fresh dual-architecture production-candidate scan artifacts: AMD64 `17375147430` and ARM64 `17374748806`. Metadata matches run #50648601611 and the respective architectures; both Trivy reports contain zero OS/Python vulnerability records; CycloneDX 1.7 SBOMs contain 1,096 AMD64 and 1,095 ARM64 components.
- [ ] Run operator-authorized staging acceptance and obtain explicit sign-off before production changes or merge.

The scan artifacts identify the workflow's merge revision `a76038a0b381368c424d56f768b49006b1c70521`. PR #10 remains draft/unmerged; no staging deployment was performed.


### Latest PR #10 CI and container evidence — 2026-12-22
- [x] Recheck current PR #10 head `ffa0c90a96280bae941d208538b1bf2d1a250486`: Tests #50651888818, Security #50651888877, Alpine ARM64 package diagnostic #50651888779, multi-architecture compatibility #50651888859, Container Image Vulnerability Scan #50651888900, Debian Trixie evaluation #50651888836 and Amazon Linux 2023 evaluation #50651888825 all completed successfully.
- [x] Confirm both architecture jobs passed for multi-architecture compatibility, container vulnerability scan, Debian Trixie evaluation and Amazon Linux evaluation.
- [x] Inspect exact-run container scan artifacts: AMD64 artifact `17376347807`, ARM64 artifact `17376757373`; each metadata file identifies repository, merge commit, run `50651888900`, architecture and Trivy v0.69.3 on five separate lines.
- [x] Validate both Trivy JSON reports: zero OS and Python package vulnerability records. CycloneDX 1.7 SBOMs contain 1,096 AMD64 and 1,095 ARM64 components.
- [ ] Obtain operator-authorized staging origin; run HTTPS preflight and complete the full staging acceptance checklist, including compatibility, SMTP, persistence, SQLite backup/restore, monitoring and rollback.
- [ ] Scan the exact staging image digest and obtain explicit operator approval before production Dockerfile changes, merging PR #10 or image promotion.

This is CI evidence for the PR workflow's built images, not a live staging deployment or production approval. PR #10 remains draft and unmerged.


### Reproducible Amazon Linux candidate build definition
- [x] Add a version-controlled evaluation-only multi-stage Dockerfile at `deploy/amazonlinux/Dockerfile`, separate from the production Dockerfile.
- [x] Update the Amazon Linux evaluation workflow to build the checked-in Dockerfile on both architectures with an immutable base-image digest resolved and recorded by the workflow.
- [x] Document how an operator can rebuild the candidate using the exact reviewed base digest and source revision without treating the local build as staging approval.
- [ ] Verify the updated workflow on both architectures and inspect the exact-run scan reports/SBOMs.
- [ ] Complete operator-authorized staging acceptance and obtain explicit approval before any production image change, PR merge or promotion.
