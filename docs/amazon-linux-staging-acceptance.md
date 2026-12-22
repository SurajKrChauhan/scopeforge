# Amazon Linux 2023 staging acceptance plan

## Status and guardrails

Amazon Linux 2023 is an evaluation candidate, not an approved production image. The isolated evaluation workflow built AMD64 and ARM64 images, passed its hardened runtime smoke checks, and recorded zero Trivy OS/Python package vulnerability findings for both architectures. This is point-in-time evidence only.

The current production Dockerfile has not been changed. The existing production-image scan still fails its blocking gate on Alpine ARM64 because of HIGH BusyBox and SQLite findings. Do not disable or weaken that gate, suppress the findings, merge PR #10, or promote the candidate without explicit operator approval.

This checklist is for an operator-controlled staging environment only. Use staging assets, accounts, domains, mailboxes and data that the operator owns or is explicitly authorized to test. Do not run active checks against third-party systems.

## Reproducible candidate build definition

The evaluation-only multi-stage Dockerfile is now version-controlled at `deploy/amazonlinux/Dockerfile`. The Amazon Linux CI workflow builds this exact file on AMD64 and ARM64 rather than generating an untracked Dockerfile inside the workflow. The file remains separate from the production `Dockerfile`; it does not change the default image or approve promotion.

For a controlled staging build, first select the exact immutable `BASE_IMAGE` digest recorded in the successful Amazon Linux evaluation artifact for the source commit under review. Do not substitute the moving `:2023` tag. Then, from the reviewed source checkout, build the architecture matching the staging host:

```bash
docker buildx build \
  --platform linux/amd64 \
  --file deploy/amazonlinux/Dockerfile \
  --build-arg BASE_IMAGE='public.ecr.aws/amazonlinux/amazonlinux:2023@sha256:REPLACE_WITH_REVIEWED_64_HEX_DIGEST' \
  --build-arg SCOPEFORGE_REVISION="$(git rev-parse HEAD)" \
  --tag scopeforge:staging-candidate \
  --load .
```

For an ARM64 host, change the platform to `linux/arm64`. Replace the placeholder only with the digest recorded in the reviewed CI evidence; the command is intentionally not directly runnable with the placeholder. Record the resulting local image ID/digest, source commit, base digest, architecture, and build environment. Run the full vulnerability scan against the exact image that will be deployed and retain its report and SBOM. This local build procedure is a reproducibility aid, not a substitute for CI, image provenance verification, staging acceptance, or operator approval.

## 1. Staging prerequisites

- [ ] Record the staging owner, written authorization, assessment window, in-scope hostnames/IPs and emergency contact.
- [ ] Confirm staging is isolated from production accounts, databases, queues, mailboxes and provider credentials.
- [ ] Pin the exact Amazon Linux candidate image digest and record the source commit, architecture, workflow run, Trivy JSON/SARIF and CycloneDX SBOM.
- [ ] Confirm the image is built from reviewed source and that no secrets are present in image layers, build arguments, logs or artifacts.
- [ ] Prepare a rollback image and a verified, restorable pre-deployment database backup.
- [ ] Record baseline application version, health/readiness responses, resource limits and expected provider connectivity.

## 2. Image and runtime acceptance

- [ ] Verify the running image architecture matches the host (AMD64 or ARM64).
- [ ] Verify the process runs as the dedicated non-root `scopeforge` user.
- [ ] Verify the root filesystem is read-only; only explicitly approved data and temporary mounts are writable.
- [ ] Verify all Linux capabilities are dropped and no-new-privileges is enabled.
- [ ] Verify PID, memory, CPU, file-descriptor and temporary-storage limits are enforced by the deployment platform.
- [ ] Verify the health endpoint responds and the persistent-storage readiness endpoint reflects database availability correctly.
- [ ] Confirm shutdown/restart behavior does not corrupt SQLite data or leave temporary files containing sensitive information.
- [ ] Review the Amazon Linux CI named-volume regression result, which writes a non-sensitive marker, removes/recreates the container, and verifies the marker persists; still perform the full SQLite backup/restore acceptance below.

## 3. HTTPS proxy and application checks

- [ ] Verify HTTP redirects to HTTPS and the application port is not publicly reachable directly.
- [ ] Verify the reverse proxy strips client-supplied forwarded headers and writes trusted forwarding headers.
- [ ] Verify the application trusts only the actual proxy address/range.
- [ ] Verify certificate hostname, chain, validity, renewal process and supported TLS versions.
- [ ] Verify session and CSRF cookies include Secure, HttpOnly and SameSite=Strict on the real HTTPS origin.
- [ ] Verify authentication, logout, password change, password reset and email verification end-to-end.
- [ ] Verify untrusted origins do not receive permissive CORS headers and unsafe cookie-authenticated requests require CSRF validation.
- [ ] Verify SMTP delivery using staging-only credentials and test mailboxes; confirm secrets never appear in logs.
- [ ] Verify rate limiting, provider fallback, Redis outage behavior (if Redis is configured) and protected metrics access.
- [ ] Verify request limits, upload limits, readiness failures and error responses behave as documented.

## 4. Persistence, backup and recovery

- [ ] Create a staging account and representative non-sensitive test records.
- [ ] Restart and recreate the container; verify expected data persists on the intended volume.
- [ ] Create a database backup using the documented online-backup procedure.
- [ ] Verify backup integrity and required schema before attempting restore.
- [ ] Restore into an isolated staging copy and verify accounts, sessions and activity data follow the documented recovery behavior.
- [ ] Confirm file ownership and permissions remain restricted after backup and restore.
- [ ] Record recovery time and any data-loss window; do not use production data for this test.

## 5. Compatibility and operational acceptance

- [ ] Exercise all supported application modules using owned or explicitly authorized test targets.
- [ ] Verify DNS, TLS, RDAP, HTTP metadata, provider integrations and report downloads work on both architectures where supported.
- [ ] Check Python native-wheel compatibility on Amazon Linux; document any source builds or extra runtime libraries.
- [ ] Observe startup, memory, CPU, latency, provider failures and logs during a representative staging workload.
- [ ] Confirm logs and metrics do not expose passwords, tokens, cookies, request bodies, submitted targets or unnecessary client identifiers.
- [ ] Confirm log rotation, retention, access restrictions, alerts and incident-response contacts.
- [ ] Repeat the vulnerability scan against the exact final staging image digest; review all severities and retain the SBOM and reports.

## 6. Security assessment and sign-off

- [ ] Complete a separately authorized staging penetration test with written scope and time window.
- [ ] Track findings, owners, severity, remediation and retest evidence; resolve release-blocking findings.
- [ ] Confirm backup/restore, rollback, monitoring and incident-response procedures with the operator.
- [ ] Obtain written operator approval for the exact image digest, source commit, deployment configuration and release plan.
- [ ] Only after sign-off, propose a separate production Dockerfile change and review it through CI. Do not merge or deploy automatically from this checklist.

## Evidence record

Record the following in the deployment change/ticket:

- Staging environment and authorization reference:
- Tested image digest and architecture:
- Source commit and CI workflow run:
- Trivy report and SBOM artifact references:
- HTTPS/authentication/SMTP results:
- Persistence and backup/restore results:
- Compatibility and performance results:
- Penetration-test report and remediation status:
- Rollback reference:
- Operator approver and approval date:


## Automated HTTPS staging preflight

The manual GitHub Actions workflow `.github/workflows/staging-smoke.yml` provides a deliberately small, non-invasive preflight for an operator-authorized staging origin.

1. In GitHub Actions, select **Authorized staging smoke check** and choose **Run workflow**.
2. Supply only the staging HTTPS origin, such as `https://staging.example.com`. Do not include credentials, paths, query parameters or tokens.
3. Review the run result and retain its URL in the staging evidence record.

The workflow validates the HTTPS certificate, refuses redirects, and performs only three GET requests: `/health`, `/health/ready`, and unauthenticated `/api/v1/providers/status`. It expects live/readiness success, the expected browser security headers and HSTS, and HTTP 401 from the protected API. It does not submit forms, create accounts, send email, alter data, run scans against third parties, or deploy an image.

A passing preflight is not full staging acceptance. It does not verify the running image digest or architecture, login/CSRF flows, SMTP delivery, backup/restore, performance, persistence across container recreation, or penetration-test findings. Complete the remaining operator checklist and record evidence separately. Use only a staging origin you own or are explicitly authorized to assess.
