# ScopeForge incident response

This document is the concise response procedure for operators. It complements the operations guide and deployment security checklist.

## Roles and communication

- Assign one incident lead to coordinate triage, containment, recovery and closure.
- Keep a timestamped incident record in an access-controlled system.
- Share only redacted evidence through approved private channels. Use request IDs instead of copying raw requests or user-submitted targets.
- Escalate immediately to the deployment owner for suspected unauthorized access, account-data exposure, secret exposure, unexplained database changes or incidents that cannot be contained promptly.

## Response lifecycle

1. **Triage:** capture start time, affected version/deployment, alert, symptoms and request IDs. Classify availability, security/privacy or data-integrity impact.
2. **Contain:** restrict ingress or disable the affected integration where needed. Revoke exposed credentials at their issuer, then replace them through the deployment secret store. Do not paste credentials into tickets or logs.
3. **Investigate:** correlate privacy-safe request audit events with health probes, Prometheus metrics, provider status and infrastructure logs. Treat provider error text and submitted data as sensitive/untrusted.
4. **Recover:** restore a known-good image/configuration. For database integrity incidents, stop the app, preserve the affected database, verify a backup, restore only while the app is stopped, and restart.
5. **Verify:** check /health, /health/ready, authentication, one authorized read-only tool, rate-limit behavior, provider status and alert recovery. Confirm exposed credentials are rejected.
6. **Close:** record impact, timeline, root cause, recovery evidence, follow-up owners and retention/deletion actions. Remove temporary access.

## Scenario playbooks

### Provider outage or circuit-open alert
Check provider health and upstream status. Let configured fallback behavior operate; do not bypass outbound safety validation or repeatedly retry an unhealthy provider. Escalate persistent outages to the provider.

### Redis shared rate-limit outage or API 503
Check the private Redis endpoint, TLS, credentials and network path. Keep the configured shared limiter fail-closed. Do not use per-worker in-memory limits as an emergency fallback. Restore Redis or roll back the shared-limiter configuration only through a reviewed change.

### Elevated 429s or suspected API abuse
Review aggregate rejection metrics and request IDs. Apply trusted-edge controls or temporarily restrict ingress. Do not expose client IPs or lookup targets in reports, and do not weaken authentication or throttling to silence alerts.

### Suspected token or secret exposure
Revoke the credential at its issuer, issue a replacement via the secret manager, redeploy and verify the old credential no longer works. Review repository history, CI/build logs, screenshots, support records and access logs as possible exposure locations.

### Database corruption or accidental deletion
Stop writes and preserve the affected volume. Identify and verify the newest known-good backup. Restore using the documented offline restore procedure, then validate readiness and account/session behavior. Never overwrite the only copy of the affected database.

### Unexpected 5xx or high latency
Compare request-rate, latency and error metrics with recent deployment changes and provider health. Roll back to the last known-good image/configuration if a change is implicated. Preserve request IDs for focused investigation.

## Evidence and notification

Keep evidence minimal, redacted and access-controlled. Do not include passwords, session cookies, bearer tokens, reset links, SMTP credentials, request bodies or full lookup targets. Determine legal, contractual and user-notification obligations with the responsible organization; this runbook does not make that determination.
