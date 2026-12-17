# Security regression testing plan

This plan describes repeatable, non-destructive checks for ScopeForge security controls. The automated tests run against local application code and mocked provider responses; they do not scan public systems or perform an external penetration test.

## Automated regression suite

Run the complete suite from the repository root:

```bash
python -m pytest -q
```

The security-focused regression coverage includes:

- Account authentication, session revocation, account-scoped history, and cross-account access denial.
- Cookie-authenticated state changes requiring a same-origin Origin header and a matching CSRF token.
- Public HTTPS destination validation, DNS answer-set rejection, DNS-pinned connections, and IPv6 transition-address rejection.
- Redirect rejection at the public-page and RDAP call sites; redirect destinations are never fetched automatically.
- Outbound URL restrictions (HTTPS, standard port, no embedded credentials) and bounded response bodies.
- API request-body and upload size limits, API throttling, and fail-closed behavior for configured shared rate limiting.
- API token and metrics-token access controls, privacy-safe response fields, and security-header behavior.

New tests must use temporary databases, test-only credentials, monkeypatched DNS/provider transports, and reserved documentation IP addresses. Do not make live requests to third-party targets from unit tests.

## Local verification checklist

- [ ] Run the complete pytest suite and retain the CI run URL.
- [ ] Confirm the security workflow completes successfully (CodeQL and dependency audit).
- [ ] Review any changed outbound-networking or authentication code for new trust boundaries.
- [ ] Confirm tests do not require real credentials, external accounts, or uncontrolled network access.
- [ ] Record each regression test's purpose and the security property it protects.

## Authorized staging assessment

An external penetration test is a separate activity and is not implied by passing the automated suite. Before any staging assessment:

1. Obtain written authorization from the system owner.
2. Record the exact staging hostname/IPs, test window, allowed accounts, permitted request rates, and prohibited actions.
3. Confirm the environment contains no real user data and has a tested backup/restore path.
4. Use only the approved staging scope; do not test unrelated domains, provider infrastructure, or third-party systems.
5. Stop on unexpected service degradation, data exposure, or out-of-scope behavior.
6. Record findings with severity, affected component, safe reproduction summary, impact, remediation, and retest result. Do not include passwords, tokens, personal data, or exploit payloads in the report.

### Findings log template

| ID | Date | Scope | Severity | Finding | Remediation | Retest |
|---|---|---|---|---|---|---|
| SF-001 | YYYY-MM-DD | Authorized staging only | TBD | Describe without secrets | Owner/action | Pending |

## Limitations

Passing automated tests does not establish that a deployment is secure, does not validate its TLS termination or firewall configuration, and is not a substitute for an authorized independent penetration test. Deployment-specific checks must be performed against the actual staging/prod topology.
