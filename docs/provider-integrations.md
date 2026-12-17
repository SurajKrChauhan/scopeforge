# Modular provider integrations

ScopeForge uses explicit provider adapters for external public-data services. Integrations are registered in application code; they are never imported dynamically from user input.

## Design and safety contract

- Each integration implements `PublicDataProvider.lookup(target)` and returns normalized JSON-compatible data.
- Provider IDs are stable lowercase identifiers. Duplicate IDs are rejected.
- New integrations are disabled by default and enabled explicitly through environment variables.
- Credentials, where required, are read from dedicated environment variables and never returned in health/status output.
- External requests use the shared DNS-pinned HTTPS transport, finite timeouts, response-size limits, strict response validation and no redirects.
- Provider failures are isolated. The service tries the next enabled, healthy provider and raises a safe partial-availability error only when all providers fail.
- Never accept arbitrary URLs from users as provider targets.

## Public IP providers

| Provider | Purpose | Default | Configuration |
| --- | --- | --- | --- |
| ipwho.is | IP geolocation | Enabled for compatibility | `SCOPEFORGE_PROVIDER_IPWHOIS_ENABLED=false` disables it |
| ipapi.co | IP geolocation fallback | Disabled | `SCOPEFORGE_PROVIDER_IPAPI_ENABLED=true` enables it |

The existing ipwho.is response fields remain unchanged. ipapi.co is an optional secondary provider and is tried only when enabled and the primary source fails or is temporarily circuit-open. Both services receive the public IP address submitted to the lookup. Review each provider's terms, privacy policy and rate limits before enabling it in production.

## Failover, health and caching

- Provider order is explicit in `app/modules/ip_intelligence.py`.
- After three consecutive failures, a provider's circuit opens for 60 seconds; requests skip it during that period.
- A successful request resets the consecutive-failure count and closes the circuit.
- Health metadata includes enabled/available/degraded/circuit-open state, success/failure counters and relative timestamps. It excludes API keys and raw provider errors.
- Successful lookups are cached in process memory for 5 minutes, with a maximum of 512 entries. Cache reads return deep copies.
- Failed responses are never cached.
- These controls are process-local. Multi-worker deployments need a shared cache and distributed rate/circuit coordination.

## Adding a provider

1. Create an adapter under `app/providers/` that subclasses `PublicDataProvider`.
2. Use a stable `provider_id` and readable `display_name`.
3. Load configuration with `ProviderSettings.from_env(..., default_enabled=False)`.
4. Validate the target before constructing a fixed provider URL.
5. Use `fetch_public_https`; do not use a general-purpose client that follows redirects or performs unpinned DNS lookups.
6. Enforce finite timeout and response byte caps, validate status and JSON shape, then normalize the fields.
7. Add the adapter to the explicit provider list in the composition layer.
8. Add mocked tests for success, disabled state, malformed responses, fallback, circuit behavior, cache behavior and secret redaction.
9. Document data flows, terms, rate limits, attribution and privacy implications.

## Configuration

```env
SCOPEFORGE_PROVIDER_IPWHOIS_ENABLED=true
SCOPEFORGE_PROVIDER_IPAPI_ENABLED=false
```

Set `SCOPEFORGE_PROVIDER_IPAPI_ENABLED=true` to opt in to the fallback. Keep credentials in deployment secret storage, never in Git or browser code. Restart the application after changing environment variables.


## Provider operations dashboard

Signed-in users can open the **Public data providers** panel on the main dashboard. It reads authenticated `GET /api/v1/providers/status` and displays provider health, request/success/failure counters, failovers and cache usage. The panel is read-only: enablement remains a server-side environment setting and cannot be changed from a browser session. Refresh is manual; no background polling is performed. Counters and cache state are process-local and reset when the process restarts. The endpoint excludes credentials, lookup targets and raw provider errors.
