# Modular provider integrations

ScopeForge uses explicit provider adapters for external public-data services. A provider is registered by application code; integrations are not discovered or imported dynamically from user input.

## Design contract

- Each integration implements `PublicDataProvider.lookup(target)` and returns normalized JSON-compatible data.
- Provider IDs are stable lowercase identifiers. Duplicate IDs are rejected.
- New providers are disabled by default. Enable them explicitly with `SCOPEFORGE_PROVIDER_<ID>_ENABLED=true`.
- Existing ipwho.is IP lookup remains enabled by default for backward compatibility; set `SCOPEFORGE_PROVIDER_IPWHOIS_ENABLED=false` to disable it.
- API credentials, when a provider requires them, are read from a dedicated environment variable and never returned by registry status metadata.
- External requests must use bounded timeouts, response-size limits, strict response validation and the shared safe HTTPS transport. Redirects remain disabled.
- Provider failures must raise `ProviderError`; callers should handle that as a partial/unavailable result rather than taking down unrelated modules.
- Provider-specific terms, privacy/data-flow notes, quotas and attribution must be documented before enabling a new integration.

## Adding a provider

1. Create an adapter under `app/providers/` that subclasses `PublicDataProvider`.
2. Give it a stable `provider_id` and human-readable `display_name`.
3. Read configuration with `ProviderSettings.from_env(..., default_enabled=False)`.
4. Validate the target before making a request; do not accept arbitrary user-supplied URLs.
5. Use `fetch_public_https` for external HTTPS requests. Set a finite timeout and response byte cap.
6. Validate status codes and response structure, then normalize the fields.
7. Register the adapter explicitly in the application composition layer.
8. Add mocked tests for disabled configuration, successful responses, malformed responses, provider errors and secret redaction.
9. Document the provider's public data flow, terms, rate limits and privacy implications.

## Current adapter

| Provider | Purpose | Default |
| --- | --- | --- |
| ipwho.is | Public IP geolocation | Enabled (legacy behavior) |

No provider API key is required for the current ipwho.is adapter. Public IP addresses submitted to this feature are sent to ipwho.is. Do not submit private or non-global addresses; validation happens before provider access.

## Configuration

Set `SCOPEFORGE_PROVIDER_IPWHOIS_ENABLED=false` to turn off the existing IP lookup integration. For future adapters, use their documented environment variables and keep real secrets in deployment secret storage, never in Git or browser code.

Provider configuration is process-start configuration. Restart the application after changing environment variables.
