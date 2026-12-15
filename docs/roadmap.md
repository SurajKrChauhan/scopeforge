# ScopeForge Roadmap

This roadmap tracks intended work. A feature is not considered complete until it is implemented, tested, and documented.

## Foundation

- [x] FastAPI application and health endpoint
- [x] Public IP lookup through ipwho.is
- [x] Reject malformed, private, reserved, and non-global IP addresses
- [x] Initial input-validation tests
- [ ] Add automated CI test workflow
- [ ] Add structured logging and consistent error responses

## Network and domain intelligence

- [ ] DNS record lookup
- [ ] Reverse DNS lookup
- [ ] WHOIS lookup
- [ ] TLS certificate inspection
- [ ] HTTP security-header inspection
- [ ] Robots.txt and sitemap inspection
- [ ] Subdomain discovery using permitted public sources

## Email and file analysis

- [ ] Email header parser (offline analysis)
- [ ] MX record lookup
- [ ] File metadata inspection (local files only)
- [ ] Password-strength estimator (local analysis)

## Reporting and usability

- [ ] JSON and CSV export
- [ ] Search history with clear retention controls
- [ ] Web dashboard
- [ ] API documentation and usage examples

## Safety requirements

- [ ] Document source, scope, and limitations for every integration
- [ ] Add rate limits before exposing the API publicly
- [ ] Require explicit authorization for active network checks
- [ ] Avoid doxxing, stalking, private-account enumeration, and unauthorized personal-data collection
