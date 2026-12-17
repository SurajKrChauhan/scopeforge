# Outbound egress policy

This guide defines the deployment-side network boundary for ScopeForge. It is a reference policy, not an automatically installed firewall: Docker Compose cannot safely express portable per-destination egress rules, and the correct provider/target allowlist depends on the deployment. Apply the controls in the host firewall, container-network policy, cloud firewall/security group, or a dedicated egress gateway before exposing an instance to untrusted users.

## Traffic inventory

| Purpose | Destination / protocol | Policy |
|---|---|---|
| Public IP intelligence | `ipwho.is`, HTTPS TCP 443 | Allow when the default provider is enabled |
| Optional IP fallback | `ipapi.co`, HTTPS TCP 443 | Allow only when the optional provider is enabled |
| RDAP registration data | `rdap.org` and the RDAP service selected by its response, HTTPS TCP 443 | Allow only if registration lookup is enabled; redirects remain disabled in the application |
| DNS propagation comparison | `cloudflare-dns.com` and `dns.google`, HTTPS TCP 443 | Allow when DNS comparison is enabled |
| Passive certificate-transparency lookup | `crt.sh`, HTTPS TCP 443 | Allow when passive CT lookup is enabled |
| User-authorized domain / website checks | Operator-approved public hostnames, HTTPS TCP 443 | Prefer an FQDN-aware egress gateway allowlist; this traffic is user-selected, not a fixed provider list |
| DNS resolution | The explicitly configured trusted recursive resolver, UDP/TCP 53 | Allow only to that resolver; do not permit arbitrary external DNS |
| Optional Redis rate limiter | The configured Redis endpoint and its required port (TLS `rediss://` in production) | Allow only when configured; restrict to the exact service address |
| Optional SMTP delivery | The configured SMTP host and configured port | Allow only when email delivery is configured; prefer authenticated TLS/STARTTLS |

The application may use the deployment's resolver for DNS record lookups and outbound hostname validation. Provider hostnames and their backing IP addresses can change. Use an egress gateway or cloud firewall with supported FQDN rules where possible; do not copy a stale set of provider IP addresses into a permanent allowlist.

## Required deny boundary

At minimum, deny container-originated traffic to:

- IPv4 loopback `127.0.0.0/8`, private `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, link-local `169.254.0.0/16`, shared address space `100.64.0.0/10`, unspecified, multicast, reserved and documentation/test ranges.
- IPv6 loopback `::1/128`, unspecified `::/128`, unique-local `fc00::/7`, link-local `fe80::/10`, multicast `ff00::/8`, IPv4-mapped IPv6, and transition/translation ranges including `64:ff9b::/96`, `64:ff9b:1::/48`, `2002::/16` and `2001::/32`.
- Cloud metadata and workload identity endpoints, including `169.254.169.254`, `169.254.170.2`, provider-specific metadata names/IPs, and platform-specific virtual IPs such as Azure's `168.63.129.16`.
- Kubernetes service, pod, node, control-plane and management networks; Docker host-gateway addresses; database, cache, orchestration and other internal service networks unless explicitly required.

Also deny unsolicited inbound access to the application container. Permit established/related return traffic and only the explicitly approved egress paths. Add the actual VPC, subnet, pod, service and host ranges used by the deployment; the examples above are not a complete inventory of every cloud provider's special-purpose range.

## Enforcement architecture

1. Put the application in a dedicated container network or subnet with no direct route to internal application, database, control-plane or management networks.
2. Apply an outbound default-deny policy at a layer that actually sees container traffic (for example, the Docker host's forwarding firewall / `DOCKER-USER` chain, a Kubernetes NetworkPolicy-capable CNI, or cloud network firewall/security group). A host OUTPUT-only rule does not necessarily filter forwarded container packets.
3. Allow DNS only to the chosen recursive resolver. If using a local host resolver, explicitly account for Docker's embedded DNS forwarding path and enforce the upstream policy at the host/resolver.
4. Route HTTPS through an egress gateway that enforces FQDN allowlists and rejects DNS answers in non-public/reserved ranges. Keep the application-level DNS pinning and redirect rejection enabled as a second layer.
5. Add only the provider destinations and user-authorized target domains required by the enabled features. Do not open broad access to private networks to make a provider work.
6. If Redis or SMTP is enabled, permit only the exact configured service destination and port. Keep Redis private and TLS-protected in production.
7. Apply equivalent IPv4 and IPv6 policy. If IPv6 is not intentionally supported by the deployment, disable container IPv6 routing at the network boundary rather than leaving an unfiltered alternate path.
8. Log denied connection metadata at the firewall/gateway without recording credentials, request bodies, submitted target URLs, cookies or authorization headers.

**Important:** A broad rule that merely permits TCP 443 to every public IP blocks many SSRF-to-private-network paths, but it is not a provider FQDN allowlist. ScopeForge intentionally supports checks against operator-authorized public hostnames, so strict FQDN restrictions must be configured at an egress gateway and the permitted target set must match the operator's authorization model. Never treat a user-supplied hostname as automatically authorized.

## Deployment verification checklist

Run these checks from the actual deployed container/network namespace, not only from the host. Use a staging environment first.

- [ ] Confirm the application container has no route to host management, Docker API, internal databases, Redis, Kubernetes API, node/pod/service networks or cloud control-plane networks.
- [ ] Confirm requests to IPv4 loopback, RFC1918, link-local, shared-address, cloud metadata and provider-specific metadata destinations are denied by the network boundary.
- [ ] Confirm equivalent IPv6 loopback, ULA, link-local, multicast and transition-range destinations are denied; verify there is no IPv6 bypass.
- [ ] Confirm DNS queries can reach only the configured recursive resolver and arbitrary external DNS resolvers are blocked.
- [ ] Confirm HTTPS to each enabled provider works through the approved egress path, and disabled optional providers are not reachable through the application.
- [ ] Confirm authorized public target checks work only within the configured FQDN/authorization policy; unapproved public domains are denied by the gateway when strict allowlisting is required.
- [ ] Confirm optional Redis and SMTP traffic reaches only the configured endpoint and port.
- [ ] Confirm direct container egress that bypasses the gateway is blocked.
- [ ] Re-run these checks after firewall, cloud network, Docker, Kubernetes or provider configuration changes; retain a dated record of the ruleset and results.

Do not test metadata endpoints by retrieving credentials or tokens. A denied connection, firewall counter, or safe synthetic destination is sufficient evidence.

## Rollout and rollback

Apply the policy in staging, validate health checks and each enabled integration, then roll it out to production. Keep a documented break-glass procedure for operators. If a rule blocks a required provider, add only its verified destination through the gateway policy; do not disable private-address/metadata denies or fall back to unrestricted egress. Re-run the full checklist after every exception.
