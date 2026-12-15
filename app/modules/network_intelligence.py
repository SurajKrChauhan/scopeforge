"""Passive network intelligence using public DNS-over-HTTPS and certificate-transparency data."""
from __future__ import annotations

import asyncio
import ipaddress
import re
from datetime import datetime, timezone
from typing import Any

import httpx

from app.modules.domain_intelligence import InvalidTarget, validate_hostname, inspect_tls


DOH_PROVIDERS = {
    "cloudflare": "https://cloudflare-dns.com/dns-query",
    "google": "https://dns.google/resolve",
}
DNS_TYPES = ("A", "AAAA", "MX")


async def _doh_query(client: httpx.AsyncClient, endpoint: str, name: str, record_type: str) -> list[str]:
    response = await client.get(
        endpoint,
        params={"name": name, "type": record_type},
        headers={"accept": "application/dns-json"},
    )
    response.raise_for_status()
    payload = response.json()
    if payload.get("Status") not in (0, 3):
        raise LookupError("A public DNS-over-HTTPS provider returned an unexpected status.")
    answers = payload.get("Answer") or []
    return sorted({str(item.get("data", ""))[:500] for item in answers if item.get("data")})


async def check_dns_propagation(domain: str) -> dict[str, Any]:
    """Compare selected public DNS answers from Cloudflare and Google."""
    host = validate_hostname(domain)
    timeout = httpx.Timeout(5.0, connect=3.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        tasks = {
            (provider, record_type): _doh_query(client, endpoint, host, record_type)
            for provider, endpoint in DOH_PROVIDERS.items()
            for record_type in DNS_TYPES
        }
        results = await asyncio.gather(*tasks.values(), return_exceptions=True)

    providers: dict[str, dict[str, list[str] | None]] = {name: {} for name in DOH_PROVIDERS}
    for (provider, record_type), result in zip(tasks, results):
        providers[provider][record_type] = None if isinstance(result, Exception) else result

    comparisons = {}
    for record_type in DNS_TYPES:
        left = providers["cloudflare"][record_type]
        right = providers["google"][record_type]
        comparisons[record_type] = {
            "match": left == right if left is not None and right is not None else None,
            "cloudflare": left,
            "google": right,
        }
    return {
        "domain": host,
        "providers": providers,
        "comparisons": comparisons,
        "note": "A comparison of two public recursive DNS services, not a global propagation guarantee. Empty answers can be valid; null means a provider query failed.",
    }


async def _fetch_certificate_transparency_names(host: str) -> list[dict[str, Any]]:
    timeout = httpx.Timeout(8.0, connect=4.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False, trust_env=False,
                                 headers={"User-Agent": "ScopeForge/0.8 (+https://github.com/SurajKrChauhan/scopeforge)"}) as client:
        response = await client.get("https://crt.sh/", params={"q": f"%.{host}", "output": "json"})
        response.raise_for_status()
        if len(response.content) > 2_000_000:
            raise LookupError("Certificate-transparency response exceeded the 2 MB limit.")
        payload = response.json()
    if not isinstance(payload, list):
        raise LookupError("Certificate-transparency provider returned an unexpected response.")
    return payload[:500]


async def discover_passive_subdomains(domain: str) -> dict[str, Any]:
    """Return DNS names visible in public certificate-transparency logs."""
    host = validate_hostname(domain)
    rows = await _fetch_certificate_transparency_names(host)
    names: set[str] = set()
    for row in rows:
        value = row.get("name_value", "") if isinstance(row, dict) else ""
        for candidate in str(value).splitlines():
            name = candidate.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            try:
                normalized = validate_hostname(name)
            except InvalidTarget:
                continue
            if normalized == host or normalized.endswith("." + host):
                names.add(normalized)
    ordered = sorted(names)
    return {
        "domain": host,
        "source": "crt.sh public certificate-transparency logs",
        "count": len(ordered),
        "subdomains": ordered[:100],
        "truncated": len(ordered) > 100,
        "note": "Passive certificate-transparency observations only. Results can be stale, incomplete, or include names no longer active; no target scanning is performed.",
    }


def inspect_certificate_expiry(hostname: str, warning_days: int = 30) -> dict[str, Any]:
    """Summarize verified TLS certificate expiry for a public hostname."""
    host = validate_hostname(hostname)
    if not 1 <= warning_days <= 90:
        raise InvalidTarget("Warning threshold must be between 1 and 90 days.")
    certificate = inspect_tls(host)
    raw_expiry = certificate.get("not_after")
    try:
        expiry = datetime.strptime(raw_expiry, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError) as exc:
        raise LookupError("The certificate expiry date could not be interpreted.") from exc
    days_left = (expiry - datetime.now(timezone.utc)).total_seconds() / 86400
    status = "expired" if days_left < 0 else "warning" if days_left <= warning_days else "valid"
    return {
        "hostname": host,
        "expires_at": expiry.isoformat(),
        "days_remaining": max(0, int(days_left)),
        "status": status,
        "warning_threshold_days": warning_days,
        "tls_version": certificate.get("tls_version"),
        "issuer": certificate.get("issuer"),
        "verified": certificate.get("verified") is True,
        "note": "Point-in-time check of the verified certificate served on TCP port 443; this is not a scheduled monitor.",
    }
