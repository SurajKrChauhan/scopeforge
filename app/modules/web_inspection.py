"""Safe-by-default HTTPS inspection helpers for public websites."""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit, urlunsplit
from typing import Any

import httpx

from app.modules.domain_intelligence import InvalidTarget, validate_hostname
from app.modules.safe_http import fetch_public_https

USER_AGENT = "ScopeForge/1.0 (+https://github.com/SurajKrChauhan/scopeforge; public-site-inspection)"


def validate_public_https_url(value: str) -> str:
    raw = value.strip()
    if len(raw) > 2048:
        raise InvalidTarget("URL must be 2048 characters or fewer.")
    try:
        parsed = urlsplit(raw)
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            raise InvalidTarget("Only absolute HTTPS URLs are supported.")
        if parsed.username is not None or parsed.password is not None:
            raise InvalidTarget("Use a public HTTPS URL without embedded credentials.")
        if parsed.port not in (None, 443):
            raise InvalidTarget("Only standard HTTPS port 443 is supported.")
        host = parsed.hostname or ""
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            host = validate_hostname(host)
            # Preflight rejects unsafe answers; fetch_public_https repeats this
            # validation and pins the actual connection to that validated answer.
            from app.modules.domain_intelligence import resolve_public_addresses
            resolve_public_addresses(host, 443)
            authority = host
        else:
            if address.is_multicast or not address.is_global or getattr(address, "ipv4_mapped", None) is not None:
                raise InvalidTarget("Private and non-global IP addresses are not allowed.")
            authority = f"[{address}]" if address.version == 6 else str(address)
        return urlunsplit(("https", host, parsed.path or "/", parsed.query, ""))
    except ValueError as exc:
        if isinstance(exc, InvalidTarget):
            raise
        raise InvalidTarget("Enter a valid HTTPS URL.") from exc


async def fetch_public_page(url: str) -> tuple[str, int, httpx.Headers]:
    safe_url = validate_public_https_url(url)
    try:
        body, status, headers, _connected_ip = await fetch_public_https(
            safe_url,
            headers={"User-Agent": USER_AGENT, "Accept": "text/html,text/plain,*/*"},
            timeout=7.0,
            max_bytes=1_000_000,
        )
    except (httpx.HTTPError, OSError) as exc:
        raise LookupError("The website could not be reached over HTTPS.") from exc
    if 300 <= status < 400:
        raise LookupError("The website redirected. Redirects are not followed; inspect the destination separately.")
    return body.decode("utf-8", errors="replace"), status, headers


def inspect_security_headers(headers: httpx.Headers) -> dict[str, Any]:
    names = {
        "strict-transport-security": "HSTS",
        "content-security-policy": "Content Security Policy",
        "x-content-type-options": "X-Content-Type-Options",
        "x-frame-options": "Clickjacking protection",
        "referrer-policy": "Referrer Policy",
        "permissions-policy": "Permissions Policy",
    }
    present = {label: headers.get(key) for key, label in names.items() if headers.get(key)}
    missing = [label for key, label in names.items() if not headers.get(key)]
    return {
        "present": present,
        "missing": missing,
        "count_present": len(present),
        "count_missing": len(missing),
        "note": "A header's presence does not prove the policy is correctly configured. Review values in context.",
    }


async def inspect_robots_sitemap(url: str) -> dict[str, Any]:
    safe_url = validate_public_https_url(url)
    parts = urlsplit(safe_url)
    origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
    robots_url = origin + "/robots.txt"
    body, status, headers = await fetch_public_page(robots_url)
    sitemap_lines = []
    for line in body.splitlines():
        if line.lower().startswith("sitemap:"):
            sitemap_lines.append(line.split(":", 1)[1].strip()[:500])
    return {
        "robots_url": robots_url,
        "http_status": status,
        "content_type": headers.get("content-type"),
        "robots_preview": body[:12000],
        "sitemaps_declared": sitemap_lines[:20],
        "note": "robots.txt is a public crawler hint, not an access-control mechanism. Sitemap URLs are reported, not fetched.",
    }
