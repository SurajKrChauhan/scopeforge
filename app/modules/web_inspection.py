"""Safe-by-default HTTPS inspection helpers for public websites."""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit, urlunsplit
from typing import Any

import httpx

from app.modules.domain_intelligence import InvalidTarget, validate_hostname

USER_AGENT = "ScopeForge/0.3 (+https://github.com/SurajKrChauhan/scopeforge; public-site-inspection)"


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
            try:
                answers = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            except socket.gaierror as exc:
                raise LookupError("The hostname could not be resolved.") from exc
            addresses = {item[4][0].split("%", 1)[0] for item in answers}
            if not addresses:
                raise LookupError("The hostname has no address records.")
            for item in addresses:
                resolved = ipaddress.ip_address(item)
                if resolved.is_multicast or not resolved.is_global:
                    raise InvalidTarget("The hostname resolves to a private or non-global IP address.")
            authority = host
        else:
            if address.is_multicast or not address.is_global:
                raise InvalidTarget("Private and non-global IP addresses are not allowed.")
            authority = f"[{address}]" if address.version == 6 else str(address)
        # Rebuild authority from the normalized hostname/address, never preserve
        # userinfo, an unusual port, or other attacker-controlled netloc syntax.
        return urlunsplit(("https", authority, parsed.path or "/", parsed.query, ""))
    except ValueError as exc:
        if isinstance(exc, InvalidTarget):
            raise
        raise InvalidTarget("Enter a valid HTTPS URL.") from exc


async def fetch_public_page(url: str) -> tuple[str, int, httpx.Headers]:
    safe_url = validate_public_https_url(url)
    timeout = httpx.Timeout(7.0, connect=4.0)
    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,text/plain,*/*"},
    ) as client:
        try:
            response = await client.get(safe_url)
        except httpx.HTTPError as exc:
            raise LookupError("The website could not be reached over HTTPS.") from exc
    if 300 <= response.status_code < 400:
        raise LookupError("The website redirected. Redirects are not followed; inspect the destination separately.")
    if len(response.content) > 1_000_000:
        raise LookupError("The response exceeded the 1 MB inspection limit.")
    return response.text[:1_000_000], response.status_code, response.headers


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
