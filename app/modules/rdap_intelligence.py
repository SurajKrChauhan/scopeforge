"""Domain registration data via the public RDAP service.

Redirects are deliberately disabled. The fixed rdap.org endpoint is fetched
through the same DNS-pinned public HTTPS transport as website inspection.
"""
import json
import re

from app.modules.safe_http import fetch_public_https


_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+[a-zA-Z]{2,63}$"
)


class InvalidDomain(ValueError):
    """Raised when a domain name is not a valid lookup target."""


async def lookup_domain_registration(domain: str) -> dict:
    """Return a compact subset of public RDAP registration information."""
    domain = domain.strip().rstrip(".").lower()
    if not _DOMAIN_RE.fullmatch(domain):
        raise InvalidDomain("Enter a valid public domain name, such as example.com.")

    url = "https://rdap.org/domain/" + domain
    try:
        body, status, _headers, _connected_ip = await fetch_public_https(
            url,
            headers={"User-Agent": "ScopeForge/1.0 (+https://github.com/SurajKrChauhan/scopeforge)", "Accept": "application/rdap+json, application/json"},
            timeout=10.0,
            max_bytes=1_000_000,
        )
    except LookupError as exc:
        raise LookupError("The RDAP service could not be reached safely.") from exc

    if 300 <= status < 400:
        raise LookupError("The RDAP service redirected. Redirects are disabled for server-side request safety.")
    if status == 404:
        raise LookupError("No RDAP registration record was found for this domain.")
    if status >= 400:
        raise LookupError(f"The RDAP service returned HTTP {status}.")

    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise LookupError("The RDAP service returned an unreadable response.") from exc
    if not isinstance(payload, dict):
        raise LookupError("The RDAP service returned an unexpected response.")

    events = [
        {"action": item.get("eventAction"), "date": item.get("eventDate")}
        for item in payload.get("events", [])
        if isinstance(item, dict)
    ]
    nameservers = [
        item.get("ldhName")
        for item in payload.get("nameservers", [])
        if isinstance(item, dict) and item.get("ldhName")
    ]
    return {
        "domain": payload.get("ldhName", domain),
        "handle": payload.get("handle"),
        "status": payload.get("status", []),
        "events": events,
        "nameservers": nameservers,
        "secure_dns": (payload.get("secureDNS") or {}).get("delegationSigned"),
        "rdap_source": "rdap.org",
        "notice": "Registration data is public, may be redacted, and can be incomplete or delayed.",
    }
