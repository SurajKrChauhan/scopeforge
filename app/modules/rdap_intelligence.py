"""Domain registration data via the public RDAP service.

RDAP replaces legacy WHOIS text parsing with structured registration data.
The public rdap.org service may redirect requests to an authoritative registry.
"""
import re

import httpx


_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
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
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(10.0, connect=5.0),
            follow_redirects=True,
            max_redirects=4,
            trust_env=False,
            headers={"User-Agent": "ScopeForge/0.4 (+https://github.com/SurajKrChauhan/scopeforge)"},
        ) as client:
            response = await client.get(url)
    except httpx.HTTPError as exc:
        raise LookupError("The RDAP service could not be reached.") from exc

    if response.status_code == 404:
        raise LookupError("No RDAP registration record was found for this domain.")
    if response.status_code >= 400:
        raise LookupError(f"The RDAP service returned HTTP {response.status_code}.")

    try:
        payload = response.json()
    except ValueError as exc:
        raise LookupError("The RDAP service returned an unreadable response.") from exc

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
        "rdap_source": response.url.host,
        "notice": "Registration data is public, may be redacted, and can be incomplete or delayed.",
    }
