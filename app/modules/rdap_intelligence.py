"""Domain registration data via the public RDAP service.

Redirects are disabled. Requests use the DNS-pinned HTTPS transport, a
process-local provider throttle, and a bounded TTL cache.
"""
import asyncio
import copy
import json
import re
import threading
import time
from collections import OrderedDict

from app.modules.safe_http import fetch_public_https


_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+[a-zA-Z]{2,63}$"
)

# Conservative process-local defaults. A shared edge limiter is still needed
# when running multiple workers or replicas.
RDAP_CACHE_TTL_SECONDS = 3600
RDAP_CACHE_MAX_ENTRIES = 512
RDAP_MIN_REQUEST_INTERVAL_SECONDS = 1.0

_cache: OrderedDict[str, tuple[float, dict]] = OrderedDict()
_state_lock = threading.Lock()
_next_provider_request_at = 0.0


class InvalidDomain(ValueError):
    """Raised when a domain name is not a valid lookup target."""


def _get_cached(domain: str) -> dict | None:
    now = time.monotonic()
    with _state_lock:
        entry = _cache.get(domain)
        if entry is None:
            return None
        expires_at, value = entry
        if expires_at <= now:
            del _cache[domain]
            return None
        _cache.move_to_end(domain)
        return copy.deepcopy(value)


def _store_cached(domain: str, value: dict) -> None:
    with _state_lock:
        _cache[domain] = (time.monotonic() + RDAP_CACHE_TTL_SECONDS, copy.deepcopy(value))
        _cache.move_to_end(domain)
        while len(_cache) > RDAP_CACHE_MAX_ENTRIES:
            _cache.popitem(last=False)


async def _wait_for_provider_slot() -> None:
    """Reserve a globally spaced request slot within this process."""
    global _next_provider_request_at
    with _state_lock:
        now = time.monotonic()
        wait_seconds = max(0.0, _next_provider_request_at - now)
        _next_provider_request_at = max(now, _next_provider_request_at) + RDAP_MIN_REQUEST_INTERVAL_SECONDS
    if wait_seconds:
        await asyncio.sleep(wait_seconds)


async def lookup_domain_registration(domain: str) -> dict:
    """Return cached public RDAP data or make a throttled provider request."""
    if not isinstance(domain, str):
        raise InvalidDomain("Enter a valid public domain name, such as example.com.")
    domain = domain.strip().rstrip(".").lower()
    if not _DOMAIN_RE.fullmatch(domain):
        raise InvalidDomain("Enter a valid public domain name, such as example.com.")

    cached = _get_cached(domain)
    if cached is not None:
        return cached

    await _wait_for_provider_slot()
    url = "https://rdap.org/domain/" + domain
    try:
        body, status, _headers, _connected_ip = await fetch_public_https(
            url,
            headers={
                "User-Agent": "ScopeForge/1.0 (+https://github.com/SurajKrChauhan/scopeforge)",
                "Accept": "application/rdap+json, application/json",
            },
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
    result = {
        "domain": payload.get("ldhName", domain),
        "handle": payload.get("handle"),
        "status": payload.get("status", []),
        "events": events,
        "nameservers": nameservers,
        "secure_dns": (payload.get("secureDNS") or {}).get("delegationSigned"),
        "rdap_source": "rdap.org",
        "notice": "Registration data is public, may be redacted, and can be incomplete or delayed.",
    }
    _store_cached(domain, result)
    return copy.deepcopy(result)
