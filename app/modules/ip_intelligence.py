"""Public IP intelligence lookup with strict address validation."""

from ipaddress import ip_address
from typing import Any

import httpx


class InvalidIPAddress(ValueError):
    """Raised when an address is malformed or is not globally routable."""


def validate_public_ip(value: str):
    """Parse an IP address and reject non-global addresses."""
    try:
        address = ip_address(value.strip())
    except ValueError as exc:
        raise InvalidIPAddress("Enter a valid IPv4 or IPv6 address.") from exc

    if not address.is_global:
        raise InvalidIPAddress("Only globally routable public IP addresses are allowed.")

    return address


async def lookup_public_ip(value: str) -> dict[str, Any]:
    """Look up a public IP address using the ipwho.is API."""
    address = validate_public_ip(value)
    url = f"https://ipwho.is/{address.compressed}"

    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        response = await client.get(url, headers={"Accept": "application/json"})
        response.raise_for_status()
        payload = response.json()

    if not payload.get("success", False):
        message = payload.get("message") or "The lookup provider could not resolve this IP."
        raise LookupError(message)

    connection = payload.get("connection") or {}

    return {
        "ip": payload.get("ip"),
        "type": payload.get("type"),
        "continent": payload.get("continent"),
        "country": payload.get("country"),
        "region": payload.get("region"),
        "city": payload.get("city"),
        "latitude": payload.get("latitude"),
        "longitude": payload.get("longitude"),
        "isp": connection.get("isp"),
        "organization": connection.get("org"),
        "domain": connection.get("domain"),
    }
