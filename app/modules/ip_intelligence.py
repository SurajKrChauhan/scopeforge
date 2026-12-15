"""Public IP intelligence lookup with strict address validation."""
from ipaddress import ip_address

from app.providers.ipwhois import IPWhoIsProvider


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


_ipwhois_provider = IPWhoIsProvider()


async def lookup_public_ip(value: str) -> dict:
    """Look up a validated public IP through the configured provider adapter."""
    address = validate_public_ip(value)
    return await _ipwhois_provider.lookup(address.compressed)
