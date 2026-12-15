"""Public IP intelligence lookup with strict address validation."""
from ipaddress import ip_address

from app.providers.ipwhois import IPWhoIsProvider
from app.providers.registry import ProviderRegistry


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


# Explicit composition: providers are allowlisted here, never loaded from user input.
provider_registry = ProviderRegistry()
provider_registry.register(IPWhoIsProvider())


async def lookup_public_ip(value: str) -> dict:
    """Look up a validated public IP through the registered provider adapter."""
    address = validate_public_ip(value)
    provider = provider_registry.get("ipwhois")
    return await provider.lookup(address.compressed)
