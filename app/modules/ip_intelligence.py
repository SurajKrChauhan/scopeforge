"""Public IP intelligence lookup with validation and provider failover."""
from ipaddress import ip_address

from app.providers.base import ProviderSettings
from app.providers.ipapi import IPApiProvider
from app.providers.ipwhois import IPWhoIsProvider
from app.providers.service import ProviderService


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


# Keep the established provider first; the secondary source is opt-in.
provider_service = ProviderService([
    IPWhoIsProvider(),
    IPApiProvider(ProviderSettings.from_env("ipapi", default_enabled=False)),
])


async def lookup_public_ip(value: str) -> dict:
    """Return cached data or try enabled public IP providers in priority order."""
    address = validate_public_ip(value)
    return await provider_service.lookup(address.compressed)
