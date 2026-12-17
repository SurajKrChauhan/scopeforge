"""Passive DNS, reverse DNS, and TLS inspection helpers."""
from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from typing import Any

import dns.resolver


class InvalidTarget(ValueError):
    """Raised when a hostname or address is invalid or out of scope."""


def validate_hostname(value: str) -> str:
    host = value.strip().rstrip(".").lower()
    if not host or len(host) > 253 or "://" in host or "/" in host or ":" in host:
        raise InvalidTarget("Enter a hostname only, such as example.com.")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidTarget("The hostname is not valid.") from exc
    labels = host.split(".")
    if len(labels) < 2 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in labels
    ):
        raise InvalidTarget("Enter a valid fully qualified domain name.")
    return host


def is_public_unicast_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return whether an address is safe for public outbound connections.

    In addition to Python's global-unicast classification, reject reserved
    ranges and IPv6 transition prefixes that can encode non-public IPv4 targets.
    """
    if (
        not address.is_global
        or address.is_multicast
        or address.is_reserved
        or getattr(address, "ipv4_mapped", None) is not None
    ):
        return False
    if isinstance(address, ipaddress.IPv6Address):
        transition_ranges = (
            ipaddress.ip_network("64:ff9b::/96"),   # Well-known NAT64
            ipaddress.ip_network("64:ff9b:1::/48"), # Local-use NAT64
            ipaddress.ip_network("2002::/16"),      # 6to4
            ipaddress.ip_network("2001::/32"),      # Teredo
        )
        if any(address in network for network in transition_ranges):
            return False
    return True


def resolve_public_addresses(host: str, port: int = 443) -> list[str]:
    """Resolve once and reject the entire hostname if any answer is non-public."""
    try:
        results = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise LookupError("The hostname could not be resolved.") from exc
    addresses = sorted({item[4][0].split("%", 1)[0] for item in results})
    if not addresses:
        raise LookupError("The hostname has no address records.")
    for value in addresses:
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise InvalidTarget("The hostname returned an invalid IP address.") from exc
        if not is_public_unicast_address(address):
            raise InvalidTarget("Targets resolving to private or non-global IP addresses are not allowed.")
    return addresses


def _resolve_public_host(host: str) -> list[str]:
    return resolve_public_addresses(host, 443)


def lookup_dns(hostname: str) -> dict[str, Any]:
    host = validate_hostname(hostname)
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2.0
    resolver.lifetime = 4.0
    records = {}
    for kind in ("A", "AAAA", "MX", "NS", "TXT", "CAA"):
        try:
            answer = resolver.resolve(host, kind, raise_on_no_answer=False)
            records[kind] = [record.to_text() for record in answer] if answer.rrset else []
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            records[kind] = []
    return {"hostname": host, "records": records, "note": "Public DNS data; results depend on resolver visibility."}


def reverse_dns(value: str) -> dict[str, Any]:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise InvalidTarget("Enter a valid IPv4 or IPv6 address.") from exc
    if not is_public_unicast_address(address):
        raise InvalidTarget("Only globally routable public IP addresses are allowed.")
    try:
        name, aliases, _ = socket.gethostbyaddr(str(address))
        return {"ip": str(address), "hostname": name, "aliases": aliases}
    except (socket.herror, socket.gaierror):
        return {"ip": str(address), "hostname": None, "aliases": []}


def inspect_tls(hostname: str) -> dict[str, Any]:
    """Connect to an already-resolved public IP, retaining hostname SNI and verification."""
    host = validate_hostname(hostname)
    addresses = _resolve_public_host(host)
    context = ssl.create_default_context()
    last_error: OSError | ssl.SSLError | None = None
    for address in addresses:
        try:
            with socket.create_connection((address, 443), timeout=4.0) as raw:
                with context.wrap_socket(raw, server_hostname=host) as conn:
                    cert = conn.getpeercert()
                    return {
                        "hostname": host,
                        "tls_version": conn.version(),
                        "cipher": conn.cipher()[0] if conn.cipher() else None,
                        "subject": dict(item[0] for item in cert.get("subject", [])),
                        "issuer": dict(item[0] for item in cert.get("issuer", [])),
                        "not_before": cert.get("notBefore"),
                        "not_after": cert.get("notAfter"),
                        "san": [value for kind, value in cert.get("subjectAltName", []) if kind == "DNS"][:30],
                        "verified": True,
                        "connected_ip": address,
                    }
        except (OSError, ssl.SSLError) as exc:
            last_error = exc
    raise LookupError("TLS inspection failed or the certificate could not be verified.") from last_error
