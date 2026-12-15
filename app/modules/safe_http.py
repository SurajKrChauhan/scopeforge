"""Bounded HTTPS GETs connected to a validated, DNS-pinned public IP."""
from __future__ import annotations

import asyncio
import http.client
import ipaddress
import socket
import ssl
from urllib.parse import urlsplit

import httpx

from app.modules.domain_intelligence import InvalidTarget, resolve_public_addresses, validate_hostname


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a validated IP but verifies the original host."""

    def __init__(self, hostname: str, address: str, timeout: float):
        super().__init__(hostname, port=443, timeout=timeout, context=ssl.create_default_context())
        self._validated_address = address

    def connect(self) -> None:
        raw = socket.create_connection((self._validated_address, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def _public_addresses(host: str) -> list[str]:
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        normalized = validate_hostname(host)
        return resolve_public_addresses(normalized, 443)

    if literal.is_multicast or not literal.is_global or getattr(literal, "ipv4_mapped", None) is not None:
        raise InvalidTarget("Private and non-global IP addresses are not allowed.")
    return [str(literal)]


def _request_one(
    hostname: str,
    address: str,
    request_target: str,
    headers: dict[str, str],
    timeout: float,
    max_bytes: int,
) -> tuple[bytes, int, httpx.Headers]:
    connection = _PinnedHTTPSConnection(hostname, address, timeout)
    try:
        connection.putrequest("GET", request_target, skip_host=True, skip_accept_encoding=True)
        connection.putheader("Host", hostname if ":" not in hostname else f"[{hostname}]")
        for name, value in headers.items():
            connection.putheader(name, value)
        connection.putheader("Accept-Encoding", "identity")
        connection.putheader("Connection", "close")
        connection.endheaders()
        response = connection.getresponse()
        body = response.read(max_bytes + 1)
        response_headers = httpx.Headers(dict(response.getheaders()))
        return body, response.status, response_headers
    finally:
        connection.close()


def fetch_public_https_sync(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 7.0,
    max_bytes: int = 1_000_000,
) -> tuple[bytes, int, httpx.Headers, str]:
    """Resolve once, reject unsafe answers, and connect only to those exact IPs."""
    if len(url) > 2048:
        raise InvalidTarget("URL must be 2048 characters or fewer.")
    try:
        parsed = urlsplit(url)
        if parsed.scheme.lower() != "https" or not parsed.hostname or parsed.port not in (None, 443):
            raise InvalidTarget("Only standard-port HTTPS URLs are supported.")
        if parsed.username is not None or parsed.password is not None:
            raise InvalidTarget("Embedded URL credentials are not allowed.")
        hostname = parsed.hostname
        try:
            hostname = validate_hostname(hostname)
        except InvalidTarget:
            # A valid public IP literal is also an allowed target.
            try:
                ipaddress.ip_address(hostname)
            except ValueError:
                raise
        addresses = _public_addresses(hostname)
        target = parsed.path or "/"
        if parsed.query:
            target += "?" + parsed.query
    except ValueError as exc:
        if isinstance(exc, InvalidTarget):
            raise
        raise InvalidTarget("Enter a valid HTTPS URL.") from exc

    request_headers = {"User-Agent": "ScopeForge/1.0 (public HTTPS inspection)"}
    request_headers.update(headers or {})
    last_error: OSError | http.client.HTTPException | None = None
    for address in addresses:
        try:
            body, status, response_headers = _request_one(
                hostname, address, target, request_headers, timeout, max_bytes
            )
            if len(body) > max_bytes:
                raise LookupError(f"The HTTPS response exceeded the {max_bytes // 1_000_000} MB limit.")
            return body, status, response_headers, address
        except LookupError:
            raise
        except (OSError, http.client.HTTPException) as exc:
            last_error = exc
    raise LookupError("The HTTPS service could not be reached or its certificate could not be verified.") from last_error


async def fetch_public_https(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 7.0,
    max_bytes: int = 1_000_000,
) -> tuple[bytes, int, httpx.Headers, str]:
    return await asyncio.to_thread(
        fetch_public_https_sync, url, headers=headers, timeout=timeout, max_bytes=max_bytes
    )
