import socket

import httpx
import pytest

from app.modules.web_inspection import InvalidTarget, validate_public_https_url, inspect_security_headers


def _answers(*addresses):
    return [
        (socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM, 6, "",
         (address, 443, 0, 0) if ":" in address else (address, 443))
        for address in addresses
    ]


def test_accept_public_https_url(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: _answers("8.8.8.8"))
    assert validate_public_https_url("https://example.com/path") == "https://example.com/path"


@pytest.mark.parametrize("value", [
    "http://example.com", "https://localhost", "https://127.0.0.1",
    "https://user:pass@example.com", "https://example.com:8443",
    "https://example.com/path"
])
def test_reject_unsafe_urls(value, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: _answers("8.8.8.8"))
    if value == "https://example.com/path":
        pytest.skip("Covered by public HTTPS acceptance test.")
    with pytest.raises((InvalidTarget, LookupError)):
        validate_public_https_url(value)


def test_reject_hostname_resolving_private_ip(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: _answers("127.0.0.1"))
    with pytest.raises(InvalidTarget):
        validate_public_https_url("https://example.com")


def test_reject_mixed_public_and_private_dns_answers(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: _answers("8.8.8.8", "10.0.0.8"))
    with pytest.raises(InvalidTarget):
        validate_public_https_url("https://example.com")


@pytest.mark.parametrize("address", ["::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1"])
def test_reject_non_public_ipv6_destinations(address, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: _answers(address))
    with pytest.raises(InvalidTarget):
        validate_public_https_url("https://example.com")


def test_normalizes_idna_hostname(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: _answers("8.8.8.8"))
    assert validate_public_https_url("https://bücher.de/path") == "https://xn--bcher-kva.de/path"


def test_security_header_classification():
    headers = httpx.Headers({
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "x-content-type-options": "nosniff"
    })
    result = inspect_security_headers(headers)
    assert result["count_present"] == 2
    assert "HSTS" in result["present"]
    assert "Content Security Policy" in result["missing"]



def test_public_page_rejects_redirect_without_following_it(monkeypatch):
    import asyncio

    from app.modules import web_inspection

    calls = []

    monkeypatch.setattr(web_inspection, "validate_public_https_url", lambda value: "https://example.com/")

    async def fake_fetch(url, **kwargs):
        calls.append(url)
        return b"", 302, httpx.Headers({"location": "http://127.0.0.1/admin"}), "8.8.8.8"

    monkeypatch.setattr(web_inspection, "fetch_public_https", fake_fetch)

    with pytest.raises(LookupError, match="Redirects are not followed"):
        asyncio.run(web_inspection.fetch_public_page("https://example.com/"))

    assert calls == ["https://example.com/"]
