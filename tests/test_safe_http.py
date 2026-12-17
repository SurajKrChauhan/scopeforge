import socket

import httpx
import pytest

from app.modules.safe_http import fetch_public_https_sync


def _answers(*addresses):
    return [
        (socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM, 6, "",
         (address, 443, 0, 0) if ":" in address else (address, 443))
        for address in addresses
    ]


def test_fetch_uses_the_exact_validated_dns_address(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: _answers("8.8.8.8"))
    seen = {}

    def fake_request(host, address, target, headers, timeout, max_bytes):
        seen.update(host=host, address=address, target=target, host_header=headers["Host"] if "Host" in headers else host)
        return b"hello", 200, httpx.Headers({"content-type": "text/plain"})

    monkeypatch.setattr("app.modules.safe_http._request_one", fake_request)
    body, status, headers, connected_ip = fetch_public_https_sync("https://example.com/path?q=1")
    assert body == b"hello"
    assert status == 200
    assert headers["content-type"] == "text/plain"
    assert connected_ip == "8.8.8.8"
    assert seen["address"] == "8.8.8.8"
    assert seen["target"] == "/path?q=1"


def test_fetch_rejects_mixed_dns_answers_before_connecting(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: _answers("8.8.8.8", "10.0.0.5"))
    called = False

    def fake_request(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("must not connect")

    monkeypatch.setattr("app.modules.safe_http._request_one", fake_request)
    with pytest.raises(ValueError):
        fetch_public_https_sync("https://example.com/")
    assert called is False


def test_fetch_rejects_multicast_ip_literal(monkeypatch):
    with pytest.raises(ValueError):
        fetch_public_https_sync("https://224.0.0.1/")



@pytest.mark.parametrize("address", [
    "64:ff9b::a9fe:a9fe",
    "64:ff9b:1::a9fe:a9fe",
    "2002:a9fe:a9fe::1",
    "2001::1",
])
def test_fetch_rejects_ipv6_transition_addresses(address):
    with pytest.raises(ValueError):
        fetch_public_https_sync(f"https://[{address}]/")


@pytest.mark.parametrize("url", [
    "http://example.com/",
    "https://user:password@example.com/",
    "https://example.com:8443/",
])
def test_fetch_rejects_unsafe_url_forms_before_connecting(url, monkeypatch):
    called = False

    def fake_request(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("unsafe URL must not connect")

    monkeypatch.setattr("app.modules.safe_http._request_one", fake_request)
    with pytest.raises(ValueError):
        fetch_public_https_sync(url)
    assert called is False


def test_fetch_rejects_response_body_over_limit(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: _answers("8.8.8.8"))
    monkeypatch.setattr(
        "app.modules.safe_http._request_one",
        lambda *args, **kwargs: (b"12345", 200, httpx.Headers({"content-type": "text/plain"})),
    )

    with pytest.raises(LookupError, match="response exceeded"):
        fetch_public_https_sync("https://example.com/", max_bytes=4)
