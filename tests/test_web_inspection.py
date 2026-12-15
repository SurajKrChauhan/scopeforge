import socket
import pytest
from app.modules.web_inspection import InvalidTarget, validate_public_https_url, inspect_security_headers
import httpx

def public_dns(*args, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443))]

def test_accept_public_https_url(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", public_dns)
    assert validate_public_https_url("https://example.com/path") == "https://example.com/path"

@pytest.mark.parametrize("value", [
    "http://example.com", "https://localhost", "https://127.0.0.1",
    "https://user:pass@example.com", "https://example.com:8443",
    "https://example.com/path"
])
def test_reject_unsafe_urls(value, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", public_dns)
    if value == "https://example.com/path":
        pytest.skip("Covered by public HTTPS acceptance test.")
    with pytest.raises((InvalidTarget, LookupError)):
        validate_public_https_url(value)

def test_reject_hostname_resolving_private_ip(monkeypatch):
    def private_dns(*args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
    monkeypatch.setattr(socket, "getaddrinfo", private_dns)
    with pytest.raises(InvalidTarget):
        validate_public_https_url("https://example.com")

def test_security_header_classification():
    headers = httpx.Headers({
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "x-content-type-options": "nosniff"
    })
    result = inspect_security_headers(headers)
    assert result["count_present"] == 2
    assert "HSTS" in result["present"]
    assert "Content Security Policy" in result["missing"]
