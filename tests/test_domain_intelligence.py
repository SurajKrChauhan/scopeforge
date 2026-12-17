import socket

import pytest

from app.modules.domain_intelligence import (
    InvalidTarget,
    resolve_public_addresses,
    validate_hostname,
)


def test_hostname_normalization():
    assert validate_hostname("Example.COM.") == "example.com"


def test_hostname_idna_is_normalized_to_ascii():
    assert validate_hostname("bücher.de") == "xn--bcher-kva.de"


@pytest.mark.parametrize("value", ["https://example.com", "localhost", "-bad.example", "bad host.com", "example.com/path"])
def test_reject_invalid_hostname(value):
    with pytest.raises(InvalidTarget):
        validate_hostname(value)


def _answers(*addresses):
    return [
        (socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 443, 0, 0) if ":" in address else (address, 443))
        for address in addresses
    ]


def test_resolver_returns_unique_public_addresses(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: _answers("8.8.8.8", "1.1.1.1", "8.8.8.8"))
    assert resolve_public_addresses("example.com") == ["1.1.1.1", "8.8.8.8"]


@pytest.mark.parametrize("address", [
    "127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "fc00::1",
    "fe80::1", "224.0.0.1", "0.0.0.0", "::ffff:127.0.0.1",
    "64:ff9b::a9fe:a9fe", "64:ff9b:1::a9fe:a9fe",
    "2002:a9fe:a9fe::1", "2001::1",
])
def test_resolver_rejects_non_public_answers(address, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: _answers(address))
    with pytest.raises(InvalidTarget):
        resolve_public_addresses("example.com")


def test_resolver_rejects_mixed_public_and_private_answers(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: _answers("8.8.8.8", "10.0.0.5"))
    with pytest.raises(InvalidTarget):
        resolve_public_addresses("example.com")
