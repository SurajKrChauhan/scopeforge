"""Tests for RDAP domain validation and redirect policy."""
import asyncio

import httpx
import pytest

from app.modules.rdap_intelligence import _DOMAIN_RE, lookup_domain_registration


@pytest.mark.parametrize("domain", ["example.com", "sub.example.co.in", "my-domain.org"])
def test_accepts_domain_names(domain):
    assert _DOMAIN_RE.fullmatch(domain)


@pytest.mark.parametrize("domain", ["", "localhost", "127.0.0.1", "-bad.example", "bad..example", "https://example.com"])
def test_rejects_invalid_domain_names(domain):
    assert not _DOMAIN_RE.fullmatch(domain)


def test_rdap_redirects_are_not_followed(monkeypatch):
    async def fake_fetch(url, **kwargs):
        assert url == "https://rdap.org/domain/example.com"
        assert kwargs["max_bytes"] == 1_000_000
        return b"", 302, httpx.Headers({"location": "http://127.0.0.1/admin"}), "8.8.8.8"

    monkeypatch.setattr("app.modules.rdap_intelligence.fetch_public_https", fake_fetch)
    with pytest.raises(LookupError, match="redirected"):
        asyncio.run(lookup_domain_registration("example.com"))


def test_rdap_parses_pinned_response(monkeypatch):
    async def fake_fetch(url, **kwargs):
        return (
            b'{"ldhName":"example.com","events":[{"eventAction":"registration","eventDate":"2020-01-01"}],"nameservers":[{"ldhName":"ns1.example.com"}]}',
            200,
            httpx.Headers({"content-type": "application/rdap+json"}),
            "8.8.8.8",
        )

    monkeypatch.setattr("app.modules.rdap_intelligence.fetch_public_https", fake_fetch)
    result = asyncio.run(lookup_domain_registration("example.com"))
    assert result["domain"] == "example.com"
    assert result["rdap_source"] == "rdap.org"
    assert result["nameservers"] == ["ns1.example.com"]
