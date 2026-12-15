"""Tests for RDAP domain target validation and redirect policy."""
import asyncio

import httpx
import pytest

from app.modules.rdap_intelligence import InvalidDomain, _DOMAIN_RE, lookup_domain_registration


@pytest.mark.parametrize("domain", ["example.com", "sub.example.co.in", "my-domain.org"])
def test_accepts_domain_names(domain):
    assert _DOMAIN_RE.fullmatch(domain)


@pytest.mark.parametrize("domain", ["", "localhost", "127.0.0.1", "-bad.example", "bad..example", "https://example.com"])
def test_rejects_invalid_domain_names(domain):
    assert not _DOMAIN_RE.fullmatch(domain)


def test_rdap_redirects_are_not_followed(monkeypatch):
    class FakeClient:
        def __init__(self, *args, **kwargs):
            assert kwargs["follow_redirects"] is False
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            return False
        async def get(self, url):
            return httpx.Response(302, headers={"Location": "http://127.0.0.1/admin"}, request=httpx.Request("GET", url))
    monkeypatch.setattr("app.modules.rdap_intelligence.httpx.AsyncClient", FakeClient)
    with pytest.raises(LookupError, match="redirected"):
        asyncio.run(lookup_domain_registration("example.com"))
