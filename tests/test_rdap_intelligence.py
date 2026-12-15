"""Tests for RDAP validation, redirect policy, caching and throttling."""
import asyncio

import httpx
import pytest

from app.modules import rdap_intelligence as rdap
from app.modules.rdap_intelligence import _DOMAIN_RE, lookup_domain_registration


@pytest.fixture(autouse=True)
def reset_rdap_state():
    with rdap._state_lock:
        rdap._cache.clear()
        rdap._next_provider_request_at = 0.0
    yield
    with rdap._state_lock:
        rdap._cache.clear()
        rdap._next_provider_request_at = 0.0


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


def test_rdap_successful_result_is_cached_and_returned_as_copy(monkeypatch):
    calls = []

    async def fake_fetch(url, **kwargs):
        calls.append(url)
        return (
            b'{"ldhName":"example.com","status":["active"]}',
            200,
            httpx.Headers({"content-type": "application/rdap+json"}),
            "8.8.8.8",
        )

    monkeypatch.setattr("app.modules.rdap_intelligence.fetch_public_https", fake_fetch)
    first = asyncio.run(lookup_domain_registration("EXAMPLE.COM."))
    first["status"].append("tampered")
    second = asyncio.run(lookup_domain_registration("example.com"))
    assert len(calls) == 1
    assert second["status"] == ["active"]


def test_rdap_cache_expires(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(rdap.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(rdap, "RDAP_CACHE_TTL_SECONDS", 10)
    rdap._store_cached("example.com", {"domain": "example.com"})
    assert rdap._get_cached("example.com") == {"domain": "example.com"}
    clock[0] = 111.0
    assert rdap._get_cached("example.com") is None


def test_rdap_cache_is_bounded(monkeypatch):
    monkeypatch.setattr(rdap, "RDAP_CACHE_MAX_ENTRIES", 2)
    rdap._store_cached("one.example", {"domain": "one.example"})
    rdap._store_cached("two.example", {"domain": "two.example"})
    rdap._store_cached("three.example", {"domain": "three.example"})
    assert len(rdap._cache) == 2
    assert rdap._get_cached("one.example") is None
    assert rdap._get_cached("three.example") == {"domain": "three.example"}


def test_rdap_provider_requests_are_spaced(monkeypatch):
    clock = [100.0]
    waits = []
    monkeypatch.setattr(rdap.time, "monotonic", lambda: clock[0])

    async def fake_sleep(seconds):
        waits.append(seconds)

    monkeypatch.setattr(rdap.asyncio, "sleep", fake_sleep)

    async def run():
        await rdap._wait_for_provider_slot()
        await rdap._wait_for_provider_slot()

    asyncio.run(run())
    assert waits == [1.0]
