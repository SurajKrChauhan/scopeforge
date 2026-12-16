"""Tests for optional public-data provider configuration and contracts."""
import asyncio
import json

import pytest

from app.providers.base import ProviderError, ProviderSettings
from app.providers.ipwhois import IPWhoIsProvider
from app.providers.registry import ProviderRegistry


def test_provider_is_disabled_by_default():
    settings = ProviderSettings.from_env("example", environ={})
    assert settings.enabled is False
    assert settings.api_key is None


def test_provider_can_be_enabled_explicitly():
    settings = ProviderSettings.from_env(
        "example",
        api_key_env="EXAMPLE_API_KEY",
        environ={
            "SCOPEFORGE_PROVIDER_EXAMPLE_ENABLED": "true",
            "EXAMPLE_API_KEY": "test-secret",
        },
    )
    assert settings.enabled is True
    assert settings.api_key == "test-secret"


@pytest.mark.parametrize("value", ["maybe", "enabled", "2"])
def test_invalid_boolean_configuration_is_rejected(value):
    with pytest.raises(ValueError):
        ProviderSettings.from_env(
            "example",
            environ={"SCOPEFORGE_PROVIDER_EXAMPLE_ENABLED": value},
        )


def test_registry_rejects_duplicate_provider():
    provider = IPWhoIsProvider(ProviderSettings("ipwhois", True))
    registry = ProviderRegistry()
    registry.register(provider)
    with pytest.raises(ValueError):
        registry.register(provider)


def test_registry_status_never_exposes_credentials():
    provider = IPWhoIsProvider(
        ProviderSettings("ipwhois", True, api_key="do-not-leak")
    )
    registry = ProviderRegistry()
    registry.register(provider)
    status = registry.status()
    assert status == [{"id": "ipwhois", "name": "ipwho.is", "enabled": True}]
    assert "do-not-leak" not in repr(status)


def test_disabled_provider_is_not_retrievable():
    registry = ProviderRegistry()
    registry.register(IPWhoIsProvider(ProviderSettings("ipwhois", False)))
    with pytest.raises(ProviderError, match="disabled"):
        registry.get("ipwhois")


def test_ipwhois_provider_normalizes_response(monkeypatch):
    async def fake_fetch(url, **kwargs):
        payload = {
            "success": True,
            "ip": "8.8.8.8",
            "country": "United States",
            "connection": {"isp": "Example ISP", "org": "Example Org"},
        }
        return json.dumps(payload).encode(), 200, {}, "203.0.113.10"

    monkeypatch.setattr("app.providers.ipwhois.fetch_public_https", fake_fetch)
    provider = IPWhoIsProvider(ProviderSettings("ipwhois", True))
    result = asyncio.run(provider.lookup("8.8.8.8"))
    assert result["ip"] == "8.8.8.8"
    assert result["isp"] == "Example ISP"
    assert result["country"] == "United States"


def test_disabled_ipwhois_provider_fails_closed():
    provider = IPWhoIsProvider(ProviderSettings("ipwhois", False))
    with pytest.raises(ProviderError, match="disabled"):
        asyncio.run(provider.lookup("8.8.8.8"))

def test_ipwhois_provider_rejects_redirects(monkeypatch):
    async def fake_fetch(url, **kwargs):
        return b"{}", 302, {}, "203.0.113.10"

    monkeypatch.setattr("app.providers.ipwhois.fetch_public_https", fake_fetch)
    provider = IPWhoIsProvider(ProviderSettings("ipwhois", True))
    with pytest.raises(ProviderError, match="redirected"):
        asyncio.run(provider.lookup("8.8.8.8"))


def test_provider_settings_reject_unsafe_limits():
    with pytest.raises(ValueError):
        ProviderSettings("example", True, timeout_seconds=0)
    with pytest.raises(ValueError):
        ProviderSettings("example", True, max_response_bytes=10_000_000)


def test_ipapi_provider_normalizes_response(monkeypatch):
    from app.providers.ipapi import IPApiProvider

    async def fake_fetch(url, **kwargs):
        payload = {
            "ip": "8.8.8.8",
            "version": "IPv4",
            "country_name": "United States",
            "region": "California",
            "city": "Mountain View",
            "org": "Example Network",
            "latitude": 37.4,
            "longitude": -122.1,
        }
        return json.dumps(payload).encode(), 200, {}, "203.0.113.11"

    monkeypatch.setattr("app.providers.ipapi.fetch_public_https", fake_fetch)
    provider = IPApiProvider(ProviderSettings("ipapi", True))
    result = asyncio.run(provider.lookup("8.8.8.8"))
    assert result["ip"] == "8.8.8.8"
    assert result["country"] == "United States"
    assert result["isp"] == "Example Network"


def test_ipapi_provider_rejects_redirects(monkeypatch):
    from app.providers.ipapi import IPApiProvider

    async def fake_fetch(url, **kwargs):
        return b"{}", 302, {}, "203.0.113.11"

    monkeypatch.setattr("app.providers.ipapi.fetch_public_https", fake_fetch)
    provider = IPApiProvider(ProviderSettings("ipapi", True))
    with pytest.raises(ProviderError, match="redirected"):
        asyncio.run(provider.lookup("8.8.8.8"))


def test_ipapi_provider_is_disabled_by_default(monkeypatch):
    from app.providers.ipapi import IPApiProvider

    monkeypatch.delenv("SCOPEFORGE_PROVIDER_IPAPI_ENABLED", raising=False)
    provider = IPApiProvider()
    assert provider.enabled is False
