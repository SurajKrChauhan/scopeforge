"""Failover, circuit-breaker, health and cache behavior tests."""
import asyncio

import pytest

from app.providers.base import ProviderError, ProviderSettings, PublicDataProvider
from app.providers.service import ProviderService


class FakeProvider(PublicDataProvider):
    display_name = "Fake provider"

    def __init__(self, provider_id, *, enabled=True, result=None, failures=0):
        self.provider_id = provider_id
        self.result = result or {"ip": "8.8.8.8", "country": "Test"}
        self.failures_left = failures
        super().__init__(ProviderSettings(provider_id, enabled))

    async def lookup(self, target):
        if self.failures_left:
            self.failures_left -= 1
            raise ProviderError("simulated provider failure")
        return dict(self.result)


def test_failover_uses_secondary_after_primary_failure():
    primary = FakeProvider("primary", failures=1)
    secondary = FakeProvider("secondary", result={"ip": "8.8.8.8", "country": "Fallback"})
    service = ProviderService([primary, secondary], cache_ttl_seconds=0)

    result = asyncio.run(service.lookup("8.8.8.8"))

    assert result["country"] == "Fallback"
    health = service.health_status()
    assert health[0]["failures"] == 1
    assert health[1]["successes"] == 1


def test_successful_results_are_cached_and_copied():
    provider = FakeProvider("primary")
    service = ProviderService([provider], cache_ttl_seconds=60)

    first = asyncio.run(service.lookup("8.8.8.8"))
    first["country"] = "mutated"
    second = asyncio.run(service.lookup("8.8.8.8"))

    assert second["country"] == "Test"
    assert service.health_status()[0]["successes"] == 1


def test_disabled_provider_is_skipped():
    disabled = FakeProvider("disabled", enabled=False)
    enabled = FakeProvider("enabled")
    service = ProviderService([disabled, enabled], cache_ttl_seconds=0)

    result = asyncio.run(service.lookup("8.8.8.8"))

    assert result["ip"] == "8.8.8.8"
    assert service.health_status()[0]["health"] == "disabled"
    assert service.health_status()[1]["successes"] == 1


def test_circuit_breaker_skips_provider_after_threshold():
    primary = FakeProvider("primary", failures=3)
    secondary = FakeProvider("secondary", result={"ip": "8.8.8.8", "country": "Fallback"})
    service = ProviderService(
        [primary, secondary],
        cache_ttl_seconds=0,
        failures_before_open=2,
        circuit_cooldown_seconds=60,
    )

    for _ in range(2):
        asyncio.run(service.lookup("8.8.8.8"))
    status = service.health_status()

    assert status[0]["health"] == "circuit_open"
    assert status[1]["successes"] == 2


def test_all_unavailable_providers_raise_safe_error():
    service = ProviderService([FakeProvider("disabled", enabled=False)])
    with pytest.raises(ProviderError, match="No public IP data providers"):
        asyncio.run(service.lookup("8.8.8.8"))


def test_provider_service_rejects_duplicate_ids():
    first = FakeProvider("same")
    second = FakeProvider("same")
    with pytest.raises(ValueError, match="unique"):
        ProviderService([first, second])


def test_provider_service_validates_cache_and_circuit_limits():
    provider = FakeProvider("primary")
    with pytest.raises(ValueError):
        ProviderService([provider], cache_max_entries=0)
    with pytest.raises(ValueError):
        ProviderService([provider], failures_before_open=0)


def test_dashboard_metrics_count_cache_and_provider_requests():
    provider = FakeProvider("primary")
    service = ProviderService([provider], cache_ttl_seconds=60)
    asyncio.run(service.lookup("8.8.8.8"))
    asyncio.run(service.lookup("8.8.8.8"))
    snapshot = service.dashboard_status()
    assert snapshot["lookups"] == 2
    assert snapshot["cache_misses"] == 1
    assert snapshot["cache_hits"] == 1
    assert snapshot["failovers"] == 0
    assert snapshot["cache"]["entries"] == 1
    assert snapshot["providers"][0]["requests"] == 1
