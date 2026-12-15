"""Explicit provider registry; integrations are never imported dynamically."""
from __future__ import annotations

from app.providers.base import ProviderError, PublicDataProvider


class ProviderRegistry:
    def __init__(self) -> None:
        self._providers: dict[str, PublicDataProvider] = {}

    def register(self, provider: PublicDataProvider) -> None:
        provider_id = provider.provider_id
        if provider_id in self._providers:
            raise ValueError(f"Provider already registered: {provider_id}")
        self._providers[provider_id] = provider

    def get(self, provider_id: str, *, require_enabled: bool = True) -> PublicDataProvider:
        provider = self._providers.get(provider_id)
        if provider is None:
            raise ProviderError(f"Unknown data provider: {provider_id}")
        if require_enabled and not provider.enabled:
            raise ProviderError(f"Data provider is disabled: {provider_id}")
        return provider

    def status(self) -> list[dict[str, str | bool]]:
        """Return safe metadata only; never include API keys or other secrets."""
        return [
            {
                "id": provider.provider_id,
                "name": provider.display_name,
                "enabled": provider.enabled,
            }
            for provider in self._providers.values()
        ]
