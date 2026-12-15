"""Shared contracts and environment-backed settings for external providers."""
from __future__ import annotations

import os
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


class ProviderError(LookupError):
    """A provider is disabled, unavailable, or returned an invalid response."""


def _env_name(provider_id: str, suffix: str) -> str:
    normalized = re.sub(r"[^A-Z0-9]+", "_", provider_id.upper()).strip("_")
    if not normalized:
        raise ValueError("Provider ID must contain at least one letter or number.")
    return f"SCOPEFORGE_PROVIDER_{normalized}_{suffix}"


def _parse_bool(value: str, *, variable: str) -> bool:
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{variable} must be a boolean (true/false).")


@dataclass(frozen=True)
class ProviderSettings:
    """Non-secret runtime settings; credentials are never exposed in status output."""

    provider_id: str
    enabled: bool
    api_key: str | None = None
    timeout_seconds: float = 8.0
    max_response_bytes: int = 1_000_000

    def __post_init__(self) -> None:
        if self.timeout_seconds <= 0 or self.timeout_seconds > 60:
            raise ValueError("Provider timeout must be greater than 0 and at most 60 seconds.")
        if self.max_response_bytes < 1 or self.max_response_bytes > 5_000_000:
            raise ValueError("Provider response limit must be between 1 byte and 5 MB.")

    @classmethod
    def from_env(
        cls,
        provider_id: str,
        *,
        default_enabled: bool = False,
        api_key_env: str | None = None,
        environ: dict[str, str] | None = None,
    ) -> "ProviderSettings":
        env = os.environ if environ is None else environ
        enabled_name = _env_name(provider_id, "ENABLED")
        enabled_value = env.get(enabled_name)
        enabled = default_enabled if enabled_value is None else _parse_bool(
            enabled_value, variable=enabled_name
        )
        api_key = env.get(api_key_env, "").strip() if api_key_env else ""
        return cls(provider_id=provider_id, enabled=enabled, api_key=api_key or None)


class PublicDataProvider(ABC):
    """Minimal contract for a single public-data source."""

    provider_id: str
    display_name: str

    def __init__(self, settings: ProviderSettings):
        if settings.provider_id != self.provider_id:
            raise ValueError("Provider settings ID does not match the provider.")
        self.settings = settings

    @property
    def enabled(self) -> bool:
        return self.settings.enabled

    @abstractmethod
    async def lookup(self, target: str) -> dict[str, Any]:
        """Fetch and normalize public data for a validated target."""
