"""Resilient provider execution with in-memory cache and circuit health."""
from __future__ import annotations

import asyncio
import copy
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Iterable

from app.providers.base import ProviderError, PublicDataProvider


CACHE_TTL_SECONDS = 300
CACHE_MAX_ENTRIES = 512
FAILURES_BEFORE_CIRCUIT_OPEN = 3
CIRCUIT_COOLDOWN_SECONDS = 60


@dataclass
class _ProviderHealth:
    consecutive_failures: int = 0
    successes: int = 0
    failures: int = 0
    last_success_at: float | None = None
    last_failure_at: float | None = None
    requests: int = 0
    circuit_open_until: float = 0.0


class ProviderService:
    """Try configured providers in order; cache successes and isolate failures."""

    def __init__(
        self,
        providers: Iterable[PublicDataProvider],
        *,
        cache_ttl_seconds: int = CACHE_TTL_SECONDS,
        cache_max_entries: int = CACHE_MAX_ENTRIES,
        failures_before_open: int = FAILURES_BEFORE_CIRCUIT_OPEN,
        circuit_cooldown_seconds: int = CIRCUIT_COOLDOWN_SECONDS,
    ) -> None:
        if cache_ttl_seconds < 0 or cache_max_entries < 1:
            raise ValueError("Cache TTL must be non-negative and capacity must be positive.")
        if failures_before_open < 1 or circuit_cooldown_seconds < 1:
            raise ValueError("Circuit-breaker limits must be positive.")
        self._providers = list(providers)
        ids = [provider.provider_id for provider in self._providers]
        if len(ids) != len(set(ids)):
            raise ValueError("Provider IDs must be unique.")
        self._health = {provider.provider_id: _ProviderHealth() for provider in self._providers}
        self._cache: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self._lock = threading.RLock()
        self._cache_ttl = cache_ttl_seconds
        self._cache_max_entries = cache_max_entries
        self._failure_threshold = failures_before_open
        self._cooldown = circuit_cooldown_seconds
        self._metrics = {"lookups": 0, "cache_hits": 0, "cache_misses": 0, "failovers": 0}

    def _cached(self, key: str) -> dict[str, Any] | None:
        now = time.monotonic()
        with self._lock:
            entry = self._cache.get(key)
            if entry is None:
                self._metrics["cache_misses"] += 1
                return None
            expires_at, value = entry
            if expires_at <= now:
                del self._cache[key]
                self._metrics["cache_misses"] += 1
                return None
            self._cache.move_to_end(key)
            self._metrics["cache_hits"] += 1
            return copy.deepcopy(value)

    def _store(self, key: str, value: dict[str, Any]) -> None:
        if self._cache_ttl == 0:
            return
        with self._lock:
            self._cache[key] = (time.monotonic() + self._cache_ttl, copy.deepcopy(value))
            self._cache.move_to_end(key)
            while len(self._cache) > self._cache_max_entries:
                self._cache.popitem(last=False)

    def _record_success(self, provider_id: str) -> None:
        with self._lock:
            health = self._health[provider_id]
            health.successes += 1
            health.consecutive_failures = 0
            health.last_success_at = time.time()
            health.circuit_open_until = 0.0

    def _record_failure(self, provider_id: str) -> None:
        with self._lock:
            health = self._health[provider_id]
            health.failures += 1
            health.consecutive_failures += 1
            health.last_failure_at = time.time()
            if health.consecutive_failures >= self._failure_threshold:
                health.circuit_open_until = time.monotonic() + self._cooldown

    async def lookup(self, key: str) -> dict[str, Any]:
        with self._lock:
            self._metrics["lookups"] += 1
        cached = self._cached(key)
        if cached is not None:
            return cached

        attempted = 0
        last_error: ProviderError | None = None
        now = time.monotonic()
        for provider in self._providers:
            if not provider.enabled:
                continue
            with self._lock:
                health = self._health[provider.provider_id]
                if health.circuit_open_until > now:
                    continue
                health.requests += 1
                if health.circuit_open_until:
                    health.circuit_open_until = 0.0
                    health.consecutive_failures = 0
            attempted += 1
            try:
                result = await provider.lookup(key)
                if not isinstance(result, dict) or not result:
                    raise ProviderError("Provider returned an empty or invalid result.")
                self._record_success(provider.provider_id)
                if attempted > 1:
                    with self._lock:
                        self._metrics["failovers"] += 1
                self._store(key, result)
                return copy.deepcopy(result)
            except Exception as exc:
                self._record_failure(provider.provider_id)
                last_error = exc if isinstance(exc, ProviderError) else ProviderError(
                    "A public-data provider failed unexpectedly."
                )

        if attempted == 0:
            raise ProviderError("No public IP data providers are currently enabled or healthy.")
        raise ProviderError("All configured public IP providers are unavailable.") from last_error

    def health_status(self) -> list[dict[str, Any]]:
        """Expose operational counters only; never expose credentials or raw errors."""
        now_mono = time.monotonic()
        now_wall = time.time()
        rows = []
        with self._lock:
            for provider in self._providers:
                state = self._health[provider.provider_id]
                is_open = state.circuit_open_until > now_mono
                rows.append({
                    "id": provider.provider_id,
                    "name": provider.display_name,
                    "enabled": provider.enabled,
                    "health": "disabled" if not provider.enabled else ("circuit_open" if is_open else ("degraded" if state.consecutive_failures else "available")),
                    "successes": state.successes,
                    "failures": state.failures,
                    "requests": state.requests,
                    "last_success_age_seconds": None if state.last_success_at is None else max(0, int(now_wall - state.last_success_at)),
                    "last_failure_age_seconds": None if state.last_failure_at is None else max(0, int(now_wall - state.last_failure_at)),
                })
        return rows

    def dashboard_status(self) -> dict[str, Any]:
        """Return operational metrics without targets, credentials or provider errors."""
        with self._lock:
            metrics = dict(self._metrics)
            cache_entries = len(self._cache)
        return {
            **metrics,
            "cache": {"entries": cache_entries, "capacity": self._cache_max_entries, "ttl_seconds": self._cache_ttl},
            "providers": self.health_status(),
        }
