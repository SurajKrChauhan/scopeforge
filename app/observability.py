"""Low-cardinality Prometheus metrics for ScopeForge operations.

No request paths, client addresses, lookup targets, credentials or payloads
are recorded. The registry is intentionally custom (no process/environment
collectors) to keep the scrape surface narrow.
"""
from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, generate_latest, CONTENT_TYPE_LATEST

REGISTRY = CollectorRegistry(auto_describe=True)

HTTP_REQUESTS = Counter(
    "scopeforge_http_requests_total",
    "Completed API requests by method and status class.",
    ("method", "status_class"),
    registry=REGISTRY,
)
HTTP_DURATION = Histogram(
    "scopeforge_http_request_duration_seconds",
    "API request duration in seconds.",
    ("method",),
    buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10),
    registry=REGISTRY,
)
RATE_LIMIT_REJECTIONS = Counter(
    "scopeforge_rate_limit_rejections_total",
    "API requests rejected by the rate limiter.",
    registry=REGISTRY,
)
RATE_LIMIT_BACKEND_ERRORS = Counter(
    "scopeforge_rate_limit_backend_errors_total",
    "Shared rate-limit backend failures that caused fail-closed responses.",
    registry=REGISTRY,
)
PROVIDER_LOOKUPS = Gauge(
    "scopeforge_provider_lookups",
    "Process-local provider lookups observed by this instance.",
    registry=REGISTRY,
)
PROVIDER_CACHE_HITS = Gauge(
    "scopeforge_provider_cache_hits",
    "Process-local provider cache hits observed by this instance.",
    registry=REGISTRY,
)
PROVIDER_CACHE_MISSES = Gauge(
    "scopeforge_provider_cache_misses",
    "Process-local provider cache misses observed by this instance.",
    registry=REGISTRY,
)
PROVIDER_FAILOVERS = Gauge(
    "scopeforge_provider_failovers",
    "Process-local provider failovers observed by this instance.",
    registry=REGISTRY,
)
PROVIDER_REQUESTS = Gauge(
    "scopeforge_provider_requests",
    "Requests attempted against a provider on this instance.",
    ("provider_id",),
    registry=REGISTRY,
)
PROVIDER_SUCCESSES = Gauge(
    "scopeforge_provider_successes",
    "Successful requests recorded for a provider on this instance.",
    ("provider_id",),
    registry=REGISTRY,
)
PROVIDER_FAILURES = Gauge(
    "scopeforge_provider_failures",
    "Failed requests recorded for a provider on this instance.",
    ("provider_id",),
    registry=REGISTRY,
)
PROVIDER_HEALTH = Gauge(
    "scopeforge_provider_health",
    "Current provider state (1 for the active state, 0 otherwise).",
    ("provider_id", "state"),
    registry=REGISTRY,
)
CACHE_ENTRIES = Gauge(
    "scopeforge_provider_cache_entries",
    "Current number of cached provider results on this instance.",
    registry=REGISTRY,
)

_HEALTH_STATES = ("available", "degraded", "circuit_open", "disabled")


def record_http_request(method: str, status_code: int, duration_seconds: float) -> None:
    """Record only bounded method/status labels and request duration."""
    safe_method = method.upper() if method.upper() in {
        "GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"
    } else "OTHER"
    status_class = f"{int(status_code) // 100}xx"
    HTTP_REQUESTS.labels(safe_method, status_class).inc()
    HTTP_DURATION.labels(safe_method).observe(max(0.0, float(duration_seconds)))


def record_rate_limit_rejection() -> None:
    RATE_LIMIT_REJECTIONS.inc()


def record_rate_limit_backend_error() -> None:
    RATE_LIMIT_BACKEND_ERRORS.inc()


def update_provider_metrics(snapshot: dict) -> None:
    """Refresh gauges from the existing privacy-safe provider dashboard snapshot."""
    PROVIDER_LOOKUPS.set(snapshot.get("lookups", 0))
    PROVIDER_CACHE_HITS.set(snapshot.get("cache_hits", 0))
    PROVIDER_CACHE_MISSES.set(snapshot.get("cache_misses", 0))
    PROVIDER_FAILOVERS.set(snapshot.get("failovers", 0))
    cache = snapshot.get("cache", {})
    CACHE_ENTRIES.set(cache.get("entries", 0))
    for provider in snapshot.get("providers", []):
        provider_id = str(provider.get("id", "unknown"))
        PROVIDER_REQUESTS.labels(provider_id).set(provider.get("requests", 0))
        PROVIDER_SUCCESSES.labels(provider_id).set(provider.get("successes", 0))
        PROVIDER_FAILURES.labels(provider_id).set(provider.get("failures", 0))
        current = provider.get("health", "disabled")
        for state in _HEALTH_STATES:
            PROVIDER_HEALTH.labels(provider_id, state).set(1 if current == state else 0)


def render_metrics() -> tuple[bytes, str]:
    return generate_latest(REGISTRY), CONTENT_TYPE_LATEST