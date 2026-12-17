"""Privacy and access-control tests for operational metrics."""
from fastapi.testclient import TestClient

from app import main
from app.observability import (
    record_http_request,
    record_rate_limit_backend_error,
    record_rate_limit_rejection,
    render_metrics,
    update_provider_metrics,
)


client = TestClient(main.app, client=("192.0.2.210", 1234))


def test_metrics_endpoint_is_disabled_without_a_scrape_token(monkeypatch):
    monkeypatch.delenv("SCOPEFORGE_METRICS_TOKEN", raising=False)
    response = client.get("/metrics")
    assert response.status_code == 404


def test_metrics_endpoint_requires_matching_bearer_token(monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_METRICS_TOKEN", "metrics-scrape-token-with-at-least-32-chars")
    assert client.get("/metrics").status_code == 404
    assert client.get("/metrics", headers={"Authorization": "Basic ignored"}).status_code == 404
    response = client.get(
        "/metrics",
        headers={"Authorization": "Bearer metrics-scrape-token-with-at-least-32-chars"},
    )
    assert response.status_code == 200
    assert "scopeforge_provider_lookups" in response.text
    assert "scopeforge_http_requests_total" in response.text


def test_metrics_record_bounded_labels_and_provider_health_without_targets():
    record_http_request("GET", 503, 0.25)
    record_http_request("GET /private-target/secret", 500, 0.1)
    record_rate_limit_rejection()
    record_rate_limit_backend_error()
    update_provider_metrics({
        "lookups": 4,
        "cache_hits": 1,
        "cache_misses": 3,
        "failovers": 1,
        "cache": {"entries": 2},
        "providers": [{
            "id": "test-provider",
            "health": "circuit_open",
            "requests": 3,
            "successes": 1,
            "failures": 2,
        }],
    })
    payload, content_type = render_metrics()
    text = payload.decode("utf-8")
    assert "scopeforge_http_requests_total" in text
    assert 'method="OTHER"' in text
    assert "scopeforge_rate_limit_rejections_total" in text
    assert "scopeforge_rate_limit_backend_errors_total" in text
    assert 'provider_id="test-provider",state="circuit_open"' in text
    assert "/private-target/secret" not in text
    assert "192.0.2.210" not in text
    assert "text/plain" in content_type