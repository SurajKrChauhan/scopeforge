from fastapi.testclient import TestClient

from app import main
from app.version import __version__


client = TestClient(main.app, client=("192.0.2.200", 1234))


def test_health_endpoint_reports_current_version():
    response = client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["project"] == "ScopeForge"
    assert payload["version"] == __version__
    assert main.app.version == __version__
    assert [item["id"] for item in payload["providers"]] == ["ipwhois", "ipapi"]
    assert all("api_key" not in item for item in payload["providers"])


def test_dashboard_contains_all_sixteen_modules():
    response = client.get("/")
    assert response.status_code == 200
    assert response.text.count('data-tool=') == 16
    assert 'data-tool="domainreport"' in response.text


def test_domain_report_endpoint_returns_combined_report(monkeypatch):
    async def fake_report(domain):
        return {
            "domain": domain,
            "summary": {"checks": 1, "warnings": 0, "unavailable": 0, "status": "no_findings"},
            "checks": [{"category": "email", "name": "SPF", "status": "present", "detail": "SPF found"}],
        }

    monkeypatch.setattr(main, "build_domain_security_report", fake_report)
    monkeypatch.setenv("SCOPEFORGE_API_TOKEN", "scopeforge-test-token-32-chars-minimum")
    response = client.get(
        "/api/v1/report/domain/example.com",
        headers={"Authorization": "Bearer scopeforge-test-token-32-chars-minimum"},
    )
    assert response.status_code == 200
    assert response.json()["domain"] == "example.com"
    assert response.json()["summary"]["status"] == "no_findings"


def test_domain_report_endpoint_rejects_invalid_domain(monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_API_TOKEN", "scopeforge-test-token-32-chars-minimum")
    response = client.get(
        "/api/v1/report/domain/not_a_domain",
        headers={"Authorization": "Bearer scopeforge-test-token-32-chars-minimum"},
    )
    assert response.status_code == 400

def test_configured_api_token_protects_api_but_not_health(monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_API_TOKEN", "scopeforge-test-token-32-chars-minimum")
    protected = client.get("/api/v1/ip/8.8.8.8")
    health = client.get("/health")
    assert protected.status_code == 401
    assert health.status_code == 200


def test_configured_api_token_allows_authorized_api_request(monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_API_TOKEN", "scopeforge-test-token-32-chars-minimum")

    async def fake_lookup(address):
        return {"ip": address, "provider": "test"}

    monkeypatch.setattr(main, "lookup_public_ip", fake_lookup)
    response = client.get(
        "/api/v1/ip/8.8.8.8",
        headers={"Authorization": "Bearer scopeforge-test-token-32-chars-minimum"},
    )
    assert response.status_code == 200
    assert response.json()["provider"] == "test"


def test_provider_status_endpoint_returns_safe_dashboard_snapshot(monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_API_TOKEN", "scopeforge-test-token-32-chars-minimum")
    expected = {"lookups": 3, "cache_hits": 1, "cache_misses": 2, "failovers": 1,
        "cache": {"entries": 1, "capacity": 512, "ttl_seconds": 300},
        "providers": [{"id": "ipwhois", "name": "ipwho.is", "enabled": True, "health": "available",
            "requests": 2, "successes": 1, "failures": 1, "last_success_age_seconds": 4, "last_failure_age_seconds": 8}]}
    monkeypatch.setattr(main.provider_service, "dashboard_status", lambda: expected)
    response = client.get("/api/v1/providers/status", headers={"Authorization": "Bearer scopeforge-test-token-32-chars-minimum"})
    assert response.status_code == 200
    assert response.json() == expected
    assert "api_key" not in response.text


def test_openapi_describes_authentication_rate_limits_and_api_groups():
    response = client.get("/openapi.json")
    assert response.status_code == 200
    schema = response.json()
    assert schema["info"]["title"] == "ScopeForge API"
    assert schema["info"]["license"]["name"] == "Apache-2.0"
    tag_names = {tag["name"] for tag in schema["tags"]}
    assert {"Account", "Account Privacy", "IP Intelligence", "Security Reports"} <= tag_names
    assert "CSRF" in schema["info"]["description"]
    assert "/api/v1/report/domain/{domain}" in schema["paths"]


def test_api_responses_include_request_id_header():
    response = client.get("/api/v1/ip/8.8.8.8")
    assert response.headers.get("x-request-id")


def test_readiness_endpoint_confirms_database_access(monkeypatch, tmp_path):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "ready.sqlite3"))
    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ready",
        "project": "ScopeForge",
        "checks": {"database": "ok"},
    }


def test_readiness_endpoint_hides_database_failure_details(monkeypatch):
    def unavailable():
        raise OSError("private database path and driver details")

    monkeypatch.setattr(main.database, "initialize_database", unavailable)
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json() == {"detail": "Persistent storage is unavailable."}
    assert "private database path" not in response.text
