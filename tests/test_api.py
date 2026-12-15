from fastapi.testclient import TestClient

from app import main


client = TestClient(main.app)


def test_health_endpoint_reports_current_version():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "project": "ScopeForge", "version": "0.9.0"}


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
    response = client.get("/api/v1/report/domain/example.com")
    assert response.status_code == 200
    assert response.json()["domain"] == "example.com"
    assert response.json()["summary"]["status"] == "no_findings"


def test_domain_report_endpoint_rejects_invalid_domain():
    response = client.get("/api/v1/report/domain/https%3A%2F%2Fexample.com")
    assert response.status_code == 400
