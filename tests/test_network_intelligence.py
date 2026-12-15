import pytest

from app.modules import network_intelligence as module
from app.modules.domain_intelligence import InvalidTarget


@pytest.mark.asyncio
async def test_dns_propagation_compares_two_providers(monkeypatch):
    async def fake_query(client, endpoint, name, record_type):
        return ["192.0.2.10"] if "cloudflare" in endpoint else ["192.0.2.10"]
    monkeypatch.setattr(module, "_doh_query", fake_query)
    result = await module.check_dns_propagation("Example.com")
    assert result["domain"] == "example.com"
    assert result["comparisons"]["A"]["match"] is True
    assert result["comparisons"]["MX"]["match"] is True


@pytest.mark.asyncio
async def test_subdomain_discovery_filters_to_requested_domain(monkeypatch):
    async def fake_rows(host):
        return [
            {"name_value": "www.example.com\n*.mail.example.com"},
            {"name_value": "notexample.com\nattacker.test"},
        ]
    monkeypatch.setattr(module, "_fetch_certificate_transparency_names", fake_rows)
    result = await module.discover_passive_subdomains("example.com")
    assert result["subdomains"] == ["example.com", "mail.example.com", "www.example.com"]
    assert result["count"] == 3


def test_certificate_expiry_reports_valid_status(monkeypatch):
    from datetime import datetime, timedelta, timezone
    future = datetime.now(timezone.utc) + timedelta(days=60)
    cert_date = future.strftime("%b %d %H:%M:%S %Y UTC")
    monkeypatch.setattr(module, "inspect_tls", lambda host: {
        "not_after": cert_date, "tls_version": "TLSv1.3", "issuer": {"organizationName": "Example CA"}, "verified": True
    })
    result = module.inspect_certificate_expiry("example.com")
    assert result["status"] == "valid"
    assert result["days_remaining"] >= 59


@pytest.mark.parametrize("domain", ["localhost", "https://example.com", "bad domain"])
def test_invalid_domains_are_rejected(domain):
    with pytest.raises(InvalidTarget):
        module.inspect_certificate_expiry(domain)
