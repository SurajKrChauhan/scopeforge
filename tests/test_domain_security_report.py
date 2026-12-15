import asyncio

import pytest

from app.modules import domain_security_report as module
from app.modules.domain_intelligence import InvalidTarget


def test_combined_report_keeps_partial_results(monkeypatch):
    async def dns_ok(domain):
        return {"comparisons": {"A": {"match": True}, "AAAA": {"match": False}, "MX": {"match": None}}}
    def email_ok(domain):
        return {"checks": [{"name": "SPF", "status": "present", "detail": "SPF found"}]}
    def tls_fail(domain):
        raise LookupError("TLS down")
    monkeypatch.setattr(module, "check_dns_propagation", dns_ok)
    monkeypatch.setattr(module, "analyze_email_domain_security", email_ok)
    monkeypatch.setattr(module, "inspect_certificate_expiry", tls_fail)
    result = asyncio.run(module.build_domain_security_report("Example.com"))
    assert result["domain"] == "example.com"
    assert result["summary"]["status"] == "partial"
    assert result["summary"]["unavailable"] == 2
    assert any(item["status"] == "different" for item in result["checks"])


def test_combined_report_rejects_invalid_domain():
    with pytest.raises(InvalidTarget):
        asyncio.run(module.build_domain_security_report("https://example.com"))


def test_combined_report_handles_all_provider_failures(monkeypatch):
    async def dns_fail(domain):
        raise LookupError("DNS unavailable")
    def email_fail(domain):
        raise LookupError("Email unavailable")
    def tls_fail(domain):
        raise LookupError("TLS unavailable")
    monkeypatch.setattr(module, "check_dns_propagation", dns_fail)
    monkeypatch.setattr(module, "analyze_email_domain_security", email_fail)
    monkeypatch.setattr(module, "inspect_certificate_expiry", tls_fail)
    result = asyncio.run(module.build_domain_security_report("example.com"))
    assert result["summary"]["status"] == "partial"
    assert result["summary"]["unavailable"] == result["summary"]["checks"]
