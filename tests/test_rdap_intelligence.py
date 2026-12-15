"""Tests for RDAP domain target validation."""
import pytest

from app.modules.rdap_intelligence import InvalidDomain, _DOMAIN_RE


@pytest.mark.parametrize("domain", ["example.com", "sub.example.co.in", "my-domain.org"])
def test_accepts_domain_names(domain):
    assert _DOMAIN_RE.fullmatch(domain)


@pytest.mark.parametrize("domain", ["", "localhost", "127.0.0.1", "-bad.example", "bad..example", "https://example.com"])
def test_rejects_invalid_domain_names(domain):
    assert not _DOMAIN_RE.fullmatch(domain)
