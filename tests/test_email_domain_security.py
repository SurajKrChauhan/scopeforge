import pytest
from app.modules import email_domain_security as module
from app.modules.domain_intelligence import InvalidTarget


class FakeAnswer(list):
    @property
    def rrset(self):
        return self if self else None


class FakeResolver:
    def __init__(self, records):
        self.records = records
        self.timeout = None
        self.lifetime = None

    def resolve(self, name, kind, raise_on_no_answer=False):
        return FakeAnswer(self.records.get((name, kind), []))


class FakeTXT:
    def __init__(self, value):
        self.strings = [value.encode()]


class FakeRecord:
    def __init__(self, value):
        self.value = value

    def to_text(self):
        return self.value


def test_email_domain_security_reports_spf_dmarc_mx_and_caa(monkeypatch):
    resolver = FakeResolver({
        ("example.com", "TXT"): [FakeTXT("v=spf1 -all")],
        ("_dmarc.example.com", "TXT"): [FakeTXT("v=DMARC1; p=reject")],
        ("example.com", "MX"): [FakeRecord("10 mail.example.com.")],
        ("example.com", "CAA"): [FakeRecord('0 issue "letsencrypt.org"')],
    })
    monkeypatch.setattr(module.dns.resolver, "Resolver", lambda: resolver)
    result = module.analyze_email_domain_security("Example.com")
    statuses = {item["name"]: item["status"] for item in result["checks"]}
    assert statuses == {"SPF": "present", "DMARC": "present", "MX": "present", "CAA": "present"}
    assert result["warning_count"] == 0


def test_missing_and_multiple_spf_are_reported(monkeypatch):
    resolver = FakeResolver({
        ("example.com", "TXT"): [FakeTXT("v=spf1 -all"), FakeTXT("v=spf1 ~all")],
    })
    monkeypatch.setattr(module.dns.resolver, "Resolver", lambda: resolver)
    result = module.analyze_email_domain_security("example.com")
    assert result["checks"][0]["status"] == "error"
    assert result["checks"][1]["status"] == "missing"


def test_optional_dkim_selector_is_checked(monkeypatch):
    resolver = FakeResolver({
        ("example.com", "TXT"): [],
        ("_dmarc.example.com", "TXT"): [],
        ("s1._domainkey.example.com", "TXT"): [FakeTXT("v=DKIM1; k=rsa; p=publickey")],
    })
    monkeypatch.setattr(module.dns.resolver, "Resolver", lambda: resolver)
    result = module.analyze_email_domain_security("example.com", "s1")
    assert result["checks"][-1]["name"] == "DKIM"
    assert result["checks"][-1]["status"] == "present"


def test_invalid_selector_is_rejected():
    with pytest.raises(InvalidTarget):
        module.analyze_email_domain_security("example.com", "bad.selector")
