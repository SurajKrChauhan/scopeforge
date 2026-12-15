import pytest
from app.modules.domain_intelligence import InvalidTarget, validate_hostname

def test_hostname_normalization():
    assert validate_hostname("Example.COM.") == "example.com"

@pytest.mark.parametrize("value", ["https://example.com","localhost","-bad.example","bad host.com","example.com/path"])
def test_reject_invalid_hostname(value):
    with pytest.raises(InvalidTarget):
        validate_hostname(value)
