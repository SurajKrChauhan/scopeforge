import pytest
from app.modules.web_inspection import InvalidTarget, validate_public_https_url, inspect_security_headers
import httpx

@pytest.mark.parametrize("value", [
    "http://example.com", "https://localhost", "https://127.0.0.1",
    "https://user:pass@example.com", "https://example.com:8443",
    "https://example.com/path"
])
def test_reject_unsafe_or_noncanonical_urls(value):
    if value == "https://example.com/path":
        assert validate_public_https_url(value) == value
    else:
        with pytest.raises((InvalidTarget, LookupError)):
            validate_public_https_url(value)

def test_security_header_classification():
    headers = httpx.Headers({
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "x-content-type-options": "nosniff"
    })
    result = inspect_security_headers(headers)
    assert result["count_present"] == 2
    assert "HSTS" in result["present"]
    assert "Content Security Policy" in result["missing"]
