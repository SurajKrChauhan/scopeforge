"""Tests for public IP input validation."""

import pytest

from app.modules.ip_intelligence import InvalidIPAddress, validate_public_ip


@pytest.mark.parametrize(
    "value",
    ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"],
)
def test_accepts_public_ip_addresses(value):
    assert validate_public_ip(value).is_global


@pytest.mark.parametrize(
    "value",
    ["not-an-ip", "127.0.0.1", "192.168.1.10", "10.0.0.1", "::1"],
)
def test_rejects_invalid_or_non_public_addresses(value):
    with pytest.raises(InvalidIPAddress):
        validate_public_ip(value)
