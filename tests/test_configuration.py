import pytest

from app.configuration import validate_configuration, validate_configuration_or_raise


def test_development_defaults_are_valid():
    errors, warnings = validate_configuration({})
    assert errors == []
    assert warnings == []


@pytest.mark.parametrize("token", ["short", "change-me", "x" * 48])
def test_rejects_weak_or_placeholder_operator_tokens(token):
    errors, _ = validate_configuration({"SCOPEFORGE_API_TOKEN": token})
    assert any("SCOPEFORGE_API_TOKEN" in error for error in errors)


def test_accepts_long_random_operator_token():
    errors, _ = validate_configuration({"SCOPEFORGE_API_TOKEN": "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY"})
    assert errors == []


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com",
        "https://user:pass@example.com",
        "https://example.com/path",
        "https://example.com?debug=1",
        "https://localhost",
    ],
)
def test_production_rejects_unsafe_public_urls(url):
    errors, _ = validate_configuration({
        "SCOPEFORGE_ENV": "production",
        "SCOPEFORGE_PUBLIC_URL": url,
    })
    assert any("SCOPEFORGE_PUBLIC_URL" in error for error in errors)


def test_production_accepts_https_public_origin_and_trusted_proxy():
    errors, warnings = validate_configuration({
        "SCOPEFORGE_ENV": "production",
        "SCOPEFORGE_PUBLIC_URL": "https://scopeforge-security.net",
        "FORWARDED_ALLOW_IPS": "172.20.0.2",
    })
    assert errors == []
    assert any("SMTP" in warning for warning in warnings)


def test_production_requires_secure_cookie_configuration():
    errors, _ = validate_configuration({
        "SCOPEFORGE_ENV": "production",
        "SCOPEFORGE_COOKIE_SECURE": "false",
    })
    assert any("Production requires" in error for error in errors)


def test_production_rejects_wildcard_forwarded_header_trust():
    errors, _ = validate_configuration({
        "SCOPEFORGE_ENV": "production",
        "SCOPEFORGE_PUBLIC_URL": "https://scopeforge-security.net",
        "FORWARDED_ALLOW_IPS": "*",
    })
    assert any("FORWARDED_ALLOW_IPS" in error for error in errors)


@pytest.mark.parametrize(
    "values",
    [
        {"SCOPEFORGE_SMTP_USERNAME": "mailer"},
        {"SCOPEFORGE_SMTP_PASSWORD": "secret"},
        {"SCOPEFORGE_SMTP_HOST": "smtp.example.com"},
        {
            "SCOPEFORGE_SMTP_HOST": "smtp.example.com",
            "SCOPEFORGE_SMTP_USERNAME": "mailer",
            "SCOPEFORGE_SMTP_PASSWORD": "secret",
            "SCOPEFORGE_EMAIL_FROM": "noreply@example.com",
            "SCOPEFORGE_SMTP_SSL": "true",
            "SCOPEFORGE_SMTP_STARTTLS": "true",
        },
    ],
)
def test_rejects_incomplete_or_conflicting_smtp_configuration(values):
    errors, _ = validate_configuration(values)
    assert errors


def test_error_diagnostics_never_echo_secret_values():
    secret = "this-is-a-deliberately-weak-secret-value"
    errors, _ = validate_configuration({"SCOPEFORGE_API_TOKEN": secret})
    assert secret not in " ".join(errors)


def test_startup_validator_raises_for_invalid_configuration():
    with pytest.raises(RuntimeError, match="Invalid ScopeForge configuration"):
        validate_configuration_or_raise({"SCOPEFORGE_API_TOKEN": "tiny"})


def test_production_rejects_reserved_example_domains():
    errors, _ = validate_configuration({
        "SCOPEFORGE_ENV": "production",
        "SCOPEFORGE_PUBLIC_URL": "https://your-domain.example",
    })
    assert any("public hostname" in error for error in errors)


def test_production_rejects_wildcard_inside_proxy_allowlist():
    errors, _ = validate_configuration({
        "SCOPEFORGE_ENV": "production",
        "SCOPEFORGE_PUBLIC_URL": "https://scopeforge-security.net",
        "FORWARDED_ALLOW_IPS": "172.20.0.2,*",
    })
    assert any("FORWARDED_ALLOW_IPS" in error for error in errors)


def test_rejects_placeholder_smtp_password_and_invalid_port():
    errors, _ = validate_configuration({
        "SCOPEFORGE_SMTP_HOST": "smtp.example.com",
        "SCOPEFORGE_SMTP_USERNAME": "mailer",
        "SCOPEFORGE_SMTP_PASSWORD": "password",
        "SCOPEFORGE_EMAIL_FROM": "noreply@example.com",
        "SCOPEFORGE_SMTP_PORT": "70000",
    })
    assert any("SCOPEFORGE_SMTP_PASSWORD" in error for error in errors)
    assert any("SCOPEFORGE_SMTP_PORT" in error for error in errors)

def test_shared_rate_limit_requires_valid_redis_url_and_hash_secret():
    errors, _ = validate_configuration({
        "SCOPEFORGE_RATE_LIMIT_REDIS_URL": "redis://cache.internal:6379/0",
    })
    assert any("SCOPEFORGE_RATE_LIMIT_HASH_SECRET" in error for error in errors)


def test_shared_rate_limit_accepts_tls_redis_and_strong_hash_secret():
    errors, warnings = validate_configuration({
        "SCOPEFORGE_ENV": "production",
        "SCOPEFORGE_PUBLIC_URL": "https://scopeforge-security.net",
        "SCOPEFORGE_RATE_LIMIT_REDIS_URL": "rediss://cache.internal:6379/0",
        "SCOPEFORGE_RATE_LIMIT_HASH_SECRET": "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY",
        "FORWARDED_ALLOW_IPS": "172.20.0.2",
    })
    assert errors == []
    assert any("SMTP" in warning for warning in warnings)


def test_production_rejects_non_tls_shared_redis():
    errors, _ = validate_configuration({
        "SCOPEFORGE_ENV": "production",
        "SCOPEFORGE_PUBLIC_URL": "https://scopeforge-security.net",
        "SCOPEFORGE_RATE_LIMIT_REDIS_URL": "redis://cache.internal:6379/0",
        "SCOPEFORGE_RATE_LIMIT_HASH_SECRET": "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY",
    })
    assert any("rediss://" in error for error in errors)


def test_hash_secret_is_rejected_without_shared_redis_url():
    errors, _ = validate_configuration({
        "SCOPEFORGE_RATE_LIMIT_HASH_SECRET": "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY",
    })
    assert any("requires SCOPEFORGE_RATE_LIMIT_REDIS_URL" in error for error in errors)


def test_metrics_scrape_token_must_be_strong_when_enabled():
    errors, _ = validate_configuration({
        "SCOPEFORGE_METRICS_TOKEN": "short",
    })
    assert any("SCOPEFORGE_METRICS_TOKEN" in error for error in errors)


def test_metrics_scrape_token_accepts_long_random_secret():
    errors, _ = validate_configuration({
        "SCOPEFORGE_METRICS_TOKEN": "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY",
    })
    assert errors == []