"""Production deployment configuration validation.

Validation is intentionally side-effect free so operators and tests can inspect
configuration without exposing secret values in diagnostics.
"""
import ipaddress
import os
from urllib.parse import urlsplit


_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off", ""}
_PLACEHOLDER_SECRETS = {
    "changeme", "change-me", "secret", "password", "your-secret-here",
    "replace-me", "replace_this", "example-token", "your-token-here", "your-api-token",
}


def _env(source, key, default=""):
    return str(source.get(key, default) or "").strip()


def _is_public_hostname(hostname):
    host = (hostname or "").rstrip(".").lower()
    if not host or host == "localhost" or host.endswith((".localhost", ".local", ".test", ".invalid")):
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return "." in host
    return address.is_global


def validate_configuration(source=None):
    """Return (errors, warnings) for deployment environment values.

    Error messages identify setting names only; values and credentials are
    never copied into diagnostics.
    """
    env = os.environ if source is None else source
    errors = []
    warnings = []

    deployment_env = _env(env, "SCOPEFORGE_ENV", "development").lower()
    if deployment_env not in {"development", "test", "production"}:
        errors.append("SCOPEFORGE_ENV must be development, test, or production.")

    api_token = _env(env, "SCOPEFORGE_API_TOKEN")
    if api_token and (
        len(api_token) < 32
        or api_token.lower() in _PLACEHOLDER_SECRETS
        or len(set(api_token)) < 4
    ):
        errors.append("SCOPEFORGE_API_TOKEN must be a non-placeholder secret of at least 32 characters.")

    public_url = _env(env, "SCOPEFORGE_PUBLIC_URL")
    public_https = False
    if public_url:
        try:
            parsed = urlsplit(public_url)
            hostname = parsed.hostname
            _ = parsed.port
            local_http = (
                parsed.scheme.lower() == "http"
                and hostname in {"localhost", "127.0.0.1", "::1"}
                and deployment_env != "production"
            )
            valid_shape = (
                parsed.scheme.lower() in {"http", "https"}
                and bool(parsed.netloc)
                and bool(hostname)
                and not parsed.username
                and not parsed.password
                and parsed.path in {"", "/"}
                and not parsed.query
                and not parsed.fragment
            )
            if not valid_shape or (parsed.scheme.lower() != "https" and not local_http):
                errors.append("SCOPEFORGE_PUBLIC_URL must be an HTTPS origin (HTTP is allowed only for local development).")
            elif deployment_env == "production" and not _is_public_hostname(hostname):
                errors.append("SCOPEFORGE_PUBLIC_URL must use a public hostname in production.")
            public_https = parsed.scheme.lower() == "https" and valid_shape
        except ValueError:
            errors.append("SCOPEFORGE_PUBLIC_URL must be a valid HTTPS origin.")

    cookie_secure = _env(env, "SCOPEFORGE_COOKIE_SECURE")
    if cookie_secure.lower() not in _TRUE | _FALSE:
        errors.append("SCOPEFORGE_COOKIE_SECURE must be a boolean value (1/0, true/false, yes/no, on/off).")
    if deployment_env == "production" and not public_https and cookie_secure.lower() not in _TRUE:
        errors.append("Production requires an HTTPS SCOPEFORGE_PUBLIC_URL or SCOPEFORGE_COOKIE_SECURE=true.")

    forwarded = _env(env, "FORWARDED_ALLOW_IPS", "127.0.0.1")
    if deployment_env == "production" and "*" in {part.strip() for part in forwarded.split(",")}:
        errors.append("FORWARDED_ALLOW_IPS must not be '*' in production; trust only the exact proxy address or CIDR.")

    smtp_host = _env(env, "SCOPEFORGE_SMTP_HOST")
    smtp_user = _env(env, "SCOPEFORGE_SMTP_USERNAME")
    smtp_password = _env(env, "SCOPEFORGE_SMTP_PASSWORD")
    smtp_from = _env(env, "SCOPEFORGE_EMAIL_FROM")
    if bool(smtp_user) != bool(smtp_password):
        errors.append("SCOPEFORGE_SMTP_USERNAME and SCOPEFORGE_SMTP_PASSWORD must be configured together.")
    if smtp_host and not smtp_from:
        errors.append("SCOPEFORGE_EMAIL_FROM is required when SCOPEFORGE_SMTP_HOST is configured.")
    if (smtp_user or smtp_password or smtp_from) and not smtp_host:
        errors.append("SCOPEFORGE_SMTP_HOST is required when SMTP credentials or sender are configured.")

    smtp_ssl = _env(env, "SCOPEFORGE_SMTP_SSL", "false").lower()
    smtp_starttls = _env(env, "SCOPEFORGE_SMTP_STARTTLS", "true").lower()
    if smtp_ssl not in _TRUE | _FALSE:
        errors.append("SCOPEFORGE_SMTP_SSL must be a boolean value.")
    if smtp_starttls not in _TRUE | _FALSE:
        errors.append("SCOPEFORGE_SMTP_STARTTLS must be a boolean value.")
    if smtp_ssl in _TRUE and smtp_starttls in _TRUE:
        errors.append("SCOPEFORGE_SMTP_SSL and SCOPEFORGE_SMTP_STARTTLS cannot both be enabled.")

    if deployment_env == "production" and not smtp_host:
        warnings.append("SMTP is not configured; account verification and password-recovery email delivery will be unavailable.")

    return errors, warnings


def validate_configuration_or_raise(source=None):
    """Fail startup on unsafe configuration without revealing secret values."""
    errors, warnings = validate_configuration(source)
    if errors:
        raise RuntimeError("Invalid ScopeForge configuration: " + " ".join(errors))
    return warnings
