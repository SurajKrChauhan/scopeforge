"""Configurable SMTP delivery for account security messages.

No provider credentials are stored in source control. Configure SMTP_* environment
variables in the deployment environment before enabling account recovery.
"""
import os
import smtplib
import ssl
from email.message import EmailMessage


class EmailDeliveryError(RuntimeError):
    """Raised when SMTP is unavailable or rejects a message."""


def send_password_reset_email(recipient: str, reset_url: str) -> None:
    host = os.environ.get("SCOPEFORGE_SMTP_HOST", "").strip()
    sender = os.environ.get("SCOPEFORGE_EMAIL_FROM", "").strip()
    if not host or not sender:
        raise EmailDeliveryError("Account recovery email is not configured.")

    try:
        port = int(os.environ.get("SCOPEFORGE_SMTP_PORT", "587"))
    except ValueError as exc:
        raise EmailDeliveryError("SMTP port configuration is invalid.") from exc
    if not 1 <= port <= 65535:
        raise EmailDeliveryError("SMTP port configuration is invalid.")

    username = os.environ.get("SCOPEFORGE_SMTP_USERNAME", "")
    password = os.environ.get("SCOPEFORGE_SMTP_PASSWORD", "")
    use_ssl = os.environ.get("SCOPEFORGE_SMTP_SSL", "false").lower() == "true"
    use_starttls = os.environ.get("SCOPEFORGE_SMTP_STARTTLS", "true").lower() == "true"

    message = EmailMessage()
    message["Subject"] = "Reset your ScopeForge password"
    message["From"] = sender
    message["To"] = recipient
    message.set_content(
        "A password reset was requested for your ScopeForge account.\n\n"
        "Use this one-time link within 30 minutes:\n"
        f"{reset_url}\n\n"
        "If you did not request this, you can ignore this email. "
        "Your password will not change unless the link is used."
    )

    try:
        context = ssl.create_default_context()
        if use_ssl:
            with smtplib.SMTP_SSL(host, port, timeout=10, context=context) as server:
                if username:
                    server.login(username, password)
                server.send_message(message)
        else:
            with smtplib.SMTP(host, port, timeout=10) as server:
                server.ehlo()
                if use_starttls:
                    server.starttls(context=context)
                    server.ehlo()
                if username:
                    server.login(username, password)
                server.send_message(message)
    except (OSError, smtplib.SMTPException) as exc:
        raise EmailDeliveryError("Could not deliver the account recovery email.") from exc


def send_email_verification(recipient: str, verification_url: str) -> None:
    """Send a one-time account email verification link using configured SMTP."""
    host = os.environ.get("SCOPEFORGE_SMTP_HOST", "").strip()
    sender = os.environ.get("SCOPEFORGE_EMAIL_FROM", "").strip()
    if not host or not sender:
        raise EmailDeliveryError("Email verification delivery is not configured.")
    try:
        port = int(os.environ.get("SCOPEFORGE_SMTP_PORT", "587"))
    except ValueError as exc:
        raise EmailDeliveryError("SMTP port configuration is invalid.") from exc
    if not 1 <= port <= 65535:
        raise EmailDeliveryError("SMTP port configuration is invalid.")

    username = os.environ.get("SCOPEFORGE_SMTP_USERNAME", "")
    password = os.environ.get("SCOPEFORGE_SMTP_PASSWORD", "")
    use_ssl = os.environ.get("SCOPEFORGE_SMTP_SSL", "false").lower() == "true"
    use_starttls = os.environ.get("SCOPEFORGE_SMTP_STARTTLS", "true").lower() == "true"
    message = EmailMessage()
    message["Subject"] = "Verify your ScopeForge email address"
    message["From"] = sender
    message["To"] = recipient
    message.set_content(
        "Welcome to ScopeForge. Verify your email address within 24 hours:\n\n"
        f"{verification_url}\n\n"
        "If you did not create this account, you can ignore this email."
    )
    try:
        context = ssl.create_default_context()
        if use_ssl:
            with smtplib.SMTP_SSL(host, port, timeout=10, context=context) as server:
                if username:
                    server.login(username, password)
                server.send_message(message)
        else:
            with smtplib.SMTP(host, port, timeout=10) as server:
                server.ehlo()
                if use_starttls:
                    server.starttls(context=context)
                    server.ehlo()
                if username:
                    server.login(username, password)
                server.send_message(message)
    except (OSError, smtplib.SMTPException) as exc:
        raise EmailDeliveryError("Could not deliver the verification email.") from exc
