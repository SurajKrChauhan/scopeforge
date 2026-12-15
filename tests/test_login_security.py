import app.login_security as security
from app.login_security import LoginAttemptLimiter


def test_login_limiter_blocks_after_configured_failures():
    limiter = LoginAttemptLimiter(attempts=3, window_seconds=60)
    for _ in range(3):
        limiter.record_failure("203.0.113.10")
    assert limiter.retry_after("203.0.113.10") > 0
    assert limiter.retry_after("203.0.113.11") == 0


def test_login_limiter_expires_old_failures(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(security.time, "monotonic", lambda: now[0])
    limiter = LoginAttemptLimiter(attempts=2, window_seconds=30)
    limiter.record_failure("client")
    limiter.record_failure("client")
    assert limiter.retry_after("client") == 30
    now[0] = 131.0
    assert limiter.retry_after("client") == 0


def test_successful_login_can_reset_failure_bucket():
    limiter = LoginAttemptLimiter(attempts=2, window_seconds=60)
    limiter.record_failure("client")
    limiter.reset("client")
    assert limiter.retry_after("client") == 0
