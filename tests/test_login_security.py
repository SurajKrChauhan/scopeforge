import pytest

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


def test_limiter_bounds_number_of_tracked_clients():
    limiter = LoginAttemptLimiter(attempts=2, window_seconds=60, max_clients=2)
    limiter.record_failure("client-a")
    limiter.record_failure("client-b")
    limiter.record_failure("client-c")
    assert len(limiter._failures) == 2
    assert "client-c" in limiter._failures


def test_limiter_prunes_expired_client_state(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(security.time, "monotonic", lambda: now[0])
    limiter = LoginAttemptLimiter(attempts=2, window_seconds=10, cleanup_interval=1)
    limiter.record_failure("stale-client")
    assert "stale-client" in limiter._failures
    now[0] = 111.0
    assert limiter.retry_after("new-client") == 0
    assert "stale-client" not in limiter._failures
    assert len(limiter._failures) == 0


@pytest.mark.parametrize("kwargs", [
    {"attempts": 0},
    {"window_seconds": 0},
    {"max_clients": 0},
    {"cleanup_interval": 0},
])
def test_limiter_rejects_non_positive_limits(kwargs):
    with pytest.raises(ValueError):
        LoginAttemptLimiter(**kwargs)
