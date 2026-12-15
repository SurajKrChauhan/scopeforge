from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient

from app.main import app, email_verification_limiter, login_limiter


def test_registration_requires_email_verification_before_login(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "verification.sqlite3"))
    monkeypatch.setenv("SCOPEFORGE_PUBLIC_URL", "https://scopeforge.example")
    email_verification_limiter.reset("192.0.2.222")
    login_limiter.reset("192.0.2.222")
    client = TestClient(app, client=("192.0.2.222", 1234))
    sent = []
    monkeypatch.setattr("app.main.send_email_verification", lambda email, url: sent.append((email, url)))

    password = "a-very-long-test-password-123"
    registered = client.post("/api/v1/auth/register", json={
        "username": "verify_user", "email": "verify@example.com", "password": password,
    })
    assert registered.status_code == 201
    assert registered.json()["status"] == "verification_required"
    assert sent and sent[0][0] == "verify@example.com"

    blocked = client.post("/api/v1/auth/login", json={
        "identity": "verify_user", "password": password,
    })
    assert blocked.status_code == 403

    token = parse_qs(urlsplit(sent[0][1]).fragment)["verify_token"][0]
    verified = client.post("/api/v1/auth/email-verification/confirm", json={"token": token})
    assert verified.status_code == 200
    assert verified.json()["status"] == "email_verified"

    replay = client.post("/api/v1/auth/email-verification/confirm", json={"token": token})
    assert replay.status_code == 400
    login_limiter.reset("192.0.2.222")
    login = client.post("/api/v1/auth/login", json={
        "identity": "verify_user", "password": password,
    })
    assert login.status_code == 200


def test_resend_verification_is_generic_and_invalidates_previous_link(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "resend.sqlite3"))
    monkeypatch.setenv("SCOPEFORGE_PUBLIC_URL", "https://scopeforge.example")
    email_verification_limiter.reset("192.0.2.223")
    client = TestClient(app, client=("192.0.2.223", 1234))
    sent = []
    monkeypatch.setattr("app.main.send_email_verification", lambda email, url: sent.append(url))
    client.post("/api/v1/auth/register", json={
        "username": "resend_user", "email": "resend@example.com",
        "password": "a-very-long-test-password-123",
    })
    email_verification_limiter.reset("192.0.2.223")
    response = client.post("/api/v1/auth/email-verification/request", json={
        "email": "resend@example.com",
    })
    assert response.status_code == 200
    assert len(sent) == 2
    old_token = parse_qs(urlsplit(sent[0]).fragment)["verify_token"][0]
    new_token = parse_qs(urlsplit(sent[1]).fragment)["verify_token"][0]
    assert client.post("/api/v1/auth/email-verification/confirm", json={
        "token": old_token,
    }).status_code == 400
    assert client.post("/api/v1/auth/email-verification/confirm", json={
        "token": new_token,
    }).status_code == 200

    email_verification_limiter.reset("192.0.2.223")
    unknown = client.post("/api/v1/auth/email-verification/request", json={
        "email": "missing@example.com",
    })
    assert unknown.status_code == 200
    assert unknown.json() == response.json()


def test_email_verification_token_expiry(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "expiry.sqlite3"))
    monkeypatch.setenv("SCOPEFORGE_PUBLIC_URL", "https://scopeforge.example")
    email_verification_limiter.reset("192.0.2.224")
    client = TestClient(app, client=("192.0.2.224", 1234))
    sent = []
    monkeypatch.setattr("app.main.send_email_verification", lambda email, url: sent.append(url))
    client.post("/api/v1/auth/register", json={
        "username": "expiry_user", "email": "expiry@example.com",
        "password": "a-very-long-test-password-123",
    })
    token = parse_qs(urlsplit(sent[0]).fragment)["verify_token"][0]
    import hashlib
    from app import database
    with database.connect() as db:
        db.execute(
            "UPDATE email_verification_tokens SET expires_at = ? WHERE token_hash = ?",
            ("2000-01-01T00:00:00+00:00", hashlib.sha256(token.encode()).hexdigest()),
        )
    response = client.post("/api/v1/auth/email-verification/confirm", json={"token": token})
    assert response.status_code == 400
