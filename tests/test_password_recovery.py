from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient

from app.main import app, password_reset_limiter, login_limiter


def _prepare_client(tmp_path, monkeypatch, filename="recovery.sqlite3"):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / filename))
    monkeypatch.setenv("SCOPEFORGE_PUBLIC_URL", "https://scopeforge.example")
    password_reset_limiter.reset("192.0.2.201")
    login_limiter.reset("192.0.2.201")
    client = TestClient(app, client=("192.0.2.201", 1234))
    password = "a-very-long-test-password-123"
    assert client.post("/api/v1/auth/register", json={
        "username": "recover_user", "email": "recover@example.com", "password": password,
    }).status_code == 201
    from app import database
    with database.connect() as db:
        db.execute("UPDATE users SET email_verified = 1 WHERE email = ?", ("recover@example.com",))
    login = client.post("/api/v1/auth/login", json={
        "identity": "recover_user", "password": password,
    })
    assert login.status_code == 200
    return client, password, login.json()["access_token"]


def test_password_reset_sends_one_time_link_and_revokes_old_sessions(tmp_path, monkeypatch):
    client, old_password, old_session = _prepare_client(tmp_path, monkeypatch)
    sent = []
    monkeypatch.setattr("app.main.send_password_reset_email", lambda email, url: sent.append((email, url)))

    response = client.post("/api/v1/auth/password-reset/request", json={"email": "recover@example.com"})
    assert response.status_code == 200
    assert response.json()["status"] == "if_registered"
    assert len(sent) == 1
    assert sent[0][0] == "recover@example.com"

    # Unknown and known addresses receive the same public response.
    unknown = client.post("/api/v1/auth/password-reset/request", json={"email": "missing@example.com"})
    assert unknown.status_code == 200
    assert unknown.json() == response.json()
    assert len(sent) == 1

    token = parse_qs(urlsplit(sent[0][1]).fragment)["reset_token"][0]
    new_password = "a-different-strong-password-789"
    completed = client.post("/api/v1/auth/password-reset/confirm", json={
        "token": token, "new_password": new_password,
    })
    assert completed.status_code == 200
    assert completed.json()["status"] == "password_reset"

    assert client.get("/api/v1/auth/me", headers={
        "Authorization": f"Bearer {old_session}",
    }).status_code == 401
    login_limiter.reset("192.0.2.201")
    assert client.post("/api/v1/auth/login", json={
        "identity": "recover_user", "password": old_password,
    }).status_code == 401
    assert client.post("/api/v1/auth/login", json={
        "identity": "recover_user", "password": new_password,
    }).status_code == 200

    replay = client.post("/api/v1/auth/password-reset/confirm", json={
        "token": token, "new_password": "yet-another-strong-password-456",
    })
    assert replay.status_code == 400


def test_password_reset_rejects_expired_tokens_and_weak_passwords(tmp_path, monkeypatch):
    client, _, _ = _prepare_client(tmp_path, monkeypatch, "expired.sqlite3")
    sent = []
    monkeypatch.setattr("app.main.send_password_reset_email", lambda email, url: sent.append(url))
    assert client.post("/api/v1/auth/password-reset/request", json={
        "email": "recover@example.com",
    }).status_code == 200
    token = parse_qs(urlsplit(sent[0]).fragment)["reset_token"][0]

    from app import database
    with database.connect() as db:
        db.execute(
            "UPDATE password_reset_tokens SET expires_at = ? WHERE token_hash = ?",
            ("2000-01-01T00:00:00+00:00", __import__("hashlib").sha256(token.encode()).hexdigest()),
        )

    expired = client.post("/api/v1/auth/password-reset/confirm", json={
        "token": token, "new_password": "a-different-strong-password-789",
    })
    assert expired.status_code == 400

    weak = client.post("/api/v1/auth/password-reset/confirm", json={
        "token": token, "new_password": "short",
    })
    assert weak.status_code == 400


def test_password_reset_request_does_not_disclose_smtp_failure(tmp_path, monkeypatch):
    from app.email_delivery import EmailDeliveryError
    client, _, _ = _prepare_client(tmp_path, monkeypatch, "smtp-failure.sqlite3")

    def fail_delivery(email, url):
        raise EmailDeliveryError("SMTP offline")

    monkeypatch.setattr("app.main.send_password_reset_email", fail_delivery)
    response = client.post("/api/v1/auth/password-reset/request", json={
        "email": "recover@example.com",
    })
    assert response.status_code == 200
    assert response.json()["status"] == "if_registered"



def test_password_reset_response_stays_generic_with_unsafe_public_url(tmp_path, monkeypatch):
    client, _, _ = _prepare_client(tmp_path, monkeypatch, "unsafe-url.sqlite3")
    monkeypatch.setenv("SCOPEFORGE_PUBLIC_URL", "https://user:secret@scopeforge.example")
    known = client.post("/api/v1/auth/password-reset/request", json={
        "email": "recover@example.com",
    })
    unknown = client.post("/api/v1/auth/password-reset/request", json={
        "email": "not-registered@example.com",
    })
    assert known.status_code == unknown.status_code == 200
    assert known.json() == unknown.json()
