from fastapi.testclient import TestClient
from itertools import count

_client_ips = count(1)

def make_client(**kwargs):
    kwargs.setdefault("client", (f"192.0.2.{next(_client_ips)}", 1234))
    return TestClient(app, **kwargs)
import pytest

from app import database


@pytest.fixture(autouse=True)
def mark_legacy_account_tests_verified(monkeypatch):
    original = database.create_user
    def create_verified_user(*args, **kwargs):
        user = original(*args, **kwargs)
        with database.connect() as db:
            db.execute("UPDATE users SET email_verified = 1 WHERE id = ?", (user["id"],))
        return user
    monkeypatch.setattr(database, "create_user", create_verified_user)

from app.main import app


def test_account_registration_login_profile_and_logout(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "accounts.sqlite3"))
    client = make_client()

    registered = client.post(
        "/api/v1/auth/register",
        json={
            "username": "scope_user",
            "email": "scope@example.com",
            "password": "a-very-long-test-password-123",
        },
    )
    assert registered.status_code == 201
    assert registered.json()["user"]["username"] == "scope_user"

    login = client.post(
        "/api/v1/auth/login",
        json={"identity": "SCOPE_USER", "password": "a-very-long-test-password-123"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    assert len(token) > 30

    profile = client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}
    )
    assert profile.status_code == 200
    assert profile.json()["user"]["email"] == "scope@example.com"

    logout = client.post(
        "/api/v1/auth/logout", headers={"Authorization": f"Bearer {token}"}
    )
    assert logout.status_code == 200
    expired_profile = client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}
    )
    assert expired_profile.status_code == 401


def test_account_registration_rejects_weak_password(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "accounts.sqlite3"))
    client = TestClient(app)
    response = client.post(
        "/api/v1/auth/register",
        json={"username": "scope_user", "email": "scope@example.com", "password": "short"},
    )
    assert response.status_code == 400


def test_account_registration_rejects_duplicate_username(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "accounts.sqlite3"))
    client = TestClient(app)
    payload = {
        "username": "scope_user",
        "email": "scope@example.com",
        "password": "a-very-long-test-password-123",
    }
    assert client.post("/api/v1/auth/register", json=payload).status_code == 201
    duplicate = {**payload, "email": "another@example.com"}
    assert client.post("/api/v1/auth/register", json=duplicate).status_code == 400



def test_tool_api_requires_account_session_and_history_is_user_scoped(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "accounts.sqlite3"))
    client = TestClient(app)
    assert client.get("/api/v1/dns/example.com").status_code == 401

    def register_and_login(username, email):
        client.post("/api/v1/auth/register", json={
            "username": username, "email": email,
            "password": "a-very-long-test-password-123",
        })
        response = client.post("/api/v1/auth/login", json={
            "identity": username, "password": "a-very-long-test-password-123",
        })
        return response.json()["access_token"]

    token_a = register_and_login("scope_user_a", "a@example.com")
    token_b = register_and_login("scope_user_b", "b@example.com")
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}

    from app import database
    user_a = database.get_user_for_token(token_a)
    user_b = database.get_user_for_token(token_b)
    database.add_activity(user_a["id"], "DNS Records", "success")
    database.add_activity(user_b["id"], "IP Intelligence", "error")

    history_a = client.get("/api/v1/history", headers=headers_a)
    history_b = client.get("/api/v1/history", headers=headers_b)
    assert [x["tool"] for x in history_a.json()["items"]] == ["DNS Records"]
    assert [x["tool"] for x in history_b.json()["items"]] == ["IP Intelligence"]

    foreign_id = history_b.json()["items"][0]["id"]
    assert client.delete(f"/api/v1/history/{foreign_id}", headers=headers_a).status_code == 404
    assert client.get("/api/v1/history", headers=headers_b).json()["items"]
    assert client.get("/api/v1/dns/example.com", headers=headers_a).status_code != 401



def test_tool_requests_are_saved_to_the_signed_in_users_history(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "activity.sqlite3"))
    from app import main
    client = TestClient(app)

    def fake_dns(hostname):
        return {"hostname": hostname, "records": {"A": ["192.0.2.10"]}}

    monkeypatch.setattr(main, "lookup_dns", fake_dns)
    client.post("/api/v1/auth/register", json={
        "username": "history_user", "email": "history@example.com",
        "password": "a-very-long-test-password-123",
    })
    login = client.post("/api/v1/auth/login", json={
        "identity": "history_user", "password": "a-very-long-test-password-123",
    })
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    response = client.get("/api/v1/dns/example.com", headers=headers)
    assert response.status_code == 200
    history = client.get("/api/v1/history", headers=headers)
    assert history.status_code == 200
    assert history.json()["items"][0]["tool"] == "DNS Records"
    assert history.json()["items"][0]["status"] == "success"
    assert "example.com" not in str(history.json())


def test_account_history_delete_and_clear_endpoints(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "history-controls.sqlite3"))
    client = TestClient(app)
    client.post("/api/v1/auth/register", json={
        "username": "history_controls", "email": "controls@example.com",
        "password": "a-very-long-test-password-123",
    })
    login = client.post("/api/v1/auth/login", json={
        "identity": "history_controls", "password": "a-very-long-test-password-123",
    })
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    from app import database
    user = database.get_user_for_token(login.json()["access_token"])
    first = database.add_activity(user["id"], "DNS Records", "success")
    database.add_activity(user["id"], "IP Intelligence", "error")

    deleted = client.delete(f"/api/v1/history/{first['id']}", headers=headers)
    assert deleted.status_code == 200
    assert [x["tool"] for x in client.get("/api/v1/history", headers=headers).json()["items"]] == ["IP Intelligence"]

    cleared = client.delete("/api/v1/history", headers=headers)
    assert cleared.status_code == 200
    assert cleared.json()["deleted"] == 1
    assert client.get("/api/v1/history", headers=headers).json()["items"] == []



def test_login_endpoint_throttles_repeated_failures_and_allows_after_window_reset(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "login-limit.sqlite3"))
    from app.main import login_limiter
    login_limiter.reset("testclient")
    client = TestClient(app)
    client.post("/api/v1/auth/register", json={
        "username": "limited_user", "email": "limited@example.com",
        "password": "a-very-long-test-password-123",
    })

    for _ in range(5):
        response = client.post("/api/v1/auth/login", json={
            "identity": "limited_user", "password": "incorrect-password",
        })
        assert response.status_code == 401

    blocked = client.post("/api/v1/auth/login", json={
        "identity": "limited_user", "password": "a-very-long-test-password-123",
    })
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) > 0

    login_limiter.reset("testclient")
    allowed = client.post("/api/v1/auth/login", json={
        "identity": "limited_user", "password": "a-very-long-test-password-123",
    })
    assert allowed.status_code == 200
    login_limiter.reset("testclient")



def test_password_change_revokes_all_old_sessions_and_returns_new_session(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "password-change.sqlite3"))
    client = TestClient(app)
    original_password = "a-very-long-test-password-123"
    client.post("/api/v1/auth/register", json={
        "username": "password_owner", "email": "password@example.com",
        "password": original_password,
    })
    first = client.post("/api/v1/auth/login", json={
        "identity": "password_owner", "password": original_password,
    }).json()["access_token"]
    second = client.post("/api/v1/auth/login", json={
        "identity": "password@example.com", "password": original_password,
    }).json()["access_token"]

    changed = client.post(
        "/api/v1/auth/change-password",
        headers={"Authorization": f"Bearer {first}"},
        json={
            "current_password": original_password,
            "new_password": "another-strong-password-456",
        },
    )
    assert changed.status_code == 200
    assert changed.json()["status"] == "password_changed"
    replacement = changed.json()["access_token"]

    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {first}"}).status_code == 401
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {second}"}).status_code == 401
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {replacement}"}).status_code == 200

    assert client.post("/api/v1/auth/login", json={
        "identity": "password_owner", "password": original_password,
    }).status_code == 401
    assert client.post("/api/v1/auth/login", json={
        "identity": "password_owner", "password": "another-strong-password-456",
    }).status_code == 200


def test_password_change_rejects_wrong_current_and_weak_new_password(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "password-change-errors.sqlite3"))
    client = TestClient(app)
    client.post("/api/v1/auth/register", json={
        "username": "password_errors", "email": "errors@example.com",
        "password": "a-very-long-test-password-123",
    })
    token = client.post("/api/v1/auth/login", json={
        "identity": "password_errors", "password": "a-very-long-test-password-123",
    }).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    wrong = client.post("/api/v1/auth/change-password", headers=headers, json={
        "current_password": "not-the-current-password",
        "new_password": "another-strong-password-456",
    })
    assert wrong.status_code == 401
    weak = client.post("/api/v1/auth/change-password", headers=headers, json={
        "current_password": "a-very-long-test-password-123",
        "new_password": "short",
    })
    assert weak.status_code == 400
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 200


def test_session_management_lists_current_and_revokes_owned_sessions(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "sessions.sqlite3"))
    client = TestClient(app, client=("192.0.2.101", 1234))
    client.post("/api/v1/auth/register", json={
        "username": "session_owner", "email": "sessions@example.com",
        "password": "a-very-long-test-password-123",
    })
    first = client.post("/api/v1/auth/login", json={
        "identity": "session_owner", "password": "a-very-long-test-password-123",
    }).json()["access_token"]
    second = client.post("/api/v1/auth/login", json={
        "identity": "sessions@example.com", "password": "a-very-long-test-password-123",
    }).json()["access_token"]
    headers = {"Authorization": f"Bearer {first}"}

    sessions = client.get("/api/v1/auth/sessions", headers=headers)
    assert sessions.status_code == 200
    items = sessions.json()["items"]
    assert len(items) == 2
    assert sum(item["is_current"] for item in items) == 1
    assert all("token_hash" not in item for item in items)

    second_item = next(item for item in items if not item["is_current"])
    revoked = client.delete(f"/api/v1/auth/sessions/{second_item['id']}", headers=headers)
    assert revoked.status_code == 200
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {second}"}).status_code == 401
    assert len(client.get("/api/v1/auth/sessions", headers=headers).json()["items"]) == 1


def test_session_management_prevents_cross_account_revocation_and_revoke_others_keeps_current(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "session-ownership.sqlite3"))
    client = TestClient(app, client=("192.0.2.102", 1234))
    password = "a-very-long-test-password-123"

    def login(username, email):
        client.post("/api/v1/auth/register", json={
            "username": username, "email": email, "password": password,
        })
        return client.post("/api/v1/auth/login", json={
            "identity": username, "password": password,
        }).json()["access_token"]

    token_a = login("session_user_a", "a-sessions@example.com")
    token_a2 = login("session_user_a", "a-sessions@example.com")
    token_b = login("session_user_b", "b-sessions@example.com")
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}
    foreign = client.get("/api/v1/auth/sessions", headers=headers_b).json()["items"][0]["id"]

    assert client.delete(f"/api/v1/auth/sessions/{foreign}", headers=headers_a).status_code == 404
    result = client.post("/api/v1/auth/sessions/revoke-others", headers=headers_a)
    assert result.status_code == 200
    assert result.json()["revoked"] == 1
    assert client.get("/api/v1/auth/me", headers=headers_a).status_code == 200
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token_a2}"}).status_code == 401
    assert client.get("/api/v1/auth/me", headers=headers_b).status_code == 200



def test_browser_login_uses_httponly_cookie_and_csrf_protection(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "cookie-session.sqlite3"))
    client = make_client(base_url="http://testserver", client=("192.0.2.250", 1234))
    password = "a-very-long-test-password-123"
    assert client.post("/api/v1/auth/register", json={
        "username": "cookie_user", "email": "cookie@example.com", "password": password,
    }).status_code == 201

    login = client.post("/api/v1/auth/login", json={
        "identity": "cookie_user", "password": password,
    })
    assert login.status_code == 200
    assert "scopeforge_session" in login.cookies
    assert "scopeforge_csrf" in login.cookies
    assert "httponly" in login.headers.get("set-cookie", "").lower()
    assert "samesite=strict" in login.headers.get("set-cookie", "").lower()
    csrf = client.cookies.get("scopeforge_csrf")
    session_cookie = client.cookies.get("scopeforge_session")
    assert csrf and session_cookie
    from app import database
    assert database.get_user_for_cookie(session_cookie, csrf) is not None
    cookie_header = f"scopeforge_session={session_cookie}; scopeforge_csrf={csrf}"
    # The dashboard receives a CSRF cookie, never a browser-storage instruction.
    profile = client.get("/api/v1/auth/me", headers={"Cookie": cookie_header})
    assert profile.status_code == 200

    missing_csrf = client.post("/api/v1/auth/sessions/revoke-others", headers={"Cookie": cookie_header, "Origin": "http://testserver"})
    assert missing_csrf.status_code == 403
    wrong_origin = client.post(
        "/api/v1/auth/sessions/revoke-others",
        headers={"Cookie": cookie_header, "Origin": "https://attacker.example", "X-CSRF-Token": csrf},
    )
    assert wrong_origin.status_code == 403

    accepted = client.post(
        "/api/v1/auth/sessions/revoke-others",
        headers={"Cookie": cookie_header, "Origin": "http://testserver", "X-CSRF-Token": csrf},
    )
    assert accepted.status_code == 200


def test_cookie_logout_revokes_session_and_clears_cookies(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "cookie-logout.sqlite3"))
    client = TestClient(app, base_url="http://testserver", client=("192.0.2.251", 1234))
    password = "a-very-long-test-password-123"
    client.post("/api/v1/auth/register", json={
        "username": "cookie_logout", "email": "cookie-logout@example.com", "password": password,
    })
    login = client.post("/api/v1/auth/login", json={
        "identity": "cookie_logout", "password": password,
    })
    csrf = client.cookies.get("scopeforge_csrf")
    session_cookie = client.cookies.get("scopeforge_session")
    assert csrf and session_cookie
    logout = client.post("/api/v1/auth/logout", headers={
        "Cookie": f"scopeforge_session={session_cookie}; scopeforge_csrf={csrf}",
        "Origin": "http://testserver", "X-CSRF-Token": csrf,
    })
    assert logout.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401



def test_account_export_contains_only_safe_profile_and_activity_data(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "account-export.sqlite3"))
    client = TestClient(app)
    password = "a-very-long-test-password-123"
    client.post("/api/v1/auth/register", json={
        "username": "export_user", "email": "export@example.com", "password": password,
    })
    token = client.post("/api/v1/auth/login", json={
        "identity": "export_user", "password": password,
    }).json()["access_token"]
    user = database.get_user_for_token(token)
    database.add_activity(user["id"], "DNS Records", "success")
    exported = client.get("/api/v1/auth/export", headers={"Authorization": f"Bearer {token}"})
    assert exported.status_code == 200
    payload = exported.json()
    assert payload["account"]["username"] == "export_user"
    assert payload["account"]["email"] == "export@example.com"
    assert payload["activity_history"][0]["tool"] == "DNS Records"
    serialized = str(payload).lower()
    for secret in ("password_hash", "token_hash", "access_token", "csrf_token", "export@example.com".replace("@", "")):
        assert secret not in serialized
    assert make_client().get("/api/v1/auth/export").status_code == 401


def test_account_deletion_requires_password_and_removes_cascaded_data(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "account-delete.sqlite3"))
    client = TestClient(app)
    password = "a-very-long-test-password-123"
    client.post("/api/v1/auth/register", json={
        "username": "delete_user", "email": "delete@example.com", "password": password,
    })
    token = client.post("/api/v1/auth/login", json={
        "identity": "delete_user", "password": password,
    }).json()["access_token"]
    user = database.get_user_for_token(token)
    database.add_activity(user["id"], "DNS Records", "success")
    headers = {"Authorization": f"Bearer {token}"}

    wrong = client.request("DELETE", "/api/v1/auth/account", headers=headers,
                           json={"current_password": "incorrect-password"})
    assert wrong.status_code == 401
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 200

    deleted = client.request("DELETE", "/api/v1/auth/account", headers=headers,
                             json={"current_password": password})
    assert deleted.status_code == 200
    assert deleted.json()["status"] == "account_deleted"
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401
    assert database.export_account_data(user["id"]) is None
    with database.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM activity_history WHERE user_id=?", (user["id"],)).fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM sessions WHERE user_id=?", (user["id"],)).fetchone()[0] == 0


def test_cookie_account_deletion_requires_csrf_token(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "cookie-account-delete.sqlite3"))
    client = TestClient(app, base_url="http://testserver")
    password = "a-very-long-test-password-123"
    client.post("/api/v1/auth/register", json={
        "username": "cookie_delete", "email": "cookie-delete@example.com", "password": password,
    })
    client.post("/api/v1/auth/login", json={"identity": "cookie_delete", "password": password})
    blocked = client.request("DELETE", "/api/v1/auth/account", json={"current_password": password},
                             headers={"Origin":"http://testserver"})
    assert blocked.status_code == 403
    accepted = client.request("DELETE", "/api/v1/auth/account", json={"current_password": password},
                              headers={"Origin":"http://testserver", "X-CSRF-Token":client.cookies.get("scopeforge_csrf")})
    assert accepted.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401


def test_https_public_url_sets_secure_session_cookies_behind_http_proxy(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "secure-cookie.sqlite3"))
    monkeypatch.setenv("SCOPEFORGE_PUBLIC_URL", "https://scopeforge.example")
    monkeypatch.delenv("SCOPEFORGE_COOKIE_SECURE", raising=False)
    client = make_client(base_url="http://testserver")
    password = "a-very-long-test-password-123"
    assert client.post("/api/v1/auth/register", json={
        "username": "secure_cookie_user",
        "email": "secure-cookie@example.com",
        "password": password,
    }).status_code == 201

    login = client.post("/api/v1/auth/login", json={
        "identity": "secure_cookie_user", "password": password,
    })
    assert login.status_code == 200
    set_cookies = login.headers.get_list("set-cookie")
    assert any("scopeforge_session=" in value and "secure" in value.lower() for value in set_cookies)
    assert any("scopeforge_csrf=" in value and "secure" in value.lower() for value in set_cookies)

    csrf = client.cookies.get("scopeforge_csrf")
    session = client.cookies.get("scopeforge_session")
    logout = client.post("/api/v1/auth/logout", headers={
        "Cookie": f"scopeforge_session={session}; scopeforge_csrf={csrf}",
        "Origin": "http://testserver",
        "X-CSRF-Token": csrf,
    })
    assert logout.status_code == 200
    cleared = logout.headers.get_list("set-cookie")
    assert any("scopeforge_session=" in value and "secure" in value.lower() for value in cleared)
    assert any("scopeforge_csrf=" in value and "secure" in value.lower() for value in cleared)
