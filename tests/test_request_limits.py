from fastapi.testclient import TestClient

from app import database
from app.main import app


def test_api_json_body_above_limit_returns_413(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "body-limit.sqlite3"))
    client = TestClient(app, client=("192.0.2.210", 1234))
    payload = b"x" * (1024 * 1024 + 1)

    response = client.post(
        "/api/v1/analyze/password",
        content=payload,
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 413
    assert response.json()["detail"] == "Request body is too large."


def test_uploaded_file_above_five_mib_returns_413(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "upload-limit.sqlite3"))
    database.initialize_database()
    user = database.create_user(
        "upload_limit_user",
        "upload-limit@example.com",
        "a-very-long-test-password-123",
    )
    with database.connect() as db:
        db.execute("UPDATE users SET email_verified = 1 WHERE id = ?", (user["id"],))
    session = database.create_session(user["id"])
    client = TestClient(app, client=("192.0.2.211", 1234))

    response = client.post(
        "/api/v1/analyze/file-metadata",
        headers={"Authorization": f"Bearer {session['access_token']}"},
        files={"file": ("oversized.bin", b"x" * (5 * 1024 * 1024 + 1), "application/octet-stream")},
    )

    assert response.status_code == 413
    assert response.json()["detail"] == "Files must be 5 MB or smaller."
