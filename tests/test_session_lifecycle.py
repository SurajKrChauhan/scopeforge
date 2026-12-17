from datetime import timedelta
import hashlib

from app import database


def make_user(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "session-lifecycle.sqlite3"))
    database.initialize_database()
    return database.create_user("session_user", "session@example.com", "a-very-long-test-password-123")


def test_new_session_caps_active_sessions_and_revokes_oldest(tmp_path, monkeypatch):
    user = make_user(tmp_path, monkeypatch)
    tokens = [database.create_session(user["id"])["access_token"] for _ in range(21)]

    with database.connect() as db:
        active_count = db.execute(
            "SELECT COUNT(*) FROM sessions WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?",
            (user["id"], database._utc_now().isoformat()),
        ).fetchone()[0]

    assert active_count == database.SESSION_MAX_ACTIVE_PER_USER
    assert database.get_user_for_token(tokens[0]) is None
    assert database.get_user_for_token(tokens[-1]) is not None


def test_new_session_prunes_long_expired_and_old_revoked_records(tmp_path, monkeypatch):
    user = make_user(tmp_path, monkeypatch)
    now = database._utc_now()
    old = (now - timedelta(days=database.SESSION_RETAIN_DAYS + 1)).isoformat()
    expired_hash = hashlib.sha256(b"old-expired-session").hexdigest()
    revoked_hash = hashlib.sha256(b"old-revoked-session").hexdigest()

    with database.connect() as db:
        db.execute(
            """INSERT INTO sessions(user_id, token_hash, created_at, expires_at, revoked_at)
               VALUES(?,?,?,?,NULL)""",
            (user["id"], expired_hash, old, old),
        )
        db.execute(
            """INSERT INTO sessions(user_id, token_hash, created_at, expires_at, revoked_at)
               VALUES(?,?,?,?,?)""",
            (user["id"], revoked_hash, old, old, old),
        )

    database.create_session(user["id"])
    with database.connect() as db:
        remaining = db.execute(
            "SELECT token_hash FROM sessions WHERE user_id = ?", (user["id"],)
        ).fetchall()

    hashes = {row["token_hash"] for row in remaining}
    assert expired_hash not in hashes
    assert revoked_hash not in hashes
