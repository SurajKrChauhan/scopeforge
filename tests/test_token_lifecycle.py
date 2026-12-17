from datetime import timedelta
import hashlib

from app import database


def test_recovery_token_creation_prunes_only_old_expired_or_consumed_rows(tmp_path, monkeypatch):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(tmp_path / "token-retention.sqlite3"))
    database.initialize_database()
    user = database.create_user("token_user", "tokens@example.com", "a-very-long-test-password-123")
    now = database._utc_now()
    old = (now - timedelta(days=60)).isoformat()
    recent = (now - timedelta(days=10)).isoformat()
    future = (now + timedelta(days=2)).isoformat()

    with database.connect() as db:
        for table in ("password_reset_tokens", "email_verification_tokens"):
            rows = [
                (user["id"], hashlib.sha256((table + "-old-expired").encode()).hexdigest(), old, old, None),
                (user["id"], hashlib.sha256((table + "-recent-expired").encode()).hexdigest(), recent, recent, None),
                (user["id"], hashlib.sha256((table + "-old-used").encode()).hexdigest(), old, future, old),
                (user["id"], hashlib.sha256((table + "-active").encode()).hexdigest(), now.isoformat(), future, None),
            ]
            db.executemany(
                f"INSERT INTO {table}(user_id,token_hash,created_at,expires_at,used_at) VALUES(?,?,?,?,?)",
                rows,
            )

    assert database.create_password_reset("tokens@example.com") is not None
    with database.connect() as db:
        for table in ("password_reset_tokens", "email_verification_tokens"):
            remaining = db.execute(
                f"SELECT token_hash FROM {table} WHERE user_id = ?", (user["id"],)
            ).fetchall()
            hashes = {row["token_hash"] for row in remaining}
            assert hashlib.sha256((table + "-old-expired").encode()).hexdigest() not in hashes
            assert hashlib.sha256((table + "-old-used").encode()).hexdigest() not in hashes
            assert hashlib.sha256((table + "-recent-expired").encode()).hexdigest() in hashes
            assert hashlib.sha256((table + "-active").encode()).hexdigest() in hashes
            assert len(remaining) == 3  # two retained records plus the new reset token, where applicable

    assert database.create_email_verification(user["id"]) is not None
