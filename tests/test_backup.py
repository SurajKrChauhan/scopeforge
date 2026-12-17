import sqlite3

import pytest

from app import database
from app.backup import BackupError, create_backup, restore_backup, verify_backup


def _create_database(path, monkeypatch, username="backup_user"):
    monkeypatch.setenv("SCOPEFORGE_DATABASE_PATH", str(path))
    database.initialize_database()
    user = database.create_user(
        username, f"{username}@example.com", "a-very-long-test-password-123"
    )
    database.add_activity(user["id"], "DNS Records", "success")
    return user


def test_online_backup_is_consistent_private_and_verifiable(tmp_path, monkeypatch):
    source = tmp_path / "live.sqlite3"
    _create_database(source, monkeypatch)
    destination = tmp_path / "backups" / "scopeforge.sqlite3"

    result = create_backup(source, destination)

    assert result == destination
    assert destination.stat().st_mode & 0o777 == 0o600
    assert verify_backup(destination)["integrity"] == "ok"
    with sqlite3.connect(destination) as db:
        assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM activity_history").fetchone()[0] == 1


def test_restore_replaces_database_only_after_validation(tmp_path, monkeypatch):
    live = tmp_path / "live.sqlite3"
    _create_database(live, monkeypatch, "original_user")
    backup = tmp_path / "backup.sqlite3"
    create_backup(live, backup)

    _create_database(live, monkeypatch, "later_user")
    restore_backup(backup, live)

    with sqlite3.connect(live) as db:
        usernames = [row[0] for row in db.execute("SELECT username FROM users")]
        assert usernames == ["original_user"]
        assert db.execute("SELECT COUNT(*) FROM activity_history").fetchone()[0] == 1


def test_invalid_backup_does_not_overwrite_existing_database(tmp_path, monkeypatch):
    live = tmp_path / "live.sqlite3"
    _create_database(live, monkeypatch)
    corrupt = tmp_path / "corrupt.sqlite3"
    corrupt.write_text("not a sqlite database", encoding="utf-8")

    with pytest.raises(BackupError):
        restore_backup(corrupt, live)

    with sqlite3.connect(live) as db:
        assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1


def test_backup_rejects_same_source_and_destination(tmp_path, monkeypatch):
    live = tmp_path / "live.sqlite3"
    _create_database(live, monkeypatch)

    with pytest.raises(BackupError):
        create_backup(live, live)
    with pytest.raises(BackupError):
        restore_backup(live, live)


def test_verification_rejects_sqlite_file_without_scopeforge_schema(tmp_path):
    empty = tmp_path / "empty.sqlite3"
    with sqlite3.connect(empty):
        pass

    with pytest.raises(BackupError, match="required ScopeForge tables"):
        verify_backup(empty)
