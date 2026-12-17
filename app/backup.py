"""Verified, atomic SQLite backup and restore utilities for ScopeForge.

Run restore only while the application is stopped so no process can keep stale
SQLite connections or WAL sidecars open.
"""
import argparse
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

REQUIRED_TABLES = {
    "users",
    "sessions",
    "activity_history",
    "password_reset_tokens",
    "email_verification_tokens",
}


class BackupError(RuntimeError):
    """Raised when a database backup or restore cannot be completed safely."""


def _validate_database(path: Path) -> None:
    if not path.is_file():
        raise BackupError("Database file does not exist.")
    try:
        with sqlite3.connect(f"file:{path.resolve()}?mode=ro", uri=True) as db:
            result = db.execute("PRAGMA integrity_check").fetchone()
            if not result or result[0] != "ok":
                raise BackupError("SQLite integrity check failed.")
            tables = {
                row[0]
                for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            missing = REQUIRED_TABLES - tables
            if missing:
                raise BackupError("Database is missing required ScopeForge tables.")
    except sqlite3.DatabaseError as exc:
        raise BackupError("File is not a readable SQLite database.") from exc


def _temporary_path(directory: Path, prefix: str) -> Path:
    descriptor, name = tempfile.mkstemp(prefix=prefix, suffix=".tmp", dir=directory)
    os.close(descriptor)
    os.chmod(name, 0o600)
    return Path(name)


def verify_backup(source: str | Path) -> dict:
    """Verify SQLite integrity and the presence of all required account tables."""
    path = Path(source)
    _validate_database(path)
    return {"status": "ok", "integrity": "ok", "required_tables": len(REQUIRED_TABLES)}


def create_backup(source: str | Path, destination: str | Path) -> Path:
    """Create a consistent SQLite online backup and atomically publish it."""
    source_path = Path(source).resolve()
    destination_path = Path(destination).resolve()
    if source_path == destination_path:
        raise BackupError("Backup destination must differ from the live database.")
    if not source_path.is_file():
        raise BackupError("Source database file does not exist.")
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = _temporary_path(destination_path.parent, f".{destination_path.name}.")
    try:
        try:
            with sqlite3.connect(source_path, timeout=10) as source_db:
                with sqlite3.connect(temporary, timeout=10) as backup_db:
                    source_db.backup(backup_db)
        except sqlite3.DatabaseError as exc:
            raise BackupError("Could not create a consistent SQLite backup.") from exc
        _validate_database(temporary)
        os.replace(temporary, destination_path)
        os.chmod(destination_path, 0o600)
        return destination_path
    finally:
        temporary.unlink(missing_ok=True)


def restore_backup(source: str | Path, destination: str | Path) -> Path:
    """Validate a backup, then atomically replace the target database.

    The application must be stopped before calling this function.
    """
    source_path = Path(source).resolve()
    destination_path = Path(destination).resolve()
    if source_path == destination_path:
        raise BackupError("Restore source and destination must differ.")
    _validate_database(source_path)
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = _temporary_path(destination_path.parent, f".{destination_path.name}.restore.")
    try:
        try:
            with sqlite3.connect(source_path, timeout=10) as source_db:
                with sqlite3.connect(temporary, timeout=10) as restored_db:
                    source_db.backup(restored_db)
        except sqlite3.DatabaseError as exc:
            raise BackupError("Could not prepare the database restore.") from exc
        _validate_database(temporary)
        # A stopped SQLite application should have no live WAL. Remove stale
        # sidecars before the atomic database replacement.
        Path(str(destination_path) + "-wal").unlink(missing_ok=True)
        Path(str(destination_path) + "-shm").unlink(missing_ok=True)
        os.replace(temporary, destination_path)
        os.chmod(destination_path, 0o600)
        return destination_path
    finally:
        temporary.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ScopeForge SQLite backup tools")
    commands = parser.add_subparsers(dest="command", required=True)
    backup_parser = commands.add_parser("backup", help="create a verified online backup")
    backup_parser.add_argument("--source", default=None, help="live database path (defaults to SCOPEFORGE_DATABASE_PATH)")
    backup_parser.add_argument("--destination", required=True, help="backup file path")
    verify_parser = commands.add_parser("verify", help="verify a backup file")
    verify_parser.add_argument("--source", required=True, help="backup file path")
    restore_parser = commands.add_parser("restore", help="restore a verified backup (stop ScopeForge first)")
    restore_parser.add_argument("--source", required=True, help="verified backup file path")
    restore_parser.add_argument("--destination", default=None, help="database path (defaults to SCOPEFORGE_DATABASE_PATH)")
    args = parser.parse_args(argv)

    from app.database import database_path

    try:
        if args.command == "backup":
            source = args.source or database_path()
            result = create_backup(source, args.destination)
            print(f"Backup created and verified: {result}")
        elif args.command == "verify":
            verify_backup(args.source)
            print("Backup verification passed (SQLite integrity and required tables).")
        else:
            destination = args.destination or database_path()
            result = restore_backup(args.source, destination)
            print(f"Database restored and verified: {result}")
    except (BackupError, OSError) as exc:
        print(f"Backup operation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
