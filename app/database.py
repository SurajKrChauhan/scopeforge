"""SQLite persistence and password/session primitives for ScopeForge accounts."""
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
SESSION_DAYS = 7
SESSION_MAX_ACTIVE_PER_USER = 20
SESSION_RETAIN_DAYS = 30
AUTH_TOKEN_RETAIN_DAYS = 30
PASSWORD_RESET_MINUTES = 30
EMAIL_VERIFICATION_HOURS = 24
SCRYPT_N = 2**14


def database_path() -> Path:
    configured = os.environ.get("SCOPEFORGE_DATABASE_PATH", "data/scopeforge.db")
    return Path(configured)


def connect() -> sqlite3.Connection:
    path = database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 10000")
    return connection


def initialize_database() -> None:
    with connect() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL COLLATE NOCASE UNIQUE,
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS email_verification_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                token_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_email_verification_user
                ON email_verification_tokens(user_id, expires_at);
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                token_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT,
                csrf_token_hash TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
            CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
            CREATE TABLE IF NOT EXISTS password_reset_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                token_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_password_reset_user
                ON password_reset_tokens(user_id, expires_at);
            CREATE TABLE IF NOT EXISTS activity_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                tool TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_activity_user_created
                ON activity_history(user_id, created_at DESC);
            """
        )
        session_columns = {row["name"] for row in db.execute("PRAGMA table_info(sessions)")}
        if "csrf_token_hash" not in session_columns:
            db.execute("ALTER TABLE sessions ADD COLUMN csrf_token_hash TEXT")
        columns = {row["name"] for row in db.execute("PRAGMA table_info(users)")}
        if "email_verified" not in columns:
            # Existing accounts are grandfathered in; only newly registered users must verify.
            db.execute("ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 1")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _prune_auth_tokens(db: sqlite3.Connection, now: datetime) -> None:
    """Remove expired or consumed recovery tokens after a 30-day audit window."""
    cutoff = (now - timedelta(days=AUTH_TOKEN_RETAIN_DAYS)).isoformat()
    for table in ("password_reset_tokens", "email_verification_tokens"):
        db.execute(
            f"DELETE FROM {table} WHERE expires_at <= ? OR (used_at IS NOT NULL AND used_at <= ?)",
            (cutoff, cutoff),
        )


def _hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=8, p=1)
    return "scrypt$" + str(SCRYPT_N) + "$" + salt.hex() + "$" + derived.hex()


def _verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, cost, salt_hex, digest_hex = encoded.split("$", 3)
        if algorithm != "scrypt" or int(cost) != SCRYPT_N:
            return False
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=bytes.fromhex(salt_hex),
            n=SCRYPT_N, r=8, p=1, dklen=len(expected)
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def create_user(username: str, email: str, password: str) -> dict:
    username = username.strip()
    email = email.strip().lower()
    if not USERNAME_RE.fullmatch(username):
        raise ValueError("Username must be 3–32 characters using letters, numbers, dot, underscore or hyphen.")
    if not EMAIL_RE.fullmatch(email) or len(email) > 254:
        raise ValueError("Enter a valid email address.")
    if len(password) < 12 or len(password) > 256:
        raise ValueError("Password must be between 12 and 256 characters.")
    now = _utc_now().isoformat()
    try:
        with connect() as db:
            cursor = db.execute(
                "INSERT INTO users(username,email,password_hash,created_at,email_verified) VALUES(?,?,?,?,0)",
                (username, email, _hash_password(password), now),
            )
            user_id = cursor.lastrowid
    except sqlite3.IntegrityError as exc:
        raise ValueError("That username or email is already registered.") from exc
    return {"id": user_id, "username": username, "email": email, "created_at": now, "email_verified": False}


def authenticate_user(identity: str, password: str) -> dict | None:
    with connect() as db:
        row = db.execute(
            "SELECT * FROM users WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE",
            (identity.strip(), identity.strip()),
        ).fetchone()
    if not row or not _verify_password(password, row["password_hash"]):
        return None
    return {"id": row["id"], "username": row["username"], "email": row["email"],
            "email_verified": bool(row["email_verified"])}


def create_session(user_id: int) -> dict:
    """Create a random session and a separate synchronizer CSRF token."""
    raw_token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    now = _utc_now()
    expires = now + timedelta(days=SESSION_DAYS)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    csrf_hash = hashlib.sha256(csrf_token.encode()).hexdigest()
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        # Keep the session table tidy without retaining stale bearer-token hashes forever.
        retention_cutoff = (now - timedelta(days=SESSION_RETAIN_DAYS)).isoformat()
        db.execute(
            """DELETE FROM sessions
               WHERE expires_at <= ? OR (revoked_at IS NOT NULL AND revoked_at <= ?)""",
            (retention_cutoff, retention_cutoff),
        )
        # Bound active sessions per account; oldest sessions are revoked first.
        active = db.execute(
            """SELECT id FROM sessions
               WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
               ORDER BY created_at DESC, id DESC""",
            (user_id, now.isoformat()),
        ).fetchall()
        for stale in active[SESSION_MAX_ACTIVE_PER_USER - 1:]:
            db.execute(
                "UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (now.isoformat(), stale["id"]),
            )
        db.execute(
            """INSERT INTO sessions(user_id,token_hash,created_at,expires_at,csrf_token_hash)
               VALUES(?,?,?,?,?)""",
            (user_id, token_hash, now.isoformat(), expires.isoformat(), csrf_hash),
        )
    return {
        "access_token": raw_token,
        "csrf_token": csrf_token,
        "token_type": "bearer",
        "expires_in": SESSION_DAYS * 86400,
    }


def get_user_for_cookie(token: str, csrf_token: str) -> dict | None:
    """Authenticate an HttpOnly session cookie with its session-bound CSRF token."""
    if not token or len(token) > 512 or not csrf_token or len(csrf_token) > 512:
        return None
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    csrf_hash = hashlib.sha256(csrf_token.encode()).hexdigest()
    now = _utc_now().isoformat()
    with connect() as db:
        row = db.execute(
            """SELECT users.id, users.username, users.email
               FROM sessions JOIN users ON users.id = sessions.user_id
               WHERE sessions.token_hash = ? AND sessions.csrf_token_hash = ?
                 AND sessions.revoked_at IS NULL AND sessions.expires_at > ?""",
            (token_hash, csrf_hash, now),
        ).fetchone()
    return dict(row) if row else None


def get_user_for_token(token: str) -> dict | None:
    if not token or len(token) > 512:
        return None
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    now = _utc_now().isoformat()
    with connect() as db:
        row = db.execute(
            """SELECT users.id, users.username, users.email
               FROM sessions JOIN users ON users.id = sessions.user_id
               WHERE sessions.token_hash = ? AND sessions.revoked_at IS NULL
                 AND sessions.expires_at > ?""",
            (token_hash, now),
        ).fetchone()
    return dict(row) if row else None


def revoke_session(token: str) -> bool:
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with connect() as db:
        cursor = db.execute(
            "UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
            (_utc_now().isoformat(), token_hash),
        )
    return cursor.rowcount > 0



def change_password(user_id: int, current_password: str, new_password: str) -> bool:
    """Change a user's password and revoke every existing session atomically."""
    if not isinstance(new_password, str) or len(new_password) < 12 or len(new_password) > 256:
        raise ValueError("New password must be between 12 and 256 characters.")
    with connect() as db:
        row = db.execute(
            "SELECT password_hash FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if not row or not _verify_password(current_password, row["password_hash"]):
            return False
        encoded = _hash_password(new_password)
        now = _utc_now().isoformat()
        db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (encoded, user_id))
        db.execute(
            "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            (now, user_id),
        )
    return True


def list_sessions(user_id: int, current_token: str) -> list[dict]:
    """Return active session metadata without exposing token hashes or secrets."""
    current_hash = hashlib.sha256(current_token.encode()).hexdigest()
    now = _utc_now().isoformat()
    with connect() as db:
        rows = db.execute(
            """SELECT id, created_at, expires_at, token_hash
               FROM sessions
               WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
               ORDER BY created_at DESC, id DESC""",
            (user_id, now),
        ).fetchall()
    return [
        {"id": row["id"], "created_at": row["created_at"],
         "expires_at": row["expires_at"],
         "is_current": hmac.compare_digest(row["token_hash"], current_hash)}
        for row in rows
    ]


def revoke_session_by_id(user_id: int, session_id: int) -> bool:
    """Revoke one session only when it belongs to the requesting account."""
    now = _utc_now().isoformat()
    with connect() as db:
        cursor = db.execute(
            """UPDATE sessions SET revoked_at = ?
               WHERE id = ? AND user_id = ? AND revoked_at IS NULL AND expires_at > ?""",
            (now, session_id, user_id, now),
        )
    return cursor.rowcount > 0


def revoke_other_sessions(user_id: int, current_token: str) -> int:
    """Revoke every active session except the bearer token used for this request."""
    current_hash = hashlib.sha256(current_token.encode()).hexdigest()
    now = _utc_now().isoformat()
    with connect() as db:
        cursor = db.execute(
            """UPDATE sessions SET revoked_at = ?
               WHERE user_id = ? AND token_hash != ? AND revoked_at IS NULL AND expires_at > ?""",
            (now, user_id, current_hash, now),
        )
    return cursor.rowcount


def add_activity(user_id: int, tool: str, status: str) -> dict:
    """Persist only a tool label and outcome; never store submitted targets or results."""
    allowed_status = {"success", "error"}
    if status not in allowed_status:
        raise ValueError("Activity status must be success or error.")
    tool = str(tool).strip()[:80] or "Unknown tool"
    created_at = _utc_now().isoformat()
    with connect() as db:
        cursor = db.execute(
            "INSERT INTO activity_history(user_id,tool,status,created_at) VALUES(?,?,?,?)",
            (user_id, tool, status, created_at),
        )
        db.execute(
            """DELETE FROM activity_history
               WHERE user_id = ? AND id NOT IN (
                   SELECT id FROM activity_history WHERE user_id = ?
                   ORDER BY created_at DESC, id DESC LIMIT 1000
               )""",
            (user_id, user_id),
        )
        activity_id = cursor.lastrowid
    return {"id": activity_id, "tool": tool, "status": status, "created_at": created_at}


def list_activity(user_id: int, limit: int = 50) -> list[dict]:
    limit = max(1, min(int(limit), 100))
    with connect() as db:
        rows = db.execute(
            """SELECT id, tool, status, created_at FROM activity_history
               WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT ?""",
            (user_id, limit),
        ).fetchall()
    return [dict(row) for row in rows]


def delete_activity(user_id: int, activity_id: int) -> bool:
    with connect() as db:
        cursor = db.execute(
            "DELETE FROM activity_history WHERE id = ? AND user_id = ?",
            (activity_id, user_id),
        )
    return cursor.rowcount > 0


def clear_activity(user_id: int) -> int:
    with connect() as db:
        cursor = db.execute("DELETE FROM activity_history WHERE user_id = ?", (user_id,))
    return cursor.rowcount


def create_password_reset(email: str) -> tuple[str, str] | None:
    """Create a single-use, short-lived reset token; return recipient and raw token."""
    normalized = email.strip().lower()
    if not normalized or len(normalized) > 254:
        return None
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    now = _utc_now()
    expires = now + timedelta(minutes=PASSWORD_RESET_MINUTES)
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        _prune_auth_tokens(db, now)
        user = db.execute(
            "SELECT id, email FROM users WHERE email = ? COLLATE NOCASE",
            (normalized,),
        ).fetchone()
        if not user:
            return None
        db.execute(
            "UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
            (now.isoformat(), user["id"]),
        )
        db.execute(
            """INSERT INTO password_reset_tokens(user_id, token_hash, created_at, expires_at)
               VALUES(?,?,?,?)""",
            (user["id"], token_hash, now.isoformat(), expires.isoformat()),
        )
    return user["email"], raw_token


def consume_password_reset(token: str, new_password: str) -> bool:
    """Atomically consume a valid reset token, change password and revoke all sessions."""
    if not isinstance(new_password, str) or len(new_password) < 12 or len(new_password) > 256:
        raise ValueError("New password must be between 12 and 256 characters.")
    if not isinstance(token, str) or not token or len(token) > 512:
        return False
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    now = _utc_now().isoformat()
    encoded = _hash_password(new_password)
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            """SELECT id, user_id FROM password_reset_tokens
               WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?""",
            (token_hash, now),
        ).fetchone()
        if not row:
            return False
        db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (encoded, row["user_id"]))
        db.execute(
            "UPDATE password_reset_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL",
            (now, row["id"]),
        )
        db.execute(
            "UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            (now, row["user_id"]),
        )
        db.execute(
            "UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
            (now, row["user_id"]),
        )
    return True


def create_email_verification(user_id: int) -> tuple[str, str] | None:
    """Issue a fresh 24-hour verification token for an unverified account."""
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    now = _utc_now()
    expires = now + timedelta(hours=EMAIL_VERIFICATION_HOURS)
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        _prune_auth_tokens(db, now)
        user = db.execute(
            "SELECT email, email_verified FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if not user or user["email_verified"]:
            return None
        db.execute(
            "UPDATE email_verification_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
            (now.isoformat(), user_id),
        )
        db.execute(
            """INSERT INTO email_verification_tokens(user_id,token_hash,created_at,expires_at)
               VALUES(?,?,?,?)""",
            (user_id, token_hash, now.isoformat(), expires.isoformat()),
        )
    return user["email"], raw_token


def create_email_verification_for_email(email: str) -> tuple[str, str] | None:
    normalized = email.strip().lower()
    if not normalized or len(normalized) > 254:
        return None
    with connect() as db:
        user = db.execute(
            "SELECT id FROM users WHERE email = ? COLLATE NOCASE", (normalized,)
        ).fetchone()
    return create_email_verification(user["id"]) if user else None


def consume_email_verification(token: str) -> bool:
    if not isinstance(token, str) or not token or len(token) > 512:
        return False
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    now = _utc_now().isoformat()
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            """SELECT id,user_id FROM email_verification_tokens
               WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?""",
            (token_hash, now),
        ).fetchone()
        if not row:
            return False
        db.execute("UPDATE users SET email_verified = 1 WHERE id = ?", (row["user_id"],))
        db.execute(
            "UPDATE email_verification_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL",
            (now, row["id"]),
        )
        db.execute(
            "UPDATE email_verification_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
            (now, row["user_id"]),
        )
    return True


def export_account_data(user_id: int) -> dict | None:
    """Return only user-controlled profile fields and privacy-safe activity metadata."""
    with connect() as db:
        user = db.execute(
            "SELECT username,email,created_at,email_verified FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if not user:
            return None
        activity = db.execute(
            """SELECT tool,status,created_at FROM activity_history
               WHERE user_id = ? ORDER BY created_at DESC,id DESC LIMIT 1000""",
            (user_id,),
        ).fetchall()
    return {
        "account": {
            "username": user["username"],
            "email": user["email"],
            "created_at": user["created_at"],
            "email_verified": bool(user["email_verified"]),
        },
        "activity_history": [dict(row) for row in activity],
    }


def delete_account(user_id: int, current_password: str) -> bool:
    """Permanently delete one account and its dependent rows after password confirmation."""
    if not isinstance(current_password, str) or not current_password or len(current_password) > 256:
        return False
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        user = db.execute(
            "SELECT password_hash FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if not user or not _verify_password(current_password, user["password_hash"]):
            return False
        cursor = db.execute("DELETE FROM users WHERE id = ?", (user_id,))
        return cursor.rowcount == 1
