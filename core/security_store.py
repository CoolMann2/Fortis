from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from .config import settings

VALID_ROLES = {"analyst", "senior_analyst", "admin"}

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

@contextmanager
def _connect():
    conn = sqlite3.connect(settings.db_path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 15000")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def init_security_db() -> None:
    """Create security tables and add owner_user_id"""
    with _connect() as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS fortis_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('analyst', 'senior_analyst', 'admin')),
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL, 
                updated_at TEXT NOT NULL
            );
            
            CREATE TABLE IF NOT EXISTS fortis_sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES fortis_users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_fortis_sessions_user
                ON fortis_sessions(user_id);
            CREATE INDEX IF NOT EXISTS idx_fortis_sessions_expiry
                ON fortis_sessions(expires_at);
            
            CREATE TABLE IF NOT EXISTS fortis_audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER REFERENCES fortis_users(id) ON DELETE SET NULL,
                username_snapshot TEXT,
                action TEXT NOT NULL,
                target_type TEXT,
                target_id TEXT, 
                outcome TEXT NOT NULL,
                details_json TEXT,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_fortis_audit_created
                ON fortis_audit_events(user_id, created_at);
            CREATE INDEX IF NOT EXISTS idx_fortis_audit_user
                ON fortis_audit_events(user_id, created_at);
            """  
        )
        columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(engagements)")
        }
        if "owner_user_id" not in columns:
            conn.execute("ALTER TABLE engagements ADD COLUMN owner_user_id INTEGER")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_engagement_owner "
            "ON engagements(owner_user_id)"
        )
def _public_user(row: sqlite3.Row | Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": int(row["id"]),
        "username": row["username"],
        "role": row["role"],
        "is_active": bool(row["is_active"]),
        "created_at": row["created_at"],
    }
def user_count() -> int:
    with _connect() as conn:
        row = conn.execute("SELECT COUNT(*) FROM fortis_users").fetchone()
        return int(row[0])

def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM fortis_users WHERE username = ? COLLATE NOCASE",
            (username.strip(),),
        ).fetchone()
        return dict(row) if row else None

def get_user_by_id(user_id: int) -> Optional[Dict[str, Any]]:
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM fortis_users WHERE id = ?", (int(user_id),)
        ).fetchone()

        return _public_user(row) if row else None
    
def create_first_admin(username: str, password_hash: str) -> Dict[str, Any]:
    with _connect() as conn:
        conn.execute("BEGIN IMMEDIATE")

        if conn.execute ("SELECT 1 FROM fortis_users LIMIT 1").fetchone():
            raise RuntimeError("Fortis already bootstrapped")
        
        now = _now()

        cur = conn.execute(
            "INSERT INTO fortis_users "
            "(username,password_hash,role,is_active,created_at,updated_at) "
            "VALUES(?,?,'admin',1,?,?)",
            (username.strip(), password_hash, now, now),
        )
        user_id = int(cur.lastrowid)
        conn.execute(
            "UPDATE engagements SET owner_user_id = ? WHERE owner_user_id IS NULL",
            (user_id,),
        )
        row = conn.execute("SELECT * FROM fortis_users WHERE id = ?", (user_id,)).fetchone()
        return _public_user(row)

def create_user(username: str, password_hash: str, role: str) -> Dict[str, Any]:
    if role not in VALID_ROLES:
        raise ValueError("Invalid role")
    now = _now()
    with _connect() as conn:
        cur = conn.execute(
            "INSERT INTO fortis_users(username,password_hash, role, is_active, created_at,updated_at) "
            "VALUES(?,?,?,1,?,?)",
            (username.strip(), password_hash, role, now, now),
        )
        row = conn.execute("SELECT * FROM fortis_users WHERE id = ?", (cur.lastrowid,)).fetchone()
        return _public_user(row)

def list_users() -> list[Dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM fortis_users ORDER BY username COLLATE NOCASE"
        ).fetchall()
        return [_public_user(row) for row in rows]

def update_user(user_id: int, *, role: Optional[str] = None, is_active: Optional[bool] = None) -> Dict[str, Any]:
    if role is not None and role not in VALID_ROLES:
        raise ValueError("Invalid role.")
    assignments = []
    values: list[Any] = []
    if role is not None:
        assignments.append("role = ?")
        values.append(role)
    if is_active is not None:
        assignments.append("is_active = ?")
        values.append(int(is_active))
    if not assignments:
        existing = get_user_by_id(user_id)
        if not existing:
            raise KeyError("User not found")
        return existing
    assignments.append("updated_at = ?")
    values.append(_now())
    values.append(int(user_id))
    with _connect() as conn:
        cur = conn.execute(
            f"UPDATE fortis_users SET {','.join(assignments)} WHERE id = ?", values
        )
        if cur.rowcount == 0:
            raise KeyError("User not found.")
        row = conn.execute("SELECT * FROM fortis_users WHERE id = ?", (int(user_id),)).fetchone()
        return _public_user(row)

def active_admin_count() -> int:
    with _connect() as conn:
        return int(conn.execute(
            "SELECT COUNT(*) FROM fortis_users " "WHERE role'admin' AND is_active = 1"
        ).fetchone()[0])

def create_session(user_id: int, expires_at: str) -> str:
    token = secrets.token_urlsafe(48)
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with _connect() as conn:
        conn.execute(
            "INSERT INTO fortis_sessions(token_hash,user_id, created_at, expires_at) VALUES (?,?,?,?)",
            (token_hash, int(user_id), _now(), expires_at),
        )
    return token

def get_session(token: str) -> Optional[Dict[str, Any]]:
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with _connect() as conn:
        row = conn.execute(
            "SELECT s.expires_at, u.id, u.username, u.role, u.is_active, u.created_at "
            "FROM fortis_sessions s JOIN fortis_users u ON u.id=s.user_id "
            "WHERE s.token_hash=?",
            (token_hash,),
        ).fetchone()
        if not row:
            return None
        result = _public_user(row)
        result["expires_at"] = row["expires_at"]
        return result

def revoke_session(token:str) -> None:
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with _connect() as conn:
        conn.execute("DELETE FROM fortis_sessions WHERE token_hash=?", (token_hash,))

def assign_engagement_owner(engagement_id: str, user_id: int) -> None:
    """Assign Owner"""
    with _connect() as conn:
        row = conn.execute(
            "SELECT owner_user_id FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
        if not row:
            raise KeyError("Engagement not found")
        if row["owner_user_id"] is None:
            conn.execute(
                "UPDATE engagements SET owner_user_id=? WHERE id=? AND owner_user_id IS NULL",
                (int(user_id), engagement_id),
            )

def engagement_owner(engagement_id: str) -> Optional[int]:
    with _connect() as conn:
        row = conn.execute(
            "SELECT owner_user_id FROM engagements WHERE id=?", (engagement_id,)
        ).fetchone()
        if not row or row["owner_user_id"] is None:
            return None
        return int(row["owner_user_id"])

def record_audit(
        *, user_id: Optional[int], username: Optional[str], action: str,
        target_type: Optional[str] = None, target_id: Optional[str] = None,
        outcome: str = "success", details: Optional[Dict[str, Any]] = None,
) -> None:
    """Append metadata audit"""
    safe_details = json.dumps(details or {}, ensure_ascii=True, sort_keys=True)[:2000]
    with _connect() as conn:
        conn.execute(
            "INSERT INTO fortis_audit_events "
            "(user_id, username_snapshot, action, target_type, target_id, outcome, details_json, created_at) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (user_id, username, action[:80], target_type, str(target_id)[:180] if target_id else None,
            outcome[:32], safe_details, _now()),
        )
def list_audit_events(limit: int = 100) -> list[Dict[str, Any]]:
    limit = max(1, min(int(limit), 500))
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT id, user_id, username_snapshot, action,
                   target_type, target_id, outcome,
                   details_json, created_at
            FROM fortis_audit_events
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,)
        ).fetchall()

        result = []
        for row in rows:
            item = dict(row)
            try:
                item["details"] = json.loads(item.pop("details_json") or "{}")
            except json.JSONDecodeError:
                item["details"] = {}
                item.pop("details_json", None)
            result.append(item)

        return result
def cleanup_expired_sessions() -> int:
    with _connect() as conn:
        cur = conn.execute(
        "DELETE FROM fortis_sessions WHERE expires_at <= ?", (_now(),)
    )
    return int(cur.rowcount)