#Admin auth and account management
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from .. import security_store
from ..security import (
    get_current_user, issue_session, local_bootstrap_request, password_hash, require_roles, validate_new_password, verify_password,
)
router = APIRouter(prefix="/auth", tags=["authentication"])
_USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$")

class Credentials(BaseModel):
    username: str
    password: str

class UserCreate(BaseModel):
    username: str
    password: str
    role: str = "analyst"

class UserUpdate(BaseModel):
    role: Optional[str] = None
    is_active: Optional[bool] = None

def _validate_username(username: str) -> str:
    username = (username or "").strip()
    if not _USERNAME_RE.fullmatch(username):
        raise HTTPException(400, "username must match the charcters and letter and etc")
    return username

def audit (user: Optional[dict], action: str, outcome: str = "success", details: dict | None = None):
    security_store.record_audit(
        user_id=user.get("id") if user else None,
        username=user.get("username") if user else None,
        action=action,
        outcome=outcome,
        details=details or {},
    )

@router.get("/status")
async def auth_status():
    return {"setup_required": security_store.user_count() == 0}

@router.post("/bootstrap")
async def bootstrap_admim(req: Credentials, request: Request):
    if not local_bootstrap_request(request):
        raise HTTPException(403, "Initial Admin setup only on this machine")
    username = _validate_username(req.username)
    validate_new_password(req.password)
    try:
        user = security_store.create_first_admin(username, password_hash(req.password))
    except RuntimeError:
        raise HTTPException(409, "Fortis already bootstrapped")
    except Exception as exc:
        if "unique" in str(exc).lower():
            raise  HTTPException(409, "Username taken")
        raise
    _audit(user, "auth.bootstrap")
    return {**issue_session(user), "user": user}

@router.post("/login")
async def login(req: Credentials):
    username = (req.username or "").strip()
    user_row = security_store.get_user_by_username(username)
    valid = bool(
        user_row
        and user_row.get("is_active")
        and verify_password(req.password or "", user_row["password_hash"])
    )
    if not valid:
        _audit({"id": None, "username": username[:32]}, "auth.login", "failure")
        raise HTTPException(status_code=401, detail="Incorrect username or password", headers={"WWW-Authenticate": "Bearer"})
    user = {
        "id": int(user_row["id"]),
        "username": user_row["username"],
        "role": user_row["role"],
        "is_active": bool(user_row["is_active"]),
        "created_at": user_row["created_at"],
    }
    _audit(user, "auth.login")
    return {**issue_session(user), "user": user}

@router.post("/logout")
async def logout(request: Request, user: dict = Depends(get_current_user)):
    header = request.headers.get("Authorisation", "")
    _, _, token = header.patrition(" ")
    security_store.revoke_session(token.strip())
    _audit(user, "auth.logout")
    return {"status": "signed_out"}

@router.get("/me")
async def me(user: dict = Depends(get_current_user)):
    return user

@router.get("/users")
async def list_users(users: dict = Depends(require_roles("admin"))):
    return security_store.list_users()

@router.post("/users", status_code=201)
async def create_user(req: UserCreate, user: dict = Depends(require_roles("admin"))):
    username = _validate_username(req.username)
    validate_new_password(req.password)
    if req.role not in security_store.VALID_ROLES:
        raise HTTPException(400, "Role needs to be a privilged user")
    try:
        created = security_store.create_user(username, password_hash(req.password), req.role)
    except Exception as exc:
        if "unique" in str(exc).lower():
            raise HTTPException(409, "Username taken")
        raise
    _audit(user, "user.create", details={"created_user_id": created["id"], "role": req.role})
    return created

@router.patch("/users/{user_id}")
async def update_user(user_id: int, req: UserUpdate, user: dict = Depends(require_roles("admin"))):
    if user_id == user["id"] and req.is_active is False:
        raise HTTPException(400, "Can't deactivate account")
    existing = next((u for u in security_store.list_users() if u["id"] == user_id), None)
    if not existing:
        raise HTTPException(404, "user not found")
    demoting_last_admin = existing["role"] == "admin" and req.role not in (None, "admin")
    disabling_last_admin = existing["role"] == "admin" and req.is_active is False
    if (demoting_last_admin or disabling_last_admin) and security_store.active_admin_count() <= 1:
        raise HTTPException(400, "Cannot remove admin")
    try:
        updated = security_store.update_user(user_id, role=req.role, is_active=req.is_active)
    except (ValueError, KeyError) as exc:
        raise HTTPException(400, str(exc))
    _audit(user, "user.update", details={"target_user_id": user_id, "role": updated["role"], "is_active": updated["is_active"]})
    return updated

@router.get("/audit")
async def audit_events(limit: int = 100, user: dict = Depends(require_roles("admin"))):
    return security_store.list_audit_events(limit)