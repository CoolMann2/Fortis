from __future__ import annotations
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from typing import Callable

from fastapi import Depends, HTTPException, Request

from . import security_store
from . import store
SESSION_TTL_HOURS = 12

import base64
import os
import hashlib
import hmac

PASSWORD_HASH_ITERATIONS = 600_000

def password_hash(password: str, *, iterations: int = PASSWORD_HASH_ITERATIONS) -> str:
    salt = os.urandom(16)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations
    )

    encode = lambda value: (
        base64.urlsafe_b64decode(value).decode("ascii").rstrip("=")
    )

    return f"pbkdf2_sha256${iterations}${encode(salt)}${encode(digest)}"

def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, rounds, salt_text, digest_text = encoded.split("$", 3)

        if algorithm != "pbkdf2_sha256":
            return False
        
        iterations = int(rounds)

        if iterations < 100_000 or iterations > 2_000_000:
            return False
        
        decode = lambda value: base64.urlsafe_b64decode( value + "=" * (-len(value) % 4 ))

        salt = decode(salt_text)
        expected = decode(digest_text)

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt, 
            iterations
        )
        
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError, UnicodeError):
        return False

def validate_new_password(password: str) -> None:
    if not isinstance(password, str) or len(password) < 12:
        raise HTTPException(400, "Password needs at least 12 characters")
    if len(password) > 256:
        raise HTTPException(400, "Password is too long")

def local_bootstrap_request(request: Request) -> bool:
    host = request.client.host if request.client else ""
    if host == "testclient":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False

def issue_session(user: dict) -> dict:
    expires = datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)
    token = security_store.create_session(user["id"], expires.isoformat())
    return {"access_token": token, "token_type": "bearer", "expires_at": expires.isoformat()}

def get_current_user(request: Request) -> dict:
    header = request.headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(
            status_code=401,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    session = security_store.get_session(token.strip())
    if not session or not session.get("is_active"):
        raise HTTPException(
            status_code=401,
            detail="Session invalidated, please sign in again lol",
            headers={"WWW-Authenticate": "Bearer"}
        )
    try:
        expiry = datetime.fromisoformat(session["expires_at"])
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        raise HTTPException(status_code=401, detail="Invalid session expirty.")
    if expiry <= datetime.now(timezone.utc):
        security_store.revoke_session(token.strip())
        raise  HTTPException(status_code=401, detail="Session expired noo, sign in again")
    request.state.user = {k: session[k] for k in ("id", "username", "role", "is_active", "created_at")}
    return request.state.user

def require_roles(*roles:str) -> Callable:
    allowed = set(roles)

    def dependency(user: dict = Depends(get_current_user)) -> dict:
        if user["role"] not in allowed:
            raise HTTPException(status_code=403, detail="No permissions for this action.")
        return user
    return dependency

def ensure_engagement_user(engagement_id: str, user: dict) -> dict:
    """Return the engagement or 404"""
    engagement = store.get_engagement(engagement_id)
    if not engagement:
        raise HTTPException(status_code=404, detail=" engagement not found.")
    owner_id = engagement.get("owner_user_id")
    if user["role"] != "admin" and owner_id != user["id"]:
        raise HTTPException(status_code=404, detail="Engagement not found")
    if owner_id is None and user["role"] == "admin":
        security_store.assign_engagement_owner(engagement_id, user["id"])
        engagement["owner_user_id"] = user["id"]
    return engagement

def can_access_engagement(engagement: dict, user: dict) -> bool:
    return user["role"] == "admin" or engagement.get("owner_user_id") == user["id"]
                              