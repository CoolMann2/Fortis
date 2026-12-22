import os
from typing import Optional, List

from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel

from .. import store, vectorstore
from ..config import settings
from .. import security_store
from ..security import get_current_user, ensure_engagement_user

router = APIRouter(prefix="/engagements", tags=["engagements"])


# ---- Clients --------------------------------------------------------------

class ClientCreate(BaseModel):
    name: str


@router.post("/clients")
async def create_client(req: ClientCreate, user: dict = Depends(get_current_user)):
    return store.get_or_create_client(req.name)


@router.get("/clients")
async def list_clients(user: dict = Depends(get_current_user)):
    return store.list_clients()


# ---- Engagements ------------------------------------------------------------

class EngagementCreate(BaseModel):
    client_name: str
    engagement_name: str
    notes: str = ""


@router.post("")
async def create_engagement(req: EngagementCreate, user: dict = Depends(get_current_user)):
    if not req.client_name.strip() or not req.engagement_name.strip():
        raise HTTPException(400, "client_name and engagement_name are both required.")
    new_engagement = store.create_engagement(req.client_name, req.engagement_name, req.notes)
    security_store.assign_engagement_owner(new_engagement["id"], user["id"])
    return new_engagement


@router.get("")
async def list_engagements(client_id: Optional[str] = None, user: dict = Depends(get_current_user)
):
    engagements = [
        dict(row) for row in store.list_engagements(client_id)
    ]

    if user["role"] != "admin":
        engagements = [
            row for row in engagements
            if row.get("owner_user_id") == user["id"]
        ]
    return engagements


@router.get("/{engagement_id}")
async def get_engagement(engagement_id: str, user: dict = Depends(get_current_user)):
    ensure_engagement_user(engagement_id, user)
    engagement = store.get_engagement(engagement_id)
    if not engagement:
        raise HTTPException(404, "Engagement not found.")
    engagement = dict(engagement)
    engagement["files"] = vectorstore.list_engagement_files(engagement_id)
    return engagement


class EngagementStatusUpdate(BaseModel):
    status: str  # active | closed


@router.patch("/{engagement_id}/status")
async def update_status(engagement_id: str, req: EngagementStatusUpdate, user: dict = Depends(get_current_user)):
    ensure_engagement_user(engagement_id, user)
    if not store.get_engagement(engagement_id):
        raise HTTPException(404, "Engagement not found.")
    if req.status not in ("active", "closed"):
        raise HTTPException(400, "status must be 'active' or 'closed'.")
    store.set_engagement_status(engagement_id, req.status)
    return {"engagement_id": engagement_id, "status": req.status}


@router.delete("/{engagement_id}")
async def delete_engagement(engagement_id: str, user: dict = Depends(get_current_user)):
    ensure_engagement_user(engagement_id, user)
    if not store.get_engagement(engagement_id):
        raise HTTPException(404, "Engagement not found.")
    vectorstore.clear_engagement(engagement_id)
    store.delete_engagement(engagement_id)
    return {"engagement_id": engagement_id, "status": "deleted"}


# ---- Active engagement per user --------------------------------------------

class ActiveEngagementSet(BaseModel):
    engagement_id: str


@router.post("/active")
async def set_active_engagement(req: ActiveEngagementSet, user: dict = Depends(get_current_user) ):
    ensure_engagement_user(req.engagement_id, user)
    user_key = str(user["id"])
    store.set_active_engagement(user_key, req.engagement_id)
    return store.get_active_engagement(user_key)


@router.get("/active/{user_id}")
async def get_active_engagement(user_id: str, user: dict = Depends(get_current_user), ):
    if user_id != str(user["id"]):
        raise HTTPException(404, "No active engagement found.")

    engagement = store.get_active_engagement(str(user["id"]))
    if not engagement:
        raise HTTPException(404, "No active engagement for this user")
    ensure_engagement_user(engagement["id"], user)
    return engagement


@router.delete("/active/{user_id}")
async def clear_active_engagement(user_id: str, user: dict = Depends(get_current_user),
):

    if user_id != str(user["id"]):
        raise HTTPException(404, "Active engagement couldn't be located")

    store.clear_active_engagement(str(user["id"]))
    return {"user_id": user_id, "status": "cleared"}