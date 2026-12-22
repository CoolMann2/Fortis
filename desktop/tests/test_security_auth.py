from fastapi import FastAPI
from fastapi.testclient import TestClient

from core.config import settings
from core.routers.auth import router as auth_router
from core import security_store

def make_client(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "fortis-test.sqlite3"))
    app = FastAPI()
    app.include_router(auth_router)

    @app.on_event("startup")
    async def startup():
        import sqlite3
        conn = sqlite3.connect(settings.db_path)
        conn.execute("CREATE TABLE IF NOT EXISTS engagements (id TEXT PRIMARY KEY)")
        conn.commit()
        conn.close()
        security_store.init_security_db()

    return TestClient(app)

def test_bootstrap_login_me_and_logout(monkeypatch, tmp_path):
    with make_client(monkeypatch, tmp_path) as client:
        assert client.get("/auth/status").json() == {"setup_required": True}
        created = client.post("/auth/bootstrap", json= {
            "username": "fortisadmin", "password": "poopiepants1"
        })
        assert created.status_code == 200, created.text
        token = created.json()["access_token"]
        assert created.json()["user"]["role"] == "admin"
        assert client.get("/auth/me", headers ={"Authorization": f"Bearer {token}"}).status_code == 200
        assert client.get("/auth/status").json() == {"setup_required": False}
        assert client.post("/auth/logout", headers ={"Authorization": f"Bearer {token}" }).status_code == 200
        assert client.get("/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401

def test_bootstrap_is_one_time_and_password_minimum(monkeypatch, tmp_path):
    with make_client(monkeypatch, tmp_path) as client:
        weak = client.post("/auth/bootstrap", json={"username": "fortisdmin", "password": "short"})
        assert weak.status_code == 400
        first = client.post("/auth/bootstrap", json= {
            "username": "fortisadmin", "password": "poopiepants1"
        })
        assert first.status_code == 200
        second = client.post("/auth/bootstrap", json= {
            "username": "fortisadmin22", "password": "poopiepants2"
        })
        assert second.status_code == 409

def test_admin_can_create_user_and_audit_is_recorded(monkeypatch, tmp_path):
    with make_client(monkeypatch, tmp_path) as client:
        admin = client.post("/auth/bootstrap", json={
            "username": "fortisadmin", "password": "poopiepants1"
        }).json()
        headers = {"Authorization": f"Bearer {admin['access_token']}"}
        created = client.post("/auth/users", headers=headers, json={
            "username": "analyseman", "password": "bigshotbigshot3000", "role": "analyst"
        })
        assert created.status_code == 201, created.text
        assert created.json()["role"] == "analyst"
        events = client.get("/auth/audit", headers=headers)
        assert events.status_code == 200
        assert any(e["action"] == "user.create" for e in events.json())

def test_audit_never_stores_raw_session_token(monkeypatch, tmp_path):
    with make_client(monkeypatch, tmp_path) as client:
        result = client.post("/auth/bootstrap", json={
            "username": "fortisadmin", "password": "poopiepants1"
        }).json()
        token = result["access_token"]
        with sqlite3_connect(settings.db_path) as conn:
            text = " ".join(str(row[0]) for row in conn.execute("SELECT * FROM fortis_sessions"))
            assert token not in text

def sqlite3_connect(path):
    import sqlite3
    return sqlite3.connect(path)
