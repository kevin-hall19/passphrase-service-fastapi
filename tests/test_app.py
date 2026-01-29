from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from jose import jwt
from sqlalchemy import update, select

import app as app_module


@pytest.fixture(autouse=True)
def reset_db():
    # In-memory DB is shared (StaticPool), so reset between tests
    app_module.Base.metadata.drop_all(bind=app_module.engine)
    app_module.Base.metadata.create_all(bind=app_module.engine)

    # Deterministic JWT config for tests
    app_module.JWT_SECRET_KEY = "TEST_SECRET_KEY_CHANGE_ME_LONG"
    app_module.JWT_ALGORITHM = "HS256"
    app_module.ACCESS_TOKEN_EXPIRE_MINUTES = 15

    yield


@pytest.fixture()
def client():
    return TestClient(app_module.app)


def _signup(client: TestClient, username: str = "test_user", password: str = "test_password_123") -> None:
    resp = client.post("/signup", json={"username": username, "password": password})
    assert resp.status_code in (201, 409), resp.text


def _get_token(client: TestClient, *, username: str, password: str, scope: str | None = None) -> str:
    data = {"username": username, "password": password}
    if scope is not None:
        data["scope"] = scope

    resp = client.post(
        "/token",
        data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _make_jwt_with_scopes(scopes: list[str], exp_minutes: int = 15) -> str:
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=exp_minutes)
    payload = {
        "sub": "forged-test-user",
        "scopes": scopes,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    return jwt.encode(payload, app_module.JWT_SECRET_KEY, algorithm=app_module.JWT_ALGORITHM)


def test_signup_and_token_success(client: TestClient):
    _signup(client, username="alice", password="alice_password_123")
    token = _get_token(client, username="alice", password="alice_password_123")
    assert isinstance(token, str) and len(token) > 10


def test_create_passphrase_requires_token(client: TestClient):
    resp = client.get("/passphrase/create")
    assert resp.status_code == 401


def test_create_passphrase_returns_uppercase_alnum(client: TestClient):
    _signup(client, username="alice", password="alice_password_123")
    token = _get_token(client, username="alice", password="alice_password_123", scope=app_module.SCOPE_CREATE)

    resp = client.get("/passphrase/create", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200

    data = resp.json()
    assert re.fullmatch(r"[A-Z0-9]+", data["sessionId"])
    assert re.fullmatch(r"[A-Z0-9]+", data["passphrase"])
    assert len(data["sessionId"]) == app_module.SESSION_ID_LEN
    assert len(data["passphrase"]) == app_module.PASSPHRASE_LEN


def test_retrieve_requires_bearer_token(client: TestClient):
    _signup(client, username="alice", password="alice_password_123")
    token = _get_token(client, username="alice", password="alice_password_123", scope=app_module.SCOPE_CREATE)

    created = client.get("/passphrase/create", headers={"Authorization": f"Bearer {token}"}).json()
    resp = client.post("/passphrase/retrieve", json={"sessionId": created["sessionId"]})
    assert resp.status_code == 401


def test_retrieve_success_with_retrieve_scope(client: TestClient):
    _signup(client, username="alice", password="alice_password_123")
    create_token = _get_token(client, username="alice", password="alice_password_123", scope=app_module.SCOPE_CREATE)
    retrieve_token = _get_token(client, username="alice", password="alice_password_123", scope=app_module.SCOPE_RETRIEVE)

    created = client.get("/passphrase/create", headers={"Authorization": f"Bearer {create_token}"}).json()

    resp = client.post(
        "/passphrase/retrieve",
        json={"sessionId": created["sessionId"]},
        headers={"Authorization": f"Bearer {retrieve_token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["sessionId"] == created["sessionId"]
    assert data["passphrase"] == created["passphrase"]


def test_retrieve_success_with_admin_scope(client: TestClient):
    _signup(client, username="alice", password="alice_password_123")
    create_token = _get_token(client, username="alice", password="alice_password_123", scope=app_module.SCOPE_CREATE)
    admin_token = _get_token(client, username="alice", password="alice_password_123", scope=app_module.SCOPE_ADMIN)

    created = client.get("/passphrase/create", headers={"Authorization": f"Bearer {create_token}"}).json()

    resp = client.post(
        "/passphrase/retrieve",
        json={"sessionId": created["sessionId"]},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert resp.status_code == 200


def test_retrieve_forbidden_with_wrong_scope_even_if_token_valid(client: TestClient):
    _signup(client, username="alice", password="alice_password_123")
    create_token = _get_token(client, username="alice", password="alice_password_123", scope=app_module.SCOPE_CREATE)
    created = client.get("/passphrase/create", headers={"Authorization": f"Bearer {create_token}"}).json()

    forged = _make_jwt_with_scopes(["some:future-scope"])
    resp = client.post(
        "/passphrase/retrieve",
        json={"sessionId": created["sessionId"]},
        headers={"Authorization": f"Bearer {forged}"},
    )
    assert resp.status_code == 403
    assert resp.json()["detail"] == "Not enough permissions"


def test_retrieve_is_one_time_read_deleted_after_success(client: TestClient):
    _signup(client, username="alice", password="alice_password_123")
    create_token = _get_token(client, username="alice", password="alice_password_123", scope=app_module.SCOPE_CREATE)
    retrieve_token = _get_token(client, username="alice", password="alice_password_123", scope=app_module.SCOPE_RETRIEVE)

    created = client.get("/passphrase/create", headers={"Authorization": f"Bearer {create_token}"}).json()

    first = client.post(
        "/passphrase/retrieve",
        json={"sessionId": created["sessionId"]},
        headers={"Authorization": f"Bearer {retrieve_token}"},
    )
    assert first.status_code == 200

    second = client.post(
        "/passphrase/retrieve",
        json={"sessionId": created["sessionId"]},
        headers={"Authorization": f"Bearer {retrieve_token}"},
    )
    assert second.status_code == 404
    assert second.json()["detail"] == "Session not found"


def test_retrieve_expired_after_5_minutes(client: TestClient):
    _signup(client, username="alice", password="alice_password_123")
    create_token = _get_token(client, username="alice", password="alice_password_123", scope=app_module.SCOPE_CREATE)
    retrieve_token = _get_token(client, username="alice", password="alice_password_123", scope=app_module.SCOPE_RETRIEVE)

    created = client.get("/passphrase/create", headers={"Authorization": f"Bearer {create_token}"}).json()
    sid = created["sessionId"]

    too_old = datetime.utcnow() - timedelta(minutes=6)
    with app_module.Session(app_module.engine) as db:
        db.execute(
            update(app_module.SessionRecord)
            .where(app_module.SessionRecord.session_id == sid)
            .values(created_at=too_old)
        )
        db.commit()

    resp = client.post(
        "/passphrase/retrieve",
        json={"sessionId": sid},
        headers={"Authorization": f"Bearer {retrieve_token}"},
    )
    assert resp.status_code == 410
    assert resp.json()["detail"] == "Session expired"


def test_retrieve_cleans_up_unrelated_expired_rows(client: TestClient):
    _signup(client, username="alice", password="alice_password_123")
    create_token = _get_token(client, username="alice", password="alice_password_123", scope=app_module.SCOPE_CREATE)
    retrieve_token = _get_token(client, username="alice", password="alice_password_123", scope=app_module.SCOPE_RETRIEVE)

    a = client.get("/passphrase/create", headers={"Authorization": f"Bearer {create_token}"}).json()
    b = client.get("/passphrase/create", headers={"Authorization": f"Bearer {create_token}"}).json()

    too_old = datetime.utcnow() - timedelta(minutes=6)
    with app_module.Session(app_module.engine) as db:
        db.execute(
            update(app_module.SessionRecord)
            .where(app_module.SessionRecord.session_id == a["sessionId"])
            .values(created_at=too_old)
        )
        db.commit()

    resp = client.post(
        "/passphrase/retrieve",
        json={"sessionId": b["sessionId"]},
        headers={"Authorization": f"Bearer {retrieve_token}"},
    )
    assert resp.status_code == 200

    with app_module.Session(app_module.engine) as db:
        stmt = select(app_module.SessionRecord.session_id).where(
            app_module.SessionRecord.session_id == a["sessionId"]
        )
        expired_still_there = db.scalar(stmt)

    assert expired_still_there is None