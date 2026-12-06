"""K5 tests: active session cap (5), HttpOnly/Secure/SameSite cookies, refresh rotation, idle expiry, and logout-all."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import uuid

from fastapi.testclient import TestClient

from app.db.models import DeviceSession
from app.db.session import get_db_context
from app.main import app
from app.services.auth.auth_service import REFRESH_COOKIE_NAME, decode_token
from app.services.rate_limit import rate_limiter
from tests.auth_helpers import register_and_verify


def _extract_cookie_header(response) -> str:
    headers = response.headers.get_list("set-cookie")
    for h in headers:
        if h.startswith(f"{REFRESH_COOKIE_NAME}="):
            return h
    return ""


def _extract_cookie_value(set_cookie_header: str) -> str:
    return set_cookie_header.split(";", 1)[0].split("=", 1)[1]


def test_k5_session_limit_evicts_oldest_session_above_five():
    rate_limiter.clear()
    client = TestClient(app)
    email = f"k5-cap-{uuid.uuid4().hex[:8]}@example.com"
    pwd = "SessionCapPass!2026"
    body, tok0 = register_and_verify(client, email=email, password=pwd, name="Cap Fisher")

    tokens = [tok0]
    for i in range(5):
        res = client.post(
            "/api/auth/login",
            json={"email_or_phone": email, "password": pwd},
            headers={
                "User-Agent": f"Mozilla/5.0 Chrome/12{i}.0 Windows",
                "CF-Connecting-IP": f"198.51.100.{10 + i}",
            },
        )
        assert res.status_code == 200, res.text
        tokens.append(res.json()["access_token"])

    # 6 sessions created total -> oldest (tok0) must be evicted; newest 5 remain active
    assert client.get("/api/user/profile", headers={"Authorization": f"Bearer {tokens[0]}"}).status_code == 401
    for t in tokens[1:]:
        assert client.get("/api/user/profile", headers={"Authorization": f"Bearer {t}"}).status_code == 200

    listed = client.get("/api/auth/sessions", headers={"Authorization": f"Bearer {tokens[-1]}"})
    assert listed.status_code == 200
    assert len(listed.json()) == 5
    rate_limiter.clear()


def test_k5_refresh_cookie_flags_rotation_and_replay_rejection():
    rate_limiter.clear()
    client = TestClient(app)
    email = f"k5-rot-{uuid.uuid4().hex[:8]}@example.com"
    pwd = "RotatePass!2026"
    register_and_verify(client, email=email, password=pwd, name="Rotate Fisher")

    login_res = client.post(
        "/api/auth/login",
        json={"email_or_phone": email, "password": pwd},
        headers={"CF-Connecting-IP": "198.51.100.30"},
    )
    assert login_res.status_code == 200
    old_access = login_res.json()["access_token"]
    cookie_hdr = _extract_cookie_header(login_res)
    assert cookie_hdr, "Expected refresh token Set-Cookie header"
    lower_hdr = cookie_hdr.lower()
    assert "httponly" in lower_hdr
    assert "secure" in lower_hdr
    assert "samesite=lax" in lower_hdr
    assert "path=/api/auth" in lower_hdr

    first_refresh_val = _extract_cookie_value(cookie_hdr)
    assert len(first_refresh_val) >= 24

    # Rotate refresh token using Cookie header
    rot_res = client.post(
        "/api/auth/refresh",
        headers={
            "Cookie": f"{REFRESH_COOKIE_NAME}={first_refresh_val}",
            "CF-Connecting-IP": "198.51.100.30",
        },
    )
    assert rot_res.status_code == 200, rot_res.text
    new_access = rot_res.json()["access_token"]
    assert new_access != old_access

    rotated_cookie_hdr = _extract_cookie_header(rot_res)
    assert "httponly" in rotated_cookie_hdr.lower()
    assert "secure" in rotated_cookie_hdr.lower()
    assert "samesite=lax" in rotated_cookie_hdr.lower()
    second_refresh_val = _extract_cookie_value(rotated_cookie_hdr)
    assert second_refresh_val != first_refresh_val

    # Old access token and old refresh token are BOTH invalidated!
    assert client.get("/api/user/profile", headers={"Authorization": f"Bearer {old_access}"}).status_code == 401
    replay = client.post(
        "/api/auth/refresh",
        headers={
            "Cookie": f"{REFRESH_COOKIE_NAME}={first_refresh_val}",
            "CF-Connecting-IP": "198.51.100.30",
        },
    )
    assert replay.status_code == 401

    # New access token works
    assert client.get("/api/user/profile", headers={"Authorization": f"Bearer {new_access}"}).status_code == 200
    rate_limiter.clear()


def test_k5_idle_session_expiration_and_logout_everywhere(monkeypatch):
    rate_limiter.clear()
    monkeypatch.setenv("SESSION_IDLE_TIMEOUT_MINUTES", "30")
    client = TestClient(app)
    email = f"k5-idle-{uuid.uuid4().hex[:8]}@example.com"
    pwd = "IdleLogoutPass!2026"
    register_and_verify(client, email=email, password=pwd, name="Idle Fisher")

    login1 = client.post(
        "/api/auth/login",
        json={"email_or_phone": email, "password": pwd},
        headers={"CF-Connecting-IP": "198.51.100.41"},
    )
    assert login1.status_code == 200
    tok1 = login1.json()["access_token"]
    refresh1 = _extract_cookie_value(_extract_cookie_header(login1))
    payload1 = decode_token(tok1)
    assert payload1 is not None
    jti1 = payload1["jti"]

    # Backdate last_seen_at beyond 30-minute idle threshold
    with get_db_context() as db:
        sess = db.get(DeviceSession, jti1)
        assert sess is not None
        sess.last_seen_at = datetime.now(timezone.utc) - timedelta(minutes=45)

    # Idle-expired session fails on both access AND refresh
    assert client.get("/api/user/profile", headers={"Authorization": f"Bearer {tok1}"}).status_code == 401
    assert (
        client.post(
            "/api/auth/refresh",
            headers={"Cookie": f"{REFRESH_COOKIE_NAME}={refresh1}"},
        ).status_code
        == 401
    )

    # Create 2 fresh active sessions and test POST /api/auth/logout-all
    l2 = client.post(
        "/api/auth/login",
        json={"email_or_phone": email, "password": pwd},
        headers={"CF-Connecting-IP": "198.51.100.42"},
    )
    l3 = client.post(
        "/api/auth/login",
        json={"email_or_phone": email, "password": pwd},
        headers={"CF-Connecting-IP": "198.51.100.43"},
    )
    tok2 = l2.json()["access_token"]
    tok3 = l3.json()["access_token"]
    refresh3 = _extract_cookie_value(_extract_cookie_header(l3))

    out_all = client.post("/api/auth/logout-all", headers={"Authorization": f"Bearer {tok3}"})
    assert out_all.status_code == 200
    assert client.get("/api/user/profile", headers={"Authorization": f"Bearer {tok2}"}).status_code == 401
    assert client.get("/api/user/profile", headers={"Authorization": f"Bearer {tok3}"}).status_code == 401
    assert (
        client.post(
            "/api/auth/refresh",
            headers={"Cookie": f"{REFRESH_COOKIE_NAME}={refresh3}"},
        ).status_code
        == 401
    )
    rate_limiter.clear()
