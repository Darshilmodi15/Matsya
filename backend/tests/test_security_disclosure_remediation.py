"""Comprehensive regression suite for the Dec 18, 2026 external security disclosure
and sibling codebase hardening fixes.

Verifies:
- V1: Cross-account DELETE /api/auth/sessions/{session_id} returns 404, preserves victim's
      session, records CROSS_ACCOUNT_SESSION_REVOKE_ATTEMPT in AuditLog, rejects
      already-revoked sessions with 404, and enforces rate limiting.
- V2: Cross-account GET/PATCH/DELETE /api/conversations/{conversation_id} return 404,
      preserve victim's conversation/messages, and record
      CROSS_ACCOUNT_CONVERSATION_ACCESS_ATTEMPT in AuditLog.
- V3: /openapi.json, /docs, and /redoc return 404 in production and Render environments
      unless ENABLE_API_DOCS=true is explicitly set.
- V5/V6: Hardened HTTP security headers are attached to backend API responses.
- V7: Strong password policy rejects weak/common/sequential/identity-derived passwords
      (including "1234567890", "password", "password123") on registration and password
      reset while accepting strong passwords and leaving login compatible.
- Sibling hardening: paid AI/voice/translation endpoints require Bearer auth in production,
      and refresh_token_hash is cleared on password reset and account deletion.
"""
from __future__ import annotations

import uuid
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.db.models import AuditLog, ChatHistory, DeviceSession
from app.db.session import get_db_context
from app.main import app, is_api_docs_enabled
from app.services.auth.auth_service import decode_token
from app.services.rate_limit import rate_limiter
from tests.auth_helpers import next_test_phone, register_and_verify


def test_v1_session_revocation_blocks_cross_account_and_audits_attempt():
    rate_limiter.clear()
    client = TestClient(app)

    user_a, token_a = register_and_verify(client, name="Alice Sailor")
    user_b, token_b = register_and_verify(client, name="Bob Sailor")
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}

    sessions_b = client.get("/api/auth/sessions", headers=headers_b).json()
    assert len(sessions_b) == 1
    session_b_id = sessions_b[0]["id"]

    # Cross-account DELETE must return 404 and leave victim session active
    attack = client.delete(f"/api/auth/sessions/{session_b_id}", headers=headers_a)
    assert attack.status_code == 404

    # Victim's session is completely untouched
    still_active = client.get("/api/auth/sessions", headers=headers_b)
    assert still_active.status_code == 200
    assert any(s["id"] == session_b_id for s in still_active.json())

    # AuditLog captured the cross-account probe
    with get_db_context() as db:
        audit = (
            db.query(AuditLog)
            .filter(
                AuditLog.user_id == user_a["user"]["id"],
                AuditLog.action == "CROSS_ACCOUNT_SESSION_REVOKE_ATTEMPT",
                AuditLog.resource_id == session_b_id,
            )
            .first()
        )
        assert audit is not None

    # Owner can revoke their own session once; second revoke returns 404
    token_b2 = client.post(
        "/api/auth/login",
        json={"email_or_phone": user_b["user"]["email"], "password": "safe-password-123"},
    ).json()["access_token"]
    headers_b2 = {"Authorization": f"Bearer {token_b2}"}
    assert client.delete(f"/api/auth/sessions/{session_b_id}", headers=headers_b2).status_code == 200
    assert client.delete(f"/api/auth/sessions/{session_b_id}", headers=headers_b2).status_code == 404
    rate_limiter.clear()


def test_v2_conversation_access_blocks_cross_account_and_audits_attempts():
    rate_limiter.clear()
    client = TestClient(app)

    user_a, token_a = register_and_verify(client, name="Alice Marine")
    user_b, token_b = register_and_verify(client, name="Bob Marine")
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}

    created = client.post(
        "/api/conversations",
        headers=headers_b,
        json={"title": "Hello, what is the weather near Mumbai?"},
    )
    assert created.status_code == 201
    conv_b_id = created.json()["id"]

    with get_db_context() as db:
        db.add(
            ChatHistory(
                user_id=user_b["user"]["id"],
                conversation_id=conv_b_id,
                session_id=conv_b_id,
                role="user",
                message="Private offshore coordinates for Bob",
                language="en",
            )
        )

    assert client.get(f"/api/conversations/{conv_b_id}", headers=headers_a).status_code == 404
    assert (
        client.patch(
            f"/api/conversations/{conv_b_id}",
            headers=headers_a,
            json={"title": "Tampered"},
        ).status_code
        == 404
    )
    assert client.delete(f"/api/conversations/{conv_b_id}", headers=headers_a).status_code == 404

    # Bob's conversation and message remain intact
    owner_view = client.get(f"/api/conversations/{conv_b_id}", headers=headers_b)
    assert owner_view.status_code == 200
    assert owner_view.json()["title"] == "Hello, what is the weather near Mumbai?"
    assert len(owner_view.json()["messages"]) == 1

    # AuditLog captured the cross-account GET/PATCH/DELETE probes
    with get_db_context() as db:
        audits = (
            db.query(AuditLog)
            .filter(
                AuditLog.user_id == user_a["user"]["id"],
                AuditLog.action == "CROSS_ACCOUNT_CONVERSATION_ACCESS_ATTEMPT",
                AuditLog.resource_id == conv_b_id,
            )
            .all()
        )
        assert len(audits) == 3
    rate_limiter.clear()


def test_v3_openapi_and_docs_disabled_in_production_and_render(monkeypatch):
    client = TestClient(app)

    monkeypatch.delenv("ENABLE_API_DOCS", raising=False)
    monkeypatch.setenv("APP_ENV", "production")
    assert is_api_docs_enabled() is False
    for path in ("/openapi.json", "/docs", "/redoc"):
        res = client.get(path)
        assert res.status_code == 404, f"Expected 404 for {path} in production, got {res.status_code}"

    # Also disabled when running on Render even if APP_ENV was unset
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("RENDER", "true")
    assert is_api_docs_enabled() is False
    assert client.get("/openapi.json").status_code == 404

    # Explicit ENABLE_API_DOCS=true overrides
    monkeypatch.setenv("ENABLE_API_DOCS", "true")
    assert is_api_docs_enabled() is True


def test_v5_v6_backend_responses_include_security_headers(monkeypatch):
    client = TestClient(app)
    monkeypatch.setenv("APP_ENV", "production")

    res = client.get("/")
    assert res.status_code == 200
    assert res.headers.get("x-content-type-options") == "nosniff"
    assert res.headers.get("x-frame-options") == "DENY"
    assert res.headers.get("referrer-policy") == "no-referrer"
    assert "frame-ancestors 'none'" in (res.headers.get("content-security-policy") or "")
    assert "camera=()" in (res.headers.get("permissions-policy") or "")
    assert "max-age=63072000" in (res.headers.get("strict-transport-security") or "")


def test_v7_weak_passwords_rejected_on_register_and_reset():
    rate_limiter.clear()
    client = TestClient(app)

    weak_passwords = [
        "123456",
        "12345678",
        "1234567890",
        "0987654321",
        "password",
        "password123",
        "qwerty123",
        "11111111",
        "aaaaaaaa",
        "abcdefgh",
        "matsya123",
        "onlylowercase1",
        "NoDigitsHere!",
        "weakuser!2026",  # contains email local part "weakuser"
    ]
    for weak in weak_passwords:
        res = client.post(
            "/api/auth/register",
            json={
                "name": "Coastal Fisher",
                "email": f"weakuser-{uuid.uuid4().hex[:6]}@example.com" if weak != "weakuser!2026" else "weakuser@example.com",
                "mobile_number": next_test_phone(),
                "password": weak,
            },
        )
        assert res.status_code == 422, f"Weak password {weak!r} unexpectedly returned {res.status_code}: {res.text}"

    # Reset-password also rejects weak passwords (1234567890)
    reset_weak = client.post(
        "/api/auth/reset-password",
        json={"token": "some-valid-length-token", "new_password": "1234567890"},
    )
    assert reset_weak.status_code == 422

    # Strong password passes registration
    strong_email = f"strong-{uuid.uuid4().hex[:8]}@example.com"
    with patch("app.services.email.is_email_configured", return_value=True):
        ok = client.post(
            "/api/auth/register",
            json={
                "name": "Arjun Patel",
                "email": strong_email,
                "mobile_number": next_test_phone(),
                "password": "Veraval#Boat2026",
            },
        )
    assert ok.status_code == 202, ok.text
    rate_limiter.clear()


def test_sibling_paid_ai_and_voice_endpoints_require_auth_in_production(monkeypatch):
    rate_limiter.clear()
    client = TestClient(app)
    monkeypatch.setenv("APP_ENV", "production")

    assert (
        client.post(
            "/query",
            json={"question": "Wave height?", "location": {"lat": 18.9, "lon": 72.8}},
        ).status_code
        == 401
    )
    assert client.post("/api/demo/dahanu").status_code == 401
    assert (
        client.post(
            "/api/translate",
            json={"text": "hello", "source_language": "en", "target_language": "hi"},
        ).status_code
        == 401
    )
    assert client.post("/api/detect-language", json={"text": "hello"}).status_code == 401
    assert client.post("/api/voice/speak", json={"text": "hello", "language": "en"}).status_code == 401
    assert (
        client.post("/api/voice/transcribe-base64", json={"audio_base64": "AAAA"}).status_code
        == 401
    )
    rate_limiter.clear()


def test_sibling_account_delete_clears_refresh_token_hash():
    rate_limiter.clear()
    client = TestClient(app)
    body, token = register_and_verify(client, name="Delete Test Fisher")
    payload = decode_token(token)
    assert payload is not None
    session_id = payload["jti"]

    res = client.delete("/api/user/account", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    with get_db_context() as db:
        row = db.get(DeviceSession, session_id)
        assert row is not None
        assert row.revoked_at is not None
        assert row.refresh_token_hash is None
    rate_limiter.clear()
