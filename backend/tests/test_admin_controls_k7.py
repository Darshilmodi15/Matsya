"""K7 tests: Admin Portal Suspend/Unsuspend, Force logout, Per-user Activity view, and Admin Audit Log."""
from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from app.db.models import ChatMisuseLog
from app.db.session import get_db_context
from app.main import app
from app.models.user_models import UserRole
from app.services.rate_limit import rate_limiter
from tests.auth_helpers import register_and_verify


def test_k7_admin_suspend_force_logout_activity_and_audit_log():
    rate_limiter.clear()
    client = TestClient(app)

    admin_body, admin_token = register_and_verify(client, name="Platform Admin", role=UserRole.SUPER_ADMIN)
    officer_body, officer_token = register_and_verify(client, name="Coastal Officer", role=UserRole.GOVERNMENT)
    user_pwd = "TargetFisherPass!2026"
    target_email = f"k7-target-{uuid.uuid4().hex[:8]}@example.com"
    target_body, target_token = register_and_verify(
        client, name="Target Fisher", email=target_email, password=user_pwd, role=UserRole.USER
    )

    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    officer_headers = {"Authorization": f"Bearer {officer_token}"}
    target_headers = {"Authorization": f"Bearer {target_token}"}
    target_id = target_body["user"]["id"]
    admin_id = admin_body["user"]["id"]

    # Seed activity across all 5 K7 categories for target user:
    # 1. Login already exists; 2. Chat flag; 3. SOS; 4. Feedback; 5. Live location share
    with get_db_context() as db:
        db.add(
            ChatMisuseLog(
                user_id=target_id,
                excerpt="Abusive test excerpt",
                reason="abuse",
                warning_email_sent=False,
            )
        )
    assert client.post("/api/emergency/sos", headers=target_headers, json={"lat": 18.92, "lon": 72.83}).status_code == 201
    assert client.post("/api/feedback", headers=target_headers, json={"rating": 4, "message": "K7 feedback record."}).status_code == 201
    assert (
        client.post(
            "/api/location/live/start",
            headers=target_headers,
            json={"lat": 18.92, "lon": 72.83, "accuracy_m": 12.0, "duration_minutes": 30, "consent_confirmed": True},
        ).status_code
        == 201
    )

    # RBAC: normal user & officer receive 403 on all K7 endpoints
    for hdrs in (target_headers, officer_headers):
        assert client.post(f"/api/admin/users/{target_id}/suspend", headers=hdrs).status_code == 403
        assert client.post(f"/api/admin/users/{target_id}/unsuspend", headers=hdrs).status_code == 403
        assert client.post(f"/api/admin/users/{target_id}/force-logout", headers=hdrs).status_code == 403
        assert client.get(f"/api/admin/users/{target_id}/activity", headers=hdrs).status_code == 403
        assert client.get("/api/admin/audit-logs", headers=hdrs).status_code == 403

    # Self-suspension is forbidden (409)
    assert client.post(f"/api/admin/users/{admin_id}/suspend", headers=admin_headers).status_code == 409

    # Per-user activity view returns all 5 streams
    act = client.get(f"/api/admin/users/{target_id}/activity", headers=admin_headers)
    assert act.status_code == 200, act.text
    act_data = act.json()
    assert act_data["user"]["id"] == target_id
    assert len(act_data["logins"]) >= 1
    assert len(act_data["chat_flags"]) >= 1
    assert len(act_data["sos"]) >= 1
    assert len(act_data["feedback"]) >= 1
    assert len(act_data["location_shares"]) >= 1

    # Force logout immediately invalidates target user's active session while keeping account active
    fl = client.post(f"/api/admin/users/{target_id}/force-logout", headers=admin_headers)
    assert fl.status_code == 200
    assert fl.json()["revoked_sessions"] >= 1
    assert client.get("/api/user/profile", headers=target_headers).status_code == 401

    # User can log back in after force-logout (not suspended yet)
    relogin = client.post("/api/auth/login", json={"email_or_phone": target_email, "password": user_pwd})
    assert relogin.status_code == 200
    new_tok = relogin.json()["access_token"]

    # Suspend user -> revokes active session AND blocks future logins
    susp = client.post(
        f"/api/admin/users/{target_id}/suspend",
        headers=admin_headers,
        json={"reason": "Scripted login probe"},
    )
    assert susp.status_code == 200
    assert susp.json()["is_active"] is False
    assert susp.json()["suspended_reason"] == "Scripted login probe"
    assert client.get("/api/user/profile", headers={"Authorization": f"Bearer {new_tok}"}).status_code == 401
    assert client.post("/api/auth/login", json={"email_or_phone": target_email, "password": user_pwd}).status_code in (401, 403)

    # Unsuspend user -> user can sign in again
    unsusp = client.post(f"/api/admin/users/{target_id}/unsuspend", headers=admin_headers)
    assert unsusp.status_code == 200
    assert unsusp.json()["is_active"] is True
    after_restore = client.post("/api/auth/login", json={"email_or_phone": target_email, "password": user_pwd})
    assert after_restore.status_code == 200

    # Role change also gets logged in admin audit log
    role_res = client.patch(
        f"/api/admin/users/{target_id}/role",
        headers=admin_headers,
        json={"role": "GOVERNMENT"},
    )
    assert role_res.status_code == 200

    # Verify Audit Log contains every single admin action
    logs_res = client.get("/api/admin/audit-logs?limit=50", headers=admin_headers)
    assert logs_res.status_code == 200
    actions = {entry["action"] for entry in logs_res.json() if entry["resource_id"] == target_id}
    assert {
        "ADMIN_VIEW_USER_ACTIVITY",
        "ADMIN_FORCE_LOGOUT",
        "ADMIN_SUSPEND_USER",
        "ADMIN_UNSUSPEND_USER",
        "ADMIN_ROLE_UPDATE",
    }.issubset(actions)
    rate_limiter.clear()
