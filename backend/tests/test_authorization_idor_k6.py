"""K6 automated authorization and IDOR test suite.

Verifies:
1. User A cannot read or modify User B's profile, sessions, SOS records, saved or live
   locations, feedback, conversations/chat history, marine snapshots, or notifications
   (including by swapping IDs in URLs, query strings, or JSON bodies).
2. All Admin and Officer endpoints return HTTP 403 to normal USER accounts, and all
   Admin-only endpoints return HTTP 403 to GOVERNMENT officer accounts.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import uuid

from fastapi.testclient import TestClient

from app.db.models import (
    ChatHistory,
    MarineSnapshotRecord,
    Notification,
    PushSubscriptionRecord,
)
from app.db.session import get_db_context
from app.main import app
from app.models.user_models import UserRole
from app.services.auth.auth_service import decode_token
from app.services.rate_limit import rate_limiter
from tests.auth_helpers import register_and_verify


def test_k6_idor_user_a_cannot_read_or_modify_user_b_resources():
    rate_limiter.clear()
    client = TestClient(app)

    user_a_body, token_a = register_and_verify(client, name="Alice Fisher")
    user_b_body, token_b = register_and_verify(client, name="Bob Fisher")
    headers_a = {"Authorization": f"Bearer {token_a}"}
    headers_b = {"Authorization": f"Bearer {token_b}"}
    user_b_id = user_b_body["user"]["id"]
    payload_b = decode_token(token_b)
    assert payload_b is not None
    session_b_id = payload_b["jti"]

    # --- 1. Profile & Sessions isolation ---
    assert client.get("/api/user/profile", headers=headers_a).json()["id"] == user_a_body["user"]["id"]
    assert client.get(f"/api/user/profile?user_id={user_b_id}", headers=headers_a).json()["id"] == user_a_body["user"]["id"]
    assert (
        client.patch(
            "/api/user/profile",
            headers=headers_a,
            json={"name": "Alice Renamed", "id": user_b_id},
        ).status_code
        == 422
    )
    assert client.get("/api/user/profile", headers=headers_b).json()["name"] == "Bob Fisher"

    # User A cannot list or revoke User B's session by swapping session ID in URL
    sessions_a = client.get("/api/auth/sessions", headers=headers_a).json()
    assert all(s["id"] != session_b_id for s in sessions_a)
    assert client.delete(f"/api/auth/sessions/{session_b_id}", headers=headers_a).status_code == 404
    assert client.get("/api/user/profile", headers=headers_b).status_code == 200

    # --- 2. SOS Records isolation ---
    sos_b = client.post(
        "/api/emergency/sos",
        headers=headers_b,
        json={"lat": 20.91, "lon": 70.37, "notes": "Bob engine trouble", "crew_count": 3},
    )
    assert sos_b.status_code == 201, sos_b.text
    sos_b_id = sos_b.json()["sos_id"]

    assert client.get("/api/emergency/sos/active", headers=headers_a).status_code == 403
    assert (
        client.patch(
            f"/api/emergency/sos/{sos_b_id}/details",
            headers=headers_a,
            json={"notes": "Tampered by Alice"},
        ).status_code
        == 404
    )
    assert (
        client.patch(
            f"/api/emergency/sos/{sos_b_id}/status",
            headers=headers_a,
            json={"status": "RESOLVED"},
        ).status_code
        == 403
    )

    # --- 3. Locations & Live GPS Tracks isolation ---
    assert (
        client.post("/api/location/update", headers=headers_b, json={"lat": 20.90, "lon": 70.36}).status_code
        == 200
    )
    assert client.get(f"/api/location/current?user_id={user_b_id}", headers=headers_a).json() is None

    live_b = client.post(
        "/api/location/live/start",
        headers=headers_b,
        json={
            "lat": 20.905,
            "lon": 70.365,
            "accuracy_m": 10.0,
            "duration_minutes": 30,
            "consent_confirmed": True,
        },
    )
    assert live_b.status_code == 201, live_b.text
    live_session_b = live_b.json()["session_id"]

    # User A cannot read, update, or stop User B's live location track by ID
    live_a_curr = client.get(
        f"/api/location/live/current?session_id={live_session_b}&user_id={user_b_id}",
        headers=headers_a,
    )
    assert live_a_curr.status_code in (200, 404)
    if live_a_curr.status_code == 200:
        assert live_a_curr.json().get("session_id") != live_session_b

    upd_attack = client.post(
        "/api/location/live/update",
        headers=headers_a,
        json={"session_id": live_session_b, "lat": 15.0, "lon": 73.0, "accuracy_m": 5.0},
    )
    assert upd_attack.status_code in (403, 404)

    stop_attack = client.post(
        "/api/location/live/stop",
        headers=headers_a,
        json={"session_id": live_session_b},
    )
    assert stop_attack.status_code in (200, 403, 404)
    # Bob's live session must STILL be active and uncorrupted!
    bob_live_after = client.get("/api/location/live/current", headers=headers_b)
    assert bob_live_after.status_code == 200
    assert bob_live_after.json()["session_id"] == live_session_b
    assert bob_live_after.json()["is_active"] is True
    assert round(bob_live_after.json()["latest_point"]["lat"], 3) == 20.905

    # --- 4. Feedback isolation ---
    fb_b = client.post(
        "/api/feedback",
        headers=headers_b,
        json={"rating": 5, "message": "Bob confidential feedback payload."},
    )
    assert fb_b.status_code == 201
    assert client.get("/api/feedback", headers=headers_a).status_code == 403

    # --- 5. Chat History, Conversations & Marine Snapshots isolation ---
    conv_b = client.post("/api/conversations", headers=headers_b, json={"title": "Bob private thread"})
    assert conv_b.status_code == 201
    conv_b_id = conv_b.json()["id"]

    with get_db_context() as db:
        db.add(
            ChatHistory(
                user_id=user_b_id,
                conversation_id=conv_b_id,
                session_id=conv_b_id,
                role="user",
                message="Bob secret fishing spot coordinates",
                language="en",
            )
        )
        snap_b_id = f"snap-{uuid.uuid4().hex[:12]}"
        db.add(
            MarineSnapshotRecord(
                id=snap_b_id,
                request_key=f"req-{uuid.uuid4().hex[:12]}",
                user_id=user_b_id,
                payload_json=json.dumps({"snapshot_id": snap_b_id, "lat": 20.9, "lon": 70.36}),
                expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
            )
        )

    assert all(c["id"] != conv_b_id for c in client.get("/api/conversations", headers=headers_a).json())
    assert client.get(f"/api/conversations/{conv_b_id}", headers=headers_a).status_code == 404
    assert client.patch(f"/api/conversations/{conv_b_id}", headers=headers_a, json={"title": "Hacked"}).status_code == 404
    assert client.delete(f"/api/conversations/{conv_b_id}", headers=headers_a).status_code == 404
    assert client.post("/api/chat", headers=headers_a, json={"message": "read bob", "session_id": conv_b_id}).status_code == 404
    assert client.get(f"/api/marine/snapshots/{snap_b_id}", headers=headers_a).status_code == 404

    # --- 6. Notifications, Preferences & Push Subscriptions isolation ---
    notif_b_id = str(uuid.uuid4())
    push_b_endpoint = f"https://push.example.test/sub/{uuid.uuid4().hex}"
    with get_db_context() as db:
        db.add(
            Notification(
                id=notif_b_id,
                user_id=user_b_id,
                category="SOS",
                severity="CRITICAL",
                title="Bob private alert",
                message="Only Bob may view this notification.",
                is_read=False,
                language="en",
            )
        )
        db.add(
            PushSubscriptionRecord(
                user_id=user_b_id,
                endpoint=push_b_endpoint,
                p256dh="bob-p256dh-key",
                auth="bob-auth-key",
            )
        )

    notifs_a = client.get(f"/api/notifications?user_id={user_b_id}", headers=headers_a)
    assert notifs_a.status_code == 200
    assert all(n["id"] != notif_b_id for n in notifs_a.json().get("notifications", []))

    assert client.patch(f"/api/notifications/{notif_b_id}/read", headers=headers_a).status_code == 404
    assert client.post(f"/api/notifications/read-all?user_id={user_b_id}", headers=headers_a).status_code == 200
    with get_db_context() as db:
        n_row = db.get(Notification, notif_b_id)
        assert n_row is not None and n_row.is_read is False

    # User A cannot alter User B's notification preferences, email preferences, or delete User B's push subscription
    assert client.patch("/api/notifications/preferences", headers=headers_b, json={"product_emails_enabled": True}).status_code == 200
    assert client.patch("/api/notifications/preferences", headers=headers_a, json={"product_emails_enabled": False}).status_code == 200
    assert client.get("/api/notifications/preferences", headers=headers_b).json()["product_emails_enabled"] is True

    assert client.patch("/api/user/email-preferences", headers=headers_a, json={"email_opted_out": True}).status_code == 200
    assert client.get("/api/notifications/preferences", headers=headers_b).json()["product_emails_enabled"] is True

    client.request(
        "DELETE",
        "/api/notifications/push/subscribe",
        headers=headers_a,
        json={"endpoint": push_b_endpoint},
    )
    with get_db_context() as db:
        still_there = (
            db.query(PushSubscriptionRecord)
            .filter(PushSubscriptionRecord.endpoint == push_b_endpoint)
            .first()
        )
        assert still_there is not None and still_there.user_id == user_b_id

    # User A data export contains zero data belonging to User B
    exp_a = client.post("/api/user/export", headers=headers_a)
    assert exp_a.status_code == 200
    exp_json = exp_a.json()
    assert exp_json["profile"]["id"] == user_a_body["user"]["id"]
    assert all(r["id"] != sos_b_id for r in exp_json["sos_records"])
    assert exp_json["locations"] == []
    assert exp_json["chat_message_count"] == 0
    rate_limiter.clear()


def test_k6_admin_and_officer_endpoints_return_403_to_normal_users():
    rate_limiter.clear()
    client = TestClient(app)

    user_body, user_token = register_and_verify(client, name="Normal Fisher", role=UserRole.USER)
    _, officer_token = register_and_verify(client, name="Coastal Officer", role=UserRole.GOVERNMENT)
    user_headers = {"Authorization": f"Bearer {user_token}"}
    officer_headers = {"Authorization": f"Bearer {officer_token}"}
    target_uid = user_body["user"]["id"]

    sos = client.post("/api/emergency/sos", headers=user_headers, json={"lat": 18.92, "lon": 72.83})
    assert sos.status_code == 201
    sos_id = sos.json()["sos_id"]

    admin_only_calls = [
        ("GET", "/api/admin/overview", None),
        ("GET", "/api/admin/system-health", None),
        ("GET", "/api/admin/users", None),
        ("PATCH", f"/api/admin/users/{target_uid}/role", {"role": "SUPER_ADMIN"}),
        ("GET", "/api/admin/failed-logins", None),
        ("GET", "/api/admin/chat-misuse", None),
        ("GET", "/api/feedback", None),
        ("GET", "/api/notifications/admin/outbox", None),
        ("POST", "/api/notifications/admin/outbox/process", None),
        ("POST", "/api/admin/founder-emails/run", None),
        ("POST", "/api/admin/founder-emails/opt-out", {"email": "nobody@example.com"}),
        ("POST", "/api/health/synthetic-check", None),
    ]

    officer_calls = [
        ("GET", "/api/officer/overview", None),
        ("POST", "/api/notifications/system", {"title": "Spoof", "message": "Spoof alert body."}),
        (
            "POST",
            "/api/government/announcements",
            {
                "title": "Fake Coastal Warning",
                "issuing_authority": "Spoof Authority",
                "state_or_national": "Gujarat",
                "category": "General Fisheries Advisory",
                "summary": "Unauthorized advisory attempt.",
                "full_text": "Unauthorized full advisory body exceeding twenty chars.",
                "is_urgent": True,
            },
        ),
        ("GET", "/api/emergency/sos/active", None),
        ("PATCH", f"/api/emergency/sos/{sos_id}/status", {"status": "RESOLVED"}),
    ]

    for method, path, payload in admin_only_calls + officer_calls:
        res = client.request(method, path, headers=user_headers, json=payload)
        assert res.status_code == 403, f"USER unexpectedly got {res.status_code} on {method} {path}: {res.text}"

    # Officers must ALSO receive 403 on all SUPER_ADMIN-only endpoints
    for method, path, payload in admin_only_calls:
        res = client.request(method, path, headers=officer_headers, json=payload)
        assert res.status_code == 403, f"OFFICER unexpectedly got {res.status_code} on {method} {path}: {res.text}"

    rate_limiter.clear()
