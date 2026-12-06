"""K9 tests: 90-day security log retention purge, IP truncation/hashing, and Privacy Policy disclosure."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import uuid

from fastapi.testclient import TestClient

from app.db.models import AuditLog, DeviceSession, FailedLoginEvent, User
from app.db.session import get_db_context
from app.main import app
from app.models.user_models import UserRole
from app.services.auth.auth_service import decode_token
from app.services.auth.failed_logins import record_failed_login
from app.services.auth.ip_retention import (
    DEFAULT_RETENTION_DAYS,
    purge_expired_security_logs,
    truncate_ip_address,
)
from app.services.auth.suspicion import hash_ip_address
from app.services.rate_limit import rate_limiter
from tests.auth_helpers import register_and_verify

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_k9_ip_truncation_ipv4_ipv6_and_edge_cases():
    assert truncate_ip_address("103.31.107.63") == "103.31.107.0/24"
    assert truncate_ip_address("103.31.107.0/24") == "103.31.107.0/24"
    assert truncate_ip_address("2001:db8:85a3:1234::5") == "2001:db8:85a3::/48"
    assert truncate_ip_address("unknown") is None
    assert truncate_ip_address("") is None
    assert truncate_ip_address(None) is None


def test_k9_persisted_ips_are_truncated_or_hashed_never_raw():
    rate_limiter.clear()
    client = TestClient(app)
    raw_ip = "103.31.107.63"
    expected_subnet = "103.31.107.0/24"

    # 1. Failed login stores truncated /24 subnet
    ev_id = record_failed_login(
        endpoint="login",
        reason_code="INVALID_CREDENTIALS",
        identifier="probe@example.com",
        ip_address=raw_ip,
    )
    with get_db_context() as db:
        fl = db.get(FailedLoginEvent, ev_id)
        assert fl is not None
        assert fl.ip_address == expected_subnet
        assert raw_ip not in (fl.ip_address or "")

    # 2. Signup stores hashed IP, login session stores truncated /24, admin audit stores truncated /24
    email = f"k9-user-{uuid.uuid4().hex[:8]}@example.com"
    pwd = "RetentionPass!2026"
    body, _ = register_and_verify(client, name="Retention Fisher", email=email, password=pwd)
    uid = body["user"]["id"]

    login_res = client.post(
        "/api/auth/login",
        json={"email_or_phone": email, "password": pwd},
        headers={"CF-Connecting-IP": raw_ip},
    )
    assert login_res.status_code == 200
    login_payload = decode_token(login_res.json()["access_token"])
    assert login_payload is not None
    login_jti = login_payload["jti"]
    with get_db_context() as db:
        sess = db.get(DeviceSession, login_jti)
        assert sess is not None
        assert sess.ip_address == expected_subnet

    _, admin_token = register_and_verify(client, name="Retention Admin", role=UserRole.SUPER_ADMIN)
    client.post(
        f"/api/admin/users/{uid}/force-logout",
        headers={"Authorization": f"Bearer {admin_token}", "CF-Connecting-IP": raw_ip},
    )
    with get_db_context() as db:
        audit = (
            db.query(AuditLog)
            .filter(AuditLog.resource_id == uid, AuditLog.action == "ADMIN_FORCE_LOGOUT")
            .order_by(AuditLog.created_at.desc())
            .first()
        )
        assert audit is not None
        assert audit.ip_address == expected_subnet
    rate_limiter.clear()


def test_k9_purge_expired_security_logs_enforces_90_day_retention():
    now = datetime.now(timezone.utc)
    old_ts = now - timedelta(days=DEFAULT_RETENTION_DAYS + 5)
    fresh_ts = now - timedelta(days=15)

    old_fl_id = str(uuid.uuid4())
    fresh_fl_id = str(uuid.uuid4())
    old_sess_id = str(uuid.uuid4())
    fresh_sess_id = str(uuid.uuid4())
    old_audit_id = str(uuid.uuid4())
    fresh_audit_id = str(uuid.uuid4())
    old_user_id = str(uuid.uuid4())
    fresh_user_id = str(uuid.uuid4())

    with get_db_context() as db:
        db.add(
            User(
                id=old_user_id,
                name="Old Account",
                email=f"old-{uuid.uuid4().hex[:6]}@example.com",
                password_hash="x",
                password_salt="y",
                signup_ip_hash=hash_ip_address("103.31.107.63"),
                created_at=old_ts,
            )
        )
        db.add(
            User(
                id=fresh_user_id,
                name="Fresh Account",
                email=f"fresh-{uuid.uuid4().hex[:6]}@example.com",
                password_hash="x",
                password_salt="y",
                signup_ip_hash=hash_ip_address("103.31.107.63"),
                created_at=fresh_ts,
            )
        )
        db.add(
            FailedLoginEvent(
                id=old_fl_id,
                endpoint="login",
                reason_code="INVALID_CREDENTIALS",
                ip_address="103.31.107.0/24",
                created_at=old_ts,
            )
        )
        db.add(
            FailedLoginEvent(
                id=fresh_fl_id,
                endpoint="login",
                reason_code="INVALID_CREDENTIALS",
                ip_address="103.31.107.0/24",
                created_at=fresh_ts,
            )
        )
        db.add(
            DeviceSession(
                id=old_sess_id,
                user_id=old_user_id,
                ip_address="103.31.107.0/24",
                created_at=old_ts,
                last_seen_at=old_ts,
                expires_at=old_ts + timedelta(hours=1),
            )
        )
        db.add(
            DeviceSession(
                id=fresh_sess_id,
                user_id=fresh_user_id,
                ip_address="103.31.107.0/24",
                created_at=fresh_ts,
                last_seen_at=fresh_ts,
                expires_at=fresh_ts + timedelta(hours=1),
            )
        )
        db.add(
            AuditLog(
                id=old_audit_id,
                action="ADMIN_FORCE_LOGOUT",
                resource_type="user",
                ip_address="103.31.107.0/24",
                created_at=old_ts,
            )
        )
        db.add(
            AuditLog(
                id=fresh_audit_id,
                action="ADMIN_FORCE_LOGOUT",
                resource_type="user",
                ip_address="103.31.107.0/24",
                created_at=fresh_ts,
            )
        )
        db.flush()

        summary = purge_expired_security_logs(db, retention_days=90, now=now)
        assert summary["deleted_failed_logins"] >= 1
        assert summary["scrubbed_session_ips"] >= 1
        assert summary["scrubbed_audit_ips"] >= 1
        assert summary["scrubbed_signup_ip_hashes"] >= 1

        # Old records purged/scrubbed; fresh records preserved
        assert db.get(FailedLoginEvent, old_fl_id) is None
        assert db.get(FailedLoginEvent, fresh_fl_id) is not None
        old_sess = db.get(DeviceSession, old_sess_id)
        fresh_sess = db.get(DeviceSession, fresh_sess_id)
        old_audit = db.get(AuditLog, old_audit_id)
        fresh_audit = db.get(AuditLog, fresh_audit_id)
        old_user = db.get(User, old_user_id)
        fresh_user = db.get(User, fresh_user_id)
        assert old_sess is not None and old_sess.ip_address is None
        assert fresh_sess is not None and fresh_sess.ip_address == "103.31.107.0/24"
        assert old_audit is not None and old_audit.ip_address is None
        assert fresh_audit is not None and fresh_audit.ip_address == "103.31.107.0/24"
        assert old_user is not None and old_user.signup_ip_hash is None
        assert fresh_user is not None and fresh_user.signup_ip_hash is not None


def test_k9_privacy_policy_discloses_90_day_ip_and_failed_login_retention_all_locales():
    policy_file = REPO_ROOT / "frontend" / "src" / "lib" / "orca" / "policy-copy.ts"
    text = policy_file.read_text(encoding="utf-8")
    # Every one of the 11 locales discloses the 90-day retention & /24 /48 truncation or hashing
    assert text.count("90") >= 11
    assert text.count("/24") >= 11
    assert text.count("/48") >= 11
    assert "failed-login security logs are retained for at most 90 days" in text
