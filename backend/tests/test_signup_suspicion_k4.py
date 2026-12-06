"""K4 tests: non-blocking signup suspicion flags and Admin Portal exposure."""
from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from app.db.models import User
from app.db.session import get_db_context
from app.main import app
from app.models.user_models import UserRole
from app.services.auth.suspicion import (
    evaluate_static_suspicion_flags,
    has_url_or_domain_in_name,
    is_disposable_email,
    is_phone_ip_country_mismatch,
    is_placeholder_phone,
)
from app.services.rate_limit import rate_limiter
from tests.auth_helpers import register_and_verify


def test_k4_static_suspicion_detectors():
    assert has_url_or_domain_in_name("evil.com") is True
    assert has_url_or_domain_in_name("https://evil.com") is True
    assert has_url_or_domain_in_name("Dr. A. K. Verma") is False

    assert is_placeholder_phone("+447911123456") is True
    assert is_placeholder_phone("+919999999999") is True
    assert is_placeholder_phone("+919876543210") is True
    assert is_placeholder_phone("+919824517382") is False

    assert is_phone_ip_country_mismatch("+447911123456", "PK") is True
    assert is_phone_ip_country_mismatch("+919824517382", "IN") is False
    assert is_phone_ip_country_mismatch("+447911123456", "GB") is False

    assert is_disposable_email("tester@mailinator.com") is True
    assert is_disposable_email("tester@sub.yopmail.com") is True
    assert is_disposable_email("darshil@gmail.com") is False

    flags = evaluate_static_suspicion_flags(
        name="evil.com",
        email="probe@mailinator.com",
        mobile_number="+447911123456",
        ip_country="PK",
    )
    codes = {f["code"] for f in flags}
    assert codes == {
        "url_or_domain_in_name",
        "placeholder_phone",
        "phone_ip_country_mismatch",
        "disposable_email_domain",
    }


def test_k4_signup_flags_never_block_and_appear_only_in_admin_portal():
    rate_limiter.clear()
    client = TestClient(app)
    _, admin_token = register_and_verify(client, name="Super Admin", role=UserRole.SUPER_ADMIN)
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    shared_ip = "203.0.113.55"
    created_ids: list[str] = []

    # 3 signups from the same IP, with the 3rd using placeholder phone + mismatch country + disposable email.
    # ALL 3 MUST succeed (202 Accepted) — suspicion flags NEVER block signup!
    signups = [
        ("Normal One", f"k4-one-{uuid.uuid4().hex[:6]}@example.com", "+919824100111", "IN"),
        ("Normal Two", f"k4-two-{uuid.uuid4().hex[:6]}@example.com", "+919824100222", "IN"),
        ("Probe Three", f"k4-three-{uuid.uuid4().hex[:6]}@mailinator.com", "+447911123456", "PK"),
    ]
    for name, email, phone, country in signups:
        res = client.post(
            "/api/auth/register",
            json={
                "name": name,
                "email": email,
                "mobile_number": phone,
                "password": "SafePassword123!",
            },
            headers={"CF-Connecting-IP": shared_ip, "CF-IPCountry": country},
        )
        assert res.status_code == 202, res.text
        created_ids.append(res.json()["user"]["id"])

    # Also simulate a pre-existing legacy user named "evil.com" in DB
    legacy_id = str(uuid.uuid4())
    with get_db_context() as db:
        db.add(
            User(
                id=legacy_id,
                name="evil.com",
                email=f"legacy-{uuid.uuid4().hex[:6]}@example.com",
                mobile_number="+919999999999",
                password_hash="x",
                password_salt="y",
                role="USER",
                is_active=True,
                email_verified=True,
            )
        )

    admin_users_res = client.get("/api/admin/users", headers=admin_headers)
    assert admin_users_res.status_code == 200, admin_users_res.text
    by_id = {u["id"]: u for u in admin_users_res.json()}

    probe_codes = {f["code"] for f in by_id[created_ids[2]]["suspicion_flags"]}
    assert "placeholder_phone" in probe_codes
    assert "phone_ip_country_mismatch" in probe_codes
    assert "disposable_email_domain" in probe_codes
    assert "many_signups_from_ip" in probe_codes

    legacy_codes = {f["code"] for f in by_id[legacy_id]["suspicion_flags"]}
    assert "url_or_domain_in_name" in legacy_codes
    assert "placeholder_phone" in legacy_codes

    # Normal user profile endpoint does NOT expose internal suspicion_flags
    _, normal_token = register_and_verify(client, name="Clean Fisher")
    profile_res = client.get("/api/user/profile", headers={"Authorization": f"Bearer {normal_token}"})
    assert profile_res.status_code == 200
    assert "suspicion_flags" not in profile_res.json()
    rate_limiter.clear()
