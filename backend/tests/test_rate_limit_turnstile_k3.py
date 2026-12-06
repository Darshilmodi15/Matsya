"""K3 tests: migration 0014, progressive rate limits (no cross-IP lockout), RATE_LIMITED aggregation, and Turnstile."""
from __future__ import annotations

import logging
from pathlib import Path
from unittest.mock import patch
import uuid

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
import httpx
from sqlalchemy import create_engine, inspect

from app.db.models import FailedLoginEvent
from app.db.session import get_db_context
from app.main import app
from app.services.auth.failed_logins import (
    get_failed_login_summary,
    record_failed_login,
    reset_failed_login_spike_state,
)
from app.services.rate_limit import FixedWindowRateLimiter, rate_limiter
from app.services.turnstile import verify_turnstile_token
from tests.auth_helpers import next_test_phone, register_and_verify


def test_alembic_0014_security_hardening_k_upgrade_and_downgrade(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "k3_migration.db"
    db_url = f"sqlite:///{db_file}"
    monkeypatch.setenv("DATABASE_URL", db_url)

    backend_dir = Path(__file__).resolve().parents[1]
    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "0014_security_hardening_k")
    eng = create_engine(db_url)
    insp = inspect(eng)
    assert {"attempt_count", "bucket_minute", "updated_at"}.issubset(
        {c["name"] for c in insp.get_columns("failed_login_events")}
    )
    assert {
        "suspicion_flags_json",
        "signup_ip_hash",
        "signup_country",
        "suspended_at",
        "suspended_reason",
    }.issubset({c["name"] for c in insp.get_columns("users")})
    assert {"refresh_token_hash", "refresh_rotated_at", "refresh_expires_at"}.issubset(
        {c["name"] for c in insp.get_columns("device_sessions")}
    )
    eng.dispose()

    command.downgrade(cfg, "0013_failed_login_logs")
    eng = create_engine(db_url)
    insp = inspect(eng)
    assert "attempt_count" not in {c["name"] for c in insp.get_columns("failed_login_events")}
    assert "suspicion_flags_json" not in {c["name"] for c in insp.get_columns("users")}
    assert "refresh_token_hash" not in {c["name"] for c in insp.get_columns("device_sessions")}
    eng.dispose()


def test_k3_progressive_backoff_and_no_hard_account_lockout_for_real_user():
    rate_limiter.clear()
    client = TestClient(app)
    email = f"victim-k3-{uuid.uuid4().hex[:8]}@example.com"
    real_pw = "RealFishermanPass!2026"
    register_and_verify(client, email=email, password=real_pw, name="Real Fisher")

    attacker_headers = {"CF-Connecting-IP": "103.31.107.63"}
    legit_headers = {"CF-Connecting-IP": "49.36.12.10"}

    # Attacker tries wrong passwords repeatedly from attacker IP:
    # First 4 failures are free (401); 5th failure arms progressive backoff so 6th hits 429 with Retry-After
    for _ in range(5):
        r = client.post(
            "/api/auth/login",
            json={"email_or_phone": email, "password": "WrongPassword!"},
            headers=attacker_headers,
        )
        assert r.status_code == 401

    throttled = client.post(
        "/api/auth/login",
        json={"email_or_phone": email, "password": "WrongPassword!"},
        headers=attacker_headers,
    )
    assert throttled.status_code == 429
    assert int(throttled.headers.get("Retry-After", "0")) >= 1

    # CRITICAL K3 invariant: real user logging in from their own IP is NOT hard-locked out!
    real_login = client.post(
        "/api/auth/login",
        json={"email_or_phone": email, "password": real_pw},
        headers=legit_headers,
    )
    assert real_login.status_code == 200, real_login.text
    assert real_login.json()["access_token"]
    rate_limiter.clear()


def test_k3_progressive_backoff_steps_escalate():
    limiter = FixedWindowRateLimiter(redis_url="")
    assert limiter.record_backoff_failure("login", "ip1:u1", free_attempts=2, steps=(2, 5, 15)) == 0
    assert limiter.record_backoff_failure("login", "ip1:u1", free_attempts=2, steps=(2, 5, 15)) == 0
    assert limiter.record_backoff_failure("login", "ip1:u1", free_attempts=2, steps=(2, 5, 15)) == 2
    assert limiter.record_backoff_failure("login", "ip1:u1", free_attempts=2, steps=(2, 5, 15)) == 5
    assert limiter.record_backoff_failure("login", "ip1:u1", free_attempts=2, steps=(2, 5, 15)) == 15
    assert limiter.record_backoff_failure("login", "ip1:u1", free_attempts=2, steps=(2, 5, 15)) == 15
    limiter.reset_backoff("login", "ip1:u1")
    limiter.check_backoff("login", "ip1:u1")


def test_k3_rate_limited_logs_aggregate_into_single_row_per_ip_per_minute():
    reset_failed_login_spike_state()
    with get_db_context() as db:
        db.query(FailedLoginEvent).delete()

    # Simulate a 2-second login loop triggering 15 RATE_LIMITED hits from the same IP in the same minute
    for _ in range(15):
        record_failed_login(
            endpoint="login",
            reason_code="RATE_LIMITED",
            identifier="tm.tomwhite2@gmail.com",
            ip_address="103.31.107.63",
            user_agent="python-requests/2.32",
        )

    # Another IP in the same minute gets its own separate aggregated row
    for _ in range(3):
        record_failed_login(
            endpoint="login",
            reason_code="RATE_LIMITED",
            identifier="other@example.com",
            ip_address="198.51.100.44",
            user_agent="curl/8.0",
        )

    with get_db_context() as db:
        rows = (
            db.query(FailedLoginEvent)
            .filter(FailedLoginEvent.reason_code == "RATE_LIMITED")
            .all()
        )
        assert len(rows) == 2
        by_ip = {r.ip_address: r.attempt_count for r in rows}
        assert by_ip["103.31.107.0/24"] == 15
        assert by_ip["198.51.100.0/24"] == 3

        summary = get_failed_login_summary(db, window_hours=24, recent_limit=10)
        assert summary["failed_logins_24h"] == 18
        assert summary["reason_counts_24h"]["RATE_LIMITED"] == 18
        counts = {item["ip_address"]: item["attempt_count"] for item in summary["recent_failures"]}
        assert counts["103.31.107.0/24"] == 15


def test_k3_turnstile_verification_and_auth_enforcement(monkeypatch, caplog):
    rate_limiter.clear()
    client = TestClient(app)

    # 1. Fail-closed when TURNSTILE_REQUIRED=true without secret
    monkeypatch.delenv("TURNSTILE_SECRET", raising=False)
    monkeypatch.setenv("TURNSTILE_REQUIRED", "true")
    misconf = verify_turnstile_token("tok", remote_ip="1.2.3.4", expected_action="login")
    assert misconf.ok is False
    assert misconf.status == "misconfigured"

    # 2. Active secret with strict hostname + action validation
    secret_val = "0x4AAAAAAB_TEST_SECRET_DO_NOT_LOG"
    monkeypatch.setenv("TURNSTILE_SECRET", secret_val)
    monkeypatch.setenv("TURNSTILE_HOSTNAMES", "matsya.app")
    monkeypatch.setenv("APP_ENV", "production")

    # Missing token rejected on register and login
    reg_missing = client.post(
        "/api/auth/register",
        json={
            "name": "Turnstile Fisher",
            "email": f"ts-{uuid.uuid4().hex[:8]}@example.com",
            "mobile_number": next_test_phone(),
            "password": "SafePassword123!",
        },
    )
    assert reg_missing.status_code == 400
    assert reg_missing.json()["detail"]["code"] == "TURNSTILE_VERIFICATION_FAILED"

    # Mock siteverify returning wrong action -> rejected
    def fake_wrong_action(self, url, *, data=None, **kwargs):
        return httpx.Response(
            200,
            json={"success": True, "hostname": "matsya.app", "action": "login"},
            request=httpx.Request("POST", url),
        )

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="app.services.turnstile"):
        with patch.object(httpx.Client, "post", fake_wrong_action):
            bad_action = verify_turnstile_token(
                "single-use-secret-token-xyz",
                remote_ip="1.2.3.4",
                expected_action="signup",
            )
    assert bad_action.ok is False
    assert secret_val not in caplog.text
    assert "single-use-secret-token-xyz" not in caplog.text

    # Mock siteverify returning wrong hostname -> rejected
    def fake_wrong_host(self, url, *, data=None, **kwargs):
        return httpx.Response(
            200,
            json={"success": True, "hostname": "evil.com", "action": "signup"},
            request=httpx.Request("POST", url),
        )

    with patch.object(httpx.Client, "post", fake_wrong_host):
        bad_host = verify_turnstile_token("tok", remote_ip="1.2.3.4", expected_action="signup")
    assert bad_host.ok is False

    # Mock siteverify returning valid success + hostname + action -> accepted
    def fake_ok(self, url, *, data=None, **kwargs):
        assert data is not None
        assert data["secret"] == secret_val
        assert data["response"] == "valid-token"
        assert data["remoteip"] == "203.0.113.10"
        assert data.get("idempotency_key")
        return httpx.Response(
            200,
            json={"success": True, "hostname": "matsya.app", "action": "signup"},
            request=httpx.Request("POST", url),
        )

    with patch.object(httpx.Client, "post", fake_ok):
        ok_res = verify_turnstile_token("valid-token", remote_ip="203.0.113.10", expected_action="signup")
    assert ok_res.ok is True
    assert ok_res.status == "verified"

    rate_limiter.clear()
