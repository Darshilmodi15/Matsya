"""Failed-login telemetry, Admin Portal summary, and spike alerting (I3).

Strictly logs time, endpoint, reason_code, masked identifier, IP, and truncated user-agent.
NEVER accepts, logs, or persists passwords, OTP codes, or tokens.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import logging
import os
import threading
from typing import Any, Optional
import uuid

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.core.brand import APP_NAME
from app.db.models import FailedLoginEvent
from app.db.session import get_db_context
from app.services.auth.ip_retention import truncate_ip_address

logger = logging.getLogger(__name__)

DEFAULT_SPIKE_THRESHOLD = 10
DEFAULT_SPIKE_WINDOW_MINUTES = 15
DEFAULT_SPIKE_COOLDOWN_MINUTES = 30

_spike_lock = threading.Lock()
_last_spike_alert_at: Optional[datetime] = None


def reset_failed_login_spike_state() -> None:
    """Reset in-memory spike alert cooldown (used in tests)."""
    global _last_spike_alert_at
    with _spike_lock:
        _last_spike_alert_at = None


def mask_identifier(raw: Optional[str]) -> Optional[str]:
    """Return a privacy-safe masked email or phone identifier for admin diagnostics."""
    val = (raw or "").strip()
    if not val:
        return None
    if "@" in val:
        local, _, domain = val.partition("@")
        if len(local) <= 2:
            masked_local = f"{local[:1]}***"
        else:
            masked_local = f"{local[0]}***{local[-1]}"
        return f"{masked_local}@{domain.lower()}"[:160]
    digits = "".join(ch for ch in val if ch.isdigit())
    if len(digits) >= 4:
        return f"***{digits[-4:]}"
    return f"{val[:1]}***"[:160]


def _env_int(name: str, default: int, *, minimum: int = 1, maximum: int = 10000) -> int:
    try:
        parsed = int(os.getenv(name, str(default)).strip())
        return max(minimum, min(maximum, parsed))
    except (ValueError, AttributeError):
        return default


def record_failed_login(
    *,
    endpoint: str,
    reason_code: str,
    identifier: Optional[str] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
    background_tasks: Any = None,
) -> Optional[str]:
    """Persist a failed-login event (never passwords) and enqueue an admin alert on spike."""
    global _last_spike_alert_at

    now = datetime.now(timezone.utc)
    clean_endpoint = (endpoint or "login").strip()[:32]
    clean_reason = (reason_code or "LOGIN_FAILED").strip().upper()[:64]
    masked = mask_identifier(identifier)
    clean_ip = truncate_ip_address(ip_address)
    clean_ua = (user_agent or "").strip()[:255] or None

    logger.warning(
        "failed_login_recorded endpoint=%s reason=%s ip=%s time=%s",
        clean_endpoint,
        clean_reason,
        clean_ip or "unknown",
        now.isoformat(),
    )

    event_id = str(uuid.uuid4())
    bucket_minute = now.strftime("%Y%m%d%H%M")
    try:
        with get_db_context() as db:
            # K3: Aggregate RATE_LIMITED hits into 1 row per IP per minute with an attempt_count
            # so a scripted 2-second login loop cannot flood the database.
            if clean_reason == "RATE_LIMITED":
                existing = (
                    db.query(FailedLoginEvent)
                    .filter(
                        FailedLoginEvent.reason_code == "RATE_LIMITED",
                        FailedLoginEvent.endpoint == clean_endpoint,
                        FailedLoginEvent.ip_address == clean_ip,
                        FailedLoginEvent.bucket_minute == bucket_minute,
                    )
                    .first()
                )
                if existing is not None:
                    existing.attempt_count = int(existing.attempt_count or 1) + 1
                    existing.updated_at = now
                    if not existing.identifier_masked and masked:
                        existing.identifier_masked = masked
                    db.flush()
                    event_id = existing.id
                else:
                    db.add(
                        FailedLoginEvent(
                            id=event_id,
                            endpoint=clean_endpoint,
                            reason_code=clean_reason,
                            identifier_masked=masked,
                            ip_address=clean_ip,
                            user_agent=clean_ua,
                            attempt_count=1,
                            bucket_minute=bucket_minute,
                            updated_at=now,
                            created_at=now,
                        )
                    )
                    db.flush()
            else:
                db.add(
                    FailedLoginEvent(
                        id=event_id,
                        endpoint=clean_endpoint,
                        reason_code=clean_reason,
                        identifier_masked=masked,
                        ip_address=clean_ip,
                        user_agent=clean_ua,
                        attempt_count=1,
                        bucket_minute=bucket_minute,
                        updated_at=now,
                        created_at=now,
                    )
                )
                db.flush()

            threshold = _env_int("FAILED_LOGIN_SPIKE_THRESHOLD", DEFAULT_SPIKE_THRESHOLD, minimum=2)
            window_mins = _env_int("FAILED_LOGIN_SPIKE_WINDOW_MINUTES", DEFAULT_SPIKE_WINDOW_MINUTES, minimum=1)
            cooldown_mins = _env_int("FAILED_LOGIN_SPIKE_COOLDOWN_MINUTES", DEFAULT_SPIKE_COOLDOWN_MINUTES, minimum=1)

            cutoff = now - timedelta(minutes=window_mins)
            recent_rows = (
                db.query(FailedLoginEvent)
                .filter(FailedLoginEvent.created_at >= cutoff)
                .order_by(FailedLoginEvent.created_at.desc())
                .limit(200)
                .all()
            )
            recent_total = sum(int(r.attempt_count or 1) for r in recent_rows)
            if recent_total >= threshold:
                should_alert = False
                with _spike_lock:
                    if _last_spike_alert_at is None or (now - _last_spike_alert_at) >= timedelta(minutes=cooldown_mins):
                        _last_spike_alert_at = now
                        should_alert = True
                if should_alert:
                    _enqueue_failed_login_spike_alert(
                        db,
                        count=recent_total,
                        window_mins=window_mins,
                        rows=recent_rows,
                        triggered_at=now,
                        background_tasks=background_tasks,
                    )
        return event_id
    except Exception as exc:
        logger.warning("failed_login_persist_skipped error_class=%s", type(exc).__name__)
        return None


def _enqueue_failed_login_spike_alert(
    db: Session,
    *,
    count: int,
    window_mins: int,
    rows: list[FailedLoginEvent],
    triggered_at: datetime,
    background_tasks: Any = None,
) -> None:
    recipient = os.getenv("ADMIN_NOTIFY_EMAIL", "").strip()
    if not recipient:
        return
    from_addr = (
        os.getenv("ADMIN_ALERT_FROM", "").strip()
        or f"{APP_NAME} Alerts <alerts@matsya.app>"
    )
    reason_counts: Counter[str] = Counter()
    endpoint_counts: Counter[str] = Counter()
    for r in rows:
        weight = int(r.attempt_count or 1)
        reason_counts[r.reason_code] += weight
        endpoint_counts[r.endpoint] += weight
    from app.core.email_safety import defang_user_text
    from app.services.notifications.outbox import EmailCategory, enqueue_email

    reason_lines = "\n".join(
        f"  - {defang_user_text(code, single_line=True)}: {cnt}"
        for code, cnt in reason_counts.most_common(6)
    )
    endpoint_lines = "\n".join(
        f"  - {defang_user_text(ep, single_line=True)}: {cnt}"
        for ep, cnt in endpoint_counts.most_common(4)
    )

    bucket = triggered_at.strftime("%Y%m%d%H%M")
    enqueue_email(
        db,
        category=EmailCategory.SECURITY,
        to_address=recipient,
        from_address=from_addr,
        subject=f"[{APP_NAME} ALERT] Failed login spike ({count} in {window_mins}m)",
        text_body=(
            f"A failed-login spike was detected on {APP_NAME}.\n\n"
            f"Time (UTC): {triggered_at.isoformat()}\n"
            f"Failures in last {window_mins} minutes: {count}\n\n"
            f"By reason code:\n{reason_lines}\n\n"
            f"By endpoint:\n{endpoint_lines}\n\n"
            f"Review recent failures in the Admin Portal (/admin). No passwords are ever recorded."
        ),
        html_body=None,  # K2: Strictly plain text only for alert emails
        idempotency_key=f"admin:failed_login_spike:{bucket}",
        priority=5,
        bypass_rate_limit=True,
        background_tasks=background_tasks,
        commit=False,
    )


def get_failed_login_summary(
    db: Session,
    *,
    window_hours: int = 24,
    recent_limit: int = 20,
) -> dict[str, Any]:
    """Return failed-login counts and recent entries for the Admin Portal (never passwords)."""
    now = datetime.now(timezone.utc)
    cutoff_window = now - timedelta(hours=max(1, window_hours))
    cutoff_1h = now - timedelta(hours=1)

    count_window = int(
        db.query(func.coalesce(func.sum(FailedLoginEvent.attempt_count), 0))
        .filter(FailedLoginEvent.created_at >= cutoff_window)
        .scalar()
        or 0
    )
    count_1h = int(
        db.query(func.coalesce(func.sum(FailedLoginEvent.attempt_count), 0))
        .filter(FailedLoginEvent.created_at >= cutoff_1h)
        .scalar()
        or 0
    )
    total = int(
        db.query(func.coalesce(func.sum(FailedLoginEvent.attempt_count), 0)).scalar() or 0
    )

    rows_window = (
        db.query(FailedLoginEvent.reason_code, FailedLoginEvent.attempt_count)
        .filter(FailedLoginEvent.created_at >= cutoff_window)
        .all()
    )
    reason_counter: Counter[str] = Counter()
    for code, cnt in rows_window:
        reason_counter[code] += int(cnt or 1)
    reason_counts = dict(reason_counter)

    recent_rows = (
        db.query(FailedLoginEvent)
        .order_by(FailedLoginEvent.created_at.desc())
        .limit(max(1, min(200, recent_limit)))
        .all()
    )
    recent_items = [
        {
            "id": r.id,
            "endpoint": r.endpoint,
            "reason_code": r.reason_code,
            "identifier_masked": r.identifier_masked,
            "ip_address": r.ip_address,
            "attempt_count": int(r.attempt_count or 1),
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None,
        }
        for r in recent_rows
    ]

    return {
        "window_hours": window_hours,
        "failed_logins_24h": count_window,
        "failed_logins_1h": count_1h,
        "failed_logins_total": total,
        "reason_counts_24h": reason_counts,
        "recent_failures": recent_items,
    }
