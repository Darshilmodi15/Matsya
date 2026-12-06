"""Admin operational alert emails (H3) sent from alerts@matsya.app via the durable outbox."""
from __future__ import annotations

from collections import deque
from datetime import datetime, timedelta, timezone
import logging
import os
import re
import threading
from typing import Any

from fastapi import BackgroundTasks
from sqlalchemy.orm import Session

from app.core.email_safety import defang_user_text, format_user_supplied_field
from app.db.models import DeviceSession, User
from app.services.notifications.outbox import EmailCategory, enqueue_email
from app.services.notifications.user_emails import format_ist_time, parse_user_agent

logger = logging.getLogger(__name__)

DEFAULT_ADMIN_ALERT_FROM = "Matsya Alerts <alerts@matsya.app>"
VALID_LOGIN_ALERT_MODES = {"all", "first_login_only", "daily_digest"}

_SENSITIVE_PATTERNS = (
    re.compile(r"(?i)(password|passwd|pwd|otp|verification\s+code|secret|bearer)\s*[:=]\s*\S+"),
    re.compile(r"\bBearer\s+[A-Za-z0-9\-_\.=]+\b"),
)

_error_lock = threading.Lock()
_error_timestamps: deque[float] = deque(maxlen=500)


def get_admin_notify_email() -> str:
    return os.getenv("ADMIN_NOTIFY_EMAIL", "").strip()


def get_admin_alert_from() -> str:
    return os.getenv("ADMIN_ALERT_FROM", "").strip() or DEFAULT_ADMIN_ALERT_FROM


def get_admin_login_alerts_mode() -> str:
    raw = os.getenv("ADMIN_LOGIN_ALERTS", "all").strip().lower()
    return raw if raw in VALID_LOGIN_ALERT_MODES else "all"


def _scrub(text: str | None) -> str:
    if not text:
        return ""
    cleaned = str(text)
    for pat in _SENSITIVE_PATTERNS:
        cleaned = pat.sub("[REDACTED]", cleaned)
    return cleaned


def _enqueue_admin_email(
    db: Session,
    *,
    subject: str,
    lines: list[str],
    priority: int,
    event_name: str,
    idempotency_key: str | None = None,
    bypass_rate_limit: bool = False,
    background_tasks: BackgroundTasks | None = None,
    commit: bool = True,
):
    admin_to = get_admin_notify_email()
    if not admin_to:
        return None
    safe_subject = _scrub(subject).replace("\r", " ").replace("\n", " ").strip()
    safe_body = "\n".join(_scrub(line) for line in lines) + "\n"
    return enqueue_email(
        db,
        category=EmailCategory.SECURITY,
        to_address=admin_to,
        from_address=get_admin_alert_from(),
        reply_to=None,
        subject=safe_subject,
        text_body=safe_body,
        html_body=None,  # K2: Strictly plain text only for admin and alert emails
        language="en",
        idempotency_key=idempotency_key,
        priority=priority,
        bypass_rate_limit=bypass_rate_limit,
        metadata={"event": event_name},
        background_tasks=background_tasks,
        commit=commit,
    )


_UNTRUSTED_NOTE = "Note: values labeled (user-supplied) are untrusted input with links defanged."


def enqueue_admin_new_signup(
    db: Session,
    *,
    user_id: str,
    name: str,
    email: str | None,
    mobile_number: str | None = None,
    language: str = "en",
    method: str = "email_otp",
    created_at: datetime | None = None,
    background_tasks: BackgroundTasks | None = None,
    commit: bool = True,
):
    time_ist = format_ist_time(created_at)
    safe_name = defang_user_text(name, single_line=True) or "Unknown"
    safe_ident = defang_user_text(email or mobile_number or user_id, single_line=True)
    safe_mobile = defang_user_text(mobile_number, single_line=True)
    return _enqueue_admin_email(
        db,
        subject=f"[Matsya Signup] {safe_name} ({safe_ident})",
        lines=[
            "New Matsya user signup",
            _UNTRUSTED_NOTE,
            "",
            format_user_supplied_field("Name", name),
            format_user_supplied_field("Email", email),
            f"Mobile (user-supplied): {safe_mobile or 'None'} (not verified)",
            f"Method: {method}",
            f"Language: {defang_user_text(language, single_line=True) or 'en'}",
            f"Time (IST): {time_ist}",
            f"User ID: {user_id}",
        ],
        priority=20,
        event_name="admin_new_signup",
        idempotency_key=f"admin-signup:{user_id}",
        background_tasks=background_tasks,
        commit=commit,
    )


def enqueue_admin_user_login(
    db: Session,
    *,
    user_id: str,
    name: str,
    email: str | None,
    user_agent: str = "",
    approx_location: str = "Unknown city",
    is_first_login: bool = False,
    signed_in_at: datetime | None = None,
    session_id: str | None = None,
    background_tasks: BackgroundTasks | None = None,
    commit: bool = True,
):
    mode = get_admin_login_alerts_mode()
    if mode == "daily_digest":
        return None
    if mode == "first_login_only" and not is_first_login:
        return None

    _, _, device_name = parse_user_agent(user_agent)
    time_ist = format_ist_time(signed_in_at)
    safe_name = defang_user_text(name, single_line=True) or "Unknown"
    safe_place = defang_user_text(approx_location, single_line=True) or "Unknown city"
    idem_key = (
        f"admin-first-login:{user_id}"
        if mode == "first_login_only"
        else (f"admin-login:{session_id}" if session_id else None)
    )
    return _enqueue_admin_email(
        db,
        subject=f"[Matsya Login] {safe_name} — {device_name}",
        lines=[
            "Matsya user login",
            _UNTRUSTED_NOTE,
            "",
            format_user_supplied_field("Name", name),
            format_user_supplied_field("Email", email),
            f"Time (IST): {time_ist}",
            f"Device: {defang_user_text(device_name, single_line=True)}",
            f"Approximate place: {safe_place}",
            f"Alert mode: {mode}",
        ],
        priority=25,
        event_name="admin_user_login",
        idempotency_key=idem_key,
        background_tasks=background_tasks,
        commit=commit,
    )


def enqueue_admin_daily_login_digest(
    db: Session,
    *,
    now: datetime | None = None,
    background_tasks: BackgroundTasks | None = None,
    commit: bool = True,
):
    """Send a daily digest of user logins when ADMIN_LOGIN_ALERTS=daily_digest."""
    if get_admin_login_alerts_mode() != "daily_digest":
        return None
    now_utc = now or datetime.now(timezone.utc)
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=timezone.utc)
    since = now_utc - timedelta(hours=24)
    rows = (
        db.query(DeviceSession, User)
        .join(User, User.id == DeviceSession.user_id)
        .filter(DeviceSession.created_at >= since)
        .order_by(DeviceSession.created_at.desc())
        .limit(100)
        .all()
    )
    if not rows:
        return None
    day_key = now_utc.strftime("%Y-%m-%d")
    lines = [
        f"Matsya Daily Login Digest ({format_ist_time(now_utc)})",
        _UNTRUSTED_NOTE,
        f"Total logins in last 24h: {len(rows)}",
        "",
    ]
    for sess, user in rows:
        safe_name = defang_user_text(user.name, single_line=True) or "Unknown"
        safe_email = defang_user_text(user.email, single_line=True) if user.email else user.id
        safe_device = defang_user_text(sess.device_name, single_line=True) or "Web Browser"
        safe_place = defang_user_text(sess.approx_location, single_line=True) or "Unknown city"
        lines.append(
            f"- User (user-supplied): {safe_name} ({safe_email}) | {format_ist_time(sess.created_at)} | "
            f"{safe_device} | {safe_place}"
        )
    return _enqueue_admin_email(
        db,
        subject=f"[Matsya Daily Login Digest] {len(rows)} login(s) — {day_key}",
        lines=lines,
        priority=40,
        event_name="admin_login_daily_digest",
        idempotency_key=f"admin-login-digest:{day_key}",
        background_tasks=background_tasks,
        commit=commit,
    )


def enqueue_admin_portal_login(
    db: Session,
    *,
    user_id: str,
    name: str,
    email: str | None,
    role: str,
    user_agent: str = "",
    approx_location: str = "Unknown city",
    ip_address: str = "",
    signed_in_at: datetime | None = None,
    session_id: str | None = None,
    background_tasks: BackgroundTasks | None = None,
    commit: bool = True,
):
    """Always alert ADMIN_NOTIFY_EMAIL on every Admin or Officer portal login."""
    _, _, device_name = parse_user_agent(user_agent)
    time_ist = format_ist_time(signed_in_at)
    safe_name = defang_user_text(name, single_line=True) or "Unknown"
    safe_ident = defang_user_text(email or user_id, single_line=True)
    safe_place = defang_user_text(approx_location, single_line=True) or "Unknown city"
    return _enqueue_admin_email(
        db,
        subject=f"[Matsya Portal Login] {role}: {safe_name} ({safe_ident})",
        lines=[
            "Privileged Matsya portal login",
            _UNTRUSTED_NOTE,
            "",
            f"Role: {role}",
            format_user_supplied_field("Name", name),
            format_user_supplied_field("Email", email),
            f"Time (IST): {time_ist}",
            f"Device: {defang_user_text(device_name, single_line=True)}",
            f"Approximate place: {safe_place}",
            f"IP: {ip_address or 'Unknown'}",
        ],
        priority=5,
        event_name="admin_portal_login",
        idempotency_key=f"admin-portal-login:{session_id}" if session_id else None,
        bypass_rate_limit=True,
        background_tasks=background_tasks,
        commit=commit,
    )


def enqueue_admin_sos_alert(
    db: Session,
    *,
    sos_id: str,
    reporter_name: str,
    reporter_email: str | None,
    contact_phone: str | None,
    phone_verified: bool,
    lat: float,
    lon: float,
    accuracy_m: float | None,
    vessel_name: str,
    crew_count: int,
    emergency_nature: str,
    assigned_mrcc: str,
    notes: str | None = None,
    recorded_at: datetime | None = None,
    background_tasks: BackgroundTasks | None = None,
    commit: bool = True,
):
    """Instant, highest-priority SOS alert to ADMIN_NOTIFY_EMAIL (never rate-limited)."""
    time_ist = format_ist_time(recorded_at)
    maps_url = f"https://www.google.com/maps?q={lat:.6f},{lon:.6f}"
    acc = f"±{round(accuracy_m)} m" if accuracy_m is not None else "Not reported"
    safe_phone = defang_user_text(contact_phone, single_line=True)
    phone_str = (
        f"{safe_phone} ({'Verified' if phone_verified else 'Not verified'})"
        if safe_phone
        else "None"
    )
    safe_reporter = defang_user_text(reporter_name, single_line=True) or "Unknown"
    safe_email = defang_user_text(reporter_email, single_line=True) or "No email"
    safe_vessel = defang_user_text(vessel_name, single_line=True) or "Unknown"
    safe_nature = defang_user_text(emergency_nature, single_line=True) or "Unspecified"
    safe_notes = defang_user_text(notes) if notes else "None"
    return _enqueue_admin_email(
        db,
        subject=f"[URGENT SOS] {sos_id} — {safe_nature} ({assigned_mrcc})",
        lines=[
            "URGENT: Maritime SOS Recorded on Matsya",
            _UNTRUSTED_NOTE,
            "",
            f"SOS ID: {sos_id}",
            f"Time (IST): {time_ist}",
            f"Coordinates: {lat:.6f}, {lon:.6f} ({acc})",
            f"Google Maps (system-generated): {maps_url}",
            f"Assigned MRCC: {assigned_mrcc}",
            f"Reporter (user-supplied): {safe_reporter} ({safe_email})",
            f"Contact phone (user-supplied): {phone_str}",
            f"Vessel (user-supplied): {safe_vessel} (Crew: {crew_count})",
            f"Nature (user-supplied): {safe_nature}",
            f"Notes (user-supplied): {safe_notes}",
        ],
        priority=1,
        event_name="admin_sos_alert",
        idempotency_key=f"admin-sos:{sos_id}",
        bypass_rate_limit=True,
        background_tasks=background_tasks,
        commit=commit,
    )


def enqueue_admin_feedback_alert(
    db: Session,
    *,
    feedback_id: str,
    rating: int,
    message: str,
    contact: str | None,
    user_id: str | None,
    user_name: str | None,
    user_email: str | None,
    page_path: str | None,
    language: str | None,
    created_at: datetime | None = None,
    background_tasks: BackgroundTasks | None = None,
    commit: bool = True,
):
    time_ist = format_ist_time(created_at)
    safe_sender = defang_user_text(user_name or contact, single_line=True) or "Visitor"
    safe_user_name = defang_user_text(user_name, single_line=True) or "Anonymous"
    safe_user_email = defang_user_text(user_email, single_line=True) or "No account email"
    safe_page = defang_user_text(page_path, single_line=True) or "Unknown"
    safe_message = defang_user_text(message)
    return _enqueue_admin_email(
        db,
        subject=f"[Matsya Feedback] {rating}/5 from {safe_sender}",
        lines=[
            "Full user feedback submitted on Matsya",
            _UNTRUSTED_NOTE,
            "",
            f"Feedback ID: {feedback_id}",
            f"Rating: {rating}/5",
            f"User (user-supplied): {safe_user_name} ({safe_user_email} | ID: {user_id or 'anon'})",
            format_user_supplied_field("Contact", contact),
            f"Page (user-supplied): {safe_page} | Language: {defang_user_text(language, single_line=True) or 'en'}",
            f"Time (IST): {time_ist}",
            "",
            "Message (user-supplied):",
            safe_message,
        ],
        priority=20,
        event_name="admin_feedback",
        idempotency_key=f"admin-feedback:{feedback_id}",
        background_tasks=background_tasks,
        commit=commit,
    )


def enqueue_admin_chat_misuse_alert(
    db: Session,
    *,
    log_id: str,
    user_id: str,
    user_name: str,
    user_email: str | None,
    reason: str,
    excerpt: str,
    flags_24h: int,
    flagged_at: datetime | None = None,
    background_tasks: BackgroundTasks | None = None,
    commit: bool = True,
):
    time_ist = format_ist_time(flagged_at)
    safe_user_name = defang_user_text(user_name, single_line=True) or "Unknown"
    safe_user_email = defang_user_text(user_email, single_line=True) or "No email"
    safe_excerpt = defang_user_text(excerpt[:400])
    return _enqueue_admin_email(
        db,
        subject=f"[Matsya Chat Misuse] {reason} — {flags_24h} flag(s) in 24h",
        lines=[
            "Flagged chat message for admin review",
            _UNTRUSTED_NOTE,
            "",
            f"Log ID: {log_id}",
            f"User (user-supplied): {safe_user_name} ({safe_user_email} | ID: {user_id})",
            f"Reason: {reason}",
            f"Flags in last 24h: {flags_24h}",
            f"Time (IST): {time_ist}",
            "",
            "Excerpt (user-supplied):",
            safe_excerpt,
        ],
        priority=15,
        event_name="admin_chat_misuse",
        idempotency_key=f"admin-misuse:{log_id}",
        background_tasks=background_tasks,
        commit=commit,
    )


def reset_error_spike_tracker() -> None:
    """Clear in-memory error spike window (used in unit tests)."""
    with _error_lock:
        _error_timestamps.clear()


def record_server_error_and_check_spike(
    db: Session,
    *,
    path: str,
    error_class: str,
    now: datetime | None = None,
    background_tasks: BackgroundTasks | None = None,
) -> bool:
    """Track 5xx error occurrences and enqueue an admin spike alert when threshold is crossed."""
    now_utc = now or datetime.now(timezone.utc)
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=timezone.utc)
    now_ts = now_utc.timestamp()

    window_sec = int(os.getenv("ADMIN_ERROR_SPIKE_WINDOW_SEC", "300") or "300")
    threshold = int(os.getenv("ADMIN_ERROR_SPIKE_THRESHOLD", "5") or "5")

    with _error_lock:
        _error_timestamps.append(now_ts)
        cutoff = now_ts - window_sec
        while _error_timestamps and _error_timestamps[0] < cutoff:
            _error_timestamps.popleft()
        recent_count = len(_error_timestamps)

    if recent_count < threshold:
        return False

    bucket = int(now_ts // 900)  # At most 1 error-spike alert per 15 minutes
    row = _enqueue_admin_email(
        db,
        subject=f"[Matsya Error Spike] {recent_count} server errors in {window_sec // 60} min",
        lines=[
            "Elevated server error rate detected on Matsya API",
            "",
            f"Errors in last {window_sec}s: {recent_count} (threshold: {threshold})",
            f"Latest route: {path}",
            f"Latest exception type: {error_class}",
            f"Time (IST): {format_ist_time(now_utc)}",
        ],
        priority=5,
        event_name="admin_error_spike",
        idempotency_key=f"admin-error-spike:{bucket}",
        bypass_rate_limit=True,
        background_tasks=background_tasks,
    )
    return row is not None
