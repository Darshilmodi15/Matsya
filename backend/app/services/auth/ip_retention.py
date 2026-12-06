"""90-day security log retention and IP address truncation/hashing helpers (K9).

Policy:
- Persisted IP addresses in `failed_login_events`, `device_sessions`, and `audit_logs`
  are truncated to `/24` (IPv4) or `/48` (IPv6) prefixes so raw host IPs are not stored
  at rest, while `users.signup_ip_hash` stores only a keyed HMAC-SHA256 digest.
- Failed-login logs and stored IP / IP-hash fields are automatically purged after 90 days.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import ipaddress
import logging
import os
from typing import Any, Optional

from sqlalchemy.orm import Session

logger = logging.getLogger(__name__)

DEFAULT_RETENTION_DAYS = 90


def get_security_log_retention_days() -> int:
    try:
        raw = int(os.getenv("SECURITY_LOG_RETENTION_DAYS", str(DEFAULT_RETENTION_DAYS)).strip())
        return max(7, min(365, raw))
    except (ValueError, AttributeError):
        return DEFAULT_RETENTION_DAYS


def truncate_ip_address(raw_ip: Optional[str]) -> Optional[str]:
    """Truncate an IPv4 address to /24 or IPv6 address to /48 before database storage (K9).

    Examples:
    - ``103.31.107.63`` -> ``103.31.107.0/24``
    - ``2001:db8:85a3:1234::5`` -> ``2001:db8:85a3::/48``
    """
    cleaned = (raw_ip or "").strip()
    if not cleaned or cleaned.lower() == "unknown":
        return None
    # Already truncated CIDR prefix
    if "/" in cleaned:
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
            return str(net)
        except ValueError:
            return cleaned[:64]
    try:
        addr = ipaddress.ip_address(cleaned)
        if isinstance(addr, ipaddress.IPv4Address):
            return str(ipaddress.ip_network(f"{addr}/24", strict=False))
        return str(ipaddress.ip_network(f"{addr}/48", strict=False))
    except ValueError:
        # Non-IP test harness marker (e.g. "testclient")
        return cleaned[:64]


def purge_expired_security_logs(
    db: Session,
    *,
    retention_days: Optional[int] = None,
    now: Optional[datetime] = None,
) -> dict[str, int]:
    """Delete failed-login rows and scrub stored IP/IP-hash fields older than `retention_days` (default 90)."""
    from app.db.models import AuditLog, DeviceSession, FailedLoginEvent, User

    days = retention_days if retention_days is not None else get_security_log_retention_days()
    now_utc = now or datetime.now(timezone.utc)
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=timezone.utc)
    cutoff = now_utc - timedelta(days=max(1, days))

    deleted_failed_logins = (
        db.query(FailedLoginEvent)
        .filter(FailedLoginEvent.created_at < cutoff)
        .delete(synchronize_session=False)
    )
    scrubbed_session_ips = (
        db.query(DeviceSession)
        .filter(DeviceSession.created_at < cutoff, DeviceSession.ip_address.isnot(None))
        .update({DeviceSession.ip_address: None}, synchronize_session=False)
    )
    scrubbed_audit_ips = (
        db.query(AuditLog)
        .filter(AuditLog.created_at < cutoff, AuditLog.ip_address.isnot(None))
        .update({AuditLog.ip_address: None}, synchronize_session=False)
    )
    scrubbed_signup_ip_hashes = (
        db.query(User)
        .filter(User.created_at < cutoff, User.signup_ip_hash.isnot(None))
        .update({User.signup_ip_hash: None}, synchronize_session=False)
    )
    db.flush()

    summary = {
        "retention_days": days,
        "deleted_failed_logins": int(deleted_failed_logins or 0),
        "scrubbed_session_ips": int(scrubbed_session_ips or 0),
        "scrubbed_audit_ips": int(scrubbed_audit_ips or 0),
        "scrubbed_signup_ip_hashes": int(scrubbed_signup_ip_hashes or 0),
    }
    logger.info("security_retention_purge_completed %s", summary)
    return summary


async def continuous_security_retention_loop(db_ready_event: Any = None) -> None:
    """Periodic 24-hour background task enforcing 90-day retention for IPs and failed-login logs."""
    from app.db.session import get_db_context

    interval_seconds = max(3600, int(os.getenv("SECURITY_RETENTION_INTERVAL_SECONDS", "86400")))
    if db_ready_event is not None:
        while not db_ready_event.is_set():
            await asyncio.sleep(1.0)
    await asyncio.sleep(30.0)

    while True:
        try:
            with get_db_context() as db:
                purge_expired_security_logs(db)
        except Exception as exc:
            logger.warning("security_retention_purge_skipped error_class=%s", type(exc).__name__)
        await asyncio.sleep(interval_seconds)
