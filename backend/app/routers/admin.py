"""
Super Admin Diagnostics, User Fleet Management, and Historical Marine REST Router for Matsya (powered by ORCA).
"""
from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from app.models.admin_models import HistoricalMarineComparison, SystemHealthStatus
from app.models.user_models import UserProfile, UserRole
from app.services.admin import admin_service
from app.services.auth import auth_service
from app.routers.auth import require_roles
from app.services.rate_limit import get_client_ip, rate_limiter

router = APIRouter(tags=["Super Admin & Historical Comparisons"])


class UpdateRoleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: UserRole


class SuspendUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: Optional[str] = Field(default=None, max_length=255)


def _record_admin_audit(
    db: Any,
    *,
    actor_user_id: str,
    action: str,
    resource_type: str,
    resource_id: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    ip_address: Optional[str] = None,
) -> None:
    """Persist an immutable admin governance audit entry (K7)."""
    from app.db.models import AuditLog
    from app.services.auth.ip_retention import truncate_ip_address

    truncated_ip = truncate_ip_address(ip_address)
    db.add(
        AuditLog(
            user_id=actor_user_id,
            action=action[:100],
            resource_type=resource_type[:100],
            resource_id=resource_id[:100] if resource_id else None,
            details_json=json.dumps(details or {}, default=str),
            ip_address=truncated_ip[:50] if truncated_ip else None,
            created_at=datetime.now(timezone.utc),
        )
    )


class SuspicionFlagItem(BaseModel):
    code: str
    label: str
    detail: str = ""


class AdminUserProfile(UserProfile):
    """Extended user record returned strictly to SUPER_ADMIN in /api/admin/users."""
    is_active: bool = True
    suspended_at: Optional[str] = None
    suspended_reason: Optional[str] = None
    signup_country: Optional[str] = None
    suspicion_flags: List[SuspicionFlagItem] = Field(default_factory=list)


@router.get("/api/admin/overview")
def get_admin_overview(_user: UserProfile = Depends(require_roles(UserRole.SUPER_ADMIN))) -> Dict[str, Any]:
    """Backend-enforced SUPER_ADMIN portal gate and live summary counts."""
    rate_limiter.check("admin-overview", _user.id, limit=60)
    return admin_service.get_admin_overview()


@router.get("/api/admin/system-health", response_model=SystemHealthStatus)
def get_system_health(_user: UserProfile = Depends(require_roles(UserRole.SUPER_ADMIN))):
    """
    Returns real-time service health, upstream latencies, memory footprint, and active SOS beacons.
    """
    rate_limiter.check("admin-health", _user.id, limit=60)
    return admin_service.get_system_health()


@router.get("/api/admin/users", response_model=List[AdminUserProfile])
def get_all_registered_users(_user: UserProfile = Depends(require_roles(UserRole.SUPER_ADMIN))):
    """
    Returns list of all registered vessel owners, fishermen, and officers
    including non-blocking signup suspicion badges and suspension state.
    """
    from datetime import datetime, timezone
    from sqlalchemy.orm import joinedload
    from app.db.models import User
    from app.db.session import get_db_context
    from app.services.auth.suspicion import get_user_suspicion_flags

    rate_limiter.check("admin-users", _user.id, limit=60)
    with get_db_context() as db:
        rows = (
            db.query(User)
            .options(joinedload(User.government_profile), joinedload(User.preferences))
            .order_by(User.created_at.desc())
            .all()
        )
        return [
            AdminUserProfile(
                id=u.id,
                name=u.name,
                email=u.email,
                mobile_number=u.mobile_number,
                email_verified=bool(u.email_verified),
                phone_verified=bool(u.phone_verified),
                preferred_language=u.preferred_language,
                role=UserRole(u.role),
                operational_region=u.government_profile.jurisdiction_region if u.government_profile else None,
                location_permission_status=u.location_permission_status,
                location_sharing_enabled=u.location_sharing_enabled,
                vessel_class=u.preferences.vessel_class if u.preferences else None,
                created_at=u.created_at.isoformat() if u.created_at else datetime.now(timezone.utc).isoformat(),
                last_login=u.last_login.isoformat() if u.last_login else None,
                is_active=bool(u.is_active),
                suspended_at=u.suspended_at.isoformat() if u.suspended_at else None,
                suspended_reason=u.suspended_reason,
                signup_country=u.signup_country,
                suspicion_flags=[SuspicionFlagItem(**f) for f in get_user_suspicion_flags(u)],
            )
            for u in rows
        ]


@router.patch("/api/admin/users/{user_id}/role", response_model=UserProfile)
def update_user_role(
    user_id: str,
    request: UpdateRoleRequest,
    req: Request,
    _user: UserProfile = Depends(require_roles(UserRole.SUPER_ADMIN)),
):
    """
    Elevates or changes a user account role (USER -> GOVERNMENT -> SUPER_ADMIN).
    """
    from app.db.session import get_db_context

    rate_limiter.check("admin-role-patch", _user.id, limit=20)
    try:
        updated = auth_service.update_role_safely(user_id, request.role)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    if not updated:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    with get_db_context() as db:
        _record_admin_audit(
            db,
            actor_user_id=_user.id,
            action="ADMIN_ROLE_UPDATE",
            resource_type="user",
            resource_id=user_id,
            details={"new_role": request.role.value, "target_email": updated.email},
            ip_address=get_client_ip(req),
        )
    return updated


@router.post("/api/admin/users/{user_id}/suspend")
def suspend_user(
    user_id: str,
    req: Request,
    payload: Optional[SuspendUserRequest] = None,
    admin: UserProfile = Depends(require_roles(UserRole.SUPER_ADMIN)),
):
    """Suspend a user account, immediately revoke all active sessions, and write an audit log (K7)."""
    from app.db.models import DeviceSession, User
    from app.db.session import get_db_context

    rate_limiter.check("admin-suspend", admin.id, limit=30)
    if user_id == admin.id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Administrators cannot suspend their own account.",
        )

    now_utc = datetime.now(timezone.utc)
    reason = ((payload.reason if payload else None) or "Suspended by administrator").strip()[:255]
    with get_db_context() as db:
        target = db.query(User).filter(User.id == user_id).first()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
        if target.role == UserRole.SUPER_ADMIN.value and target.is_active:
            other_admins = (
                db.query(User)
                .filter(
                    User.role == UserRole.SUPER_ADMIN.value,
                    User.is_active.is_(True),
                    User.id != user_id,
                )
                .count()
            )
            if other_admins < 1:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Cannot suspend the last active administrator.",
                )

        target.is_active = False
        target.suspended_at = now_utc
        target.suspended_reason = reason
        revoked_count = (
            db.query(DeviceSession)
            .filter(DeviceSession.user_id == user_id, DeviceSession.revoked_at.is_(None))
            .update(
                {DeviceSession.revoked_at: now_utc, DeviceSession.refresh_token_hash: None},
                synchronize_session=False,
            )
        )
        _record_admin_audit(
            db,
            actor_user_id=admin.id,
            action="ADMIN_SUSPEND_USER",
            resource_type="user",
            resource_id=user_id,
            details={"reason": reason, "revoked_sessions": int(revoked_count), "target_email": target.email},
            ip_address=get_client_ip(req),
        )
    auth_service._users.pop(user_id, None)
    return {
        "user_id": user_id,
        "is_active": False,
        "suspended_at": now_utc.isoformat(),
        "suspended_reason": reason,
        "revoked_sessions": int(revoked_count),
    }


@router.post("/api/admin/users/{user_id}/unsuspend")
def unsuspend_user(
    user_id: str,
    req: Request,
    admin: UserProfile = Depends(require_roles(UserRole.SUPER_ADMIN)),
):
    """Restore a previously suspended user account and record an audit log entry (K7)."""
    from app.db.models import User
    from app.db.session import get_db_context

    rate_limiter.check("admin-unsuspend", admin.id, limit=30)
    with get_db_context() as db:
        target = db.query(User).filter(User.id == user_id).first()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
        target.is_active = True
        target.suspended_at = None
        target.suspended_reason = None
        _record_admin_audit(
            db,
            actor_user_id=admin.id,
            action="ADMIN_UNSUSPEND_USER",
            resource_type="user",
            resource_id=user_id,
            details={"target_email": target.email},
            ip_address=get_client_ip(req),
        )
    auth_service._users.pop(user_id, None)
    return {"user_id": user_id, "is_active": True, "suspended_at": None, "suspended_reason": None}


@router.post("/api/admin/users/{user_id}/force-logout")
def force_logout_user(
    user_id: str,
    req: Request,
    admin: UserProfile = Depends(require_roles(UserRole.SUPER_ADMIN)),
):
    """Revoke all active sessions for a specific user and record an audit log entry (K7)."""
    from app.db.models import DeviceSession, User
    from app.db.session import get_db_context

    rate_limiter.check("admin-force-logout", admin.id, limit=30)
    now_utc = datetime.now(timezone.utc)
    with get_db_context() as db:
        target = db.query(User).filter(User.id == user_id).first()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
        revoked_count = (
            db.query(DeviceSession)
            .filter(DeviceSession.user_id == user_id, DeviceSession.revoked_at.is_(None))
            .update(
                {DeviceSession.revoked_at: now_utc, DeviceSession.refresh_token_hash: None},
                synchronize_session=False,
            )
        )
        _record_admin_audit(
            db,
            actor_user_id=admin.id,
            action="ADMIN_FORCE_LOGOUT",
            resource_type="user",
            resource_id=user_id,
            details={"revoked_sessions": int(revoked_count), "target_email": target.email},
            ip_address=get_client_ip(req),
        )
    return {"user_id": user_id, "revoked_sessions": int(revoked_count)}


@router.get("/api/admin/users/{user_id}/activity")
def get_user_activity(
    user_id: str,
    req: Request,
    admin: UserProfile = Depends(require_roles(UserRole.SUPER_ADMIN)),
):
    """Per-user activity view (logins, chat flags, SOS, feedback, location shares) for Admin Portal (K7)."""
    from app.db.models import (
        ChatMisuseLog,
        DeviceSession,
        LiveLocationTrack,
        SOSRequest,
        User,
        UserFeedback,
    )
    from app.db.session import get_db_context
    from app.services.auth.suspicion import get_user_suspicion_flags

    rate_limiter.check("admin-user-activity", admin.id, limit=60)
    now_utc = datetime.now(timezone.utc)
    with get_db_context() as db:
        target = db.query(User).filter(User.id == user_id).first()
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

        sessions = (
            db.query(DeviceSession)
            .filter(DeviceSession.user_id == user_id)
            .order_by(DeviceSession.created_at.desc())
            .limit(25)
            .all()
        )
        chat_flags = (
            db.query(ChatMisuseLog)
            .filter(ChatMisuseLog.user_id == user_id)
            .order_by(ChatMisuseLog.created_at.desc())
            .limit(25)
            .all()
        )
        sos_rows = (
            db.query(SOSRequest)
            .filter(SOSRequest.user_id == user_id)
            .order_by(SOSRequest.created_at.desc())
            .limit(25)
            .all()
        )
        feedback_rows = (
            db.query(UserFeedback)
            .filter(UserFeedback.user_id == user_id)
            .order_by(UserFeedback.created_at.desc())
            .limit(25)
            .all()
        )
        location_rows = (
            db.query(LiveLocationTrack)
            .filter(LiveLocationTrack.user_id == user_id)
            .order_by(LiveLocationTrack.recorded_at.desc())
            .limit(25)
            .all()
        )

        _record_admin_audit(
            db,
            actor_user_id=admin.id,
            action="ADMIN_VIEW_USER_ACTIVITY",
            resource_type="user",
            resource_id=user_id,
            details={"target_email": target.email},
            ip_address=get_client_ip(req),
        )

        return {
            "user": {
                "id": target.id,
                "name": target.name,
                "email": target.email,
                "mobile_number": target.mobile_number,
                "role": target.role,
                "is_active": bool(target.is_active),
                "suspended_at": target.suspended_at.isoformat() if target.suspended_at else None,
                "suspended_reason": target.suspended_reason,
                "signup_country": target.signup_country,
                "suspicion_flags": get_user_suspicion_flags(target),
            },
            "logins": [
                {
                    "id": s.id,
                    "device_name": s.device_name or "Web Browser",
                    "browser_name": s.browser_name,
                    "os_name": s.os_name,
                    "approx_location": s.approx_location,
                    "ip_address": s.ip_address,
                    "created_at": s.created_at.isoformat() if s.created_at else None,
                    "last_seen_at": s.last_seen_at.isoformat() if s.last_seen_at else None,
                    "revoked_at": s.revoked_at.isoformat() if s.revoked_at else None,
                    "active": bool(
                        s.revoked_at is None
                        and s.expires_at
                        and (s.expires_at.replace(tzinfo=timezone.utc) if s.expires_at.tzinfo is None else s.expires_at) > now_utc
                    ),
                }
                for s in sessions
            ],
            "chat_flags": [
                {
                    "id": c.id,
                    "reason": c.reason,
                    "excerpt": c.excerpt,
                    "warning_email_sent": bool(c.warning_email_sent),
                    "created_at": c.created_at.isoformat() if c.created_at else None,
                }
                for c in chat_flags
            ],
            "sos": [
                {
                    "id": r.id,
                    "status": r.status,
                    "emergency_nature": r.emergency_nature,
                    "vessel_name": r.vessel_name,
                    "latitude": r.latitude,
                    "longitude": r.longitude,
                    "assigned_mrcc": r.assigned_mrcc,
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                    "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
                }
                for r in sos_rows
            ],
            "feedback": [
                {
                    "id": f.id,
                    "rating": f.rating,
                    "message": f.message,
                    "contact": f.contact,
                    "page_path": f.page_path,
                    "created_at": f.created_at.isoformat() if f.created_at else None,
                }
                for f in feedback_rows
            ],
            "location_shares": [
                {
                    "id": l.id,
                    "session_id": l.session_id,
                    "latitude": l.latitude,
                    "longitude": l.longitude,
                    "accuracy_m": l.accuracy_m,
                    "is_active": bool(l.is_active),
                    "recorded_at": l.recorded_at.isoformat() if l.recorded_at else None,
                    "expires_at": l.expires_at.isoformat() if l.expires_at else None,
                    "stopped_at": l.stopped_at.isoformat() if l.stopped_at else None,
                }
                for l in location_rows
            ],
        }


@router.get("/api/admin/audit-logs")
def list_admin_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    _admin: UserProfile = Depends(require_roles(UserRole.SUPER_ADMIN)),
):
    """Paginated audit trail of every administrative action (K7)."""
    from app.db.models import AuditLog, User
    from app.db.session import get_db_context

    rate_limiter.check("admin-audit-logs", _admin.id, limit=60)
    with get_db_context() as db:
        rows = (
            db.query(AuditLog, User)
            .outerjoin(User, User.id == AuditLog.user_id)
            .order_by(AuditLog.created_at.desc())
            .limit(limit)
            .all()
        )
        items = []
        for log, actor in rows:
            try:
                details = json.loads(log.details_json) if log.details_json else {}
            except (ValueError, TypeError):
                details = {}
            items.append(
                {
                    "id": log.id,
                    "actor_user_id": log.user_id,
                    "actor_name": actor.name if actor else "System",
                    "actor_email": actor.email if actor else None,
                    "action": log.action,
                    "resource_type": log.resource_type,
                    "resource_id": log.resource_id,
                    "details": details,
                    "ip_address": log.ip_address,
                    "created_at": log.created_at.isoformat() if log.created_at else None,
                }
            )
        return items


@router.get("/api/admin/failed-logins")
def get_admin_failed_logins(
    hours: int = Query(24, ge=1, le=720),
    limit: int = Query(50, ge=1, le=200),
    _user: UserProfile = Depends(require_roles(UserRole.SUPER_ADMIN)),
):
    """Failed-login count and recent failure telemetry for the Admin Portal (never passwords) (I3)."""
    from app.db.session import get_db_context
    from app.services.auth.failed_logins import get_failed_login_summary

    rate_limiter.check("admin-failed-logins", _user.id, limit=60)
    with get_db_context() as db:
        return get_failed_login_summary(db, window_hours=hours, recent_limit=limit)


@router.get("/api/admin/chat-misuse")
def list_flagged_chat_misuse(
    limit: int = Query(50, ge=1, le=200),
    _user: UserProfile = Depends(require_roles(UserRole.SUPER_ADMIN)),
):
    """Admin review queue for flagged chat misuse messages (H4 — never bans silently)."""
    from app.db.models import ChatMisuseLog, User
    from app.db.session import get_db_context

    rate_limiter.check("admin-misuse-list", _user.id, limit=60)
    with get_db_context() as db:
        rows = (
            db.query(ChatMisuseLog, User)
            .join(User, User.id == ChatMisuseLog.user_id)
            .order_by(ChatMisuseLog.created_at.desc())
            .limit(limit)
            .all()
        )
        return [
            {
                "id": log.id,
                "user_id": log.user_id,
                "user_name": u.name,
                "user_email": u.email,
                "conversation_id": log.conversation_id,
                "reason": log.reason,
                "excerpt": log.excerpt,
                "warning_email_sent": bool(log.warning_email_sent),
                "created_at": log.created_at.isoformat() if log.created_at else None,
            }
            for log, u in rows
        ]


@router.get("/api/marine/historical-comparison", response_model=HistoricalMarineComparison)
def get_historical_marine_comparison(
    lat: float = Query(18.9220, ge=-90, le=90, allow_inf_nan=False, description="Latitude"),
    lon: float = Query(72.8347, ge=-180, le=180, allow_inf_nan=False, description="Longitude"),
    period_hours: int = Query(24, ge=1, le=720, description="Comparison window in hours (1 to 720)"),
):
    """
    Returns Before-vs-After oceanographic comparison metrics and trend diagnosis.
    """
    return admin_service.get_historical_comparison(lat=lat, lon=lon, period_hours=period_hours)
