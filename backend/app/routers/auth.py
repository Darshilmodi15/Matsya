"""
Authentication and User Profile Router for Matsya (powered by ORCA).
"""
from typing import Optional
import hashlib
from fastapi import APIRouter, BackgroundTasks, Cookie, Depends, Header, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, ConfigDict
import os
import logging

logger = logging.getLogger(__name__)

from app.models.user_models import (
    AuthResponse,
    ForgotPasswordRequest,
    LoginRequest,
    RegisterRequest,
    RegisterResponse,
    ResendVerificationRequest,
    ResetPasswordRequest,
    UpdateProfileRequest,
    UserProfile,
    UserRole,
    VerifyEmailRequest,
)
from app.services.auth import auth_service, decode_token
from app.services.auth.auth_service import (
    EmailVerificationRequiredError,
    OTP_EXPIRY_SECONDS,
    OTP_RESEND_COOLDOWN_SECONDS,
    OtpAttemptsExceededError,
    OtpCooldownError,
    REFRESH_COOKIE_NAME,
    REFRESH_TOKEN_EXPIRE_SECONDS,
    create_token,
    hash_refresh_token,
    is_session_idle_expired,
    issue_refresh_token_for_session,
    session_is_active,
)
from app.services.rate_limit import get_client_ip, rate_limiter
from app.services.turnstile import verify_turnstile_token

router = APIRouter(prefix="/api/auth", tags=["Authentication & User Management"])


class GoogleLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    google_token: str = Field(..., min_length=20, max_length=16384, description="OAuth ID token from Google")
    preferred_language: Optional[str] = Field(default="en", max_length=10, description="Default language preference")


def _extract_bearer_token(authorization: Optional[str]) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer authorization header.",
        )
    token = authorization.removeprefix("Bearer ").strip()
    if not token or any(ch.isspace() for ch in token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer authorization header.",
        )
    return token


def get_current_user_from_header(authorization: Optional[str] = Header(None)) -> UserProfile:
    """Helper dependency extracting user profile from Bearer JWT header."""
    token = _extract_bearer_token(authorization)
    payload = decode_token(token)
    if not payload or "sub" not in payload or not session_is_active(payload):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
        )
    user = auth_service.get_user_by_id(payload["sub"])
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User associated with token no longer exists.",
        )
    if user.email and not user.email_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "EMAIL_VERIFICATION_REQUIRED",
                "email": user.email,
                "message": "Please verify your email address before accessing your account.",
            },
        )
    return user


def get_optional_current_user(authorization: Optional[str] = Header(None)) -> Optional[UserProfile]:
    """Return the authenticated user when a bearer token is supplied."""
    if not authorization:
        return None
    return get_current_user_from_header(authorization)


def require_user_in_production(authorization: Optional[str] = Header(None)) -> Optional[UserProfile]:
    """Require Bearer authentication in production while allowing unauthenticated local dev/tests."""
    env = (os.getenv("APP_ENV") or os.getenv("ENVIRONMENT", "development")).strip().lower()
    if env in {"production", "prod"}:
        return get_current_user_from_header(authorization)
    return get_optional_current_user(authorization)


def require_roles(*allowed_roles: UserRole):
    """FastAPI dependency enforcing server-side RBAC from the verified JWT user."""
    def dependency(user: UserProfile = Depends(get_current_user_from_header)) -> UserProfile:
        if user.role not in allowed_roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions.")
        return user
    return dependency


def _email_rate_key(email: str) -> str:
    return hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()


def _refresh_cookie_secure() -> bool:
    raw = os.getenv("COOKIE_SECURE", "true").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def _set_refresh_cookie(response: Response, raw_refresh_token: str) -> None:
    """Attach refresh token strictly in an HttpOnly, Secure, SameSite=Lax cookie (K5)."""
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=raw_refresh_token,
        max_age=REFRESH_TOKEN_EXPIRE_SECONDS,
        httponly=True,
        secure=_refresh_cookie_secure(),
        samesite="lax",
        path="/api/auth",
    )


def _clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        httponly=True,
        secure=_refresh_cookie_secure(),
        samesite="lax",
        path="/api/auth",
    )


def _attach_session_refresh_cookie(response: Response, access_token: str) -> None:
    payload = decode_token(access_token) or {}
    session_id = payload.get("jti")
    if session_id:
        raw_refresh = issue_refresh_token_for_session(session_id)
        _set_refresh_cookie(response, raw_refresh)


@router.post("/register", response_model=RegisterResponse, status_code=status.HTTP_202_ACCEPTED)
def register_user(request: RegisterRequest, req: Request, background_tasks: BackgroundTasks):
    """
    Registers a new user in an unverified state and sends a 6-digit email verification OTP in the background.
    The account becomes active and receives a session token only after OTP verification.
    """
    client_ip = get_client_ip(req)
    rate_limiter.check_backoff("auth_register_ip_backoff", client_ip)
    rate_limiter.check("auth_register", client_ip, limit=20, window_seconds=300)
    rate_limiter.check("auth_register_email", _email_rate_key(request.email), limit=5, window_seconds=900)
    ts_result = verify_turnstile_token(
        request.turnstile_token,
        remote_ip=client_ip,
        expected_action="signup",
    )
    if not ts_result.ok:
        rate_limiter.record_backoff_failure("auth_register_ip_backoff", client_ip, free_attempts=3)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "TURNSTILE_VERIFICATION_FAILED", "message": ts_result.reason},
        )
    try:
        profile = auth_service.register(
            request,
            user_agent=req.headers.get("user-agent", "")[:512],
            ip_address=client_ip,
            background_tasks=background_tasks,
        )
        from app.db.session import get_db_context
        from app.services.auth.suspicion import (
            evaluate_and_record_signup_suspicion,
            extract_ip_country,
        )
        from app.services.notifications.admin_alerts import enqueue_admin_new_signup

        with get_db_context() as db:
            evaluate_and_record_signup_suspicion(
                db,
                user_id=profile.id,
                name=profile.name,
                email=profile.email,
                mobile_number=profile.mobile_number,
                ip_address=client_ip,
                ip_country=extract_ip_country(req.headers),
            )
            enqueue_admin_new_signup(
                db,
                user_id=profile.id,
                name=profile.name,
                email=profile.email,
                mobile_number=profile.mobile_number,
                language=profile.preferred_language,
                method="email_otp",
                background_tasks=background_tasks,
                commit=False,
            )
        return RegisterResponse(
            verification_required=True,
            email=profile.email or request.email,
            resend_cooldown_seconds=OTP_RESEND_COOLDOWN_SECONDS,
            expires_in_seconds=OTP_EXPIRY_SECONDS,
            message="We sent a 6-digit verification code to your email. Enter it within 10 minutes to activate your account.",
            user=profile,
        )
    except ValueError as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(err))


@router.post("/verify-email", response_model=AuthResponse)
def verify_email(
    request: VerifyEmailRequest,
    req: Request,
    response: Response,
    background_tasks: BackgroundTasks,
):
    """
    Verifies the 6-digit email OTP, activates the account, and returns a Bearer JWT session.
    """
    from app.services.notifications.user_emails import extract_approx_location

    client_ip = get_client_ip(req)
    rate_limiter.check("auth_verify_email_ip", client_ip, limit=20, window_seconds=300)
    rate_limiter.check("auth_verify_email_addr", _email_rate_key(request.email), limit=10, window_seconds=300)
    try:
        profile, token = auth_service.verify_email_otp(
            email=request.email,
            code=request.code,
            user_agent=req.headers.get("user-agent", "")[:512],
            ip_address=client_ip,
            approx_location=extract_approx_location(req.headers),
            background_tasks=background_tasks,
        )
        _attach_session_refresh_cookie(response, token)
        return AuthResponse(access_token=token, user=profile)
    except OtpAttemptsExceededError as err:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={"code": "OTP_MAX_ATTEMPTS", "message": err.message},
        )
    except ValueError as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(err))


@router.post("/resend-verification")
def resend_verification(request: ResendVerificationRequest, req: Request, background_tasks: BackgroundTasks):
    """
    Re-sends a fresh 6-digit verification OTP after the 60-second cooldown, rate-limited per IP and per email.
    """
    client_ip = get_client_ip(req)
    rate_limiter.check("auth_resend_otp_ip", client_ip, limit=10, window_seconds=900)
    rate_limiter.check("auth_resend_otp_addr", _email_rate_key(request.email), limit=5, window_seconds=900)
    try:
        cooldown = auth_service.resend_verification_otp(
            email=request.email,
            background_tasks=background_tasks,
        )
        return {
            "status": "ok",
            "resend_cooldown_seconds": cooldown,
            "message": "If an unverified account exists for this email, a new 6-digit verification code has been sent.",
        }
    except OtpCooldownError as err:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "OTP_COOLDOWN",
                "retry_after_seconds": err.retry_after_seconds,
                "message": err.message,
            },
            headers={"Retry-After": str(err.retry_after_seconds)},
        )


@router.post("/login", response_model=AuthResponse)
def login_user(
    request: LoginRequest,
    req: Request,
    response: Response,
    background_tasks: BackgroundTasks,
):
    """
    Authenticates user via email/mobile number and password.
    Unverified email accounts are required to verify via OTP before receiving a session token.
    """
    from app.services.auth.failed_logins import record_failed_login
    from app.services.notifications.user_emails import extract_approx_location

    client_ip = get_client_ip(req)
    user_agent = req.headers.get("user-agent", "")[:512]
    ident_key = _email_rate_key(request.email_or_phone)
    ip_acct_key = f"{client_ip}:{ident_key}"
    try:
        # K3: Per-IP + per-(IP, account) progressive back-off.
        # Intentionally NEVER hard-locks an account globally across IPs so an attacker
        # hammering someone's email cannot lock the real user out from their own IP.
        rate_limiter.check_backoff("auth_login_ip_backoff", client_ip)
        rate_limiter.check_backoff("auth_login_ip_acct_backoff", ip_acct_key)
        rate_limiter.check("auth_login", client_ip, limit=20, window_seconds=300)
    except HTTPException:
        record_failed_login(
            endpoint="login",
            reason_code="RATE_LIMITED",
            identifier=request.email_or_phone,
            ip_address=client_ip,
            user_agent=user_agent,
            background_tasks=background_tasks,
        )
        raise

    ts_result = verify_turnstile_token(
        request.turnstile_token,
        remote_ip=client_ip,
        expected_action="login",
    )
    if not ts_result.ok:
        rate_limiter.record_backoff_failure("auth_login_ip_backoff", client_ip, free_attempts=5)
        record_failed_login(
            endpoint="login",
            reason_code="TURNSTILE_FAILED",
            identifier=request.email_or_phone,
            ip_address=client_ip,
            user_agent=user_agent,
            background_tasks=background_tasks,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "TURNSTILE_VERIFICATION_FAILED", "message": ts_result.reason},
        )
    try:
        profile, token = auth_service.login(
            request.email_or_phone,
            request.password,
            user_agent=user_agent,
            ip_address=client_ip,
            background_tasks=background_tasks,
            approx_location=extract_approx_location(req.headers),
        )
        rate_limiter.reset_backoff("auth_login_ip_acct_backoff", ip_acct_key)
        from app.db.models import DeviceSession
        from app.db.session import get_db_context
        from app.services.health_monitor import is_synthetic_monitor_email
        from app.services.notifications.admin_alerts import (
            enqueue_admin_portal_login,
            enqueue_admin_user_login,
        )

        if not is_synthetic_monitor_email(profile.email):
            approx_loc = extract_approx_location(req.headers)
            tok_payload = decode_token(token) or {}
            sess_id = tok_payload.get("jti")
            with get_db_context() as db:
                sess_count = db.query(DeviceSession).filter(DeviceSession.user_id == profile.id).count()
                if profile.role in (UserRole.GOVERNMENT, UserRole.SUPER_ADMIN):
                    enqueue_admin_portal_login(
                        db,
                        user_id=profile.id,
                        name=profile.name,
                        email=profile.email,
                        role=profile.role.value,
                        user_agent=req.headers.get("user-agent", "")[:512],
                        approx_location=approx_loc,
                        ip_address=client_ip,
                        session_id=sess_id,
                        background_tasks=background_tasks,
                        commit=False,
                    )
                else:
                    enqueue_admin_user_login(
                        db,
                        user_id=profile.id,
                        name=profile.name,
                        email=profile.email,
                        user_agent=req.headers.get("user-agent", "")[:512],
                        approx_location=approx_loc,
                        is_first_login=(sess_count <= 1),
                        session_id=sess_id,
                        background_tasks=background_tasks,
                        commit=False,
                    )
        _attach_session_refresh_cookie(response, token)
        return AuthResponse(access_token=token, user=profile)
    except EmailVerificationRequiredError as err:
        record_failed_login(
            endpoint="login",
            reason_code="EMAIL_VERIFICATION_REQUIRED",
            identifier=request.email_or_phone,
            ip_address=client_ip,
            user_agent=user_agent,
            background_tasks=background_tasks,
        )
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={
                "detail": {
                    "code": "EMAIL_VERIFICATION_REQUIRED",
                    "email": err.email,
                    "resend_cooldown_seconds": err.resend_cooldown_seconds,
                    "message": err.message,
                }
            },
            background=background_tasks,
        )
    except HTTPException as exc:
        record_failed_login(
            endpoint="login",
            reason_code="STORAGE_UNAVAILABLE" if exc.status_code == 503 else f"HTTP_{exc.status_code}",
            identifier=request.email_or_phone,
            ip_address=client_ip,
            user_agent=user_agent,
            background_tasks=background_tasks,
        )
        raise
    except ValueError as err:
        reason = "ACCOUNT_DEACTIVATED" if "deactivated" in str(err).lower() else "INVALID_CREDENTIALS"
        record_failed_login(
            endpoint="login",
            reason_code=reason,
            identifier=request.email_or_phone,
            ip_address=client_ip,
            user_agent=user_agent,
            background_tasks=background_tasks,
        )
        # Progressive back-off scoped to attacking IP and (IP, account) pair
        rate_limiter.record_backoff_failure("auth_login_ip_acct_backoff", ip_acct_key, free_attempts=4)
        rate_limiter.record_backoff_failure("auth_login_ip_backoff", client_ip, free_attempts=5)
        # Soft per-account telemetry counter (never hard-locks real users on other IPs)
        rate_limiter.record_backoff_failure("auth_login_account_pressure", ident_key, free_attempts=999999)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(err))


@router.post("/portal-login", response_model=AuthResponse)
def portal_login(
    request: LoginRequest,
    req: Request,
    response: Response,
    background_tasks: BackgroundTasks,
):
    """
    Strictly rate-limited login endpoint for Matsya Admin (/admin) and Officer (/officer) portals.
    Rejects non-privileged USER accounts with 403.
    """
    from app.services.auth.failed_logins import record_failed_login
    from app.services.notifications.user_emails import extract_approx_location

    client_ip = get_client_ip(req)
    user_agent = req.headers.get("user-agent", "")[:512]
    ident_key = _email_rate_key(request.email_or_phone)
    ip_acct_key = f"{client_ip}:{ident_key}"
    try:
        rate_limiter.check_backoff("auth_portal_ip_backoff", client_ip)
        rate_limiter.check_backoff("auth_portal_ip_acct_backoff", ip_acct_key)
        rate_limiter.check("auth_portal_login_ip", client_ip, limit=5, window_seconds=900)
    except HTTPException:
        record_failed_login(
            endpoint="portal_login",
            reason_code="RATE_LIMITED",
            identifier=request.email_or_phone,
            ip_address=client_ip,
            user_agent=user_agent,
            background_tasks=background_tasks,
        )
        raise
    ts_result = verify_turnstile_token(
        request.turnstile_token,
        remote_ip=client_ip,
        expected_action="login",
    )
    if not ts_result.ok:
        rate_limiter.record_backoff_failure("auth_portal_ip_backoff", client_ip, free_attempts=2)
        record_failed_login(
            endpoint="portal_login",
            reason_code="TURNSTILE_FAILED",
            identifier=request.email_or_phone,
            ip_address=client_ip,
            user_agent=user_agent,
            background_tasks=background_tasks,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "TURNSTILE_VERIFICATION_FAILED", "message": ts_result.reason},
        )
    try:
        profile, token = auth_service.login(
            request.email_or_phone,
            request.password,
            user_agent=user_agent,
            ip_address=client_ip,
            background_tasks=background_tasks,
            approx_location=extract_approx_location(req.headers),
        )
        rate_limiter.reset_backoff("auth_portal_ip_acct_backoff", ip_acct_key)
    except EmailVerificationRequiredError as err:
        record_failed_login(
            endpoint="portal_login",
            reason_code="EMAIL_VERIFICATION_REQUIRED",
            identifier=request.email_or_phone,
            ip_address=client_ip,
            user_agent=user_agent,
            background_tasks=background_tasks,
        )
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={
                "detail": {
                    "code": "EMAIL_VERIFICATION_REQUIRED",
                    "email": err.email,
                    "resend_cooldown_seconds": err.resend_cooldown_seconds,
                    "message": err.message,
                }
            },
            background=background_tasks,
        )
    except HTTPException as exc:
        record_failed_login(
            endpoint="portal_login",
            reason_code="STORAGE_UNAVAILABLE" if exc.status_code == 503 else f"HTTP_{exc.status_code}",
            identifier=request.email_or_phone,
            ip_address=client_ip,
            user_agent=user_agent,
            background_tasks=background_tasks,
        )
        raise
    except ValueError as err:
        reason = "ACCOUNT_DEACTIVATED" if "deactivated" in str(err).lower() else "INVALID_CREDENTIALS"
        record_failed_login(
            endpoint="portal_login",
            reason_code=reason,
            identifier=request.email_or_phone,
            ip_address=client_ip,
            user_agent=user_agent,
            background_tasks=background_tasks,
        )
        rate_limiter.record_backoff_failure("auth_portal_ip_acct_backoff", ip_acct_key, free_attempts=4)
        rate_limiter.record_backoff_failure("auth_portal_ip_backoff", client_ip, free_attempts=4)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(err))

    if profile.role not in (UserRole.GOVERNMENT, UserRole.SUPER_ADMIN):
        # Revoke the just-created session immediately so ordinary users never get a portal token
        payload = decode_token(token)
        if payload and payload.get("jti"):
            revoke_sessions(profile.id, payload["jti"])
        record_failed_login(
            endpoint="portal_login",
            reason_code="PORTAL_ROLE_FORBIDDEN",
            identifier=request.email_or_phone,
            ip_address=client_ip,
            user_agent=user_agent,
            background_tasks=background_tasks,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Portal access requires an officer or administrator account.",
        )
    from app.db.session import get_db_context
    from app.services.notifications.admin_alerts import enqueue_admin_portal_login

    tok_payload = decode_token(token) or {}
    with get_db_context() as db:
        enqueue_admin_portal_login(
            db,
            user_id=profile.id,
            name=profile.name,
            email=profile.email,
            role=profile.role.value,
            user_agent=req.headers.get("user-agent", "")[:512],
            approx_location=extract_approx_location(req.headers),
            ip_address=client_ip,
            session_id=tok_payload.get("jti"),
            background_tasks=background_tasks,
            commit=False,
        )
    _attach_session_refresh_cookie(response, token)
    return AuthResponse(access_token=token, user=profile)


@router.post("/google", response_model=AuthResponse)
def login_with_google(
    request: GoogleLoginRequest,
    req: Request,
    response: Response,
    background_tasks: BackgroundTasks,
):
    """Verify a Google ID token before creating an ordinary Matsya session."""
    from app.services.auth.failed_logins import record_failed_login
    from app.services.notifications.user_emails import extract_approx_location

    client_ip = get_client_ip(req)
    user_agent = req.headers.get("user-agent", "")[:512]
    rate_limiter.check("auth_google", client_ip, limit=30, window_seconds=60)
    google_client_id = os.getenv("GOOGLE_CLIENT_ID", "").strip()
    if not google_client_id:
        record_failed_login(
            endpoint="google",
            reason_code="GOOGLE_UNCONFIGURED",
            ip_address=client_ip,
            user_agent=user_agent,
            background_tasks=background_tasks,
        )
        raise HTTPException(
            status_code=503,
            detail="Google sign-in is not configured on the backend (GOOGLE_CLIENT_ID).",
        )
    from google.oauth2 import id_token
    from google.auth.transport import requests as google_requests
    from google.auth.exceptions import GoogleAuthError, TransportError
    import requests
    try:
        id_info = id_token.verify_oauth2_token(
            request.google_token, google_requests.Request(), google_client_id,
        )
    except (TransportError, requests.exceptions.RequestException) as exc:
        logger.warning("Google verification unavailable: %s", type(exc).__name__)
        record_failed_login(
            endpoint="google",
            reason_code="GOOGLE_PROVIDER_UNAVAILABLE",
            ip_address=client_ip,
            user_agent=user_agent,
            background_tasks=background_tasks,
        )
        raise HTTPException(status_code=503, detail="Google verification is temporarily unavailable. Try again.") from exc
    except (GoogleAuthError, ValueError, TypeError, KeyError) as exc:
        record_failed_login(
            endpoint="google",
            reason_code="GOOGLE_TOKEN_INVALID",
            ip_address=client_ip,
            user_agent=user_agent,
            background_tasks=background_tasks,
        )
        raise HTTPException(status_code=401, detail="Invalid or expired Google ID token.") from exc
    email = id_info.get("email")
    subject = id_info.get("sub")
    if (id_info.get("email_verified") is not True or not isinstance(email, str)
            or "@" not in email or len(email) > 255
            or not isinstance(subject, str) or not subject or len(subject) > 255):
        record_failed_login(
            endpoint="google",
            reason_code="GOOGLE_EMAIL_UNVERIFIED",
            identifier=email if isinstance(email, str) else None,
            ip_address=client_ip,
            user_agent=user_agent,
            background_tasks=background_tasks,
        )
        raise HTTPException(status_code=401, detail="Google sign-in requires a verified email and account identity.")
    # Only Gmail and verified Workspace claims establish current ownership of
    # an email for linking. Other existing accounts require password sign-in.
    authoritative_email = email.lower().endswith("@gmail.com") or bool(id_info.get("hd"))
    from app.core.input_validation import sanitize_oauth_display_name

    raw_oauth_name = id_info.get("name") or id_info.get("given_name") or email.split("@")[0]
    name = sanitize_oauth_display_name(str(raw_oauth_name) if raw_oauth_name else None)
    approx_loc = extract_approx_location(req.headers)
    profile, token = auth_service.login_or_register_google(
        subject=subject, email=email, name=name,
        authoritative_email=authoritative_email,
        preferred_language=request.preferred_language or "en",
        user_agent=req.headers.get("user-agent", "")[:512],
        ip_address=client_ip,
        approx_location=approx_loc,
        background_tasks=background_tasks,
    )
    from app.db.models import DeviceSession
    from app.db.session import get_db_context
    from app.services.notifications.admin_alerts import (
        enqueue_admin_new_signup,
        enqueue_admin_portal_login,
        enqueue_admin_user_login,
    )

    tok_payload = decode_token(token) or {}
    sess_id = tok_payload.get("jti")
    with get_db_context() as db:
        sess_count = db.query(DeviceSession).filter(DeviceSession.user_id == profile.id).count()
        if sess_count <= 1:
            from app.services.auth.suspicion import (
                evaluate_and_record_signup_suspicion,
                extract_ip_country,
            )

            evaluate_and_record_signup_suspicion(
                db,
                user_id=profile.id,
                name=profile.name,
                email=profile.email,
                mobile_number=profile.mobile_number,
                ip_address=client_ip,
                ip_country=extract_ip_country(req.headers),
            )
            enqueue_admin_new_signup(
                db,
                user_id=profile.id,
                name=profile.name,
                email=profile.email,
                language=profile.preferred_language,
                method="google",
                background_tasks=background_tasks,
                commit=False,
            )
        if profile.role in (UserRole.GOVERNMENT, UserRole.SUPER_ADMIN):
            enqueue_admin_portal_login(
                db,
                user_id=profile.id,
                name=profile.name,
                email=profile.email,
                role=profile.role.value,
                user_agent=req.headers.get("user-agent", "")[:512],
                approx_location=approx_loc,
                ip_address=client_ip,
                session_id=sess_id,
                background_tasks=background_tasks,
                commit=False,
            )
        else:
            enqueue_admin_user_login(
                db,
                user_id=profile.id,
                name=profile.name,
                email=profile.email,
                user_agent=req.headers.get("user-agent", "")[:512],
                approx_location=approx_loc,
                is_first_login=(sess_count <= 1),
                session_id=sess_id,
                background_tasks=background_tasks,
                commit=False,
            )
    _attach_session_refresh_cookie(response, token)
    return AuthResponse(access_token=token, user=profile)


@router.post("/refresh", response_model=AuthResponse)
def refresh_session_token(
    req: Request,
    response: Response,
    matsya_refresh_token: Optional[str] = Cookie(default=None, alias=REFRESH_COOKIE_NAME),
):
    """Rotate a single-use HttpOnly refresh cookie into a fresh access JWT + rotated refresh cookie (K5)."""
    from datetime import datetime, timezone
    from app.db.models import DeviceSession
    from app.db.session import get_db_context
    from app.services.notifications.user_emails import extract_approx_location

    client_ip = get_client_ip(req)
    rate_limiter.check("auth_refresh", client_ip, limit=30, window_seconds=300)
    raw_token = (matsya_refresh_token or "").strip()
    if not raw_token:
        _clear_refresh_cookie(response)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing refresh token cookie.",
        )

    digest = hash_refresh_token(raw_token)
    now_utc = datetime.now(timezone.utc)
    with get_db_context() as db:
        session = (
            db.query(DeviceSession)
            .filter(DeviceSession.refresh_token_hash == digest)
            .first()
        )
        if not session:
            _clear_refresh_cookie(response)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or already rotated refresh token.",
            )
        if session.revoked_at is not None:
            _clear_refresh_cookie(response)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has been revoked.",
            )
        ref_exp = session.refresh_expires_at
        if ref_exp is not None:
            if ref_exp.tzinfo is None:
                ref_exp = ref_exp.replace(tzinfo=timezone.utc)
            if ref_exp <= now_utc:
                session.revoked_at = now_utc
                session.refresh_token_hash = None
                _clear_refresh_cookie(response)
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Refresh token expired. Please sign in again.",
                )
        if is_session_idle_expired(session, now_utc):
            session.revoked_at = now_utc
            session.refresh_token_hash = None
            _clear_refresh_cookie(response)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session expired due to inactivity. Please sign in again.",
            )

        user_id = session.user_id
        # Immediately invalidate old refresh token (single-use rotation)
        session.revoked_at = now_utc
        session.refresh_token_hash = None
        db.flush()

    profile = auth_service.get_user_by_id(user_id)
    if not profile:
        _clear_refresh_cookie(response)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or no longer exists.",
        )

    new_access_token = create_token(
        user_id=profile.id,
        role=profile.role.value,
        email_or_phone=profile.email or profile.mobile_number or "",
        user_agent=req.headers.get("user-agent", "")[:512],
        ip_address=client_ip,
        approx_location=extract_approx_location(req.headers),
    )
    _attach_session_refresh_cookie(response, new_access_token)
    return AuthResponse(access_token=new_access_token, user=profile)


# User profile routes mounted at /api/user
user_router = APIRouter(prefix="/api/user", tags=["User Profile"])


@user_router.get("/profile", response_model=UserProfile)
def get_user_profile(authorization: Optional[str] = Header(None)):
    """
    Retrieves the authenticated user's profile.
    """
    return get_current_user_from_header(authorization)


@user_router.patch("/profile", response_model=UserProfile)
def update_user_profile(
    request: UpdateProfileRequest,
    authorization: Optional[str] = Header(None),
):
    """
    Updates language preference, notification permissions, vessel profile, or display name.
    """
    user = get_current_user_from_header(authorization)
    updated = auth_service.update_profile(
        user_id=user.id,
        name=request.name,
        preferred_language=request.preferred_language,
        location_permission_status=request.location_permission_status,
        location_sharing_enabled=request.location_sharing_enabled,
        vessel_class=request.vessel_class,
    )
    if not updated:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Profile update failed")
    return updated


@router.post("/forgot-password")
def forgot_password(request: ForgotPasswordRequest, req: Request, background_tasks: BackgroundTasks):
    """Initiates password reset using configured email (Resend/SMTP) or SMS transport."""
    client_ip = get_client_ip(req)
    rate_limiter.check("auth_forgot_password", client_ip, limit=5, window_seconds=300)
    normalized_ident = request.email_or_phone.strip().lower()
    if "@" in normalized_ident:
        recipient_key = hashlib.sha256(normalized_ident.encode("utf-8")).hexdigest()
        rate_limiter.check("auth_forgot_password_recipient", recipient_key, limit=3, window_seconds=900)
    auth_service.request_password_reset(request.email_or_phone, background_tasks=background_tasks)
    return {
        "status": "ok",
        "message": "If a matching account exists, password reset instructions have been sent.",
    }


@router.post("/reset-password")
def reset_password(request: ResetPasswordRequest, req: Request, background_tasks: BackgroundTasks):
    """Completes password reset with a valid single-use reset code and revokes prior sessions."""
    client_ip = get_client_ip(req)
    rate_limiter.check("auth_reset_password", client_ip, limit=10, window_seconds=300)
    try:
        auth_service.confirm_password_reset(
            request.token, request.new_password, background_tasks=background_tasks
        )
        return {"status": "ok", "message": "Password updated successfully. Please sign in again."}
    except ValueError as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(err))


@user_router.post("/export")
def export_user_data(
    background_tasks: BackgroundTasks,
    user: UserProfile = Depends(get_current_user_from_header),
):
    """Export the authenticated user's DPDP Act 2023 data bundle and enqueue a confirmation email."""
    from datetime import datetime, timezone
    from app.db.models import ChatHistory, SOSRequest, UserLocation
    from app.db.session import get_db_context
    from app.services.notifications.user_emails import enqueue_account_export_email

    rate_limiter.check("user_export", user.id, limit=5, window_seconds=3600)
    now_utc = datetime.now(timezone.utc)
    with get_db_context() as db:
        locs = (
            db.query(UserLocation)
            .filter(UserLocation.user_id == user.id)
            .order_by(UserLocation.created_at.desc())
            .limit(50)
            .all()
        )
        sos_rows = (
            db.query(SOSRequest)
            .filter(SOSRequest.user_id == user.id)
            .order_by(SOSRequest.created_at.desc())
            .limit(50)
            .all()
        )
        chat_count = db.query(ChatHistory).filter(ChatHistory.user_id == user.id).count()
        if user.email:
            enqueue_account_export_email(
                db,
                user_id=user.id,
                to_address=user.email,
                name=user.name,
                language=user.preferred_language,
                exported_at=now_utc,
                background_tasks=background_tasks,
                commit=False,
            )
        export_payload = {
            "exported_at": now_utc.isoformat(),
            "profile": {
                "id": user.id,
                "name": user.name,
                "email": user.email,
                "mobile_number": user.mobile_number,
                "preferred_language": user.preferred_language,
                "role": user.role.value,
            },
            "locations": [
                {"lat": r.latitude, "lon": r.longitude, "coastal_region": r.coastal_region}
                for r in locs
            ],
            "sos_records": [
                {"id": r.id, "lat": r.latitude, "lon": r.longitude, "status": r.status}
                for r in sos_rows
            ],
            "chat_message_count": chat_count,
        }
    return export_payload


@user_router.delete("/account")
def delete_user_account(
    response: Response,
    background_tasks: BackgroundTasks,
    user: UserProfile = Depends(get_current_user_from_header),
):
    """Deactivate the authenticated user's account, revoke sessions, and enqueue deletion confirmation email."""
    from datetime import datetime, timezone
    from app.db.models import DeviceSession, User
    from app.db.session import get_db_context
    from app.services.notifications.user_emails import enqueue_account_deleted_email

    now_utc = datetime.now(timezone.utc)
    with get_db_context() as db:
        db_user = db.query(User).filter(User.id == user.id).first()
        if not db_user:
            raise HTTPException(status_code=404, detail="Account not found.")
        db_user.is_active = False
        db.query(DeviceSession).filter(
            DeviceSession.user_id == user.id,
            DeviceSession.revoked_at.is_(None),
        ).update(
            {
                DeviceSession.revoked_at: now_utc,
                DeviceSession.refresh_token_hash: None,
            },
            synchronize_session=False,
        )
        if db_user.email:
            enqueue_account_deleted_email(
                db,
                user_id=db_user.id,
                to_address=db_user.email,
                name=db_user.name,
                language=db_user.preferred_language,
                deleted_at=now_utc,
                background_tasks=background_tasks,
                commit=False,
            )
    auth_service._users.pop(user.id, None)
    _clear_refresh_cookie(response)
    return {"deleted": True, "deactivated_at": now_utc.isoformat()}


@router.get("/sessions")
def list_sessions(user: UserProfile = Depends(get_current_user_from_header), authorization: str = Header(...)):
    from datetime import datetime, timezone
    from app.db.models import DeviceSession
    from app.db.session import get_db_context
    payload = decode_token(_extract_bearer_token(authorization))
    if not payload or not payload.get("jti"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired access token.")
    current = payload["jti"]
    now_utc = datetime.now(timezone.utc)
    with get_db_context() as db:
        rows = (
            db.query(DeviceSession)
            .filter(
                DeviceSession.user_id == user.id,
                DeviceSession.revoked_at.is_(None),
                DeviceSession.expires_at > now_utc,
            )
            .order_by(DeviceSession.last_seen_at.desc(), DeviceSession.created_at.desc())
            .all()
        )
        active = []
        for row in rows:
            if is_session_idle_expired(row, now_utc):
                row.revoked_at = now_utc
                row.refresh_token_hash = None
                continue
            active.append(
                {
                    "id": row.id,
                    "device_name": row.device_name or "Unknown Device",
                    "user_agent": row.user_agent,
                    "ip_address": row.ip_address,
                    "approx_location": row.approx_location,
                    "created_at": row.created_at,
                    "last_seen_at": row.last_seen_at,
                    "expires_at": row.expires_at,
                    "current": row.id == current,
                }
            )
        return active


def revoke_sessions(
    user_id: str,
    session_id: Optional[str] = None,
    *,
    client_ip: Optional[str] = None,
):
    from datetime import datetime, timezone
    import json
    from app.db.models import AuditLog, DeviceSession
    from app.db.session import get_db_context
    from app.services.auth.ip_retention import truncate_ip_address

    now_utc = datetime.now(timezone.utc)
    with get_db_context() as db:
        query = db.query(DeviceSession).filter(DeviceSession.user_id == user_id)
        if session_id is not None:
            query = query.filter(
                DeviceSession.id == session_id,
                DeviceSession.revoked_at.is_(None),
            )
        updated = query.update(
            {
                DeviceSession.revoked_at: now_utc,
                DeviceSession.refresh_token_hash: None,
            },
            synchronize_session=False,
        )
        if not updated:
            if session_id is not None:
                foreign = (
                    db.query(DeviceSession.user_id)
                    .filter(
                        DeviceSession.id == session_id,
                        DeviceSession.user_id != user_id,
                    )
                    .first()
                )
                if foreign is not None:
                    truncated_ip = truncate_ip_address(client_ip)
                    db.add(
                        AuditLog(
                            user_id=user_id,
                            action="CROSS_ACCOUNT_SESSION_REVOKE_ATTEMPT",
                            resource_type="device_session",
                            resource_id=session_id[:100],
                            details_json=json.dumps({"target_owned_by_other_user": True}),
                            ip_address=truncated_ip[:50] if truncated_ip else None,
                            created_at=now_utc,
                        )
                    )
                    db.commit()
                    logger.warning(
                        "Cross-account session revocation attempt blocked (actor=%s, session=%s)",
                        user_id,
                        session_id[:16],
                    )
            raise HTTPException(status_code=404, detail="Session not found.")
    return {"revoked": True}


@router.post("/logout")
def logout(
    response: Response,
    user: UserProfile = Depends(get_current_user_from_header),
    authorization: str = Header(...),
):
    payload = decode_token(_extract_bearer_token(authorization))
    if not payload or not payload.get("jti"):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired access token.")
    _clear_refresh_cookie(response)
    return revoke_sessions(user.id, payload["jti"])


@router.post("/logout-all")
def logout_everywhere(
    response: Response,
    user: UserProfile = Depends(get_current_user_from_header),
):
    """Revoke every active session for the authenticated user and clear the refresh cookie (K5)."""
    rate_limiter.check("auth_session_revoke", user.id, limit=30, window_seconds=60)
    _clear_refresh_cookie(response)
    return revoke_sessions(user.id)


@router.delete("/sessions")
def revoke_all_sessions(
    response: Response,
    user: UserProfile = Depends(get_current_user_from_header),
):
    rate_limiter.check("auth_session_revoke", user.id, limit=30, window_seconds=60)
    _clear_refresh_cookie(response)
    return revoke_sessions(user.id)


@router.delete("/sessions/{session_id}")
def revoke_session(
    session_id: str,
    req: Request,
    user: UserProfile = Depends(get_current_user_from_header),
):
    rate_limiter.check("auth_session_revoke", user.id, limit=30, window_seconds=60)
    return revoke_sessions(user.id, session_id, client_ip=get_client_ip(req))
