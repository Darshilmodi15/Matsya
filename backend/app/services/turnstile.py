"""Cloudflare Turnstile server-side verification for signup and login (K3).

Follows Cloudflare's canonical Siteverify contract:
- POST https://challenges.cloudflare.com/turnstile/v0/siteverify
- Validates `success === true`, `action` (when expected), and `hostname` allowlist.
- Includes `remoteip` and a per-verification UUID `idempotency_key`.
- Fails closed whenever Turnstile is configured (`TURNSTILE_SECRET` set) or explicitly
  required (`TURNSTILE_REQUIRED=true`).
- NEVER logs or prints `TURNSTILE_SECRET` or the raw verification token.
"""
from __future__ import annotations

from dataclasses import dataclass
import logging
import os
import uuid
from typing import Optional

import httpx

logger = logging.getLogger(__name__)

TURNSTILE_SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
DEFAULT_TURNSTILE_TIMEOUT = 8.0
DEFAULT_DEV_HOSTNAMES = ("localhost", "127.0.0.1")


@dataclass(frozen=True)
class TurnstileResult:
    ok: bool
    status: str  # "verified", "skipped_unconfigured", "missing_token", "rejected", "misconfigured", "unavailable"
    reason: str = ""


def _is_production() -> bool:
    env = (os.getenv("APP_ENV") or os.getenv("ENVIRONMENT") or "development").strip().lower()
    return env in {"production", "prod"}


def is_turnstile_enabled() -> bool:
    """Return True when Turnstile enforcement is active (secret set or explicitly required)."""
    if os.getenv("TURNSTILE_SECRET", "").strip():
        return True
    required = os.getenv("TURNSTILE_REQUIRED", "").strip().lower()
    return required in {"1", "true", "yes", "on"}


def get_allowed_turnstile_hostnames() -> set[str]:
    """Return lowercase hostname allowlist for Turnstile verification.

    Never allows localhost/127.0.0.1 in production.
    """
    raw = os.getenv("TURNSTILE_HOSTNAMES", "").strip()
    prod = _is_production()
    if raw:
        hosts = {h.strip().lower() for h in raw.split(",") if h.strip()}
    else:
        hosts = {"matsya.app", "www.matsya.app"} if prod else {"matsya.app", "www.matsya.app", *DEFAULT_DEV_HOSTNAMES}
    if prod:
        hosts.discard("localhost")
        hosts.discard("127.0.0.1")
    return hosts


def verify_turnstile_token(
    token: Optional[str],
    *,
    remote_ip: Optional[str] = None,
    expected_action: Optional[str] = None,
    timeout: float = DEFAULT_TURNSTILE_TIMEOUT,
) -> TurnstileResult:
    """Verify a single-use Cloudflare Turnstile token against Siteverify."""
    secret = os.getenv("TURNSTILE_SECRET", "").strip()
    if not secret:
        if is_turnstile_enabled():
            logger.error("turnstile_misconfigured reason=missing_secret_when_required")
            return TurnstileResult(
                ok=False,
                status="misconfigured",
                reason="Human verification is temporarily unavailable. Please try again later.",
            )
        return TurnstileResult(ok=True, status="skipped_unconfigured")

    cleaned_token = (token or "").strip()
    if not cleaned_token or len(cleaned_token) > 4096:
        return TurnstileResult(
            ok=False,
            status="missing_token",
            reason="Please complete the security verification check and try again.",
        )

    payload: dict[str, str] = {
        "secret": secret,
        "response": cleaned_token,
        "idempotency_key": str(uuid.uuid4()),
    }
    if remote_ip and remote_ip != "unknown":
        payload["remoteip"] = remote_ip

    try:
        with httpx.Client(timeout=timeout, verify=True) as client:
            resp = client.post(TURNSTILE_SITEVERIFY_URL, data=payload)
        if resp.status_code != 200:
            logger.warning("turnstile_siteverify_http_error status_code=%d", resp.status_code)
            return TurnstileResult(
                ok=False,
                status="unavailable",
                reason="Security verification failed. Please refresh the check and try again.",
            )
        data = resp.json()
    except Exception as exc:
        logger.warning("turnstile_siteverify_error error_class=%s", type(exc).__name__)
        return TurnstileResult(
            ok=False,
            status="unavailable",
            reason="Security verification could not be completed. Please try again.",
        )

    if data.get("success") is not True:
        codes = data.get("error-codes")
        safe_codes = ",".join(str(c) for c in codes[:4]) if isinstance(codes, list) else "unknown"
        logger.warning("turnstile_rejected error_codes=%s", safe_codes)
        return TurnstileResult(
            ok=False,
            status="rejected",
            reason="Security verification failed or expired. Please complete the check again.",
        )

    allowed_hosts = get_allowed_turnstile_hostnames()
    hostname = str(data.get("hostname") or "").strip().lower()
    if not hostname or hostname not in allowed_hosts:
        logger.warning("turnstile_hostname_mismatch hostname=%s", hostname or "empty")
        return TurnstileResult(
            ok=False,
            status="rejected",
            reason="Security verification did not match this site. Please reload and try again.",
        )

    if expected_action:
        returned_action = str(data.get("action") or "").strip().lower()
        if returned_action != expected_action.strip().lower():
            logger.warning(
                "turnstile_action_mismatch expected=%s got=%s",
                expected_action,
                returned_action or "empty",
            )
            return TurnstileResult(
                ok=False,
                status="rejected",
                reason="Security verification action mismatch. Please retry.",
            )

    return TurnstileResult(ok=True, status="verified")
