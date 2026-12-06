"""Non-blocking signup suspicion signal detection for Admin Portal review (K4).

Evaluates 5 risk signals at signup (and dynamically on legacy accounts):
1. URL or domain in the name
2. Placeholder phone number (e.g. 07911 123456, 9876543210, repeated/sequential digits)
3. Phone country code differs from IP country (CF-IPCountry)
4. Disposable email domain
5. Many signups from the same IP hash within 24 hours

NEVER blocks a signup automatically — signals are persisted as JSON on `users`
and rendered strictly as badges in the Admin Portal.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
import re
from typing import Any, Optional

from sqlalchemy.orm import Session

from app.core.input_validation import _looks_like_domain_in_name
from app.db.models import User

DEFAULT_IP_SIGNUP_THRESHOLD = 3

_URL_RE = re.compile(r"(?i)(?:https?://|ftp://|www\.)")

# Known example/drama/Ofcom/placeholder phone numbers (digits only)
_KNOWN_PLACEHOLDER_NUMBERS = {
    "447911123456",
    "07911123456",
    "7911123456",
    "447700900000",
    "447700900123",
    "919876543210",
    "9876543210",
    "911234567890",
    "1234567890",
    "0123456789",
    "15551234567",
    "5551234567",
    "15555555555",
}

# Longest-prefix-first E.164 calling code -> allowed ISO-3166 alpha-2 countries
_CALLING_CODE_TO_COUNTRIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("+880", ("BD",)),
    ("+971", ("AE",)),
    ("+966", ("SA",)),
    ("+974", ("QA",)),
    ("+968", ("OM",)),
    ("+965", ("KW",)),
    ("+973", ("BH",)),
    ("+977", ("NP",)),
    ("+960", ("MV",)),
    ("+234", ("NG",)),
    ("+254", ("KE",)),
    ("+91", ("IN",)),
    ("+92", ("PK",)),
    ("+94", ("LK",)),
    ("+95", ("MM",)),
    ("+44", ("GB", "GG", "JE", "IM")),
    ("+65", ("SG",)),
    ("+60", ("MY",)),
    ("+62", ("ID",)),
    ("+66", ("TH",)),
    ("+61", ("AU",)),
    ("+64", ("NZ",)),
    ("+49", ("DE",)),
    ("+33", ("FR",)),
    ("+39", ("IT",)),
    ("+34", ("ES",)),
    ("+31", ("NL",)),
    ("+81", ("JP",)),
    ("+82", ("KR",)),
    ("+86", ("CN",)),
    ("+55", ("BR",)),
    ("+52", ("MX",)),
    ("+27", ("ZA",)),
    ("+20", ("EG",)),
    ("+90", ("TR",)),
    ("+7", ("RU", "KZ")),
    ("+1", ("US", "CA", "PR")),
)

# Common disposable / temporary email domains
DISPOSABLE_EMAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "10minutemail.com",
        "10minutemail.net",
        "33mail.com",
        "burnermail.io",
        "crazymailing.com",
        "dispostable.com",
        "dropmail.me",
        "emailondeck.com",
        "fakeinbox.com",
        "getairmail.com",
        "getnada.com",
        "guerrillamail.biz",
        "guerrillamail.com",
        "guerrillamail.de",
        "guerrillamail.info",
        "guerrillamail.net",
        "guerrillamail.org",
        "harakirimail.com",
        "inboxkitten.com",
        "maildrop.cc",
        "mailinator.com",
        "mailinator.net",
        "mailnesia.com",
        "mailsac.com",
        "mintemail.com",
        "mohmal.com",
        "mytemp.email",
        "sharklasers.com",
        "spam4.me",
        "spamgourmet.com",
        "temp-mail.io",
        "temp-mail.org",
        "tempail.com",
        "tempmail.com",
        "tempmail.net",
        "throwawaymail.com",
        "tmpmail.net",
        "tmpmail.org",
        "trashmail.com",
        "trashmail.de",
        "trashmail.net",
        "yopmail.com",
        "yopmail.fr",
        "yopmail.net",
    }
)


def _ip_hash_secret() -> bytes:
    secret = (
        os.getenv("IP_HASH_SECRET")
        or os.getenv("JWT_SECRET_KEY")
        or os.getenv("JWT_SECRET")
        or "matsya-dev-ip-hash-key"
    )
    return secret.encode("utf-8")


def hash_ip_address(ip_address: Optional[str]) -> Optional[str]:
    """Return a keyed HMAC-SHA256 digest of a client IP so raw IPs need not be stored on users."""
    cleaned = (ip_address or "").strip()
    if not cleaned or cleaned.lower() == "unknown":
        return None
    return hmac.new(_ip_hash_secret(), f"ip:{cleaned}".encode("utf-8"), hashlib.sha256).hexdigest()


def extract_ip_country(headers: Any) -> Optional[str]:
    """Extract ISO-3166 alpha-2 IP country from Cloudflare/proxy headers."""
    if not headers:
        return None
    for key in ("cf-ipcountry", "x-vercel-ip-country", "x-country-code"):
        raw = headers.get(key)
        if raw:
            code = str(raw).strip().upper()
            if len(code) == 2 and code.isalpha() and code not in {"XX", "T1"}:
                return code
    return None


def has_url_or_domain_in_name(name: Optional[str]) -> bool:
    cleaned = (name or "").strip()
    if not cleaned:
        return False
    if _URL_RE.search(cleaned):
        return True
    return _looks_like_domain_in_name(cleaned)


def is_placeholder_phone(phone: Optional[str]) -> bool:
    """Detect Ofcom/drama/placeholder numbers, repeated digits, or long sequential digit runs."""
    raw = (phone or "").strip()
    if not raw:
        return False
    digits = "".join(ch for ch in raw if ch.isdigit())
    if not digits:
        return False
    if digits in _KNOWN_PLACEHOLDER_NUMBERS:
        return True
    # Check UK Ofcom drama range 07700 900000 - 07700 900999 or 07911 123456
    if digits.endswith("7911123456") or re.search(r"7700900\d{3}$", digits):
        return True
    # US NANP fiction range 555-0100..555-0199
    if len(digits) in (10, 11) and re.search(r"55501\d{2}$", digits):
        return True

    # Strip leading country code (e.g. 91 / 44 / 1) to inspect subscriber digits
    subscriber = digits[-10:] if len(digits) >= 10 else digits
    # Repeated single/two digits across subscriber (e.g. 9999999999, 8888888888, 9090909090)
    if len(set(subscriber)) <= 2:
        return True
    # 6+ consecutive identical digits (e.g. +919800000000)
    if re.search(r"(\d)\1{5,}", subscriber):
        return True
    # 7+ strictly sequential ascending/descending digits (e.g. 1234567, 9876543)
    if "0123456" in subscriber or "1234567" in subscriber or "2345678" in subscriber or "3456789" in subscriber:
        return True
    if "9876543" in subscriber or "8765432" in subscriber or "7654321" in subscriber or "6543210" in subscriber:
        return True
    return False


def infer_phone_countries(phone: Optional[str]) -> tuple[str, ...]:
    """Infer ISO-3166 alpha-2 country code(s) from an E.164 phone number."""
    cleaned = re.sub(r"[\s().-]+", "", (phone or "").strip())
    if not cleaned.startswith("+"):
        return ()
    for prefix, countries in _CALLING_CODE_TO_COUNTRIES:
        if cleaned.startswith(prefix):
            return countries
    return ()


def is_phone_ip_country_mismatch(phone: Optional[str], ip_country: Optional[str]) -> bool:
    if not phone or not ip_country:
        return False
    country = ip_country.strip().upper()
    if len(country) != 2 or not country.isalpha() or country in {"XX", "T1"}:
        return False
    expected = infer_phone_countries(phone)
    if not expected:
        return False
    return country not in expected


def is_disposable_email(email: Optional[str]) -> bool:
    cleaned = (email or "").strip().lower()
    if "@" not in cleaned:
        return False
    domain = cleaned.rsplit("@", 1)[-1].strip(".")
    if not domain:
        return False
    if domain in DISPOSABLE_EMAIL_DOMAINS:
        return True
    parts = domain.split(".")
    if len(parts) > 2:
        parent = ".".join(parts[-2:])
        if parent in DISPOSABLE_EMAIL_DOMAINS:
            return True
    return False


def _signup_ip_threshold() -> int:
    try:
        return max(2, min(100, int(os.getenv("SIGNUP_IP_SUSPICION_THRESHOLD", str(DEFAULT_IP_SIGNUP_THRESHOLD)))))
    except ValueError:
        return DEFAULT_IP_SIGNUP_THRESHOLD


def evaluate_static_suspicion_flags(
    *,
    name: Optional[str],
    email: Optional[str],
    mobile_number: Optional[str],
    ip_country: Optional[str] = None,
) -> list[dict[str, str]]:
    """Evaluate all stateless K4 suspicion signals for a user record."""
    flags: list[dict[str, str]] = []
    if has_url_or_domain_in_name(name):
        flags.append(
            {
                "code": "url_or_domain_in_name",
                "label": "URL/domain in name",
                "detail": "Account name contains a URL or domain-like string.",
            }
        )
    if is_placeholder_phone(mobile_number):
        flags.append(
            {
                "code": "placeholder_phone",
                "label": "Placeholder phone",
                "detail": "Phone number matches a known placeholder, repeated, or sequential pattern.",
            }
        )
    if ip_country and is_phone_ip_country_mismatch(mobile_number, ip_country):
        expected = "/".join(infer_phone_countries(mobile_number))
        flags.append(
            {
                "code": "phone_ip_country_mismatch",
                "label": "Phone/IP country mismatch",
                "detail": f"Phone country ({expected}) differs from signup IP country ({ip_country.upper()}).",
            }
        )
    if is_disposable_email(email):
        flags.append(
            {
                "code": "disposable_email_domain",
                "label": "Disposable email",
                "detail": "Email address uses a known temporary/disposable email provider.",
            }
        )
    return flags


def evaluate_and_record_signup_suspicion(
    db: Session,
    *,
    user_id: str,
    name: Optional[str],
    email: Optional[str],
    mobile_number: Optional[str],
    ip_address: Optional[str],
    ip_country: Optional[str],
    now: Optional[datetime] = None,
) -> list[dict[str, str]]:
    """Compute all 5 K4 suspicion flags at signup and persist them on the User row (never blocks)."""
    now_utc = now or datetime.now(timezone.utc)
    flags = evaluate_static_suspicion_flags(
        name=name,
        email=email,
        mobile_number=mobile_number,
        ip_country=ip_country,
    )
    ip_hash = hash_ip_address(ip_address)
    if ip_hash:
        cutoff = now_utc - timedelta(hours=24)
        threshold = _signup_ip_threshold()
        prior_same_ip = (
            db.query(User)
            .filter(
                User.signup_ip_hash == ip_hash,
                User.created_at >= cutoff,
                User.id != user_id,
            )
            .count()
        )
        total_from_ip = prior_same_ip + 1
        if total_from_ip >= threshold:
            flags.append(
                {
                    "code": "many_signups_from_ip",
                    "label": "Many signups from IP",
                    "detail": f"{total_from_ip} signups from the same IP in 24h (threshold: {threshold}).",
                }
            )

    db_user = db.query(User).filter(User.id == user_id).first()
    if db_user is not None:
        db_user.signup_ip_hash = ip_hash
        db_user.signup_country = ip_country
        db_user.suspicion_flags_json = json.dumps(flags) if flags else None
        db.add(db_user)
    return flags


def get_user_suspicion_flags(user_row: User) -> list[dict[str, str]]:
    """Return merged persisted + live static suspicion flags for Admin Portal display."""
    merged: dict[str, dict[str, str]] = {}
    if user_row.suspicion_flags_json:
        try:
            parsed = json.loads(user_row.suspicion_flags_json)
            if isinstance(parsed, list):
                for item in parsed:
                    if isinstance(item, dict) and item.get("code"):
                        merged[str(item["code"])] = {
                            "code": str(item["code"]),
                            "label": str(item.get("label") or item["code"]),
                            "detail": str(item.get("detail") or ""),
                        }
        except (ValueError, TypeError):
            pass

    for flag in evaluate_static_suspicion_flags(
        name=user_row.name,
        email=user_row.email,
        mobile_number=user_row.mobile_number,
        ip_country=user_row.signup_country,
    ):
        merged.setdefault(flag["code"], flag)

    return list(merged.values())
