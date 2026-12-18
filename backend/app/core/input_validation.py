"""Strict input validation for user display names and feedback contact fields (K1).

Leaf module with zero internal app imports so Pydantic models, routers, and
OAuth handlers can all share one canonical validation policy without circular imports.

Rules (K1):
- Display names:
  - Letters (any Unicode script, including Indic combining marks), spaces,
    apostrophes (' / ’), hyphens (- / ‐), and dots (.).
  - Length: 2 to 60 characters after trimming/collapsing whitespace.
  - Reject anything that looks like a URL or domain name (e.g. ``evil.com``,
    ``http://...``, ``www....``), contains ``@``, angle brackets (``<`` / ``>``),
    or markdown link syntax (``[x](http://...)``).
- Feedback contact field:
  - Optional. When provided, must be either a strictly valid email address or
    phone number — never a URL, bare domain, HTML tag, or markdown link.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Optional

NAME_MIN_LENGTH = 2
NAME_MAX_LENGTH = 60
FEEDBACK_CONTACT_MAX_LENGTH = 120

_ALLOWED_APOSTROPHES = {"'", "\u2019"}
_ALLOWED_HYPHENS = {"-", "\u2010"}
_ALLOWED_PUNCT = _ALLOWED_APOSTROPHES | _ALLOWED_HYPHENS | {"."}

_URL_SCHEME_RE = re.compile(
    r"(?i)(?:https?://|ftp://|mailto:|javascript:|data:|vbscript:|file://|//|\bwww\.)"
)
_ANGLE_BRACKET_RE = re.compile(r"[<>]")
_BRACKET_CHARS_RE = re.compile(r"[\[\]()]")
_CONTROL_OR_LINEBREAK_RE = re.compile(r"[\r\n\t\x00-\x1f\x7f]")

# Strict single-token email address (no spaces, no angle brackets, no consecutive dots)
_STRICT_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9])?@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
    r"\.[A-Za-z]{2,24}$"
)
# Phone contact: optional +, digits, spaces, hyphens; 7-15 digits total
_STRICT_PHONE_CHARS_RE = re.compile(r"^\+?[0-9][0-9\s\-]{5,22}[0-9]$")


def _is_letter(ch: str) -> bool:
    return unicodedata.category(ch).startswith("L")


def _is_combining_mark(ch: str) -> bool:
    # Mn (Nonspacing_Mark) & Mc (Spacing_Mark) are required for Indic scripts
    # (Devanagari, Gujarati, Tamil, Telugu, Malayalam, Bengali, Kannada, Odia, Gurmukhi).
    return unicodedata.category(ch) in ("Mn", "Mc")


def _has_invisible_or_control(text: str) -> bool:
    if _CONTROL_OR_LINEBREAK_RE.search(text):
        return True
    for ch in text:
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cs", "Co"):
            return True
        # Reject bidi override / zero-width spoofing format controls, except ZWNJ/ZWJ used in Indic scripts (e.g. Malayalam/Bengali)
        if cat == "Cf" and ch not in ("\u200c", "\u200d"):
            return True
    return False


def _looks_like_domain_in_name(text: str) -> bool:
    """Detect domain-like dot patterns (e.g. ``evil.com``, ``sub.evil.io``, ``t.co``, ``a.b``)
    while allowing legitimate name abbreviations and initials (``Dr. Rao``, ``A. K. Sharma``,
    ``A.P.J. Abdul Kalam``, ``Rao Jr.``).
    """
    if ".." in text or text.startswith("."):
        return True

    for idx, ch in enumerate(text):
        if ch != ".":
            continue
        # A dot must follow a letter or combining mark (not space or punctuation)
        if idx == 0:
            return True
        prev = text[idx - 1]
        if not (_is_letter(prev) or _is_combining_mark(prev)):
            return True

        # Check what follows the dot
        if idx == len(text) - 1:
            continue  # Trailing dot on honorific/initial (e.g. "Rao Jr.", "A.")
        nxt = text[idx + 1]
        if nxt == " ":
            continue  # Space after abbreviation/initial (e.g. "Dr. Rao", "A. K.")

        # Otherwise a letter immediately follows the dot (no space).
        # Only allow tight single-letter initials like "A.P.J." where the post-dot
        # cluster is strictly 1 letter (plus optional Indic marks) immediately followed
        # by another dot. Anything with 2+ letters (".com", ".io", ".co", ".bar") or
        # missing a trailing dot ("a.b") is treated as a domain-like token and rejected.
        j = idx + 1
        letter_run = 0
        while j < len(text) and (_is_letter(text[j]) or _is_combining_mark(text[j])):
            if _is_letter(text[j]):
                letter_run += 1
            j += 1
        if letter_run != 1 or j >= len(text) or text[j] != ".":
            return True

    return False


def validate_display_name(raw: str) -> str:
    """Validate and normalize a user display name according to K1 rules."""
    if not isinstance(raw, str):
        raise ValueError("Name must be text.")
    if _has_invisible_or_control(raw):
        raise ValueError("Name contains invalid control characters.")

    cleaned = re.sub(r" {2,}", " ", raw.strip())
    if len(cleaned) < NAME_MIN_LENGTH:
        raise ValueError(f"Name must be at least {NAME_MIN_LENGTH} characters.")
    if len(cleaned) > NAME_MAX_LENGTH:
        raise ValueError(f"Name must be at most {NAME_MAX_LENGTH} characters.")

    if "@" in cleaned:
        raise ValueError("Name cannot contain '@'.")
    if _ANGLE_BRACKET_RE.search(cleaned):
        raise ValueError("Name cannot contain angle brackets.")
    if _BRACKET_CHARS_RE.search(cleaned):
        raise ValueError("Name cannot contain markdown links or brackets.")
    if _URL_SCHEME_RE.search(cleaned):
        raise ValueError("Name cannot look like a URL or web address.")
    if _looks_like_domain_in_name(cleaned):
        raise ValueError("Name cannot look like a URL or domain name.")

    letter_count = 0
    prev_was_letter_or_mark = False
    prev_was_punct = False

    for idx, ch in enumerate(cleaned):
        if _is_letter(ch):
            letter_count += 1
            prev_was_letter_or_mark = True
            prev_was_punct = False
        elif _is_combining_mark(ch) or ch in ("\u200c", "\u200d"):
            if not prev_was_letter_or_mark:
                raise ValueError(
                    "Name may only contain letters, spaces, apostrophes, hyphens, and dots."
                )
            prev_was_punct = False
        elif ch == " ":
            prev_was_letter_or_mark = False
            prev_was_punct = False
        elif ch in _ALLOWED_PUNCT:
            if idx == 0:
                raise ValueError("Name must start with a letter.")
            if ch in _ALLOWED_HYPHENS and idx == len(cleaned) - 1:
                raise ValueError("Name cannot end with a hyphen.")
            if prev_was_punct:
                raise ValueError("Name cannot contain consecutive punctuation marks.")
            prev_was_letter_or_mark = False
            prev_was_punct = True
        else:
            raise ValueError(
                "Name may only contain letters, spaces, apostrophes, hyphens, and dots."
            )

    if letter_count < 1:
        raise ValueError("Name must contain at least one letter.")

    return cleaned


def _has_markdown_link(text: str) -> bool:
    """Linear-time check for ``[label](target)`` markdown link syntax."""
    n = len(text)
    i = 0
    while i < n:
        open_b = text.find("[", i)
        if open_b == -1:
            return False
        close_b = text.find("]", open_b + 1)
        if close_b == -1:
            return False
        j = close_b + 1
        while j < n and text[j].isspace():
            j += 1
        if j < n and text[j] == "(":
            if text.find(")", j + 1) != -1:
                return True
            return False
        i = close_b + 1
    return False


def sanitize_oauth_display_name(raw: Optional[str], fallback: str = "Matsya User") -> str:
    """Return a K1-compliant display name derived from an OAuth provider claim."""
    candidate = (raw or "").strip()
    if candidate:
        try:
            return validate_display_name(candidate)
        except ValueError:
            pass

        # If the claim contains HTML/XSS tags, markdown links, or URLs, refuse to salvage it.
        if (
            _ANGLE_BRACKET_RE.search(candidate)
            or _has_markdown_link(candidate)
            or _URL_SCHEME_RE.search(candidate)
        ):
            return fallback

        # Otherwise salvage harmless characters (e.g. "captain_99" -> "captain")
        safe_tokens: list[str] = []
        for token in re.split(r"[\s_]+", candidate):
            if "@" in token or _looks_like_domain_in_name(token):
                continue
            kept = "".join(
                ch
                for ch in token
                if _is_letter(ch)
                or _is_combining_mark(ch)
                or ch in _ALLOWED_APOSTROPHES
                or ch in _ALLOWED_HYPHENS
            ).strip("-'\u2019\u2010")
            if kept:
                safe_tokens.append(kept)
        rebuilt = " ".join(safe_tokens)[:NAME_MAX_LENGTH].strip()
        if rebuilt:
            try:
                return validate_display_name(rebuilt)
            except ValueError:
                pass
    return fallback


def validate_feedback_contact(raw: Optional[str]) -> Optional[str]:
    """Validate optional feedback contact field according to K1 rules.

    Allows only a strictly valid email address or phone number. Rejects URLs,
    bare domains (e.g. ``evil.com``), angle brackets, markdown link syntax,
    invalid ``@`` usage, and header-injection/control characters.
    """
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise ValueError("Contact must be a valid email address or phone number.")
    if _has_invisible_or_control(raw):
        raise ValueError("Contact contains invalid control characters.")

    cleaned = raw.strip()
    if not cleaned:
        return None

    if len(cleaned) > FEEDBACK_CONTACT_MAX_LENGTH:
        raise ValueError(
            f"Contact must be at most {FEEDBACK_CONTACT_MAX_LENGTH} characters."
        )
    if _ANGLE_BRACKET_RE.search(cleaned):
        raise ValueError("Contact cannot contain angle brackets.")
    if _BRACKET_CHARS_RE.search(cleaned):
        raise ValueError("Contact cannot contain markdown links or brackets.")
    if _URL_SCHEME_RE.search(cleaned):
        raise ValueError("Contact cannot contain a URL or web address.")

    if "@" in cleaned:
        if ".." in cleaned or any(ch.isspace() for ch in cleaned):
            raise ValueError("Enter a valid email address or phone number.")
        if _STRICT_EMAIL_RE.match(cleaned):
            return cleaned
        raise ValueError("Enter a valid email address or phone number.")

    # Not an email: must be a valid phone number (never a bare domain like evil.com)
    if _STRICT_PHONE_CHARS_RE.match(cleaned):
        digits = "".join(ch for ch in cleaned if ch.isdigit())
        if 7 <= len(digits) <= 15:
            return cleaned

    raise ValueError(
        "Contact must be a valid email address or phone number (no URLs, domains, or markup)."
    )


# =========================================================================
# Password Strength Validation (NIST SP 800-63B + OWASP ASVS aligned)
# =========================================================================

PASSWORD_MIN_LENGTH = 8
PASSWORD_MAX_BYTES = 72

COMMON_WEAK_PASSWORDS = frozenset(
    {
        "12345678",
        "123456789",
        "1234567890",
        "0123456789",
        "9876543210",
        "987654321",
        "87654321",
        "00000000",
        "11111111",
        "12341234",
        "12344321",
        "12345678a",
        "1q2w3e4r",
        "1q2w3e4r5t",
        "1qaz2wsx",
        "zaq12wsx",
        "password",
        "password1",
        "password12",
        "password123",
        "password1234",
        "password!",
        "password@123",
        "p@ssword",
        "p@ssw0rd",
        "passw0rd",
        "pass1234",
        "qwerty123",
        "qwerty1234",
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm1",
        "abcdefgh",
        "abcd1234",
        "abc12345",
        "admin123",
        "admin1234",
        "admin@123",
        "administrator",
        "welcome1",
        "welcome123",
        "letmein1",
        "letmein123",
        "iloveyou",
        "changeme",
        "changeme123",
        "test1234",
        "testing123",
        "default123",
        "trustno1",
        "football",
        "baseball",
        "sunshine",
        "princess",
        "monkey123",
        "dragon123",
        "india123",
        "india@123",
        "india1234",
        "matsya123",
        "matsya@123",
        "matsya1234",
        "fisher123",
        "fisherman",
        "fisherman123",
        "ocean123",
        "coastal123",
    }
)

_KEYBOARD_ROWS = (
    "01234567890",
    "abcdefghijklmnopqrstuvwxyz",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
)


def _is_trivial_sequence_or_repeat(lower: str) -> bool:
    """Detect passwords made solely of repeated characters or trivial keyboard/numeric walks."""
    if not lower:
        return True
    if len(set(lower)) <= 2:
        return True
    for row in _KEYBOARD_ROWS:
        if lower in row or lower in row[::-1]:
            return True
    # Also catch simple 2- or 3-char repeating patterns like "12121212" or "abcabcabc"
    for period in (2, 3):
        if len(lower) >= period * 3 and (lower[:period] * (len(lower) // period + 1))[: len(lower)] == lower:
            return True
    return False


def validate_password_strength(
    raw: str,
    *,
    email: Optional[str] = None,
    name: Optional[str] = None,
) -> str:
    """Enforce strong password rules on account registration and password reset.

    Rules:
    - 8 to 72 UTF-8 bytes (bcrypt ceiling).
    - No leading/trailing control characters or whitespace-only strings.
    - Not in the common/breached weak-password blocklist.
    - Not a trivial repeated pattern or sequential/keyboard run (e.g. ``1234567890``).
    - Must include at least 1 letter, 1 digit, and at least 3 of 4 character classes
      (uppercase, lowercase, digit, symbol).
    - Must not contain the account's email local-part (when length >= 4).
    """
    if not isinstance(raw, str):
        raise ValueError("Password must be text.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError("Password contains invalid control characters.")
    if not raw.strip():
        raise ValueError("Password cannot be blank.")
    if len(raw) < PASSWORD_MIN_LENGTH:
        raise ValueError(f"Password must be at least {PASSWORD_MIN_LENGTH} characters long.")
    if len(raw.encode("utf-8")) > PASSWORD_MAX_BYTES:
        raise ValueError(f"Password must be at most {PASSWORD_MAX_BYTES} bytes.")

    lower = raw.lower()
    if lower in COMMON_WEAK_PASSWORDS or _is_trivial_sequence_or_repeat(lower):
        raise ValueError(
            "This password is too common or easy to guess. Choose a stronger, unique password."
        )

    has_lower = any("a" <= ch <= "z" for ch in raw)
    has_upper = any("A" <= ch <= "Z" for ch in raw)
    has_digit = any(ch.isdigit() for ch in raw)
    has_symbol = any(not ch.isalnum() and not ch.isspace() for ch in raw)
    classes = int(has_lower) + int(has_upper) + int(has_digit) + int(has_symbol)

    if not (has_lower or has_upper) or not has_digit or classes < 3:
        raise ValueError(
            "Password must be at least 8 characters and include at least 3 of: uppercase letters, lowercase letters, numbers, and symbols (with at least one letter and one number)."
        )

    if email and "@" in email:
        local_part = email.split("@", 1)[0].strip().lower()
        if len(local_part) >= 4 and local_part in lower:
            raise ValueError("Password cannot contain your email address.")

    if name:
        name_token = "".join(ch for ch in name.strip().lower() if ch.isalnum())
        if len(name_token) >= 5 and name_token in lower:
            raise ValueError("Password cannot contain your account name.")

    return raw
