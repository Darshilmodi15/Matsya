"""Plain-text safety helpers for admin and operational alert emails (K2).

Defangs URLs (http/https -> hxxp/hxxps, ftp -> fxp), strips/unwraps markdown links,
and breaks domain names with ``[.]`` so user-supplied values (names, feedback,
chat excerpts, notes, contact strings) can NEVER be auto-linkified into clickable
phishing links in an administrator's inbox.
"""
from __future__ import annotations

import re

_MARKDOWN_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
_SCHEME_HTTP_RE = re.compile(r"(?i)\bhttp://")
_SCHEME_HTTPS_RE = re.compile(r"(?i)\bhttps://")
_SCHEME_FTP_RE = re.compile(r"(?i)\bftp://")
_SCHEME_DANGEROUS_RE = re.compile(r"(?i)\b(javascript|vbscript|data|mailto):")
_IP_AFTER_SCHEME_RE = re.compile(
    r"(?i)(hxxps?://|fxp://)(\d{1,3}(?:\.\d{1,3}){3})"
)
# Matches domain-like tokens: one or more labels separated by dots ending in a 2-24 letter TLD.
# Leaves numeric decimals/IPs/versions (e.g. 18.922, 1.4.1) untouched when not after a scheme.
_DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)"
    r"\.([A-Za-z]{2,24})"
    r"(?![A-Za-z0-9_])"
)
_LINEBREAK_RE = re.compile(r"[\r\n]+")


def defang_user_text(value: str | None, *, single_line: bool = False) -> str:
    """Defang URLs, domains, and markdown links in untrusted user-supplied text."""
    if not value:
        return ""
    text = str(value)
    if single_line:
        text = _LINEBREAK_RE.sub(" ", text).strip()

    # 1. Unwrap markdown links [label](target) before defanging both parts
    text = _MARKDOWN_LINK_RE.sub(r"\1 (\2)", text)

    # 2. Defang URL schemes
    text = _SCHEME_HTTPS_RE.sub("hxxps://", text)
    text = _SCHEME_HTTP_RE.sub("hxxp://", text)
    text = _SCHEME_FTP_RE.sub("fxp://", text)
    text = _SCHEME_DANGEROUS_RE.sub(r"\1[:]", text)

    # 3. Defang IP URLs after defanged schemes (e.g. hxxp://1.2.3.4 -> hxxp://1[.]2[.]3[.]4)
    text = _IP_AFTER_SCHEME_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2).replace('.', '[.]')}",
        text,
    )

    # 4. Defang all domain-like tokens (evil.com -> evil[.]com, sub.evil.co.uk -> sub[.]evil[.]co[.]uk)
    text = _DOMAIN_RE.sub(
        lambda m: f"{m.group(1).replace('.', '[.]')}[.]{m.group(2)}",
        text,
    )

    return text


def format_user_supplied_field(label: str, value: str | None, *, default: str = "None") -> str:
    """Format a labeled plain-text line explicitly marking untrusted user input."""
    cleaned = defang_user_text(value, single_line=True)
    return f"{label} (user-supplied): {cleaned or default}"
