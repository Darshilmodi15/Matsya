"""Plain-text safety helpers for admin and operational alert emails (K2).

Defangs URLs (http/https -> hxxp/hxxps, ftp -> fxp), strips/unwraps markdown links,
and breaks domain names with ``[.]`` so user-supplied values (names, feedback,
chat excerpts, notes, contact strings) can NEVER be auto-linkified into clickable
phishing links in an administrator's inbox.

All parsing/defanging routines run in strict linear O(n) time without backtracking
regular expressions to prevent polynomial ReDoS on untrusted input.
"""
from __future__ import annotations

import re

_SCHEME_HTTP_RE = re.compile(r"(?i)\bhttp://")
_SCHEME_HTTPS_RE = re.compile(r"(?i)\bhttps://")
_SCHEME_FTP_RE = re.compile(r"(?i)\bftp://")
_SCHEME_DANGEROUS_RE = re.compile(r"(?i)\b(javascript|vbscript|data|mailto):")
_IP_AFTER_SCHEME_RE = re.compile(
    r"(?i)(hxxps?://|fxp://)(\d{1,3}(?:\.\d{1,3}){3})"
)
_LINEBREAK_RE = re.compile(r"[\r\n]+")

_ASCII_ALNUM = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
_ASCII_ALPHA = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_DOMAIN_SPAN_CHARS = _ASCII_ALNUM | frozenset("_.-")


def _unwrap_markdown_links(text: str) -> str:
    """Linear-time O(n) replacement for ``[label](target)`` -> ``label (target)``."""
    if "[" not in text or "](" not in text:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        open_bracket = text.find("[", i)
        if open_bracket == -1:
            out.append(text[i:])
            break
        close_bracket = text.find("]", open_bracket + 1)
        if close_bracket == -1:
            out.append(text[i:])
            break
        if close_bracket + 1 >= n or text[close_bracket + 1] != "(":
            out.append(text[i : close_bracket + 1])
            i = close_bracket + 1
            continue
        close_paren = text.find(")", close_bracket + 2)
        if close_paren == -1:
            out.append(text[i:])
            break
        label = text[open_bracket + 1 : close_bracket]
        target = text[close_bracket + 2 : close_paren]
        if label and target:
            out.append(text[i:open_bracket])
            out.append(f"{label} ({target})")
            i = close_paren + 1
        else:
            out.append(text[i : close_bracket + 1])
            i = close_bracket + 1
    return "".join(out)


def _is_dns_label(label: str) -> bool:
    if not (1 <= len(label) <= 63):
        return False
    if label[0] not in _ASCII_ALNUM or label[-1] not in _ASCII_ALNUM:
        return False
    return all(ch in _ASCII_ALNUM or ch == "-" for ch in label)


def _is_tld_label(label: str) -> bool:
    return 2 <= len(label) <= 24 and all(ch in _ASCII_ALPHA for ch in label)


def _defang_domain_span(span: str) -> str:
    """Defang domain-like dot sequences inside a single ``[A-Za-z0-9_.-]+`` span in O(len(span))."""
    if "." not in span:
        return span

    parts = span.split(".")
    n = len(parts)
    out_parts: list[str] = []
    i = 0

    while i < n:
        part = parts[i]
        # Leading hyphens are outside [A-Za-z0-9_], so strip them before checking the first label
        lead_hyphens = 0
        while lead_hyphens < len(part) and part[lead_hyphens] == "-":
            lead_hyphens += 1
        first_prefix = part[:lead_hyphens]
        first_body = part[lead_hyphens:]

        if not _is_dns_label(first_body):
            out_parts.append(part)
            i += 1
            continue

        # Greedily collect a maximal contiguous run of valid DNS labels
        run_labels = [first_body]
        j = i + 1
        while j < n and _is_dns_label(parts[j]):
            run_labels.append(parts[j])
            j += 1

        # Find the rightmost valid TLD at position >= 1 inside this run
        last_tld_idx = -1
        for k in range(len(run_labels) - 1, 0, -1):
            if _is_tld_label(run_labels[k]):
                last_tld_idx = k
                break

        # Also handle trailing hyphen after a TLD (e.g. "evil.com-foo") when no pure TLD follows
        if last_tld_idx == -1:
            for k in range(len(run_labels) - 1, 0, -1):
                dash_idx = run_labels[k].find("-")
                if dash_idx != -1 and _is_tld_label(run_labels[k][:dash_idx]):
                    last_tld_idx = k
                    break

        if last_tld_idx == -1:
            # No TLD found (e.g. numeric decimals 18.922, version 1.4.1, or 0.00.00...)
            out_parts.extend(parts[i:j])
        else:
            defanged_head = first_prefix + "[.]".join(run_labels[: last_tld_idx + 1])
            out_parts.append(defanged_head)
            for rem_idx in range(last_tld_idx + 1, len(run_labels)):
                out_parts.append(run_labels[rem_idx])
        i = j

    return ".".join(out_parts)


def _defang_domains(text: str) -> str:
    """Linear-time O(n) domain defanger replacing ``evil.com`` with ``evil[.]com``."""
    if "." not in text:
        return text
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        if text[i] in _DOMAIN_SPAN_CHARS:
            start = i
            while i < n and text[i] in _DOMAIN_SPAN_CHARS:
                i += 1
            out.append(_defang_domain_span(text[start:i]))
        else:
            start = i
            while i < n and text[i] not in _DOMAIN_SPAN_CHARS:
                i += 1
            out.append(text[start:i])
    return "".join(out)


def defang_user_text(value: str | None, *, single_line: bool = False) -> str:
    """Defang URLs, domains, and markdown links in untrusted user-supplied text."""
    if not value:
        return ""
    text = value
    if single_line:
        text = _LINEBREAK_RE.sub(" ", text).strip()

    # 1. Unwrap markdown links [label](target) before defanging both parts (linear O(n))
    text = _unwrap_markdown_links(text)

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
    text = _defang_domains(text)

    return text


def format_user_supplied_field(label: str, value: str | None, *, default: str = "None") -> str:
    """Format a labeled plain-text line explicitly marking untrusted user input."""
    cleaned = defang_user_text(value, single_line=True)
    return f"{label} (user-supplied): {cleaned or default}"
