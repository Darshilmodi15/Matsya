"""K1 tests: strict input validation for names & feedback contact + email HTML output escaping."""
from __future__ import annotations

import uuid

from fastapi.testclient import TestClient
import pytest

from app.core.input_validation import (
    sanitize_oauth_display_name,
    validate_display_name,
    validate_feedback_contact,
)
from app.main import app
from app.services.email import render_feedback_email, render_password_reset_email
from app.services.notifications.user_emails import render_matsya_branded_email
from tests.auth_helpers import next_test_phone, register_and_verify


@pytest.mark.parametrize(
    "valid_name",
    [
        "Ramesh Kumar",
        "Dr. A. K. Verma",
        "A.P.J. Abdul Kalam",
        "Rao Jr.",
        "Mary-Jane O'Connor",
        "Jean-Luc D\u2019Angelo",
        "राजेश पटेल",
        "દર્શિલ મોદી",
        "முருகன் வேல்",
        "సాయి కుమార్",
        "സുരേഷ് നായർ",
        "সৌরভ দাস",
        "ಸುರೇಶ್ ರಾವ್",
        "ସୁରେଶ ଦାସ",
        "ਗੁਰਪ੍ਰੀਤ ਸਿੰਘ",
        "A" * 60,
    ],
)
def test_k1_validate_display_name_accepts_legitimate_names(valid_name: str):
    cleaned = validate_display_name(valid_name)
    assert 2 <= len(cleaned) <= 60


@pytest.mark.parametrize(
    "malicious_name",
    [
        "evil.com",
        "sub.evil.co.uk",
        "t.co",
        "www.evil.com",
        "http://evil.com",
        "https://evil.com/phish",
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "[x](http://evil.com)",
        "[click here](https://phish.example)",
        "user@evil.com",
        "@evil",
        "A" * 61,
        "A",
        "...",
        "---",
        "Captain 123",
        "evil..com",
        "a.b",
        "Ramesh\nBcc: victim@example.com",
    ],
)
def test_k1_validate_display_name_rejects_malicious_payloads(malicious_name: str):
    with pytest.raises(ValueError):
        validate_display_name(malicious_name)


@pytest.mark.parametrize(
    "malicious_contact",
    [
        "evil.com",
        "sub.evil.io",
        "http://evil.com",
        "https://evil.com/login",
        "www.evil.com",
        "<script>alert(1)</script>",
        "[x](http://evil.com)",
        "user@evil.com <script>alert(1)</script>",
        "@evilhandle",
        "not-an-email@nodot",
        "fisher@example.com\nBcc: spy@evil.com",
    ],
)
def test_k1_validate_feedback_contact_rejects_malicious_payloads(malicious_contact: str):
    with pytest.raises(ValueError):
        validate_feedback_contact(malicious_contact)


@pytest.mark.parametrize(
    "valid_contact",
    [
        None,
        "",
        "   ",
        "fisher.ramesh@example.com",
        "+91 98765 43210",
        "+919876543210",
        "9876543210",
    ],
)
def test_k1_validate_feedback_contact_accepts_valid_contacts(valid_contact: str | None):
    result = validate_feedback_contact(valid_contact)
    if valid_contact and valid_contact.strip():
        assert result == valid_contact.strip()
    else:
        assert result is None


def test_k1_oauth_name_sanitizer_neutralizes_malicious_claims():
    assert sanitize_oauth_display_name("evil.com") == "Matsya User"
    assert sanitize_oauth_display_name("<script>alert(1)</script>") == "Matsya User"
    assert sanitize_oauth_display_name("[x](http://evil.com)") == "Matsya User"
    assert sanitize_oauth_display_name("Dr. A. K. Verma") == "Dr. A. K. Verma"
    assert sanitize_oauth_display_name("દર્શિલ મોદી") == "દર્શિલ મોદી"


@pytest.mark.parametrize(
    "payload_name",
    [
        "evil.com",
        "<script>alert(1)</script>",
        "[x](http://evil.com)",
        "attacker@evil.com",
        "A" * 61,
    ],
)
def test_k1_register_and_profile_patch_reject_malicious_names(payload_name: str):
    client = TestClient(app)
    reg = client.post(
        "/api/auth/register",
        json={
            "name": payload_name,
            "email": f"k1-{uuid.uuid4().hex[:8]}@example.com",
            "mobile_number": next_test_phone(),
            "password": "SafePassword123!",
        },
    )
    assert reg.status_code == 422, f"Expected 422 for {payload_name!r}, got {reg.status_code}: {reg.text}"

    _, token = register_and_verify(client, name="Valid Fisher")
    patch_res = client.patch(
        "/api/user/profile",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": payload_name},
    )
    assert patch_res.status_code == 422, f"Expected 422 on profile patch for {payload_name!r}"


def test_k1_profile_patch_accepts_multilingual_names():
    client = TestClient(app)
    _, token = register_and_verify(client, name="Valid Fisher")
    headers = {"Authorization": f"Bearer {token}"}

    for valid in ("राजेश पटेल", "દર્શિલ મોદી", "Dr. A. K. Sharma", "Mary-Jane O'Connor"):
        res = client.patch("/api/user/profile", headers=headers, json={"name": valid})
        assert res.status_code == 200, res.text
        assert res.json()["name"] == valid


@pytest.mark.parametrize(
    "bad_contact",
    [
        "evil.com",
        "<script>alert(1)</script>",
        "[x](http://evil.com)",
        "https://evil.com",
        "@evil",
    ],
)
def test_k1_feedback_endpoint_rejects_malicious_contact(bad_contact: str):
    client = TestClient(app)
    res = client.post(
        "/api/feedback",
        json={
            "rating": 4,
            "message": "Checking feedback contact validation.",
            "contact": bad_contact,
        },
    )
    assert res.status_code == 422, f"Expected 422 for contact={bad_contact!r}, got {res.status_code}"


def test_k1_email_html_templates_escape_xss_payloads():
    xss = "<script>alert(1)</script>"
    _subj, fb_text, fb_html = render_feedback_email(
        feedback_id="fb-test-1234",
        rating=4,
        message=f"Hello {xss}",
        contact="fisher@example.com",
        user_name=xss,
    )
    assert fb_html is None
    assert "(user-supplied)" in fb_text

    _r_subj, _r_text, reset_html = render_password_reset_email(xss)
    assert "<script>" not in reset_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in reset_html

    _u_text, u_html = render_matsya_branded_email(
        lang="en",
        heading=f"Welcome {xss}",
        greeting_name=xss,
        body_paragraphs=[f"Body {xss}"],
        details=[("Note", xss)],
    )
    assert "<script>" not in u_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in u_html
