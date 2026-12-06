"""K2 tests: plain-text-only admin/alert emails, user-supplied labeling, and link/domain defanging."""
from __future__ import annotations

import uuid

import pytest

from app.core.email_safety import defang_user_text
from app.db.models import EmailOutbox
from app.db.session import SessionLocal
from app.services.email import EmailDelivery, render_feedback_email
from app.services.notifications.admin_alerts import (
    enqueue_admin_chat_misuse_alert,
    enqueue_admin_feedback_alert,
    enqueue_admin_new_signup,
    enqueue_admin_portal_login,
    enqueue_admin_sos_alert,
    enqueue_admin_user_login,
)
from app.services.notifications.outbox import process_outbox_batch


class _CaptureTransport:
    def __init__(self):
        self.sent: list[dict] = []

    def send(
        self,
        to_address: str,
        subject: str,
        body: str,
        html_body: str | None = None,
        reply_to: str | None = None,
        from_address: str | None = None,
        idempotency_key: str | None = None,
    ) -> EmailDelivery:
        self.sent.append(
            {
                "to": to_address,
                "subject": subject,
                "body": body,
                "html": html_body,
                "from": from_address,
            }
        )
        return EmailDelivery("sent", provider="test")


@pytest.mark.parametrize(
    ("raw", "expected_present", "forbidden_substrings"),
    [
        ("evil.com", "evil[.]com", ["evil.com"]),
        ("sub.evil.co.uk", "sub[.]evil[.]co[.]uk", ["sub.evil", "evil.co", "co.uk"]),
        ("http://evil.com/login", "hxxp://evil[.]com/login", ["http://", "evil.com"]),
        ("https://phish.example/reset?a=1", "hxxps://phish[.]example/reset?a=1", ["https://", "phish.example"]),
        ("[click](http://evil.com)", "click (hxxp://evil[.]com)", ["http://", "evil.com", "[click]("]),
        ("http://103.31.107.63/payload", "hxxp://103[.]31[.]107[.]63/payload", ["http://", "103.31.107.63"]),
        ("tm.tomwhite2@gmail.com", "gmail[.]com", ["gmail.com"]),
    ],
)
def test_k2_defang_user_text_neutralizes_links_and_domains(raw, expected_present, forbidden_substrings):
    out = defang_user_text(raw)
    assert expected_present in out
    for forbidden in forbidden_substrings:
        assert forbidden not in out


def test_k2_defang_preserves_plain_coordinates_and_numbers():
    out = defang_user_text("Wave 1.8 m at 18.922000, 72.834700 (v1.4.1)")
    assert "1.8" in out
    assert "18.922000" in out
    assert "1.4.1" in out


def test_k2_defang_linear_time_on_adversarial_redos_inputs():
    import time

    payloads = [
        "[" + "[\\" * 10000,
        "[\\](" + "[(]((" * 10000,
        "0" + ".00" * 10000,
        "Visit evil.com. and sub.evil.co.uk and evil.com-foo",
    ]
    start = time.monotonic()
    outputs = [defang_user_text(p) for p in payloads]
    elapsed = time.monotonic() - start

    assert elapsed < 1.0, f"defang_user_text took too long ({elapsed:.3f}s) on adversarial inputs"
    assert outputs[2] == payloads[2]
    assert "evil[.]com." in outputs[3]
    assert "sub[.]evil[.]co[.]uk" in outputs[3]
    assert "evil[.]com-foo" in outputs[3]


def test_k2_all_admin_and_alert_emails_are_plain_text_labeled_and_defanged(monkeypatch):
    admin_inbox = "ops-k2@matsya.app"
    transport = _CaptureTransport()
    monkeypatch.setenv("ADMIN_NOTIFY_EMAIL", admin_inbox)
    monkeypatch.setenv("ADMIN_LOGIN_ALERTS", "all")
    monkeypatch.setattr("app.services.email.is_email_configured", lambda: True)
    monkeypatch.setattr("app.services.email.get_email_transport", lambda: transport)

    db = SessionLocal()
    try:
        db.query(EmailOutbox).delete()
        db.commit()

        uid = str(uuid.uuid4())
        # Even if legacy/corrupt data like "evil.com" or markdown/URL payloads reach admin alerts:
        enqueue_admin_new_signup(
            db,
            user_id=uid,
            name="evil.com",
            email="tm.tomwhite2@gmail.com",
            mobile_number="+447911123456",
            language="en",
            method="email_otp",
        )
        enqueue_admin_user_login(
            db,
            user_id=uid,
            name="evil.com",
            email="tm.tomwhite2@gmail.com",
            user_agent="Mozilla/5.0 Chrome/128.0 Windows",
            approx_location="PK",
            session_id=str(uuid.uuid4()),
        )
        enqueue_admin_portal_login(
            db,
            user_id=uid,
            name="evil.com",
            email="tm.tomwhite2@gmail.com",
            role="GOVERNMENT",
            user_agent="Mozilla/5.0 Firefox/128.0 Windows",
            approx_location="evil.com",
            ip_address="103.31.107.63",
            session_id=str(uuid.uuid4()),
        )
        enqueue_admin_sos_alert(
            db,
            sos_id="SOS-K2-001",
            reporter_name="evil.com",
            reporter_email="tm.tomwhite2@gmail.com",
            contact_phone="+447911123456",
            phone_verified=False,
            lat=18.922,
            lon=72.8347,
            accuracy_m=10.0,
            vessel_name="https://evil.com/boat",
            crew_count=2,
            emergency_nature="Engine failure",
            assigned_mrcc="MRCC Mumbai",
            notes="Visit [help](http://evil.com/phish) now",
        )
        enqueue_admin_feedback_alert(
            db,
            feedback_id=str(uuid.uuid4()),
            rating=3,
            message="Check https://evil.com and [x](http://phish.example) and evil.com",
            contact="tm.tomwhite2@gmail.com",
            user_id=uid,
            user_name="evil.com",
            user_email="tm.tomwhite2@gmail.com",
            page_path="/dashboard",
            language="en",
        )
        enqueue_admin_chat_misuse_alert(
            db,
            log_id=str(uuid.uuid4()),
            user_id=uid,
            user_name="evil.com",
            user_email="tm.tomwhite2@gmail.com",
            reason="abuse",
            excerpt="Go to http://evil.com/click or evil.com",
            flags_24h=3,
        )
        process_outbox_batch(db, transport=transport)
    finally:
        db.close()

    assert len(transport.sent) == 6
    for msg in transport.sent:
        assert msg["html"] is None, f"Expected plain-text-only email for {msg['subject']}"
        assert "(user-supplied)" in msg["body"], f"Missing (user-supplied) label in {msg['subject']}"
        assert "evil.com" not in msg["subject"], f"Undefanged domain in subject: {msg['subject']}"
        assert "evil.com" not in msg["body"], f"Undefanged domain in body of {msg['subject']}"
        assert "evil[.]com" in msg["body"], f"Expected defanged domain in body of {msg['subject']}"
        assert "http://evil" not in msg["body"]
        assert "https://evil" not in msg["body"]
        assert "phish.example" not in msg["body"]

    # Also verify support feedback renderer is strictly plain text, labeled, and defanged
    fb_subj, fb_text, fb_html = render_feedback_email(
        feedback_id="fb-k2-9999",
        rating=2,
        message="Click [here](https://evil.com/steal) or evil.com",
        contact="tm.tomwhite2@gmail.com",
        user_name="evil.com",
        user_email="tm.tomwhite2@gmail.com",
    )
    assert fb_html is None
    assert "(user-supplied)" in fb_text
    assert "evil.com" not in fb_text
    assert "evil[.]com" in fb_text
    assert "hxxps://evil[.]com/steal" in fb_text
    assert "gmail.com" not in fb_text
    assert "gmail[.]com" in fb_text
    assert "2/5" in fb_subj
