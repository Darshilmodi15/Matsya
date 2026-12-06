"""K8 tests: RFC 9116 /.well-known/security.txt and SECURITY.md disclosure policy."""
from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_k8_security_txt_static_file_and_api_endpoint():
    sec_txt = REPO_ROOT / "frontend" / "public" / ".well-known" / "security.txt"
    assert sec_txt.is_file(), "Expected frontend/public/.well-known/security.txt"
    content = sec_txt.read_text(encoding="utf-8")
    assert "Contact: mailto:security@matsya.app" in content
    assert "Expires:" in content
    assert "Canonical: https://matsya.app/.well-known/security.txt" in content
    assert "Policy:" in content
    assert "no" in content.lower() and "bounty" in content.lower()

    client = TestClient(app)
    res = client.get("/.well-known/security.txt")
    assert res.status_code == 200
    assert "text/plain" in res.headers.get("content-type", "")
    assert "Contact: mailto:security@matsya.app" in res.text
    assert "bounty" in res.text.lower()


def test_k8_security_md_policy_contact_and_no_bounty():
    sec_md = REPO_ROOT / "SECURITY.md"
    assert sec_md.is_file()
    content = sec_md.read_text(encoding="utf-8")
    assert "security@matsya.app" in content
    assert "responsible disclosure" in content.lower()
    assert "no bug bounty" in content.lower() or "does not offer monetary bug bounties" in content.lower()
