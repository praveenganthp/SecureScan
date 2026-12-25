import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.models import Organization, User
from app.models.enums import UserRole
from app.security.encryption import decrypt_json, encrypt_json
from app.security.passwords import hash_password, verify_password
from app.security.redaction import format_sanitized_http_request, redact_text
from app.security.scope import check_url_in_scope, DEFAULT_DESTRUCTIVE_EXCLUSIONS
from app.security.ssrf import SSRFBlockedError, validate_redirect_destination, validate_target_url


def test_password_hashing_and_encryption():
    pw = "Correct-Horse-Battery-Staple-99!"
    hashed = hash_password(pw)
    assert hashed != pw
    assert verify_password(pw, hashed) is True
    assert verify_password("wrong", hashed) is False

    bundle = {"username": "secuser", "password": "super-secret-password", "bearer_token": "tok_123456"}
    cipher = encrypt_json(bundle)
    assert "super-secret-password" not in cipher
    assert "tok_123456" not in cipher
    assert decrypt_json(cipher) == bundle


def test_secret_redaction():
    raw = "Authorization: Bearer secret_jwt_token_abc\nCookie: sessionid=xyz987\n?api_key=mykey123"
    redacted = redact_text(raw, known_secrets=["mycustomsecret"])
    assert "secret_jwt_token_abc" not in redacted
    assert "xyz987" not in redacted
    assert "mykey123" not in redacted
    assert "[REDACTED]" in redacted

    req_txt = format_sanitized_http_request(
        "POST",
        "https://app.example.com/login?token=abc123",
        {"Authorization": "Bearer secret999", "X-Custom": "ok"},
        body='{"password":"Password123!","user":"alice"}',
        known_secrets=["Password123!"],
    )
    assert "secret999" not in req_txt
    assert "abc123" not in req_txt
    assert "Password123!" not in req_txt


def test_ssrf_protection_blocks_metadata_private_and_schemes():
    for bad in (
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8000/",
        "http://localhost:8080/",
        "http://10.0.0.5/",
        "file:///etc/passwd",
        "https://user:pass@example.com/",
    ):
        with pytest.raises(SSRFBlockedError):
            validate_target_url(bad, allow_local_override=False)

    # Even with ALLOW_LOCAL_SCAN_TARGETS=True, cloud metadata IP MUST remain blocked
    with pytest.raises(SSRFBlockedError):
        validate_target_url("http://169.254.169.254/latest/meta-data/", allow_local_override=True)

    # Localhost allowed only when explicitly opted-in and allowlisted
    ok = validate_target_url("http://127.0.0.1:9000/app", allow_local_override=True)
    assert ok.is_local_target is True
    assert ok.hostname == "127.0.0.1"

    # Redirect leaving approved domain must fail
    with pytest.raises(SSRFBlockedError):
        validate_redirect_destination(
            "http://127.0.0.1:9000/start",
            "https://evil-thirdparty.example/phish",
            allowed_domains=["127.0.0.1"],
            allow_local_override=True,
        )


def test_scope_filtering_and_destructive_exclusions():
    in_sc, _ = check_url_in_scope(
        "https://staging.example.com/dashboard",
        approved_domains=["staging.example.com"],
        exclude_patterns=DEFAULT_DESTRUCTIVE_EXCLUSIONS,
    )
    assert in_sc is True

    for dangerous in (
        "https://staging.example.com/logout",
        "https://staging.example.com/account/delete",
        "https://staging.example.com/checkout/confirm",
        "https://other-domain.com/dashboard",
    ):
        allowed, _ = check_url_in_scope(
            dangerous,
            approved_domains=["staging.example.com"],
            exclude_patterns=DEFAULT_DESTRUCTIVE_EXCLUSIONS,
        )
        assert allowed is False


def test_rbac_and_tenant_isolation(client: TestClient, db_session: Session):
    # Setup Org A via bootstrap
    res = client.post(
        "/api/v1/auth/setup",
        json={
            "organization_name": "Org Alpha",
            "full_name": "Alpha Admin",
            "email": "admin@alpha.example.com",
            "password": "StrongPassword!123",
        },
    )
    assert res.status_code == 201

    login_a = client.post("/api/v1/auth/login", json={"email": "admin@alpha.example.com", "password": "StrongPassword!123"}).json()
    hdr_a = {"Authorization": f"Bearer {login_a['access_token']}"}

    # Create Auditor user in Org A
    u_res = client.post(
        "/api/v1/settings/users",
        headers=hdr_a,
        json={
            "email": "auditor@alpha.example.com",
            "full_name": "Alpha Auditor",
            "password": "StrongPassword!123",
            "role": "auditor",
        },
    )
    assert u_res.status_code == 201
    aud_login = client.post("/api/v1/auth/login", json={"email": "auditor@alpha.example.com", "password": "StrongPassword!123"}).json()
    hdr_aud = {"Authorization": f"Bearer {aud_login['access_token']}"}

    # Auditor cannot create project
    deny = client.post(
        "/api/v1/projects",
        headers=hdr_aud,
        json={"name": "Unauthorized Proj", "environment": "staging", "target_domains": ["example.com"]},
    )
    assert deny.status_code == 403

    # Admin creates Project A
    proj_res = client.post(
        "/api/v1/projects",
        headers=hdr_a,
        json={"name": "Alpha App", "environment": "staging", "target_domains": ["127.0.0.1"]},
    )
    assert proj_res.status_code == 201
    proj_id = proj_res.json()["id"]

    # Create separate Org B admin directly in DB to verify tenant isolation
    org_b = Organization(name="Org Beta", slug="org-beta")
    db_session.add(org_b)
    db_session.flush()
    user_b = User(
        organization_id=org_b.id,
        email="admin@beta.example.com",
        full_name="Beta Admin",
        password_hash=hash_password("StrongPassword!123"),
        role=UserRole.ORG_ADMIN,
    )
    db_session.add(user_b)
    db_session.commit()

    login_b = client.post("/api/v1/auth/login", json={"email": "admin@beta.example.com", "password": "StrongPassword!123"}).json()
    hdr_b = {"Authorization": f"Bearer {login_b['access_token']}"}

    # Org B admin cannot access Org A's project
    cross = client.get(f"/api/v1/projects/{proj_id}", headers=hdr_b)
    assert cross.status_code == 404
