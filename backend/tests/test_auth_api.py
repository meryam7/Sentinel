import time
from types import SimpleNamespace

import pytest

from app.core.config import get_settings
from tests.conftest import PASSWORD, Account

HEADER = {"X-Requested-With": "sentinel"}


def test_register_login_me(client, admin):
    r = client.post("/api/auth/login", json={"email": "ADMIN@example.com", "password": PASSWORD})
    assert r.status_code == 200
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/api/auth" in cookie
    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {r.json()['access_token']}"}).json()
    assert me["memberships"][0]["role"] == "admin" and "password_hash" not in me["user"]


def test_login_failures_look_the_same(client, admin):
    wrong = client.post("/api/auth/login", json={"email": admin.email, "password": "wrong"})
    unknown = client.post("/api/auth/login", json={"email": "nobody@example.com", "password": "wrong"})
    assert wrong.status_code == unknown.status_code == 401 and wrong.json() == unknown.json()
    actions = [a["action"] for a in admin.call("GET", f"{admin.org}/audit")["items"]]
    assert "auth.login_failed" in actions


@pytest.mark.parametrize("body", [
    {"password": "short"}, {"email": "not-an-email"}, {"organization_name": ""}, {"role": "admin"}])
def test_registration_validation(client, body):
    base = {"email": "a@example.com", "password": PASSWORD, "full_name": "A", "organization_name": "O"}
    assert client.post("/api/auth/register", json=base | body).status_code == 422


def test_duplicate_email(client, admin):
    r = client.post("/api/auth/register", json={"email": "Admin@example.com", "password": PASSWORD, "full_name": "A",
                                                "organization_name": "O"})
    assert r.status_code == 409


def test_refresh_rotation_and_reuse(client, admin, monkeypatch):
    old = client.cookies["sentinel_refresh"]
    assert client.post("/api/auth/refresh").status_code == 401, "header is required"
    assert client.post("/api/auth/refresh", headers=HEADER).status_code == 200
    new = client.cookies["sentinel_refresh"]
    assert new != old

    def replay(token):
        client.cookies.clear()
        return client.post("/api/auth/refresh", headers=HEADER | {"Cookie": f"sentinel_refresh={token}"}).status_code

    assert replay(old) == 401
    from datetime import timedelta

    from sqlalchemy import update

    from app.db import session_scope
    from app.models import RefreshToken

    with session_scope() as db:  # move the rotation outside the grace period
        db.execute(update(RefreshToken).where(RefreshToken.revoked_at.is_not(None)).values(
            revoked_at=RefreshToken.revoked_at - timedelta(minutes=1)))
    assert replay(old) == 401
    assert replay(new) == 401, "reuse revokes the whole session"


def test_password_change_ends_other_sessions(client, admin):
    other = client.post("/api/auth/login", json={"email": admin.email, "password": PASSWORD}).json()["access_token"]
    admin.call("POST", "/api/auth/me/password", 400, json={"current_password": "x", "new_password": "another long one"})
    fresh = admin.call("POST", "/api/auth/me/password",
                       json={"current_password": PASSWORD, "new_password": "another long one"})
    for token, code in ((other, 401), (admin.token, 401), (fresh["access_token"], 200)):
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == code


def test_logout_revokes_refresh(client, admin):
    token = client.cookies["sentinel_refresh"]
    assert client.post("/api/auth/logout").status_code == 204
    assert client.post("/api/auth/refresh", headers=HEADER | {"Cookie": f"sentinel_refresh={token}"}).status_code == 401


def test_forged_and_unsigned_tokens(client, admin):
    import jwt

    claims = jwt.decode(admin.token, options={"verify_signature": False})
    for token in (jwt.encode(claims, "x" * 40, "HS256"), jwt.encode(claims, None, "none"),
                  jwt.encode(claims | {"typ": "other"}, get_settings().secret_key, "HS256"),
                  jwt.encode(claims | {"exp": time.time() - 5}, get_settings().secret_key, "HS256"), "junk"):
        assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_login_rate_limit(client, admin, monkeypatch):
    monkeypatch.setattr(get_settings(), "rate_limit_enabled", True)
    # A fixed clock keeps every attempt in one window.
    monkeypatch.setattr("app.core.ratelimit.time", SimpleNamespace(time=lambda: 1_800_000_000.0))
    codes = [client.post("/api/auth/login", json={"email": admin.email, "password": "no"}).status_code
             for _ in range(12)]
    assert codes[0] == 401 and codes[-1] == 429


def test_invitation_rules(client, admin):
    invite = admin.call("POST", f"{admin.org}/invitations", 201, json={"email": "new@example.com"})
    body = {"email": "thief@example.com", "password": PASSWORD, "full_name": "T", "invitation_token": invite["token"]}
    assert client.post("/api/auth/register", json=body).status_code == 400
    joined = Account(client, "new@example.com", invitation_token=invite["token"])
    assert joined.org_id == admin.org_id
    body["email"] = "new2@example.com"
    assert client.post("/api/auth/register", json=body).status_code == 400, "single use"
    assert "token" not in admin.call("GET", f"{admin.org}/invitations").__str__()


def test_existing_user_accepts_invitation(client, admin, outsider):
    invite = admin.call("POST", f"{admin.org}/invitations", 201, json={"email": outsider.email, "role": "admin"})
    outsider.call("POST", f"/api/invitations/{invite['token']}/accept", 204)
    assert len(outsider.call("GET", "/api/auth/me")["memberships"]) == 2


ADMIN_ONLY = [
    ("PATCH", "{org}", {"name": "x"}), ("POST", "{org}/workspaces", {"name": "x"}), ("GET", "{org}/audit", None),
    ("POST", "{org}/invitations", {"email": "x@example.com"}), ("GET", "{org}/invitations", None),
    ("POST", "{org}/rules", {"type": "failed_logins", "name": "x", "severity": "low"}),
    ("POST", "{ws}/models/train", {}), ("POST", "{ws}/detections/run", None),
    ("DELETE", "{ws}?confirm=Default", None),
]


@pytest.mark.parametrize(("method", "url", "body"), ADMIN_ONLY)
def test_analysts_cannot_administer(analyst, method, url, body):
    analyst.call(method, url.format(org=analyst.org, ws=analyst.ws), 403, json=body)


def test_last_admin_is_protected(admin, analyst):
    admin.call("PATCH", f"{admin.org}/members/{admin.id}", 409, json={"role": "analyst"})
    admin.call("DELETE", f"{admin.org}/members/{admin.id}", 409)
    admin.call("PATCH", f"{admin.org}/members/{analyst.id}", 204, json={"role": "admin"})
    admin.call("DELETE", f"{admin.org}/members/{admin.id}", 204)
    admin.call("GET", admin.org, 404)


def test_workspaces_and_settings(admin):
    ws = admin.call("POST", f"{admin.org}/workspaces", 201, json={"name": "Staging"})
    admin.call("POST", f"{admin.org}/workspaces", 409, json={"name": "Staging"})
    admin.call("DELETE", f"{admin.org}/workspaces/{ws['id']}?confirm=wrong", 400)
    admin.call("DELETE", f"{admin.org}/workspaces/{ws['id']}?confirm=Staging", 204)
    admin.call("DELETE", f"{admin.ws}?confirm=Default", 409)
    admin.call("PATCH", admin.org, json={"settings": {"alert_min_severity": "high", "alert_min_findings": 2}})
    assert admin.call("GET", admin.org)["settings"]["alert_min_severity"] == "high"
    assert admin.call("PATCH", "/api/auth/me", json={"settings": {"theme": "dark"}})["settings"]["theme"] == "dark"
