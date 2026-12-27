import io
import json
import re
import urllib.error
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import select, update

from app.core.config import get_settings
from app.db import session_scope
from app.models import PasswordReset
from app.services import mail, password_reset
from tests.conftest import PASSWORD, Account

NEW = "a brand new password"


@pytest.fixture
def outbox(monkeypatch):
    sent = []
    monkeypatch.setattr(get_settings(), "brevo_api_key", "key")
    monkeypatch.setattr(get_settings(), "mail_from", "sender@example.com")
    monkeypatch.setattr(mail, "send", lambda to, subject, text, html: sent.append((to, text, html)))
    return sent


def forgot(client, email, expect=202):
    r = client.post("/api/auth/password/forgot", json={"email": email})
    assert r.status_code == expect, r.text
    return r


def reset(client, email, code, password=NEW):
    return client.post("/api/auth/password/reset", json={"email": email, "code": code, "new_password": password})


def code_in(message):
    return re.search(r"code is (\d{6})", message[1]).group(1)


def other_than(code):
    return f"{(int(code) + 1) % 10**6:06d}"


def login(client, email, password):
    return client.post("/api/auth/login", json={"email": email, "password": password}).status_code


def test_reset_changes_password_and_ends_sessions(client, admin, outbox):
    forgot(client, "ADMIN@example.com")
    to, text, html = outbox[0]
    code = code_in(outbox[0])
    assert to == admin.email and code in html
    assert reset(client, admin.email, code).status_code == 204
    assert login(client, admin.email, PASSWORD) == 401 and login(client, admin.email, NEW) == 200
    assert client.get("/api/auth/me", headers=admin.headers).status_code == 401, "old session must end"
    assert reset(client, admin.email, code, "yet another password").status_code == 400, "codes work once"
    token = client.post("/api/auth/login", json={"email": admin.email, "password": NEW}).json()["access_token"]
    log = client.get(f"{admin.org}/audit", headers={"Authorization": f"Bearer {token}"}).json()["items"]
    assert {"auth.password_reset_requested", "auth.password_reset"} <= {a["action"] for a in log}
    assert code not in json.dumps(log)


def test_unknown_accounts_look_the_same(client, admin, outbox):
    known, unknown = forgot(client, admin.email), forgot(client, "nobody@example.com")
    assert known.content == unknown.content and [m[0] for m in outbox] == [admin.email]
    wrong = reset(client, admin.email, other_than(code_in(outbox[0])))
    missing = reset(client, "nobody@example.com", "123456")
    assert wrong.status_code == missing.status_code == 400 and wrong.json() == missing.json()


def test_guessing_blocks_the_code(client, admin, outbox):
    forgot(client, admin.email)
    code = code_in(outbox[0])
    for _ in range(password_reset.MAX_ATTEMPTS):
        assert reset(client, admin.email, other_than(code)).status_code == 400
    assert reset(client, admin.email, code).status_code == 400
    assert login(client, admin.email, PASSWORD) == 200


def test_expired_replaced_and_foreign_codes_fail(client, admin, outbox):
    other = Account(client, "other@example.com", "Other")
    forgot(client, admin.email)
    forgot(client, admin.email)
    first, second = map(code_in, outbox)
    if first != second:
        assert reset(client, admin.email, first).status_code == 400
    assert reset(client, other.email, second).status_code == 400
    with session_scope() as db:
        db.execute(update(PasswordReset).values(expires_at=datetime.now(UTC) - timedelta(seconds=1)))
    assert reset(client, admin.email, second).status_code == 400


def test_changing_the_password_cancels_codes(client, admin, outbox):
    forgot(client, admin.email)
    admin.call("POST", "/api/auth/me/password", json={"current_password": PASSWORD, "new_password": NEW})
    assert reset(client, admin.email, code_in(outbox[0]), "yet another password").status_code == 400


def test_code_is_not_stored_and_weak_input_is_refused(client, admin, outbox):
    forgot(client, admin.email)
    code = code_in(outbox[0])
    with session_scope() as db:
        assert code not in db.scalar(select(PasswordReset.code_hash))[:6]
    assert reset(client, admin.email, code, "short").status_code == 422
    assert reset(client, admin.email, "12345a").status_code == 422
    assert reset(client, admin.email, code).status_code == 204, "a refused password must not use up the code"


def test_limits(client, admin, outbox, monkeypatch):
    for _ in range(password_reset.MAX_PER_DAY + 2):
        forgot(client, admin.email)
    assert len(outbox) == password_reset.MAX_PER_DAY
    monkeypatch.setattr(get_settings(), "rate_limit_enabled", True)
    monkeypatch.setattr("app.core.ratelimit.time", SimpleNamespace(time=lambda: 1_800_000_000.0))
    for _ in range(3):
        forgot(client, "nobody@example.com")
    forgot(client, "nobody@example.com", 429)


def test_without_mail_settings_the_answer_is_clear(client, admin):
    assert "not set up" in forgot(client, admin.email, 503).json()["detail"]


def test_brevo_request(client, admin, monkeypatch, caplog):
    monkeypatch.setattr(get_settings(), "brevo_api_key", " secret-key\n")
    monkeypatch.setattr(get_settings(), "mail_from", "sender@example.com")
    calls = []

    def accept(request, **_):
        calls.append(request)
        return io.BytesIO()

    monkeypatch.setattr("urllib.request.urlopen", accept)
    forgot(client, admin.email)
    body = json.loads(calls[0].data)
    assert calls[0].full_url == mail.BREVO and calls[0].get_header("Api-key") == "secret-key"
    assert body["sender"]["email"] == "sender@example.com" and body["to"] == [{"email": admin.email}]


def test_resend_request_and_refusal(client, admin, monkeypatch, caplog):
    monkeypatch.setattr(get_settings(), "resend_api_key", " secret-key\n")
    calls = []

    def accept(request, **_):
        calls.append(request)
        return io.BytesIO()

    monkeypatch.setattr("urllib.request.urlopen", accept)
    forgot(client, admin.email)
    body = json.loads(calls[0].data)
    assert calls[0].full_url == mail.RESEND and calls[0].get_header("Authorization") == "Bearer secret-key"
    assert calls[0].get_header("User-agent") and body["to"] == [admin.email]
    assert body["from"] == f"Sentinel <{mail.RESEND_TEST_SENDER}>"

    def refuse(request, **_):
        raise urllib.error.HTTPError(request.full_url, 401, "no", {}, io.BytesIO(b"unauthorized"))

    monkeypatch.setattr("urllib.request.urlopen", refuse)
    forgot(client, admin.email)
    assert "service refused" in caplog.text and "secret-key" not in caplog.text
