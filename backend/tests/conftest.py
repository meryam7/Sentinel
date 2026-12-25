"""Integration tests run against real PostgreSQL: tenant isolation, upserts and JSONB are not worth faking.

Set TEST_DATABASE_URL to a server where a database may be created. The database named in it is dropped and
recreated, so its name must contain "test".
"""
import os
import tempfile
from pathlib import Path

URL = os.environ.get("TEST_DATABASE_URL", "postgresql+psycopg://sentinel:sentinel@localhost:5432/sentinel_test")
os.environ.update(DATABASE_URL=URL, REDIS_URL="", SECRET_KEY="test-secret-key-that-is-long-enough-000",
                  UPLOAD_DIR=tempfile.mkdtemp(prefix="sentinel-test-"), RATE_LIMIT_ENABLED="false", MAX_UPLOAD_MB="1",
                  ENVIRONMENT="test")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, make_url, text  # noqa: E402

from app import tasks  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.core.ratelimit import memory  # noqa: E402
from app.db import Base, get_engine, session_scope  # noqa: E402

PASSWORD = "correct horse battery"


@pytest.fixture(scope="session")
def database():
    from alembic.config import Config

    from alembic import command

    url = make_url(get_settings().database_url)
    assert "test" in url.database, "refusing to recreate a database whose name does not contain 'test'"
    admin = create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'DROP DATABASE IF EXISTS "{url.database}" WITH (FORCE)'))
        c.execute(text(f'CREATE DATABASE "{url.database}"'))
    config = Config(str(Path(__file__).parents[1] / "alembic.ini"))
    config.set_main_option("script_location", str(Path(__file__).parents[1] / "alembic"))
    command.upgrade(config, "head")
    yield
    get_engine().dispose()


@pytest.fixture
def client(database, monkeypatch):
    # Background work runs inline, so a test sees the finished result.
    for module in ("app.api.ingestion", "app.api.models"):
        monkeypatch.setattr(f"{module}.enqueue", lambda task, *args: task.run(*args))
    from app.main import app

    with TestClient(app) as c:
        yield c
    memory.clear()
    with session_scope() as db:
        db.execute(text("TRUNCATE " + ", ".join(t.name for t in Base.metadata.sorted_tables) + " CASCADE"))


class Account:
    """A signed-in person with a default organization and workspace."""

    def __init__(self, client: TestClient, email: str, org: str | None = None, **extra) -> None:
        body = {"email": email, "password": PASSWORD, "full_name": email.split("@")[0].title()}
        r = client.post("/api/auth/register", json=body | ({"organization_name": org} if org else {}) | extra)
        assert r.status_code == 201, r.text
        self.client, self.email = client, email
        self.token = r.json()["access_token"]
        self.headers = {"Authorization": f"Bearer {self.token}"}
        me = client.get("/api/auth/me", headers=self.headers).json()
        self.id = me["user"]["id"]
        self.org_id = me["memberships"][0]["org_id"]
        self.ws_id = me["memberships"][0]["workspaces"][0]["id"]
        self.org = f"/api/orgs/{self.org_id}"
        self.ws = f"{self.org}/workspaces/{self.ws_id}"

    def call(self, method: str, url: str, expect: int = 200, **kwargs):
        r = self.client.request(method, url, headers=self.headers, **kwargs)
        assert r.status_code == expect, f"{method} {url}: {r.status_code} {r.text}"
        return r.json() if r.content and "json" in r.headers.get("content-type", "") else r

    def upload(self, content: str | bytes, name: str = "test.log", expect: int = 202, **form):
        data = content.encode() if isinstance(content, str) else content
        job = self.call("POST", f"{self.ws}/ingestions", expect, files={"file": (name, data)}, data=form)
        return self.call("GET", f"{self.ws}/ingestions/{job['id']}") if expect == 202 else job


@pytest.fixture
def admin(client) -> Account:
    return Account(client, "admin@example.com", "Acme")


@pytest.fixture
def outsider(client) -> Account:
    return Account(client, "outsider@example.com", "Other")


@pytest.fixture
def analyst(client, admin) -> Account:
    invite = admin.call("POST", f"{admin.org}/invitations", 201, json={"email": "analyst@example.com"})
    return Account(client, "analyst@example.com", invitation_token=invite["token"])


def ssh_lines(ip: str, failures: int, start: int = 0, user: str = "root", success: bool = False) -> str:
    lines = [f"2026-11-10T03:{(start + i) // 60:02d}:{(start + i) % 60:02d}+00:00 web01 sshd[1]: Failed password for "
             f"{user} from {ip} port 5{i:03d} ssh2" for i in range(failures)]
    if success:
        t = start + failures
        lines.append(f"2026-11-10T03:{t // 60:02d}:{t % 60:02d}+00:00 web01 sshd[1]: Accepted password for {user} "
                     f"from {ip} port 5999 ssh2")
    return "\n".join(lines) + "\n"


__all__ = ["tasks"]
