from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.middleware import SecurityHeadersMiddleware
from app.core.ratelimit import client_ip
from app.core.static import Interface


@pytest.fixture
def site(tmp_path):
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text("page")
    (tmp_path / "assets" / "app-1.js").write_text("code")
    (tmp_path.parent / "outside.txt").write_text("private")
    app = FastAPI()
    app.add_middleware(SecurityHeadersMiddleware)
    app.get("/api/health")(lambda: {"status": "ok"})
    app.mount("/", Interface(directory=tmp_path, html=True))
    return TestClient(app)


def test_pages_get_the_interface_and_its_policy(site):
    for path in ("/", "/incidents/42"):
        r = site.get(path)
        assert (r.status_code, r.text, r.headers["cache-control"]) == (200, "page", "no-cache")
        assert "script-src 'self'" in r.headers["content-security-policy"]


def test_assets_are_cached_and_missing_ones_are_not_replaced(site):
    assert "immutable" in site.get("/assets/app-1.js").headers["cache-control"]
    missing = site.get("/assets/gone.js")
    assert (missing.status_code, missing.headers["cache-control"]) == (404, "no-cache")


def test_api_paths_never_return_the_page(site):
    assert site.get("/api/health").headers["cache-control"] == "no-store"
    assert site.get("/api/unknown").status_code == 404


def test_files_outside_the_folder_are_not_served(site):
    assert "private" not in site.get("/%2e%2e/outside.txt").text


def test_visitor_address_header_is_used_only_when_configured(monkeypatch):
    request = SimpleNamespace(client=SimpleNamespace(host="10.0.0.1"), headers={"CF-Connecting-IP": "203.0.113.9"})
    assert client_ip(request) == "10.0.0.1"
    monkeypatch.setattr(get_settings(), "client_ip_header", "CF-Connecting-IP")
    assert client_ip(request) == "203.0.113.9"
    request.headers = {"CF-Connecting-IP": "nonsense"}
    assert client_ip(request) == "10.0.0.1"
