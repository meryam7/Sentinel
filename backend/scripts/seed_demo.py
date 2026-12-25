"""Creates a demonstration account through the public API and imports the sample logs.

    python -m scripts.seed_demo [--url http://localhost:8000] [--samples ../samples]

Only what a user could do in the interface happens here: detections come from the real pipeline.
"""
import argparse
import secrets
import ssl
import sys
import time
from pathlib import Path

import httpx

FILES = ["access.log", "firewall.log", "application.jsonl", "sso_logins.csv", "auth.log"]


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--url", default="http://localhost:8000")
    p.add_argument("--samples", type=Path, default=Path("../samples"))
    p.add_argument("--email", default="demo@example.com")
    p.add_argument("--password", default=None, help="generated and printed when omitted")
    p.add_argument("--timeout", type=int, default=120, help="seconds to wait for each file; raise it on small hosts")
    a = p.parse_args()
    password = a.password or secrets.token_urlsafe(12)
    # The system trust store, so that networks with their own certificate authority work too.
    http = httpx.Client(base_url=a.url, timeout=60, verify=ssl.create_default_context())

    def call(method: str, url: str, **kwargs):
        r = http.request(method, url, **kwargs)
        if r.is_error:
            sys.exit(f"{method} {url}: {r.status_code} {r.text}")
        return r.json()

    def wait(url: str, running: set[str]):
        for _ in range(a.timeout * 2):
            item = call("GET", url)
            item = item[0] if isinstance(item, list) else item
            if item["status"] not in running:
                return item
            time.sleep(0.5)
        sys.exit(f"Timed out waiting for {url}. Is the worker running?")

    token = call("POST", "/api/auth/register", json={
        "email": a.email, "password": password, "full_name": "Demo Admin", "organization_name": "Demo Organization"})
    http.headers["Authorization"] = f"Bearer {token['access_token']}"
    org = call("GET", "/api/auth/me")["memberships"][0]
    ws = f"/api/orgs/{org['org_id']}/workspaces/{org['workspaces'][0]['id']}"
    for name in FILES:
        with (a.samples / name).open("rb") as fh:
            job = call("POST", f"{ws}/ingestions", files={"file": (name, fh)})
        job = wait(f"{ws}/ingestions/{job['id']}", {"queued", "processing", "detecting"})
        print(f"{name}: {job['status']}, {job['accepted']} stored, {job['invalid']} invalid, "
              f"{job['report'].get('detection', {}).get('findings', 0)} findings {job['error'] or ''}")
    call("POST", f"{ws}/models/train", json={})
    model = wait(f"{ws}/models", {"training"})
    print(f"model v{model['version']}: {model['status']} {model['error'] or ''}")
    print(f"\nSign in as {a.email} with password: {password}")


if __name__ == "__main__":
    main()
