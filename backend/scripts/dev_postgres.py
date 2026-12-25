"""Runs an embedded PostgreSQL for machines without Docker, and prints its URL.

    python -m scripts.dev_postgres [data directory]

Keep it running in its own terminal; Ctrl+C stops it. Development only.
"""
import sys
import time
from pathlib import Path

import pgserver

if __name__ == "__main__":
    data = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.home() / ".sentinel" / "pgdata"
    data.parent.mkdir(parents=True, exist_ok=True)
    server = pgserver.get_server(data, cleanup_mode="stop")
    if "sentinel" not in server.psql("SELECT datname FROM pg_database"):
        server.psql("CREATE DATABASE sentinel")
    print(f"DATABASE_URL={server.get_uri('sentinel')}", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
