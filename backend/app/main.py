import logging
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from starlette.concurrency import run_in_threadpool

from app.api import auth, dashboard, detection, incidents, ingestion, models, notifications, orgs, overview, ws
from app.api.deps import DB
from app.core.config import get_settings
from app.core.middleware import BodyLimitMiddleware, SecurityHeadersMiddleware
from app.core.redis import get_redis
from app.core.static import Interface
from app.services.realtime import hub

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
settings = get_settings()

DESCRIPTION = """
Defensive analysis of imported logs. Sentinel reads files you upload; it never scans or contacts other systems.

Findings and anomaly scores mark activity for review. They are not verdicts.

Send the access token as `Authorization: Bearer <token>`. All data lives under
`/api/orgs/{org_id}/workspaces/{workspace_id}`; anything outside your organizations returns 404.
"""


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings.upload_dir.mkdir(parents=True, exist_ok=True)
    await hub.start()
    if not settings.redis_url:
        # Single-process mode: nothing can still be running after a restart.
        from app.tasks import recover

        try:
            await run_in_threadpool(recover.run, 0)
        except Exception:
            logging.getLogger(__name__).exception("Could not check for interrupted work")
    yield
    await hub.stop()


app = FastAPI(title="Sentinel API", version="1.0.0", description=DESCRIPTION, lifespan=lifespan,
              docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json")
app.add_middleware(BodyLimitMiddleware)
app.add_middleware(SecurityHeadersMiddleware)
if settings.cors_origins:
    app.add_middleware(CORSMiddleware, allow_origins=[o.strip() for o in settings.cors_origins.split(",")],
                       allow_credentials=True, allow_methods=["GET", "POST", "PATCH", "DELETE"],
                       allow_headers=["Authorization", "Content-Type", "X-Requested-With"])

api = APIRouter(prefix="/api")
for module_router in (auth.router, orgs.router, orgs.invitation_router, ingestion.router, detection.rules_router,
                      detection.router, models.router, incidents.router, dashboard.router, overview.router,
                      notifications.router):
    api.include_router(module_router)


@api.get("/health", tags=["Operations"])
def health(db: DB) -> dict:
    """Checks the database and, when configured, Redis."""
    try:
        db.execute(text("SELECT 1"))
        if client := get_redis():
            client.ping()
    except Exception as exc:
        raise HTTPException(503, "A dependency is unavailable.") from exc
    return {"status": "ok", "mode": "distributed" if settings.redis_url else "single-process"}


app.include_router(api)
app.include_router(ws.router)
if settings.static_dir:
    app.mount("/", Interface(directory=settings.static_dir, html=True))  # last: it matches every path
