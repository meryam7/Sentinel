import asyncio
import time
import uuid

import jwt
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool

from app.api.deps import user_from_token
from app.core.config import get_settings
from app.core.security import decode_access_token
from app.db import session_scope
from app.models import Membership
from app.services.realtime import hub

router = APIRouter()
UNAUTHORIZED, EXPIRED = 4401, 4408
RECHECK_SECONDS = 60


def _authorized(token: str, org_id: uuid.UUID) -> uuid.UUID | None:
    with session_scope() as db:
        user = user_from_token(db, token)
        if user and db.scalar(select(Membership.id).where(Membership.org_id == org_id,
                                                          Membership.user_id == user.id)):
            return user.id
    return None


def _origin_allowed(ws: WebSocket) -> bool:
    origin = ws.headers.get("origin")
    if not origin:
        return True  # not a browser
    allowed = {o.strip() for o in get_settings().cors_origins.split(",") if o.strip()}
    return origin in allowed or origin.split("://", 1)[-1] == ws.headers.get("host")


@router.websocket("/api/ws")
async def updates(ws: WebSocket) -> None:
    """The first message must be {"token": ..., "org_id": ...}: tokens in URLs end up in proxy logs."""
    await ws.accept()
    if not _origin_allowed(ws):
        return await ws.close(UNAUTHORIZED)
    try:
        hello = await asyncio.wait_for(ws.receive_json(), timeout=10)
        token, org_id = str(hello["token"]), uuid.UUID(str(hello["org_id"]))
        expires = decode_access_token(token)["exp"]
    except (TimeoutError, WebSocketDisconnect):
        return None
    except (ValueError, KeyError, TypeError, jwt.PyJWTError):
        return await ws.close(UNAUTHORIZED)
    user_id = await run_in_threadpool(_authorized, token, org_id)
    if user_id is None:
        return await ws.close(UNAUTHORIZED)

    queue = hub.subscribe(str(org_id))
    closed = asyncio.create_task(_until_closed(ws))
    pending = None
    try:
        await ws.send_json({"type": "ready"})
        checked = time.monotonic()
        while not closed.done():
            if time.time() >= expires:
                return await ws.close(EXPIRED)
            if time.monotonic() - checked > RECHECK_SECONDS:
                # Membership can be revoked while the socket is open.
                if await run_in_threadpool(_authorized, token, org_id) is None:
                    return await ws.close(UNAUTHORIZED)
                checked = time.monotonic()
            pending = pending or asyncio.create_task(queue.get())
            await asyncio.wait({pending, closed}, timeout=15, return_when=asyncio.FIRST_COMPLETED)
            if pending.done():
                message, pending = pending.result(), None
                if message["user_id"] in (None, str(user_id)):
                    await ws.send_json({k: message[k] for k in ("type", "workspace_id", "data")})
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        hub.unsubscribe(str(org_id), queue)
        closed.cancel()
        if pending:
            pending.cancel()


async def _until_closed(ws: WebSocket) -> None:
    try:
        while True:
            await ws.receive_text()
    except (WebSocketDisconnect, RuntimeError, KeyError):
        return
