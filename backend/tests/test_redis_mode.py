"""The parts that behave differently once Redis connects several processes."""
import asyncio
import uuid

import fakeredis
import pytest
from fastapi import HTTPException

from app.core import ratelimit
from app.core.config import get_settings
from app.services import realtime


@pytest.fixture
def server(monkeypatch):
    server = fakeredis.FakeServer()
    client = fakeredis.FakeRedis(server=server)
    monkeypatch.setattr(realtime, "get_redis", lambda: client)
    monkeypatch.setattr(ratelimit, "get_redis", lambda: client)
    monkeypatch.setattr(realtime.aioredis, "from_url", lambda url: fakeredis.FakeAsyncRedis(server=server))
    monkeypatch.setattr(get_settings(), "redis_url", "redis://test")
    return server


def test_messages_cross_processes_and_stay_in_their_organization(server):
    mine, other = uuid.uuid4(), uuid.uuid4()

    async def scenario():
        hub = realtime.Hub()
        await hub.start()
        queue = hub.subscribe(str(mine))
        await asyncio.sleep(0.2)
        realtime.publish(other, "findings", count=9)
        realtime.publish(mine, "findings", count=1)  # as a worker does: only through Redis
        message = await asyncio.wait_for(queue.get(), 5)
        await asyncio.sleep(0.1)
        empty = queue.empty()
        await hub.stop()
        return message, empty

    message, empty = asyncio.run(scenario())
    assert message["org_id"] == str(mine) and message["data"] == {"count": 1}
    assert empty


def test_rate_limit_counts_in_redis(server, monkeypatch):
    monkeypatch.setattr(get_settings(), "rate_limit_enabled", True)
    monkeypatch.setattr(ratelimit.time, "time", lambda: 1000.0)
    for _ in range(3):
        ratelimit.hit("t", "a", 3, 60)
    with pytest.raises(HTTPException) as refused:
        ratelimit.hit("t", "a", 3, 60)
    assert refused.value.status_code == 429 and int(refused.value.headers["Retry-After"]) > 0
    ratelimit.hit("t", "b", 3, 60)
