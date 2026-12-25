"""Fan-out of small change messages to browsers. Messages carry identifiers and counts, never log content."""
import asyncio
import json
import logging
import uuid
from collections import defaultdict

import redis.asyncio as aioredis

from app.core.config import get_settings
from app.core.redis import get_redis

log = logging.getLogger(__name__)
CHANNEL = "sentinel:events"


class Hub:
    def __init__(self) -> None:
        self._queues: dict[str, set[asyncio.Queue]] = defaultdict(set)
        self._loop: asyncio.AbstractEventLoop | None = None
        self._task: asyncio.Task | None = None

    async def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        if get_settings().redis_url:
            self._task = asyncio.create_task(self._listen())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
        self._loop = None

    def subscribe(self, org_id: str) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(maxsize=100)
        self._queues[org_id].add(queue)
        return queue

    def unsubscribe(self, org_id: str, queue: asyncio.Queue) -> None:
        self._queues[org_id].discard(queue)
        if not self._queues[org_id]:
            del self._queues[org_id]

    def deliver(self, message: dict) -> None:
        for queue in list(self._queues.get(message["org_id"], ())):
            if queue.full():
                queue.get_nowait()  # a slow client loses the oldest hint; the next one still refreshes it
            queue.put_nowait(message)

    def deliver_threadsafe(self, message: dict) -> None:
        if self._loop and not self._loop.is_closed():
            self._loop.call_soon_threadsafe(self.deliver, message)

    async def _listen(self) -> None:
        while True:
            try:
                client = aioredis.from_url(get_settings().redis_url)
                async with client.pubsub() as pubsub:
                    await pubsub.subscribe(CHANNEL)
                    async for item in pubsub.listen():
                        if item["type"] == "message":
                            self.deliver(json.loads(item["data"]))
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("Realtime listener lost Redis; retrying")
                await asyncio.sleep(2)


hub = Hub()


def publish(org_id: uuid.UUID, kind: str, workspace_id: uuid.UUID | None = None, user_id: uuid.UUID | None = None,
            **data) -> None:
    """Call after commit, so that a client that refetches sees the new state."""
    message = {"type": kind, "org_id": str(org_id), "workspace_id": str(workspace_id) if workspace_id else None,
               "user_id": str(user_id) if user_id else None, "data": data}
    try:
        if client := get_redis():
            client.publish(CHANNEL, json.dumps(message, default=str))
        else:
            hub.deliver_threadsafe(json.loads(json.dumps(message, default=str)))
    except Exception:
        log.exception("Could not publish a realtime message")
