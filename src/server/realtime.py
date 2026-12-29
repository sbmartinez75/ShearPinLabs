from __future__ import annotations

import asyncio
import json
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class _Subscriber:
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue[dict[str, Any]]
    agent_id: str | None  # None means admin/global listener


class RealtimeEventHub:
    """Thread-safe pub/sub broker bridging sync/async Control Plane routes to SSE & WebSockets.

    Enables sub-second delivery of:
    - `kill_switch` toggles to targeted edge agents
    - `policy_updated` notifications broadcast to all edge agents
    - `approval_resolved` notifications to the requesting agent
    - `approval_created` / `agent_heartbeat` live updates to Admin Dashboard streams
    """

    def __init__(self, max_queue_size: int = 128) -> None:
        self._lock = threading.Lock()
        self._agent_subs: dict[str, set[_Subscriber]] = {}
        self._admin_subs: set[_Subscriber] = set()
        self._max_queue_size = max_queue_size

    def subscribe_agent(
        self, agent_id: str, loop: asyncio.AbstractEventLoop | None = None
    ) -> _Subscriber:
        target_loop = loop or asyncio.get_running_loop()
        sub = _Subscriber(
            loop=target_loop,
            queue=asyncio.Queue(maxsize=self._max_queue_size),
            agent_id=agent_id,
        )
        with self._lock:
            self._agent_subs.setdefault(agent_id, set()).add(sub)
        return sub

    def subscribe_admin(
        self, loop: asyncio.AbstractEventLoop | None = None
    ) -> _Subscriber:
        target_loop = loop or asyncio.get_running_loop()
        sub = _Subscriber(
            loop=target_loop,
            queue=asyncio.Queue(maxsize=self._max_queue_size),
            agent_id=None,
        )
        with self._lock:
            self._admin_subs.add(sub)
        return sub

    def unsubscribe(self, sub: _Subscriber) -> None:
        with self._lock:
            if sub.agent_id is None:
                self._admin_subs.discard(sub)
            else:
                subs = self._agent_subs.get(sub.agent_id)
                if subs is not None:
                    subs.discard(sub)
                    if not subs:
                        self._agent_subs.pop(sub.agent_id, None)

    def _enqueue(self, sub: _Subscriber, message: dict[str, Any]) -> None:
        def _put() -> None:
            if sub.queue.full():
                try:
                    sub.queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                sub.queue.put_nowait(message)
            except asyncio.QueueFull:
                pass

        try:
            sub.loop.call_soon_threadsafe(_put)
        except RuntimeError:
            # Subscriber event loop already closed
            self.unsubscribe(sub)

    @staticmethod
    def _build_message(event_type: str, data: dict[str, Any]) -> dict[str, Any]:
        return {
            "event": event_type,
            "data": data,
            "ts": datetime.now(timezone.utc).isoformat(),
        }

    def publish_to_agent(
        self, agent_id: str, event_type: str, data: dict[str, Any]
    ) -> int:
        msg = self._build_message(event_type, data)
        with self._lock:
            targets = list(self._agent_subs.get(agent_id, ())) + list(self._admin_subs)
        for sub in targets:
            self._enqueue(sub, msg)
        return len(targets)

    def publish_broadcast(self, event_type: str, data: dict[str, Any]) -> int:
        msg = self._build_message(event_type, data)
        with self._lock:
            targets = [s for subs in self._agent_subs.values() for s in subs] + list(
                self._admin_subs
            )
        for sub in targets:
            self._enqueue(sub, msg)
        return len(targets)

    def publish_admin(self, event_type: str, data: dict[str, Any]) -> int:
        msg = self._build_message(event_type, data)
        with self._lock:
            targets = list(self._admin_subs)
        for sub in targets:
            self._enqueue(sub, msg)
        return len(targets)

    def stats(self) -> dict[str, int]:
        with self._lock:
            agent_connections = sum(len(s) for s in self._agent_subs.values())
            return {
                "connected_agents": len(self._agent_subs),
                "agent_streams": agent_connections,
                "admin_streams": len(self._admin_subs),
            }


def format_sse_frame(event_type: str, data: dict[str, Any]) -> str:
    """Format a single Server-Sent Events (SSE) frame."""
    payload = json.dumps(data, separators=(",", ":"))
    return f"event: {event_type}\ndata: {payload}\n\n"
