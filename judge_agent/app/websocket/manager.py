"""
AXIOM Security Arena — WebSocket Connection Manager.

Production WebSocket manager with per-client async queues for
backpressure handling and JSON event broadcasting.
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from fastapi import WebSocket, WebSocketDisconnect

from app.core.config import get_settings
from app.core.logging_config import get_logger

logger = get_logger(__name__)


class ConnectionManager:
    """
    Manages WebSocket connections with per-client backpressure queues.

    Each connected client gets an asyncio.Queue for outbound messages.
    If a client's queue is full, the oldest message is dropped to
    prevent slow consumers from blocking broadcasts.
    """

    def __init__(self) -> None:
        settings = get_settings()
        self._max_queue_size = settings.websocket.max_queue_size
        self._heartbeat_interval = settings.websocket.heartbeat_interval
        self._connections: dict[str, WebSocket] = {}
        self._queues: dict[str, asyncio.Queue] = {}
        self._tasks: dict[str, asyncio.Task] = {}

    @property
    def connection_count(self) -> int:
        """Number of active connections."""
        return len(self._connections)

    async def connect(self, websocket: WebSocket, client_id: str,
                      *, already_accepted: bool = False) -> None:
        """Accept a new WebSocket connection."""
        if client_id in self._connections:
            previous = self._connections[client_id]
            self.disconnect(client_id)
            await previous.close(code=1000, reason="Replaced by a new connection")
        if not already_accepted:
            await websocket.accept()
        self._connections[client_id] = websocket
        self._queues[client_id] = asyncio.Queue(maxsize=self._max_queue_size)

        # Start the sender task for this client
        task = asyncio.create_task(self._sender_loop(client_id))
        self._tasks[client_id] = task

        logger.info("ws_connected", client_id=client_id, total=self.connection_count)

        # Send welcome message
        await self._enqueue(client_id, {
            "type": "connected",
            "client_id": client_id,
            "timestamp": time.time(),
        })

    def disconnect(self, client_id: str) -> None:
        """Remove a client connection and clean up resources."""
        # Cancel sender task
        if client_id in self._tasks:
            self._tasks[client_id].cancel()
            del self._tasks[client_id]

        self._connections.pop(client_id, None)
        self._queues.pop(client_id, None)

        logger.info("ws_disconnected", client_id=client_id, total=self.connection_count)

    async def broadcast(self, message: dict[str, Any]) -> None:
        """Broadcast a message to all connected clients."""
        message["timestamp"] = time.time()

        for client_id in list(self._connections.keys()):
            await self._enqueue(client_id, message)

    async def send_to(self, client_id: str, message: dict[str, Any]) -> None:
        """Send a message to a specific client."""
        message["timestamp"] = time.time()
        await self._enqueue(client_id, message)

    async def broadcast_evaluation_event(
        self, event_type: str, data: dict[str, Any]
    ) -> None:
        """Broadcast a structured evaluation event."""
        await self.broadcast({
            "type": "evaluation_event",
            "event": event_type,
            "data": data,
        })

    async def _enqueue(self, client_id: str, message: dict[str, Any]) -> None:
        """Enqueue a message for a client, dropping oldest if full."""
        queue = self._queues.get(client_id)
        if queue is None:
            return

        try:
            queue.put_nowait(message)
        except asyncio.QueueFull:
            # Drop oldest message to make room
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                queue.put_nowait(message)
            except asyncio.QueueFull:
                pass
            logger.warning("ws_queue_overflow", client_id=client_id)

    async def _sender_loop(self, client_id: str) -> None:
        """Continuously send queued messages to a client."""
        ws = self._connections.get(client_id)
        queue = self._queues.get(client_id)

        if not ws or not queue:
            return

        try:
            while True:
                message = await queue.get()
                try:
                    await ws.send_json(message)
                except Exception:
                    logger.warning("ws_send_failed", client_id=client_id)
                    self.disconnect(client_id)
                    return
        except asyncio.CancelledError:
            pass
