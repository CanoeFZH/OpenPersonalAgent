"""Reusable IMConnector base class for polling and webhook-driven IM adapters."""
from __future__ import annotations

from abc import ABC, abstractmethod
import signal
import sys
import threading
import time
from typing import Iterable

from .client import IMGatewayError, OpenPersonalAgentClient
from .types import AgentReply, ConnectorInfo, InboundMessage, OutboxMessage


class IMConnector(ABC):
    """Base class that handles connector registration, inbound dispatch, and proactive outbox delivery.

    To add a new IM platform in ~30 lines:
      1. Subclass `IMConnector` and set `connector_id`, `platform`, `display_name`, `capabilities`.
      2. Implement `send_text(self, recipient_id, text, *, reply_to=None)`.
      3. Either implement `poll_inbound(self)` for polling platforms, or call `self.handle_inbound(msg)`
         from your platform's webhook/websocket callback.
    """

    connector_id: str = 'custom'
    platform: str = 'custom'
    display_name: str = 'Custom IM'
    capabilities: tuple[str, ...] = ('text', 'push_outbox')

    def __init__(
        self,
        client: OpenPersonalAgentClient,
        *,
        connector_id: str | None = None,
        display_name: str | None = None,
        webhook_url: str = '',
        webhook_secret: str = '',
        metadata: dict | None = None,
    ):
        self.client = client
        if connector_id:
            self.connector_id = connector_id
        if display_name:
            self.display_name = display_name
        self.webhook_url = webhook_url
        self.webhook_secret = webhook_secret
        self.metadata = dict(metadata or {})

    def register(self) -> ConnectorInfo:
        """Register or refresh this connector's capabilities in OpenPersonalAgent."""
        return self.client.register_connector(
            self.connector_id,
            platform=self.platform,
            display_name=self.display_name,
            capabilities=list(self.capabilities),
            webhook_url=self.webhook_url,
            webhook_secret=self.webhook_secret,
            metadata=self.metadata,
        )

    @abstractmethod
    def send_text(self, recipient_id: str, text: str, *, reply_to: str | None = None) -> None:
        """Deliver a plain text message to `recipient_id` on the target IM platform."""

    def poll_inbound(self, timeout: float = 10.0) -> Iterable[InboundMessage]:
        """Override in polling connectors to yield normalized `InboundMessage` objects."""
        time.sleep(min(timeout, 1.0))
        return ()

    def format_reply(self, reply: AgentReply) -> str:
        prefix = '【规则演示模式，尚未连接模型】\n' if reply.mode == 'demo' else ''
        return prefix + reply.reply

    def handle_inbound(self, msg: InboundMessage, *, deliver: bool = True) -> AgentReply:
        """Forward an inbound message to OpenPersonalAgent and optionally deliver the reply."""
        reply = self.client.send_message(msg)
        if deliver and reply.reply.strip():
            self.send_text(msg.sender_id, self.format_reply(reply), reply_to=msg.message_id)
        return reply

    def drain_outbox_once(self) -> int:
        """Poll, revalidate, deliver, and acknowledge pending proactive outbox deliveries."""
        delivered = 0
        pending: list[OutboxMessage] = self.client.poll_outbox(connector_id=self.connector_id)
        for item in pending:
            if not item.authorized or not item.recipient_id or not item.text.strip():
                continue
            try:
                check = self.client.revalidate_outbox_item(item.id, connector_id=self.connector_id)
                if not check.get('active'):
                    continue
            except IMGatewayError:
                continue
            try:
                self.send_text(item.recipient_id, item.text)
            except Exception as exc:
                try:
                    self.client.ack_outbox(
                        item.id, 'failed',
                        error=f'{self.platform} send failed: {str(exc)[:200]}',
                        connector_id=self.connector_id,
                    )
                except IMGatewayError:
                    pass
                continue
            try:
                self.client.ack_outbox(item.id, 'sent', connector_id=self.connector_id)
                delivered += 1
            except IMGatewayError:
                pass
        return delivered

    def run_forever(
        self,
        *,
        poll_timeout: float = 15.0,
        outbox_interval: float = 5.0,
        stop_event: threading.Event | None = None,
    ) -> None:
        """Run registration + continuous inbound polling + proactive outbox delivery."""
        stop = stop_event or threading.Event()
        if threading.current_thread() is threading.main_thread():
            def _handle_signal(_signum, _frame):
                stop.set()
            signal.signal(signal.SIGINT, _handle_signal)
            signal.signal(signal.SIGTERM, _handle_signal)

        self.register()
        last_outbox = 0.0
        backoff = 1.0
        while not stop.is_set():
            now = time.monotonic()
            if now - last_outbox >= outbox_interval:
                try:
                    self.drain_outbox_once()
                except IMGatewayError as exc:
                    print(f'[{self.connector_id}] outbox poll error: {exc}', file=sys.stderr, flush=True)
                last_outbox = now
            try:
                for msg in self.poll_inbound(timeout=poll_timeout):
                    if stop.is_set():
                        break
                    try:
                        self.handle_inbound(msg, deliver=True)
                    except IMGatewayError as exc:
                        print(f'[{self.connector_id}] inbound error ({exc.code or exc.status}): {exc}', file=sys.stderr, flush=True)
                backoff = 1.0
            except Exception as exc:
                print(f'[{self.connector_id}] poll loop error: {exc}', file=sys.stderr, flush=True)
                stop.wait(backoff)
                backoff = min(backoff * 2.0, 30.0)
