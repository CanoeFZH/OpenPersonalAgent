"""Reusable IMConnector base class for polling and webhook-driven IM adapters."""
from __future__ import annotations

from abc import ABC, abstractmethod
from contextlib import closing, contextmanager
import hashlib
import os
from pathlib import Path
import signal
import sqlite3
import stat
import sys
import threading
import time
from typing import Iterable

from .client import IMGatewayError, OpenPersonalAgentClient
from .types import AgentReply, ConnectorInfo, InboundMessage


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

    @contextmanager
    def _receipt_journal(self):
        """Open a private journal scoped to this backend and connector."""
        configured = os.environ.get('OPA_OUTBOX_RECEIPT_DIR')
        if configured:
            root = Path(configured)
        else:
            state_home = os.environ.get('XDG_STATE_HOME') or Path.home() / '.local' / 'state'
            root = Path(state_home) / 'open-personal-agent' / 'outbox-receipts'
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        mode = root.lstat().st_mode
        if not stat.S_ISDIR(mode) or (os.name == 'posix' and mode & 0o077):
            raise IMGatewayError('Outbox receipt directory must be private', code='invalid_receipt_dir')
        scope = hashlib.sha256(f'{self.client.base_url}\n{self.connector_id}'.encode()).hexdigest()
        def connection(suffix):
            path = root / (scope + suffix)
            flags = os.O_RDONLY | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
            fd = os.open(path, flags, 0o600)
            try:
                mode = os.fstat(fd).st_mode
                if not stat.S_ISREG(mode) or (os.name == 'posix' and mode & 0o077) or path.is_symlink():
                    raise IMGatewayError('Invalid outbox receipt file', code='invalid_receipt_file')
            finally:
                os.close(fd)
            return closing(sqlite3.connect(path, isolation_level=None, timeout=0))

        # A separate SQLite lock lets the journal commit before the IM send while
        # excluding another process from replaying that receipt mid-transmission.
        with connection('.lock') as lock:
            try:
                lock.execute('BEGIN IMMEDIATE')
            except sqlite3.OperationalError as exc:
                if 'locked' not in str(exc).lower():
                    raise
                yield None
                return
            with connection('.sqlite3') as db:
                db.row_factory = sqlite3.Row
                db.execute('CREATE TABLE IF NOT EXISTS receipts (id TEXT PRIMARY KEY, state TEXT, error TEXT, attempt_id TEXT)')
                yield db

    def _ack_receipt(self, db, delivery_id, state, error, attempt_id):
        try:
            self.client.ack_outbox(delivery_id, state, error=error,
                                   connector_id=self.connector_id, attempt_id=attempt_id)
        except IMGatewayError as exc:
            if exc.status != 404:
                return 0
            # A restored backend may no longer have this delivery.
            db.execute('DELETE FROM receipts WHERE id=?', (delivery_id,))
            return 0
        db.execute('DELETE FROM receipts WHERE id=?', (delivery_id,))
        return int(state == 'sent')

    def deliver_outbox_item(self, item: OutboxMessage, *, recipient_id: str, text: str,
                            attempt_id: str | None = None) -> None:
        """Backwards-compatible outbox delivery hook exposing logical `item.id` & `item.kind`."""
        self.send_text(recipient_id, text)

    def drain_outbox_once(self) -> int:
        """Replay saved ACKs, then deliver pending items using the revalidated payload."""
        with self._receipt_journal() as db:
            if db is None:
                return 0
            delivered = 0
            for row in db.execute('SELECT * FROM receipts ORDER BY rowid').fetchall():
                delivered += self._ack_receipt(db, row['id'], row['state'], row['error'], row['attempt_id'])
            # Bound outstanding receipts and pause new transmissions if the backend stops accepting ACKs.
            pending_receipts = {r['id'] for r in db.execute('SELECT id FROM receipts')}
            if len(pending_receipts) >= 128:
                return delivered
            for item in self.client.poll_outbox(connector_id=self.connector_id):
                if item.id in pending_receipts or not item.authorized:
                    continue
                try:
                    check = self.client.revalidate_outbox_item(item.id, connector_id=self.connector_id)
                except IMGatewayError:
                    continue
                if not check.get('active'):
                    continue
                recipient_id = str(check.get('recipient_id') or '')
                body_text = str(check.get('text') or '')
                attempt_id = check.get('attempt_id') or None
                if not recipient_id or not body_text.strip():
                    continue
                db.execute('INSERT INTO receipts VALUES (?,?,?,?)',
                           (item.id, 'uncertain', 'Connector stopped before recording the send outcome', attempt_id))
                state, error = 'sent', None
                try:
                    self.deliver_outbox_item(item, recipient_id=recipient_id, text=body_text, attempt_id=attempt_id)
                except (ValueError, PermissionError) as exc:
                    state, error = 'failed', f'{self.platform} send rejected: {str(exc)[:200]}'
                except Exception as exc:
                    state, error = 'uncertain', f'{self.platform} send outcome uncertain: {str(exc)[:200]}'
                db.execute('UPDATE receipts SET state=?, error=? WHERE id=?', (state, error, item.id))
                delivered += self._ack_receipt(db, item.id, state, error, attempt_id)
                if db.execute('SELECT 1 FROM receipts WHERE id=?', (item.id,)).fetchone():
                    pending_receipts.add(item.id)
                    if len(pending_receipts) >= 128:
                        break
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
