"""Interactive zero-dependency CLI IM connector built on /api/v1/im/*."""
from __future__ import annotations

import threading
import uuid

from connectors.sdk import IMConnector, IMGatewayError, InboundMessage, OpenPersonalAgentClient


class CLIConnector(IMConnector):
    """Chat directly with OpenPersonalAgent from your terminal and receive live outbox pushes."""

    connector_id = 'cli'
    platform = 'cli'
    display_name = 'Terminal CLI'
    capabilities = ('text', 'push_outbox')

    def __init__(
        self,
        client: OpenPersonalAgentClient,
        *,
        connector_id: str = 'cli',
        sender_id: str = 'cli-owner',
        output_fn=print,
    ):
        super().__init__(client, connector_id=connector_id)
        self.sender_id = sender_id
        self.output_fn = output_fn
        self._print_lock = threading.Lock()

    def send_text(self, recipient_id: str, text: str, *, reply_to: str | None = None) -> None:
        if recipient_id != self.sender_id:
            raise PermissionError(f'CLI recipient mismatch: expected {self.sender_id}, got {recipient_id}')
        with self._print_lock:
            tag = 'Agent' if reply_to else 'Agent [Proactive]'
            self.output_fn(f'\n{tag}> {text}\n')

    def send_line(self, text: str) -> str:
        msg = InboundMessage(
            connector_id=self.connector_id,
            platform=self.platform,
            sender_id=self.sender_id,
            message_id=f'cli-{uuid.uuid4().hex[:12]}',
            text=text,
            modality='text',
            direct_message=True,
        )
        reply = self.handle_inbound(msg, deliver=False)
        formatted = self.format_reply(reply)
        self.send_text(self.sender_id, formatted, reply_to=msg.message_id)
        return formatted

    def run_repl(self, *, outbox_interval: float = 3.0) -> None:
        self.register()
        stop = threading.Event()

        def _outbox_loop() -> None:
            while not stop.wait(outbox_interval):
                try:
                    self.drain_outbox_once()
                except IMGatewayError:
                    pass

        worker = threading.Thread(target=_outbox_loop, daemon=True)
        worker.start()
        self.output_fn(
            f'Connected to OpenPersonalAgent as connector="{self.connector_id}" (sender="{self.sender_id}"). '
            'Type /quit to exit.'
        )
        try:
            while True:
                try:
                    raw_line = input('You> ')
                except (EOFError, KeyboardInterrupt):
                    break
                if not raw_line.strip():
                    continue
                if raw_line.strip().lower() in ('/quit', '/exit', 'quit', 'exit'):
                    break
                line = raw_line.strip(' \t') if raw_line.strip() != raw_line.strip(' \t') else raw_line.strip()
                try:
                    self.send_line(line)
                except IMGatewayError as exc:
                    self.output_fn(f'[error] {exc}')
        finally:
            stop.set()
