"""Universal HTTP Webhook connector bridging any IM webhook to /api/v1/im/*."""
from __future__ import annotations

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable

from connectors.sdk import (
    IMGatewayError,
    InboundMessage,
    OpenPersonalAgentClient,
    verify_webhook_signature,
)

MAX_WEBHOOK_BODY = 256 * 1024


class WebhookBridgeServer(ThreadingHTTPServer):
    """HTTP server translating platform webhooks into `/api/v1/im/messages` calls."""

    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        client: OpenPersonalAgentClient,
        *,
        connector_id: str = 'webhook',
        platform: str = 'webhook',
        display_name: str = 'Universal Webhook',
        inbound_secret: str = '',
        outbox_secret: str = '',
        reply_url: str = '',
        on_outbox: Callable[[dict[str, Any]], None] | None = None,
        allow_insecure_unauthenticated: bool = False,
    ):
        host = str(address[0] or '').strip().lower() if address else ''
        self.requires_auth = host not in ('127.0.0.1', 'localhost', '::1') and not allow_insecure_unauthenticated
        if self.requires_auth and not inbound_secret:
            raise ValueError('Externally bound webhook server requires inbound_secret to authenticate sender identity')
        self.client = client
        self.connector_id = connector_id
        self.platform = platform
        self.display_name = display_name
        self.inbound_secret = inbound_secret
        self.outbox_secret = outbox_secret
        self.reply_url = reply_url
        self.on_outbox = on_outbox
        self.received_outbox: list[dict[str, Any]] = []
        self._outbox_lock = threading.Lock()
        super().__init__(address, _WebhookHandler)

    def register_self(self, *, advertise_outbox_url: str = '') -> dict[str, Any]:
        if advertise_outbox_url and self.requires_auth and not self.outbox_secret:
            raise ValueError('Externally bound webhook server requires outbox_secret to advertise an outbox URL')
        info = self.client.register_connector(
            self.connector_id,
            platform=self.platform,
            display_name=self.display_name,
            capabilities=['text', 'push_outbox', 'webhook'],
            webhook_url=advertise_outbox_url,
            webhook_secret=self.outbox_secret if advertise_outbox_url else '',
        )
        return info.__dict__

    def forward_reply(self, payload: dict[str, Any]) -> None:
        if not self.reply_url:
            return
        data = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        req = urllib.request.Request(
            self.reply_url,
            data=data,
            headers={'Content-Type': 'application/json; charset=utf-8'},
            method='POST',
        )
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            resp.read(1024)


class _WebhookHandler(BaseHTTPRequestHandler):
    server_version = 'OpenPersonalAgentWebhook/1.0'
    timeout = 15

    def log_message(self, format, *args):
        pass

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(raw)

    def _read_raw(self) -> bytes:
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            raise ValueError('Invalid Content-Length')
        if length < 0 or length > MAX_WEBHOOK_BODY:
            raise OverflowError('Webhook body exceeds 256 KiB')
        return self.rfile.read(length) if length else b''

    def _verify_inbound(self, raw: bytes) -> bool:
        secret = self.server.inbound_secret
        if not secret:
            return True
        header_secret = self.headers.get('X-Webhook-Secret', '')
        if header_secret and hmac.compare_digest(header_secret, secret):
            return True
        sig = self.headers.get('X-OPA-Signature', '')
        if sig and verify_webhook_signature(secret, raw, sig):
            return True
        return False

    def do_GET(self) -> None:
        if self.path == '/health':
            self._send_json(200, {
                'ok': True,
                'connector_id': self.server.connector_id,
                'platform': self.server.platform,
            })
            return
        self._send_json(404, {'error': 'not_found'})

    def do_POST(self) -> None:
        try:
            raw = self._read_raw()
            doc = json.loads(raw.decode('utf-8')) if raw else {}
            if not isinstance(doc, dict):
                raise ValueError('Payload must be a JSON object')
        except OverflowError as exc:
            self._send_json(413, {'error': str(exc)})
            return
        except (ValueError, UnicodeDecodeError) as exc:
            self._send_json(400, {'error': str(exc)})
            return

        if self.path == '/webhook':
            if not self._verify_inbound(raw):
                self._send_json(401, {'error': 'Invalid webhook signature or secret'})
                return
            sender_id = str(doc.get('sender_id') or '').strip()
            raw_text = str(doc.get('text') or '')
            text = raw_text.strip(' \t') if raw_text.strip() != raw_text.strip(' \t') else raw_text.strip()
            message_id = str(doc.get('message_id') or f'wh-{int(time.time() * 1000)}').strip()
            modality = str(doc.get('modality') or 'text').strip()
            raw_direct = doc.get('direct_message', True)
            raw_quoted = doc.get('quoted_assistant', False)
            if type(raw_direct) is not bool or type(raw_quoted) is not bool:
                self._send_json(400, {'error': 'direct_message and quoted_assistant must be booleans'})
                return
            if not sender_id or not raw_text.strip():
                self._send_json(400, {'error': 'sender_id and text are required'})
                return
            try:
                reply = self.server.client.send_message(InboundMessage(
                    connector_id=self.server.connector_id,
                    platform=self.server.platform,
                    sender_id=sender_id,
                    message_id=message_id,
                    text=text,
                    modality=modality,
                    direct_message=raw_direct,
                    quoted_assistant=raw_quoted,
                ))
            except IMGatewayError as exc:
                self._send_json(exc.status or 502, {'error': str(exc), 'code': exc.code})
                return
            response_doc: dict[str, Any] = {
                'connector_id': reply.connector_id,
                'reply': reply.reply,
                'mode': reply.mode,
                'replayed': reply.replayed,
                'items': reply.items,
            }
            if reply.moa_job_id:
                response_doc['moa_job_id'] = reply.moa_job_id
            if reply.moa_engine:
                response_doc['moa_engine'] = reply.moa_engine
            if self.server.reply_url:
                try:
                    self.server.forward_reply({'recipient_id': sender_id, **response_doc})
                except (urllib.error.URLError, OSError, TimeoutError):
                    pass
            self._send_json(200, response_doc)
            return

        if self.path == '/outbox':
            secret = self.server.outbox_secret
            if self.server.requires_auth and not secret:
                self._send_json(403, {'error': 'Outbox receiving requires a configured secret'})
                return
            if secret and not verify_webhook_signature(secret, raw, self.headers.get('X-OPA-Signature', '')):
                self._send_json(401, {'error': 'Invalid X-OPA-Signature'})
                return
            with self.server._outbox_lock:
                self.server.received_outbox.append(doc)
            if self.server.on_outbox is not None:
                self.server.on_outbox(doc)
            elif self.server.reply_url:
                try:
                    self.server.forward_reply(doc)
                except (urllib.error.URLError, OSError, TimeoutError) as exc:
                    self._send_json(502, {'error': str(exc)})
                    return
            self._send_json(200, {'ok': True})
            return

        self._send_json(404, {'error': 'not_found'})


def build_webhook_server(
    host: str,
    port: int,
    client: OpenPersonalAgentClient,
    **kwargs: Any,
) -> WebhookBridgeServer:
    return WebhookBridgeServer((host, port), client, **kwargs)
