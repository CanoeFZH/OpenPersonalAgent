"""Signed Standard Webhooks ingress bridge forwarding events to `/api/v1/grokbot/chat/completions`.

Security invariants:
- Authenticates to OpenPersonalAgent using a scoped `mcp.token` (NEVER requires `admin.token`).
- Verifies Standard Webhooks headers (`webhook-id`, `webhook-timestamp`, `webhook-signature`) on
  bounded raw bytes BEFORE JSON parsing, rejecting ambiguous duplicate headers.
- Persists `(publisher, webhook_id, payload_sha256)` in a durable SQLite dedupe store across restarts.
- Never binds human owner identity or affects IM primary routing.
"""
from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import stat
from typing import Any
import urllib.error
import urllib.request

from connectors.sdk.client import validate_backend_url
from .standard_webhooks import (
    DEFAULT_TOLERANCE_SECONDS,
    IngressDedupeStore,
    StandardWebhookError,
    decode_webhook_secret,
    verify_standard_webhook,
)

MAX_GROKBOT_WEBHOOK_BODY = 128 * 1024


def _validate_mcp_token(value: str) -> str:
    token = value.strip()
    if not 32 <= len(token) <= 4096 or not all(33 <= ord(ch) <= 126 for ch in token):
        raise ValueError('mcp.token must contain 32..4096 visible ASCII characters')
    return token


def read_scoped_mcp_token(*, token: str | None = None, token_file: str | Path | None = None) -> str:
    """Resolve an explicit credential before consulting the scoped environment settings."""
    if token_file is None and token is not None:
        return _validate_mcp_token(token)
    path_val = token_file or os.environ.get('OPA_MCP_TOKEN_FILE', '').strip()
    if not path_val:
        if os.environ.get('OPA_MCP_TOKEN'):
            return _validate_mcp_token(os.environ['OPA_MCP_TOKEN'])
        raise ValueError('GrokBot bridge requires a scoped mcp.token (--mcp-token-file or OPA_MCP_TOKEN)')
    if Path(path_val).is_symlink():
        raise ValueError('mcp.token file cannot be a symlink')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path_val, flags), 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
            raise ValueError('mcp.token must be a regular file <= 4 KiB')
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError('mcp.token exceeds 4 KiB')
    return _validate_mcp_token(raw.decode('ascii'))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GrokBotBridgeServer(ThreadingHTTPServer):
    """Signed publisher ingress server forwarding verified prompts to OpenPersonalAgent via mcp.token."""

    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        *,
        backend_url: str,
        mcp_token: str,
        inbound_secret: str,
        dedupe_store: IngressDedupeStore,
        publisher_id: str = 'grokbot-publisher',
        tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS,
        now_fn=None,
        backend_timeout: float = 45.0,
    ):
        decode_webhook_secret(inbound_secret)
        self.backend_url = validate_backend_url(backend_url)
        self.mcp_token = _validate_mcp_token(mcp_token)
        self.inbound_secret = inbound_secret
        self.dedupe_store = dedupe_store
        self.publisher_id = publisher_id.strip()
        if not self.publisher_id or len(self.publisher_id) > 64 or not self.publisher_id.isprintable():
            raise ValueError('publisher_id must contain 1..64 printable characters')
        self.tolerance_seconds = int(tolerance_seconds)
        self.now_fn = now_fn
        self.backend_timeout = float(backend_timeout)
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        super().__init__(address, _GrokBotWebhookHandler)

    def call_backend_chat(self, prompt_text: str, *, webhook_id: str) -> tuple[int, dict[str, Any]]:
        payload = {
            'model': 'open-personal-agent',
            'messages': [{'role': 'user', 'content': prompt_text}],
            'stream': False,
        }
        data = json.dumps(payload, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        delivery_key = hashlib.sha256(f'{self.publisher_id}\0{webhook_id}'.encode('utf-8')).hexdigest()[:48]
        req = urllib.request.Request(
            self.backend_url + '/api/v1/grokbot/chat/completions',
            data=data,
            headers={
                'Content-Type': 'application/json; charset=utf-8',
                'Authorization': 'Bearer ' + self.mcp_token,
                'Idempotency-Key': 'wh-' + delivery_key,
            },
            method='POST',
        )
        try:
            with self._opener.open(req, timeout=self.backend_timeout) as resp:
                raw = resp.read(262145)
                if len(raw) > 262144:
                    raise ValueError('Backend response too large')
                doc = json.loads(raw.decode('utf-8'))
                reply = doc['choices'][0]['message']['content']
                if not isinstance(reply, str):
                    raise ValueError('Expected completion text')
                return 200, {'ok': True, 'webhook_id': webhook_id, 'reply': reply, 'completion_id': doc.get('id', '')}
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            exc.close()
            return status, {'ok': False, 'error': f'backend_http_{status}'}
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError, TypeError, IndexError, RecursionError):
            return 502, {'ok': False, 'error': 'backend_unavailable'}


class _GrokBotWebhookHandler(BaseHTTPRequestHandler):
    server_version = 'OpenPersonalAgentGrokBotBridge/1.0'
    timeout = 15

    def log_message(self, format, *args):
        pass

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(raw)

    def _single_header(self, name: str) -> str:
        values = self.headers.get_all(name) or []
        if len(values) != 1:
            raise StandardWebhookError(f'Header {name} must appear exactly once')
        return values[0]

    def _read_bounded_raw(self) -> bytes:
        if self.headers.get_all('Transfer-Encoding'):
            raise ValueError('Chunked transfer encoding is not supported')
        sizes = self.headers.get_all('Content-Length', [])
        if len(sizes) > 1:
            raise ValueError('Duplicate Content-Length')
        size = sizes[0] if sizes else '0'
        if not size.isascii() or not size.isdecimal():
            raise ValueError('Invalid Content-Length')
        length = int(size)
        if length > MAX_GROKBOT_WEBHOOK_BODY:
            raise OverflowError('Webhook payload exceeds 128 KiB limit')
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError('Incomplete webhook body')
        return raw

    def do_GET(self) -> None:
        if self.path == '/health':
            self._send_json(200, {'ok': True, 'publisher': self.server.publisher_id, 'mode': 'grokbot_bridge'})
            return
        self._send_json(404, {'error': 'not_found'})

    def do_POST(self) -> None:
        if self.path != '/webhook':
            self._send_json(404, {'error': 'not_found'})
            return
        try:
            raw = self._read_bounded_raw()
        except OverflowError as exc:
            self._send_json(413, {'error': str(exc)})
            return
        except ValueError as exc:
            self._send_json(400, {'error': str(exc)})
            return

        # Verify Standard Webhooks signature on EXACT raw bytes BEFORE parsing JSON!
        try:
            wh_id = self._single_header('webhook-id')
            wh_ts = self._single_header('webhook-timestamp')
            wh_sig = self._single_header('webhook-signature')
            now_val = self.server.now_fn() if callable(self.server.now_fn) else None
            verify_standard_webhook(
                self.server.inbound_secret,
                webhook_id=wh_id,
                webhook_timestamp=wh_ts,
                webhook_signature=wh_sig,
                raw_body=raw,
                now=now_val,
                tolerance_seconds=self.server.tolerance_seconds,
            )
        except StandardWebhookError as exc:
            self._send_json(401, {'error': str(exc)})
            return

        try:
            doc = json.loads(raw.decode('utf-8')) if raw else None
            if not isinstance(doc, dict):
                raise ValueError('Webhook payload must be a JSON object')
            text = doc.get('text') or doc.get('prompt') or doc.get('message')
            text = text.strip() if isinstance(text, str) else ''
            text.encode('utf-8')
            if not text or len(text) > 8000:
                raise ValueError('Webhook payload requires a non-empty text/prompt/message field (<=8000 chars)')
        except (RecursionError, ValueError) as exc:
            self._send_json(400, {'error': str(exc)})
            return

        state, cached = self.server.dedupe_store.claim(self.server.publisher_id, wh_id, raw)
        if state == 'conflict':
            self._send_json(409, {'error': 'webhook-id already used with a different payload'})
            return
        if state == 'in_progress':
            self._send_json(409, {'error': 'webhook delivery is currently in progress'})
            return
        if state == 'replay' and cached is not None:
            self._send_json(cached['http_status'], {**cached['body'], 'replayed': True})
            return

        try:
            st, resp_doc = self.server.call_backend_chat(text, webhook_id=wh_id)
            if 200 <= st < 300:
                self.server.dedupe_store.finish(self.server.publisher_id, wh_id, st, resp_doc)
            else:
                self.server.dedupe_store.release(self.server.publisher_id, wh_id)
        except Exception:
            self.server.dedupe_store.release(self.server.publisher_id, wh_id)
            self._send_json(500, {'error': 'internal_error'})
            return
        self._send_json(st, resp_doc)


def build_grokbot_bridge_server(
    host: str,
    port: int,
    *,
    backend_url: str,
    mcp_token: str,
    inbound_secret: str,
    journal_dir: str | Path,
    publisher_id: str = 'grokbot-publisher',
) -> GrokBotBridgeServer:
    store = IngressDedupeStore(Path(journal_dir) / 'grokbot-ingress.sqlite3')
    try:
        return GrokBotBridgeServer(
            (host, port),
            backend_url=backend_url,
            mcp_token=mcp_token,
            inbound_secret=inbound_secret,
            dedupe_store=store,
            publisher_id=publisher_id,
        )
    except Exception:
        store.close()
        raise
