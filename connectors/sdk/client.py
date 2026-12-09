"""Zero-dependency HTTP client for OpenPersonalAgent's /api/v1/im/* Gateway API."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import stat
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from .types import AgentReply, ConnectorInfo, InboundMessage, OutboxMessage
from server.sse import (
    DEFAULT_IDLE_TIMEOUT_SECONDS as SSE_IDLE_TIMEOUT_SECONDS,
    SSEError,
    SSEStreamError,
    is_sse_content_type,
    read_sse_stream,
)

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
DEFAULT_MESSAGE_SSE_TIMEOUT = 3660.0


class IMGatewayError(Exception):
    """Structured error raised when calling the OpenPersonalAgent IM Gateway."""

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        code: str = '',
        uncertain: bool = False,
        details: dict[str, Any] | None = None,
    ):
        super().__init__(message)
        self.status = status
        self.code = code
        self.uncertain = uncertain
        self.details = details or {}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def resolve_admin_token(
    *, token: str | None = None, token_file: str | Path | None = None, state_dir: str | Path | None = None,
) -> str:
    """Use explicit credentials first, then environment credentials, then the local state directory."""
    if token_file is None and token and token.strip():
        return token.strip()
    if token_file is None:
        token_file = os.environ.get('OPA_ADMIN_TOKEN_FILE') or None
    if token_file is not None:
        path = Path(token_file)
        try:
            expected = path.lstat()
            if not stat.S_ISREG(expected.st_mode):
                raise ValueError
            flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
            fd = os.open(path, flags)
            try:
                if not os.path.samestat(expected, os.fstat(fd)):
                    raise ValueError
                with open(fd, encoding='utf-8', closefd=False) as stream:
                    value = stream.read().strip()
            finally:
                os.close(fd)
            if not value:
                raise ValueError
            return value
        except (OSError, ValueError):
            raise IMGatewayError('Cannot read configured admin token file', code='invalid_token_file') from None
    for env_key in ('OPA_ADMIN_TOKEN', 'PA_BACKEND_TOKEN', 'PERSONAL_AGENT_TOKEN'):
        val = os.environ.get(env_key, '').strip()
        if val:
            return val
    if state_dir:
        path = Path(state_dir) / 'admin.token'
        if path.is_file():
            val = path.read_text(encoding='utf-8').strip()
            if val:
                return val
    raise IMGatewayError(
        'Missing admin token: pass token=..., set OPA_ADMIN_TOKEN, or point --state-dir to a runtime directory.',
        code='missing_token',
    )


def validate_backend_url(url: str) -> str:
    """Allow HTTPS anywhere, or HTTP strictly on loopback (127.0.0.1 / localhost / ::1)."""
    if not isinstance(url, str) or not url.strip():
        raise IMGatewayError('Backend URL is required', code='invalid_url')
    cleaned = url.strip().rstrip('/')
    parts = urllib.parse.urlsplit(cleaned)
    if (
        parts.username or parts.password or parts.query or parts.fragment
        or parts.path not in ('', '/')
        or parts.scheme not in ('http', 'https')
        or not parts.hostname
    ):
        raise IMGatewayError('Backend URL must be a valid HTTP(S) origin without path or credentials', code='invalid_url')
    if parts.scheme == 'http' and parts.hostname.lower() not in ('127.0.0.1', 'localhost', '::1'):
        raise IMGatewayError('Remote OpenPersonalAgent backend URL must use HTTPS', code='insecure_url')
    return cleaned


class OpenPersonalAgentClient:
    """Stdlib-only client wrapping every endpoint under `/api/v1/im/*`."""

    def __init__(
        self,
        backend_url: str,
        *,
        token: str | None = None,
        token_file: str | Path | None = None,
        state_dir: str | Path | None = None,
        timeout: float | None = None,
    ):
        self.base_url = validate_backend_url(backend_url)
        self.token = resolve_admin_token(token=token, token_file=token_file, state_dir=state_dir)
        self._explicit_timeout = timeout is not None
        self.default_timeout = float(120.0 if timeout is None else timeout)
        self._opener = urllib.request.build_opener(_NoRedirect())

    def request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
        auth: bool = True,
        accept: str | None = None,
        sse_idle_timeout: float | None = None,
        on_event=None,
    ) -> dict[str, Any]:
        url = self.base_url + path
        headers = {
            'Content-Type': 'application/json; charset=utf-8',
            'User-Agent': 'OpenPersonalAgent-SDK/1.0',
        }
        if accept:
            headers['Accept'] = accept
        if auth:
            headers['Authorization'] = 'Bearer ' + self.token
        body = None if payload is None else json.dumps(payload, ensure_ascii=False).encode('utf-8')
        eff_timeout = float(self.default_timeout if timeout is None else timeout)
        deadline = time.monotonic() + eff_timeout
        req = urllib.request.Request(url, data=body, headers=headers, method=method.upper())
        try:
            with self._opener.open(req, timeout=eff_timeout) as resp:
                ctype = resp.headers.get('Content-Type') if getattr(resp, 'headers', None) is not None else ''
                if accept and is_sse_content_type(ctype):
                    idle = float(
                        SSE_IDLE_TIMEOUT_SECONDS if sse_idle_timeout is None else sse_idle_timeout
                    )
                    idle = min(idle, max(1.0, eff_timeout))
                    return read_sse_stream(
                        resp,
                        idle_timeout=idle,
                        deadline=deadline,
                        max_payload_bytes=MAX_RESPONSE_BYTES,
                        on_progress=on_event,
                    )
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise IMGatewayError('Backend response exceeded size limit', uncertain=True, code='too_large')
                return json.loads(raw.decode('utf-8')) if raw else {}
        except SSEStreamError as exc:
            st = int(getattr(exc, 'status', 0) or 502)
            payload_doc = exc.payload if isinstance(exc.payload, dict) else {}
            meta = payload_doc.get('error') if isinstance(payload_doc.get('error'), dict) else payload_doc
            err_code = str(meta.get('code') or 'stream_error') if isinstance(meta, dict) else 'stream_error'
            err_msg = str(meta.get('message') or str(exc) or f'HTTP {st}') if isinstance(meta, dict) else str(exc)
            raise IMGatewayError(
                err_msg,
                status=st,
                code=err_code,
                uncertain=(st >= 500),
                details=meta if isinstance(meta, dict) else {},
            ) from None
        except SSEError as exc:
            raise IMGatewayError(
                f'SSE stream error calling {path}: {exc}',
                uncertain=True,
                code='sse_error',
            ) from None
        except urllib.error.HTTPError as exc:
            raw_err = b''
            try:
                raw_err = exc.read(8192)
            except OSError:
                pass
            status = exc.code
            exc.close()
            err_code = ''
            err_msg = f'HTTP {status}'
            details: dict[str, Any] = {}
            try:
                doc = json.loads(raw_err.decode('utf-8')) if raw_err else {}
                meta = doc.get('error') if isinstance(doc.get('error'), dict) else doc
                if isinstance(meta, dict):
                    err_code = str(meta.get('code') or '')
                    err_msg = str(meta.get('message') or err_msg)
                    details = meta
            except (ValueError, UnicodeDecodeError):
                pass
            raise IMGatewayError(
                err_msg,
                status=status,
                code=err_code,
                uncertain=(status >= 500),
                details=details,
            ) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise IMGatewayError(
                f'Network error calling {path}: {exc}',
                uncertain=True,
                code='network_error',
            ) from None

    def health(self) -> dict[str, Any]:
        return self.request('GET', '/health', timeout=10.0, auth=False)

    def schema(self) -> dict[str, Any]:
        return self.request('GET', '/api/v1/im/schema', timeout=10.0)

    def register_connector(
        self,
        connector_id: str,
        *,
        platform: str | None = None,
        display_name: str | None = None,
        capabilities: list[str] | None = None,
        webhook_url: str = '',
        webhook_secret: str = '',
        metadata: dict[str, Any] | None = None,
    ) -> ConnectorInfo:
        payload: dict[str, Any] = {'connector_id': connector_id}
        if platform:
            payload['platform'] = platform
        if display_name:
            payload['display_name'] = display_name
        if capabilities is not None:
            payload['capabilities'] = list(capabilities)
        if webhook_url:
            payload['webhook_url'] = webhook_url
        if webhook_secret:
            payload['webhook_secret'] = webhook_secret
        if metadata:
            payload['metadata'] = dict(metadata)
        res = self.request('POST', '/api/v1/im/connectors/register', payload, timeout=15.0)
        return ConnectorInfo.from_dict(res.get('connector') or {})

    def list_connectors(self) -> tuple[str, list[ConnectorInfo]]:
        res = self.request('GET', '/api/v1/im/connectors', timeout=15.0)
        primary = str(res.get('primary_connector') or '')
        items = [ConnectorInfo.from_dict(row) for row in (res.get('connectors') or [])]
        return primary, items

    def delete_connector(self, connector_id: str) -> dict[str, Any]:
        quoted = urllib.parse.quote(connector_id, safe='')
        return self.request('DELETE', f'/api/v1/im/connectors/{quoted}', timeout=15.0)

    def get_routing(self) -> dict[str, Any]:
        return self.request('GET', '/api/v1/im/routing', timeout=15.0)

    def set_primary_connector(self, connector_id: str | None) -> dict[str, Any]:
        return self.request('POST', '/api/v1/im/routing', {'primary_connector': connector_id or ''}, timeout=15.0)

    def send_message(
        self,
        msg: InboundMessage,
        *,
        timeout: float | None = None,
        stream: bool = True,
        sse_idle_timeout: float | None = None,
        on_event=None,
    ) -> AgentReply:
        if timeout is not None:
            eff_timeout = float(timeout)
        elif stream and not self._explicit_timeout:
            eff_timeout = DEFAULT_MESSAGE_SSE_TIMEOUT
        else:
            eff_timeout = self.default_timeout
        res = self.request(
            'POST',
            '/api/v1/im/messages',
            msg.to_payload(),
            timeout=eff_timeout,
            accept=('text/event-stream, application/json' if stream else None),
            sse_idle_timeout=sse_idle_timeout,
            on_event=on_event,
        )
        return AgentReply.from_dict(res, default_connector=msg.connector_id)

    def analyze_media(
        self,
        connector_id: str,
        request_id: str,
        kind: str,
        data: bytes,
        *,
        mode: str | None = None,
        timeout: float = 240.0,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            'connector_id': connector_id,
            'request_id': request_id,
            'kind': kind,
            'data_base64': base64.b64encode(data).decode('ascii'),
        }
        if mode:
            payload['mode'] = mode
        return self.request('POST', '/api/v1/im/media', payload, timeout=timeout)

    def complete_image_turn(
        self,
        connector_id: str,
        *,
        sender_id: str,
        message_id: str,
        image_attachments: list[dict[str, Any]],
        caption: str = '',
        caption_trusted: bool = False,
        platform: str | None = None,
        received_at: str = '',
    ) -> AgentReply:
        payload: dict[str, Any] = {
            'connector_id': connector_id,
            'platform': platform or connector_id,
            'sender_id': sender_id,
            'message_id': message_id,
            'image_attachments': image_attachments,
            'caption': caption,
            'caption_trusted': caption_trusted,
        }
        if received_at:
            payload['received_at'] = received_at
        res = self.request('POST', '/api/v1/im/image-turn', payload, timeout=self.default_timeout)
        return AgentReply.from_dict(res, default_connector=connector_id)

    def upload_file(
        self,
        connector_id: str,
        request_id: str,
        filename: str,
        data: bytes,
        *,
        content_type: str = 'application/octet-stream',
        bridge_context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            'connector_id': connector_id,
            'request_id': request_id,
            'file': {
                'name': filename,
                'content_type': content_type,
                'data_base64': base64.b64encode(data).decode('ascii'),
            },
        }
        if isinstance(bridge_context, dict):
            payload['bridge_context'] = bridge_context
        return self.request('POST', '/api/v1/im/files', payload, timeout=self.default_timeout)

    def poll_outbox(self, connector_id: str | None = None) -> list[OutboxMessage]:
        path = '/api/v1/im/outbox'
        if connector_id:
            path += '?' + urllib.parse.urlencode({'connector_id': connector_id})
        res = self.request('GET', path, timeout=30.0)
        return [OutboxMessage.from_dict(item) for item in (res.get('items') or [])]

    def revalidate_outbox_item(self, delivery_id: str, *, connector_id: str | None = None) -> dict[str, Any]:
        quoted = urllib.parse.quote(delivery_id, safe='')
        path = f'/api/v1/im/outbox/{quoted}'
        if connector_id:
            path += '?' + urllib.parse.urlencode({'connector_id': connector_id})
        return self.request('GET', path, timeout=15.0)

    def ack_outbox(
        self,
        delivery_id: str,
        state: str,
        *,
        error: str | None = None,
        connector_id: str | None = None,
        attempt_id: str | None = None,
    ) -> dict[str, Any]:
        quoted = urllib.parse.quote(delivery_id, safe='')
        payload: dict[str, Any] = {'state': state}
        if error is not None:
            payload['error'] = error
        if connector_id:
            payload['connector_id'] = connector_id
        if attempt_id:
            payload['attempt_id'] = attempt_id
        return self.request('POST', f'/api/v1/im/outbox/{quoted}/ack', payload, timeout=15.0)

    def push_webhook_outbox(self, connector_id: str) -> dict[str, Any]:
        quoted = urllib.parse.quote(connector_id, safe='')
        return self.request('POST', f'/api/v1/im/connectors/{quoted}/push', {}, timeout=30.0)

    def get_moa_settings(self) -> dict[str, Any]:
        return self.request('GET', '/api/v1/im/moa/settings', timeout=15.0)

    def update_moa_settings(
        self,
        *,
        enabled: bool | None = None,
        auto_route: bool | None = None,
        mode: str | None = None,
        engine: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if enabled is not None:
            payload['enabled'] = enabled
        if auto_route is not None:
            payload['auto_route'] = auto_route
        if mode is not None:
            payload['mode'] = mode
        if engine is not None:
            payload['engine'] = engine
        return self.request('POST', '/api/v1/im/moa/settings', payload, timeout=15.0)

    def list_moa_jobs(self) -> dict[str, Any]:
        return self.request('GET', '/api/v1/im/moa/jobs', timeout=15.0)

    def get_moa_job(self, job_id: str) -> dict[str, Any]:
        quoted = urllib.parse.quote(job_id, safe='')
        return self.request('GET', f'/api/v1/im/moa/jobs/{quoted}', timeout=15.0)

    def cancel_moa_job(self, job_id: str) -> dict[str, Any]:
        quoted = urllib.parse.quote(job_id, safe='')
        return self.request('POST', f'/api/v1/im/moa/jobs/{quoted}/cancel', {}, timeout=15.0)

    # ── Proactive Engine (/api/v1/im/proactive/*) ──────────────────────────

    def get_proactive_state(self) -> dict[str, Any]:
        return self.request('GET', '/api/v1/im/proactive/state', timeout=15.0)

    def update_proactive_settings(
        self,
        *,
        level: str | None = None,
        memory_mode: str | None = None,
        max_l2_per_day: int | None = None,
        quiet_hours: str | None = None,
        interval_minutes: int | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if level is not None:
            payload['level'] = level
        if memory_mode is not None:
            payload['memory_mode'] = memory_mode
        if max_l2_per_day is not None:
            payload['max_l2_per_day'] = max_l2_per_day
        if quiet_hours is not None:
            payload['quiet_hours'] = quiet_hours
        if interval_minutes is not None:
            payload['interval_minutes'] = interval_minutes
        return self.request('POST', '/api/v1/im/proactive/settings', payload, timeout=15.0)

    def run_proactive(self, *, force: bool = True) -> dict[str, Any]:
        return self.request('POST', '/api/v1/im/proactive/run', {'force': bool(force)}, timeout=60.0)

    def confirm_proactive_action(self, action_id: str) -> dict[str, Any]:
        quoted = urllib.parse.quote(action_id, safe='')
        return self.request('POST', f'/api/v1/im/proactive/actions/{quoted}/confirm', {}, timeout=15.0)

    def dismiss_proactive_action(self, action_id: str) -> dict[str, Any]:
        quoted = urllib.parse.quote(action_id, safe='')
        return self.request('POST', f'/api/v1/im/proactive/actions/{quoted}/dismiss', {}, timeout=15.0)

    def undo_proactive_action(self, action_id: str, *, idempotency_key: str | None = None) -> dict[str, Any]:
        quoted = urllib.parse.quote(action_id, safe='')
        payload: dict[str, Any] = {}
        if idempotency_key:
            payload['idempotency_key'] = idempotency_key
        return self.request('POST', f'/api/v1/im/proactive/actions/{quoted}/undo', payload, timeout=15.0)

    # ── Watch Radar (/api/v1/im/watch/*) ───────────────────────────────────

    def get_watch_state(self) -> dict[str, Any]:
        return self.request('GET', '/api/v1/im/watch/state', timeout=15.0)

    def get_watch_digest(self, *, topic: str | None = None, limit: int | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if topic:
            params['topic'] = topic
        if limit is not None:
            params['limit'] = int(limit)
        path = '/api/v1/im/watch/digest'
        if params:
            path += '?' + urllib.parse.urlencode(params)
        return self.request('GET', path, timeout=15.0)

    def bootstrap_watch(self, *, sync: bool = False, topic_key: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {'sync': bool(sync)}
        if topic_key:
            payload['topic_key'] = topic_key
        return self.request('POST', '/api/v1/im/watch/bootstrap', payload, timeout=120.0 if sync else 15.0)

    def run_watch(self, *, sync: bool = False, topic_key: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {'sync': bool(sync)}
        if topic_key:
            payload['topic_key'] = topic_key
        return self.request('POST', '/api/v1/im/watch/run', payload, timeout=120.0 if sync else 15.0)

    def add_watch_topic(self, spec: str) -> dict[str, Any]:
        return self.request('POST', '/api/v1/im/watch/topics', {'spec': spec}, timeout=15.0)

    def mute_watch_topic(self, topic_key: str, *, days: int = 7) -> dict[str, Any]:
        quoted = urllib.parse.quote(topic_key, safe='')
        return self.request('POST', f'/api/v1/im/watch/topics/{quoted}/mute', {'days': int(days)}, timeout=15.0)

    def unmute_watch_topic(self, topic_key: str) -> dict[str, Any]:
        quoted = urllib.parse.quote(topic_key, safe='')
        return self.request('POST', f'/api/v1/im/watch/topics/{quoted}/unmute', {}, timeout=15.0)

    def remove_watch_topic(self, topic_key: str) -> dict[str, Any]:
        quoted = urllib.parse.quote(topic_key, safe='')
        return self.request('DELETE', f'/api/v1/im/watch/topics/{quoted}', timeout=15.0)
