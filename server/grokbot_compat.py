"""OpenAI Chat Completions-compatible custom backend endpoints for Grok Build & BYOK clients.

Mounted at:
- GET  /api/v1/grokbot/models
- POST /api/v1/grokbot/chat/completions

Security & protocol invariants:
- Stateless translation of the caller's supplied transcript via `Agent.external_chat()`.
- Never treats `user`, `sha256(user)`, or a shared default channel as an authenticated principal
  or persisted owner conversation.
- Optional `Idempotency-Key` header is bound server-side to `(credential_fingerprint, request_sha256)`
  in a bounded LRU cache so replays return identical completions while conflicting payloads return 409.
- Rejects unsupported `tools`, `tool_calls`, `functions`, `n > 1`, and non-text media content parts
  with OpenAI-shaped 400 errors.
- Buffered single-shot SSE (`stream: true`) emits a stable completion ID, role delta, content delta,
  terminal `finish_reason: "stop"`, and `data: [DONE]\\n\\n`, omitting invented token usage.
"""
from __future__ import annotations

from collections import OrderedDict
import hashlib
import json
import threading
import time
from typing import Any

from .mcp_server import parse_config_json
from .store import uid

MAX_COMPAT_BODY = 256 * 1024
MAX_COMPAT_MESSAGES = 64
MAX_MESSAGE_CHARS = 8000
MAX_IDEM_CACHE = 256
PUBLIC_MODEL_ID = 'open-personal-agent'
ALLOWED_COMPAT_FIELDS = frozenset({
    'model', 'messages', 'stream', 'temperature', 'max_tokens',
    'max_completion_tokens', 'top_p', 'stop', 'user', 'n', 'metadata',
    'stream_options', 'presence_penalty', 'frequency_penalty',
})
UNSUPPORTED_REQUEST_FIELDS = frozenset({
    'tools', 'tool_choice', 'functions', 'function_call', 'modalities', 'audio', 'response_format',
})


def openai_error(status: int, message: str, *, err_type: str = 'invalid_request_error',
                 code: str = 'invalid_request') -> tuple[int, dict[str, str], bytes]:
    body = json.dumps({
        'error': {
            'message': str(message),
            'type': err_type,
            'param': None,
            'code': code,
        },
    }).encode('utf-8')
    return status, {'Content-Type': 'application/json; charset=utf-8'}, body


def _extract_text_content(raw_content: Any) -> str:
    if isinstance(raw_content, str):
        text = raw_content.strip()
        if not text or len(text) > MAX_MESSAGE_CHARS:
            raise ValueError('Message content must be a non-empty string within length limit')
        return text
    if isinstance(raw_content, list):
        parts: list[str] = []
        for item in raw_content:
            if not isinstance(item, dict) or item.get('type') != 'text' or not isinstance(item.get('text'), str):
                raise ValueError('Only text content parts are supported on /api/v1/grokbot/chat/completions')
            parts.append(item['text'])
        joined = '\n'.join(p for p in parts if p).strip()
        if not joined or len(joined) > MAX_MESSAGE_CHARS:
            raise ValueError('Message text parts must be non-empty and within length limit')
        return joined
    raise ValueError('Unsupported message content format')


def parse_chat_completion_request(doc: Any) -> tuple[str, list[dict[str, str]], bool]:
    if not isinstance(doc, dict):
        raise ValueError('Request body must be a JSON object')
    for bad in UNSUPPORTED_REQUEST_FIELDS:
        if bad in doc and doc[bad] not in (None, [], {}):
            raise ValueError(f'Parameter "{bad}" is not supported by this custom backend')
    unknown = set(doc) - ALLOWED_COMPAT_FIELDS
    if unknown:
        raise ValueError(f'Unsupported request parameters: {", ".join(sorted(unknown)[:4])}')
    model = str(doc.get('model') or PUBLIC_MODEL_ID).strip()
    if model != PUBLIC_MODEL_ID:
        raise ValueError(f'Unknown model "{model}"; use "{PUBLIC_MODEL_ID}"')
    n_val = doc.get('n', 1)
    if type(n_val) is not int or n_val != 1:
        raise ValueError('Only n=1 is supported')
    stream = doc.get('stream', False)
    if type(stream) is not bool:
        raise ValueError('stream must be a boolean')
    raw_msgs = doc.get('messages')
    if not isinstance(raw_msgs, list) or not 1 <= len(raw_msgs) <= MAX_COMPAT_MESSAGES:
        raise ValueError(f'messages must contain 1..{MAX_COMPAT_MESSAGES} items')
    cleaned: list[dict[str, str]] = []
    for msg in raw_msgs:
        if not isinstance(msg, dict):
            raise ValueError('Each message must be an object')
        if msg.get('tool_calls') or msg.get('tool_call_id') or msg.get('function_call'):
            raise ValueError('Tool/function messages are not supported by this custom backend')
        role = msg.get('role')
        if role == 'developer':
            role = 'system'
        if role not in ('system', 'user', 'assistant'):
            raise ValueError(f'Unsupported message role: {role!r}')
        content = _extract_text_content(msg.get('content'))
        content.encode('utf-8')
        cleaned.append({'role': role, 'content': content})
    if not any(m['role'] == 'user' for m in cleaned):
        raise ValueError('At least one user message is required')
    return model, cleaned, stream


def render_sse_completion(completion_id: str, created: int, model: str, reply_text: str) -> bytes:
    """Format a buffered single-shot completion as OpenAI SSE chunks + terminal [DONE]."""
    chunks = [
        {
            'id': completion_id,
            'object': 'chat.completion.chunk',
            'created': created,
            'model': model,
            'choices': [{'index': 0, 'delta': {'role': 'assistant', 'content': ''}, 'finish_reason': None}],
        },
        {
            'id': completion_id,
            'object': 'chat.completion.chunk',
            'created': created,
            'model': model,
            'choices': [{'index': 0, 'delta': {'content': reply_text}, 'finish_reason': None}],
        },
        {
            'id': completion_id,
            'object': 'chat.completion.chunk',
            'created': created,
            'model': model,
            'choices': [{'index': 0, 'delta': {}, 'finish_reason': 'stop'}],
        },
    ]
    lines = [f'data: {json.dumps(ch, ensure_ascii=False, separators=(",", ":"))}\n\n' for ch in chunks]
    lines.append('data: [DONE]\n\n')
    return ''.join(lines).encode('utf-8')


class GrokBotCompatHandler:
    """Stateless OpenAI-compatible handler with credential-bound idempotency cache."""

    def __init__(self, app: Any):
        self.app = app
        self._idem_lock = threading.Lock()
        self._inflight: set[tuple[str, str]] = set()
        self._idem: OrderedDict[tuple[str, str], tuple[str, dict[str, Any]]] = OrderedDict()

    def list_models(self) -> tuple[int, dict[str, str], bytes]:
        body = json.dumps({
            'object': 'list',
            'data': [{
                'id': PUBLIC_MODEL_ID,
                'object': 'model',
                'created': 1735689600,
                'owned_by': 'open-personal-agent',
            }],
        }, ensure_ascii=False).encode('utf-8')
        return 200, {'Content-Type': 'application/json; charset=utf-8'}, body

    def chat_completions(
        self,
        raw_body: bytes,
        *,
        content_type: str = '',
        principal_fp: str = 'mcp',
        idempotency_key: str | None = None,
        hop: int = 0,
    ) -> tuple[int, dict[str, str], bytes]:
        policy = self.app.mcp_policy
        if not policy.has_grant('chat'):
            return openai_error(403, 'Caller credential does not grant chat access', err_type='permission_error', code='forbidden')
        if hop >= 1:
            return openai_error(403, 'Recursive external chat request', err_type='permission_error', code='forbidden')
        ctype = (content_type or '').split(';', 1)[0].strip().lower()
        if ctype and ctype != 'application/json':
            return openai_error(415, 'Content-Type must be application/json', code='unsupported_media_type')
        if len(raw_body) > MAX_COMPAT_BODY:
            return openai_error(413, 'Request body exceeds 256 KiB limit', code='payload_too_large')
        if getattr(self.app.agent, 'managed_billing', None):
            try:
                self.app.query_managed_billing_account(require_active=True)
            except Exception as exc:
                if getattr(exc, 'kind', None) == 'billing_exhausted' or getattr(exc, 'http_status', None) == 402:
                    return openai_error(402, str(exc), err_type='insufficient_quota', code=getattr(exc, 'billing_code', '') or 'insufficient_quota')
                if getattr(exc, 'http_status', None) == 429:
                    return openai_error(429, str(exc), err_type='rate_limit_error', code='rate_limit_exceeded')
                return openai_error(503, str(exc) or 'Billing gateway unavailable', err_type='server_error', code='billing_unavailable')
        try:
            doc = parse_config_json(raw_body)
            model, messages, stream = parse_chat_completion_request(doc)
        except (ValueError, RecursionError) as exc:
            return openai_error(400, str(exc))

        # Bind optional idempotency key to (credential_fingerprint, full effective request hash).
        clean_idem = (idempotency_key or '').strip()
        if clean_idem and len(clean_idem) > 128:
            return openai_error(400, 'Idempotency-Key exceeds 128 characters')
        cache_key = (principal_fp, clean_idem) if clean_idem else None
        if cache_key is not None:
            # A retry may select a different wire format for the same completion.
            request_fields = {key: value for key, value in doc.items() if key != 'stream'}
            req_hash = hashlib.sha256(json.dumps(
                request_fields, sort_keys=True, separators=(',', ':'),
            ).encode('ascii')).hexdigest()
            with self._idem_lock:
                hit = self._idem.get(cache_key)
                if hit is not None:
                    saved_hash, saved_res = hit
                    if saved_hash != req_hash:
                        return openai_error(
                            409, 'Idempotency-Key was already used with a different request payload',
                            err_type='conflict_error', code='idempotency_conflict',
                        )
                    self._idem.move_to_end(cache_key)
                    return self._format_response(saved_res, stream=stream)

                if cache_key in self._inflight:
                    return openai_error(409, 'A request with this Idempotency-Key is in progress',
                                        err_type='conflict_error', code='idempotency_in_progress')
                self._inflight.add(cache_key)

        try:
            res = self.app.agent.external_chat(messages, target=policy.external_model_target, hop=hop)
            record = {
                'id': 'chatcmpl-' + uid()[:24],
                'created': int(time.time()),
                'model': model,
                'reply': res['reply'],
            }
            result = self._format_response(record, stream=stream)
            if cache_key is not None:
                with self._idem_lock:
                    self._idem[cache_key] = (req_hash, record)
                    while len(self._idem) > MAX_IDEM_CACHE:
                        self._idem.popitem(last=False)
            return result
        except PermissionError as exc:
            return openai_error(403, str(exc), err_type='permission_error', code='forbidden')
        except ValueError as exc:
            return openai_error(400, str(exc))
        except RuntimeError as exc:
            return openai_error(429, str(exc), err_type='rate_limit_error', code='concurrency_limit')
        except Exception as exc:
            if getattr(exc, 'kind', None) == 'billing_exhausted' or getattr(exc, 'http_status', None) == 402:
                return openai_error(402, str(exc), err_type='insufficient_quota', code='insufficient_quota')
            if getattr(exc, 'http_status', None) == 429:
                return openai_error(429, str(exc), err_type='rate_limit_error', code='rate_limit_exceeded')
            return openai_error(502, 'Model backend failed to complete request', err_type='server_error', code='backend_error')
        finally:
            if cache_key is not None:
                with self._idem_lock:
                    self._inflight.discard(cache_key)

    @staticmethod
    def _format_response(record: dict[str, Any], *, stream: bool) -> tuple[int, dict[str, str], bytes]:
        if stream:
            body = render_sse_completion(record['id'], record['created'], record['model'], record['reply'])
            return 200, {'Content-Type': 'text/event-stream; charset=utf-8', 'X-Accel-Buffering': 'no'}, body
        body = json.dumps({
            'id': record['id'],
            'object': 'chat.completion',
            'created': record['created'],
            'model': record['model'],
            'choices': [{
                'index': 0,
                'message': {'role': 'assistant', 'content': record['reply']},
                'finish_reason': 'stop',
            }],
        }, ensure_ascii=False).encode('utf-8')
        return 200, {'Content-Type': 'application/json; charset=utf-8'}, body
