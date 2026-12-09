#!/usr/bin/env python3
"""Isolated custom-backend GrokBot HTTP model adapter (pure Python stdlib).

Supports all three Grok Build / custom-backend wire protocols:
- `chat_completions` -> POST <base_url>/chat/completions (OpenAI / xAI / OpenRouter / vLLM / Ollama / BYOK)
- `responses`        -> POST <base_url>/responses (OpenAI / xAI Responses API)
- `messages`         -> POST <base_url>/messages (Anthropic Messages API)

Supports optional standard Grok `~/.grok/config.toml` resolution (lazy `tomllib` import so
Python 3.10 core startup stays unaffected; API keys are ALWAYS sourced strictly from
`GROKBOT_API_KEY`, never from arbitrary env vars named inside TOML).
"""
from __future__ import annotations

import argparse
import http.client
import json
import math
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import tempfile
import time
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))

from server.adapter_output import AdapterOutputError, build_repair_prompt, parse_plan
from server.media_payload import (
    IMAGE_EXTRACT_SYSTEM,
    MAX_MEDIA_BODY,
    MEDIA_SYSTEM,
    decode_media,
    media_mode,
    validate_image_extract,
    validate_media_analysis,
    voice_transcript_messages,
)
from server.net_security import (
    OutboundNetworkError,
    pinned_request,
    resolve_and_validate_target,
    validate_outbound_url,
)
from server.telemetry import parse_retry_after

DEFAULT_BASE_URL = 'https://api.x.ai/v1'
DEFAULT_MODEL = 'grok-4'
DEFAULT_API_BACKEND = 'chat_completions'
VALID_API_BACKENDS = frozenset({'chat_completions', 'responses', 'messages'})
VALID_AUTH_HEADERS = frozenset({'bearer', 'x-api-key'})
SAFE_EXTRA_HEADERS = frozenset({
    'http-referer',
    'x-title',
    'x-client-name',
    'x-request-source',
    'openai-organization',
    'openai-project',
})
MODEL_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:/-]{0,159}$')
MAX_INPUT = 4 * 1024 * 1024
MAX_CONFIG_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
REQUEST_TIMEOUT = 85.0
DEFAULT_MEDIA_TIMEOUT = 85.0
MAX_REQUEST_TIMEOUT = 3600.0

EXIT_PROVIDER_AUTH = 42
EXIT_PROVIDER_QUOTA = 43
EXIT_PROVIDER_OVERLOADED = 44
EXIT_PROVIDER_TIMEOUT = 45
EXIT_BAD_JSON = 46
EXIT_CONFIG_ERROR = 47


class AdapterConfigError(ValueError):
    """Invalid custom-backend endpoint, protocol, TOML, or header configuration."""


class ProviderRequestError(RuntimeError):
    """Sanitized upstream provider error mapped to fixed worker exit codes."""

    def __init__(self, exit_code: int, message: str, *, upstream_status: str = 'none',
                 retry_after_seconds: int | None = None):
        super().__init__(message)
        self.exit_code = int(exit_code)
        self.upstream_status = str(upstream_status)
        self.retry_after_seconds = retry_after_seconds


def _write_error_meta(path: str | None, *, upstream_status: str = 'none',
                      retry_after_seconds: int | None = None) -> None:
    if not path:
        return
    doc: dict[str, object] = {}
    if upstream_status and upstream_status != 'none':
        doc['upstream_status'] = str(upstream_status)[:16]
    if retry_after_seconds is not None:
        doc['retry_after_seconds'] = int(retry_after_seconds)
    if not doc:
        return
    try:
        p = Path(path)
        if p.is_symlink():
            return
        data = json.dumps(doc, separators=(',', ':')).encode('utf-8')
        fd, tmp = tempfile.mkstemp(prefix='.err-', dir=str(p.parent))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(data)
            os.replace(tmp, p)
        finally:
            if os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
    except OSError:
        pass


def _parse_bool_flag(raw: str | None) -> bool:
    return (raw or '').strip().lower() in ('1', 'true', 'yes', 'on')


def _read_config_toml(config_path: str) -> dict[str, object]:
    """Read an explicit operator-configured Grok config.toml via bounded O_NOFOLLOW fd read."""
    try:
        import tomllib
    except ModuleNotFoundError as exc:
        raise AdapterConfigError('解析 Grok config.toml 需要 Python 3.11+') from exc

    p = Path(config_path)
    if not p.is_absolute():
        raise AdapterConfigError('GrokBot 配置文件路径必须为绝对路径')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    try:
        fd = os.open(str(p), flags)
    except OSError as exc:
        raise AdapterConfigError('GrokBot 配置文件无效或不可读') from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_CONFIG_BYTES:
            raise AdapterConfigError('GrokBot 配置文件无效或超过 64 KiB 上限')
        with os.fdopen(fd, 'rb') as stream:
            fd = -1
            raw = stream.read(MAX_CONFIG_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > MAX_CONFIG_BYTES:
        raise AdapterConfigError('GrokBot 配置文件超过 64 KiB 上限')
    try:
        parsed = tomllib.loads(raw.decode('utf-8'))
    except (ValueError, RecursionError) as exc:
        raise AdapterConfigError('GrokBot config.toml 解析失败') from exc
    if not isinstance(parsed, dict):
        raise AdapterConfigError('GrokBot config.toml 结构无效')
    models_sec = parsed.get('models', {})
    model_tables = parsed.get('model', {})
    if not isinstance(models_sec, dict) or not isinstance(model_tables, dict):
        raise AdapterConfigError('GrokBot 配置中的模型表无效')
    default_entry = models_sec.get('default', '')
    if not isinstance(default_entry, str):
        raise AdapterConfigError('GrokBot 配置中的默认模型名称无效')
    selected: dict[str, object] = {}
    if model_tables:
        entry = default_entry or (next(iter(model_tables)) if len(model_tables) == 1 else '')
        if not isinstance(model_tables.get(entry), dict):
            raise AdapterConfigError('GrokBot 配置需要指定有效的默认模型表')
        selected = model_tables[entry]
        for field in ('base_url', 'api_backend', 'model'):
            if field in selected and (not isinstance(selected[field], str) or not selected[field].strip()):
                raise AdapterConfigError(f'GrokBot 模型配置中的 {field} 无效')
    out: dict[str, object] = {}
    if isinstance(selected.get('base_url'), str) and selected['base_url'].strip():
        out['base_url'] = selected['base_url'].strip()
    if isinstance(selected.get('model'), str) and selected['model'].strip():
        out['model'] = selected['model'].strip()
    elif default_entry.strip():
        out['model'] = default_entry.strip()
    if isinstance(selected.get('api_backend'), str) and selected['api_backend'].strip():
        out['api_backend'] = selected['api_backend'].strip().lower()
    for field in ('max_tokens', 'max_completion_tokens'):
        if field in selected:
            value = selected[field]
            if type(value) is not int or not 64 <= value <= 32768:
                raise AdapterConfigError(f'GrokBot {field} 必须为 64 至 32768 的整数')
            out['max_tokens'] = value
    if 'temperature' in selected:
        value = selected['temperature']
        if type(value) not in (float, int) or not 0 <= value <= 2:
            raise AdapterConfigError('GrokBot temperature 必须为 0 至 2 的数值')
        out['temperature'] = float(value)
    return out


def _parse_extra_headers(raw: str | None) -> dict[str, str]:
    if not raw or not raw.strip():
        return {}
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise AdapterConfigError('PA_GROKBOT_EXTRA_HEADERS 必须为合法 JSON 对象') from exc
    if not isinstance(doc, dict) or len(doc) > len(SAFE_EXTRA_HEADERS):
        raise AdapterConfigError('PA_GROKBOT_EXTRA_HEADERS 格式或数量无效')
    cleaned: dict[str, str] = {}
    for k, v in doc.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise AdapterConfigError('自定义请求头键值必须为字符串')
        low = k.strip().lower()
        if low not in SAFE_EXTRA_HEADERS or low in cleaned:
            raise AdapterConfigError('包含不允许的自定义请求头')
        val = v.strip()
        if not val or len(val) > 256 or not val.isascii() or any(ord(ch) < 32 or ord(ch) == 127 for ch in val):
            raise AdapterConfigError('自定义请求头值无效')
        cleaned[low] = val
    return cleaned


def resolve_config(env: dict[str, str] | None = None, *, config_path: str | None = None) -> dict[str, object]:
    """Validate and resolve effective GrokBot custom-backend settings (identical in --check and run)."""
    src = os.environ if env is None else env
    cfg_file = config_path if config_path is not None else (src.get('PA_GROKBOT_CONFIG') or '').strip()
    toml_cfg = _read_config_toml(cfg_file) if cfg_file else {}

    allow_loopback_http = _parse_bool_flag(src.get('PA_GROKBOT_ALLOW_LOOPBACK_HTTP'))
    base_url = (src.get('PA_GROKBOT_BASE_URL') or '').strip() or str(toml_cfg.get('base_url') or DEFAULT_BASE_URL)
    try:
        base_url = validate_outbound_url(
            base_url,
            allow_loopback_http=allow_loopback_http,
            allow_path=True,
            label='GrokBot 自定义后端地址',
        )
    except OutboundNetworkError as exc:
        raise AdapterConfigError('GrokBot 自定义后端地址无效（仅允许 HTTPS 或显式启用的本机回环 HTTP）') from exc

    api_backend = (
        (src.get('PA_GROKBOT_API_BACKEND') or '').strip().lower()
        or str(toml_cfg.get('api_backend') or DEFAULT_API_BACKEND).strip().lower()
    )
    if api_backend not in VALID_API_BACKENDS:
        raise AdapterConfigError('GrokBot 自定义后端协议无效（仅支持 chat_completions、responses 或 messages）')

    model = (src.get('PA_GROKBOT_MODEL') or '').strip() or str(toml_cfg.get('model') or DEFAULT_MODEL).strip()
    if not MODEL_ID_RE.fullmatch(model):
        raise AdapterConfigError('GrokBot 模型标识格式无效')

    default_auth = 'x-api-key' if api_backend == 'messages' else 'bearer'
    auth_header = (src.get('PA_GROKBOT_AUTH_HEADER') or '').strip().lower() or default_auth
    if auth_header not in VALID_AUTH_HEADERS:
        raise AdapterConfigError('GrokBot 鉴权方式仅支持 bearer 或 x-api-key')

    extra_headers = _parse_extra_headers(src.get('PA_GROKBOT_EXTRA_HEADERS'))

    raw_max_tokens = (src.get('PA_GROKBOT_MAX_TOKENS') or '').strip()
    if raw_max_tokens:
        try:
            max_tokens = int(raw_max_tokens)
        except ValueError as exc:
            raise AdapterConfigError('PA_GROKBOT_MAX_TOKENS 必须为整数') from exc
    else:
        max_tokens = int(toml_cfg.get('max_tokens', 4096))
    if not 64 <= max_tokens <= 32768:
        raise AdapterConfigError('GrokBot max_tokens 必须在 64 至 32768 之间')

    return {
        'base_url': base_url,
        'api_backend': api_backend,
        'model': model,
        'auth_header': auth_header,
        'allow_loopback_http': allow_loopback_http,
        'extra_headers': extra_headers,
        'max_tokens': max_tokens,
        'temperature': toml_cfg.get('temperature'),
    }


def validate_messages(payload: dict) -> list[dict[str, str]]:
    if not isinstance(payload, dict) or set(payload) != {'messages'}:
        raise ValueError('需要 messages 数组')
    messages = payload['messages']
    if not isinstance(messages, list) or not 1 <= len(messages) <= 128:
        raise ValueError('需要 messages 数组')
    cleaned: list[dict[str, str]] = []
    for msg in messages:
        if (
            not isinstance(msg, dict)
            or set(msg) != {'role', 'content'}
            or msg['role'] not in ('system', 'user', 'assistant')
            or not isinstance(msg['content'], str)
            or not msg['content'].strip()
        ):
            raise ValueError('消息格式无效')
        cleaned.append({'role': msg['role'], 'content': msg['content']})
    if cleaned[-1]['role'] != 'user':
        raise ValueError('最后一条消息必须来自用户')
    return cleaned


def _endpoint_for(base_url: str, api_backend: str) -> str:
    suffix = {
        'chat_completions': '/chat/completions',
        'responses': '/responses',
        'messages': '/messages',
    }[api_backend]
    parsed = urlsplit(base_url)
    path = parsed.path.rstrip('/')
    if not path.endswith(suffix):
        path += suffix
    return parsed._replace(path=path).geturl()


def _build_text_request(config: dict[str, object], messages: list[dict[str, str]]) -> dict[str, object]:
    backend = str(config['api_backend'])
    model = str(config['model'])
    max_tokens = int(config['max_tokens'])
    json_guard = '请只输出一个合法的裸 JSON 对象，不要包含 Markdown 代码块、解释文字或任何额外前后缀。'

    sys_parts = [m['content'] for m in messages if m['role'] == 'system']
    convo = [m for m in messages if m['role'] != 'system']
    if not convo:
        raise ValueError('缺少对话消息')
    sys_text = '\n\n'.join([*sys_parts, json_guard])

    if backend == 'chat_completions':
        body: dict[str, object] = {
            'model': model,
            'messages': [{'role': 'system', 'content': sys_text}, *convo],
            'max_tokens': max_tokens,
            'stream': False,
        }
        if config.get('temperature') is not None:
            body['temperature'] = float(config['temperature'])
        return body

    if backend == 'responses':
        inp = []
        for m in convo:
            ctype = 'output_text' if m['role'] == 'assistant' else 'input_text'
            inp.append({'role': m['role'], 'content': [{'type': ctype, 'text': m['content']}]})
        body = {
            'model': model,
            'instructions': sys_text,
            'input': inp,
            'max_output_tokens': max_tokens,
            'stream': False,
        }
        if config.get('temperature') is not None:
            body['temperature'] = float(config['temperature'])
        return body

    # History windows can start mid-conversation. Keep assistant text attributed
    # to the assistant when supplying the required leading user turn.
    turns = []
    if convo[0]['role'] == 'assistant':
        turns.append({'role': 'user', 'content': '以下是之前的对话记录。'})
    for message in convo:
        if turns and turns[-1]['role'] == message['role']:
            turns[-1]['content'] += '\n\n' + message['content']
        else:
            turns.append(message.copy())
    body = {
        'model': model,
        'system': sys_text,
        'messages': turns,
        'max_tokens': max_tokens,
        'stream': False,
    }
    if config.get('temperature') is not None:
        body['temperature'] = float(config['temperature'])
    return body


def _build_media_request(config: dict[str, object], payload: dict) -> tuple[dict[str, object], str]:
    mode = media_mode(payload)
    kind, raw, mime = decode_media(payload)
    if kind in ('voice_audio', 'video'):
        raise AdapterConfigError('GrokBot 适配器不支持语音原声或视频分析')
    if kind == 'voice_transcript':
        return _build_text_request(config, voice_transcript_messages(raw)), mode

    b64 = payload['data_base64']
    sys_prompt = IMAGE_EXTRACT_SYSTEM if mode == 'extract' else MEDIA_SYSTEM
    user_prompt = (
        '请客观提取这张图片中的画面描述、清晰可见的文字、关键实体和不确定之处，按要求只输出一个裸 JSON 对象。'
        if mode == 'extract'
        else '请描述图片中的主要内容，转录清晰可见的文字；无法辨认的部分请说明，只输出一个裸 JSON 对象。'
    )
    backend = str(config['api_backend'])
    model = str(config['model'])
    max_tokens = int(config['max_tokens'])

    if backend == 'chat_completions':
        body: dict[str, object] = {
            'model': model,
            'messages': [
                {'role': 'system', 'content': sys_prompt},
                {
                    'role': 'user',
                    'content': [
                        {'type': 'text', 'text': user_prompt},
                        {'type': 'image_url', 'image_url': {'url': f'data:{mime};base64,{b64}'}},
                    ],
                },
            ],
            'max_tokens': max_tokens,
            'stream': False,
        }
        return body, mode

    if backend == 'responses':
        body = {
            'model': model,
            'instructions': sys_prompt,
            'input': [{
                'role': 'user',
                'content': [
                    {'type': 'input_text', 'text': user_prompt},
                    {'type': 'input_image', 'image_url': f'data:{mime};base64,{b64}'},
                ],
            }],
            'max_output_tokens': max_tokens,
            'stream': False,
        }
        return body, mode

    body = {
        'model': model,
        'system': sys_prompt,
        'messages': [{
            'role': 'user',
            'content': [
                {'type': 'text', 'text': user_prompt},
                {'type': 'image', 'source': {'type': 'base64', 'media_type': mime, 'data': b64}},
            ],
        }],
        'max_tokens': max_tokens,
        'stream': False,
    }
    return body, mode


def _extract_response_text(api_backend: str, doc: dict) -> tuple[str, bool, bool]:
    """Return `(text, truncated, refused)` from a validated provider JSON response."""
    if not isinstance(doc, dict):
        raise ValueError('Provider response is not a JSON object')

    if api_backend == 'chat_completions':
        choices = doc.get('choices')
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise ValueError('Missing choices in chat completions response')
        choice = choices[0]
        finish = str(choice.get('finish_reason') or '').lower()
        msg = choice.get('message')
        if not isinstance(msg, dict):
            raise ValueError('Missing message in chat completions choice')
        if msg.get('refusal'):
            return '', False, True
        content = msg.get('content')
        if isinstance(content, str):
            text = content
        elif isinstance(content, list):
            parts = [p.get('text', '') for p in content if isinstance(p, dict) and p.get('type') in ('text', 'output_text') and isinstance(p.get('text'), str)]
            text = ''.join(parts)
        else:
            text = ''
        truncated = finish in ('length', 'max_tokens')
        refused = finish == 'content_filter'
        return text, truncated, refused

    if api_backend == 'responses':
        status = str(doc.get('status') or '').lower()
        inc_details = doc.get('incomplete_details') if isinstance(doc.get('incomplete_details'), dict) else {}
        inc_reason = str(inc_details.get('reason') or '').lower()
        if status not in ('', 'completed', 'incomplete'):
            raise ValueError('Responses API did not complete the request')
        truncated = status == 'incomplete' and inc_reason != 'content_filter'
        refused = status == 'incomplete' and inc_reason == 'content_filter'
        texts: list[str] = []
        output = doc.get('output')
        if isinstance(output, list):
            for item in output:
                if not isinstance(item, dict):
                    continue
                if item.get('type') == 'message' and isinstance(item.get('content'), list):
                    for part in item['content']:
                        if not isinstance(part, dict):
                            continue
                        if part.get('type') == 'refusal':
                            refused = True
                        elif part.get('type') in ('output_text', 'text') and isinstance(part.get('text'), str):
                            texts.append(part['text'])
        if not texts and isinstance(doc.get('output_text'), str):
            texts.append(doc['output_text'])
        return ''.join(texts), truncated, refused

    # Anthropic Messages wire format
    stop_reason = str(doc.get('stop_reason') or '').lower()
    truncated = stop_reason == 'max_tokens'
    refused = stop_reason == 'refusal'
    content = doc.get('content')
    if not isinstance(content, list):
        raise ValueError('Missing content blocks in messages response')
    texts = [
        block['text']
        for block in content
        if isinstance(block, dict) and block.get('type') == 'text' and isinstance(block.get('text'), str)
    ]
    return ''.join(texts), truncated, refused


def _call_provider(config: dict[str, object], api_key: str, body: dict[str, object], *,
                   timeout: float = REQUEST_TIMEOUT) -> tuple[str, bool, bool]:
    endpoint = _endpoint_for(str(config['base_url']), str(config['api_backend']))
    try:
        target_info = resolve_and_validate_target(
            endpoint,
            allow_loopback_http=bool(config['allow_loopback_http']),
            label='GrokBot 自定义后端地址',
        )
    except OutboundNetworkError as exc:
        raise ProviderRequestError(EXIT_CONFIG_ERROR, 'GrokBot 自定义后端地址安全校验失败') from exc

    headers: dict[str, str] = {
        'Content-Type': 'application/json; charset=utf-8',
        'Accept': 'application/json',
        'User-Agent': 'OpenPersonalAgent-GrokBotAdapter/1.0',
        **dict(config['extra_headers']),  # type: ignore[arg-type]
    }
    if config['auth_header'] == 'x-api-key':
        headers['x-api-key'] = api_key
    else:
        headers['Authorization'] = 'Bearer ' + api_key
    if config['api_backend'] == 'messages':
        headers['anthropic-version'] = '2023-06-01'

    raw_body = json.dumps(body, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode('utf-8')
    try:
        status, resp_headers, raw_resp = pinned_request(
            target_info, 'POST', body=raw_body, headers=headers,
            timeout=timeout, max_response_bytes=MAX_RESPONSE_BYTES, read_body_for_status=200,
        )
    except TimeoutError as exc:
        raise ProviderRequestError(EXIT_PROVIDER_TIMEOUT, '上游响应超时') from exc
    except ssl.SSLCertVerificationError as exc:
        raise ProviderRequestError(EXIT_CONFIG_ERROR, '上游 TLS 证书验证失败') from exc
    except OverflowError as exc:
        raise ProviderRequestError(EXIT_BAD_JSON, '上游响应超过大小上限', upstream_status='200') from exc
    except (ssl.SSLError, http.client.HTTPException, OSError) as exc:
        raise ProviderRequestError(EXIT_PROVIDER_OVERLOADED, '上游连接失败') from exc

    retry_after = parse_retry_after(resp_headers.get('retry-after'))
    if status in (401, 403):
        raise ProviderRequestError(EXIT_PROVIDER_AUTH, '上游认证失败', upstream_status=str(status))
    if status == 429:
        raise ProviderRequestError(
            EXIT_PROVIDER_QUOTA, '上游额度或频率受限',
            upstream_status='429', retry_after_seconds=retry_after,
        )
    if 300 <= status < 400:
        raise ProviderRequestError(EXIT_CONFIG_ERROR, '上游返回重定向，已拒绝', upstream_status=str(status))
    if status == 408 or 500 <= status < 600:
        code = EXIT_PROVIDER_TIMEOUT if status in (408, 504) else EXIT_PROVIDER_OVERLOADED
        raise ProviderRequestError(
            code, '上游服务暂时不可用',
            upstream_status=str(status), retry_after_seconds=retry_after,
        )
    if status != 200:
        raise ProviderRequestError(EXIT_CONFIG_ERROR, '上游拒绝当前后端地址、模型或请求参数', upstream_status=str(status))

    try:
        doc = json.loads(raw_resp.decode('utf-8'))
        result = _extract_response_text(str(config['api_backend']), doc)
        text, truncated, refused = result
        if not (text.strip() or truncated or refused):
            raise ValueError('Missing text from provider response')
        return result
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise ProviderRequestError(EXIT_BAD_JSON, '上游响应格式无效', upstream_status='200') from exc


def _effective_timeout(timeout: float | None, *, media: bool = False) -> float:
    if timeout is None:
        return DEFAULT_MEDIA_TIMEOUT if media else REQUEST_TIMEOUT
    try:
        seconds = float(timeout)
    except (TypeError, ValueError, OverflowError) as exc:
        raise AdapterConfigError('timeout 参数无效') from exc
    if not math.isfinite(seconds) or seconds <= 0:
        raise AdapterConfigError('timeout 必须为正有限数值')
    cap = DEFAULT_MEDIA_TIMEOUT if media else MAX_REQUEST_TIMEOUT
    return min(seconds, cap)


def run_turn(payload: dict, *, api_key: str, config: dict[str, object], media: bool = False,
             timeout: float = REQUEST_TIMEOUT) -> dict:
    eff_timeout = _effective_timeout(timeout, media=media)
    deadline = time.monotonic() + eff_timeout
    if not api_key or not api_key.strip():
        raise AdapterConfigError('缺少显式配置的 GROKBOT_API_KEY')
    clean_key = api_key.strip()
    if not all(33 <= ord(ch) <= 126 for ch in clean_key):
        raise AdapterConfigError('GROKBOT_API_KEY 必须只包含可见 ASCII 字符')

    if media:
        req_body, mode = _build_media_request(config, payload)
    else:
        messages = validate_messages(payload)
        req_body = _build_text_request(config, messages)
        mode = None

    def _finalize(raw_text: str) -> dict:
        plan = parse_plan(raw_text)
        if media:
            try:
                return validate_image_extract(plan) if mode == 'extract' else validate_media_analysis(plan)
            except ValueError as exc:
                raise AdapterOutputError('媒体输出格式无效') from exc
        return plan

    rem_primary = deadline - time.monotonic()
    if rem_primary <= 0:
        raise ProviderRequestError(EXIT_PROVIDER_TIMEOUT, '上游响应超时')
    raw_text, truncated, refused = _call_provider(config, clean_key, req_body, timeout=rem_primary)
    if refused or truncated:
        # Never trigger JSON repair on refusal or truncated output.
        raise ProviderRequestError(EXIT_BAD_JSON, '上游输出被截断或拒答', upstream_status='200')
    try:
        return _finalize(raw_text)
    except AdapterOutputError:
        rem_repair = deadline - time.monotonic()
        if rem_repair <= 0.5:
            raise ProviderRequestError(EXIT_PROVIDER_TIMEOUT, '上游响应超时') from None
        # Permit at most ONE repair attempt on a complete, non-refused, non-truncated malformed plan.
        repair_msgs = [
            {'role': 'system', 'content': '你是严格 JSON 修复器。只返回一个合法裸 JSON 对象，不要附加任何解释或代码块。'},
            {'role': 'user', 'content': build_repair_prompt(raw_text)},
        ]
        repair_body = _build_text_request(config, repair_msgs)
        repaired_text, rep_trunc, rep_refused = _call_provider(
            config, clean_key, repair_body, timeout=min(rem_repair, 30.0),
        )
        if rep_refused or rep_trunc:
            raise ProviderRequestError(EXIT_BAD_JSON, '修复输出被截断或拒答', upstream_status='200')
        try:
            return _finalize(repaired_text)
        except AdapterOutputError as exc:
            raise ProviderRequestError(EXIT_BAD_JSON, '模型未返回合法 JSON 对象', upstream_status='200') from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Isolated custom-backend GrokBot model adapter')
    parser.add_argument('--check', action='store_true', help='Validate local config offline (0 network calls)')
    parser.add_argument('--media', action='store_true', help='Process media analysis/extract payload on stdin')
    parser.add_argument('--config', default=None, help='Optional absolute path to Grok config.toml')
    parser.add_argument('--error-meta', default=None, help='Optional path to write sanitized upstream status JSON')
    parser.add_argument('--timeout', type=float, default=None, help='Optional request timeout budget in seconds')
    args = parser.parse_args(argv)

    try:
        config = resolve_config(os.environ, config_path=args.config)
    except AdapterConfigError:
        return EXIT_CONFIG_ERROR

    if args.check:
        return 0

    limit = MAX_MEDIA_BODY if args.media else MAX_INPUT
    raw_in = sys.stdin.buffer.read(limit + 1)
    if not raw_in or len(raw_in) > limit:
        return 1
    try:
        payload = json.loads(raw_in.decode('utf-8'))
    except (ValueError, RecursionError):
        return 1

    try:
        eff_timeout = _effective_timeout(args.timeout, media=args.media)
        result = run_turn(
            payload,
            api_key=os.environ.get('GROKBOT_API_KEY', ''),
            config=config,
            media=args.media,
            timeout=eff_timeout,
        )
    except AdapterConfigError:
        return EXIT_CONFIG_ERROR
    except ProviderRequestError as exc:
        _write_error_meta(
            args.error_meta,
            upstream_status=exc.upstream_status,
            retry_after_seconds=exc.retry_after_seconds,
        )
        return exc.exit_code
    except ValueError:
        return EXIT_BAD_JSON

    sys.stdout.write(json.dumps(result, ensure_ascii=False, separators=(',', ':')))
    sys.stdout.flush()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
