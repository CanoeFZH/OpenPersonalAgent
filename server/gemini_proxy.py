"""Private model-provider bridge for the two conversation workers."""
import argparse
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import stat
import threading
import time
from urllib import error, request
from urllib.parse import quote, urlsplit

from .bedrock_protocol import (
    BedrockResponseError,
    DEFAULT_REGION as BEDROCK_DEFAULT_REGION,
    from_bedrock,
    to_bedrock,
    valid_model as valid_bedrock_model,
    valid_region as valid_bedrock_region,
)
from .gemini_protocol import GeminiResponseError, from_gemini, sanitize_native_gemini, stream_events, to_gemini
from .sse import DEFAULT_HEARTBEAT_SECONDS, accepts_sse, stream_sse_response
from .moa_protocol import (
    ThoughtSignatureCache,
    from_bedrock_moa,
    from_deepseek_moa,
    from_gemini_moa,
    stream_moa_events,
    to_bedrock_moa,
    to_deepseek_moa,
    to_gemini_moa,
)
from . import gemini_api_cli
from .deepseek_protocol import DeepSeekResponseError, from_deepseek, to_deepseek
from .harness_worker import messages_from, read_token
from .media_payload import (
    IMAGE_EXTRACT_SYSTEM,
    MAX_MEDIA_BODY,
    MEDIA_SYSTEM,
    TRANSCRIBE_SYSTEM,
    decode_media,
    media_mode,
    validate_image_extract,
    validate_media_analysis,
    validate_media_transcript,
    voice_transcript_messages,
)
from .telemetry import (
    CircuitBreaker,
    MetricsRegistry,
    normalize_route,
    parse_retry_after,
    sanitize_label,
    status_class,
)


GOOGLE = 'https://generativelanguage.googleapis.com'
DEEPSEEK = 'https://api.deepseek.com'
DEFAULT_MODEL = 'gemini-4-hydrogen'
GEMINI_MODEL_RE = re.compile(r'gemini-[a-z0-9.-]{1,90}')
NATIVE_GEMINI_ROUTE = re.compile(r'^/v1beta/models/gemini-[a-z0-9.-]{1,90}:(stream)?[Gg]enerateContent$')
ROUTES = {'/v1/responses': 'codex', '/v1/messages': 'cc'}
MOA_CODEX_ROUTE = '/v1/moa/responses'
MAX_BODY = 1024 * 1024


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class UpstreamError(Exception):
    def __init__(self, status, message, *, retryable=False, stage='provider', kind='provider_http',
                 upstream_status='none', retry_after_seconds=None):
        super().__init__(message)
        self.status = status
        self.retryable = retryable
        self.stage = sanitize_label('stage', stage)
        self.kind = sanitize_label('kind', kind)
        self.upstream_status = sanitize_label('status', upstream_status)
        self.retry_after_seconds = retry_after_seconds


def _upstream_timeout(cap, deadline):
    if deadline is None:
        return cap
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise UpstreamError(504, '调用时间已用尽。', kind='provider_timeout')
    return min(cap, remaining)


class ProviderHTTP:
    def __init__(self, origin=None):
        # Only tests inject an upstream. A request cannot supply a host or a key.
        origin = origin or self.official_origin
        if origin != self.official_origin:
            url = urlsplit(origin)
            if (url.scheme != 'http' or not ipaddress.ip_address(url.hostname).is_loopback
                    or url.username or url.password or url.query or url.fragment or url.path):
                raise ValueError('测试上游需要使用回环地址')
        self.origin = origin
        self.client = request.build_opener(request.ProxyHandler({}), NoRedirect())

    def post(self, path, headers, payload, *, origin=None, timeout=65):
        data = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode()
        req = request.Request((origin or self.origin) + path, data=data, headers={**headers, 'Content-Type': 'application/json'})
        try:
            with self.client.open(req, timeout=timeout) as res:
                body = res.read(2 * MAX_BODY + 1)
            if len(body) > 2 * MAX_BODY:
                raise ValueError()
            return json.loads(body)
        except error.HTTPError as exc:
            retry_after = parse_retry_after(exc.headers.get('Retry-After') if exc.headers else None)
            code = exc.code
            exc.close()
            if code == 429:
                raise UpstreamError(429, f'{self.name} 请求达到限额，请检查账户额度。',
                                    stage='provider', kind='provider_quota', upstream_status='429',
                                    retry_after_seconds=retry_after) from None
            if code == 402:
                raise UpstreamError(502, f'{self.name} 账户余额不足。',
                                    stage='provider', kind='provider_balance', upstream_status='402') from None
            if code in (401, 403):
                raise UpstreamError(502, f'{self.name} 拒绝了密钥或此模型的访问权限。',
                                    stage='provider', kind='provider_auth', upstream_status=str(code)) from None
            if code == 503:
                raise UpstreamError(502, f'{self.name} 上游返回 HTTP 503。', retryable=True,
                                    stage='provider', kind='provider_overloaded', upstream_status='503',
                                    retry_after_seconds=retry_after) from None
            raise UpstreamError(502, f'{self.name} 上游返回 HTTP {code}。',
                                stage='provider', kind='provider_http', upstream_status=str(code)) from None
        except TimeoutError:
            raise UpstreamError(502, f'无法取得有效的 {self.name} 响应。', retryable=True,
                                stage='provider', kind='provider_timeout', upstream_status='none') from None
        except (ValueError, RecursionError):
            raise UpstreamError(502, f'无法取得有效的 {self.name} 响应。', retryable=False,
                                stage='provider', kind='provider_bad_response', upstream_status='none') from None
        except OSError as exc:
            retryable = isinstance(getattr(exc, 'reason', None), TimeoutError)
            kind = 'provider_timeout' if retryable else 'network'
            raise UpstreamError(502, f'无法取得有效的 {self.name} 响应。', retryable=retryable,
                                stage='provider', kind=kind, upstream_status='none') from None


class GoogleGemini(ProviderHTTP):
    official_origin = GOOGLE
    name = 'Gemini'

    def generate(self, key, model, payload, *, timeout=65):
        return self.post('/v1beta/models/' + model + ':generateContent', {'x-goog-api-key': key}, payload, timeout=timeout)

    def generate_with_fallback(self, key, model, payload, *, fallback_model=None):
        if fallback_model and fallback_model != model:
            try:
                return self.generate(key, model, payload, timeout=25)
            except UpstreamError as exc:
                if not exc.retryable:
                    raise
                return self.generate(key, fallback_model, payload, timeout=40)
        return self.generate(key, model, payload, timeout=65)


class DeepSeekChat(ProviderHTTP):
    official_origin = DEEPSEEK
    name = 'DeepSeek'

    def generate(self, key, model, payload, *, timeout=65):
        return self.post('/chat/completions', {'Authorization':'Bearer ' + key}, payload, timeout=timeout)


class BedrockConverse(ProviderHTTP):
    official_origin = f'https://bedrock-runtime.{BEDROCK_DEFAULT_REGION}.amazonaws.com'
    name = 'Bedrock'

    def __init__(self, origin=None):
        self._test_origin = origin is not None
        super().__init__(origin)

    def generate(self, key, model, payload, *, region=BEDROCK_DEFAULT_REGION, timeout=65):
        if not valid_bedrock_region(region) or not valid_bedrock_model(model):
            raise UpstreamError(502, 'Bedrock 区域或模型标识无效。')
        path = '/model/' + quote(model, safe='') + '/converse'
        origin = None if self._test_origin else f'https://bedrock-runtime.{region}.amazonaws.com'
        return self.post(path, {'Authorization': 'Bearer ' + key}, payload, origin=origin, timeout=timeout)


def private_bytes(path, size):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > size:
            raise ValueError()
        value = source.read(size+1)
        if len(value) > size:
            raise ValueError()
        return value


def private_text(path, size):
    value = private_bytes(path, size).decode('ascii').rstrip('\r\n')
    if not all(33 <= ord(char) <= 126 for char in value):
        raise ValueError()
    return value


class Handler(BaseHTTPRequestHandler):
    timeout = 12

    def log_message(self, *args):
        pass

    def send_body(self, status, content_type, body):
        if getattr(self, '_response_started', False):
            return
        self._response_started = True
        self._last_status = status
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, data):
        self.send_body(status, 'application/json', json.dumps(data, ensure_ascii=False).encode())

    def _error_doc(self, status, message, *, stage='proxy', kind='unknown', upstream_status='none',
                   retry_after_seconds=None, timeout_source=''):
        category = {400:'invalid_request_error', 401:'authentication_error', 429:'rate_limit_error'}.get(status,'api_error')
        err = {
            'type': category,
            'message': message,
            'stage': sanitize_label('stage', stage),
            'kind': sanitize_label('kind', kind),
            'upstream_status': sanitize_label('status', upstream_status),
        }
        if retry_after_seconds is not None:
            err['retry_after_seconds'] = round(float(retry_after_seconds), 1)
        if timeout_source in gemini_api_cli.TIMEOUT_SOURCES:
            err['timeout_source'] = timeout_source
        return {'type': 'error', 'error': err}

    def fail(self, status, message, *, stage='proxy', kind='unknown', upstream_status='none',
             retry_after_seconds=None, timeout_source=''):
        self.send_json(status, self._error_doc(
            status, message, stage=stage, kind=kind, upstream_status=upstream_status,
            retry_after_seconds=retry_after_seconds, timeout_source=timeout_source,
        ))

    def authorized(self):
        bearer = self.headers.get('Authorization', '')
        secret = (bearer[7:] if bearer.startswith('Bearer ')
                  else self.headers.get('x-api-key') or self.headers.get('x-goog-api-key', ''))
        if hmac.compare_digest(secret.encode('latin-1'), self.server.token):
            return True
        self.fail(401, '需要代理通信令牌。', stage='proxy', kind='backend_auth')
        return False

    def do_GET(self):
        if not self.authorized():
            return
        route_path = self.path.partition('?')[0]
        if route_path == '/metrics':
            self.server.breaker.refresh_metrics()
            return self.send_json(200, self.server.metrics.snapshot())
        if route_path == '/v1/gemini-api/health':
            return self.send_json(200, self.server.gemini_api_health())
        if route_path != '/health':
            return self.fail(404, '接口不存在。', stage='proxy', kind='invalid_input')
        try:
            config = self.server.configuration()
        except (ValueError, OSError):
            return self.send_json(200, {'ready':False, 'reason':'模型代理私有配置无效'})
        status = {'provider':config['provider'], 'ready':bool(config['api_key']), 'model':config['model'],
                  'reason':'已配置' if config['api_key'] else '等待密钥'}
        if config['provider'] == 'gemini' and config.get('fallback_model'):
            status['fallback_model'] = config['fallback_model']
        if config['provider'] == 'bedrock':
            status['region'] = config['region']
            if config.get('models'):
                status['models'] = config['models']
        try:
            gemini = self.server.gemini_configuration()
        except (ValueError, OSError):
            status['gemini_ready'] = False
        else:
            status['gemini_ready'] = bool(gemini['api_key'])
            status['gemini_model'] = gemini['model']
            if gemini.get('fallback_model'):
                status['gemini_fallback_model'] = gemini['fallback_model']
        self.send_json(200, status)

    def do_POST(self):
        t0 = time.monotonic()
        self._last_status = 500
        route_path = self.path.partition('?')[0]
        norm_route = normalize_route(route_path)
        try:
            self._handle_post(route_path)
        finally:
            st = str(self._last_status)
            self.server.metrics.inc('pa_http_requests_total', {
                'route': norm_route, 'method': 'POST', 'status': st, 'status_class': status_class(self._last_status),
            })
            self.server.metrics.observe('pa_http_request_duration_seconds', time.monotonic() - t0, {
                'route': norm_route, 'method': 'POST',
            })

    def handle_media(self, length):
        budgets = self.headers.get_all('X-Personal-Agent-Timeout', [])
        deadline = None
        if budgets:
            try:
                seconds = float(budgets[0])
                if len(budgets) != 1 or not math.isfinite(seconds):
                    raise ValueError
            except ValueError:
                return self.fail(400, '调用超时参数无效。', stage='proxy', kind='invalid_input')
            deadline = time.monotonic() + min(100.0, seconds)
        provider = self.headers.get('X-Personal-Agent-Upstream') or 'gemini'
        client = self.headers.get('X-Personal-Agent-Client')
        if provider not in ('gemini', 'bedrock', 'deepseek'):
            return self.fail(400, '未知媒体分析上游。', stage='proxy', kind='invalid_input')
        use_gemini_only = provider == 'gemini' and client not in ('cc', 'codex')
        try:
            config = self.server.gemini_configuration() if use_gemini_only else self.server.configuration()
        except (ValueError, OSError):
            return self.fail(503, '请检查模型代理私有配置。', stage='proxy', kind='proxy_config')
        if config['provider'] != provider:
            return self.fail(409, '模型供应商已切换，请重新加载对应的运行服务。',
                             stage='proxy', kind='proxy_upstream_mismatch')
        key = config['api_key']
        if not key:
            return self.fail(503, '请先配置模型服务的 API Key。', stage='proxy', kind='proxy_config')
        model = config.get('models', {}).get(client) or config['model']
        try:
            payload = json.loads(self.rfile.read(length))
            mode = media_mode(payload)
            media_kind, raw_bytes, mime = decode_media(payload)
        except (ValueError, TypeError, RecursionError):
            return self.fail(400, '媒体请求格式无效。', stage='proxy', kind='invalid_input')
        if mode == 'transcribe':
            if media_kind != 'voice_audio' or provider != 'gemini':
                return self.fail(400, '当前模型上游不支持语音听写模式。', stage='proxy', kind='invalid_input')
            system_text = TRANSCRIBE_SYSTEM
            instruction = '请将这段音频原封不动地逐字听写为文本，保留原语言、数字、专有名词与否定词，听不清标注[听不清]，不要概括或回答。'
        elif mode == 'extract':
            if media_kind != 'image' or provider == 'deepseek':
                return self.fail(400, '当前模型上游不支持图片结构化提取模式。', stage='proxy', kind='invalid_input')
            system_text = IMAGE_EXTRACT_SYSTEM
            instruction = '请客观提取这张图片中的画面描述、清晰可见的文字（例如菜名、标题、日期、价格）、关键实体和不确定之处，按要求输出 JSON。'
        elif media_kind == 'voice_transcript':
            system_text = MEDIA_SYSTEM
            messages = voice_transcript_messages(raw_bytes)
            instruction = messages[1]['content']
        elif media_kind == 'image' and provider != 'deepseek':
            system_text = MEDIA_SYSTEM
            instruction = '请描述图片中的主要内容，转录清晰可见的文字；无法辨认的部分请说明。'
        elif media_kind == 'voice_audio' and provider == 'gemini':
            system_text = MEDIA_SYSTEM
            instruction = '请准确听写这段语音的原话内容并提炼要点；听不清或无法辨认的部分请如实说明。'
        else:
            return self.fail(400, '当前模型上游不支持此媒体类型。', stage='proxy', kind='invalid_input')
        parts = [{'text': instruction}]
        try:
            timeout_kw = {'timeout': _upstream_timeout(65, deadline)} if deadline is not None else {}
            if provider == 'bedrock':
                if media_kind == 'image':
                    parts.append({'image': {'format': mime.split('/', 1)[1], 'source': {'bytes': payload['data_base64']}}})
                native = {
                    'system': [{'text': system_text}],
                    'messages': [{'role': 'user', 'content': parts}],
                    'inferenceConfig': {'maxTokens': 4096},
                }
                result = self.server.call_upstream(
                    'bedrock', model, 'media',
                    lambda: self.server.bedrock.generate(key, model, native, region=config['region'], **timeout_kw),
                )
                reply = from_bedrock('cc', result, model)
            elif provider == 'deepseek':
                native = {
                    'model': model, 'messages': messages, 'response_format': {'type': 'json_object'},
                    'max_tokens': 4096, 'stream': False,
                }
                result = self.server.call_upstream(
                    'deepseek', model, 'media',
                    lambda: self.server.deepseek.generate(key, model, native, **timeout_kw),
                )
                reply = from_deepseek('cc', result, model)
            else:
                if media_kind != 'voice_transcript':
                    parts.append({'inlineData': {'mimeType': mime, 'data': payload['data_base64']}})
                native = {
                    'systemInstruction': {'parts': [{'text': system_text}]},
                    'contents': [{'role': 'user', 'parts': parts}],
                    'generationConfig': {'responseMimeType': 'application/json', 'maxOutputTokens': 4096},
                }
                result = self.server.call_gemini(
                    key, model, native, fallback_model=config.get('fallback_model'), role='media', deadline=deadline,
                )
                reply = from_gemini('cc', result, model)
                if mode == 'transcribe':
                    cand = (result.get('candidates') or [{}])[0]
                    if not isinstance(cand, dict) or cand.get('finishReason') != 'STOP':
                        raise GeminiResponseError('语音听写被截断，未取得完整原文。')
            raw_text = reply['content'][0]['text'].strip()
            if raw_text.startswith('```'):
                lines = raw_text.splitlines()
                if len(lines) >= 2 and lines[-1].strip() == '```':
                    raw_text = '\n'.join(lines[1:-1]).strip()
            parsed_json = json.loads(raw_text)
            if mode == 'transcribe':
                analysis = validate_media_transcript(parsed_json)
            elif mode == 'extract':
                analysis = validate_image_extract(parsed_json)
            else:
                analysis = validate_media_analysis(parsed_json)
        except UpstreamError as exc:
            self.server.metrics.inc('pa_media_requests_total', {'media_kind': media_kind, 'result': 'error'})
            return self.fail(exc.status, str(exc), stage=exc.stage, kind=exc.kind,
                             upstream_status=exc.upstream_status, retry_after_seconds=exc.retry_after_seconds)
        except (GeminiResponseError, DeepSeekResponseError, BedrockResponseError,
                ValueError, TypeError, IndexError, KeyError, RecursionError):
            self.server.metrics.inc('pa_media_requests_total', {'media_kind': media_kind, 'result': 'error'})
            return self.fail(502, '媒体分析服务返回格式无效。',
                             stage='provider', kind='provider_bad_response', upstream_status='200')
        self.server.metrics.inc('pa_media_requests_total', {'media_kind': media_kind, 'result': 'ok'})
        return self.send_json(200, {'result': analysis})

    def handle_gemini_api(self, route_path, length, *, is_background=False):
        budgets = self.headers.get_all('X-Personal-Agent-Timeout', [])
        try:
            if len(budgets) > 1:
                raise ValueError
            seconds = float(budgets[0]) if budgets else 90.0
            if not math.isfinite(seconds):
                raise ValueError
        except ValueError:
            return self.fail(400, '调用超时参数无效。', stage='proxy', kind='invalid_input')
        max_cap = 30.0 if is_background else (180.0 if route_path == '/v1/gemini-api/media' else 3600.0)
        deadline = time.monotonic() + min(max_cap, seconds)
        if seconds <= 0:
            return self.fail(504, 'Gemini API 请求时间已用尽。', stage='provider', kind='provider_timeout',
                             upstream_status='none', timeout_source='local_slice')
        try:
            gemini = self.server.gemini_configuration()
        except (ValueError, OSError):
            return self.fail(503, '请检查模型代理私有配置。', stage='proxy', kind='proxy_config')
        key = gemini['api_key']
        model = gemini['model']
        fallback = gemini.get('fallback_model') or ''
        if not key:
            return self.fail(503, '请先配置 Gemini API Key。', stage='proxy', kind='proxy_config')
        try:
            payload = json.loads(self.rfile.read(length))
        except (ValueError, TypeError, RecursionError):
            return self.fail(400, '请求 JSON 格式无效。', stage='proxy', kind='invalid_input')
        req_timeout = deadline - time.monotonic()
        if req_timeout <= 0:
            return self.fail(504, 'Gemini API 请求时间已用尽。', stage='provider', kind='provider_timeout',
                             upstream_status='none', timeout_source='local_slice')
        no_fallback = (self.headers.get('X-Personal-Agent-No-Fallback') or '').strip() == '1'
        wants_sse = (
            (not is_background)
            and route_path in ('/v1/gemini-api/chat', '/v1/gemini-api/tool')
            and accepts_sse(self.headers.get('Accept'))
        )
        try:
            if route_path == '/v1/gemini-api/chat':
                try:
                    msgs = messages_from(payload)
                except ValueError:
                    return self.fail(400, '对话消息格式无效。', stage='proxy', kind='invalid_input')
                chat_kwargs = {
                    'api_key': key, 'model': model, 'fallback_model': fallback,
                    'timeout': req_timeout, 'binary': self.server.gemini_api_bin,
                }
                if is_background:
                    chat_kwargs['background'] = True
                    chat_kwargs['no_fallback'] = True
                elif no_fallback:
                    chat_kwargs['no_fallback'] = True
                if wants_sse:
                    def _run_chat(_progress):
                        try:
                            cur_to = deadline - time.monotonic()
                            if cur_to <= 0:
                                doc = self._error_doc(
                                    504, 'Gemini API 请求时间已用尽。', stage='provider',
                                    kind='provider_timeout', upstream_status='none', timeout_source='local_slice',
                                )
                                return ('error', {'status': 504, **doc})
                            call_kw = dict(chat_kwargs)
                            call_kw['timeout'] = cur_to
                            return ('result', {'result': gemini_api_cli.chat_plan(msgs, **call_kw)})
                        except gemini_api_cli.GeminiCLIError as exc:
                            doc = self._error_doc(
                                exc.status, str(exc), stage=exc.stage, kind=exc.kind,
                                upstream_status=exc.upstream_status, retry_after_seconds=exc.retry_after_seconds,
                                timeout_source=getattr(exc, 'timeout_source', ''),
                            )
                            return ('error', {'status': exc.status, **doc})
                    self._response_started = True
                    self._last_status = 200
                    self._slot_owned_by_sse = True
                    hb = getattr(self.server, 'sse_heartbeat_interval', DEFAULT_HEARTBEAT_SECONDS)
                    stream_sse_response(
                        self, _run_chat, heartbeat_interval=hb, initial_stage='model',
                        on_complete=lambda: self.server.release_call_slot(is_background=is_background),
                        thread_name='pa-gemini-chat-sse',
                    )
                    return None
                res = gemini_api_cli.chat_plan(msgs, **chat_kwargs)
                return self.send_json(200, {'result': res})
            if route_path == '/v1/gemini-api/media':
                res = gemini_api_cli.media_analyze(
                    payload, api_key=key, model=model, fallback_model=fallback,
                    timeout=req_timeout, binary=self.server.gemini_api_bin,
                )
                return self.send_json(200, {'result': res})
            if route_path == '/v1/gemini-api/tool':
                if not isinstance(payload, dict) or set(payload) != {'action', 'params'} or not isinstance(payload['action'], str):
                    return self.fail(400, 'Gemini API 工具请求格式无效。', stage='proxy', kind='invalid_input')
                if wants_sse:
                    action = payload['action']
                    params = payload['params']

                    def _run_tool(_progress):
                        try:
                            cur_to = deadline - time.monotonic()
                            if cur_to <= 0:
                                doc = self._error_doc(
                                    504, 'Gemini API 请求时间已用尽。', stage='provider',
                                    kind='provider_timeout', upstream_status='none', timeout_source='local_slice',
                                )
                                return ('error', {'status': 504, **doc})
                            res_tool = gemini_api_cli.run_tool(
                                action, params, api_key=key, model=model,
                                fallback_model=fallback, timeout=cur_to, binary=self.server.gemini_api_bin,
                            )
                            return ('result', {'result': res_tool})
                        except gemini_api_cli.GeminiCLIError as exc:
                            doc = self._error_doc(
                                exc.status, str(exc), stage=exc.stage, kind=exc.kind,
                                upstream_status=exc.upstream_status, retry_after_seconds=exc.retry_after_seconds,
                                timeout_source=getattr(exc, 'timeout_source', ''),
                            )
                            return ('error', {'status': exc.status, **doc})

                    self._response_started = True
                    self._last_status = 200
                    self._slot_owned_by_sse = True
                    hb = getattr(self.server, 'sse_heartbeat_interval', DEFAULT_HEARTBEAT_SECONDS)
                    stream_sse_response(
                        self, _run_tool, heartbeat_interval=hb, initial_stage='tool',
                        on_complete=lambda: self.server.release_call_slot(is_background=is_background),
                        thread_name='pa-gemini-tool-sse',
                    )
                    return None
                res = gemini_api_cli.run_tool(
                    payload['action'], payload['params'], api_key=key, model=model,
                    fallback_model=fallback, timeout=req_timeout, binary=self.server.gemini_api_bin,
                )
                return self.send_json(200, {'result': res})
            return self.fail(404, '接口不存在。', stage='proxy', kind='invalid_input')
        except gemini_api_cli.GeminiCLIError as exc:
            return self.fail(
                exc.status, str(exc), stage=exc.stage, kind=exc.kind,
                upstream_status=exc.upstream_status, retry_after_seconds=exc.retry_after_seconds,
                timeout_source=getattr(exc, 'timeout_source', ''),
            )

    def handle_moa_responses(self, length):
        """Strictly allowlisted Codex multi-agent Responses endpoint, isolated from foreground slots."""
        client = (self.headers.get('X-Personal-Agent-Client') or '').strip().lower()
        if client != 'codex':
            return self.fail(403, '该 MOA 协议入口仅允许 Codex 服务调用。',
                             stage='proxy', kind='backend_auth')
        try:
            config = self.server.configuration()
        except (ValueError, OSError):
            return self.fail(503, '请检查模型代理私有配置。', stage='proxy', kind='proxy_config')
        provider, key = config['provider'], config['api_key']
        model = config.get('models', {}).get('codex') or config['model']
        expected = self.headers.get('X-Personal-Agent-Upstream')
        if expected is not None and expected != provider:
            return self.fail(409, '模型供应商已切换，请重新加载对应的运行服务。',
                             stage='proxy', kind='proxy_upstream_mismatch')
        if not key:
            return self.fail(503, '请先配置模型服务的 API Key。', stage='proxy', kind='proxy_config')
        try:
            payload = json.loads(self.rfile.read(length))
            if provider == 'deepseek':
                native, declared_map = to_deepseek_moa(
                    payload, model, sig_cache=self.server.moa_deepseek_reasoning_cache,
                )
            elif provider == 'bedrock':
                native, declared_map = to_bedrock_moa(payload)
            else:
                fallback = config.get('fallback_model')
                # Keep multi-turn tool history pinned to the fallback model if an earlier turn in
                # this conversation already fell back to it, preserving exact thoughtSignatures.
                active_model = model
                active_fallback = fallback
                if fallback and isinstance(payload.get('input'), list):
                    hist_ids = [
                        it.get('call_id').strip() for it in payload['input']
                        if isinstance(it, dict) and it.get('type') == 'function_call'
                        and isinstance(it.get('call_id'), str) and it.get('call_id').strip()
                    ]
                    pinned = self.server.moa_sig_cache.find_model_for_calls(hist_ids)
                    if pinned == fallback:
                        active_model = fallback
                        active_fallback = None
                native, declared_map = to_gemini_moa(
                    payload, model=active_model, sig_cache=self.server.moa_sig_cache,
                )
        except (ValueError, TypeError, RecursionError, AttributeError):
            return self.fail(400, 'MOA 请求包含未授权工具或无效格式。', stage='proxy', kind='invalid_input')

        try:
            resp_model = payload.get('model') or model
            if provider == 'deepseek':
                result = self.server.call_upstream(
                    'deepseek', model, 'primary',
                    lambda: self.server.deepseek.generate(key, model, native),
                )
                reply = from_deepseek_moa(
                    result, resp_model, declared_map,
                    upstream_model=model, sig_cache=self.server.moa_deepseek_reasoning_cache,
                )
            elif provider == 'bedrock':
                result = self.server.call_upstream(
                    'bedrock', model, 'primary',
                    lambda: self.server.bedrock.generate(key, model, native, region=config['region']),
                )
                reply = from_bedrock_moa(result, resp_model, declared_map)
            else:
                result, used_model = self.server.call_gemini_with_model(
                    key, active_model, native, fallback_model=active_fallback, role='primary',
                    fallback_on_quota=True,
                    fallback_payload_builder=(
                        (lambda fb_model: to_gemini_moa(
                            payload, model=fb_model, sig_cache=self.server.moa_sig_cache,
                            allow_skip_signature=True,
                        )[0])
                        if active_fallback else None
                    ),
                )
                reply = from_gemini_moa(
                    result, resp_model, declared_map,
                    upstream_model=used_model, sig_cache=self.server.moa_sig_cache,
                )
        except UpstreamError as exc:
            return self.fail(exc.status, str(exc), stage=exc.stage, kind=exc.kind,
                             upstream_status=exc.upstream_status, retry_after_seconds=exc.retry_after_seconds)
        except (GeminiResponseError, DeepSeekResponseError, BedrockResponseError) as exc:
            return self.fail(502, str(exc), stage='provider', kind='provider_bad_response', upstream_status='200')

        if payload.get('stream'):
            events = ''.join(
                'event: ' + event + '\ndata: ' + json.dumps(data, ensure_ascii=False) + '\n\n'
                for event, data in stream_moa_events(reply)
            )
            return self.send_body(200, 'text/event-stream', events.encode())
        return self.send_json(200, reply)

    def _handle_post(self, route_path):
        if not self.authorized():
            return
        is_media = route_path == '/v1/media'
        is_gemini_api = route_path in ('/v1/gemini-api/chat', '/v1/gemini-api/media', '/v1/gemini-api/tool')
        is_moa_codex = route_path == MOA_CODEX_ROUTE
        kind = ROUTES.get(route_path)
        native_match = None if (kind or is_media or is_gemini_api or is_moa_codex) else NATIVE_GEMINI_ROUTE.fullmatch(route_path)
        if not kind and not native_match and not is_media and not is_gemini_api and not is_moa_codex:
            return self.fail(404, '接口不存在。', stage='proxy', kind='invalid_input')
        if self.headers.get('Transfer-Encoding') or self.headers.get('Content-Encoding', 'identity') != 'identity':
            return self.fail(400, '请求编码不受支持。', stage='proxy', kind='invalid_input')
        try:
            length = int(self.headers.get('Content-Length','0'))
        except ValueError:
            length = 0
        max_len = MAX_MEDIA_BODY if (is_media or route_path in ('/v1/gemini-api/media', '/v1/gemini-api/tool')) else MAX_BODY
        if not 0 < length <= max_len:
            return self.fail(413 if length > max_len else 400, '请求长度无效。', stage='proxy', kind='invalid_input')
        is_bg_chat = False
        if route_path == '/v1/gemini-api/chat':
            priorities = self.headers.get_all('X-Personal-Agent-Priority', [])
            priority = priorities[0].strip().lower() if priorities else 'interactive'
            if len(priorities) > 1 or priority not in ('interactive', 'background'):
                return self.fail(400, '请求优先级无效。', stage='proxy', kind='invalid_input')
            is_bg_chat = priority == 'background'
        if is_moa_codex:
            if not self.server.moa_waiters.acquire(blocking=False):
                self.server.metrics.inc('pa_proxy_busy_rejected_total')
                return self.fail(429, '模型代理繁忙，请稍后重试。', stage='proxy', kind='proxy_busy', upstream_status='none')
            try:
                acquired = self.server.moa_calls.acquire(timeout=12.0)
            finally:
                self.server.moa_waiters.release()
        else:
            acquired = self.server.acquire_call_slot(is_background=is_bg_chat)
        if not acquired:
            self.server.metrics.inc('pa_proxy_busy_rejected_total')
            return self.fail(429, '模型代理繁忙，请稍后重试。', stage='proxy', kind='proxy_busy', upstream_status='none')
        self._slot_owned_by_sse = False
        try:
            if is_moa_codex:
                return self.handle_moa_responses(length)
            if is_gemini_api:
                return self.handle_gemini_api(route_path, length, is_background=is_bg_chat)
            if is_media:
                return self.handle_media(length)
            if native_match:
                try:
                    gemini = self.server.gemini_configuration()
                except (ValueError, OSError):
                    return self.fail(503, '请检查模型代理私有配置。', stage='proxy', kind='proxy_config')
                key, model, fallback = gemini['api_key'], gemini['model'], gemini.get('fallback_model')
                if not key:
                    return self.fail(503, '请先配置模型服务的 API Key。', stage='proxy', kind='proxy_config')
                try:
                    payload = json.loads(self.rfile.read(length))
                    native = sanitize_native_gemini(payload)
                except (ValueError, TypeError, RecursionError, AttributeError):
                    return self.fail(400, '需要受支持的纯文本对话请求。', stage='proxy', kind='invalid_input')
                try:
                    result = self.server.call_gemini(
                        key, model, native, fallback_model=fallback, role='primary',
                        primary_timeout=(90 if (fallback and fallback != model) else 150),
                        fallback_timeout=60,
                    )
                    from_gemini('cc', result, model)
                except UpstreamError as exc:
                    return self.fail(exc.status, str(exc), stage=exc.stage, kind=exc.kind,
                                     upstream_status=exc.upstream_status, retry_after_seconds=exc.retry_after_seconds)
                except GeminiResponseError as exc:
                    return self.fail(502, str(exc), stage='provider', kind='provider_bad_response', upstream_status='200')
                if native_match.group(1):
                    body = 'data: ' + json.dumps(result, ensure_ascii=False) + '\n\n'
                    return self.send_body(200, 'text/event-stream', body.encode())
                return self.send_json(200, result)
            try:
                config = self.server.configuration()
            except (ValueError, OSError):
                return self.fail(503, '请检查模型代理私有配置。', stage='proxy', kind='proxy_config')
            provider, key = config['provider'], config['api_key']
            model = config.get('models', {}).get(kind) or config['model']
            expected = self.headers.get('X-Personal-Agent-Upstream')
            if expected is not None and expected != provider:
                return self.fail(409, '模型供应商已切换，请重新加载对应的运行服务。',
                                 stage='proxy', kind='proxy_upstream_mismatch')
            if not key:
                return self.fail(503, '请先配置模型服务的 API Key。', stage='proxy', kind='proxy_config')
            try:
                payload = json.loads(self.rfile.read(length))
                if provider == 'deepseek':
                    native = to_deepseek(kind, payload, model)
                    call = lambda: self.server.call_upstream(
                        'deepseek', model, 'primary', lambda: self.server.deepseek.generate(key, model, native))
                    convert = from_deepseek
                elif provider == 'bedrock':
                    native = to_bedrock(kind, payload)
                    call = lambda: self.server.call_upstream(
                        'bedrock', model, 'primary', lambda: self.server.bedrock.generate(key, model, native, region=config['region']))
                    convert = from_bedrock
                else:
                    native = to_gemini(kind, payload)
                    fallback = config.get('fallback_model')
                    call = lambda: self.server.call_gemini(
                        key, model, native, fallback_model=fallback, role='primary',
                        primary_timeout=(90 if (fallback and fallback != model) else 150),
                        fallback_timeout=60,
                    )
                    convert = from_gemini
            except (ValueError, TypeError, RecursionError, AttributeError):
                return self.fail(400, '需要受支持的纯文本对话请求。', stage='proxy', kind='invalid_input')
            try:
                result = call()
                reply = convert(kind, result, payload.get('model') or model)
            except UpstreamError as exc:
                return self.fail(exc.status, str(exc), stage=exc.stage, kind=exc.kind,
                                 upstream_status=exc.upstream_status, retry_after_seconds=exc.retry_after_seconds)
            except (GeminiResponseError, DeepSeekResponseError, BedrockResponseError) as exc:
                return self.fail(502, str(exc), stage='provider', kind='provider_bad_response', upstream_status='200')
            if payload.get('stream'):
                # These CLIs consume SSE even for a single completed assistant turn.
                events = ''.join('event: ' + event + '\ndata: ' + json.dumps(data, ensure_ascii=False) + '\n\n'
                                 for event, data in stream_events(kind, reply))
                return self.send_body(200, 'text/event-stream', events.encode())
            self.send_json(200, reply)
        finally:
            if not getattr(self, '_slot_owned_by_sse', False):
                if is_moa_codex:
                    self.server.moa_calls.release()
                else:
                    self.server.release_call_slot(is_background=is_bg_chat)


class GeminiServer(ThreadingHTTPServer):
    def __init__(self, address, token, key_file, *, model=DEFAULT_MODEL, upstream=None, deepseek=None, bedrock=None,
                 breaker=None, metrics=None, gemini_api_bin=None):
        self.token = token
        self.key_file = Path(key_file)
        self.model = model
        self.gemini_api_bin = gemini_api_bin
        self.upstream = upstream or GoogleGemini()
        self.deepseek = deepseek or DeepSeekChat()
        self.bedrock = bedrock or BedrockConverse()
        self.metrics = metrics or MetricsRegistry('gemini_proxy')
        self.breaker = breaker or CircuitBreaker(threshold=3, default_cooldown=30.0, min_cooldown=5.0, max_cooldown=120.0)
        self.breaker.metrics = self.metrics
        self.calls = threading.BoundedSemaphore(2)
        self._background_slot = threading.BoundedSemaphore(1)
        self.moa_calls = threading.BoundedSemaphore(6)
        self.moa_waiters = threading.BoundedSemaphore(4)
        self.moa_sig_cache = ThoughtSignatureCache()
        self.moa_deepseek_reasoning_cache = ThoughtSignatureCache()
        self.connections = threading.BoundedSemaphore(24)
        super().__init__(address, Handler)

    def acquire_call_slot(self, *, is_background=False):
        """Enforce max 2 total calls, max 1 background call, and >=1 reserved interactive slot."""
        if is_background and not self._background_slot.acquire(blocking=False):
            return False
        if self.calls.acquire(blocking=False):
            return True
        if is_background:
            self._background_slot.release()
        return False

    def release_call_slot(self, *, is_background=False):
        self.calls.release()
        if is_background:
            self._background_slot.release()

    def gemini_api_health(self):
        try:
            gemini = self.gemini_configuration()
        except (ValueError, OSError):
            return {'ready': False, 'background_chat': False, 'reason': '模型代理私有配置无效'}
        res = gemini_api_cli.health(
            binary=self.gemini_api_bin,
            api_key=gemini['api_key'],
            model=gemini['model'],
            fallback_model=gemini.get('fallback_model') or '',
        )
        res['background_chat'] = True
        return res

    def call_upstream(self, provider, model, role, fn):
        key = (sanitize_label('provider', provider), str(model or ''))
        allowed, retry_after, is_probe = self.breaker.allow(key)
        if not allowed:
            self.metrics.inc('pa_upstream_breaker_rejected_total', {'provider': provider, 'model': model, 'role': role})
            raise UpstreamError(
                429, f'{provider} 当前处于熔断冷却中，请稍后重试。',
                retryable=False, stage='proxy', kind='breaker_open',
                upstream_status='none', retry_after_seconds=round(retry_after, 1),
            )
        t0 = time.monotonic()
        try:
            result = fn()
        except UpstreamError as exc:
            dur = time.monotonic() - t0
            self.metrics.inc('pa_upstream_attempts_total', {
                'provider': provider, 'model': model, 'role': role,
                'status': exc.upstream_status, 'kind': exc.kind,
            })
            self.metrics.observe('pa_upstream_attempt_duration_seconds', dur, {
                'provider': provider, 'model': model, 'role': role,
            })
            if exc.kind in ('provider_quota', 'provider_overloaded', 'provider_timeout') or is_probe:
                self.breaker.record_failure(key, retry_after=exc.retry_after_seconds)
            if is_probe:
                self.metrics.inc('pa_upstream_half_open_total', {'provider': provider, 'model': model, 'result': 'error'})
            raise
        dur = time.monotonic() - t0
        self.breaker.record_success(key)
        self.metrics.inc('pa_upstream_attempts_total', {
            'provider': provider, 'model': model, 'role': role, 'status': '200', 'kind': 'ok',
        })
        self.metrics.observe('pa_upstream_attempt_duration_seconds', dur, {
            'provider': provider, 'model': model, 'role': role,
        })
        if is_probe:
            self.metrics.inc('pa_upstream_half_open_total', {'provider': provider, 'model': model, 'result': 'ok'})
        return result

    def call_gemini_with_model(self, key, model, payload, *, fallback_model=None, role='primary',
                               fallback_payload_builder=None, fallback_on_quota=False,
                               primary_timeout=None, fallback_timeout=None, deadline=None):
        has_fallback = bool(fallback_model and fallback_model != model)
        eff_primary_timeout = (25 if has_fallback else 65) if primary_timeout is None else primary_timeout
        eff_fallback_timeout = 40 if fallback_timeout is None else fallback_timeout
        eff_primary_timeout = _upstream_timeout(eff_primary_timeout, deadline)
        try:
            res = self.call_upstream(
                'gemini', model, role,
                lambda: self.upstream.generate(key, model, payload, timeout=eff_primary_timeout),
            )
            return res, model
        except UpstreamError as exc:
            quota_fallback = fallback_on_quota and exc.kind in ('provider_quota', 'breaker_open')
            if (not exc.retryable and not quota_fallback) or not has_fallback:
                raise
            fb_payload = fallback_payload_builder(fallback_model) if fallback_payload_builder is not None else payload
            try:
                eff_fallback_timeout = _upstream_timeout(eff_fallback_timeout, deadline)
                result = self.call_upstream(
                    'gemini', fallback_model, 'fallback',
                    lambda: self.upstream.generate(key, fallback_model, fb_payload, timeout=eff_fallback_timeout),
                )
            except UpstreamError:
                self.metrics.inc('pa_upstream_fallback_total', {'provider': 'gemini', 'model': fallback_model, 'result': 'error'})
                raise
            self.metrics.inc('pa_upstream_fallback_total', {'provider': 'gemini', 'model': fallback_model, 'result': 'ok'})
            return result, fallback_model

    def call_gemini(self, key, model, payload, *, fallback_model=None, role='primary',
                    primary_timeout=None, fallback_timeout=None, deadline=None):
        res, _ = self.call_gemini_with_model(
            key, model, payload, fallback_model=fallback_model, role=role,
            primary_timeout=primary_timeout, fallback_timeout=fallback_timeout, deadline=deadline,
        )
        return res

    def process_request(self, sock, address):
        if self.connections.acquire(blocking=False):
            try:
                return super().process_request(sock, address)
            except BaseException:
                self.connections.release()
                raise
        self.metrics.inc('pa_proxy_conn_rejected_total')
        self.shutdown_request(sock)

    def process_request_thread(self, sock, address):
        try:
            super().process_request_thread(sock, address)
        finally:
            self.connections.release()

    def gemini_configuration(self):
        try:
            model = private_text(self.key_file.with_name('model'), 128)
        except FileNotFoundError:
            model = self.model
        if not GEMINI_MODEL_RE.fullmatch(model):
            raise ValueError()
        try:
            fallback = private_text(self.key_file.with_name('fallback_model'), 128)
        except FileNotFoundError:
            fallback = None
        else:
            if not fallback:
                fallback = None
            elif not GEMINI_MODEL_RE.fullmatch(fallback):
                raise ValueError()
        config = {'provider': 'gemini', 'api_key': private_text(self.key_file, 4096), 'model': model}
        if fallback and fallback != model:
            config['fallback_model'] = fallback
        return config

    def configuration(self):
        try:
            config = json.loads(private_bytes(self.key_file.with_name('backend.json'), 8192))
        except FileNotFoundError:
            pass
        else:
            if not isinstance(config, dict):
                raise ValueError()
            provider = config.get('provider')
            if provider == 'deepseek':
                if (set(config) != {'provider','model','api_key'}
                        or not isinstance(config['model'], str)
                        or not re.fullmatch(r'deepseek-[a-z0-9.-]{1,90}', config['model'])
                        or not isinstance(config['api_key'], str) or not re.fullmatch(r'[!-~]{1,4096}', config['api_key'])):
                    raise ValueError()
                return {'provider': 'deepseek', 'api_key': config['api_key'], 'model': config['model']}
            if provider == 'bedrock':
                if (not {'provider', 'region', 'model', 'api_key'} <= set(config)
                        or set(config) - {'provider', 'region', 'model', 'models', 'api_key'}
                        or not valid_bedrock_region(config['region'])
                        or not valid_bedrock_model(config['model'])
                        or not isinstance(config['api_key'], str) or not re.fullmatch(r'[!-~]{1,4096}', config['api_key'])):
                    raise ValueError()
                models = config.get('models', {})
                if (not isinstance(models, dict) or set(models) - {'cc', 'codex'}
                        or any(not valid_bedrock_model(value) for value in models.values())):
                    raise ValueError()
                return {'provider': 'bedrock', 'region': config['region'], 'api_key': config['api_key'],
                        'model': config['model'], 'models': models}
            raise ValueError()
        return self.gemini_configuration()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', choices=('127.0.0.1','0.0.0.0'), default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8784)
    parser.add_argument('--token-file', required=True, type=Path)
    parser.add_argument('--key-file', required=True, type=Path)
    args = parser.parse_args()
    with GeminiServer((args.host, args.port), read_token(args.token_file), args.key_file) as server:
        server.serve_forever()


if __name__ == '__main__':
    main()
