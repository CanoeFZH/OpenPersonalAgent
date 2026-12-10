"""Route model requests to named, operator-configured harness workers."""
import http.client
from http.client import HTTPException
import ipaddress
import json
from pathlib import Path
import re
import time
from urllib.parse import urlsplit
import urllib.error
import urllib.request
from .service_tokens import read_service_token
from .sse import DEFAULT_IDLE_TIMEOUT_SECONDS, SSEError, SSEStreamError, is_sse_content_type, read_sse_stream
from .telemetry import parse_retry_after, sanitize_label

MAX_FOREGROUND_TIMEOUT = 3600

KINDS = {
    'codex': 'Codex',
    'deepseekharness': 'DeepSeek Harness',
    'cc': 'Claude Code (CC)',
    'antigravity': 'Antigravity',
    'grokbot': 'GrokBot',
}
LOCATIONS = {'local': '本地', 'cloud': '云端'}
TARGETS = {f'{kind}-{place}': (kind, place) for kind in KINDS for place in LOCATIONS}
COMPOSE_ENDPOINTS = {
    f'{kind}-cloud': f'pa-harness-{kind}:{port}'
    for kind, port in (('codex', 8781), ('deepseekharness', 8782), ('cc', 8783), ('antigravity', 8785), ('grokbot', 8786))
}
SECURITY_CONFIG_HEALTH_REASONS = (
    '尚未安装或指定 Antigravity CLI 可执行程序',
    'Antigravity CLI 版本与已审计版本不一致',
    'Antigravity OAuth 目录无效、权限过宽或包含符号链接',
    'Antigravity OAuth 权限策略缺失或未锁定',
    'Antigravity 个人账号尚未登录，请先执行官方 OAuth 登录',
    'Antigravity OAuth 凭据文件权限过宽或包含符号链接',
)
OAUTH_SECURITY_CONFIG_HEALTH_REASONS = (
    *SECURITY_CONFIG_HEALTH_REASONS,
    '尚未安装或指定此 Harness 的执行程序',
    '此 Harness 的离线安装检查未通过',
)
PUBLIC_HEALTH_REASONS = (
    '尚未安装或指定此 Harness 的执行程序', '此 Harness 的离线安装检查未通过',
    'CLI 的工具隔离检查未通过', 'Codex CLI 的工具隔离检查未通过', 'Claude Code CLI 缺少所需的隔离选项',
    '服务未配置独立的 CODEX_API_KEY', '服务未配置独立的 ANTHROPIC_API_KEY', '服务未配置独立的 DEEPSEEK_API_KEY',
    '服务未配置独立的 GEMINI_API_KEY', '服务未配置独立的 GROKBOT_API_KEY',
    'GrokBot 自定义后端配置无效，请检查地址、协议与参数',
    'Gemini 代理尚未配置 GEMINI_API_KEY', '无法验证 Gemini 代理连接',
    'DeepSeek 代理尚未配置 DEEPSEEK_API_KEY', 'AWS Bedrock 代理尚未配置 AWS_BEARER_TOKEN_BEDROCK',
    '无法验证模型代理连接', '模型代理的当前上游与服务设置不一致',
    *SECURITY_CONFIG_HEALTH_REASONS,
    'Antigravity 个人账号授权已失效，请重新登录',
)


class HarnessError(Exception):
    def __init__(self, message, *, stage='worker', kind='unknown', upstream_status='none',
                 http_status=None, retry_after_seconds=None, provider=None, body_sent=True):
        super().__init__(message)
        self.stage = sanitize_label('stage', stage)
        self.kind = sanitize_label('kind', kind)
        self.upstream_status = sanitize_label('status', upstream_status)
        self.http_status = http_status
        self.retry_after_seconds = retry_after_seconds
        self.provider = sanitize_label('provider', provider) if provider else None
        self.body_sent = bool(body_sent)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def command(text):
    match = re.fullmatch(r'/harness(?:[ \t]+([a-z0-9-]+))?', text.strip(), re.I)
    if match:
        return (match[1] or 'list').lower()
    match = re.fullmatch(r'切换(?:到|至)?[ \t]*(本地|云端)[ \t]*'
                         r'(codex|deepseek[ \t]*harness|cc|claude[ \t]*code(?:[ \t]*\(cc\))?|antigravity|agy|grok[ \t]*bot|grok)',
                         text.strip(), re.I)
    if match:
        place = 'local' if match[1] == '本地' else 'cloud'
        name = ''.join(match[2].lower().split())
        kind = (
            'cc' if name.startswith('claude')
            else 'antigravity' if name == 'agy'
            else 'grokbot' if name in ('grok', 'grokbot')
            else name
        )
        return kind + '-' + place
    if text.strip() in ('切换到默认', '切换到默认模型'):
        return 'default'
    return None


def validate_origin(value, target):
    if not isinstance(value, str) or not value or any(c.isspace() for c in value) or '\\' in value:
        raise HarnessError('Harness 地址无效。')
    try:
        url = urlsplit(value)
        host = url.hostname
        if not host or url.username is not None or url.password is not None or url.path not in ('', '/') or url.query or url.fragment:
            raise ValueError
        if url.port == 0:
            raise ValueError
        try:
            loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback = host.lower() == 'localhost'
        compose_peer = url.netloc == COMPOSE_ENDPOINTS.get(target)
        if url.scheme != 'https' and not (url.scheme == 'http' and (loopback or compose_peer)):
            raise ValueError
    except ValueError:
        raise HarnessError('Harness 地址需要 HTTPS、本机回环地址或对应的 Compose 私网服务。') from None
    return value.rstrip('/')


class Harnesses:
    def __init__(self, state_dir, get_meta, set_meta, *, transaction=None, read_connection=None, on_change=None):
        self.directory = Path(state_dir).resolve()
        self.get_meta = get_meta
        self.set_meta = set_meta
        self._transaction = transaction
        self._read_connection = read_connection
        self._on_change = on_change
        self.client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        self._expect_continue_support = {}

    @property
    def active(self):
        return self.get_meta('active_harness') or 'default'

    @property
    def active_version(self):
        raw = self.get_meta('active_harness_version')
        try:
            return int(raw) if raw is not None else 0
        except (TypeError, ValueError):
            return 0

    def active_snapshot(self):
        if self._read_connection is not None:
            with self._read_connection():
                return self.active, self.active_version
        if self._transaction is not None:
            with self._transaction():
                return self.active, self.active_version
        return self.active, self.active_version

    def registry(self):
        path = self.directory / 'harnesses.json'
        if not path.exists() and not path.is_symlink():
            return {}
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 32768:
                raise ValueError
            config = json.loads(path.read_bytes())
            targets = config['targets']
            if not isinstance(targets, dict) or set(targets) - TARGETS.keys():
                raise ValueError
            return targets
        except (OSError, ValueError, KeyError, TypeError):
            raise HarnessError('Harness 注册配置无效，请检查运行目录的 harnesses.json。') from None

    def describe(self):
        problem = None
        try:
            configs = self.registry()
        except HarnessError as exc:
            configs, problem = {}, str(exc)
        options = [{'id': 'default', 'kind': 'default', 'location': None, 'label': '默认模型／规则', 'configured': True}]
        for target, (kind, place) in TARGETS.items():
            options.append({'id': target, 'kind': kind, 'location': place,
                            'label': LOCATIONS[place] + ' ' + KINDS[kind], 'configured': target in configs})
        result = {'target': self.active, 'options': options}
        if problem:
            result['configuration_error'] = problem
        return result

    def endpoint(self, target):
        config = self.registry().get(target)
        if not isinstance(config, dict):
            raise HarnessError('此 Harness 尚未配置。')
        origin = validate_origin(config.get('origin'), target)
        try:
            token = read_service_token(self.directory, config['token_file'])
        except (KeyError, ValueError, TypeError, OSError, RuntimeError):
            raise HarnessError('Harness 专用令牌文件不可用，请检查服务端配置。') from None
        return origin, token

    def _raise_http_error(self, code, raw_err, headers, *, body_sent=True):
        retry_hdr = parse_retry_after(headers.get('Retry-After') if headers else None)
        stage = 'worker'
        default_kind = {
            401: 'backend_auth', 403: 'backend_auth', 409: 'proxy_upstream_mismatch',
            429: 'worker_busy', 503: 'worker_not_ready',
        }.get(code, 'unknown')
        kind, up_status, retry_after, provider = default_kind, 'none', retry_hdr, None
        try:
            err_doc = raw_err if isinstance(raw_err, dict) else json.loads(raw_err or b'{}')
            if isinstance(err_doc, dict):
                meta = err_doc.get('error') if isinstance(err_doc.get('error'), dict) else err_doc
                if isinstance(meta.get('stage'), str):
                    stage = meta['stage']
                if isinstance(meta.get('kind'), str):
                    kind = meta['kind']
                if meta.get('upstream_status') is not None:
                    up_status = str(meta['upstream_status'])
                if meta.get('retry_after_seconds') is not None:
                    parsed_ra = parse_retry_after(meta['retry_after_seconds'])
                    if parsed_ra is not None:
                        retry_after = parsed_ra
                if meta.get('provider') == 'agy-oauth':
                    provider = 'agy-oauth'
        except (ValueError, TypeError, RecursionError):
            pass
        if code in (401, 403):
            raise HarnessError('Harness 身份验证失败，请核对专用令牌。', stage='worker', kind='backend_auth',
                               upstream_status=str(code), http_status=code, body_sent=body_sent) from None
        raise HarnessError(f'Harness 请求失败（HTTP {code}）。', stage=stage, kind=kind,
                           upstream_status=up_status, http_status=code,
                           retry_after_seconds=retry_after, provider=provider, body_sent=body_sent) from None

    def _request_expect_continue(self, origin, route, body, headers, timeout):
        """Send `/v1/media` with strict RFC 7231 `Expect: 100-continue`.

        NEVER transmits a single byte of audio/image payload unless the worker explicitly replies
        `100 Continue`, so mismatched/incapable/slow workers reject pre-body (e.g. 409/400/503)
        with strictly 0 payload bytes sent on the wire.
        """
        url = urlsplit(origin)
        conn_cls = http.client.HTTPSConnection if url.scheme == 'https' else http.client.HTTPConnection
        port = url.port or (443 if url.scheme == 'https' else 80)
        conn = conn_cls(url.hostname, port, timeout=timeout)
        body_sent = False
        try:
            conn.connect()
            conn.putrequest('POST', route)
            for k, v in headers.items():
                conn.putheader(k, v)
            conn.putheader('Content-Length', str(len(body)))
            conn.putheader('Connection', 'close')
            conn.putheader('Expect', '100-continue')
            conn.endheaders()
            resp = conn.response_class(conn.sock, method='POST')
            try:
                _, status, _ = resp._read_status()
                hdrs = http.client.parse_headers(resp.fp)
                if status == 100:
                    body_sent = True
                    try:
                        conn.send(body)
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                    resp.begin()
                    status, hdrs, raw = resp.status, resp.headers, resp.read(262145)
                else:
                    clen = hdrs.get('Content-Length')
                    to_read = min(4096, int(clen)) if (clen and clen.isdigit()) else 4096
                    raw = resp.fp.read(to_read)
            finally:
                resp.close()
        except TimeoutError:
            raise HarnessError('无法连接 Harness 或响应格式无效，请检查该服务。',
                               stage='worker', kind='worker_timeout', upstream_status='none',
                               body_sent=body_sent) from None
        except (OSError, HTTPException) as exc:
            is_to = isinstance(getattr(exc, 'reason', None), TimeoutError)
            raise HarnessError('无法连接 Harness 或响应格式无效，请检查该服务。',
                               stage='worker', kind='worker_timeout' if is_to else 'network',
                               upstream_status='none', body_sent=body_sent) from None
        finally:
            conn.close()
        if status != 200:
            self._raise_http_error(status, raw[:4096], hdrs, body_sent=body_sent)
        if len(raw) > 262144:
            raise ValueError
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError
        return value

    def _request_direct_resilient(self, origin, route, body, headers, timeout):
        """Send `/v1/media` or `/v1/run` directly (compatible with baseline 665cffe workers lacking 100-continue)
        while supporting opt-in SSE keepalive streaming and still reading any pre-body HTTP error
        if sending a large payload hits `BrokenPipeError`/`ConnectionResetError`."""
        deadline = time.monotonic() + float(timeout)
        url = urlsplit(origin)
        conn_cls = http.client.HTTPSConnection if url.scheme == 'https' else http.client.HTTPConnection
        port = url.port or (443 if url.scheme == 'https' else 80)
        conn = conn_cls(url.hostname, port, timeout=timeout)
        body_sent = False
        try:
            conn.connect()
            conn.putrequest('POST', route)
            for k, v in headers.items():
                conn.putheader(k, v)
            conn.putheader('Content-Length', str(len(body)))
            conn.putheader('Connection', 'close')
            conn.endheaders()
            body_sent = True
            view = memoryview(body)
            offset = 0
            send_err = None
            # Send full body in chunks without polling raw socket readability (TLS 1.3 post-handshake
            # NewSessionTicket control records make the socket readable before any HTTP response exists).
            # If the peer rejects & closes early (EPIPE, ECONNRESET, macOS ENOTCONN/EPROTOTYPE, SSLError),
            # still attempt `conn.getresponse()` to recover any queued HTTP error (e.g. 503 proxy_config).
            while offset < len(view):
                try:
                    conn.send(view[offset:offset + 65536])
                    offset += 65536
                except TimeoutError:
                    raise
                except OSError as exc:
                    send_err = exc
                    break
            try:
                resp = conn.getresponse()
            except Exception:
                if send_err is not None:
                    raise send_err
                raise
            sse_value = None
            try:
                status, hdrs = resp.status, resp.headers
                ctype = hdrs.get('Content-Type') if hdrs is not None else None
                if status == 200 and is_sse_content_type(ctype):
                    idle_to = getattr(self, 'sse_idle_timeout', DEFAULT_IDLE_TIMEOUT_SECONDS)
                    sse_value = read_sse_stream(
                        resp, conn.sock, idle_timeout=idle_to, deadline=deadline, max_payload_bytes=262144,
                    )
                    raw = b''
                else:
                    raw = resp.read(262145)
            finally:
                resp.close()
        except SSEStreamError as exc:
            self._raise_http_error(exc.status, exc.payload, None, body_sent=body_sent)
        except SSEError as exc:
            if exc.kind in ('idle_timeout', 'deadline'):
                raise HarnessError('无法连接 Harness 或响应格式无效，请检查该服务。',
                                   stage='worker', kind='worker_timeout', upstream_status='none',
                                   body_sent=body_sent) from None
            if exc.kind in ('protocol', 'too_large'):
                raise HarnessError('无法连接 Harness 或响应格式无效，请检查该服务。',
                                   stage='worker', kind='bad_json', upstream_status='none',
                                   body_sent=body_sent) from None
            raise HarnessError('无法连接 Harness 或响应格式无效，请检查该服务。',
                               stage='worker', kind='network', upstream_status='none',
                               body_sent=body_sent) from None
        except TimeoutError:
            raise HarnessError('无法连接 Harness 或响应格式无效，请检查该服务。',
                               stage='worker', kind='worker_timeout', upstream_status='none',
                               body_sent=body_sent) from None
        except (OSError, HTTPException) as exc:
            is_to = isinstance(getattr(exc, 'reason', None), TimeoutError)
            raise HarnessError('无法连接 Harness 或响应格式无效，请检查该服务。',
                               stage='worker', kind='worker_timeout' if is_to else 'network',
                               upstream_status='none', body_sent=body_sent) from None
        finally:
            conn.close()
        if sse_value is not None:
            return sse_value
        if status != 200:
            self._raise_http_error(status, raw[:4096], hdrs, body_sent=body_sent)
        if len(raw) > 262144:
            raise ValueError
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError
        return value

    def request(self, target, route, payload=None, *, timeout=None, extra_headers=None):
        body = _encode_payload(payload) if payload is not None else None
        if route == '/v1/run' and body is not None and len(body) > HARNESS_RUN_MAX_BODY_BYTES:
            raise HarnessError(
                '单轮发往 Harness 的请求体超过 512 KiB 上限，请缩减资料范围后重试。',
                stage='backend', kind='invalid_input', http_status=413, body_sent=False,
            )
        origin, token = self.endpoint(target)
        headers = {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'}
        if extra_headers:
            headers.update(extra_headers)
        is_background = headers.get('X-Personal-Agent-Priority') == 'background'
        if route in ('/v1/run', '/v1/media') and timeout is not None:
            try:
                timeout = float(timeout)
                if timeout <= 0:
                    raise HarnessError('Harness 请求时间已用尽。', stage='worker', kind='worker_timeout')
                if route == '/v1/media':
                    cap = 100
                elif is_background:
                    cap = 60
                else:
                    cap = MAX_FOREGROUND_TIMEOUT
                if timeout >= 15.0:
                    inner_budget = int(timeout - 1.5)
                else:
                    # Keep short fractional budgets bounded, including integral socket
                    # timeouts where int(timeout) would otherwise allow both to expire together.
                    inner_budget = min(int(timeout) or timeout, timeout - min(0.25, timeout * 0.1))
                headers['X-Personal-Agent-Timeout'] = str(min(inner_budget, cap))
            except (TypeError, ValueError, OverflowError):
                timeout = None
        if timeout is not None:
            effective_timeout = timeout
        elif body is None:
            effective_timeout = 8
        elif route == '/v1/run' and not is_background:
            effective_timeout = 190
        else:
            effective_timeout = 110
        if body is not None and route == '/v1/run' and not is_background:
            if not any(k.lower() == 'accept' for k in headers):
                headers['Accept'] = 'text/event-stream'
        deadline = time.monotonic() + float(effective_timeout)
        try:
            is_antigravity = TARGETS.get(target, (None,))[0] == 'antigravity'
            media_kind = headers.get('X-Personal-Agent-Media-Kind')
            if body is not None and route == '/v1/media' and media_kind:
                if media_kind == 'voice_audio' and (is_antigravity or self._expect_continue_support.get(origin, True)):
                    return self._request_expect_continue(origin, route, body, headers, effective_timeout)
                if media_kind in ('image', 'voice_transcript'):
                    if self._expect_continue_support.get(origin, False):
                        return self._request_expect_continue(origin, route, body, headers, effective_timeout)
                    if is_antigravity:
                        return self._request_direct_resilient(origin, route, body, headers, effective_timeout)
            if body is not None and is_antigravity and route == '/v1/run':
                return self._request_direct_resilient(origin, route, body, headers, effective_timeout)
            request = urllib.request.Request(origin + route, data=body, headers=headers)
            with self.client.open(request, timeout=effective_timeout) as response:
                resp_hdrs = getattr(response, 'headers', None)
                if route == '/health':
                    self._expect_continue_support[origin] = bool(
                        resp_hdrs and str(resp_hdrs.get('X-Personal-Agent-Expect-Continue') or '').strip() == '1'
                    )
                ctype = resp_hdrs.get('Content-Type') if resp_hdrs is not None else None
                if is_sse_content_type(ctype):
                    idle_to = getattr(self, 'sse_idle_timeout', DEFAULT_IDLE_TIMEOUT_SECONDS)
                    return read_sse_stream(
                        response, idle_timeout=idle_to, deadline=deadline, max_payload_bytes=262144,
                    )
                raw = response.read(262145)
            if len(raw) > 262144:
                raise ValueError
            value = json.loads(raw)
            if not isinstance(value, dict):
                raise ValueError
            return value
        except SSEStreamError as exc:
            self._raise_http_error(exc.status, exc.payload, None)
        except SSEError as exc:
            if exc.kind in ('idle_timeout', 'deadline'):
                raise HarnessError('无法连接 Harness 或响应格式无效，请检查该服务。',
                                   stage='worker', kind='worker_timeout', upstream_status='none') from None
            if exc.kind in ('protocol', 'too_large'):
                raise HarnessError('无法连接 Harness 或响应格式无效，请检查该服务。',
                                   stage='worker', kind='bad_json', upstream_status='none') from None
            raise HarnessError('无法连接 Harness 或响应格式无效，请检查该服务。',
                               stage='worker', kind='network', upstream_status='none') from None
        except HarnessError:
            raise
        except urllib.error.HTTPError as exc:
            code = exc.code
            raw_err = b''
            try:
                raw_err = exc.read(4096)
            except OSError:
                pass
            hdrs = exc.headers
            exc.close()
            self._raise_http_error(code, raw_err, hdrs)
        except TimeoutError:
            raise HarnessError('无法连接 Harness 或响应格式无效，请检查该服务。',
                               stage='worker', kind='worker_timeout', upstream_status='none') from None
        except ValueError:
            raise HarnessError('无法连接 Harness 或响应格式无效，请检查该服务。',
                               stage='worker', kind='bad_json', upstream_status='none') from None
        except (OSError, HTTPException) as exc:
            is_to = isinstance(getattr(exc, 'reason', None), TimeoutError)
            raise HarnessError('无法连接 Harness 或响应格式无效，请检查该服务。',
                               stage='worker', kind='worker_timeout' if is_to else 'network',
                               upstream_status='none') from None

    def fetch_metrics(self, target):
        if target not in TARGETS:
            raise HarnessError('未知 Harness 选项。', stage='worker', kind='invalid_input')
        return self.request(target, '/metrics', timeout=2)

    def check(self, target, *, timeout=None):
        if target == 'default':
            return
        if not isinstance(target, str) or target not in TARGETS:
            raise HarnessError('未知 Harness 选项，请查看 /harness 列表。')
        health = self.request(target, '/health', timeout=timeout)
        if health.get('kind') != TARGETS[target][0]:
            raise HarnessError('Harness 类型不符，请核对服务地址。', stage='backend', kind='proxy_config')
        if health.get('ready') is not True:
            reason = health.get('reason')
            provider = 'agy-oauth' if health.get('provider') == 'agy-oauth' else None
            if reason in SECURITY_CONFIG_HEALTH_REASONS or (
                provider == 'agy-oauth' and reason in OAUTH_SECURITY_CONFIG_HEALTH_REASONS
            ):
                raise HarnessError(f'Harness 尚未就绪。{reason}。', stage='worker', kind='proxy_config',
                                   provider=provider or 'agy-oauth')
            if reason in PUBLIC_HEALTH_REASONS:
                raise HarnessError(f'Harness 尚未就绪。{reason}。', kind='worker_not_ready', provider=provider)
            raise HarnessError('Harness 尚未就绪，请检查该服务的安装、登录或凭据。', kind='worker_not_ready', provider=provider)
        return health

    def select_checked(self, target):
        def _apply():
            version = self.active_version + 1
            self.set_meta('active_harness', target)
            self.set_meta('active_harness_version', str(version))
        if self._transaction is not None:
            with self._transaction():
                _apply()
        else:
            _apply()
        if self._on_change is not None:
            self._on_change()

    def commit_failover(self, expected_target, expected_version, new_target):
        """Atomically switch active_harness ONLY if no manual or concurrent switch changed target/version."""
        def _apply():
            if self.active != expected_target or self.active_version != expected_version:
                return False
            self.set_meta('active_harness', new_target)
            self.set_meta('active_harness_version', str(expected_version + 1))
            return True
        if self._transaction is not None:
            with self._transaction():
                committed = _apply()
        else:
            committed = _apply()
        if committed and self._on_change is not None:
            self._on_change()
        return committed

    def run(self, target, messages, *, timeout=None, priority=None, no_fallback=False):
        if target not in TARGETS:
            raise HarnessError('保存的 Harness 目标无效，请重新选择。', stage='backend', kind='invalid_input')
        extra_headers = {}
        if priority in ('interactive', 'background'):
            extra_headers['X-Personal-Agent-Priority'] = priority
        if no_fallback:
            extra_headers['X-Personal-Agent-No-Fallback'] = '1'
        if extra_headers:
            res = self.request(
                target, '/v1/run', {'messages': messages}, timeout=timeout,
                extra_headers=extra_headers,
            )
        else:
            res = self.request(target, '/v1/run', {'messages': messages}, timeout=timeout)
        result = res.get('result')
        if not isinstance(result, dict):
            raise HarnessError('Harness 没有返回有效的 JSON 对象。', stage='worker', kind='bad_json')
        return result


HARNESS_RUN_MAX_BODY_BYTES = 512 * 1024
HARNESS_RUN_WORK_LIMIT_BYTES = 480 * 1024


def _encode_payload(payload):
    return json.dumps(payload, ensure_ascii=False).encode('utf-8')


def encode_run_payload(messages):
    """Serialize /v1/run payload using the exact UTF-8 wire encoding sent to harness workers."""
    return _encode_payload({'messages': messages})


def _read_active_target(harnesses_ref):
    """Read active harness target read-only without mutating metadata or breaking simple mocks."""
    snap = getattr(harnesses_ref, 'active_snapshot', None)
    if callable(snap):
        try:
            res = snap()
            if isinstance(res, tuple) and len(res) >= 1 and isinstance(res[0], str):
                return res[0]
        except Exception:
            return None
    val = getattr(harnesses_ref, 'active', None)
    return val if isinstance(val, str) else None


def _gemini_origin_env(origin):
    """Classify a validated proxy origin without following an external host."""
    if not isinstance(origin, str) or not origin:
        return None
    try:
        parsed = urlsplit(origin)
        host = (parsed.hostname or '').strip()
    except ValueError:
        return None
    if not host:
        return None
    if parsed.netloc == 'pa-gemini-proxy:8784':
        return 'cloud'
    try:
        if ipaddress.ip_address(host).is_loopback:
            return 'local'
    except ValueError:
        if host.lower() == 'localhost':
            return 'local'
    return None


def _background_gemini_route(gemini_api, *, env, deadline, check_health):
    if gemini_api is None:
        return None
    try:
        if not gemini_api.configured() or gemini_api.in_cooldown('chat') > 0:
            return None
        origin = gemini_api.origin_url()
        if _gemini_origin_env(origin) != env:
            return None
    except Exception:
        return None
    route = {'kind': 'gemini_api', 'env': env, 'origin': origin}
    if not check_health:
        return route
    now = time.monotonic()
    rem = (deadline - now) if deadline is not None else 6.0
    if rem < 2.0:
        return None
    probe_timeout = min(2.0, max(0.5, rem - 1.5))
    try:
        health = gemini_api.health(timeout=probe_timeout, expected_origin=origin)
    except Exception:
        return None
    if not isinstance(health, dict):
        return None
    if health.get('ready') is not True or health.get('background_chat') is not True:
        return None
    cooled = health.get('cooling_down_models', [])
    if not isinstance(cooled, list) or health.get('model') in cooled:
        return None
    if deadline is not None and (deadline - time.monotonic()) < 1.0:
        return None
    return route


def _probe_background_harness(harnesses_ref, target, *, reg, deadline, check_health):
    if target not in reg:
        return False
    if not check_health:
        return True
    now = time.monotonic()
    rem = (deadline - now) if deadline is not None else 12.0
    if rem < 2.0:
        return False
    probe_timeout = min(2.0, max(0.5, rem - 1.5))
    try:
        harnesses_ref.check(target, timeout=probe_timeout)
    except Exception:
        return False
    if deadline is not None and (deadline - time.monotonic()) < 1.0:
        return False
    return True


def resolve_background_target(*, entry, tenant_mode, harnesses=None, gemini_api=None,
                              pinned_target='', deadline=None, check_health=True):
    """Shared read-only background target selector for watch (6s), proactive (14s), and case_review (12s).

    Guarantees:
    - Tenant isolation checked FIRST: tenant_mode=True NEVER touches host harnesses or gemini_api.
    - NEVER mutates active_harness or active_harness_version.
    - Keeps Watch/Proactive `default` inactive even if host has Gemini configured.
    - Never dispatches short background work to 15s-minimum Antigravity targets.
    - Counts health probes inside the shared caller deadline.
    """
    if tenant_mode:
        return {'kind': 'tenant_default'}

    pin = str(pinned_target or '').strip() if entry == 'case_review' else ''
    if pin:
        if pin == 'default':
            return {'kind': 'default'}
        if pin not in TARGETS:
            return {'kind': 'invalid_pin', 'reason': f'无效的后台评审目标：{pin}'}
        if harnesses is None:
            return {'kind': 'unavailable', 'reason': '指定的后台 Harness 暂不可用'}

    if harnesses is None:
        return {'kind': 'default'} if entry == 'case_review' else {'kind': 'none', 'reason': 'no_harnesses'}

    try:
        reg = harnesses.registry() if hasattr(harnesses, 'registry') else {}
        if not isinstance(reg, dict):
            raise ValueError('invalid registry')
    except Exception:
        return {'kind': 'unavailable' if entry == 'case_review' else 'none', 'reason': 'registry_unavailable'}

    if pin:
        if pin not in reg:
            return {'kind': 'unavailable', 'reason': '指定的后台 Harness 尚未注册'}
        return {'kind': 'harness', 'target': pin}
    active = _read_active_target(harnesses)
    if active == 'default':
        if entry in ('watch', 'proactive'):
            return {'kind': 'none', 'reason': 'active_default'}
        # Case Review preserves existing `default` semantics: prefer registered DS if available,
        # falling back to same-env background Gemini if registered DS is unready, or `default` if no DS.
        ds_cand = next((t for t in ('deepseekharness-cloud', 'deepseekharness-local') if t in reg), None)
        if ds_cand is None:
            return {'kind': 'default'}
        env = ds_cand.rsplit('-', 1)[-1]
        if _probe_background_harness(harnesses, ds_cand, reg=reg, deadline=deadline, check_health=check_health):
            return {'kind': 'harness', 'target': ds_cand}
        route = _background_gemini_route(gemini_api, env=env, deadline=deadline, check_health=check_health)
        if route:
            return route
        return {'kind': 'unavailable', 'reason': '后台评分目标暂不可用'}

    if active not in TARGETS:
        return {'kind': 'unavailable' if entry == 'case_review' else 'none', 'reason': 'unknown_target'}

    active_kind, env = TARGETS[active]
    ds_target = f'deepseekharness-{env}'
    if entry in ('watch', 'proactive') and active_kind != 'antigravity' and active not in reg:
        return {'kind': 'none', 'reason': 'unregistered_target'}

    if entry == 'watch':
        if active_kind == 'antigravity':
            route = _background_gemini_route(gemini_api, env=env, deadline=deadline, check_health=check_health)
            if route:
                return route
            return {'kind': 'none', 'reason': 'no_fast_background_target'}
        return {'kind': 'harness', 'target': active}

    if entry == 'proactive':
        if active_kind == 'antigravity':
            route = _background_gemini_route(gemini_api, env=env, deadline=deadline, check_health=check_health)
            if route:
                return route
            if _probe_background_harness(harnesses, ds_target, reg=reg, deadline=deadline, check_health=check_health):
                return {'kind': 'harness', 'target': ds_target}
            return {'kind': 'none', 'reason': 'no_background_target'}
        return {'kind': 'harness', 'target': active}

    if entry == 'case_review':
        if ds_target in reg and _probe_background_harness(
            harnesses, ds_target, reg=reg, deadline=deadline, check_health=check_health,
        ):
            return {'kind': 'harness', 'target': ds_target}
        route = _background_gemini_route(gemini_api, env=env, deadline=deadline, check_health=check_health)
        if route:
            return route
        if active_kind not in ('antigravity', 'deepseekharness') and active in reg and _probe_background_harness(
            harnesses, active, reg=reg, deadline=deadline, check_health=check_health,
        ):
            return {'kind': 'harness', 'target': active}
        return {'kind': 'unavailable', 'reason': '后台评分目标暂不可用'}

    return {'kind': 'none', 'reason': 'unknown_entry'}
