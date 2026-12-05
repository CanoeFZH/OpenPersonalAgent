"""Backend HTTP client for the private `gemini-api` CLI endpoints hosted on gemini-proxy.

Reads `<state_dir>/gemini_api.json` (`{"origin": "...", "token_file": "..."}`).
When that file is absent, `configured()` returns False and all legacy paths remain untouched.
"""
from __future__ import annotations

import ipaddress
import json
import math
from pathlib import Path
import threading
import time
from urllib.parse import urlsplit
import urllib.error
import urllib.request

from .service_tokens import read_service_token
from .telemetry import parse_retry_after, sanitize_label


COMPOSE_ORIGIN = 'pa-gemini-proxy:8784'
MAX_RESPONSE_BYTES = 12 * 1024 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class GeminiAPIClientError(Exception):
    def __init__(self, message, *, stage='provider', kind='unknown',
                 upstream_status='none', http_status=None, retry_after_seconds=None):
        super().__init__(message)
        self.stage = sanitize_label('stage', stage)
        self.kind = sanitize_label('kind', kind)
        self.upstream_status = sanitize_label('status', upstream_status)
        self.http_status = http_status
        self.retry_after_seconds = retry_after_seconds


def validate_proxy_origin(value: str) -> str:
    if not isinstance(value, str) or not value or any(c.isspace() for c in value) or '\\' in value:
        raise GeminiAPIClientError('Gemini API 服务地址无效。', stage='backend', kind='proxy_config')
    url = urlsplit(value)
    host = url.hostname
    if not host or url.username is not None or url.password is not None or url.path not in ('', '/') or url.query or url.fragment:
        raise GeminiAPIClientError('Gemini API 服务地址无效。', stage='backend', kind='proxy_config')
    if url.port == 0:
        raise GeminiAPIClientError('Gemini API 服务端口无效。', stage='backend', kind='proxy_config')
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host.lower() == 'localhost'
    compose_peer = url.netloc == COMPOSE_ORIGIN
    if url.scheme != 'https' and not (url.scheme == 'http' and (loopback or compose_peer)):
        raise GeminiAPIClientError('Gemini API 服务仅允许 HTTPS、本机回环或 pa-gemini-proxy 私网地址。',
                                   stage='backend', kind='proxy_config')
    return value.rstrip('/')


class GeminiAPIClient:
    """Private HTTP client bridging backend Agent/WechatMedia to `gemini-proxy`'s `/v1/gemini-api/*`."""

    def __init__(self, state_dir):
        self.directory = Path(state_dir).resolve()
        self.client = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        self._cooldown_lock = threading.Lock()
        self._cooldowns: dict[str, tuple[float, str]] = {}

    def in_cooldown(self, scope: str) -> float:
        """Return remaining cooldown seconds (>0) if `scope` recently hit rate limit / overload."""
        now = time.monotonic()
        with self._cooldown_lock:
            entry = self._cooldowns.get(scope)
            if entry is None:
                return 0.0
            if entry[0] <= now:
                self._cooldowns.pop(scope, None)
                return 0.0
            return round(entry[0] - now, 1)

    def reset_cooldowns(self) -> None:
        with self._cooldown_lock:
            self._cooldowns.clear()

    def _record_cooldown(self, scope: str, exc: GeminiAPIClientError) -> None:
        if exc.kind == 'provider_quota':
            base = 180.0 if scope.startswith('tool:') else 120.0
            max_cap = 900.0 if scope.startswith('tool:') else 300.0
        elif exc.kind == 'provider_overloaded':
            base = 45.0
            max_cap = 120.0
        elif exc.kind == 'provider_timeout':
            base = 30.0
            max_cap = 90.0
        else:
            return
        dur = base
        if exc.retry_after_seconds is not None:
            try:
                dur = max(15.0, min(max_cap, float(exc.retry_after_seconds)))
            except (TypeError, ValueError):
                dur = base
        with self._cooldown_lock:
            expires = time.monotonic() + dur
            if expires >= self._cooldowns.get(scope, (0.0, ''))[0]:
                self._cooldowns[scope] = (expires, exc.kind)

    def _clear_cooldown(self, scope: str) -> None:
        with self._cooldown_lock:
            self._cooldowns.pop(scope, None)

    def config_path(self) -> Path:
        return self.directory / 'gemini_api.json'

    def configured(self) -> bool:
        path = self.config_path()
        return path.is_file() and not path.is_symlink()

    def origin_url(self) -> str | None:
        """Return validated proxy origin from gemini_api.json without exposing tokens, or None."""
        path = self.config_path()
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 4096:
                return None
            cfg = json.loads(path.read_bytes())
            if not isinstance(cfg, dict):
                return None
            return validate_proxy_origin(cfg.get('origin'))
        except (GeminiAPIClientError, OSError, ValueError, TypeError):
            return None

    def _endpoint(self) -> tuple[str, str]:
        path = self.config_path()
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 4096:
                raise ValueError('config invalid')
            cfg = json.loads(path.read_bytes())
            if not isinstance(cfg, dict):
                raise ValueError('config not object')
            origin = validate_proxy_origin(cfg.get('origin'))
            return origin, read_service_token(self.directory, cfg['token_file'])
        except GeminiAPIClientError:
            raise
        except (OSError, ValueError, KeyError, TypeError, RuntimeError):
            raise GeminiAPIClientError('Gemini API 私有配置或令牌不可用。', stage='backend', kind='proxy_config') from None

    def _request(self, method: str, route: str, payload=None, *, timeout: float = 90.0,
                 extra_headers: dict | None = None, expected_origin: str | None = None) -> dict:
        origin, token = self._endpoint()
        if expected_origin is not None and origin != expected_origin:
            raise GeminiAPIClientError('后台评分期间代理地址已变更。', stage='worker', kind='worker_not_ready')
        headers = {'Authorization': 'Bearer ' + token}
        if extra_headers:
            headers.update(extra_headers)
        data = None
        if payload is not None:
            headers['Content-Type'] = 'application/json'
            data = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode('utf-8')
        try:
            seconds = float(timeout)
            if not math.isfinite(seconds) or seconds <= 0:
                raise GeminiAPIClientError('Gemini API 请求时间已用尽。', kind='provider_timeout')
            if method == 'POST':
                is_bg = headers.get('X-Personal-Agent-Priority') == 'background'
                cap = 30.0 if is_bg else 180.0
                inner_budget = (seconds - 1.5) if seconds > 3.0 else seconds * 0.8
                headers['X-Personal-Agent-Timeout'] = str(min(cap, inner_budget))
            req = urllib.request.Request(origin + route, data=data, headers=headers, method=method)
            with self.client.open(req, timeout=seconds) as resp:
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise GeminiAPIClientError('Gemini API 响应超出大小限制。', stage='worker', kind='bad_json')
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise GeminiAPIClientError('Gemini API 响应格式无效。', stage='worker', kind='bad_json')
            return parsed
        except urllib.error.HTTPError as exc:
            code = exc.code
            raw_err = exc.read(8192)
            retry_hdr = parse_retry_after(exc.headers.get('Retry-After') if exc.headers else None)
            exc.close()
            stage, kind, up_status, retry_after = 'provider', 'unknown', str(code), retry_hdr
            msg = f'Gemini API 请求失败（HTTP {code}）。'
            try:
                doc = json.loads(raw_err) if raw_err else {}
                meta = doc.get('error') if isinstance(doc.get('error'), dict) else doc
                if isinstance(meta, dict):
                    if isinstance(meta.get('message'), str) and meta['message'].strip():
                        msg = meta['message'][:300]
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
            except (ValueError, TypeError):
                pass
            if code in (401, 403):
                stage, kind = 'worker', 'backend_auth'
            raise GeminiAPIClientError(
                msg, stage=stage, kind=kind, upstream_status=up_status,
                http_status=code, retry_after_seconds=retry_after,
            ) from None
        except TimeoutError:
            raise GeminiAPIClientError('Gemini API 请求超时。', stage='provider', kind='provider_timeout') from None
        except (urllib.error.URLError, OSError, ValueError, TypeError):
            raise GeminiAPIClientError('无法连接 Gemini API 私有服务。', stage='worker', kind='network') from None

    def health(self, *, timeout: float = 5.0, expected_origin: str | None = None) -> dict:
        if not self.configured():
            return {'ready': False, 'reason': '未配置 gemini_api.json'}
        try:
            res = self._request('GET', '/v1/gemini-api/health', timeout=timeout, expected_origin=expected_origin)
            return res
        except GeminiAPIClientError as exc:
            return {'ready': False, 'reason': str(exc), 'kind': exc.kind,
                    'stage': exc.stage, 'http_status': exc.http_status, 'upstream_status': exc.upstream_status}

    def chat(self, messages: list[dict], *, timeout: float = 90.0,
             priority: str | None = None, no_fallback: bool = False, expected_origin: str | None = None) -> dict:
        extra_headers = {}
        is_bg = (priority == 'background')
        if is_bg:
            extra_headers['X-Personal-Agent-Priority'] = 'background'
        if is_bg or no_fallback:
            extra_headers['X-Personal-Agent-No-Fallback'] = '1'
        try:
            res = self._request(
                'POST', '/v1/gemini-api/chat', {'messages': messages},
                timeout=timeout, extra_headers=extra_headers or None, expected_origin=expected_origin,
            )
        except GeminiAPIClientError as exc:
            # Background short slices must not poison foreground cooldown on timeout/busy;
            # real upstream quota limits remain respected.
            if (not is_bg) or exc.kind in ('provider_quota', 'provider_overloaded'):
                self._record_cooldown('chat', exc)
            raise
        plan = res.get('result')
        if not isinstance(plan, dict):
            raise GeminiAPIClientError('Gemini API 未返回有效规划结果。', stage='worker', kind='bad_json')
        if not is_bg:
            self._clear_cooldown('chat')
        return plan

    @staticmethod
    def media_scope(kind: str) -> str:
        if kind == 'voice_audio':
            return 'media:audio'
        if kind == 'video':
            return 'media:video'
        if kind == 'image':
            return 'media:image'
        return 'media'

    def media(self, media_payload: dict, *, timeout: float = 95.0) -> dict:
        scope = self.media_scope(str((media_payload or {}).get('kind') or ''))
        try:
            res = self._request('POST', '/v1/gemini-api/media', media_payload, timeout=timeout)
        except GeminiAPIClientError as exc:
            self._record_cooldown(scope, exc)
            raise
        result = res.get('result')
        if not isinstance(result, dict):
            raise GeminiAPIClientError('Gemini API 媒体返回格式无效。', stage='worker', kind='bad_json')
        self._clear_cooldown(scope)
        return result

    def tool(self, action: str, params: dict, *, timeout: float = 95.0) -> dict:
        scope = f'tool:{action}'
        try:
            res = self._request('POST', '/v1/gemini-api/tool', {'action': action, 'params': params}, timeout=timeout)
        except GeminiAPIClientError as exc:
            self._record_cooldown(scope, exc)
            if action in ('generate', 'analyze'):
                self._record_cooldown('chat', exc)
            raise
        result = res.get('result')
        if not isinstance(result, dict):
            raise GeminiAPIClientError('Gemini API 工具返回格式无效。', stage='worker', kind='bad_json')
        self._clear_cooldown(scope)
        if action in ('generate', 'analyze'):
            self._clear_cooldown('chat')
        return result
